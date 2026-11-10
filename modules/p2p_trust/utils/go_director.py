# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import base64
import binascii
import ipaddress
import math
import json
from typing import Any, Callable, Dict
import time


from slips_files.common.printer import Printer
from slips_files.core.output import Output
from modules.p2p_trust.utils.utils import (
    validate_ip_address,
    is_unicast_ip,
    validate_timestamp,
    get_ip_info_from_slips,
    send_evaluation_to_go,
)
from modules.p2p_trust.trust.trustdb import TrustDB
from modules.p2p_trust.trust.report_validation import (
    ReportValidator,
    observation_record,
    validate_provenance,
    is_unsupported_long_connection,
)
from slips_files.common.parsers.config_parser import ConfigParser
from slips_files.common.slips_utils import utils
from slips_files.common.p2p_reports import (
    extract_all_evidence_from_peer_report,
)
from modules.p2p_trust.catchup import Catchup, message_summary
from slips_files.core.structures.evidence import (
    Evidence,
    ProfileID,
    TimeWindow,
    Attacker,
    EvidenceType,
    IoCType,
    Direction,
)


class GoDirector:
    """Class that deals with requests and reports from the go part of p2p_trust
    The reports from other peers are processed and inserted into the database
     directly.
    Requests from other peers are validated, data is read from the database
    and from slips, and the response is sent.
    If peer sends invalid data, his reputation is lowered.
    """

    name = "p2p_go_director"

    def __init__(
        self,
        logger: Output,
        trustdb: TrustDB,
        db,
        storage_name: str,
        override_p2p: bool = False,
        report_func=None,
        request_func=None,
        blame_evaluator=None,
        gopy_channel: str = "p2p_gopy",
        pygo_channel: str = "p2p_pygo",
        p2p_reports_logfile: str = "p2p_reports.log",
        is_slips_started_by_an_update: bool = False,
        report_validation: ReportValidator | None = None,
        network_identity: Callable[[], str] | None = None,
        catchup: Catchup | None = None,
    ):
        self.printer = Printer(logger, self.name)

        # todo what is override_p2p
        if override_p2p and not (report_func and request_func):
            raise Exception(
                "Override_p2p set but not provided appropriate functions"
            )
        self.trustdb = trustdb
        self.report_validation = report_validation
        self.network_identity = network_identity
        self.catchup = catchup
        self.pygo_channel = pygo_channel
        self.storage_name = storage_name
        self.override_p2p = override_p2p
        # only used when override_p2p is set: replaces our own
        # validation/storage of "report" messages entirely, handing
        # the validated data straight to this function instead.
        self.report_func = report_func
        self.request_func = request_func
        # called for "blame" messages after they've been validated and
        # stored like any other report, so the trust model can decide -
        # from the network's trust-weighted opinion whether to forward it
        # to the blocking module. runs for all recvd blames.
        self.blame_evaluator = blame_evaluator
        # clear the logfile
        utils.initialize_logfile(
            p2p_reports_logfile, is_slips_started_by_an_update
        )
        self.reports_logfile = open(p2p_reports_logfile, "a")
        self.print(f"Storing peer reports in {p2p_reports_logfile}")
        # TODO: there should be some better mechanism to add new processing
        #  functions.. Maybe load from files?
        self.evaluation_processors = {
            "score_confidence": self.process_evaluation_score_confidence
        }
        self.key_type_processors = {"ip": is_unicast_ip}
        self.read_configuration()
        self.db = db

    def print(self, *args: Any, **kwargs: Any) -> None:
        """Keep routine peer traffic in logs while showing validation errors.

        Parameters:
            args: Positional arguments forwarded to the module printer.
            kwargs: Keyword arguments forwarded to the module printer.
        """
        debug = args[2] if len(args) > 2 else kwargs.get("debug", 0)
        if debug == 0:
            kwargs.setdefault("log_to_logfiles_only", True)
        return self.printer.print(*args, **kwargs)

    def read_configuration(self):
        conf = ConfigParser()
        self.width = conf.get_tw_width_in_seconds()

    def log(self, text: str):
        """
        Writes the log text to p2p_reports.log
        """
        now = time.time()
        human_readable_datetime = utils.convert_ts_format(
            now, utils.alerts_format
        )
        self.reports_logfile.write(f"{human_readable_datetime} - {text}\n")

    def handle_gopy_data(self, data_dict: dict):
        """
        Method that receives raw data from peers sent into p2p_gopy redis channel
        """
        try:
            message_type = data_dict["message_type"]
            message_contents = data_dict["message_contents"]
            if message_type == "peer_update":
                # update in peers reliability or IP address.
                self.process_go_update(message_contents)

            elif message_type == "connection_update":
                self.process_connection_update(message_contents)

            elif message_type == "go_data":
                # a peer request or update
                self.process_go_data(message_contents)

            else:
                self.print(f"Invalid command: {message_type}", 0, 2)

        except json.decoder.JSONDecodeError:
            self.print(
                f"Couldn't load message from pigeon - invalid Json from"
                f" the pigeon: {data_dict}",
                0,
                1,
            )

        except KeyError:
            self.print(
                f"Json from the pigeon: {data_dict} doesn't contain "
                "expected values message_type or message_contents",
                0,
                1,
            )

    #: Seconds an active P2P connection record survives without a refresh.
    ACTIVE_P2P_CONNECTION_TTL = 300

    def process_connection_update(self, connection: dict) -> None:
        """Record one authenticated P2P connection lifecycle update.

        This also keeps the live/recently-connected P2P registry that the
        web interface's P2P dashboard reads up to date.

        Parameters:
            connection: Peer identity and exact TCP endpoint tuple from Go.
        """
        required = {
            "peer_id",
            "protocol",
            "local_ip",
            "local_port",
            "remote_ip",
            "remote_port",
            "connected",
        }
        if not isinstance(connection, dict) or not required.issubset(
            connection
        ):
            raise ValueError("Incomplete authenticated P2P connection update")
        connected = connection["connected"] is True
        connection_id = "|".join(
            str(connection[field])
            for field in (
                "protocol",
                "local_ip",
                "local_port",
                "remote_ip",
                "remote_port",
            )
        )
        if connected:
            self.db.store_authenticated_p2p_connection(
                connection_id,
                {**connection, "authenticated": True},
                self.ACTIVE_P2P_CONNECTION_TTL,
            )
        else:
            self.db.remove_authenticated_p2p_connection(connection_id)
        self.db.record_p2p_message(
            "received",
            {
                "message_type": "connection_update",
                "peer_id": str(connection["peer_id"]),
                "connected": connected,
            },
        )
        try:
            remote_port = int(connection["remote_port"])
        except (TypeError, ValueError):
            return
        remote_ip = str(connection["remote_ip"])
        if (
            remote_port < 1
            or remote_port > 65535
            or not validate_ip_address(remote_ip)
        ):
            return
        self.trustdb.insert_go_peer_address(
            str(connection["peer_id"]), remote_ip, remote_port
        )

    def process_go_data(self, report: dict) -> None:
        """Process peer updates, requests and reports sent by the go layer

        The data is expected to be a list of messages received from go peers.
        They are parsed and inserted into the database.
        If a message does not comply with the format, the reporter's
        reputation is lowered.
        """
        # "message_type":"go_data",
        # "message_contents":{"reporter":"aconcagua","report_time":1649445643,"message":
        # "eyJtZXNzY..."}}

        # check that the data was parsed correctly in the go part of the app
        # if there were any issues, the reports list will be empty

        # report is the dictionary containing reporter, report_time and message

        # if intersection of a set of expected keys and the actual keys has four items, it means all keys are there
        key_reporter = "reporter"
        key_report_time = "report_time"
        key_message = "message"

        # expected_keys = {key_reporter, key_report_time, key_message}
        # if the overlap of the two sets is smaller than the set of keys, some keys are missing. The & operator
        # picks the items that are present in both sets: {2, 4, 6, 8, 10, 12} & {3, 6, 9, 12, 15} = {3, 12}

        reporter = str(report.get(key_reporter) or "")
        if reporter:
            self._record_peer_activity(reporter)

        report_time = validate_timestamp(report[key_report_time])
        if report_time is None:
            self.print("Invalid timestamp", 0, 2)
            return

        message = report[key_message]
        # decode b64
        message_type, data = self.validate_message(message)

        catchup = getattr(self, "catchup", None)
        if message_type in {"catchup_request", "catchup_page"}:
            if isinstance(catchup, Catchup):
                catchup.handle(reporter, data)
                self.db.record_p2p_message(
                    "received",
                    {
                        **message_summary(data),
                        "peer": reporter,
                    },
                )
            return

        self.db.record_p2p_message(
            "received",
            {
                "message_type": message_type or "unknown",
                "peer": reporter,
                "target": (
                    data.get("key", "") if isinstance(data, dict) else ""
                ),
                "report_time": report_time,
                "message": data,
            },
        )
        self.print(
            f"[The Network -> Slips] Received msg {data} from peer {reporter}"
        )

        if message_type == "report":
            # a peer reporting an IP
            self.process_message_report(reporter, report_time, data)

        elif message_type == "request":
            # a peer requesting info about an ip
            self.process_message_request(reporter, report_time, data)

        elif message_type == "blame":
            # a peer blaming an IP (i.e. asking us to block it).
            # Validate it the same way as a regular report before it's
            # ever allowed near the trust model: a blame is just a report
            # that, once validated and stored, is also handed to
            # blame_evaluator (Trust.evaluate_blame_report) to decide -
            # based on the network's trust-weighted opinion, not on
            # this one peer's say-so - whether it's worth forwarding
            # to the blocking pipeline.
            self.process_message_report(reporter, report_time, data)

        else:
            # TODO: lower reputation
            self.print(
                f"Peer {report} sent unknown message type "
                f"{message_type}: {data}",
                0,
                2,
            )
            self.print("Peer sent unknown message type", 0, 2)

    def _record_peer_activity(self, peer_id: str) -> None:
        """Mark a peer active after receiving an authenticated P2P message.

        Parameters:
            peer_id: Authenticated sender identity from Pigeon.
        """
        state = self.db.get_peer_trust_data(peer_id)
        if isinstance(state, bytes):
            state = state.decode(errors="replace")
        if isinstance(state, str):
            try:
                state = json.loads(state)
            except json.JSONDecodeError:
                state = {}
        if not isinstance(state, dict):
            state = {}
        now = time.time()
        state.update(
            {
                "connected": True,
                "timestamp": now,
                "last_activity": now,
            }
        )
        self.db.store_peer_trust_data(peer_id, json.dumps(state))

    def validate_message(self, message: str) -> (str, dict):
        """
        Check that message is formatted correctly, read message type and
         return decoded data.

        :param message: base64 encoded message sent by the peer
        :return: message type, message as dictionary
        """

        # message is in json in base64
        try:
            decoded = base64.b64decode(message)
            data = json.loads(decoded)
            return data["message_type"], data

        except binascii.Error:
            self.print("base64 cannot be parsed properly", 0, 2)

        except json.decoder.JSONDecodeError:
            self.print("Peer sent invalid json", 0, 2)

        except KeyError:
            self.print("Peer didn't specify message type", 0, 2)

        return "", {}

    def validate_message_request(self, data: Dict) -> bool:
        """
        Validate keys in message request. Check for corrupted fields and also
         supported fields
        """
        try:
            key = data["key"]
            key_type = data["key_type"]
            evaluation_type = data["evaluation_type"]
        except KeyError:
            self.print("Correct keys are missing in the message", 0, 2)
            # TODO: lower reputation
            return False

        # validate key_type and key
        if key_type != "ip":
            self.print(f"Module can't process key type {key_type}", 0, 2)
            return False

        if not self.key_type_processors[key_type](key):
            self.print(
                f"Provided key {key} isn't a valid value for "
                f"it's type {key_type}",
                0,
                2,
            )
            # TODO: lower reputation
            return False

        # validate evaluation type
        if evaluation_type != "score_confidence":
            self.print(
                f"Module can't process evaluation type " f"{evaluation_type}",
                0,
                2,
            )
            return False
        return True

    def process_message_request(
        self, reporter: str, _: int, data: Dict
    ) -> None:
        """
        Process and answer a msg from a peer that requests info about an IP

        Details are read from the request, and response is read from slips
         database.
        Response data is formatted as json
        and sent to the peer that asked.

        :param reporter: The peer that sent the request
        :param _: Time of receiving the request, provided by the go part
        :param data: Request data
        :return: None. Result is sent directly to the peer
        """
        # validate keys in message
        if not self.validate_message_request(data):
            return

        key = data["key"]
        self.print(
            f"[The Network -> Slips] request about {key} from: {reporter}",
        )

        #  override_p2p is false by default
        if self.override_p2p:
            # print("Overriding p2p")
            # calls respond_to_message_request in p2p_trust.py
            self.request_func(key, reporter)
        else:
            # self.print("Not overriding p2p")
            self.respond_to_message_request(key, reporter)

    def respond_to_message_request(self, key, reporter):
        """
        Gets the info about the IP the peer asked about, and send it to the network
        """
        if key in utils.get_own_ips(ret="List", include_public=False):
            self.print(f"Not reporting this peer's own IP {key}", 1, 0)
            return
        score, confidence = get_ip_info_from_slips(key, self.db)
        provenance = []
        if self.report_validation is not None:
            score, confidence, provenance = (
                self.report_validation.local_report(
                    f"{self.network_identity()}|{key}"
                )
            )
        if score is not None:
            arguments = [
                key,
                score,
                confidence,
                reporter,
                self.pygo_channel,
                self.db,
            ]
            if provenance:
                arguments.append(provenance)
            send_evaluation_to_go(*arguments)
            self.print(
                f"[Slips -> The Network] Slips responded with info score={score} "
                f"confidence={confidence} about IP: {key} to {reporter}.",
                2,
                0,
            )
            # print(f"[Slips -> The Network] Slips responded with info score={score}
            # confidence={confidence} about IP: {key} to {reporter}.")
        else:
            self.print(
                f"[Slips -> The Network] Slips has no info about IP:"
                f" {key}. Not responding to {reporter}",
                2,
                0,
            )

    def process_message_report(
        self, reporter: str, report_time: int, data: dict
    ):
        """
        Handle a report from a peer

        Details are read from the report and inserted into the database.

        :param reporter: The peer that sent the report
        :param report_time: Time of receiving the report, provided by
        the go part
        :param data: Report data
        :return: None. Result is saved to the database
        """

        # validate keys in message
        try:
            key = data["key"]
            key_type = data["key_type"]
            evaluation_type = data["evaluation_type"]
            evaluation = data["evaluation"]
        except KeyError:
            self.print("Correct keys are missing in the message", 0, 2)
            # TODO: lower reputation
            return

        # validate keytype and key
        if key_type not in self.key_type_processors:
            self.print("Module can't process given key type", 0, 2)
            return

        if not self.key_type_processors[key_type](key):
            self.print("Provided key isn't a valid value for it's type", 0, 2)
            # TODO: lower reputation
            return

        if key_type == "ip":
            _last_seen, reporter_ip = self.trustdb.get_ip_of_peer(reporter)
            try:
                self_report = reporter_ip and (
                    ipaddress.ip_address(reporter_ip)
                    == ipaddress.ip_address(key)
                )
            except ValueError:
                self_report = False
            if self_report:
                self.print(
                    f"Ignoring self report from peer {reporter} about {key}",
                    1,
                    0,
                )
                return

        # validate evaluation type
        if evaluation_type not in self.evaluation_processors:
            self.print("Module can't process given evaluation type", 0, 2)
            return

        # after making sure that the data received from peers is valid,
        # pass the report to p2p_trust module
        # to decide what to do with it
        if self.override_p2p:
            # override_p2p replaces our own validation/storage of this
            # report entirely, handing it straight to report_func.
            self.report_func(reporter, report_time, data)
            return

        arguments = [reporter, report_time, key_type, key, evaluation]
        if isinstance(evaluation, dict) and evaluation.get("provenance"):
            arguments.append(data.get("message_type", "report"))
        processed = self.evaluation_processors[evaluation_type](*arguments)
        if processed is False:
            return
        if evaluation is not None:
            msg = (
                f"[The Network -> Slips] Peer report about {key} "
                f"Evaluation: {evaluation}"
            )
            self.print(msg)
            # log the reporter too
            msg += f" from peer: {reporter}"
            self.log(msg)
        # TODO: evaluate data from peer and asses if it was good or not.
        #       For invalid base64 etc, note that the node is bad

        if data.get("message_type") == "blame" and self.blame_evaluator:
            # the report is now stored like any other, so it will be
            # counted in the network's aggregated opinion on this IP.
            # blame_evaluator decides, from that trust-weighted
            # opinion, whether to forward this to the blocking
            # pipeline.
            self.blame_evaluator(reporter, report_time, data)
        if self.report_validation is not None:
            # Reconcile after deciding, so a report cannot earn its own weight.
            self.report_validation.reconcile_target(
                f"{self.network_identity()}|{key}"
            )

    def process_evaluation_score_confidence(
        self,
        reporter: str,
        report_time: int,
        key_type: str,
        key: str,
        evaluation: dict,
        message_type: str = "report",
    ):
        """
        Handle reported score and confidence from another peer

        Data is read from provided dictionary, and saved into the database.

        :param reporter: The peer that sent the data
        :param report_time: Time of receiving the data, provided by the go part
        :param key_type: The type of key the peer is reporting (only "ip" is
        supported now)
        :param key: The key itself, aka the ip
        :param evaluation: Dictionary containing score and confidence values
        :param message_type: Report or blame, retained with detector metadata.
        :return: Whether the report was valid and stored.
        """

        if evaluation is None:
            self.print(
                f"Peer {reporter} has no data to share about {key}", 2, 0
            )
            return False

        if not isinstance(evaluation, dict):
            self.print("Evaluation is not a dictionary", 0, 2)
            # TODO: lower reputation
            return False

        # check that fields are present and with correct type
        try:
            score = float(evaluation["score"])
            confidence = float(evaluation["confidence"])
        except KeyError:
            self.print("Score or confidence are missing", 0, 2)
            # TODO: lower reputation
            return False
        except (TypeError, ValueError):
            self.print("Score or confidence have wrong data type", 0, 2)
            # TODO: lower reputation
            return False

        # Reports use the existing 0..1 maliciousness wire scale. The signed
        # thesis scale is used only for local peer trust calculations.
        if not math.isfinite(score) or score < 0 or score > 1:
            self.print("Score value is out of bounds", 0, 2)
            # TODO: lower reputation
            return False

        if not math.isfinite(confidence) or confidence < 0 or confidence > 1:
            self.print("Confidence value is out of bounds", 0, 2)
            # TODO: lower reputation
            return False
        try:
            provenance = validate_provenance(evaluation.get("provenance"))
        except (ValueError, TypeError) as error:
            self.print(str(error), 0, 2)
            return False
        if provenance:
            provenance = [
                detection
                for detection in provenance
                if not is_unsupported_long_connection(detection)
            ]
            if not provenance:
                self.print(
                    "Ignored Long Connection report for ICMP or group traffic",
                    2,
                    0,
                )
                return False
        self.trustdb.insert_new_go_report(
            reporter, key_type, key, score, confidence, report_time
        )
        result = (
            f"Data processing ok: reporter {reporter}, report time "
            f"{report_time}, key {key} ({key_type}), "
            f"score {score}, confidence {confidence}"
        )
        self.print(result, 2, 0)
        report_time = time.time()
        # create a new profile for the reported ip
        # with the width from slips.yaml and the starttime as the report time
        if key_type == "ip":
            profileid_of_attacker = f"profile_{key}"
            self.db.add_profile(profileid_of_attacker, report_time)
            arguments = [
                key,
                reporter,
                score,
                confidence,
                report_time,
                profileid_of_attacker,
            ]
            if provenance:
                for detection in provenance:
                    self.set_evidence_p2p_report(
                        *arguments, [detection], message_type
                    )
            else:
                self.set_evidence_p2p_report(*arguments)
        return True

    def set_evidence_p2p_report(
        self,
        ip: str,
        reporter: str,
        score: float,
        confidence: float,
        timestamp: float,
        profileid_of_attacker: str,
        provenance: list[dict] | None = None,
        message_type: str = "report",
    ) -> None:
        """Record a peer's opinion about an IP without implying an attack.

        Parameters:
            ip: IP address evaluated by the reporting peer.
            reporter: Peer ID that sent the report.
            score: Reported maliciousness score.
            confidence: Reported confidence in that score.
            timestamp: Time at which the report was received.
            profileid_of_attacker: Profile for the reported IP.
            provenance: Optional validated detection sources.
            message_type: Report or blame.
        """
        threat_level = utils.threat_level_to_string(score)

        _last_update_time, reporter_ip = self.trustdb.get_ip_of_peer(reporter)
        reporter_label = (
            f"{reporter_ip} ({reporter})"
            if reporter_ip
            else f"{reporter} (IP unavailable)"
        )

        description = (
            f"Received from P2P peer {reporter_label}: reputation report "
            f"about IP {ip}; maliciousness score {score}, confidence "
            f"{confidence}. No victim or attack details were provided."
        )
        detections = extract_all_evidence_from_peer_report(
            {"provenance": provenance or []}
        )
        if detections:
            details = "; ".join(
                f"{item['evidence_type']}: {item.get('description') or 'Description not supplied'}"
                for item in detections
            )
            description = (
                f"{details}. Reported via P2P by {reporter_label} about IP {ip}; "
                f"maliciousness score {score}, confidence {confidence}."
            )

        # get the tw of this report time
        if twid := self.db.get_tw_of_ts(profileid_of_attacker, timestamp):
            twid = twid[0]
        else:
            # create a new twid for the attacker profile that has the
            # report time to add this evidence to
            twid = self.db.get_timewindow(timestamp, profileid_of_attacker)

        timestamp = utils.convert_ts_format(timestamp, utils.alerts_format)
        evidence = Evidence(
            evidence_type=EvidenceType.P2P_REPORT,
            attacker=Attacker(
                direction=Direction.SRC, ioc_type=IoCType.IP, value=ip
            ),
            threat_level=threat_level,
            confidence=confidence,
            description=description,
            profile=ProfileID(ip=ip),
            timewindow=TimeWindow(number=int(twid.replace("timewindow", ""))),
            uid=[""],
            timestamp=timestamp,
            peer_report={
                "peer_id": reporter,
                "peer_ip": reporter_ip or "",
                "score": score,
                "confidence": confidence,
                "provenance": provenance or [],
                "message_type": message_type,
                "network_id": (
                    self.network_identity() if self.network_identity else ""
                ),
            },
        )

        self.db.set_evidence(evidence)
        if self.report_validation is not None:
            record = observation_record(
                utils.to_dict(evidence), self.network_identity()
            )
            record["raw_report_id"] = self.trustdb.get_latest_report_id()
            self.report_validation.observe_report(record, reconcile=False)

    def process_go_update(self, data: dict) -> None:
        """
        Handle peer connectivity, reliability, or IP address updates.

        Parameters:
            data: Validated peer update received from Pigeon. The peer ID is
                required; IP, reliability, connectivity, and timestamp are
                optional for compatibility with older Pigeon binaries.
        """
        ip_address = ""
        reliability = None
        try:
            peerid = str(data["peerid"])
        except KeyError:
            self.print("Peerid missing", 0, 1)
            return

        try:
            timestamp = data["timestamp"]
            timestamp = validate_timestamp(timestamp)
            if timestamp is None:
                self.print("Timestamp is invalid", 2, 0)
        except KeyError:
            self.print(f"Timestamp is missing from data {data}", 2, 0)
            timestamp = None

        try:
            if data.get("reliability_observed", True):
                reliability = float(data["reliability"])
                self.trustdb.insert_go_reliability(
                    peerid, reliability, timestamp=timestamp
                )
        except KeyError:
            self.print("Reliability missing", 2, 0)
        except (TypeError, ValueError):
            self.print("Reliability is not a float", 2, 0)

        if "ip" in data and data["ip"]:
            ip_address = str(data["ip"])
            if (
                not validate_ip_address(ip_address)
                or ipaddress.ip_address(ip_address).is_loopback
            ):
                self.print(
                    f"Peer-reported IP address {ip_address} is not a "
                    "usable remote endpoint",
                    2,
                    0,
                )
                ip_address = ""
            else:
                self.trustdb.insert_go_ip_pairing(
                    peerid, ip_address, timestamp=timestamp
                )
                msg = (
                    f"[The Network -> Slips] Peer update or new peer "
                    f"{peerid} with IP: {ip_address} "
                    f"Reliability: {reliability}"
                )
                self.print(msg, 2, 0)
                self.log(msg)
        else:
            self.print("IP address missing", 2, 0)

        connected = data.get("connected", True)
        if not isinstance(connected, bool):
            self.print("Peer connectivity is not a boolean", 2, 0)
            return
        catchup = getattr(self, "catchup", None)
        if isinstance(catchup, Catchup):
            catchup.peer(peerid, connected, data.get("catchup") is True)

        stored_state = self.db.get_peer_trust_data(peerid)
        if isinstance(stored_state, bytes):
            stored_state = stored_state.decode(errors="replace")
        if isinstance(stored_state, str):
            try:
                stored_state = json.loads(stored_state)
            except json.JSONDecodeError:
                stored_state = {}
        if not isinstance(stored_state, dict):
            stored_state = {}
        stored_state.update(
            {
                "connected": connected,
                "timestamp": (
                    timestamp if timestamp is not None else int(time.time())
                ),
            }
        )
        if connected:
            stored_state["last_activity"] = time.time()
        if ip_address:
            stored_state["ip"] = ip_address
        if reliability is not None:
            stored_state["reliability"] = reliability
        self.db.store_peer_trust_data(peerid, json.dumps(stored_state))

        connected_peers = self.db.get_connected_peers()
        if not isinstance(connected_peers, (list, tuple, set)):
            connected_peers = []
        connected_peer_ids = {str(item) for item in connected_peers}
        if connected:
            connected_peer_ids.add(peerid)
        else:
            connected_peer_ids.discard(peerid)
        self.db.store_connected_peers(sorted(connected_peer_ids))
