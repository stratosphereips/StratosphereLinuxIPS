"""The slips module that sets evidence for connections and packets that
repeat on a regular schedule, like malware calling its C2 server."""

import ipaddress
import json
import sqlite3
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from modules.supported_module_names import Modules
from slips_files.common.abstracts.imodule import IModule
from slips_files.common.input_type import InputType
from slips_files.common.mac import normalize_mac
from slips_files.common.output_paths import (
    get_this_filepath_inside_permanent_dir,
)
from slips_files.common.slips_utils import utils
from slips_files.core.structures.evidence import (
    Attacker,
    Direction,
    Evidence,
    EvidenceType,
    IoCType,
    Method,
    ProfileID,
    Proto,
    ThreatLevel,
    TimeWindow,
    Victim,
)
from .detector import BeaconEngine, ConnectionSummary
from .model import PatternModel
from .settings import BeaconingSettings, PacketTimingSettings
from .packet_timing import PacketTimingDetector
from .store import ConnectionHistoryStore

# how many msgs of each channel are read in one main() loop, so that one
# busy channel can not keep the module from saving and shutting down
MAX_FLOWS_PER_LOOP = 32
MAX_PACKET_TIMINGS_PER_LOOP = 8
# the same kind of warning is printed at most once in this many seconds
SECONDS_BETWEEN_WARNINGS = 60
# the network info of an interface is asked from the db again after this
NETWORK_STATE_CACHE_SECONDS = 5
MAX_CACHED_INTERFACES = 16
# a pattern is only called "suspected C2" when at least this fraction of
# the connections were answered by the destination
MIN_ANSWERED_FRACTION_FOR_C2 = 0.8
# highest confidence each kind of evidence can have
MAX_C2_CONFIDENCE = 0.85
MAX_PERIODIC_CONFIDENCE = 0.6
# the confidence grows with the number of connections until this many
CONNECTIONS_FOR_FULL_CONFIDENCE = 30
# the evidence lists the uids of this many of the latest connections
MAX_UIDS_IN_EVIDENCE = 32


class BeaconDetector(IModule):
    """
    Detects beaconing in two ways:
    - connections to the same destination that repeat on a schedule
      (new_flow channel).
    - packets that repeat on a schedule inside one long TCP connection
      (new_packet_timing channel, only when packet_timing is enabled).
    """

    name = Modules.BEACON_DETECTOR.value
    description = "Detects recurring connections and suspected C2 patterns"
    authors = ["Sebastian Garcia"]

    def init(self) -> None:
        self.settings = BeaconingSettings.from_config(self.conf)
        self.detector = BeaconEngine(self.settings)
        self.packet_timing_settings = PacketTimingSettings.from_config(
            self.conf
        )
        self.packet_timing_detector = PacketTimingDetector(
            self.packet_timing_settings, self.settings
        )
        # both are set in pre_main()
        self.model: PatternModel | None = None
        self.store: ConnectionHistoryStore | None = None
        # True when the traffic is happening now (an interface, or zeek
        # logs that are still growing) and not read from an old file
        self.is_live = self.db.get_input_type() == InputType.INTERFACE or bool(
            self.args.growing
        )
        self.interfaces = list(self.args.interface or [])
        # used as the network id when we do not know which network we are
        # in. it is different for every run of slips.
        self.run_id = f"run:{self.parent_output_dir}:{self.ppid}"
        # interface -> (time the cached value expires, network info dict)
        self.network_state_cache: OrderedDict[str, tuple[float, dict]] = (
            OrderedDict()
        )
        self.next_save_time = 0.0
        self.next_warning_time = 0.0
        self.next_capacity_warning_time = 0.0
        # how many dropped channels we already warned the user about
        self.reported_evictions = 0
        self.reported_candidate_evictions = 0

    def subscribe_to_channels(self) -> None:
        self.channels = {"new_flow": self.db.subscribe("new_flow")}
        if self.packet_timing_settings.enabled:
            self.channels["new_packet_timing"] = self.db.subscribe(
                "new_packet_timing"
            )

    def pre_main(self) -> None:
        """
        Opens the file where the channels are saved, loads the channels
        saved by an earlier run, and loads the C2 model.
        """
        utils.drop_root_privs_permanently()
        # a live run keeps its channels in the permanent dir, so they
        # survive restarts. a file or pcap analysis keeps them in its own
        # output dir, so what it learns doesn't leak into the live data.
        if self.is_live:
            store_path = Path(
                get_this_filepath_inside_permanent_dir(
                    str(Path(self.name) / "channels.sqlite")
                )
            )
        else:
            store_path = (
                Path(self.parent_output_dir) / self.name / "channels.sqlite"
            )
        self.store = ConnectionHistoryStore(store_path)
        # channels saved from a PCAP or old logs are not loaded, their
        # timestamps have nothing to do with the new input
        if self.is_live:
            self.store.load(self.detector, time.time())
        if self.settings.model_file:
            self.model = PatternModel(self.settings.model_file)
        self.print(
            f"Numeric beaconing: {len(self.detector.channels)} restored channels; minimum {self.settings.min_connections} connections; C2 model {self.model.version if self.model else 'disabled'}",
            1,
            0,
        )

    def _get_network_state(self, interface: str) -> dict:
        """
        Returns what slips knows about the network of this interface
        (gateway MAC, local network, when it last changed, and the
        networks it was in before).
        The answer of the db is cached for a few seconds because this is
        called for every flow.
        """
        now = time.monotonic()
        cached = self.network_state_cache.get(interface)
        if cached is not None and now < cached[0]:
            return cached[1]
        network_state = self.db.get_network_state(interface) or {}
        if not isinstance(network_state, dict):
            network_state = {}
        self.network_state_cache[interface] = (
            now + NETWORK_STATE_CACHE_SECONDS,
            network_state,
        )
        if len(self.network_state_cache) > MAX_CACHED_INTERFACES:
            self.network_state_cache.popitem(last=False)
        return network_state

    @staticmethod
    def _get_network_state_at(network_state: dict, timestamp: float) -> dict:
        """
        Returns the network the interface was in at the given time.
        If the computer moved to another network after that time, this
        looks in the history for the newest network that started before
        it. Returns an empty dict when there is none.
        """
        if not timestamp < float(network_state.get("changed_at") or 0):
            return network_state
        return max(
            (
                older_state
                for older_state in network_state.get("history", [])
                if isinstance(older_state, dict)
                and float(older_state.get("changed_at") or 0) <= timestamp
            ),
            key=lambda older_state: float(older_state.get("changed_at") or 0),
            default={},
        )

    @staticmethod
    def _is_subnet_broadcast(
        network_state: dict, connection: ConnectionSummary
    ) -> bool:
        """
        Returns True if the source or destination of the connection is
        the broadcast or the network address of the local IPv4 network.
        """
        try:
            local_network = ipaddress.ip_network(
                network_state.get("local_network", ""), strict=False
            )
            # /31 and /32 networks have no broadcast address
            return (
                local_network.version == 4
                and local_network.prefixlen < 31
                and any(
                    ipaddress.ip_address(ip)
                    in {
                        local_network.broadcast_address,
                        local_network.network_address,
                    }
                    for ip in (connection.src, connection.dst)
                )
            )
        except ValueError:
            return False

    def _get_network_id(
        self, connection: ConnectionSummary, flow: dict[str, Any]
    ) -> str | None:
        """
        Returns a string that tells in which network, and from which
        device, this connection was seen.
        It is needed because private IPs are reused: 192.168.1.5 at home
        and 192.168.1.5 at the office are different devices, and their
        connections must not end up in the same channel. The network is
        recognized by the MAC of its gateway, and the device by its MAC.

        Parameters:
            connection: used for its interface, IPs and start time.
            flow: the flow the connection came from, used for the
                source MAC.

        Returns:
            None for traffic to or from the broadcast address of the
            local network, which should be ignored.
        """
        # IPs are not reused inside one PCAP or one zeek dir
        if not self.is_live:
            return self.run_id
        interface = connection.interface
        if interface == "default" and len(self.interfaces) == 1:
            interface = self.interfaces[0]
        network_state = self._get_network_state_at(
            self._get_network_state(interface), connection.timestamp
        )
        if self._is_subnet_broadcast(network_state, connection):
            return None
        gateway_mac = normalize_mac(network_state.get("gateway_mac"))
        if gateway_mac:
            network = (
                f"gateway:{gateway_mac}:"
                f"{network_state.get('local_network', '')}"
            )
        else:
            # we do not know the network. use this run of slips, so that
            # the saved channels are never matched with another network.
            network = self.run_id
        source_mac = normalize_mac(flow.get("smac"))
        return json.dumps(
            [network, interface, source_mac or connection.src],
            separators=(",", ":"),
        )

    @staticmethod
    def _parse_timewindow_number(twid: Any) -> int:
        """Returns 3 for "timewindow3". Raises ValueError if it can't."""
        return int(str(twid).replace("timewindow", ""))

    def _get_c2_score(
        self, proto: str, stats: dict[str, Any]
    ) -> tuple[float, bool]:
        """
        Asks the model how much this beaconing pattern looks like C2.

        Returns:
            (score between 0 and 1, True if it is high enough to set the
            suspected C2 evidence). (0.0, False) when there is no model
            or the model was not trained on this protocol.
        """
        if not self.model or proto not in self.model.protocols:
            return 0.0, False
        score = self.model.score(stats)
        # users can raise the threshold above the one the model was
        # trained with, but not lower it
        threshold = max(
            self.settings.c2_score_threshold, self.model.minimum_threshold
        )
        is_suspected_c2 = bool(
            score >= threshold
            and stats["answered"] >= MIN_ANSWERED_FRACTION_FOR_C2
        )
        return score, is_suspected_c2

    def check_conn_flow(self, flow_msg: dict[str, Any]) -> None:
        """
        Adds a new conn flow to the detector, and sets an evidence if its
        source keeps connecting to the same destination on a schedule.

        Parameters:
            flow_msg: a msg of the new_flow channel.
        """
        flow = flow_msg.get("flow")
        # only look at the flow from the side of the source's profile
        if (
            not isinstance(flow, dict)
            or flow_msg.get("profileid") != f"profile_{flow.get('saddr')}"
        ):
            return
        try:
            timewindow_number = self._parse_timewindow_number(flow_msg["twid"])
        except (ValueError, TypeError, KeyError):
            return
        connection = ConnectionSummary.from_flow(flow)
        if connection is None:
            return
        connection = replace(connection, timewindow=timewindow_number)
        network_id = self._get_network_id(connection, flow)
        if network_id is None:
            return
        # when reading a file, time passes as fast as the flows are read,
        # so use the time of the flow as the clock
        if self.is_live:
            now = time.monotonic()
        else:
            now = connection.timestamp
        beaconing_channel = self.detector.add_connection(
            connection, network_id, now
        )
        if beaconing_channel is None:
            return
        channel_key, stats = beaconing_channel
        score, is_suspected_c2 = self._get_c2_score(connection.proto, stats)
        evidence_kind = "c2" if is_suspected_c2 else "periodic"
        latest_connection = self.detector.channels[channel_key].connections[-1]
        if self.detector.should_alert(
            channel_key, evidence_kind, latest_connection.timestamp, stats
        ):
            self._set_beaconing_evidence(
                latest_connection, channel_key, stats, score, is_suspected_c2
            )

    def _describe_beaconing(
        self,
        connection: ConnectionSummary,
        report: dict[str, Any],
        stats: dict[str, Any],
        score: float,
        is_suspected_c2: bool,
    ) -> str:
        """
        Returns the description of the evidence.

        Parameters:
            connection: the newest connection of the channel.
            report: what should_alert() saved about this report.
            stats: the dict of extract_timing_features() for the channel.
            score: the C2 score given by the model.
            is_suspected_c2: True for the suspected C2 evidence, False
                for the periodic connections one.
        """
        if is_suspected_c2:
            title = "Suspected C2 pattern"
        else:
            title = "Strong recurring connections"
        is_continuation = report["continuation"]
        seconds_since_first_connection = (
            connection.timestamp - report["started"]
        )
        description = (
            f"{'Continuing ' if is_continuation else ''}{title}: {connection.src} → {connection.dst}:{connection.port}/{connection.proto}; "
            f"{report['count']} connections over {seconds_since_first_connection:.1f}s; "
            + (
                f"latest {stats['count']} connections: "
                if is_continuation
                else ""
            )
            + f"period {stats['period']:.3f}s ({1 / stats['period']:.5f} Hz, {stats['mode']}); "
            f"{stats['support']:.0%} timing support, {stats['jitter']:.1%} relative variation, "
            f"{stats['missed']:.0%} missed-cycle intervals; "
            f"median sent/received {stats['sent']:.0f}/{stats['received']:.0f} B, "
            f"duration {stats['duration']:.3f}s; {stats['answered']:.0%} answered."
        )
        if is_suspected_c2:
            description += f" Resembles labeled C2 examples: pattern score {score:.4f}, model {self.model.version}."
        return description

    def _set_beaconing_evidence(
        self,
        connection: ConnectionSummary,
        channel_key: str,
        stats: dict[str, Any],
        score: float,
        is_suspected_c2: bool,
    ) -> None:
        """
        Sets a SUSPECTED_C2_CHANNEL evidence if the model says the
        pattern looks like C2, otherwise a PERIODIC_CONNECTION one, which
        is only informational because a lot of normal software is
        periodic too.

        Parameters:
            connection: the newest connection of the channel.
            channel_key: key of the channel in self.detector.channels.
            stats: the dict of extract_timing_features() for the channel.
            score: the C2 score given by the model.
            is_suspected_c2: which of the two evidence to set.
        """
        channel = self.detector.channels[channel_key]
        evidence_kind = "c2" if is_suspected_c2 else "periodic"
        report = channel.reports[evidence_kind]
        if is_suspected_c2:
            evidence_type = EvidenceType.SUSPECTED_C2_CHANNEL
            threat_level = ThreatLevel.LOW
            max_confidence = MAX_C2_CONFIDENCE
        else:
            evidence_type = EvidenceType.PERIODIC_CONNECTION
            threat_level = ThreatLevel.INFO
            max_confidence = MAX_PERIODIC_CONFIDENCE
        # more regular and more connections give more confidence
        confidence = min(
            max_confidence,
            stats["support"]
            * min(1.0, stats["count"] / CONNECTIONS_FOR_FULL_CONFIDENCE),
        )
        self.db.set_evidence(
            Evidence(
                evidence_type=evidence_type,
                description=self._describe_beaconing(
                    connection, report, stats, score, is_suspected_c2
                ),
                attacker=Attacker(Direction.SRC, IoCType.IP, connection.src),
                victim=Victim(Direction.DST, IoCType.IP, connection.dst),
                threat_level=threat_level,
                confidence=confidence,
                profile=ProfileID(connection.src),
                timewindow=TimeWindow(connection.timewindow),
                uid=[
                    c.uid
                    for c in list(channel.connections)[-MAX_UIDS_IN_EVIDENCE:]
                ],
                timestamp=datetime.fromtimestamp(
                    connection.timestamp, timezone.utc
                ).strftime(utils.alerts_format),
                proto=Proto(connection.proto),
                dst_port=connection.port,
                interface=connection.interface,
                method=Method.STATISTICAL,
                detection_details={
                    "beaconing": {
                        "connections": report["count"],
                        "span_seconds": connection.timestamp
                        - report["started"],
                        "window_connections": stats["count"],
                        "window_span_seconds": stats["span"],
                        "continuation": report["continuation"],
                        "next_report_connections": report["next_count"],
                        "period_seconds": stats["period"],
                    }
                },
            )
        )

    @staticmethod
    def _is_sqlite_busy_error(error: sqlite3.OperationalError) -> bool:
        """
        Returns True if sqlite failed only because another process is
        using the file right now (SQLITE_BUSY is error code 5), which is
        worth trying again later.
        """
        error_code = getattr(error, "sqlite_errorcode", None)
        if error_code is not None:
            # the low byte is the main error code
            return error_code & 255 == 5
        return str(error).lower() in {
            "database is locked",
            "database is busy",
        }

    def _save_channels(self, force: bool = False) -> None:
        """
        Saves the channels that changed to disk every
        flush_interval_seconds, and warns the user if channels had to be
        dropped for lack of space.

        Parameters:
            force: save now even if it is not time yet. used on shutdown.
        """
        now = time.monotonic()
        if self.store is None or (not force and now < self.next_save_time):
            return
        self.next_save_time = now + self.settings.flush_interval_seconds
        try:
            self.store.save(self.detector)
        except sqlite3.OperationalError as error:
            if not self._is_sqlite_busy_error(error):
                raise
            # nothing is lost, the next save writes what this one could not
            if now >= self.next_warning_time:
                self.print(
                    "Could not save beaconing progress to disk because the "
                    "database is busy. No data was lost, Slips will try "
                    "again at the next save.",
                    0,
                    1,
                )
                self.next_warning_time = now + SECONDS_BETWEEN_WARNINGS
        self._warn_about_dropped_channels(now)

    def _warn_about_dropped_channels(self, now: float) -> None:
        """
        Tells the user how many channels were dropped because the
        detector was full since the last time we said it.
        Dropped channels with enough connections are a real loss, so it
        is printed for everyone. Dropped candidates are normal on busy
        networks, so that one is only printed in verbose mode.

        Parameters:
            now: the current time.monotonic().
        """
        new_evictions = self.detector.evictions - self.reported_evictions
        new_candidate_evictions = (
            self.detector.candidate_evictions
            - self.reported_candidate_evictions
        )
        if not (new_evictions or new_candidate_evictions):
            return
        if now < self.next_capacity_warning_time:
            return
        if new_evictions:
            self.print(
                f"Beaconing channel capacity: {new_evictions} mature windows discarded since the last notice ({self.detector.evictions} total); max_channels={self.settings.max_channels}.",
                0,
                1,
            )
        else:
            self.print(
                f"Beaconing candidate capacity: {new_candidate_evictions} short sequences discarded since the last notice; max_candidates={self.settings.max_candidates}.",
                2,
                0,
            )
        self.reported_evictions = self.detector.evictions
        self.reported_candidate_evictions = self.detector.candidate_evictions
        self.next_capacity_warning_time = now + SECONDS_BETWEEN_WARNINGS

    @staticmethod
    def _build_connection_from_packet_timing(
        flow: dict[str, Any], timewindow_number: int
    ) -> ConnectionSummary:
        """
        Returns a ConnectionSummary of the TCP connection that a
        packet_timing flow is about. Only its IPs, interface and start
        time are filled, which is what _get_network_id() needs.
        Raises KeyError, ValueError or TypeError if the flow is broken.
        """
        start_time = flow["starttime"]
        if isinstance(start_time, datetime):
            start_time = start_time.timestamp()
        else:
            start_time = float(start_time)
        return ConnectionSummary(
            uid=str(flow["uid"]),
            timestamp=start_time,
            duration=0,
            src=str(flow["saddr"]),
            dst=str(flow["daddr"]),
            port=int(flow["dport"]),
            proto="tcp",
            sent=0,
            received=0,
            packets_sent=0,
            packets_received=0,
            answered=True,
            interface=str(flow.get("interface") or "default"),
            timewindow=timewindow_number,
        )

    def check_packet_timing_flow(self, flow_msg: dict[str, Any]) -> None:
        """
        Sets an evidence if the packets listed in a packet_timing flow
        are sent on a regular schedule.

        Parameters:
            flow_msg: a msg of the new_packet_timing channel.
        """
        flow = flow_msg.get("flow")
        if (
            not self.packet_timing_settings.enabled
            or not isinstance(flow, dict)
            or flow_msg.get("profileid") != f"profile_{flow.get('saddr')}"
        ):
            return
        try:
            timewindow_number = self._parse_timewindow_number(flow_msg["twid"])
            connection = self._build_connection_from_packet_timing(
                flow, timewindow_number
            )
        except (KeyError, ValueError, TypeError):
            return
        network_id = self._get_network_id(connection, flow)
        if network_id is None:
            return
        finding = self.packet_timing_detector.check_packet_timing(
            flow, network_id
        )
        if finding is None:
            return
        self.db.set_evidence(
            Evidence(
                evidence_type=EvidenceType[finding["evidence_type"]],
                attacker=Attacker(
                    Direction.SRC, IoCType.IP, finding["source"]
                ),
                victim=Victim(
                    Direction.DST, IoCType.IP, finding["destination"]
                ),
                profile=ProfileID(finding["source"]),
                timewindow=TimeWindow(timewindow_number),
                threat_level=ThreatLevel[finding["threat"].upper()],
                confidence=finding["confidence"],
                description=finding["description"],
                timestamp=finding["timestamp"],
                uid=[flow["record_id"]],
                src_port=finding["sport"],
                dst_port=finding["dport"],
                proto=Proto.TCP,
                interface=connection.interface,
                method=Method.STATISTICAL,
                detection_details={"packet_timing": finding["details"]},
            )
        )

    def _read_new_msgs(
        self,
        channel_name: str,
        max_msgs: int,
        check_flow: Callable[[dict[str, Any]], None],
        invalid_msg_warning: str,
    ) -> None:
        """
        Reads up to max_msgs msgs from a channel and gives each one to
        check_flow. A msg that can not be used is skipped with a warning.

        Parameters:
            channel_name: the redis channel to read from.
            max_msgs: stop after this many msgs.
            check_flow: the function that looks at one msg.
            invalid_msg_warning: start of the warning printed for a msg
                that can not be used.
        """
        for _ in range(max_msgs):
            msg = self.get_msg(channel_name)
            if not msg:
                break
            try:
                flow_msg = json.loads(msg["data"])
                if isinstance(flow_msg, dict):
                    check_flow(flow_msg)
            except (ValueError, TypeError, KeyError) as error:
                if time.monotonic() >= self.next_warning_time:
                    self.print(f"{invalid_msg_warning}: {error}", 0, 1)
                    self.next_warning_time = (
                        time.monotonic() + SECONDS_BETWEEN_WARNINGS
                    )

    def main(self) -> None:
        self._read_new_msgs(
            "new_flow",
            MAX_FLOWS_PER_LOOP,
            self.check_conn_flow,
            "Invalid beaconing flow",
        )
        if self.packet_timing_settings.enabled:
            self._read_new_msgs(
                "new_packet_timing",
                MAX_PACKET_TIMINGS_PER_LOOP,
                self.check_packet_timing_flow,
                "Invalid packet timing summary",
            )
        self._save_channels()

    def shutdown_gracefully(self) -> None:
        """Saves the channels one last time and closes the sqlite file."""
        try:
            self._save_channels(force=True)
        finally:
            if self.store is not None:
                self.store.close()
