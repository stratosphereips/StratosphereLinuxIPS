# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
# Stratosphere Linux IPS. A machine-learning Intrusion Detection System
# Copyright (C) 2021 Sebastian Garcia

import json
import os
import queue
import sqlite3
import sys
from multiprocessing import Queue
from typing import Dict, List, Optional, Tuple

from slips_files.common.abstracts.imodule import IModule
from slips_files.common.idmefv2 import IDMEFv2
from slips_files.common.parsers.config_parser import ConfigParser
from slips_files.common.slips_utils import utils
from slips_files.common.startup_report import format_started_line
from slips_files.core.helpers.notify import Notify
from slips_files.core.helpers.whitelist.whitelist import Whitelist
from slips_files.core.helpers.whitelist.blocking_whitelist import (
    BlockingWhitelist,
)
from slips_files.core.structures.alerts import Alert
from slips_files.core.structures.evidence import (
    Evidence,
    EvidenceType,
    ThreatLevel,
    TimeWindow,
    dict_to_evidence,
)
from slips_files.core.structures.risk_weights import (
    RiskWeight,
    increase_risk_weight,
)
from slips_files.core.text_formatters.evidence_formatter import (
    EvidenceFormatter,
)

IS_IN_A_DOCKER_CONTAINER = os.environ.get("IS_IN_A_DOCKER_CONTAINER", False)


class EvidenceHandlerWorker(IModule):
    name = "evidence_handler_worker"

    def init(
        self,
        name: str,
        evidence_queue: Queue,
        evidence_logger_q: Queue,
        notify: Notify,
        total_processes_to_start: int = 1,
    ):
        self.name = name
        self.total_processes_to_start = total_processes_to_start
        self.evidence_queue = evidence_queue
        self.evidence_logger_q = evidence_logger_q
        self.whitelist = Whitelist(self.logger, self.db, self.bloom_filters)
        self.idmefv2 = IDMEFv2(self.logger, self.db)
        self.read_configuration()
        self.notify = notify
        self.is_running_non_stop = self.db.is_running_non_stop()
        self.detection_threshold_in_this_width = (
            self._get_detection_threshold()
        )
        self.blocking_modules_supported = self.is_blocking_modules_supported()
        self.our_ips: List[str] = utils.get_own_ips(
            ret="List", include_public=False
        )
        self.formatter = EvidenceFormatter(self.db, self.args)
        self.slips_start_time: str = self.db.get_slips_start_time()
        self.first_flow_pcap_time = None

    def subscribe_to_channels(self):
        self.channels = {}

    def read_configuration(self) -> None:
        conf = ConfigParser()
        self.blocking_whitelist = BlockingWhitelist(self)
        self.width: float = conf.get_tw_width_in_seconds()
        self.detection_threshold = conf.evidence_detection_threshold()
        self.risk_accumulated_threat_level_threshold = (
            conf.risk_accumulated_threat_level()
        )
        self.print(
            f"Detection Threshold: {self.detection_threshold} "
            f"attacks per minute "
            f"({self.detection_threshold * int(self.width) / 60} "
            f"in the current time window width)",
            2,
            0,
        )
        self.use_p2p: bool = conf.use_local_p2p() or conf.use_global_p2p()
        self.exporting_modules_enabled: bool = (
            conf.export_to() or conf.send_to_warden()
        )
        self.generate_performance_plots = (
            conf.generate_performance_plots() is True
        )
        # if IS_IN_A_DOCKER_CONTAINER:
        #     self.popup_alerts = False

    def _get_detection_threshold(self) -> float:
        if self.is_running_non_stop:
            # if the RATL reached this value, slips sets an alert
            return self.risk_accumulated_threat_level_threshold
        else:
            # a fixed threshold for when slips is analyzing files/pcaps
            return self.detection_threshold * self.width / 60

    def handle_unable_to_log(self, failed_log, error=None):
        self.print(f"Error logging evidence/alert: {error}. {failed_log}.")

    def add_alert_to_json_log_file(self, alert: Alert):
        idmef_alert: dict = self.idmefv2.convert_to_idmef_alert(alert)
        if not idmef_alert:
            self.handle_unable_to_log(alert, "Can't convert to IDMEF alert")
            return

        self.evidence_logger_q.put(
            {
                "to_log": idmef_alert,
                "where": "alerts.json",
            }
        )

    def add_evidence_to_json_log_file(
        self,
        evidence: Evidence,
        accumulated_threat_level: float = 0,
        risk_accumulated_threat_level: float = 0,
    ):
        idmef_evidence: dict = self.idmefv2.convert_to_idmef_event(evidence)
        if not idmef_evidence:
            self.handle_unable_to_log(
                evidence, "Can't convert to IDMEF evidence"
            )
            return

        try:
            note = (
                json.loads(idmef_evidence["Note"])
                if idmef_evidence.get("Note")
                else {}
            )
            note.update(
                {
                    "evidence_type": str(evidence.evidence_type),
                    "uids": evidence.uid,
                    "accumulated_threat_level": accumulated_threat_level,
                    "risk_accumulated_threat_level": risk_accumulated_threat_level,
                    "threat_level": str(evidence.threat_level),
                    "confidence": utils.evidence_confidence_to_string(
                        evidence.confidence
                    ),
                    "timewindow": evidence.timewindow.number,
                    "immune_type": evidence.immune_type,
                    "source_module": evidence.source_module,
                }
            )
            idmef_evidence.update({"Note": json.dumps(note)})
            self.add_latency_to_csv(idmef_evidence)
            self.evidence_logger_q.put(
                {
                    "to_log": idmef_evidence,
                    "where": "alerts.json",
                }
            )
        except KeyboardInterrupt:
            return True
        except Exception as error:
            self.handle_unable_to_log(evidence, error)

    def add_latency_to_csv(self, idmef_evidence: dict):
        if not self.generate_performance_plots:
            return

        start_time = idmef_evidence.get("StartTime")
        create_time = idmef_evidence.get("CreateTime")
        evidence_id = idmef_evidence.get("ID")
        if not (start_time and create_time and evidence_id):
            return

        if self.first_flow_pcap_time is None:
            self.first_flow_pcap_time = float(self.db.get_first_flow_time())

        try:
            start_unix = utils.convert_ts_format(start_time, "unixtimestamp")
            create_unix = utils.convert_ts_format(create_time, "unixtimestamp")

            if self.is_running_non_stop:
                latency = float(create_unix) - float(start_unix)
            else:
                wall_elapsed = float(create_unix) - float(
                    self.slips_start_time
                )
                pcap_elapsed = float(start_unix) - float(
                    self.first_flow_pcap_time
                )
                latency = wall_elapsed - pcap_elapsed
                if latency < 0:
                    latency = 0

            latency = round(latency)
        except Exception:
            return

        self.evidence_logger_q.put(
            {
                "to_log": {
                    "ts": create_unix,
                    "evidence_id": evidence_id,
                    "latency": latency,
                },
                "where": "latency.csv",
            }
        )

    def add_to_log_file(self, data: str):
        self.evidence_logger_q.put({"to_log": data, "where": "alerts.log"})

    def log_alert(self, alert: Alert, blocked=False):
        """logs the given alert to alerts.log and alerts.json only.
        doesnt log it to cli"""
        now = utils.get_human_readable_datetime()

        alert_description = (
            f"{alert.last_flow_datetime}: Src IP {alert.profile.ip:26}. "
        )
        if blocked:
            alert_description += "Is blocked "
        else:
            alert_description += "Generated an alert "

        current_risk_weight = alert.risk_level.name.lower()

        alert_description += (
            f"given enough evidence on timewindow "
            f"{alert.timewindow.number}. (real time: {now})"
        )
        if self.is_running_non_stop:
            alert_description += f" (risk weight: {current_risk_weight})"

        self.add_to_log_file(alert_description)
        self.add_alert_to_json_log_file(alert)

    def get_evidence_that_were_part_of_a_past_alert(
        self, profileid: str, twid: str
    ) -> List[str]:
        past_alerts: dict = self.db.get_profileid_twid_alerts(profileid, twid)

        past_evidence_ids = []
        if past_alerts:
            for evidence_id_list in list(past_alerts.values()):
                evidence_id_list: List[str] = json.loads(evidence_id_list)
                past_evidence_ids += evidence_id_list

        return past_evidence_ids

    def is_evidence_done_by_others(self, evidence: Evidence) -> bool:
        return evidence.attacker.direction != "SRC"

    def get_evidence_for_tw(
        self, profileid: str, twid: str
    ) -> Optional[Dict[str, Evidence]]:
        tw_evidence: Dict[str, str] = self.db.get_unalerted_processed_evidence(
            profileid, twid
        )
        if not tw_evidence:
            return None

        filtered_evidence = {}

        for evidence_id, raw_evidence in tw_evidence.items():
            evidence = dict_to_evidence(json.loads(raw_evidence))

            if self.is_filtered_evidence(evidence, []):
                continue

            if self.db.is_whitelisted_evidence(evidence_id):
                continue

            filtered_evidence[evidence.id] = evidence

        return filtered_evidence

    def is_slips_p2p_evidence(self, evidence: Evidence) -> bool:
        """Check whether every triggering flow is Slips's own P2P traffic.

        Parameters:
            evidence: Evidence whose flow identifiers should be checked.

        Returns:
            True only when every referenced flow matches a known P2P
            connection.
        """
        if not evidence.uid:
            return False
        return utils.all_uids_p2p_related(evidence.uid, self.db)

    def is_filtered_evidence(
        self, evidence: Evidence, past_evidence_ids: List[str]
    ):
        if evidence.id in past_evidence_ids:
            return True

        if self.is_slips_p2p_evidence(evidence):
            return True

        if self.is_evidence_done_by_others(evidence):
            return True

        return False

    def get_threat_level(self, evidence: Evidence) -> float:
        evidence_threat_level = (
            evidence.threat_level.value * evidence.confidence
        )
        self.print(f"\t\tWeighted Threat Level: {evidence_threat_level}", 3, 0)
        return evidence_threat_level

    def send_to_exporting_module(self, tw_evidence: Dict[str, Evidence]):
        if not self.exporting_modules_enabled:
            return

        for evidence in tw_evidence.values():
            evidence_dict: dict = utils.to_dict(evidence)
            self.print(
                f"[EvidenceHandler] Exporting evidence {evidence_dict.get('id')} "
                f"type={evidence_dict.get('evidence_type')} via export_evidence.",
                2,
                0,
            )
            self.db.publish("export_evidence", json.dumps(evidence_dict))

    def give_evidence_to_exporting_modules(self, evidence: Evidence):
        if not self.exporting_modules_enabled:
            return

        evidence_dict: dict = utils.to_dict(evidence)
        self.print(
            f"[EvidenceHandler] Export streaming {evidence_dict.get('id')} "
            f"type={evidence_dict.get('evidence_type')} via export_evidence.",
            2,
            0,
        )
        self.db.publish("export_evidence", json.dumps(evidence_dict))

    def is_blocking_modules_supported(self) -> bool:
        custom_flows = "-im" in sys.argv or "--input-module" in sys.argv
        blocking_module_enabled = "-p" in sys.argv or "--blocking" in sys.argv
        return (
            self.is_running_non_stop or custom_flows
        ) and blocking_module_enabled

    def escalate_risk_level(self, alert: Alert):
        """
        If the last alert in this timewindow was low, then this one should
        be medium, and the next one should be high.
        This is a design decision so that slips is able to move between
        risk levels in 1 timewindow.
        within 1 timewindow, Slips never decreses risk levels, it can only
        go up.
        """
        next_level: RiskWeight = increase_risk_weight(alert.risk_level)
        risk_weight_of_last_alert: RiskWeight = (
            self.db.get_risk_weight_of_last_alert(alert.timewindow)
        )

        if not risk_weight_of_last_alert:
            # dont escalate the risk weight, this alert is the first one in
            # this tw, it should be low.
            pass
        elif risk_weight_of_last_alert == alert.risk_level:
            alert.risk_level = next_level

        # whether this aler is low/med, slips should now be in the next
        # risk level.
        self.db.update_max_seen_risk_weight(str(alert.profile), next_level)
        self.db.set_risk_weight_of_last_alert(
            alert.risk_level, alert.timewindow
        )
        return alert

    def handle_new_alert(
        self,
        alert: Alert,
        evidence_causing_the_alert,
    ):
        # if last alert was low, or medium, escalate the risk level by 1
        # level.
        alert = self.escalate_risk_level(alert)

        self.db.set_alert(alert, evidence_causing_the_alert)
        is_blocked: bool = self.decide_blocking(
            alert.profile.ip, alert.timewindow
        )
        profile_already_blocked: bool = self.db.is_blocked_profile_and_tw(
            str(alert.profile), str(alert.timewindow)
        )
        if (
            profile_already_blocked
            and not self.blocking_whitelist.is_whitelisted_from_blocking(
                alert.profile.ip
            )
        ):
            return

        self.send_to_exporting_module(evidence_causing_the_alert)
        alert_to_print: str = self.formatter.format_evidence_for_printing(
            alert, evidence_causing_the_alert
        )
        self.print(f"{alert_to_print}", 1, 0)

        if self.notify and self.notify.enabled:
            self.show_popup(alert)

        if is_blocked:
            self.db.mark_profile_and_timewindow_as_blocked(
                str(alert.profile), str(alert.timewindow)
            )

        self.log_alert(alert, blocked=is_blocked)

    def decide_blocking(
        self,
        ip_to_block: str,
        timewindow: TimeWindow,
    ) -> bool:
        if not self.blocking_modules_supported:
            return False

        if (
            ip_to_block in self.our_ips
            or self.blocking_whitelist.is_whitelisted_from_blocking(
                ip_to_block
            )
        ):
            return False

        blocking_data = {
            "ip": ip_to_block,
            "block": True,
            "tw": timewindow.number,
            "interface": utils.get_interface_of_ip(
                ip_to_block, self.db, self.args
            ),
        }
        self.db.publish("new_blocking", json.dumps(blocking_data))
        return True

    def update_accumulated_threat_level(self, evidence: Evidence) -> float:
        evidence_threat_level = self.get_threat_level(evidence)
        return self.db.update_accumulated_threat_level(
            str(evidence.profile),
            str(evidence.timewindow),
            evidence_threat_level,
        )

    def show_popup(self, alert: Alert) -> None:
        alert_description = self.formatter.get_notification_alert(
            alert, self.detection_threshold_in_this_width
        )
        self.notify.show_popup(alert_description)

    @staticmethod
    def _is_info_or_p2p_report(evidence: Evidence) -> bool:
        """
        True for the evidence that should not add to the accumulated threat
        level or cause an alert: the ones with info threat level and the
        reports received from other peers.
        """
        return (
            evidence.threat_level == ThreatLevel.INFO
            or evidence.evidence_type == EvidenceType.P2P_REPORT
        )

    def get_accumulated_threat_level(
        self, profileid, twid, evidence: Evidence
    ) -> float:
        # a report from a peer is stored as evidence so the user can see
        # it, but it never adds to the threat level. only the
        # MALICIOUS_IP_FROM_P2P_NETWORK evidence that the p2p module sets
        # for the same ip can cause alerts.
        if self._is_info_or_p2p_report(evidence):
            return self.db.get_accumulated_threat_level(profileid, twid)

        if self.db.is_evidence_in_past_alert(
            profileid, twid, evidence.id
        ) is not True and not self.is_filtered_evidence(evidence, []):
            return self.update_accumulated_threat_level(evidence)

        return self.db.get_accumulated_threat_level(profileid, twid)

    def get_msg_from_queue(self, q: Queue):
        try:
            return q.get(timeout=1)
        except queue.Empty:
            return None
        except Exception:
            return None

    def is_stop_msg(self, msg) -> bool:
        return msg == "stop"

    def pre_main(self):
        worker_id = int(self.name.split("_")[-1])
        started_count = self.db.increment_modules_started_count()
        line = format_started_line(
            f"evidence_worker_{worker_id + 1}",
            started_count,
            self.total_processes_to_start,
            os.getpid(),
            "Processes evidence in parallel with other evidence workers",
            category="worker",
        )
        self.print(
            line,
            1,
            0,
            suppress_sender=True,
            is_final_startup_announcement=(
                started_count >= self.total_processes_to_start
            ),
        )

    def should_stop(self) -> bool:
        return False

    def shutdown_gracefully(self):
        """
        Flush produced log records before releasing queue handles.
        """
        try:
            self.evidence_queue.cancel_join_thread()
            self.evidence_queue.close()
        except (AttributeError, OSError, ValueError):
            pass
        try:
            self.evidence_logger_q.close()
            self.evidence_logger_q.join_thread()
        except (AttributeError, OSError, ValueError):
            pass

    def handle_evidence_added_message(self, msg: dict):
        evidence = json.loads(msg["data"])
        try:
            evidence = dict_to_evidence(evidence)
        except Exception as error:
            self.print(f"Problem converting {evidence} to dict: {error}", 0, 1)
            return

        profileid = str(evidence.profile)
        twid = str(evidence.timewindow)
        # Do not trust publishers to enforce this setting. A delayed process
        # from a replaced run can still publish briefly while shutting down.
        if evidence.evidence_type in self.conf.disabled_detections():
            self.db.delete_evidence(profileid, twid, evidence.id)
            return

        self._handle_evidence_added(evidence, profileid, twid)

    def _handle_evidence_added(
        self,
        evidence: Evidence,
        profileid: str,
        twid: str,
    ) -> None:
        """
        Process, log, score, and possibly alert on one piece of evidence.

        Parameters:
            evidence: Evidence to score and potentially turn into an alert.
            profileid: Canonical profile identifier for the evidence.
            twid: Canonical time-window identifier for the evidence.
        """
        timestamp = evidence.timestamp

        self.db.mark_evidence_as_processed(evidence.id, profileid, twid)

        if self.whitelist.is_whitelisted_evidence(evidence):
            self.db.cache_whitelisted_evidence_id(evidence.id)
            self.db.delete_evidence(profileid, twid, evidence.id)
            self.print(f"{self.whitelist.get_bloom_filters_stats()}", 2, 0)
            return

        if self.is_running_non_stop:
            timestamp = utils.convert_to_local_timezone(timestamp)
        flow_datetime = utils.convert_ts_format(timestamp, "iso")

        evidence = self.formatter.add_threat_level_to_evidence_description(
            evidence
        )
        evidence_to_log = self.formatter.get_evidence_to_log(
            evidence,
            flow_datetime,
        )
        self.add_to_log_file(evidence_to_log)

        accumulated_threat_level, risk_accumulated_threat_level = (
            self._score_evidence_and_maybe_alert(evidence, profileid, twid)
        )

        self.add_evidence_to_json_log_file(
            evidence,
            accumulated_threat_level,
            risk_accumulated_threat_level,
        )
        self.give_evidence_to_exporting_modules(evidence)

        if self.use_p2p:
            self.db.publish(
                "report_to_peers", json.dumps(utils.to_dict(evidence))
            )

    def _score_evidence_and_maybe_alert(
        self,
        evidence: Evidence,
        profileid: str,
        twid: str,
    ) -> Tuple[float, float]:
        """
        Score evidence and raise an alert if it crosses the threshold.
        Parameters:
            evidence: Evidence to score and potentially turn into an
                alert. Mutated in place with its resolved risk_level.
            profileid: Canonical profile identifier for the evidence.
            twid: Canonical time-window identifier for the evidence.

        Returns:
            The accumulated threat level and the risk-weighted
            accumulated threat level computed for this evidence.
        """
        (
            accumulated_threat_level,
            risk_accumulated_threat_level,
            current_risk_weight,
        ) = self._score_evidence(evidence, profileid, twid)

        self._generate_alert_if_threshold_crossed(
            evidence,
            profileid,
            twid,
            accumulated_threat_level,
            risk_accumulated_threat_level,
            current_risk_weight,
        )
        # Persist the captured values, even if alert generation reset Redis.
        try:
            self.db.set_evidence_score(
                evidence.id,
                accumulated_threat_level,
                risk_accumulated_threat_level,
            )
        except (sqlite3.Error, OSError) as error:
            self.print(
                f"Unable to persist evidence score {evidence.id}: {error}",
                0,
                1,
            )
        return accumulated_threat_level, risk_accumulated_threat_level

    def _score_evidence(
        self,
        evidence: Evidence,
        profileid: str,
        twid: str,
    ) -> Tuple[float, float, RiskWeight]:
        """
        Update and read the profile/tw's accumulated threat level.

        Parameters:
            evidence: Evidence to score. Mutated in place with its
                resolved risk_level.
            profileid: Canonical profile identifier for the evidence.
            twid: Canonical time-window identifier for the evidence.

        Returns:
            The accumulated threat level, the risk-weighted accumulated
            threat level, and the risk weight used to compute it.
        """
        accumulated_threat_level = self.get_accumulated_threat_level(
            profileid, twid, evidence
        )
        current_risk_weight: RiskWeight = self.db.get_max_seen_risk_weight()[
            "risk_weight"
        ]
        evidence.risk_level = current_risk_weight
        # this is profile-specific RATL = ATL * RW
        risk_accumulated_threat_level = (
            accumulated_threat_level * current_risk_weight.weight
        )
        return (
            accumulated_threat_level,
            risk_accumulated_threat_level,
            current_risk_weight,
        )

    def _generate_alert_if_threshold_crossed(
        self,
        evidence: Evidence,
        profileid: str,
        twid: str,
        accumulated_threat_level: float,
        risk_accumulated_threat_level: float,
        current_risk_weight: RiskWeight,
    ) -> None:
        """
        Build and persist an alert once the detection threshold is
        crossed.

        Parameters:
            evidence: The evidence that triggered this check.
            profileid: Canonical profile identifier for the evidence.
            twid: Canonical time-window identifier for the evidence.
            accumulated_threat_level: The profile/tw's accumulated
                threat level.
            risk_accumulated_threat_level: Risk-weighted accumulated
                threat level.
            current_risk_weight: Risk weight used to compute the RATL.
        """
        # Informational evidence has no threat contribution and therefore
        # cannot be the event that triggers an alert. It remains processed and
        # may still be correlated with a later, score-contributing alert.
        # same for the reports received from peers.
        if self._is_info_or_p2p_report(evidence):
            return

        if self.is_running_non_stop:
            # here we use the RATL to dynamically change the risk weight of
            # slips
            score = risk_accumulated_threat_level
        else:
            score = accumulated_threat_level

        if score < self.detection_threshold_in_this_width:
            return

        if not self.db.try_claim_alert_generation(profileid, twid):
            # another worker already won the claim for this profile/tw
            # and is generating the alert; nothing left to do here.
            return

        try:
            tw_evidence = self.get_evidence_for_tw(profileid, twid)
            if not tw_evidence:
                return

            tw_start, tw_end = self.db.get_tw_limits(
                profileid,
                twid,
                evidence.timestamp,
            )
            evidence.timewindow.start_time = tw_start
            evidence.timewindow.end_time = tw_end

            alert = Alert(
                profile=evidence.profile,
                timewindow=evidence.timewindow,
                last_evidence=evidence,
                accumulated_threat_level=accumulated_threat_level,
                accumulated_ratl=risk_accumulated_threat_level,
                correl_id=list(tw_evidence.keys()),
                risk_level=current_risk_weight,
            )
            self.handle_new_alert(alert, tw_evidence)
        finally:
            # set_alert() (called from handle_new_alert) resets the
            # profile/tw's accumulated threat level to 0, so evidence
            # can legitimately earn a new alert soon after; release the
            # claim now instead of leaving the next one waiting out
            # the TTL.
            self.db.release_alert_claim(profileid, twid)

    def handle_new_blame_message(self, msg: dict):
        data = msg["data"]
        try:
            data = json.loads(data)
        except json.decoder.JSONDecodeError:
            self.print("Error in the report received from p2p_trust module")
            return

        key = data["key"]
        evaluation = data["evaluation"]
        self.db.store_blame_report(key, evaluation)

        blocking_data = {
            "ip": key,
            "block": True,
            "to": True,
            "from": True,
            "interface": utils.get_interface_of_ip(key, self.db, self.args),
        }
        self.db.publish("new_blocking", json.dumps(blocking_data))

    def main(self):
        """runs in a loop defined in IModule"""
        task = self.get_msg_from_queue(self.evidence_queue)
        if not task:
            return

        if self.is_stop_msg(task):
            self.print("Received stop signal. Stopping.")
            return 1

        channel = task["channel"]
        msg = task["message"]

        if channel == "evidence_added":
            self.handle_evidence_added_message(msg)
        elif channel == "new_blame":
            self.handle_new_blame_message(msg)
