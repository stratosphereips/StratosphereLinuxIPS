"""Turns suspicious behaviors into findings without repeating them."""

import math
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

from .detection_settings_reader import SMBDetectionSettings
from .smb_history_keeper import ClientAction, delete_old_entries

# supporting uids added to one evidence besides the triggering flow
MAX_SUPPORTING_UIDS = 18


@dataclass
class SMBFinding:
    """
    One suspicious behavior, with all that is needed to set its evidence.

    Usage:
    - SMBBehaviorFinder.check_flow() returns them and the SMBAnalyzer
      module turns each one into an evidence.

    Why it is needed:
    - It keeps the detection logic away from the database and the evidence
      format.
    """

    evidence_type_name: str
    # the flow that made us report this
    flow: dict[str, Any]
    description: str
    uids: list[str]
    details: dict[str, Any]


class SMBFindingReporter:
    """
    Decides if a behavior should be reported and builds its finding.

    Usage:
    - Every checker of the smb_analyzer calls add_finding().

    Why it is needed:
    - Without a pause between reports, one busy client would raise the same
      evidence for every flow.
    """

    def __init__(self, settings: SMBDetectionSettings) -> None:
        """
        Parameters:
            settings: the smb_analyzer options.
        """
        self.settings = settings
        # {(network id, client, evidence, server): (time, confidence)}
        self.last_report_per_evidence: OrderedDict = OrderedDict()

    def delete_expired_reports(self, oldest_useful_time: float) -> None:
        """
        Parameters:
            oldest_useful_time: reports older than this are forgotten.
        """
        delete_old_entries(self.last_report_per_evidence, oldest_useful_time)

    def add_finding(
        self,
        findings: list[SMBFinding],
        network_id: str,
        evidence_type_name: str,
        flow: dict[str, Any],
        description: str,
        supporting_actions: list[ClientAction] | None = None,
        server_ip: str = "",
        **details: Any,
    ) -> bool:
        """
        Adds a finding unless the evidence is turned off, or it was reported
        recently and nothing got worse.

        Parameters:
            findings: list to add to.
            network_id: the network the flow was seen on.
            evidence_type_name: name of the SMB evidence.
            flow: the flow that triggered it.
            description: text of the evidence.
            supporting_actions: what else supports this finding.
            server_ip: set it to repeat the evidence per server, not only
                per client.
            details: counts and other facts stored with the evidence.

        Return:
            True if the finding was added.
        """
        _, default_confidence = self.settings.get_threat_level_and_confidence(
            evidence_type_name
        )
        timestamp = float(flow["starttime"])
        report_key = (network_id, flow["saddr"], evidence_type_name, server_ip)
        last_report_time, last_confidence = self.last_report_per_evidence.get(
            report_key, (-math.inf, 0)
        )
        confidence = details.get("scan_confidence", default_confidence)
        if (
            timestamp
            < last_report_time
            + self.settings.seconds_before_repeating_evidence
            and confidence <= last_confidence
            and not details.get("continuation")
            and not details.get("confirmation")
        ):
            return False
        self._remember_report(report_key, timestamp, confidence)
        findings.append(
            SMBFinding(
                evidence_type_name,
                flow.copy(),
                description,
                self._collect_evidence_uids(flow, supporting_actions or []),
                {
                    "window_seconds": self.settings.counting_window_seconds,
                    "connection_uid": flow["uid"],
                    **details,
                },
            )
        )
        return True

    def _remember_report(
        self, report_key: tuple, timestamp: float, confidence: float
    ) -> None:
        """
        Saves when an evidence was reported, so it isn't repeated too soon.

        Parameters:
            report_key: (network id, client, evidence, server).
            timestamp: capture time of the report.
            confidence: confidence that was reported.
        """
        self.last_report_per_evidence[report_key] = (timestamp, confidence)
        self.last_report_per_evidence.move_to_end(report_key)
        while (
            len(self.last_report_per_evidence)
            > self.settings.max_reported_evidence_kept_in_memory
        ):
            self.last_report_per_evidence.popitem(last=False)

    @staticmethod
    def _collect_evidence_uids(
        flow: dict[str, Any], supporting_actions: list[ClientAction]
    ) -> list[str]:
        """
        Parameters:
            flow: the flow that triggered the finding.
            supporting_actions: what else supports it.

        Return:
            the uids to attach to the evidence, without repeats.
        """
        uids = [str(flow.get("record_id") or flow["uid"]), str(flow["uid"])]
        uids.extend(
            client_action.uid
            for client_action in supporting_actions[-MAX_SUPPORTING_UIDS:]
        )
        return list(dict.fromkeys(uids))
