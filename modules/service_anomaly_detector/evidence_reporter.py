"""Writes the descriptions of service anomalies and sets their evidence."""

from datetime import datetime, timezone
from typing import Any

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

from .service_connection_reader import ServiceConnection

# a statistical guess alone is never given more than this, all the evidence
# of one connection together
MAX_CONFIDENCE = 0.65
EVIDENCE_TYPE_OF_REASON = {
    "new_service": EvidenceType.ANOMALOUS_FLOW_NEW_SERVICE,
    "new_client": EvidenceType.ANOMALOUS_FLOW_UNKNOWN_CLIENT,
    "unusual_time": EvidenceType.ANOMALOUS_FLOW_UNUSUAL_HOUR,
    "unusual_duration": EvidenceType.ANOMALOUS_FLOW_UNUSUAL_LENGTH,
}


class ServiceEvidenceReporter:
    """
    Writes the evidence of an unusual connection: the client, the server and
    port, whether it was answered, and the reason (new service, unknown
    client, unusual hour, unusual length) with its numbers.

    Why we need it:
        - the trackers only return reasons with numbers, someone has to write
          the description, pick the confidence and give it to the db.
        - each detection has its own evidence type, so a connection with many
          reasons gets 1 evidence per reason.

    How we use it:
        - the module calls set_service_anomaly_evidence() when a connection has
          at least one reason.
        - the threat level is always low. the evidence of one connection
          share its confidence, which never goes above MAX_CONFIDENCE because
          it is only a statistical guess.
    """

    def __init__(self, db: Any) -> None:
        """
        Parameters:
            db: the slips database.
        """
        self.db = db

    def set_service_anomaly_evidence(
        self,
        connection: ServiceConnection,
        timewindow_number: int,
        reasons: list[dict],
    ) -> None:
        """
        Parameters:
            connection: the unusual connection.
            timewindow_number: the time window of the flow.
            reasons: why it is unusual.
        """
        # split, so more evidence types don't add up to a higher score
        confidence = self._calc_confidence(connection, reasons) / len(reasons)
        for reason in reasons:
            self._set_reason_evidence(
                connection, timewindow_number, reason, confidence
            )

    def _set_reason_evidence(
        self,
        connection: ServiceConnection,
        timewindow_number: int,
        reason: dict,
        confidence: float,
    ) -> None:
        """
        Parameters:
            connection: the unusual connection.
            timewindow_number: the time window of the flow.
            reason: one reason why it is unusual.
            confidence: this evidence's share of the connection's confidence.
        """
        self.db.set_evidence(
            Evidence(
                evidence_type=EVIDENCE_TYPE_OF_REASON[reason["kind"]],
                description=self._build_description(connection, reason),
                attacker=Attacker(
                    Direction.SRC, IoCType.IP, connection.client_ip
                ),
                victim=Victim(Direction.DST, IoCType.IP, connection.server_ip),
                threat_level=ThreatLevel.LOW,
                profile=ProfileID(connection.client_ip),
                timewindow=TimeWindow(timewindow_number),
                uid=[connection.uid],
                timestamp=datetime.fromtimestamp(
                    connection.start_time, timezone.utc
                ).strftime(utils.alerts_format),
                proto=Proto(connection.proto),
                src_port=connection.client_port,
                dst_port=connection.server_port,
                interface=connection.interface,
                method=Method.STATISTICAL,
                confidence=confidence,
            )
        )

    @staticmethod
    def _calc_confidence(
        connection: ServiceConnection, reasons: list[dict]
    ) -> float:
        """
        Parameters:
            connection: the unusual connection.
            reasons: why it is unusual.

        Returns:
            the confidence of the whole connection, higher for more reasons
            and for accepted connections.
        """
        confidence = 0.25 + 0.1 * len(reasons) + 0.1 * connection.is_accepted
        return min(MAX_CONFIDENCE, confidence)

    def _build_description(
        self, connection: ServiceConnection, reason: dict
    ) -> str:
        """
        Parameters:
            connection: the unusual connection.
            reason: one reason why it is unusual.

        Returns:
            the evidence description.
        """
        outcome = (
            "answered connection"
            if connection.is_accepted
            else "connection attempt"
        )
        return (
            f"Service anomaly: {connection.client_ip} → "
            f"{connection.server_ip}:{connection.server_port}/"
            f"{connection.proto}; {outcome}; {self._describe_reason(reason)}"
        )

    def _describe_reason(self, reason: dict) -> str:
        """
        Parameters:
            reason: one reason, with its numbers.

        Returns:
            the reason as a short sentence.
        """
        describers = {
            "new_service": self._describe_new_service,
            "new_client": self._describe_new_client,
            "unusual_time": self._describe_unusual_hour,
            "unusual_duration": self._describe_unusual_duration,
        }
        return describers[reason["kind"]](reason)

    @staticmethod
    def _describe_new_service(reason: dict) -> str:
        """
        Parameters:
            reason: a new_service reason.

        Returns:
            the sentence for it.
        """
        return (
            "new service: this port did not answer during the first "
            f"{reason['training_hours']:g} hours this computer was watched "
            f"(known services: {reason['known_services']})"
        )

    @staticmethod
    def _describe_new_client(reason: dict) -> str:
        """
        Parameters:
            reason: a new_client reason.

        Returns:
            the sentence for it.
        """
        return (
            "new client: not one of the clients learned for this service "
            f"(known clients: {reason['known_clients']})"
        )

    @staticmethod
    def _describe_unusual_hour(reason: dict) -> str:
        """
        Parameters:
            reason: an unusual_time reason.

        Returns:
            the sentence for it.
        """
        return (
            f"unusual start time {reason['local_time']}, compared with the "
            f"{reason['compared_with']}'s hours on "
            f"{reason['observed_days']} similar days"
        )

    @staticmethod
    def _describe_unusual_duration(reason: dict) -> str:
        """
        Parameters:
            reason: an unusual_duration reason.

        Returns:
            the sentence for it.
        """
        return (
            f"unusually {reason['direction']} connection: "
            f"{reason['seconds']:.3f}s; usual range "
            f"{reason['usual_low_seconds']:.3f}–"
            f"{reason['usual_high_seconds']:.3f}s, learned from "
            f"{reason['samples']} connections of the "
            f"{reason['compared_with']}"
        )
