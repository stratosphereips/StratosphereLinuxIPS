"""Writes the description of a service anomaly and sets its evidence."""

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

# a statistical guess alone is never given more than this
MAX_CONFIDENCE = 0.65


class ServiceEvidenceReporter:
    """
    Writes the evidence of an unusual connection: the client, the server and
    port, whether it was answered, and each reason (new service, new client,
    unusual hour, unusual length) with its numbers.

    Why we need it:
        - the trackers only return reasons with numbers, someone has to write
          the description, pick the confidence and give it to the db.
        - one connection with many reasons gets 1 evidence, not 1 per reason.

    How we use it:
        - the module calls set_service_anomaly_evidence() when a connection has
          at least one reason.
        - it is always an Anomalous Flow evidence with a low threat level, and
          the confidence never goes above MAX_CONFIDENCE because it is only a
          statistical guess.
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
        self.db.set_evidence(
            Evidence(
                evidence_type=EvidenceType.ANOMALOUS_FLOW,
                description=self._build_description(connection, reasons),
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
                confidence=self._calc_confidence(connection, reasons),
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
            higher for more reasons and for accepted connections.
        """
        confidence = 0.25 + 0.1 * len(reasons) + 0.1 * connection.is_accepted
        return min(MAX_CONFIDENCE, confidence)

    def _build_description(
        self, connection: ServiceConnection, reasons: list[dict]
    ) -> str:
        """
        Parameters:
            connection: the unusual connection.
            reasons: why it is unusual.

        Returns:
            the evidence description.
        """
        outcome = (
            "answered connection"
            if connection.is_accepted
            else "connection attempt"
        )
        details = "; ".join(
            self._describe_reason(reason) for reason in reasons
        )
        return (
            f"Service anomaly: {connection.client_ip} → "
            f"{connection.server_ip}:{connection.server_port}/"
            f"{connection.proto}; {outcome}; {details}"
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
