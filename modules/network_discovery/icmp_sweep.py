"""
Sets an evidence for the ICMP scans zeek reports in notice.log, without
repeating the evidence each time zeek repeats its notice.
"""

import math
from collections import OrderedDict
from typing import Any, NamedTuple

from slips_files.common.scan_progress import get_scan_confidence
from slips_files.core.structures.evidence import (
    Evidence,
    ProfileID,
    TimeWindow,
    Attacker,
    ThreatLevel,
    EvidenceType,
    IoCType,
    Direction,
)

from .scan_settings import ScanSettings

# the part of the zeek notice name that tells each ICMP scan apart
EVIDENCE_TYPE_OF_NOTICE = {
    "TimestampScan": EvidenceType.ICMP_TIMESTAMP_SCAN,
    "ICMPAddressScan": EvidenceType.ICMP_ADDRESS_SCAN,
    "AddressMaskScan": EvidenceType.ICMP_ADDRESS_MASK_SCAN,
}


class ReportedSweep(NamedTuple):
    """The last ICMP scan notice of a source that an evidence was set for."""

    last_seen: float
    confidence: float
    hosts_scanned: int


class ICMPSweep:
    """
    Reads the ICMP scan notices of zeek, and sets an ICMP scan evidence
    when a scan is new, got more certain, or grew to the next round number
    of hosts.
    """

    def __init__(self, db: Any, settings: ScanSettings | None = None) -> None:
        """
        Parameters:
            db: the slips database manager.
            settings: the network_discovery settings. the defaults are
                used if not given.
        """
        self.db = db
        self.settings = settings or ScanSettings()
        self.settings.validate()
        self.pingscan_minimum_scanned_ips = 5
        # (interface, source IP, evidence type) -> the last reported notice
        self.reported_sweeps: OrderedDict[tuple, ReportedSweep] = OrderedDict()

    def check(self, twid: str, flow: object) -> None:
        """
        Sets an evidence for the ICMP scans zeek reports in notice.log.

        zeek repeats its notice while the scan grows, so an evidence is
        only set when the scan got more certain, or reached the next round
        number of hosts (10, 100, 1000, ...).

        Parameters:
            twid: the timewindow the evidence is set in.
            flow: the zeek notice, its msg has the number of scanned hosts.
        """
        evidence_type = self._get_evidence_type(flow.note)
        if evidence_type is None:
            # unsupported notice type
            return

        notice = self._read_icmp_sweep_notice(flow)
        if notice is None:
            return
        hosts_scanned, ts = notice
        # get the confidence from 0 to 1 based on the number of hosts scanned
        confidence = get_scan_confidence(
            0.65, hosts_scanned, self.pingscan_minimum_scanned_ips
        )
        sweep = (
            getattr(flow, "interface", "default"),
            flow.saddr,
            evidence_type,
        )
        if not self._record_icmp_sweep(sweep, ts, confidence, hosts_scanned):
            return
        self.set_evidence_icmp_sweep(twid, flow, evidence_type, confidence)

    @staticmethod
    def _get_evidence_type(note: str) -> EvidenceType | None:
        """
        Returns the evidence type of a zeek notice name, None if the
        notice isn't one of the supported ICMP scans.
        """
        for notice_name, evidence_type in EVIDENCE_TYPE_OF_NOTICE.items():
            if notice_name in note:
                return evidence_type
        return None

    def _read_icmp_sweep_notice(
        self, flow: object
    ) -> tuple[int, float] | None:
        """
        Reads the number of scanned hosts and the time of an ICMP scan
        notice.

        Returns:
            None if the notice can't be read or has fewer hosts than
            pingscan_minimum_scanned_ips.
        """
        try:
            hosts_scanned = int(flow.msg.split("on ")[1].split(" hosts")[0])
            ts = float(flow.starttime)
        except (ValueError, TypeError, IndexError):
            return None
        if (
            hosts_scanned < self.pingscan_minimum_scanned_ips
            or not math.isfinite(ts)
            or ts < 0
        ):
            return None
        return hosts_scanned, ts

    def _record_icmp_sweep(
        self, sweep: tuple, ts: float, confidence: float, hosts_scanned: int
    ) -> bool:
        """
        Remembers an ICMP scan notice, and decides if it's worth an
        evidence.

        Parameters:
            sweep: the (interface, source IP, evidence type) of the notice.
            ts: the time of the notice.
            confidence: the confidence an evidence of it would have.
            hosts_scanned: how many hosts zeek says were scanned.

        Returns:
            False if the same scan was reported less than
            other_scan_quiet_seconds ago, and since then it neither got
            more certain nor reached the next round number of hosts.
        """
        previous = self.reported_sweeps.get(sweep)
        if (
            previous
            and ts - previous.last_seen
            < self.settings.other_scan_quiet_seconds
            and hosts_scanned >= previous.hosts_scanned
        ):
            next_count = 10 ** (
                int(math.log10(max(1, previous.hosts_scanned))) + 1
            )
            if (
                confidence <= previous.confidence
                and hosts_scanned < next_count
            ):
                self.reported_sweeps[sweep] = ReportedSweep(
                    max(ts, previous.last_seen),
                    previous.confidence,
                    previous.hosts_scanned,
                )
                self.reported_sweeps.move_to_end(sweep)
                return False
        self.reported_sweeps[sweep] = ReportedSweep(
            ts, confidence, hosts_scanned
        )
        self.reported_sweeps.move_to_end(sweep)
        while len(self.reported_sweeps) > self.settings.other_scan_max_groups:
            self.reported_sweeps.popitem(last=False)
        return True

    def set_evidence_icmp_sweep(
        self,
        twid: str,
        flow: object,
        evidence_type: EvidenceType,
        confidence: float,
    ) -> None:
        """
        Sets an ICMP scan evidence. zeek detected the scan, so the only
        uid slips has is the one of the notice.

        Parameters:
            twid: the timewindow the evidence is set in.
            flow: the zeek notice, its msg is used as the description.
            evidence_type: which of the ICMP scans the notice is about.
            confidence: the confidence of the evidence.
        """
        twid_number = int(twid.replace("timewindow", ""))
        evidence = Evidence(
            evidence_type=evidence_type,
            attacker=Attacker(
                direction=Direction.SRC,
                ioc_type=IoCType.IP,
                value=flow.saddr,
            ),
            threat_level=ThreatLevel.MEDIUM,
            confidence=confidence,
            description=flow.msg,
            profile=ProfileID(ip=flow.saddr),
            timewindow=TimeWindow(number=twid_number),
            uid=[flow.uid],
            timestamp=flow.starttime,
        )

        self.db.set_evidence(evidence)
