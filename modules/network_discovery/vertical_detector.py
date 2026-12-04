"""
Detects vertical port scans (one source trying many ports of one host) from
the flows as they arrive. Like the horizontal detector, it only uses what
it keeps in memory, and that is capped by the network_discovery settings.
"""

import math
from collections import OrderedDict
from dataclasses import dataclass, field

from slips_files.common.scan_progress import ConfirmedScan, get_scan_confidence

from .scan_detector import Finding, ScanFlow
from .scan_settings import ScanSettings

# probe family -> (starting confidence, threat level, reason in the evidence)
RATING_PER_PROBE_FAMILY = {
    "tcp": (0.85, "high", "distinct outgoing SYN attempts"),
    "udp": (0.65, "high", "distinct unanswered UDP destination ports"),
    "flags": (0.65, "medium", "incomplete packet history"),
    "unknown": (0.45, "low", "incomplete packet history"),
}
# only these families can reach full confidence
CONFIRMABLE_PROBE_FAMILIES = {"tcp", "udp"}


@dataclass(slots=True)
class VerticalScanCandidate:
    """
    The ports one source failed to reach on one destination, for one probe
    family.
    """

    last_seen: float
    # port -> the latest failed flow to it
    failed_probe_per_port: OrderedDict[int, ScanFlow] = field(
        default_factory=OrderedDict
    )
    last_reported_at: float = -math.inf
    # the confidence of the last evidence of this candidate
    last_reported_confidence: float = 0
    # only set once the scan is confirmed
    confirmed_scan: ConfirmedScan | None = None


class VerticalDetector:
    """
    Looks for vertical port scans in the flows it's given.

    Failed ports are remembered one by one until the scan is confirmed.
    After that only a small counter is kept, so scanning all the ports of
    a host doesn't use more memory than scanning a few.
    """

    def __init__(self, settings: ScanSettings) -> None:
        """
        Parameters:
            settings: the network_discovery settings, already validated.
        """
        self.settings = settings
        self.candidates: OrderedDict[tuple, VerticalScanCandidate] = (
            OrderedDict()
        )
        # the first failed port of each (source, destination, family). a
        # candidate is only created when a second, different port fails, so
        # hosts with one failed connection cost almost nothing
        self.first_failed_probes: OrderedDict[tuple, ScanFlow] = OrderedDict()
        # start time of the newest flow seen so far, used as "now" instead
        # of the wall clock
        self.latest_flow_time = 0.0
        # how many candidates and ports were dropped to stay within the limits
        self.dropped_due_to_memory_limit = 0

    def process_flow(self, flow: ScanFlow, network_id: str) -> Finding | None:
        """
        Adds a flow to what's known about its source and destination, then
        checks if the source is scanning the ports of that destination.

        Parameters:
            flow: the flow to add.
            network_id: the network the flow was seen in, so the same IP in
                two networks isn't mixed up.

        Returns:
            the scan to report, or None when there's nothing to report.
        """
        self.latest_flow_time = max(self.latest_flow_time, flow.start_time)
        oldest_time_kept = (
            self.latest_flow_time - self.settings.vertical_window_seconds
        )
        self._drop_old_state(oldest_time_kept)
        if flow.start_time < oldest_time_kept or flow.kind in {
            "background",
            "connect",
        }:
            return None
        src_dst_key = (network_id, flow.src, flow.dst, flow.proto)
        if flow.kind == "success":
            self._forget_port(src_dst_key, flow.dport)
            return None
        candidate = self._get_candidate(
            (*src_dst_key, flow.get_probe_family()), flow
        )
        if candidate is None:
            return None
        if (
            candidate.confirmed_scan
            and self.latest_flow_time - candidate.confirmed_scan.last_flow_time
            < self.settings.vertical_alert_cooldown_seconds
        ):
            return self._count_port_of_confirmed_scan(candidate, flow)
        candidate.confirmed_scan = None
        if not self._add_port(candidate, flow, oldest_time_kept):
            return None
        if (
            len(candidate.failed_probe_per_port)
            < self.settings.vertical_min_ports
        ):
            return None
        return self._get_scan_to_report(candidate, flow)

    def _drop_old_state(self, oldest_time_kept: float) -> None:
        """
        Forgets the candidates and the first failed ports that are too old
        to be part of a scan that's still going.

        Parameters:
            oldest_time_kept: start of the time period ports are counted in.
        """
        oldest_group_kept = self.latest_flow_time - max(
            self.settings.vertical_window_seconds,
            self.settings.vertical_alert_cooldown_seconds,
        )
        while (
            self.candidates
            and next(iter(self.candidates.values())).last_seen
            < oldest_group_kept
        ):
            self.candidates.popitem(last=False)
        while (
            self.first_failed_probes
            and next(iter(self.first_failed_probes.values())).start_time
            < oldest_time_kept
        ):
            self.first_failed_probes.popitem(last=False)

    def _forget_port(self, src_dst_key: tuple, port: int) -> None:
        """
        Removes a port from the failed ports of a source and destination,
        because the destination just answered on it.

        Parameters:
            src_dst_key: the (network, source, destination, protocol).
            port: the port that was answered.
        """
        for family in RATING_PER_PROBE_FAMILY:
            candidate_key = (*src_dst_key, family)
            candidate = self.candidates.get(candidate_key)
            if candidate:
                candidate.failed_probe_per_port.pop(port, None)
            first_failed_probe = self.first_failed_probes.get(candidate_key)
            if first_failed_probe and first_failed_probe.dport == port:
                del self.first_failed_probes[candidate_key]

    def _get_candidate(
        self, candidate_key: tuple, flow: ScanFlow
    ) -> VerticalScanCandidate | None:
        """
        Returns the candidate of a failed flow, and marks it as the most
        recently used one.

        Parameters:
            candidate_key: the (network, source, destination, protocol,
                family).
            flow: the failed flow.

        Returns:
            the candidate, or None if this is still the only failed port of
            that source and destination.
        """
        candidate = self.candidates.get(candidate_key)
        if candidate is None:
            candidate = self._create_candidate_on_second_port(
                candidate_key, flow
            )
            if candidate is None:
                return None
        self.candidates.move_to_end(candidate_key)
        candidate.last_seen = self.latest_flow_time
        while (
            len(self.candidates)
            > self.settings.vertical_max_source_destination_pairs
        ):
            self.candidates.popitem(last=False)
            self.dropped_due_to_memory_limit += 1
        return candidate

    def _create_candidate_on_second_port(
        self, candidate_key: tuple, flow: ScanFlow
    ) -> VerticalScanCandidate | None:
        """
        Creates a candidate once a source fails on a second port of the same
        destination. The first failed port is only remembered in
        first_failed_probes until then.

        Parameters:
            candidate_key: the (network, source, destination, protocol,
                family).
            flow: the failed flow.

        Returns:
            the new candidate holding the first port, or None if the flow was
            stored as the first port.
        """
        first_failed_probe = self.first_failed_probes.get(candidate_key)
        if (
            first_failed_probe is None
            or first_failed_probe.dport == flow.dport
            or first_failed_probe.start_time
            < self.latest_flow_time - self.settings.vertical_window_seconds
        ):
            if (
                first_failed_probe is None
                or flow.start_time >= first_failed_probe.start_time
            ):
                self.first_failed_probes[candidate_key] = flow
                self.first_failed_probes.move_to_end(candidate_key)
            while (
                len(self.first_failed_probes)
                > 4 * self.settings.vertical_max_source_destination_pairs
            ):
                self.first_failed_probes.popitem(last=False)
            return None
        del self.first_failed_probes[candidate_key]
        candidate = VerticalScanCandidate(self.latest_flow_time)
        candidate.failed_probe_per_port[first_failed_probe.dport] = (
            first_failed_probe
        )
        self.candidates[candidate_key] = candidate
        return candidate

    def _count_port_of_confirmed_scan(
        self, candidate: VerticalScanCandidate, flow: ScanFlow
    ) -> Finding | None:
        """
        Counts a new port of a scan that was already confirmed.

        Parameters:
            candidate: the candidate of the confirmed scan.
            flow: the new failed flow of the scanning source.

        Returns:
            a finding when the estimated number of ports reached the next
            milestone (1000, 10000, ...), otherwise None.
        """
        candidate.confirmed_scan.add_target(
            str(flow.dport), flow.uid, flow.start_time
        )
        if not candidate.confirmed_scan.has_reached_next_milestone():
            return None
        estimated_port_count = (
            candidate.confirmed_scan.distinct_targets.estimate()
        )
        candidate.confirmed_scan.raise_next_milestone()
        if flow.get_probe_family() in CONFIRMABLE_PROBE_FAMILIES:
            threat = "high"
        else:
            threat = "medium"
        return Finding(
            (flow,),
            threat,
            1.0,
            "continuing previously confirmed vertical scan; approximate distinct-port count, with sampled flow IDs",
            self.latest_flow_time - candidate.confirmed_scan.first_flow_time,
            None,
            estimated_port_count,
            True,
            tuple(candidate.confirmed_scan.uid_per_recent_target.values()),
        )

    def _add_port(
        self,
        candidate: VerticalScanCandidate,
        flow: ScanFlow,
        oldest_time_kept: float,
    ) -> bool:
        """
        Adds the port of a failed flow to its candidate, after dropping the
        ports of the candidate that are too old.

        Parameters:
            candidate: the candidate of the flow.
            flow: the failed flow.
            oldest_time_kept: ports last tried before this time are dropped.

        Returns:
            False if the candidate already has a newer flow to that port, so
            nothing changed.
        """
        for port, probe in list(candidate.failed_probe_per_port.items()):
            if probe.start_time < oldest_time_kept:
                del candidate.failed_probe_per_port[port]
        newer_probe_to_port = candidate.failed_probe_per_port.get(flow.dport)
        if (
            newer_probe_to_port
            and newer_probe_to_port.start_time > flow.start_time
        ):
            return False
        candidate.failed_probe_per_port[flow.dport] = flow
        candidate.failed_probe_per_port.move_to_end(flow.dport)
        if (
            len(candidate.failed_probe_per_port)
            > self.settings.vertical_max_ports
        ):
            candidate.failed_probe_per_port.popitem(last=False)
            self.dropped_due_to_memory_limit += 1
        return True

    def _get_scan_to_report(
        self, candidate: VerticalScanCandidate, flow: ScanFlow
    ) -> Finding | None:
        """
        Builds the finding of a candidate that has enough failed ports.

        Parameters:
            candidate: the candidate to report.
            flow: the flow that was just added to the candidate.

        Returns:
            the finding, or None if it's not more confident than the one
            reported during the last vertical_alert_cooldown_seconds.
        """
        family = flow.get_probe_family()
        base_confidence, threat, reason = RATING_PER_PROBE_FAMILY.get(
            family, RATING_PER_PROBE_FAMILY["unknown"]
        )
        can_be_confirmed = family in CONFIRMABLE_PROBE_FAMILIES
        confidence = get_scan_confidence(
            base_confidence,
            len(candidate.failed_probe_per_port),
            self.settings.vertical_min_ports,
            can_be_confirmed=can_be_confirmed,
        )
        if (
            self.latest_flow_time
            < candidate.last_reported_at
            + self.settings.vertical_alert_cooldown_seconds
            and confidence <= candidate.last_reported_confidence
        ):
            return None
        probes = tuple(candidate.failed_probe_per_port.values())
        candidate.last_reported_at, candidate.last_reported_confidence = (
            self.latest_flow_time,
            confidence,
        )
        if confidence == 1.0 and can_be_confirmed:
            # the scan is confirmed, from now on only count its ports
            candidate.confirmed_scan = ConfirmedScan.start_from_targets(
                ((str(probe.dport), probe.uid) for probe in probes),
                min(probe.start_time for probe in probes),
                self.latest_flow_time,
                "ports",
            )
            candidate.failed_probe_per_port.clear()
        return Finding(
            probes,
            threat,
            confidence,
            reason,
            self.settings.vertical_window_seconds,
            1.0,
        )
