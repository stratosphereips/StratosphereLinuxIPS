"""
Detects horizontal port scans (one source trying the same port on many
hosts) from the flows as they arrive.

Everything is kept in memory, nothing is read from the database here. How
much is remembered is capped by the network_discovery settings, so a busy
network can't make it grow forever.
"""

import ipaddress
import math
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from typing import Any, NamedTuple

from slips_files.common.flow_direction import (
    get_zeek_history_in_final_direction,
)
from slips_files.common.scan_progress import get_scan_confidence
from slips_files.common.flow_direction import (
    get_zeek_history_in_final_direction,
)

from .distinct_targets import DistinctTargets
from .scan_settings import ScanSettings

THREAT_RANKS = {"low": 1, "medium": 2, "high": 3}
# the flow kinds that count as a failed attempt to reach a destination
FAILED_FLOW_KINDS = {"syn", "rejected", "flags", "udp", "unknown"}
# each probe family, and the flow kinds that belong to it
FLOW_KINDS_PER_PROBE_FAMILY = (
    ("tcp", {"syn", "rejected"}),
    ("connect", {"connect"}),
    ("flags", {"flags"}),
    ("udp", {"udp"}),
    ("unknown", {"unknown"}),
)
# zeek conn states of a TCP connection that was answered by the destination
ANSWERED_CONN_STATES = {"SF", "S1", "S2", "S3", "RSTO"}
# zeek conn states of a TCP connection that failed
FAILED_CONN_STATES = {"S0", "REJ", "INT", "S_", "S_R", "S_RA"}
# the probes of a confirmed scan are checked in batches of this size
P2P_CHECK_BATCH_SIZE = 32
# how many example flows are kept for a confirmed scan that is still going
MAX_EXAMPLE_PROBES = 20


class PacketAndByteCounts(NamedTuple):
    """The packet and byte counts of a flow, and how long it lasted."""

    spkts: int
    dpkts: int
    sbytes: int
    dbytes: int
    duration: float
    # False when the input only has the total number of packets, not how
    # many were sent by each side
    has_pkts_per_direction: bool


def _read_packet_and_byte_counts(flow: dict[str, Any]) -> PacketAndByteCounts:
    """
    Reads the packet and byte counts of a flow.

    Parameters:
        flow: the flow as sent by the profiler.

    Returns:
        the counts. argus and nfdump flows only have a total number of
        packets, which is used as the packets sent by the source.
    """
    duration = float(flow.get("dur", 0))
    spkts, dpkts = int(flow.get("spkts", 0)), int(flow.get("dpkts", 0))
    has_pkts_per_direction = spkts + dpkts > 0
    if not has_pkts_per_direction and flow.get("type_") in {
        "argus",
        "nfdump",
    }:
        spkts = int(flow.get("pkts", 0))
    return PacketAndByteCounts(
        spkts,
        dpkts,
        int(flow.get("sbytes", 0)),
        int(flow.get("dbytes", 0)),
        duration,
        has_pkts_per_direction,
    )


def _are_flow_values_valid(
    proto: str,
    dport: int,
    sport: int,
    start: float,
    packet_counts: PacketAndByteCounts,
) -> bool:
    """
    Checks that a flow is TCP or UDP, has valid ports and times, and that
    the source sent at least one packet.
    """
    return not (
        proto not in {"tcp", "udp"}
        or not 0 < dport <= 65535
        or not 0 <= sport <= 65535
        or not math.isfinite(start)
        or not math.isfinite(packet_counts.duration)
        or not math.isfinite(start + packet_counts.duration)
        or min(
            start,
            packet_counts.duration,
            packet_counts.spkts,
            packet_counts.dpkts,
            packet_counts.sbytes,
            packet_counts.dbytes,
        )
        < 0
        or packet_counts.spkts == 0
    )


def _are_endpoints_valid(
    src: ipaddress.IPv4Address | ipaddress.IPv6Address,
    dst: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    """
    Checks that the flow is between two different hosts, and that neither
    of them is a multicast, broadcast, loopback or unspecified address.
    """
    if src.version != dst.version or src == dst:
        return False
    return not any(
        ip.is_multicast
        or ip.is_unspecified
        or ip.is_loopback
        or str(ip) == "255.255.255.255"
        for ip in (src, dst)
    )


def _get_packet_history(flow: dict[str, Any], conn_state: str) -> str:
    """
    Returns the zeek history of a flow (the letters that say which packets
    were seen), or "" if the flow doesn't have a real one.

    zeek's state_hist falls back to the conn state when there's no
    history. A conn state doesn't prove that a SYN was seen, so it's
    not used as a history.

    Parameters:
        flow: the flow as sent by the profiler.
        conn_state: the zeek conn state of the flow.
    """
    history = flow.get("history")
    if not history:
        history = flow.get("state_hist", "")
        if history == conn_state:
            history = ""
    return get_zeek_history_in_final_direction(str(history or ""))


def _get_udp_flow_kind(
    packet_counts: PacketAndByteCounts, interpreted_state: str
) -> str:
    """
    Decides the kind of a UDP flow, see ScanFlow for the kinds.

    Parameters:
        packet_counts: the packet and byte counts of the flow.
        interpreted_state: "Established" or "Not Established" as decided by
            the profiler.
    """
    if packet_counts.has_pkts_per_direction:
        if packet_counts.dpkts:
            return "success"
        return "udp"
    if interpreted_state == "Established":
        return "success"
    return "unknown"


def _get_kind_of_new_tcp_connection(
    history: str, conn_state: str, packet_counts: PacketAndByteCounts
) -> str:
    """
    Decides the kind of a TCP flow that started with a SYN.

    Parameters:
        history: the zeek history of the flow.
        conn_state: the zeek conn state of the flow.
        packet_counts: the packet and byte counts of the flow.
    """
    was_answered = "h" in history or conn_state in ANSWERED_CONN_STATES
    if was_answered:
        was_closed_without_data = (
            packet_counts.sbytes == packet_counts.dbytes == 0
            and packet_counts.duration <= 3
            and ("F" in history or "R" in history)
        )
        if was_closed_without_data:
            return "connect"
        return "success"
    if conn_state == "REJ" or "r" in history:
        return "rejected"
    return "syn"


def _get_tcp_flow_kind(
    history: str,
    conn_state: str,
    interpreted_state: str,
    packet_counts: PacketAndByteCounts,
) -> str:
    """
    Decides the kind of a TCP flow, see ScanFlow for the kinds.

    Parameters:
        history: the zeek history of the flow, "" if it doesn't have one.
        conn_state: the zeek conn state of the flow.
        interpreted_state: "Established" or "Not Established" as decided by
            the profiler. only used when there's no history.
        packet_counts: the packet and byte counts of the flow.
    """
    if "S" in history:
        return _get_kind_of_new_tcp_connection(
            history, conn_state, packet_counts
        )
    if not history:
        if (
            conn_state in FAILED_CONN_STATES
            or interpreted_state == "Not Established"
        ):
            return "unknown"
        if interpreted_state == "Established":
            return "success"
        return "background"
    # the SYN wasn't seen, so this is a connection that started before
    # slips did, or a few stray packets
    has_data = (
        packet_counts.sbytes
        or packet_counts.dbytes
        or "D" in history
        or "d" in history
    )
    if has_data:
        if packet_counts.sbytes and packet_counts.dbytes and "h" in history:
            return "success"
        return "background"
    is_ack_or_fin_only = (
        set(history) <= {"A", "F"}
        and packet_counts.spkts <= 2
        and packet_counts.dpkts == 0
        and packet_counts.duration <= 1
    )
    if is_ack_or_fin_only:
        return "flags"
    return "background"
from .distinct_targets import DistinctTargets
from slips_files.common.scan_progress import get_scan_confidence


@dataclass(frozen=True, slots=True)
class ScanFlow:
    """
    The few fields of a connection that scan detection needs.

    "kind" says what the flow looks like:
        syn: a TCP SYN that got no answer.
        rejected: a TCP SYN that was refused.
        connect: a TCP connection that was opened and closed right away
            without sending data. this is how an open port looks in a scan.
        flags: one or two ACK/FIN-only packets that got no answer.
        udp: UDP packets that got no answer.
        unknown: a failed flow without enough details to tell which of
            the above it is.
        success: the destination answered, so this is normal use.
        background: anything else. the detectors ignore it.
    """

    uid: str
    src: str
    dst: str
    dport: int
    proto: str
    start_time: float
    end_time: float
    sent_packets: int
    kind: str
    interface: str
    sport: int

    def get_probe_family(self) -> str:
        """
        Returns the probe family of this flow. Unanswered and refused SYNs
        are both "tcp" so they're counted together, every other kind is
        its own family.
        """
        if self.kind in {"syn", "rejected"}:
            return "tcp"
        return self.kind

    @classmethod
    def build_from_flow(
        cls, flow: dict[str, Any], interpreted_state: str = ""
    ) -> "ScanFlow | None":
        """
        Builds a ScanFlow from a flow of the new_flow channel.

        Parameters:
            flow: the flow as sent by the profiler, with the source and
                destination of the original connection.
            interpreted_state: "Established" or "Not Established" as decided by
                the profiler. only used for flows without packet history.

        Returns:
            the ScanFlow, or None if the flow is broken or isn't a TCP/UDP
            flow between two different hosts.
        """
        try:
            src = ipaddress.ip_address(flow["saddr"])
            dst = ipaddress.ip_address(flow["daddr"])
            proto = str(flow["proto"]).lower()
            dport, sport = int(flow["dport"]), int(flow["sport"])
            start = float(flow["starttime"])
            packet_counts = _read_packet_and_byte_counts(flow)
            uid = flow["uid"]
            if (
                not _are_flow_values_valid(
                    proto, dport, sport, start, packet_counts
                )
                or not isinstance(uid, str)
                or not uid
                or not _are_endpoints_valid(src, dst)
            ):
                return None
            state = str(flow.get("state", ""))
            # Conn.state_hist falls back to conn_state when history is missing.
            # Only actual packet history establishes that a SYN was observed.
            history = flow.get("history")
            if not history:
                history = flow.get("state_hist", "")
                if history == state:
                    history = ""
            history = get_zeek_history_in_final_direction(str(history or ""))
            kind = "background"
            if proto == "udp":
                kind = _get_udp_flow_kind(packet_counts, interpreted_state)
            else:
                conn_state = str(flow.get("state", ""))
                history = _get_packet_history(flow, conn_state)
                kind = _get_tcp_flow_kind(
                    history, conn_state, interpreted_state, packet_counts
                )
            return cls(
                uid=uid,
                src=str(src),
                dst=str(dst),
                dport=dport,
                proto=proto,
                start_time=start,
                end_time=start + packet_counts.duration,
                sent_packets=packet_counts.spkts,
                kind=kind,
                interface=str(flow.get("interface") or "default"),
                sport=sport,
            )
        except (KeyError, TypeError, ValueError, OverflowError):
            return None


@dataclass(slots=True)
class ScanTarget:
    """
    What a source did with one destination IP: its latest failed attempt,
    and the last time the destination answered it.
    """

    last_seen: float
    last_answered_at: float = -math.inf
    # the latest failed attempt. None if the destination answered after it
    latest_failed_probe: ScanFlow | None = None
    # True if the source used this destination successfully a short while
    # before the probe. such a probe is probably a failed reconnection, so
    # it isn't counted as a scanned target
    was_recently_used: bool = False


@dataclass(slots=True)
class ConfirmedHorizontalScan:
    """
    Follows a scan after it was confirmed. Instead of remembering every
    target, it keeps a small fixed-size counter and a few example flows,
    so a huge scan doesn't use more memory than a small one.
    """

    start_time: float
    last_probe_time: float
    family: str = "tcp"
    threat_level: str = "high"
    distinct_targets: DistinctTargets = field(default_factory=DistinctTargets)
    # probes waiting to be checked against slips' own P2P connections
    probes_awaiting_p2p_check: list[ScanFlow] = field(default_factory=list)
    example_probes: OrderedDict[str, ScanFlow] = field(
        default_factory=OrderedDict
    )
    # the number of targets that triggers the next evidence
    next_milestone: int = 1000


@dataclass(frozen=True, slots=True)
class ProbesAwaitingP2PCheck:
    """
    New probes of a confirmed scan. They are handed out together so slips'
    own P2P connections can be filtered out with one database call.
    """

    probes: tuple[ScanFlow, ...]


class ScanPeriod(NamedTuple):
    """One of the two time periods a scan is looked for in (fast or slow)."""

    name: str
    length_seconds: float
    min_targets: int


class LastReportedScan(NamedTuple):
    """The last scan reported for one probe family of a candidate."""

    reported_at: float
    threat_rank: int
    confidence: float


@dataclass(slots=True)
class HorizontalScanCandidate:
    """
    Everything remembered about one source trying one destination port, in
    one network and one protocol.
    """

    last_seen: float
    targets: OrderedDict[str, ScanTarget] = field(default_factory=OrderedDict)
    last_evaluated_at: float = -math.inf
    # how many targets count as scanned, per (period name, probe family).
    # kept up to date on every flow so the targets don't need recounting
    scanned_target_counts: Counter[tuple[str, str]] = field(
        default_factory=Counter
    )
    last_report_per_family: dict[str, LastReportedScan] = field(
        default_factory=dict
    )
    # only set once the scan is confirmed
    confirmed_scan: ConfirmedHorizontalScan | None = None


@dataclass(frozen=True, slots=True)
class Finding:
    """
    A detected scan and why it was detected.

    flows are the probes that make up the scan. For a confirmed scan that
    is still going only a few example flows are kept, and target_count is
    an estimate of how many targets were scanned so far (approximate=True).
    """

    probes: tuple[ScanFlow, ...]
    threat_level: str
    confidence: float
    reason: str
    window_seconds: float
    failure_ratio: float | None
    target_count: int = 0
    is_count_estimated: bool = False
    sample_uids: tuple[str, ...] = ()


def _are_targets_close_together(probes: list[ScanFlow]) -> bool:
    """
    Checks if most of the probed IPs are neighbours, the way a scanner
    walks through a subnet.

    Parameters:
        probes: the probes to check, at least one.

    Returns:
        True if 80% or more of the IPs are in the same /24 (/64 for IPv6),
        and they fill at least half of the range between the lowest and the
        highest of them.
    """
    ips_per_subnet: dict[int, list[int]] = {}
    for probe in probes:
        ip = ipaddress.ip_address(probe.dst)
        host_bits = 8 if ip.version == 4 else 64
        ips_per_subnet.setdefault(int(ip) >> host_bits, []).append(int(ip))
    biggest_subnet = max(ips_per_subnet.values(), key=len)
    covered_range = max(biggest_subnet) - min(biggest_subnet) + 1
    return (
        len(biggest_subnet) / len(probes) >= 0.8
        and len(biggest_subnet) / covered_range >= 0.5
    )


class HorizontalScanDetector:
    """
    Looks for horizontal port scans in the flows it's given.

    Flows are grouped by (network, source IP, protocol, destination port).
    For each candidate it remembers the destinations tried lately and whether
    they answered, then checks how many new destinations failed within a
    fast and a slow period.
    """

    def __init__(self, settings: ScanSettings) -> None:
        """
        Parameters:
            settings: the network_discovery settings, already validated.
        """
        self.settings = settings
        self.candidates: OrderedDict[
            tuple[str, str, str, int], HorizontalScanCandidate
        ] = OrderedDict()
        # start time of the newest flow seen so far. it's used as "now"
        # instead of the wall clock, so a pcap is analyzed the same way no
        # matter how fast it's read
        self.latest_flow_time = -math.inf
        # how many candidates and targets were dropped to stay within the
        # limits
        self.dropped_due_to_memory_limit = 0
        self.periods = (
            ScanPeriod(
                "fast",
                settings.horizontal_fast_window_seconds,
                settings.horizontal_fast_min_targets,
            ),
            ScanPeriod(
                "slow",
                settings.horizontal_slow_window_seconds,
                settings.horizontal_slow_min_targets,
            ),
        )

    def process_flow(
        self, flow: ScanFlow, network_id: str
    ) -> (
        tuple[HorizontalScanCandidate, Finding | ProbesAwaitingP2PCheck] | None
    ):
        """
        Adds a flow to what's known about its source and port, then checks
        if that source is scanning.

        Parameters:
            flow: the flow to add.
            network_id: the network the flow was seen in, so the same IP in
                two networks isn't mixed up.

        Returns:
            None when there's nothing to report. otherwise the candidate and
            either a Finding, or a ProbesAwaitingP2PCheck if the scan was
            already confirmed and its new probes still need the P2P check.
        """
        # failed attempts are often logged late, after their retries time
        # out. so the start of the flow is what says when the probe happened
        self.latest_flow_time = max(self.latest_flow_time, flow.start_time)
        oldest_time_kept = self.latest_flow_time - max(
            self.settings.horizontal_slow_window_seconds,
            self.settings.horizontal_success_history_seconds,
        )
        self._drop_idle_candidates(oldest_time_kept)
        if flow.end_time < oldest_time_kept or flow.kind == "background":
            return None
        candidate = self._get_or_create_candidate(
            (network_id, flow.src, flow.proto, flow.dport)
        )
        if candidate.confirmed_scan:
            if self._is_confirmed_scan_still_going(candidate.confirmed_scan):
                batch = self._queue_probe_of_confirmed_scan(
                    candidate.confirmed_scan, flow
                )
                if batch is None:
                    return None
                return candidate, batch
            candidate.confirmed_scan = None
        self._drop_oldest_candidate_if_full()
        family = flow.get_probe_family()
        multiples_before = self._get_threshold_multiples(candidate, family)
        self._record_flow(candidate, flow)
        if flow.kind == "success":
            return None
        if not self._should_evaluate(candidate, family, multiples_before):
            return None
        self._recount_candidate(candidate, oldest_time_kept)
        finding = self.get_scan_to_report(candidate, network_id, flow.src)
        if finding is None:
            return None
        return candidate, finding

    def _drop_idle_candidates(self, oldest_time_kept: float) -> None:
        """
        Forgets the candidates that had no flows for longer than what's worth
        remembering.

        Parameters:
            oldest_time_kept: candidates last seen before this time are
                dropped.
        """
        while (
            self.candidates
            and next(iter(self.candidates.values())).last_seen
            < oldest_time_kept
        ):
            self.candidates.popitem(last=False)

    def _get_or_create_candidate(
        self, key: tuple[str, str, str, int]
    ) -> HorizontalScanCandidate:
        """
        Returns the candidate of this (network, source, protocol, port), and
        marks it as the most recently used one.
        """
        candidate = self.candidates.get(key)
        if candidate is None:
            candidate = HorizontalScanCandidate(self.latest_flow_time)
            self.candidates[key] = candidate
        candidate.last_seen = self.latest_flow_time
        self.candidates.move_to_end(key)
        return candidate

    def _drop_oldest_candidate_if_full(self) -> None:
        """Drops the least recently used candidate when there are too many."""
        if (
            len(self.candidates)
            > self.settings.horizontal_max_source_port_pairs
        ):
            self.candidates.popitem(last=False)
            self.dropped_due_to_memory_limit += 1

    def _is_confirmed_scan_still_going(
        self, confirmed_scan: ConfirmedHorizontalScan
    ) -> bool:
        """
        Checks if the confirmed scan had a probe recently. Once it's quiet
        for horizontal_alert_cooldown_seconds, it's considered over.
        """
        return (
            self.latest_flow_time - confirmed_scan.last_probe_time
            < self.settings.horizontal_alert_cooldown_seconds
        )

    def _queue_probe_of_confirmed_scan(
        self, confirmed_scan: ConfirmedHorizontalScan, flow: ScanFlow
    ) -> ProbesAwaitingP2PCheck | None:
        """
        Adds a flow to the waiting probes of a confirmed scan.

        Parameters:
            confirmed_scan: the confirmed scan.
            flow: the new flow of the scanning source.

        Returns:
            the waiting probes once there are enough of them for a P2P
            check, otherwise None. flows of another probe family, or older
            than the scan, are ignored.
        """
        if (
            flow.get_probe_family() != confirmed_scan.family
            or flow.start_time < confirmed_scan.start_time
        ):
            return None
        confirmed_scan.last_probe_time = max(
            confirmed_scan.last_probe_time, flow.start_time
        )
        confirmed_scan.probes_awaiting_p2p_check.append(flow)
        if (
            len(confirmed_scan.probes_awaiting_p2p_check)
            < P2P_CHECK_BATCH_SIZE
        ):
            return None
        batch = ProbesAwaitingP2PCheck(
            tuple(confirmed_scan.probes_awaiting_p2p_check)
        )
        confirmed_scan.probes_awaiting_p2p_check.clear()
        return batch

    def _get_threshold_multiples(
        self, candidate: HorizontalScanCandidate, family: str
    ) -> dict[str, int]:
        """
        Returns how many times the counted targets of a probe family reached
        the minimum of each period, e.g. 25 targets with a minimum of 10
        is 2. Comparing it before and after a flow tells if the flow made
        the count reach the minimum, or another multiple of it.
        """
        return {
            period.name: candidate.scanned_target_counts[(period.name, family)]
            // period.min_targets
            for period in self.periods
        }

    def _record_flow(
        self, candidate: HorizontalScanCandidate, flow: ScanFlow
    ) -> None:
        """
        Updates the destination of a flow in its candidate, and the counts of
        the candidate with it.

        Parameters:
            candidate: the candidate the flow belongs to.
            flow: the flow to record.
        """
        target = candidate.targets.get(flow.dst)
        if target is None:
            target = ScanTarget(flow.start_time)
            candidate.targets[flow.dst] = target
        self.update_scanned_target_counts(candidate, target, -1)
        target.last_seen = max(target.last_seen, flow.start_time)
        candidate.targets.move_to_end(flow.dst)
        self._update_target(target, flow)
        if len(candidate.targets) > self.settings.horizontal_max_targets:
            _, dropped_target = candidate.targets.popitem(last=False)
            self.update_scanned_target_counts(candidate, dropped_target, -1)
            self.dropped_due_to_memory_limit += 1
        self.update_scanned_target_counts(candidate, target, 1)

    def _update_target(self, target: ScanTarget, flow: ScanFlow) -> None:
        """
        Stores the flow as the last success or as the latest failed attempt
        of its destination. A success cancels the failed attempts before
        it, and failed attempts older than the last success are ignored.
        """
        if flow.kind == "success":
            target.last_answered_at = max(
                target.last_answered_at, flow.end_time
            )
            if (
                target.latest_failed_probe
                and flow.end_time >= target.latest_failed_probe.start_time
            ):
                target.latest_failed_probe = None
            return
        is_newest_probe = (
            target.latest_failed_probe is None
            or flow.start_time >= target.latest_failed_probe.start_time
        )
        if flow.start_time > target.last_answered_at and is_newest_probe:
            target.latest_failed_probe = flow
            target.was_recently_used = (
                flow.start_time - target.last_answered_at
                <= self.settings.horizontal_success_history_seconds
            )

    def _should_evaluate(
        self,
        candidate: HorizontalScanCandidate,
        family: str,
        multiples_before: dict[str, int],
    ) -> bool:
        """
        Decides if the candidate is worth a full check now. That's when the
        last flow made the count reach the minimum of a period (or another
        multiple of it), or when the candidate wasn't checked for
        horizontal_evaluation_interval_seconds.

        Parameters:
            candidate: the candidate the last flow was recorded in.
            family: the probe family of the last flow.
            multiples_before: the result of _get_threshold_multiples()
                before the flow was recorded.
        """
        multiples_now = self._get_threshold_multiples(candidate, family)
        reached_new_multiple = any(
            multiples_now[period.name] > multiples_before[period.name]
            for period in self.periods
        )
        if reached_new_multiple:
            return True
        return (
            self.latest_flow_time - candidate.last_evaluated_at
            >= self.settings.horizontal_evaluation_interval_seconds
        )

    def _recount_candidate(
        self, candidate: HorizontalScanCandidate, oldest_time_kept: float
    ) -> None:
        """
        Drops the targets of a candidate that are too old, and counts the rest
        again from scratch.

        Parameters:
            candidate: the candidate that is about to be evaluated.
            oldest_time_kept: targets last seen before this time are dropped.
        """
        candidate.last_evaluated_at = self.latest_flow_time
        old_targets = [
            dst
            for dst, target in candidate.targets.items()
            if target.last_seen < oldest_time_kept
        ]
        for dst in old_targets:
            del candidate.targets[dst]
        candidate.scanned_target_counts.clear()
        for target in candidate.targets.values():
            self.update_scanned_target_counts(candidate, target, 1)

    def update_scanned_target_counts(
        self,
        candidate: HorizontalScanCandidate,
        target: ScanTarget,
        count_change: int,
    ) -> None:
        """
        Adds a target to the counts of its candidate, or removes it from them.
        Only targets with a failed attempt that isn't a reconnection count.

        Parameters:
            candidate: the candidate that has the target.
            target: the target to add or remove.
            count_change: 1 to add the target, -1 to remove it.
        """
        if target.latest_failed_probe is None or target.was_recently_used:
            return
        for period in self.periods:
            if (
                target.latest_failed_probe.start_time
                >= candidate.last_evaluated_at - period.length_seconds
            ):
                candidate.scanned_target_counts[
                    (
                        period.name,
                        target.latest_failed_probe.get_probe_family(),
                    )
                ] += count_change

    def forget_target(
        self, candidate: HorizontalScanCandidate, dst: str
    ) -> None:
        """
        Removes a destination from a candidate, used when the flow to it turns
        out to be one of slips' own P2P connections.

        Parameters:
            candidate: the candidate that has the destination.
            dst: the destination IP to remove.
        """
        target = candidate.targets.pop(dst, None)
        if target:
            self.update_scanned_target_counts(candidate, target, -1)

    def get_scan_to_report(
        self, candidate: HorizontalScanCandidate, network_id: str, src: str
    ) -> Finding | None:
        """
        Returns the scan this candidate should report now, if any.

        Parameters:
            candidate: the candidate to check.
            network_id: the network the source was seen in.
            src: the source IP of the candidate.

        Returns:
            the finding, or None if the candidate doesn't look like a scan or
            the same finding was already reported lately.
        """
        finding = self.find_strongest_scan(candidate)
        if finding is None:
            return None
        is_unanswered_syns_only = finding.threat_level == "high" and all(
            probe.kind == "syn" for probe in finding.probes
        )
        if is_unanswered_syns_only and self._is_source_failing_everywhere(
            network_id, src
        ):
            finding = Finding(
                finding.probes,
                "low",
                0.4,
                "unanswered attempts across several services",
                finding.window_seconds,
                finding.failure_ratio,
            )
        if self._was_already_reported(
            candidate,
            finding.probes[0].get_probe_family(),
            finding.threat_level,
            finding.confidence,
        ):
            return None
        return finding

    def _is_source_failing_everywhere(self, network_id: str, src: str) -> bool:
        """
        Checks if the source has unanswered SYNs to 3 or more ports and
        nothing it tried lately was answered. That's also what a host that
        lost its connection looks like, so such a scan is reported with a
        low threat level.

        Parameters:
            network_id: the network the source was seen in.
            src: the source IP.
        """
        fast_window_start = (
            self.latest_flow_time
            - self.settings.horizontal_fast_window_seconds
        )
        unanswered_ports = set()
        for (
            candidate_network_id,
            candidate_src,
            _,
            port,
        ), candidate in self.candidates.items():
            if candidate_network_id != network_id or candidate_src != src:
                continue
            for target in candidate.targets.values():
                if target.last_answered_at >= fast_window_start:
                    return False
                probe = target.latest_failed_probe
                if (
                    probe
                    and probe.kind == "syn"
                    and probe.start_time >= fast_window_start
                ):
                    unanswered_ports.add(port)
        return len(unanswered_ports) >= 3

    def _was_already_reported(
        self,
        candidate: HorizontalScanCandidate,
        family: str,
        threat: str,
        confidence: float,
    ) -> bool:
        """
        Checks if a finding of this probe family was reported within the
        last horizontal_alert_cooldown_seconds with the same or a higher
        threat level and confidence. If so, reporting it again adds nothing.
        """
        last_report = candidate.last_report_per_family.get(family)
        if not last_report:
            return False
        return (
            self.latest_flow_time - last_report.reported_at
            < self.settings.horizontal_alert_cooldown_seconds
            and THREAT_RANKS[threat] <= last_report.threat_rank
            and confidence <= last_report.confidence
        )

    def _is_family_fully_reported(
        self, candidate: HorizontalScanCandidate, family: str
    ) -> bool:
        """
        Checks if a probe family was reported lately at the highest threat
        level and confidence it can get, so there's no point in checking
        it again until the cooldown is over.
        """
        last_report = candidate.last_report_per_family.get(family)
        if not last_report:
            return False
        if (
            self.latest_flow_time - last_report.reported_at
            >= self.settings.horizontal_alert_cooldown_seconds
        ):
            return False
        if family == "tcp":
            highest_rank = THREAT_RANKS["high"]
        elif family == "unknown":
            highest_rank = THREAT_RANKS["low"]
        else:
            highest_rank = THREAT_RANKS["medium"]
        if last_report.threat_rank < highest_rank:
            return False
        # the confidence of these families grows with the number of targets
        if family in {"tcp", "connect", "udp"}:
            return last_report.confidence >= 1.0
        return True

    def find_strongest_scan(
        self, candidate: HorizontalScanCandidate
    ) -> Finding | None:
        """
        Checks every probe family of a candidate in the fast and in the slow
        period.

        Parameters:
            candidate: the candidate to check.

        Returns:
            the strongest scan found, or None if there isn't one.
        """
        strongest_scan = None
        for period in self.periods:
            period_start = self.latest_flow_time - period.length_seconds
            recent_targets = [
                target
                for target in candidate.targets.values()
                if target.last_seen >= period_start
            ]
            probes = [
                target.latest_failed_probe
                for target in recent_targets
                if target.latest_failed_probe
                and target.latest_failed_probe.start_time >= period_start
                and not target.was_recently_used
            ]
            for family, kinds in FLOW_KINDS_PER_PROBE_FAMILY:
                finding = self._find_scan_of_family(
                    candidate,
                    family,
                    [probe for probe in probes if probe.kind in kinds],
                    recent_targets,
                    period,
                )
                if finding and self._is_stronger_than(finding, strongest_scan):
                    strongest_scan = finding
        return strongest_scan

    @staticmethod
    def _is_stronger_than(finding: Finding, other: Finding | None) -> bool:
        """
        Compares two findings by threat level, then confidence, then number
        of probes.
        """
        if other is None:
            return True
        return (
            THREAT_RANKS[finding.threat_level],
            finding.confidence,
            len(finding.probes),
        ) > (
            THREAT_RANKS[other.threat_level],
            other.confidence,
            len(other.probes),
        )

    def _find_scan_of_family(
        self,
        candidate: HorizontalScanCandidate,
        family: str,
        probes: list[ScanFlow],
        recent_targets: list[ScanTarget],
        period: ScanPeriod,
    ) -> Finding | None:
        """
        Checks if the probes of one family, within one period, are a scan.

        Parameters:
            candidate: the candidate the probes belong to.
            family: the probe family, one of FLOW_KINDS_PER_PROBE_FAMILY.
            probes: the failed attempts of this family within the period,
                without the reconnections.
            recent_targets: every target of the candidate seen within the
                period.
            period: the fast or the slow period.

        Returns:
            the finding, or None if it's not a scan or was reported already.
        """
        if self._is_family_fully_reported(candidate, family):
            return None
        if len(probes) < period.min_targets:
            return None
        failure_ratio = self._get_failure_ratio(
            family, probes, recent_targets, period
        )
        rating = self._rate_probes(
            family, probes, period.min_targets, failure_ratio
        )
        if rating is None:
            return None
        threat, confidence, reason = rating
        if self._was_already_reported(candidate, family, threat, confidence):
            return None
        return Finding(
            tuple(probes),
            threat,
            confidence,
            reason,
            period.length_seconds,
            failure_ratio,
        )

    def _get_failure_ratio(
        self,
        family: str,
        probes: list[ScanFlow],
        recent_targets: list[ScanTarget],
        period: ScanPeriod,
    ) -> float:
        """
        Returns the share of the recent targets that failed, from 0 to 1.
        Connect probes don't fail (the port was open), so for them it's the
        share of the recent targets that were probed that way.
        """
        if family == "connect":
            failed_target_count = len(probes)
        else:
            period_start = self.latest_flow_time - period.length_seconds
            failed_target_count = sum(
                bool(
                    target.latest_failed_probe
                    and target.latest_failed_probe.kind in FAILED_FLOW_KINDS
                    and target.latest_failed_probe.start_time >= period_start
                )
                for target in recent_targets
            )
        return failed_target_count / max(1, len(recent_targets))

    def _rate_probes(
        self,
        family: str,
        probes: list[ScanFlow],
        min_targets: int,
        failure_ratio: float,
    ) -> tuple[str, float, str] | None:
        """
        Applies the rule of a probe family to its probes.

        Parameters:
            family: the probe family, one of FLOW_KINDS_PER_PROBE_FAMILY.
            probes: the probes of that family, at least min_targets.
            min_targets: the minimum number of targets of the period.
            failure_ratio: the share of the recent targets that failed.

        Returns:
            the threat level, confidence and reason of the scan, or None
            if the probes don't look like one.
        """
        are_targets_neighbours = _are_targets_close_together(probes)
        has_enough_failures = (
            failure_ratio >= self.settings.horizontal_min_failure_ratio
        )
        if family == "tcp":
            if not has_enough_failures:
                return None
            return self._rate_syn_probes(
                probes, min_targets, failure_ratio, are_targets_neighbours
            )
        if family == "connect":
            if not are_targets_neighbours:
                return None
            confidence = get_scan_confidence(0.7, len(probes), min_targets)
            return (
                "medium",
                confidence,
                "short connections to many nearby addresses, closed without application data",
            )
        if family in {"flags", "udp"}:
            if not are_targets_neighbours or not has_enough_failures:
                return None
            return self._rate_flags_or_udp_probes(
                family, probes, min_targets, failure_ratio
            )
        if not has_enough_failures:
            return None
        return "low", 0.45, "failed-flow summaries without packet history"

    @staticmethod
    def _rate_syn_probes(
        probes: list[ScanFlow],
        min_targets: int,
        failure_ratio: float,
        are_targets_neighbours: bool,
    ) -> tuple[str, float, str]:
        """
        Rates SYN probes. They are a high threat when many were refused or
        the targets are neighbours. Unanswered SYNs to scattered targets
        can also be a connection problem, so they stay low.

        Returns:
            the threat level, confidence and reason.
        """
        rejected_probe_count = sum(
            probe.kind == "rejected" for probe in probes
        )
        if (
            rejected_probe_count < min_targets / 2
            and not are_targets_neighbours
        ):
            return "low", 0.45, "unanswered attempts to many new targets"
        confidence = get_scan_confidence(
            0.85, len(probes), min_targets, failure_ratio
        )
        if confidence == 1.0 and not (
            are_targets_neighbours or rejected_probe_count >= min_targets
        ):
            confidence = 0.95
        return (
            "high",
            confidence,
            "new SYN attempts with repeated rejection or concentrated address coverage",
        )

    @staticmethod
    def _rate_flags_or_udp_probes(
        family: str,
        probes: list[ScanFlow],
        min_targets: int,
        failure_ratio: float,
    ) -> tuple[str, float, str]:
        """
        Rates ACK/FIN-only probes or unanswered UDP probes to neighbouring
        targets.

        Returns:
            the threat level, confidence and reason.
        """
        if family == "flags":
            return (
                "medium",
                0.65,
                "small ACK/FIN-only probes to many nearby addresses",
            )
        confidence = get_scan_confidence(
            0.65, len(probes), min_targets, failure_ratio
        )
        return (
            "medium",
            confidence,
            "unanswered UDP traffic to many nearby addresses",
        )

    def mark_reported(
        self, candidate: HorizontalScanCandidate, finding: Finding
    ) -> None:
        """
        Remembers that a finding was reported, so the same scan isn't
        reported again during the cooldown. A scan reported with full
        confidence is followed with a ConfirmedHorizontalScan from now on.

        Parameters:
            candidate: the candidate the finding came from.
            finding: the finding that was just reported.
        """
        family = finding.probes[0].get_probe_family()
        candidate.last_report_per_family[family] = LastReportedScan(
            self.latest_flow_time,
            THREAT_RANKS[finding.threat_level],
            finding.confidence,
        )
        if finding.is_count_estimated:
            while (
                candidate.confirmed_scan.next_milestone <= finding.target_count
            ):
                candidate.confirmed_scan.next_milestone *= 10
        elif finding.confidence == 1.0:
            self._start_following_confirmed_scan(candidate, finding, family)

    def _start_following_confirmed_scan(
        self, candidate: HorizontalScanCandidate, finding: Finding, family: str
    ) -> None:
        """
        Replaces the targets of a candidate with a ConfirmedHorizontalScan.
        From here on the scan is only reported when its number of targets
        reaches the next milestone (1000, 10000, ...).
        """
        confirmed_scan = ConfirmedHorizontalScan(
            min(probe.start_time for probe in finding.probes),
            self.latest_flow_time,
            family,
            finding.threat_level,
        )
        for probe in finding.probes:
            confirmed_scan.distinct_targets.add(probe.dst)
        while confirmed_scan.next_milestone <= len(finding.probes):
            confirmed_scan.next_milestone *= 10
        candidate.confirmed_scan = confirmed_scan
        candidate.targets.clear()
        candidate.scanned_target_counts.clear()

    def count_probes_of_confirmed_scan(
        self, candidate: HorizontalScanCandidate, probes: list[ScanFlow]
    ) -> Finding | None:
        """
        Counts the new probes of a confirmed scan.

        Parameters:
            candidate: the candidate of the confirmed scan.
            probes: its new probes, without slips' own P2P connections.

        Returns:
            a finding when the estimated number of targets reached the next
            milestone, otherwise None.
        """
        confirmed_scan = candidate.confirmed_scan
        for probe in probes:
            confirmed_scan.distinct_targets.add(probe.dst)
            confirmed_scan.last_probe_time = max(
                confirmed_scan.last_probe_time, probe.start_time
            )
            confirmed_scan.example_probes[probe.dst] = probe
            confirmed_scan.example_probes.move_to_end(probe.dst)
            if len(confirmed_scan.example_probes) > MAX_EXAMPLE_PROBES:
                confirmed_scan.example_probes.popitem(last=False)
        estimated_target_count = confirmed_scan.distinct_targets.estimate()
        if probes and estimated_target_count >= confirmed_scan.next_milestone:
            return Finding(
                tuple(confirmed_scan.example_probes.values()),
                confirmed_scan.threat_level,
                1.0,
                "continuing previously confirmed horizontal scan; approximate distinct-target count, with sampled probe flows",
                self.latest_flow_time - confirmed_scan.start_time,
                None,
                estimated_target_count,
                True,
            )
        return None
