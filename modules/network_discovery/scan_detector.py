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

from .distinct_targets import DistinctTargets
from .scan_settings import ScanSettings

THREAT_RANKS = {"low": 1, "medium": 2, "high": 3}
# the flow kinds that count as a failed attempt to reach a destination
FAILED_KINDS = {"syn", "rejected", "flags", "udp", "unknown"}
# each probe family, and the flow kinds that belong to it
FAMILY_KINDS = (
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
PROGRESS_BATCH_SIZE = 32
# how many example flows are kept for a confirmed scan that is still going
MAX_SAMPLE_FLOWS = 20


class FlowCounters(NamedTuple):
    """The packet and byte counts of a flow, and how long it lasted."""

    spkts: int
    dpkts: int
    sbytes: int
    dbytes: int
    duration: float
    # False when the input only has the total number of packets, not how
    # many were sent by each side
    has_pkts_per_direction: bool


def _read_flow_counters(flow: dict[str, Any]) -> FlowCounters:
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
    return FlowCounters(
        spkts,
        dpkts,
        int(flow.get("sbytes", 0)),
        int(flow.get("dbytes", 0)),
        duration,
        has_pkts_per_direction,
    )


def _are_flow_values_valid(
    proto: str, dport: int, sport: int, start: float, counters: FlowCounters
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
        or not math.isfinite(counters.duration)
        or not math.isfinite(start + counters.duration)
        or min(
            start,
            counters.duration,
            counters.spkts,
            counters.dpkts,
            counters.sbytes,
            counters.dbytes,
        )
        < 0
        or counters.spkts == 0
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


def _get_packet_history(flow: dict[str, Any], state: str) -> str:
    """
    Returns the zeek history of a flow (the letters that say which packets
    were seen), or "" if the flow doesn't have a real one.

    zeek's state_hist falls back to the conn state when there's no
    history. A conn state doesn't prove that a SYN was seen, so it's
    not used as a history.

    Parameters:
        flow: the flow as sent by the profiler.
        state: the zeek conn state of the flow.
    """
    history = flow.get("history")
    if not history:
        history = flow.get("state_hist", "")
        if history == state:
            history = ""
    return get_zeek_history_in_final_direction(str(history or ""))


def _get_udp_kind(counters: FlowCounters, summary_state: str) -> str:
    """
    Decides the kind of a UDP flow, see ScanFlow for the kinds.

    Parameters:
        counters: the packet and byte counts of the flow.
        summary_state: "Established" or "Not Established" as decided by
            the profiler.
    """
    if counters.has_pkts_per_direction:
        if counters.dpkts:
            return "success"
        return "udp"
    if summary_state == "Established":
        return "success"
    return "unknown"


def _get_kind_of_new_tcp_connection(
    history: str, state: str, counters: FlowCounters
) -> str:
    """
    Decides the kind of a TCP flow that started with a SYN.

    Parameters:
        history: the zeek history of the flow.
        state: the zeek conn state of the flow.
        counters: the packet and byte counts of the flow.
    """
    was_answered = "h" in history or state in ANSWERED_CONN_STATES
    if was_answered:
        was_closed_without_data = (
            counters.sbytes == counters.dbytes == 0
            and counters.duration <= 3
            and ("F" in history or "R" in history)
        )
        if was_closed_without_data:
            return "connect"
        return "success"
    if state == "REJ" or "r" in history:
        return "rejected"
    return "syn"


def _get_tcp_kind(
    history: str, state: str, summary_state: str, counters: FlowCounters
) -> str:
    """
    Decides the kind of a TCP flow, see ScanFlow for the kinds.

    Parameters:
        history: the zeek history of the flow, "" if it doesn't have one.
        state: the zeek conn state of the flow.
        summary_state: "Established" or "Not Established" as decided by
            the profiler. only used when there's no history.
        counters: the packet and byte counts of the flow.
    """
    if "S" in history:
        return _get_kind_of_new_tcp_connection(history, state, counters)
    if not history:
        if state in FAILED_CONN_STATES or summary_state == "Not Established":
            return "unknown"
        if summary_state == "Established":
            return "success"
        return "background"
    # the SYN wasn't seen, so this is a connection that started before
    # slips did, or a few stray packets
    has_data = (
        counters.sbytes or counters.dbytes or "D" in history or "d" in history
    )
    if has_data:
        if counters.sbytes and counters.dbytes and "h" in history:
            return "success"
        return "background"
    is_ack_or_fin_only = (
        set(history) <= {"A", "F"}
        and counters.spkts <= 2
        and counters.dpkts == 0
        and counters.duration <= 1
    )
    if is_ack_or_fin_only:
        return "flags"
    return "background"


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
    port: int
    proto: str
    start: float
    end: float
    packets: int
    kind: str
    interface: str
    sport: int

    def get_family(self) -> str:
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
        cls, flow: dict[str, Any], summary_state: str = ""
    ) -> "ScanFlow | None":
        """
        Builds a ScanFlow from a flow of the new_flow channel.

        Parameters:
            flow: the flow as sent by the profiler, with the source and
                destination of the original connection.
            summary_state: "Established" or "Not Established" as decided by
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
            counters = _read_flow_counters(flow)
            uid = flow["uid"]
            if (
                not _are_flow_values_valid(
                    proto, dport, sport, start, counters
                )
                or not isinstance(uid, str)
                or not uid
                or not _are_endpoints_valid(src, dst)
            ):
                return None
            if proto == "udp":
                kind = _get_udp_kind(counters, summary_state)
            else:
                state = str(flow.get("state", ""))
                history = _get_packet_history(flow, state)
                kind = _get_tcp_kind(history, state, summary_state, counters)
            return cls(
                uid=uid,
                src=str(src),
                dst=str(dst),
                port=dport,
                proto=proto,
                start=start,
                end=start + counters.duration,
                packets=counters.spkts,
                kind=kind,
                interface=str(flow.get("interface") or "default"),
                sport=sport,
            )
        except (KeyError, TypeError, ValueError, OverflowError):
            return None


@dataclass(slots=True)
class Target:
    """
    What a source did with one destination IP: its latest failed attempt,
    and the last time the destination answered it.
    """

    last_seen: float
    last_success: float = -math.inf
    # the latest failed attempt. None if the destination answered after it
    probe: ScanFlow | None = None
    # True if the source used this destination successfully a short while
    # before the probe. such a probe is probably a failed reconnection, so
    # it isn't counted as a scanned target
    was_recently_used: bool = False


@dataclass(slots=True)
class ScanProgress:
    """
    Follows a scan after it was confirmed. Instead of remembering every
    target, it keeps a small fixed-size counter and a few example flows,
    so a huge scan doesn't use more memory than a small one.
    """

    started: float
    last_probe: float
    family: str = "tcp"
    threat: str = "high"
    counter: DistinctTargets = field(default_factory=DistinctTargets)
    # probes waiting to be checked against slips' own P2P connections
    pending: list[ScanFlow] = field(default_factory=list)
    samples: OrderedDict[str, ScanFlow] = field(default_factory=OrderedDict)
    # the number of targets that triggers the next evidence
    next_milestone: int = 1000


@dataclass(frozen=True, slots=True)
class ProgressBatch:
    """
    New probes of a confirmed scan. They are handed out together so slips'
    own P2P connections can be filtered out with one database call.
    """

    flows: tuple[ScanFlow, ...]


class ScanPeriod(NamedTuple):
    """One of the two time periods a scan is looked for in (fast or slow)."""

    name: str
    seconds: float
    min_targets: int


class LastReport(NamedTuple):
    """The last finding that was reported for one probe family of a group."""

    time: float
    threat_rank: int
    confidence: float


@dataclass(slots=True)
class Group:
    """
    Everything remembered about one source trying one destination port, in
    one network and one protocol.
    """

    last_seen: float
    targets: OrderedDict[str, Target] = field(default_factory=OrderedDict)
    last_evaluated: float = -math.inf
    # how many targets count as scanned, per (period name, probe family).
    # kept up to date on every flow so the targets don't need recounting
    counts: Counter[tuple[str, str]] = field(default_factory=Counter)
    last_reports: dict[str, LastReport] = field(default_factory=dict)
    # only set once the scan is confirmed
    progress: ScanProgress | None = None


@dataclass(frozen=True, slots=True)
class Finding:
    """
    A detected scan and why it was detected.

    flows are the probes that make up the scan. For a confirmed scan that
    is still going only a few example flows are kept, and target_count is
    an estimate of how many targets were scanned so far (approximate=True).
    """

    flows: tuple[ScanFlow, ...]
    threat: str
    confidence: float
    reason: str
    window: float
    failure_ratio: float | None
    target_count: int = 0
    approximate: bool = False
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


class ScanDetector:
    """
    Looks for horizontal port scans in the flows it's given.

    Flows are grouped by (network, source IP, protocol, destination port).
    For each group it remembers the destinations tried lately and whether
    they answered, then checks how many new destinations failed within a
    fast and a slow period.
    """

    def __init__(self, settings: ScanSettings) -> None:
        """
        Parameters:
            settings: the network_discovery settings, already validated.
        """
        self.settings = settings
        self.groups: OrderedDict[tuple[str, str, str, int], Group] = (
            OrderedDict()
        )
        # start time of the newest flow seen so far. it's used as "now"
        # instead of the wall clock, so a pcap is analyzed the same way no
        # matter how fast it's read
        self.now = -math.inf
        # how many groups and targets were dropped to stay within the limits
        self.capacity_evictions = 0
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
        self, flow: ScanFlow, scope: str
    ) -> tuple[Group, Finding | ProgressBatch] | None:
        """
        Adds a flow to what's known about its source and port, then checks
        if that source is scanning.

        Parameters:
            flow: the flow to add.
            scope: the network the flow was seen in, so the same IP in
                two networks isn't mixed up.

        Returns:
            None when there's nothing to report. otherwise the group and
            either a Finding, or a ProgressBatch if the scan was already
            confirmed and its new probes still need the P2P check.
        """
        # failed attempts are often logged late, after their retries time
        # out. so the start of the flow is what says when the probe happened
        self.now = max(self.now, flow.start)
        oldest_kept = self.now - max(
            self.settings.horizontal_slow_window_seconds,
            self.settings.horizontal_success_history_seconds,
        )
        self._drop_idle_groups(oldest_kept)
        if flow.end < oldest_kept or flow.kind == "background":
            return None
        group = self._get_or_create_group(
            (scope, flow.src, flow.proto, flow.port)
        )
        if group.progress:
            if self._is_confirmed_scan_still_going(group.progress):
                batch = self._queue_probe_of_confirmed_scan(
                    group.progress, flow
                )
                if batch is None:
                    return None
                return group, batch
            group.progress = None
        self._drop_oldest_group_if_full()
        family = flow.get_family()
        multiples_before = self._get_threshold_multiples(group, family)
        self._record_flow(group, flow)
        if flow.kind == "success":
            return None
        if not self._should_evaluate(group, family, multiples_before):
            return None
        self._recount_group(group, oldest_kept)
        finding = self.get_finding(group, scope, flow.src)
        if finding is None:
            return None
        return group, finding

    def _drop_idle_groups(self, oldest_kept: float) -> None:
        """
        Forgets the groups that had no flows for longer than what's worth
        remembering.

        Parameters:
            oldest_kept: groups last seen before this time are dropped.
        """
        while (
            self.groups
            and next(iter(self.groups.values())).last_seen < oldest_kept
        ):
            self.groups.popitem(last=False)

    def _get_or_create_group(self, key: tuple[str, str, str, int]) -> Group:
        """
        Returns the group of this (network, source, protocol, port), and
        marks it as the most recently used one.
        """
        group = self.groups.get(key)
        if group is None:
            group = Group(self.now)
            self.groups[key] = group
        group.last_seen = self.now
        self.groups.move_to_end(key)
        return group

    def _drop_oldest_group_if_full(self) -> None:
        """Drops the least recently used group when there are too many."""
        if len(self.groups) > self.settings.horizontal_max_groups:
            self.groups.popitem(last=False)
            self.capacity_evictions += 1

    def _is_confirmed_scan_still_going(self, progress: ScanProgress) -> bool:
        """
        Checks if the confirmed scan had a probe recently. Once it's quiet
        for horizontal_alert_cooldown_seconds, it's considered over.
        """
        return (
            self.now - progress.last_probe
            < self.settings.horizontal_alert_cooldown_seconds
        )

    def _queue_probe_of_confirmed_scan(
        self, progress: ScanProgress, flow: ScanFlow
    ) -> ProgressBatch | None:
        """
        Adds a flow to the waiting probes of a confirmed scan.

        Parameters:
            progress: the confirmed scan.
            flow: the new flow of the scanning source.

        Returns:
            the waiting probes once there are enough of them for a P2P
            check, otherwise None. flows of another probe family, or older
            than the scan, are ignored.
        """
        if (
            flow.get_family() != progress.family
            or flow.start < progress.started
        ):
            return None
        progress.last_probe = max(progress.last_probe, flow.start)
        progress.pending.append(flow)
        if len(progress.pending) < PROGRESS_BATCH_SIZE:
            return None
        batch = ProgressBatch(tuple(progress.pending))
        progress.pending.clear()
        return batch

    def _get_threshold_multiples(
        self, group: Group, family: str
    ) -> dict[str, int]:
        """
        Returns how many times the counted targets of a probe family reached
        the minimum of each period, e.g. 25 targets with a minimum of 10
        is 2. Comparing it before and after a flow tells if the flow made
        the count reach the minimum, or another multiple of it.
        """
        return {
            period.name: group.counts[(period.name, family)]
            // period.min_targets
            for period in self.periods
        }

    def _record_flow(self, group: Group, flow: ScanFlow) -> None:
        """
        Updates the destination of a flow in its group, and the counts of
        the group with it.

        Parameters:
            group: the group the flow belongs to.
            flow: the flow to record.
        """
        target = group.targets.get(flow.dst)
        if target is None:
            target = Target(flow.start)
            group.targets[flow.dst] = target
        self.adjust_counts(group, target, -1)
        target.last_seen = max(target.last_seen, flow.start)
        group.targets.move_to_end(flow.dst)
        self._update_target(target, flow)
        if len(group.targets) > self.settings.horizontal_max_targets:
            _, evicted = group.targets.popitem(last=False)
            self.adjust_counts(group, evicted, -1)
            self.capacity_evictions += 1
        self.adjust_counts(group, target, 1)

    def _update_target(self, target: Target, flow: ScanFlow) -> None:
        """
        Stores the flow as the last success or as the latest failed attempt
        of its destination. A success cancels the failed attempts before
        it, and failed attempts older than the last success are ignored.
        """
        if flow.kind == "success":
            target.last_success = max(target.last_success, flow.end)
            if target.probe and flow.end >= target.probe.start:
                target.probe = None
            return
        is_newest_probe = (
            target.probe is None or flow.start >= target.probe.start
        )
        if flow.start > target.last_success and is_newest_probe:
            target.probe = flow
            target.was_recently_used = (
                flow.start - target.last_success
                <= self.settings.horizontal_success_history_seconds
            )

    def _should_evaluate(
        self, group: Group, family: str, multiples_before: dict[str, int]
    ) -> bool:
        """
        Decides if the group is worth a full check now. That's when the
        last flow made the count reach the minimum of a period (or another
        multiple of it), or when the group wasn't checked for
        horizontal_evaluation_interval_seconds.

        Parameters:
            group: the group the last flow was recorded in.
            family: the probe family of the last flow.
            multiples_before: the result of _get_threshold_multiples()
                before the flow was recorded.
        """
        multiples_now = self._get_threshold_multiples(group, family)
        reached_new_multiple = any(
            multiples_now[period.name] > multiples_before[period.name]
            for period in self.periods
        )
        if reached_new_multiple:
            return True
        return (
            self.now - group.last_evaluated
            >= self.settings.horizontal_evaluation_interval_seconds
        )

    def _recount_group(self, group: Group, oldest_kept: float) -> None:
        """
        Drops the targets of a group that are too old, and counts the rest
        again from scratch.

        Parameters:
            group: the group that is about to be evaluated.
            oldest_kept: targets last seen before this time are dropped.
        """
        group.last_evaluated = self.now
        old_targets = [
            dst
            for dst, target in group.targets.items()
            if target.last_seen < oldest_kept
        ]
        for dst in old_targets:
            del group.targets[dst]
        group.counts.clear()
        for target in group.targets.values():
            self.adjust_counts(group, target, 1)

    def adjust_counts(self, group: Group, target: Target, delta: int) -> None:
        """
        Adds a target to the counts of its group, or removes it from them.
        Only targets with a failed attempt that isn't a reconnection count.

        Parameters:
            group: the group that has the target.
            target: the target to add or remove.
            delta: 1 to add the target, -1 to remove it.
        """
        if target.probe is None or target.was_recently_used:
            return
        for period in self.periods:
            if target.probe.start >= group.last_evaluated - period.seconds:
                group.counts[(period.name, target.probe.get_family())] += delta

    def forget_target(self, group: Group, dst: str) -> None:
        """
        Removes a destination from a group, used when the flow to it turns
        out to be one of slips' own P2P connections.

        Parameters:
            group: the group that has the destination.
            dst: the destination IP to remove.
        """
        target = group.targets.pop(dst, None)
        if target:
            self.adjust_counts(group, target, -1)

    def get_finding(
        self, group: Group, scope: str, src: str
    ) -> Finding | None:
        """
        Returns the scan this group should report now, if any.

        Parameters:
            group: the group to check.
            scope: the network the source was seen in.
            src: the source IP of the group.

        Returns:
            the finding, or None if the group doesn't look like a scan or
            the same finding was already reported lately.
        """
        finding = self.evaluate_group(group)
        if finding is None:
            return None
        is_unanswered_syns_only = finding.threat == "high" and all(
            probe.kind == "syn" for probe in finding.flows
        )
        if is_unanswered_syns_only and self._is_source_failing_everywhere(
            scope, src
        ):
            finding = Finding(
                finding.flows,
                "low",
                0.4,
                "unanswered attempts across several services",
                finding.window,
                finding.failure_ratio,
            )
        if self._was_already_reported(
            group,
            finding.flows[0].get_family(),
            finding.threat,
            finding.confidence,
        ):
            return None
        return finding

    def _is_source_failing_everywhere(self, scope: str, src: str) -> bool:
        """
        Checks if the source has unanswered SYNs to 3 or more ports and
        nothing it tried lately was answered. That's also what a host that
        lost its connection looks like, so such a scan is reported with a
        low threat level.

        Parameters:
            scope: the network the source was seen in.
            src: the source IP.
        """
        recent = self.now - self.settings.horizontal_fast_window_seconds
        unanswered_ports = set()
        for (group_scope, group_src, _, port), group in self.groups.items():
            if group_scope != scope or group_src != src:
                continue
            for target in group.targets.values():
                if target.last_success >= recent:
                    return False
                probe = target.probe
                if probe and probe.kind == "syn" and probe.start >= recent:
                    unanswered_ports.add(port)
        return len(unanswered_ports) >= 3

    def _was_already_reported(
        self, group: Group, family: str, threat: str, confidence: float
    ) -> bool:
        """
        Checks if a finding of this probe family was reported within the
        last horizontal_alert_cooldown_seconds with the same or a higher
        threat level and confidence. If so, reporting it again adds nothing.
        """
        last_report = group.last_reports.get(family)
        if not last_report:
            return False
        return (
            self.now - last_report.time
            < self.settings.horizontal_alert_cooldown_seconds
            and THREAT_RANKS[threat] <= last_report.threat_rank
            and confidence <= last_report.confidence
        )

    def _is_family_fully_reported(self, group: Group, family: str) -> bool:
        """
        Checks if a probe family was reported lately at the highest threat
        level and confidence it can get, so there's no point in checking
        it again until the cooldown is over.
        """
        last_report = group.last_reports.get(family)
        if not last_report:
            return False
        if (
            self.now - last_report.time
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

    def evaluate_group(self, group: Group) -> Finding | None:
        """
        Checks every probe family of a group in the fast and in the slow
        period.

        Parameters:
            group: the group to check.

        Returns:
            the strongest scan found, or None if there isn't one.
        """
        best = None
        for period in self.periods:
            oldest = self.now - period.seconds
            recent_targets = [
                target
                for target in group.targets.values()
                if target.last_seen >= oldest
            ]
            probes = [
                target.probe
                for target in recent_targets
                if target.probe
                and target.probe.start >= oldest
                and not target.was_recently_used
            ]
            for family, kinds in FAMILY_KINDS:
                finding = self._evaluate_family(
                    group,
                    family,
                    [probe for probe in probes if probe.kind in kinds],
                    recent_targets,
                    period,
                )
                if finding and self._is_stronger(finding, best):
                    best = finding
        return best

    @staticmethod
    def _is_stronger(finding: Finding, other: Finding | None) -> bool:
        """
        Compares two findings by threat level, then confidence, then number
        of probes.
        """
        if other is None:
            return True
        return (
            THREAT_RANKS[finding.threat],
            finding.confidence,
            len(finding.flows),
        ) > (THREAT_RANKS[other.threat], other.confidence, len(other.flows))

    def _evaluate_family(
        self,
        group: Group,
        family: str,
        probes: list[ScanFlow],
        recent_targets: list[Target],
        period: ScanPeriod,
    ) -> Finding | None:
        """
        Checks if the probes of one family, within one period, are a scan.

        Parameters:
            group: the group the probes belong to.
            family: the probe family, one of FAMILY_KINDS.
            probes: the failed attempts of this family within the period,
                without the reconnections.
            recent_targets: every target of the group seen within the period.
            period: the fast or the slow period.

        Returns:
            the finding, or None if it's not a scan or was reported already.
        """
        if self._is_family_fully_reported(group, family):
            return None
        if len(probes) < period.min_targets:
            return None
        failure_ratio = self._get_failure_ratio(
            family, probes, recent_targets, period
        )
        verdict = self._judge_probes(
            family, probes, period.min_targets, failure_ratio
        )
        if verdict is None:
            return None
        threat, confidence, reason = verdict
        if self._was_already_reported(group, family, threat, confidence):
            return None
        return Finding(
            tuple(probes),
            threat,
            confidence,
            reason,
            period.seconds,
            failure_ratio,
        )

    def _get_failure_ratio(
        self,
        family: str,
        probes: list[ScanFlow],
        recent_targets: list[Target],
        period: ScanPeriod,
    ) -> float:
        """
        Returns the share of the recent targets that failed, from 0 to 1.
        Connect probes don't fail (the port was open), so for them it's the
        share of the recent targets that were probed that way.
        """
        if family == "connect":
            failed = len(probes)
        else:
            oldest = self.now - period.seconds
            failed = sum(
                bool(
                    target.probe
                    and target.probe.kind in FAILED_KINDS
                    and target.probe.start >= oldest
                )
                for target in recent_targets
            )
        return failed / max(1, len(recent_targets))

    def _judge_probes(
        self,
        family: str,
        probes: list[ScanFlow],
        min_targets: int,
        failure_ratio: float,
    ) -> tuple[str, float, str] | None:
        """
        Applies the rule of a probe family to its probes.

        Parameters:
            family: the probe family, one of FAMILY_KINDS.
            probes: the probes of that family, at least min_targets.
            min_targets: the minimum number of targets of the period.
            failure_ratio: the share of the recent targets that failed.

        Returns:
            the threat level, confidence and reason of the scan, or None
            if the probes don't look like one.
        """
        are_close = _are_targets_close_together(probes)
        has_enough_failures = (
            failure_ratio >= self.settings.horizontal_min_failure_ratio
        )
        if family == "tcp":
            if not has_enough_failures:
                return None
            return self._judge_syn_probes(
                probes, min_targets, failure_ratio, are_close
            )
        if family == "connect":
            if not are_close:
                return None
            confidence = get_scan_confidence(0.7, len(probes), min_targets)
            return (
                "medium",
                confidence,
                "short connections to many nearby addresses, closed without application data",
            )
        if family in {"flags", "udp"}:
            if not are_close or not has_enough_failures:
                return None
            return self._judge_flags_or_udp_probes(
                family, probes, min_targets, failure_ratio
            )
        if not has_enough_failures:
            return None
        return "low", 0.45, "failed-flow summaries without packet history"

    @staticmethod
    def _judge_syn_probes(
        probes: list[ScanFlow],
        min_targets: int,
        failure_ratio: float,
        are_close: bool,
    ) -> tuple[str, float, str]:
        """
        Rates SYN probes. They are a high threat when many were refused or
        the targets are neighbours. Unanswered SYNs to scattered targets
        can also be a connection problem, so they stay low.

        Returns:
            the threat level, confidence and reason.
        """
        rejections = sum(probe.kind == "rejected" for probe in probes)
        if rejections < min_targets / 2 and not are_close:
            return "low", 0.45, "unanswered attempts to many new targets"
        confidence = get_scan_confidence(
            0.85, len(probes), min_targets, failure_ratio
        )
        if confidence == 1.0 and not (are_close or rejections >= min_targets):
            confidence = 0.95
        return (
            "high",
            confidence,
            "new SYN attempts with repeated rejection or concentrated address coverage",
        )

    @staticmethod
    def _judge_flags_or_udp_probes(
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

    def mark_reported(self, group: Group, finding: Finding) -> None:
        """
        Remembers that a finding was reported, so the same scan isn't
        reported again during the cooldown. A scan reported with full
        confidence is followed with a ScanProgress from now on.

        Parameters:
            group: the group the finding came from.
            finding: the finding that was just reported.
        """
        family = finding.flows[0].get_family()
        group.last_reports[family] = LastReport(
            self.now, THREAT_RANKS[finding.threat], finding.confidence
        )
        if finding.approximate:
            while group.progress.next_milestone <= finding.target_count:
                group.progress.next_milestone *= 10
        elif finding.confidence == 1.0:
            self._start_following_confirmed_scan(group, finding, family)

    def _start_following_confirmed_scan(
        self, group: Group, finding: Finding, family: str
    ) -> None:
        """
        Replaces the targets of a group with a ScanProgress. From here on
        the scan is only reported when its number of targets reaches the
        next milestone (1000, 10000, ...).
        """
        progress = ScanProgress(
            min(probe.start for probe in finding.flows),
            self.now,
            family,
            finding.threat,
        )
        for probe in finding.flows:
            progress.counter.add(probe.dst)
        while progress.next_milestone <= len(finding.flows):
            progress.next_milestone *= 10
        group.progress = progress
        group.targets.clear()
        group.counts.clear()

    def update_scan_progress(
        self, group: Group, probes: list[ScanFlow]
    ) -> Finding | None:
        """
        Counts the new probes of a confirmed scan.

        Parameters:
            group: the group of the confirmed scan.
            probes: its new probes, without slips' own P2P connections.

        Returns:
            a finding when the estimated number of targets reached the next
            milestone, otherwise None.
        """
        progress = group.progress
        for probe in probes:
            progress.counter.add(probe.dst)
            progress.last_probe = max(progress.last_probe, probe.start)
            progress.samples[probe.dst] = probe
            progress.samples.move_to_end(probe.dst)
            if len(progress.samples) > MAX_SAMPLE_FLOWS:
                progress.samples.popitem(last=False)
        count = progress.counter.estimate()
        if probes and count >= progress.next_milestone:
            return Finding(
                tuple(progress.samples.values()),
                progress.threat,
                1.0,
                "continuing previously confirmed horizontal scan; approximate distinct-target count, with sampled probe flows",
                self.now - progress.started,
                None,
                count,
                True,
            )
        return None
