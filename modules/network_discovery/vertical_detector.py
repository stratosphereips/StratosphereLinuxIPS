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
FAMILY_RULES = {
    "tcp": (0.85, "high", "distinct outgoing SYN attempts"),
    "udp": (0.65, "high", "distinct unanswered UDP destination ports"),
    "flags": (0.65, "medium", "incomplete packet history"),
    "unknown": (0.45, "low", "incomplete packet history"),
}
# only these families can reach full confidence
STRONG_FAMILIES = {"tcp", "udp"}


@dataclass(slots=True)
class PortGroup:
    """
    The ports one source failed to reach on one destination, for one probe
    family.
    """

    last_seen: float
    # port -> the latest failed flow to it
    ports: OrderedDict[int, ScanFlow] = field(default_factory=OrderedDict)
    last_reported: float = -math.inf
    # the confidence of the last evidence of this group
    confidence: float = 0
    # only set once the scan is confirmed
    progress: ConfirmedScan | None = None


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
        self.groups: OrderedDict[tuple, PortGroup] = OrderedDict()
        # the first failed port of each (source, destination, family). a
        # group is only created when a second, different port fails, so
        # hosts with one failed connection cost almost nothing
        self.first_ports: OrderedDict[tuple, ScanFlow] = OrderedDict()
        # start time of the newest flow seen so far, used as "now" instead
        # of the wall clock
        self.now = 0.0
        # how many groups and ports were dropped to stay within the limits
        self.evictions = 0

    def process_flow(self, flow: ScanFlow, scope: str) -> Finding | None:
        """
        Adds a flow to what's known about its source and destination, then
        checks if the source is scanning the ports of that destination.

        Parameters:
            flow: the flow to add.
            scope: the network the flow was seen in, so the same IP in
                two networks isn't mixed up.

        Returns:
            the scan to report, or None when there's nothing to report.
        """
        self.now = max(self.now, flow.start)
        oldest_kept = self.now - self.settings.vertical_window_seconds
        self._drop_old_state(oldest_kept)
        if flow.start < oldest_kept or flow.kind in {"background", "connect"}:
            return None
        host_pair = (scope, flow.src, flow.dst, flow.proto)
        if flow.kind == "success":
            self._forget_port(host_pair, flow.port)
            return None
        group = self._get_group((*host_pair, flow.get_family()), flow)
        if group is None:
            return None
        if (
            group.progress
            and self.now - group.progress.last
            < self.settings.vertical_alert_cooldown_seconds
        ):
            return self._count_port_of_confirmed_scan(group, flow)
        group.progress = None
        if not self._add_port(group, flow, oldest_kept):
            return None
        if len(group.ports) < self.settings.vertical_min_ports:
            return None
        return self._get_finding(group, flow)

    def _drop_old_state(self, oldest_kept: float) -> None:
        """
        Forgets the groups and the first ports that are too old to be part
        of a scan that's still going.

        Parameters:
            oldest_kept: start of the time period ports are counted in.
        """
        oldest_group_kept = self.now - max(
            self.settings.vertical_window_seconds,
            self.settings.vertical_alert_cooldown_seconds,
        )
        while (
            self.groups
            and next(iter(self.groups.values())).last_seen < oldest_group_kept
        ):
            self.groups.popitem(last=False)
        while (
            self.first_ports
            and next(iter(self.first_ports.values())).start < oldest_kept
        ):
            self.first_ports.popitem(last=False)

    def _forget_port(self, host_pair: tuple, port: int) -> None:
        """
        Removes a port from the failed ports of a source and destination,
        because the destination just answered on it.

        Parameters:
            host_pair: the (network, source, destination, protocol).
            port: the port that was answered.
        """
        for family in FAMILY_RULES:
            key = (*host_pair, family)
            group = self.groups.get(key)
            if group:
                group.ports.pop(port, None)
            first = self.first_ports.get(key)
            if first and first.port == port:
                del self.first_ports[key]

    def _get_group(self, key: tuple, flow: ScanFlow) -> PortGroup | None:
        """
        Returns the group of a failed flow, and marks it as the most
        recently used one.

        Parameters:
            key: the (network, source, destination, protocol, family).
            flow: the failed flow.

        Returns:
            the group, or None if this is still the only failed port of
            that source and destination.
        """
        group = self.groups.get(key)
        if group is None:
            group = self._create_group_on_second_port(key, flow)
            if group is None:
                return None
        self.groups.move_to_end(key)
        group.last_seen = self.now
        while len(self.groups) > self.settings.vertical_max_groups:
            self.groups.popitem(last=False)
            self.evictions += 1
        return group

    def _create_group_on_second_port(
        self, key: tuple, flow: ScanFlow
    ) -> PortGroup | None:
        """
        Creates a group once a source fails on a second port of the same
        destination. The first failed port is only remembered in
        first_ports until then.

        Parameters:
            key: the (network, source, destination, protocol, family).
            flow: the failed flow.

        Returns:
            the new group holding the first port, or None if the flow was
            stored as the first port.
        """
        first = self.first_ports.get(key)
        if (
            first is None
            or first.port == flow.port
            or first.start < self.now - self.settings.vertical_window_seconds
        ):
            if first is None or flow.start >= first.start:
                self.first_ports[key] = flow
                self.first_ports.move_to_end(key)
            while (
                len(self.first_ports) > 4 * self.settings.vertical_max_groups
            ):
                self.first_ports.popitem(last=False)
            return None
        del self.first_ports[key]
        group = PortGroup(self.now)
        group.ports[first.port] = first
        self.groups[key] = group
        return group

    def _count_port_of_confirmed_scan(
        self, group: PortGroup, flow: ScanFlow
    ) -> Finding | None:
        """
        Counts a new port of a scan that was already confirmed.

        Parameters:
            group: the group of the confirmed scan.
            flow: the new failed flow of the scanning source.

        Returns:
            a finding when the estimated number of ports reached the next
            milestone (1000, 10000, ...), otherwise None.
        """
        group.progress.observe(str(flow.port), flow.uid, flow.start)
        if not group.progress.is_due():
            return None
        count = group.progress.counter.estimate()
        group.progress.mark_reported()
        if flow.get_family() in STRONG_FAMILIES:
            threat = "high"
        else:
            threat = "medium"
        return Finding(
            (flow,),
            threat,
            1.0,
            "continuing previously confirmed vertical scan; approximate distinct-port count, with sampled flow IDs",
            self.now - group.progress.started,
            None,
            count,
            True,
            tuple(group.progress.samples.values()),
        )

    def _add_port(
        self, group: PortGroup, flow: ScanFlow, oldest_kept: float
    ) -> bool:
        """
        Adds the port of a failed flow to its group, after dropping the
        ports of the group that are too old.

        Parameters:
            group: the group of the flow.
            flow: the failed flow.
            oldest_kept: ports last tried before this time are dropped.

        Returns:
            False if the group already has a newer flow to that port, so
            nothing changed.
        """
        for port, probe in list(group.ports.items()):
            if probe.start < oldest_kept:
                del group.ports[port]
        previous = group.ports.get(flow.port)
        if previous and previous.start > flow.start:
            return False
        group.ports[flow.port] = flow
        group.ports.move_to_end(flow.port)
        if len(group.ports) > self.settings.vertical_max_ports:
            group.ports.popitem(last=False)
            self.evictions += 1
        return True

    def _get_finding(self, group: PortGroup, flow: ScanFlow) -> Finding | None:
        """
        Builds the finding of a group that has enough failed ports.

        Parameters:
            group: the group to report.
            flow: the flow that was just added to the group.

        Returns:
            the finding, or None if it's not more confident than the one
            reported during the last vertical_alert_cooldown_seconds.
        """
        family = flow.get_family()
        base_confidence, threat, reason = FAMILY_RULES.get(
            family, FAMILY_RULES["unknown"]
        )
        is_strong = family in STRONG_FAMILIES
        confidence = get_scan_confidence(
            base_confidence,
            len(group.ports),
            self.settings.vertical_min_ports,
            strong=is_strong,
        )
        if (
            self.now
            < group.last_reported
            + self.settings.vertical_alert_cooldown_seconds
            and confidence <= group.confidence
        ):
            return None
        probes = tuple(group.ports.values())
        group.last_reported, group.confidence = self.now, confidence
        if confidence == 1.0 and is_strong:
            # the scan is confirmed, from now on only count its ports
            group.progress = ConfirmedScan.seed(
                ((str(probe.port), probe.uid) for probe in probes),
                min(probe.start for probe in probes),
                self.now,
                "ports",
            )
            group.ports.clear()
        return Finding(
            probes,
            threat,
            confidence,
            reason,
            self.settings.vertical_window_seconds,
            1.0,
        )
