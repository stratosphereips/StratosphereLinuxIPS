"""Decides whether a burst of ARP requests is a scan."""

import ipaddress
from collections import OrderedDict

from slips_files.common.scan_progress import ConfirmedScan, get_scan_confidence

from .scan_findings import build_burst_finding
from .scan_records import (
    ARPFinding,
    BurstStats,
    SenderKey,
    SenderRecentRequests,
    Target,
)

# a scan gets less confidence when the scanner really used most targets
MOSTLY_USED_RATIO = 0.8


def get_adjacent_step_ratio(targets: OrderedDict[str, Target]) -> float:
    """
    Measures how much the requests walk the address range one IP at a time
    (.1, .2, .3), which is what most scanners do.

    Parameters:
        targets: the requested IPs of one burst.

    Returns:
        the share of requests, from 0 to 1, that asked for the IP right
        before or after the previous one.
    """
    in_request_order = sorted(
        targets.items(), key=lambda item: item[1].last_seen
    )
    addresses = [int(ipaddress.IPv4Address(ip)) for ip, _ in in_request_order]
    adjacent_steps = sum(
        abs(current - following) == 1
        for current, following in zip(addresses, addresses[1:])
    )
    return adjacent_steps / max(1, len(addresses) - 1)


class BurstVerdictMixin:
    """
    Judges the bursts that have enough targets. Needs NeighbourMemoryMixin,
    RequestTrackingMixin and self.settings.
    """

    def _evaluate_if_enough_targets(
        self, key: SenderKey, recent_requests: SenderRecentRequests
    ) -> ARPFinding | None:
        """
        Checks the sender's recent requests once they have enough targets.
        To stay cheap, that's at most once per second of traffic, or every
        scan_min_targets new targets.

        Parameters:
            key: the sender's key in self.recent_requests_by_sender.
            recent_requests: the sender's recent requests to check.

        Returns:
            a finding if the burst is worth reporting.
        """
        minimum = self.settings.scan_min_targets
        if len(recent_requests.targets) < minimum:
            return None
        if recent_requests.enough_targets_at is None:
            recent_requests.enough_targets_at = recent_requests.last_seen
        self.pending.add(key)
        if (
            recent_requests.last_seen - recent_requests.evaluated_at >= 1
            or len(recent_requests.targets) % minimum == 0
        ):
            return self._evaluate(
                key, recent_requests, recent_requests.last_seen
            )
        return None

    def _recheck_carried_over_targets(
        self, recent_requests: SenderRecentRequests, burst_start: float
    ) -> None:
        """
        Targets first requested before this burst were judged against an
        older burst, so judge them again against this one.
        """
        for ip, target in recent_requests.targets.items():
            if target.first_seen >= burst_start:
                continue
            target.first_seen = target.last_seen
            target.familiar = self._is_familiar(
                recent_requests.network_id,
                recent_requests.source_mac,
                ip,
                burst_start,
            )
            target.known_on_network = self._is_known_on_network(
                recent_requests.network_id, ip, burst_start
            )

    def _count_burst(
        self, recent_requests: SenderRecentRequests, burst_start: float
    ) -> BurstStats:
        """Counts what is needed to decide if the burst is a scan."""
        targets = recent_requests.targets.values()
        return BurstStats(
            targets=len(targets),
            unfamiliar=sum(not target.familiar for target in targets),
            known_on_network=sum(
                target.known_on_network for target in targets
            ),
            replied=sum(
                target.replied_at >= burst_start for target in targets
            ),
            used=sum(target.used_at >= burst_start for target in targets),
            adjacent_step_ratio=get_adjacent_step_ratio(
                recent_requests.targets
            ),
            source_has_history=self._has_source_history(
                recent_requests.network_id,
                recent_requests.source_mac,
                burst_start,
            ),
        )

    def _is_scan(self, stats: BurstStats) -> bool:
        """
        A scan asks mostly for IPs the device never talked to, and either
        walks the address range in order or asks for a lot of them.
        """
        settings = self.settings
        minimum = settings.scan_min_unfamiliar_targets
        # a device with no history at all only counts when its targets
        # were also never seen on the network
        never_seen = stats.targets - stats.known_on_network
        if not stats.source_has_history and never_seen < minimum:
            return False
        if stats.unfamiliar < minimum:
            return False
        if stats.unfamiliar_ratio < settings.scan_min_unfamiliar_ratio:
            return False
        return (
            stats.adjacent_step_ratio >= settings.scan_ordered_ratio
            or stats.unfamiliar >= settings.scan_broad_targets
        )

    def _get_confidence(
        self,
        recent_requests: SenderRecentRequests,
        stats: BurstStats,
        is_scan: bool,
    ) -> float:
        """
        Rates how sure we are. A larger or more ordered scan gets more, and
        one where most targets were then used gets less.

        Parameters:
            recent_requests: the sender's recent requests being checked.
            stats: the numbers of its burst.
            is_scan: False for an info-only discovery.

        Returns:
            the confidence, from 0 to 1.
        """
        if not is_scan:
            return 0.3
        settings = self.settings
        is_broad = stats.unfamiliar >= settings.scan_broad_targets
        is_ordered = stats.adjacent_step_ratio >= settings.scan_ordered_ratio
        confidence = min(0.95, 0.7 + 0.1 * is_broad + 0.1 * is_ordered)
        used_most_targets = stats.used / stats.targets >= MOSTLY_USED_RATIO
        if used_most_targets:
            confidence -= 0.1
        return get_scan_confidence(
            confidence,
            stats.unfamiliar,
            settings.scan_min_unfamiliar_targets,
            stats.unfamiliar_ratio,
            can_be_confirmed=bool(recent_requests.source_mac)
            and not recent_requests.truncated
            and not used_most_targets,
        )

    def _was_already_reported(
        self,
        recent_requests: SenderRecentRequests,
        is_scan: bool,
        confidence: float,
    ) -> bool:
        """
        Checks if an evidence at least this strong was set recently.

        Parameters:
            recent_requests: the sender's recent requests being checked.
            is_scan: False for an info-only discovery.
            confidence: the confidence of the new finding.

        Returns:
            True if reporting it again would only repeat it.
        """
        cooldown_end = (
            recent_requests.reported_at
            + self.settings.scan_alert_cooldown_seconds
        )
        return (
            recent_requests.last_seen < cooldown_end
            and (recent_requests.reported_scan or not is_scan)
            and confidence <= recent_requests.reported_confidence
        )

    @staticmethod
    def _start_tracking_confirmed_scan(
        recent_requests: SenderRecentRequests, burst_start: float
    ) -> None:
        """
        Replaces the targets of a certain scan with a small running count,
        so a long scan can't fill the memory.
        """
        unfamiliar_targets = (
            (ip, target.uid)
            for ip, target in recent_requests.targets.items()
            if not target.familiar
        )
        recent_requests.progress = ConfirmedScan.start_from_targets(
            unfamiliar_targets,
            burst_start,
            recent_requests.last_seen,
            "unfamiliar ARP targets",
        )
        recent_requests.targets.clear()
        recent_requests.enough_targets_at = None

    def _evaluate(
        self,
        key: SenderKey,
        recent_requests: SenderRecentRequests,
        timestamp: float,
    ) -> ARPFinding | None:
        """
        Decides if the burst is a scan, a large harmless looking discovery,
        or nothing worth reporting.

        Parameters:
            key: the sender's key in self.recent_requests_by_sender.
            recent_requests: the sender's recent requests to decide on.
            timestamp: the current packet time. the decision waits a few
                seconds, to give replies and connections time to show up.

        Returns:
            a finding, or None if there is nothing (new) to report.
        """
        if recent_requests.enough_targets_at is None:
            return None
        wait = self.settings.scan_context_wait_seconds
        if timestamp < recent_requests.enough_targets_at + wait:
            return None
        recent_requests.evaluated_at = recent_requests.last_seen
        burst_start = recent_requests.get_burst_start(
            self.settings.scan_window_seconds
        )
        self._recheck_carried_over_targets(recent_requests, burst_start)
        stats = self._count_burst(recent_requests, burst_start)
        is_scan = self._is_scan(stats)
        self.pending.discard(key)
        if not is_scan and stats.targets < self.settings.scan_broad_targets:
            return None
        confidence = self._get_confidence(recent_requests, stats, is_scan)
        if self._was_already_reported(recent_requests, is_scan, confidence):
            return None

        finding = build_burst_finding(
            self.settings, recent_requests, stats, is_scan, confidence
        )
        recent_requests.reported_at = recent_requests.last_seen
        recent_requests.reported_scan = is_scan
        recent_requests.reported_confidence = confidence
        if is_scan and confidence == 1.0:
            self._start_tracking_confirmed_scan(recent_requests, burst_start)
        return finding
