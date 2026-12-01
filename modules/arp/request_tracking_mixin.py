"""Groups the recent ARP requests of each device into bursts."""

import ipaddress
import math
from collections import OrderedDict
from typing import Any

from .scan_findings import build_continuation_finding
from .scan_helpers import (
    drop_oldest_entries,
    get_unicast_ip,
    get_unicast_mac,
    is_network_or_broadcast_address,
    is_valid_time,
    is_valid_uid,
)
from .scan_records import (
    ARPFinding,
    ARPRequest,
    GroupKey,
    RequestGroup,
    Target,
)


def read_arp_request(
    flow: Any, network_id: str, profileid: str, twid: str, network: str
) -> ARPRequest | None:
    """
    Picks what the detector needs out of an ARP request.

    Parameters:
        flow: the ARP flow.
        network_id: the network the request was seen on.
        profileid: the profile of the device sending the request.
        twid: the timewindow of the request.
        network: the local subnet, or an empty string.

    Returns:
        the request, or None if it can't be part of a scan.
    """
    try:
        timestamp = float(flow.starttime)
        src = get_unicast_ip(flow.saddr)
        dst = get_unicast_ip(flow.daddr)
        mac = get_unicast_mac(flow.src_hw) or get_unicast_mac(flow.smac)
        if "request" not in flow.operation:
            return None
        if not src or not dst or src == dst:
            return None
        if not is_valid_time(timestamp) or not is_valid_uid(flow.uid):
            return None
        if network:
            subnet = ipaddress.ip_network(network, strict=False)
            if subnet.version == 4 and is_network_or_broadcast_address(
                subnet, dst
            ):
                return None
    except (TypeError, ValueError, AttributeError):
        return None
    return ARPRequest(
        timestamp=timestamp,
        src_ip=src,
        dst_ip=dst,
        src_mac=mac,
        uid=flow.uid,
        interface=flow.interface,
        network_id=network_id,
        profileid=profileid,
        twid=twid,
    )


class RequestTrackingMixin:
    """
    Keeps one group of recent requests per device. Needs
    NeighbourMemoryMixin, BurstVerdictMixin, self.settings, self.clock and
    self.evictions.
    """

    def _init_request_tracking(self) -> None:
        """Starts without any request."""
        # the recent requests of each device, least recently used first
        self.groups: OrderedDict[GroupKey, RequestGroup] = OrderedDict()
        # groups with enough targets that are waiting for a decision
        self.pending: set[GroupKey] = set()

    def process_request(
        self,
        flow: Any,
        network_id: str,
        profileid: str,
        twid: str,
        network: str = "",
    ) -> list[ARPFinding]:
        """
        Adds one ARP request to its sender's burst, and checks whether the
        sender now looks like it's scanning.

        Parameters:
            flow: the ARP flow.
            network_id: the network the request was seen on.
            profileid: the profile of the sender, the evidence goes to it.
            twid: the timewindow of the request, the evidence goes to it.
            network: the local subnet, used to skip its broadcast address.

        Returns:
            the findings to set evidence for. most requests give none.
        """
        request = read_arp_request(flow, network_id, profileid, twid, network)
        if request is None:
            return []

        timestamp = request.timestamp
        sender = request.src_mac or f"ip:{request.src_ip}"
        key = (network_id, sender, request.src_ip)
        group = self.groups.get(key)
        if group is not None and group.progress:
            if timestamp < group.progress.started:
                return []

            cooldown = self.settings.scan_alert_cooldown_seconds
            if timestamp - group.progress.last < cooldown:
                return self._continue_confirmed_scan(key, group, request)

            # the confirmed scan went quiet, judge the next burst afresh
            del self.groups[key]
            group = None

        findings = []
        if group is None:
            group = self._create_group(key, request)

        elif timestamp < group.last_seen - self.settings.scan_window_seconds:
            # too late to belong to the current burst
            return []
        else:
            findings.append(
                self._prepare_group_for_new_request(key, group, timestamp)
            )
        self._mark_group_as_used(key, group, request)
        self._remember_node(
            network_id, request.src_ip, request.src_mac, timestamp
        )
        self._add_target(group, request)
        self._drop_oldest_groups()
        findings.append(self._evaluate_if_enough_targets(key, group))
        return [finding for finding in findings if finding]

    def _create_group(
        self, key: GroupKey, request: ARPRequest
    ) -> RequestGroup:
        """Starts tracking the requests of a device we have no group for."""
        group = RequestGroup(
            network_id=request.network_id,
            source_mac=request.src_mac,
            profileid=request.profileid,
            twid=request.twid,
            interface=request.interface,
            last_seen=request.timestamp,
            started_at=request.timestamp,
        )
        self.groups[key] = group
        return group

    def _mark_group_as_used(
        self, key: GroupKey, group: RequestGroup, request: ARPRequest
    ) -> None:
        """
        Marks the group as just used, and points it at the profile and
        timewindow of its latest request so evidence lands there.
        """
        group.last_seen = max(request.timestamp, group.last_seen)
        group.profileid, group.twid = request.profileid, request.twid
        self.groups.move_to_end(key)
        self.clock = max(self.clock, request.timestamp)

    def _continue_confirmed_scan(
        self, key: GroupKey, group: RequestGroup, request: ARPRequest
    ) -> list[ARPFinding]:
        """
        Counts one more request of a confirmed scan. Only a count is kept,
        so a long scan can't fill the memory.

        Parameters:
            key: the key of the group in self.groups.
            group: the group of the scanning device.
            request: the new request.

        Returns:
            one finding when the scan reaches the next milestone.
        """
        progress = group.progress
        self._mark_group_as_used(key, group, request)
        if not self._is_familiar(
            request.network_id,
            request.src_mac,
            request.dst_ip,
            progress.started,
        ):
            progress.observe(request.dst_ip, request.uid, request.timestamp)
        if not progress.is_due():
            return []
        count = progress.counter.estimate()
        progress.mark_reported()
        return [build_continuation_finding(request, progress, count)]

    def _prepare_group_for_new_request(
        self, key: GroupKey, group: RequestGroup, timestamp: float
    ) -> ARPFinding | None:
        """
        Decides on the last burst if it's over, and removes old targets.

        Parameters:
            key: the key of the group in self.groups.
            group: the group the request belongs to.
            timestamp: the time of the new request.

        Returns:
            a finding if the burst that just ended is worth reporting.
        """
        finding = None
        quiet_time = timestamp - group.last_seen
        if quiet_time > self.settings.scan_context_wait_seconds:
            finding = self._evaluate(key, group, timestamp)

        self._expire_old_targets(group, timestamp)
        if not group.targets:
            # nothing recent is left, so a new burst starts here
            group.started_at = timestamp
            group.enough_targets_at = None
            group.truncated = False
        return finding

    def _expire_old_targets(
        self, group: RequestGroup, timestamp: float
    ) -> None:
        """
        Removes targets too old for the current burst. Each one expires on
        its own, so old requests can't make a new burst look bigger.

        Parameters:
            group: the group to clean.
            timestamp: the time of the request being added.
        """
        now = max(group.last_seen, timestamp)
        if now <= group.next_expiry_at:
            return
        window = self.settings.scan_window_seconds
        for ip in list(group.targets):
            if group.targets[ip].last_seen < now - window:
                del group.targets[ip]
        group.next_expiry_at = min(
            (target.last_seen + window for target in group.targets.values()),
            default=math.inf,
        )

    def _add_target(self, group: RequestGroup, request: ARPRequest) -> None:
        """
        Adds the requested IP to the group, or refreshes it if the device
        already asked for it in this burst.
        """
        dst = request.dst_ip
        window = self.settings.scan_window_seconds
        previous = group.targets.get(dst)
        if previous is None:
            burst_start = group.get_burst_start(window)
            group.targets[dst] = Target(
                first_seen=request.timestamp,
                last_seen=request.timestamp,
                uid=request.uid,
                familiar=self._is_familiar(
                    request.network_id, request.src_mac, dst, burst_start
                ),
                known_on_network=self._is_known_on_network(
                    request.network_id, dst, burst_start
                ),
            )
        elif request.timestamp >= previous.last_seen:
            previous.last_seen, previous.uid = request.timestamp, request.uid
            group.targets.move_to_end(dst)
        if drop_oldest_entries(group.targets, self.settings.scan_max_targets):
            group.truncated = True
        group.next_expiry_at = min(
            group.next_expiry_at, request.timestamp + window
        )

    def _drop_oldest_groups(self) -> None:
        """Makes room by forgetting the devices that were quiet the longest."""
        for dropped in drop_oldest_entries(
            self.groups, self.settings.scan_max_sources
        ):
            self.pending.discard(dropped)
            self.evictions += 1

    def _forget_quiet_groups(self, timestamp: float) -> None:
        """Removes the groups that can't affect any future finding."""
        max_quiet_time = max(
            self.settings.scan_window_seconds,
            self.settings.scan_alert_cooldown_seconds,
        )
        for key, group in list(self.groups.items()):
            if timestamp - group.last_seen > max_quiet_time:
                del self.groups[key]
                self.pending.discard(key)
