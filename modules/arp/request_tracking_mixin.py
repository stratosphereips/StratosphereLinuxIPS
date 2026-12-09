"""Keeps each sender's recent ARP requests and splits them into bursts."""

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
    SenderKey,
    SenderRecentRequests,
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
    Keeps the recent requests of each sender. Needs NeighbourMemoryMixin,
    BurstVerdictMixin, self.settings, self.clock and self.evictions.
    """

    def _init_request_tracking(self) -> None:
        """Starts without any request."""
        # the recent requests of each device, least recently used first
        self.recent_requests_by_sender: OrderedDict[
            SenderKey, SenderRecentRequests
        ] = OrderedDict()
        # senders with enough targets that are waiting for a decision
        self.pending: set[SenderKey] = set()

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
        recent_requests = self.recent_requests_by_sender.get(key)
        if recent_requests is not None and recent_requests.progress:
            if timestamp < recent_requests.progress.first_flow_time:
                return []

            cooldown = self.settings.scan_alert_cooldown_seconds
            if timestamp - recent_requests.progress.last_flow_time < cooldown:
                return self._continue_confirmed_scan(
                    key, recent_requests, request
                )

            # the confirmed scan went quiet, judge the next burst afresh
            del self.recent_requests_by_sender[key]
            recent_requests = None

        findings = []
        if recent_requests is None:
            recent_requests = self._create_recent_requests(key, request)

        elif (
            timestamp
            < recent_requests.last_seen - self.settings.scan_window_seconds
        ):
            # too late to belong to the current burst
            return []
        else:
            findings.append(
                self._prepare_recent_requests_for_new_request(
                    key, recent_requests, timestamp
                )
            )
        self._mark_recent_requests_as_used(key, recent_requests, request)
        self._remember_node(
            network_id, request.src_ip, request.src_mac, timestamp
        )
        self._add_target(recent_requests, request)
        self._drop_oldest_recent_requests()
        findings.append(self._evaluate_if_enough_targets(key, recent_requests))
        return [finding for finding in findings if finding]

    def _create_recent_requests(
        self, key: SenderKey, request: ARPRequest
    ) -> SenderRecentRequests:
        """Starts tracking a sender that we have no recent requests for."""
        recent_requests = SenderRecentRequests(
            network_id=request.network_id,
            source_mac=request.src_mac,
            profileid=request.profileid,
            twid=request.twid,
            interface=request.interface,
            last_seen=request.timestamp,
            started_at=request.timestamp,
        )
        self.recent_requests_by_sender[key] = recent_requests
        return recent_requests

    def _mark_recent_requests_as_used(
        self,
        key: SenderKey,
        recent_requests: SenderRecentRequests,
        request: ARPRequest,
    ) -> None:
        """
        Marks the sender's recent requests as just used, and points them at
        the profile and timewindow of the latest one so evidence lands there.
        """
        recent_requests.last_seen = max(
            request.timestamp, recent_requests.last_seen
        )
        recent_requests.profileid = request.profileid
        recent_requests.twid = request.twid
        self.recent_requests_by_sender.move_to_end(key)
        self.clock = max(self.clock, request.timestamp)

    def _continue_confirmed_scan(
        self,
        key: SenderKey,
        recent_requests: SenderRecentRequests,
        request: ARPRequest,
    ) -> list[ARPFinding]:
        """
        Counts one more request of a confirmed scan. Only a count is kept,
        so a long scan can't fill the memory.

        Parameters:
            key: the sender's key in self.recent_requests_by_sender.
            recent_requests: the recent requests of the scanning sender.
            request: the new request.

        Returns:
            one finding when the scan reaches the next milestone.
        """
        progress = recent_requests.progress
        self._mark_recent_requests_as_used(key, recent_requests, request)
        if not self._is_familiar(
            request.network_id,
            request.src_mac,
            request.dst_ip,
            progress.first_flow_time,
        ):
            progress.add_target(request.dst_ip, request.uid, request.timestamp)
        if not progress.has_reached_next_milestone():
            return []
        count = progress.distinct_targets.estimate()
        progress.raise_next_milestone()
        return [build_continuation_finding(request, progress, count)]

    def _prepare_recent_requests_for_new_request(
        self,
        key: SenderKey,
        recent_requests: SenderRecentRequests,
        timestamp: float,
    ) -> ARPFinding | None:
        """
        Decides on the last burst if it's over, and removes old targets.

        Parameters:
            key: the sender's key in self.recent_requests_by_sender.
            recent_requests: those of the sender of the new request.
            timestamp: the time of the new request.

        Returns:
            a finding if the burst that just ended is worth reporting.
        """
        finding = None
        quiet_time = timestamp - recent_requests.last_seen
        if quiet_time > self.settings.scan_context_wait_seconds:
            finding = self._evaluate(key, recent_requests, timestamp)

        self._expire_old_targets(recent_requests, timestamp)
        if not recent_requests.targets:
            # nothing recent is left, so a new burst starts here
            recent_requests.started_at = timestamp
            recent_requests.enough_targets_at = None
            recent_requests.truncated = False
        return finding

    def _expire_old_targets(
        self, recent_requests: SenderRecentRequests, timestamp: float
    ) -> None:
        """
        Removes targets too old for the current burst. Each one expires on
        its own, so old requests can't make a new burst look bigger.

        Parameters:
            recent_requests: the sender's recent requests to clean.
            timestamp: the time of the request being added.
        """
        now = max(recent_requests.last_seen, timestamp)
        if now <= recent_requests.next_expiry_at:
            return
        window = self.settings.scan_window_seconds
        for ip in list(recent_requests.targets):
            if recent_requests.targets[ip].last_seen < now - window:
                del recent_requests.targets[ip]
        recent_requests.next_expiry_at = min(
            (
                target.last_seen + window
                for target in recent_requests.targets.values()
            ),
            default=math.inf,
        )

    def _add_target(
        self, recent_requests: SenderRecentRequests, request: ARPRequest
    ) -> None:
        """
        Adds the requested IP to the sender's recent requests, or refreshes
        it if the sender already asked for it in this burst.
        """
        dst = request.dst_ip
        window = self.settings.scan_window_seconds
        previous = recent_requests.targets.get(dst)
        if previous is None:
            burst_start = recent_requests.get_burst_start(window)
            recent_requests.targets[dst] = Target(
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
            recent_requests.targets.move_to_end(dst)
        if drop_oldest_entries(
            recent_requests.targets, self.settings.scan_max_targets
        ):
            recent_requests.truncated = True
        recent_requests.next_expiry_at = min(
            recent_requests.next_expiry_at, request.timestamp + window
        )

    def _drop_oldest_recent_requests(self) -> None:
        """Makes room by forgetting the devices that were quiet the longest."""
        for dropped in drop_oldest_entries(
            self.recent_requests_by_sender, self.settings.scan_max_sources
        ):
            self.pending.discard(dropped)
            self.evictions += 1

    def _forget_quiet_recent_requests(self, timestamp: float) -> None:
        """Removes the recent requests that can't affect any future finding."""
        max_quiet_time = max(
            self.settings.scan_window_seconds,
            self.settings.scan_alert_cooldown_seconds,
        )
        for key, recent_requests in list(
            self.recent_requests_by_sender.items()
        ):
            if timestamp - recent_requests.last_seen > max_quiet_time:
                del self.recent_requests_by_sender[key]
                self.pending.discard(key)
