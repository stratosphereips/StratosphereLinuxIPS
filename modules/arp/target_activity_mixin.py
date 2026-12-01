"""
Notes what happens after a device asks for an IP: did the IP reply, and did
the device go on to use it? A scan uses few of the IPs it looks up.
"""

from typing import Any

from .scan_helpers import get_unicast_ip, get_unicast_mac, is_valid_time
from .scan_records import Neighbour


class TargetActivityMixin:
    """
    Updates the requested targets from replies and connections. Needs
    NeighbourMemoryMixin, RequestTrackingMixin, self.settings and
    self.clock.
    """

    def _mark_target_as_used(self, connection: Neighbour) -> None:
        """
        If the device recently asked for this neighbour, notes that it
        really went on to use it.

        Parameters:
            connection: the connection, as seen by the device that asked.
        """
        sender_key = (
            connection.network_id,
            connection.source_mac,
            connection.source_ip,
        )
        recent_requests = self.recent_requests_by_sender.get(sender_key)
        if recent_requests is None:
            return
        target = recent_requests.targets.get(connection.neighbor_ip)
        if target is None:
            return
        latest_allowed = (
            recent_requests.last_seen + self.settings.scan_window_seconds
        )
        if not target.first_seen <= connection.seen <= latest_allowed:
            return
        target.used_at = max(target.used_at, connection.seen)
        if self._has_moved_to_another_mac(
            connection.key, connection.neighbor_mac
        ):
            # the IP moved to another MAC, so it's a new neighbour
            target.familiar = False

    def _mark_target_as_replied(
        self,
        sender_key: tuple[str, str, str],
        target_ip: str,
        target_mac: str,
        timestamp: float,
    ) -> None:
        """
        Finds the request a reply answers and notes when the answer came.

        Parameters:
            sender_key: (network id, MAC, IP) of the device that asked.
            target_ip: the IP that answered.
            target_mac: the MAC that answered.
            timestamp: when the reply was seen.
        """
        recent_requests = self.recent_requests_by_sender.get(sender_key)
        if recent_requests is None:
            return
        target = recent_requests.targets.get(target_ip)
        if target is None:
            return
        latest_allowed = target.last_seen + self.settings.scan_window_seconds
        if not target.first_seen <= timestamp <= latest_allowed:
            return
        target.replied_at = max(target.replied_at, timestamp)
        contact_key = (
            recent_requests.network_id,
            recent_requests.source_mac,
            target_ip,
        )
        if self._has_moved_to_another_mac(contact_key, target_mac):
            # the IP moved to another MAC, so it's a new neighbour
            target.familiar = False

    def note_that_a_requested_ip_was_answered(
        self, flow: Any, network_id: str
    ) -> None:
        """
        Notes that a requested IP answered. A missing reply is never held
        against the sender, slips may simply not have seen it.

        Parameters:
            flow: the ARP reply flow.
            network_id: the network the reply was seen on.
        """
        try:
            timestamp = float(flow.starttime)
            src = get_unicast_ip(flow.saddr)
            dst = get_unicast_ip(flow.daddr)
            smac = get_unicast_mac(flow.src_hw) or get_unicast_mac(flow.smac)
            dmac = get_unicast_mac(flow.dst_hw) or get_unicast_mac(flow.dmac)
            if not src or not is_valid_time(timestamp):
                return
            self.clock = max(self.clock, timestamp)
            self._remember_node(network_id, src, smac, timestamp)
            self._mark_target_as_replied(
                (network_id, dmac, dst), src, smac, timestamp
            )
        except (ValueError, TypeError, AttributeError):
            return
