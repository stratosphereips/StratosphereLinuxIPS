"""Learns who talks to whom from answered TCP and UDP connections."""

import ipaddress
from collections import OrderedDict
from typing import Any

from slips_files.common.mac import classify_mac

from .scan_helpers import (
    drop_oldest_entries,
    get_unicast_ip,
    get_unicast_mac,
    is_network_or_broadcast_address,
    is_valid_time,
    is_valid_uid,
)
from .scan_records import Neighbour

SHARED_OR_BAD_MAC_TYPES = {"broadcast", "multicast", "invalid"}
# type_ of the connection flows of zeek and suricata, argus and nfdump
CONNECTION_FLOW_TYPES = {"conn", "argus", "nfdump"}


class ConnectionLearningMixin:
    """
    Makes neighbours familiar from local connections. Needs
    NeighbourMemoryMixin and TargetActivityMixin.
    """

    def _init_connection_learning(self) -> None:
        """Starts without having learned from any connection."""
        # uids of the connections we already learned from
        self.flow_uids: OrderedDict[str, None] = OrderedDict()

    def _are_local_hosts(
        self, network_id: str, network: str, ips: tuple[str, str]
    ) -> bool:
        """
        Checks that both ends of a connection are local devices. Without a
        known subnet, both must have been seen on this network before.

        Parameters:
            network_id: the network the connection was seen on.
            network: the local IPv4 subnet, or an empty string.
            ips: the source and destination IPs.

        Returns:
            True if both are local.
        """
        if not network:
            return all((network_id, ip) in self.nodes for ip in ips)
        subnet = ipaddress.ip_network(network, strict=False)
        if subnet.version != 4:
            return False
        return all(
            ipaddress.ip_address(ip) in subnet
            and not is_network_or_broadcast_address(subnet, ip)
            for ip in ips
        )

    @staticmethod
    def _has_data_in_both_directions(flow: Any) -> bool:
        """
        Checks that the flow is a TCP or UDP connection where both sides
        sent packets and bytes. Empty probes teach us nothing.
        """
        if flow.type_ not in CONNECTION_FLOW_TYPES:
            return False
        if str(flow.proto or "").lower() not in {"tcp", "udp"}:
            return False
        return all(
            int(getattr(flow, counter) or 0) > 0
            for counter in ("spkts", "dpkts", "sbytes", "dbytes")
        )

    def _get_connection_ips(
        self, flow: Any, network_id: str, network: str
    ) -> tuple[str, str] | None:
        """
        Reads the IPs of a connection between two local devices.

        Parameters:
            flow: the connection flow.
            network_id: the network the connection was seen on.
            network: the local IPv4 subnet, or an empty string.

        Returns:
            (source IP, destination IP), or None.
        """
        src = get_unicast_ip(flow.saddr)
        dst = get_unicast_ip(flow.daddr)
        if not src or not dst or src == dst:
            return None
        if not self._are_local_hosts(network_id, network, (src, dst)):
            return None
        return src, dst

    def _get_connection_macs(
        self, flow: Any, network_id: str, src: str, dst: str
    ) -> tuple[str, str] | None:
        """
        Reads the MACs of a connection. Flows without them (argus, nfdump,
        suricata) get the MACs last seen using their IPs.

        Parameters:
            flow: the connection flow.
            network_id: the network the connection was seen on.
            src: the source IP.
            dst: the destination IP.

        Returns:
            (source MAC, destination MAC), or None if one is unknown, or
            they don't belong to two different devices.
        """
        # flows without MACs have "" or False here
        given_macs = (flow.smac or "", flow.dmac or "")
        if any(
            classify_mac(mac) in SHARED_OR_BAD_MAC_TYPES for mac in given_macs
        ):
            return None
        smac, dmac = (
            get_unicast_mac(mac) or self._get_known_mac(network_id, ip)
            for mac, ip in zip(given_macs, (src, dst))
        )
        if not smac or not dmac or smac == dmac:
            return None
        return smac, dmac

    @staticmethod
    def _get_connection_end(flow: Any) -> float | None:
        """
        Returns when the connection ended, or None if its times are broken.
        flow.endtime isn't used, only zeek flows have it as a number.
        """
        start = float(flow.starttime)
        duration = float(flow.dur or 0)
        end = start + duration
        if not all(is_valid_time(value) for value in (start, duration, end)):
            return None
        return end

    def _read_connection(
        self, flow: Any, network_id: str, network: str
    ) -> tuple[Neighbour, Neighbour] | None:
        """
        Refuses flows that can't prove two local devices talked.

        Parameters:
            flow: the connection flow.
            network_id: the network the connection was seen on.
            network: the local IPv4 subnet, or an empty string.

        Returns:
            the connection as seen by each of its two sides, or None if it
            should be ignored.
        """
        if not self._has_data_in_both_directions(flow):
            return None
        if not is_valid_uid(flow.uid) or flow.uid in self.flow_uids:
            return None
        end = self._get_connection_end(flow)
        if end is None:
            return None
        ips = self._get_connection_ips(flow, network_id, network)
        if ips is None:
            return None
        macs = self._get_connection_macs(flow, network_id, *ips)
        if macs is None:
            return None
        (src, dst), (smac, dmac) = ips, macs
        return (
            Neighbour(network_id, smac, src, dst, dmac, end, end),
            Neighbour(network_id, dmac, dst, src, smac, end, end),
        )

    def observe_connection(
        self, flow: Any, network_id: str, network: str = ""
    ) -> None:
        """
        Learns from a local connection that was answered.

        Parameters:
            flow: a connection flow of any input type.
            network_id: the network the connection was seen on.
            network: the local IPv4 subnet if known. if not, both devices
                must have been seen on this network before.
        """
        try:
            sides = self._read_connection(flow, network_id, network)
        except (AttributeError, TypeError, ValueError, OverflowError):
            return
        if sides is None:
            return

        self.flow_uids[flow.uid] = None
        drop_oldest_entries(
            self.flow_uids, self.settings.scan_max_relationships
        )
        for side in sides:
            self._remember_node(
                network_id, side.source_ip, side.source_mac, side.seen
            )
        for side in sides:
            # must run first, it compares with the contact saved before
            self._mark_target_as_used(side)
            self._remember_contact_with_neighbor(side)
