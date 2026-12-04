"""Tells which network a connection was on, which computers are local, and
how to recognize the same device again."""

import ipaddress
import time
from collections import OrderedDict
from collections.abc import Iterator
from typing import Any

from slips_files.common.mac import classify_mac, normalize_mac

NETWORK_STATE_CACHE_SECONDS = 5
MAX_CACHED_INTERFACES = 16
MAC_ID_CACHE_SECONDS = 60
# shorter, the MAC may become known soon
IP_ID_CACHE_SECONDS = 5
MAX_CACHED_DEVICE_IDS = 4096
SINGLE_DEVICE_MAC_TYPES = {"locally_administered", "universally_administered"}


class DeviceIdentifier:
    """
    Answers 4 questions about a connection: which network it was on, whether
    it is a broadcast, whether an IP is a computer on our local network, and
    which id to save that computer under ("mac:..." or "ip:...").

    Why we need it:
        - IPs change, so what we learned about a computer is saved under its
          MAC when we know it, and under its IP when we don't.
        - the same private IP in 2 different networks is not the same computer,
          so everything is also separated by network (gateway MAC and local
          network). old pcaps and zeek files get an id of this run only.

    How we use it:
        - the module creates one in init() and asks it about every connection
          before checking it.
        - what it reads from the db is cached for a few seconds, so we don't
          query redis for every flow.
    """

    def __init__(
        self,
        db: Any,
        is_live_capture: bool,
        interfaces: list[str],
        this_run_network_id: str,
    ) -> None:
        """
        Parameters:
            db: the slips database.
            is_live_capture: True for an interface or a growing zeek dir.
            interfaces: the interfaces slips listens on.
            this_run_network_id: used when the network is unknown, so that
                nothing is shared with other runs.
        """
        self.db = db
        self.is_live_capture = is_live_capture
        self.interfaces = interfaces
        self.this_run_network_id = this_run_network_id
        # {interface: (time when it expires, network state)}
        self.cached_network_states: OrderedDict = OrderedDict()
        # {(network id, ip, mac, is current): (expiry time, device id)}
        self.cached_device_ids: OrderedDict = OrderedDict()

    def get_network_context(
        self, interface: str, timestamp: float
    ) -> tuple[str, dict, bool]:
        """
        Parameters:
            interface: where the connection was seen.
            timestamp: when it started.

        Returns:
            (network id, network details at that time, whether those are
            the details of the network right now).
        """
        if not self.is_live_capture:
            return self.this_run_network_id, {}, False
        if interface == "default" and len(self.interfaces) == 1:
            interface = self.interfaces[0]
        state = self._get_cached_network_state(interface)
        is_current = timestamp >= float(state.get("changed_at") or 0)
        if not is_current:
            state = self._find_network_state_at(state, timestamp)
        gateway = normalize_mac(state.get("gateway_mac"))
        network_id = (
            f"gateway:{gateway}:{state.get('local_network', '')}"
            if gateway
            else self.this_run_network_id
        )
        return network_id, state, is_current

    def _get_cached_network_state(self, interface: str) -> dict:
        """
        Parameters:
            interface: a monitored interface.

        Returns:
            its network details, read from the database at most every few
            seconds.
        """
        now = time.monotonic()
        cached = self.cached_network_states.get(interface)
        if cached is not None and cached[0] > now:
            return cached[1]
        state = self.db.get_network_state(interface) or {}
        if not isinstance(state, dict):
            state = {}
        self.cached_network_states[interface] = (
            now + NETWORK_STATE_CACHE_SECONDS,
            state,
        )
        if len(self.cached_network_states) > MAX_CACHED_INTERFACES:
            self.cached_network_states.popitem(last=False)
        return state

    @staticmethod
    def _find_network_state_at(state: dict, timestamp: float) -> dict:
        """
        Used for a connection older than the latest network change.

        Parameters:
            state: current network details, with their history.
            timestamp: when the connection started.

        Returns:
            the details that applied then, or an empty dict.
        """
        earlier_states = [
            item
            for item in state.get("history", [])
            if isinstance(item, dict)
            and float(item.get("changed_at") or 0) <= timestamp
        ]
        return max(
            earlier_states,
            key=lambda item: float(item.get("changed_at") or 0),
            default={},
        )

    @staticmethod
    def _get_local_networks(
        state: dict,
    ) -> Iterator[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        """
        Parameters:
            state: network details.

        Returns:
            every valid local network listed in them.
        """
        cidrs = [state.get("local_network", "")] + [
            item.get("network", "")
            for item in state.get("addresses", [])
            if isinstance(item, dict)
        ]
        for cidr in cidrs:
            try:
                yield ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                continue

    @staticmethod
    def _is_network_or_broadcast_address(
        address: ipaddress.IPv4Address | ipaddress.IPv6Address,
        network: ipaddress.IPv4Network | ipaddress.IPv6Network,
    ) -> bool:
        """
        Parameters:
            address: an IP.
            network: a local network.

        Returns:
            True if the IP stands for the network itself or for everyone in
            it, not for one computer.
        """
        return (
            network.version == 4
            and network.prefixlen < 31
            and address in {network.network_address, network.broadcast_address}
        )

    def is_broadcast_on_local_network(
        self, ips: tuple[str, ...], state: dict
    ) -> bool:
        """
        Parameters:
            ips: the IPs of a connection.
            state: network details at that time.

        Returns:
            True if one of them is the network or broadcast IP of the main
            local network.
        """
        try:
            network = ipaddress.ip_network(
                state.get("local_network", ""), strict=False
            )
        except ValueError:
            return False
        return any(
            self._is_network_or_broadcast_address(
                ipaddress.ip_address(ip), network
            )
            for ip in ips
        )

    def is_local_host(self, ip: str, state: dict) -> bool:
        """
        Parameters:
            ip: the IP to check.
            state: network details at that time.

        Returns:
            True for a computer on a monitored network. In recorded traffic,
            any private IP counts.
        """
        address = ipaddress.ip_address(ip)
        if (
            address.is_multicast
            or address.is_unspecified
            or address.is_loopback
        ):
            return False
        if not self.is_live_capture:
            return address.is_private and not address.is_reserved
        for network in self._get_local_networks(state):
            if address in network:
                return not self._is_network_or_broadcast_address(
                    address, network
                )
        return False

    def get_device_id(
        self,
        ip: str,
        mac: str,
        network_id: str,
        state: dict,
        is_current: bool,
    ) -> str:
        """
        A MAC is only used for a local device. For remote ones it would be
        the router's.

        Parameters:
            ip: the device's IP.
            mac: its MAC from the flow, may be empty.
            network_id: which network the connection was on.
            state: network details at that time.
            is_current: whether the database's current MAC of this IP can
                be trusted for this connection.

        Returns:
            "mac:..." when the device's MAC is known, otherwise "ip:...".
        """
        id_by_ip = f"ip:{ip}"
        if not self._is_on_local_network(ip, state):
            return id_by_ip
        mac = normalize_mac(mac)
        cache_key = network_id, ip, mac, is_current
        cached = self.cached_device_ids.get(cache_key)
        if cached and cached[0] > time.monotonic():
            return cached[1]
        if not mac and is_current:
            mac = normalize_mac(
                self.db.get_mac_addr_from_profile(f"profile_{ip}")
            )
        is_own_mac = classify_mac(
            mac
        ) in SINGLE_DEVICE_MAC_TYPES and mac != normalize_mac(
            state.get("gateway_mac")
        )
        device_id = f"mac:{mac}" if is_own_mac else id_by_ip
        self._cache_device_id(cache_key, device_id)
        return device_id

    def _is_on_local_network(self, ip: str, state: dict) -> bool:
        """
        Parameters:
            ip: the IP to check.
            state: network details.

        Returns:
            True if the IP is on a local network or only valid on this link.
        """
        address = ipaddress.ip_address(ip)
        try:
            network = ipaddress.ip_network(
                state.get("local_network", ""), strict=False
            )
            is_local = address in network or address.is_link_local
        except ValueError:
            is_local = False
        if self.is_live_capture:
            return is_local or self.is_local_host(ip, state)
        return is_local

    def _cache_device_id(self, cache_key: tuple, device_id: str) -> None:
        """
        Parameters:
            cache_key: what the id was worked out from.
            device_id: the result.
        """
        seconds = (
            MAC_ID_CACHE_SECONDS
            if device_id.startswith("mac:")
            else IP_ID_CACHE_SECONDS
        )
        self.cached_device_ids[cache_key] = (
            time.monotonic() + seconds,
            device_id,
        )
        self.cached_device_ids.move_to_end(cache_key)
        if len(self.cached_device_ids) > MAX_CACHED_DEVICE_IDS:
            self.cached_device_ids.popitem(last=False)
