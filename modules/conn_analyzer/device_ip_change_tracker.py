# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
"""Remembers which IP each MAC uses on every network the computer visits."""

import ipaddress
import math
from collections import OrderedDict
from typing import Any

from modules.flow_alerts.utils import get_network_state_for_flow
from slips_files.core.database.database_manager import DBManager

# only the newest entries of the interface's network history are checked
NETWORK_HISTORY_ENTRIES_TO_CHECK = 10
# ignore very wide subnets, they can't tell 2 networks apart
SHORTEST_SUBNET_PREFIX = 8


class DeviceIPChangeTracker:
    """
    keeps, in memory, the first IPv4 each MAC used during the current visit
    to a network, when slips is running on an interface.

    Why we need it:
        - a laptop that moves from home to the office gets a new IP with the
          same MAC, that's not a device changing IPs.
        - different networks often use the same private ranges, so we tell
          them apart by their router and subnets.
        - coming back to a network starts a new visit, with new IPs.

    How we use it:
        - conn_analyzer creates it in init() and calls
          find_previous_ip_on_this_network() for every private IPv4 source.
        - if it can't tell which network the flow belongs to, conn_analyzer
          does its usual check using the db instead.
        - all its dicts are limited, the least recently used entry is dropped
          first. nothing is saved to disk or redis.
    """

    MAX_FIRST_IPS = 4096
    MAX_CHECKED_IPS = 8192
    MAX_NETWORKS = 64

    def __init__(self, db: DBManager) -> None:
        """
        Parameters:
            db: used to read the interface's network settings.
        """
        self.db = db
        # {(interface, router, subnets, visit start, mac): (flow time, ip)}
        self.first_ip_of_each_mac: OrderedDict[tuple, tuple[float, str]] = (
            OrderedDict()
        )
        # {(interface, router, subnets, visit start, mac, ip): None}
        self.checked_mac_ips: OrderedDict[tuple, None] = OrderedDict()
        # {(interface, router, subnets): when the current visit started}
        self.network_visit_starts: OrderedDict[tuple, float] = OrderedDict()

    @staticmethod
    def get_router_and_subnets(
        network_state: dict[str, Any],
    ) -> tuple[str, tuple[str, ...]] | None:
        """
        a network is recognized by its router and its IPv4 subnets.

        Parameters:
            network_state: the interface settings at some point in time.

        Returns:
            (router mac or ip, sorted subnets), or None if either is missing.
        """
        router = str(
            network_state.get("gateway_mac")
            or network_state.get("gateway_ip")
            or ""
        ).lower()
        cidrs = [network_state.get("local_network", "")]
        cidrs.extend(
            address.get("network", "")
            for address in network_state.get("addresses", [])
            if isinstance(address, dict)
        )
        subnets = set()
        for cidr in cidrs:
            try:
                subnet = ipaddress.ip_network(cidr, strict=False)
            except (TypeError, ValueError):
                continue
            if (
                isinstance(subnet, ipaddress.IPv4Network)
                and subnet.prefixlen >= SHORTEST_SUBNET_PREFIX
            ):
                subnets.add(str(subnet))
        if not (router and subnets):
            return None
        return router, tuple(sorted(subnets))

    @staticmethod
    def _is_host_ip_of_subnets(ip: str, subnets: tuple[str, ...]) -> bool:
        """
        Parameters:
            ip: the source IP of the flow.
            subnets: the subnets of the current network.

        Returns:
            True if a device can have this IP in one of the subnets, so it
            isn't the network or broadcast address.
        """
        ip_obj = ipaddress.ip_address(ip)
        for subnet in map(ipaddress.ip_network, subnets):
            if ip_obj not in subnet:
                continue
            # /31 and /32 have no network or broadcast address
            if subnet.prefixlen >= 31:
                return True
            if ip_obj not in {
                subnet.network_address,
                subnet.broadcast_address,
            }:
                return True
        return False

    @staticmethod
    def _is_flow_from_router(flow: Any, network_state: dict[str, Any]) -> bool:
        """
        the router forwards traffic of many IPs with its own MAC.

        Parameters:
            flow: the flow's source IP and MAC are checked.
            network_state: the interface settings at the time of the flow.
        """
        router_mac = str(network_state.get("gateway_mac") or "").lower()
        return (
            flow.smac.lower() == router_mac
            or flow.saddr == network_state.get("gateway_ip")
        )

    @staticmethod
    def _read_flow_time(flow: Any) -> float | None:
        """
        Parameters:
            flow: the flow with a start time.

        Returns:
            the start time as a number, or None if it can't be read.
        """
        try:
            flow_time = float(flow.starttime)
        except (AttributeError, TypeError, ValueError):
            return None
        if not math.isfinite(flow_time):
            return None
        return flow_time

    def _get_last_time_we_left_the_network(
        self,
        current_network_state: dict[str, Any],
        router_and_subnets: tuple[str, tuple[str, ...]],
        flow_time: float,
    ) -> float:
        """
        looks in the interface history for the last disconnection or other
        network that happened before the flow.

        Parameters:
            current_network_state: the current settings with their history.
            router_and_subnets: the network the flow belongs to.
            flow_time: when the flow started.

        Returns:
            the time of that change, or 0 if there is none.
        """
        history = current_network_state.get("history", [])
        if not isinstance(history, list):
            return 0.0

        last_time_left = 0.0
        for old_state in history[-NETWORK_HISTORY_ENTRIES_TO_CHECK:]:
            if not isinstance(old_state, dict):
                continue
            try:
                changed_at = float(old_state.get("changed_at", 0))
            except (TypeError, ValueError):
                continue
            if not math.isfinite(changed_at) or changed_at > flow_time:
                continue
            if (
                old_state.get("connected") is False
                or self.get_router_and_subnets(old_state) != router_and_subnets
            ):
                last_time_left = max(last_time_left, changed_at)
        return last_time_left

    @staticmethod
    def _save_with_limit(
        entries: OrderedDict, entry_key: tuple, entry: Any, max_entries: int
    ) -> None:
        """
        saves the entry as the most recently used one, and drops the least
        recently used one if the dict is too big.

        Parameters:
            entries: one of the limited dicts of this class.
            entry_key: where to save the entry.
            entry: what to save.
            max_entries: the size limit of the dict.
        """
        entries[entry_key] = entry
        entries.move_to_end(entry_key)
        if len(entries) > max_entries:
            entries.popitem(last=False)

    def _get_visit_start(
        self,
        network_on_interface: tuple,
        last_time_left: float,
        flow_time: float,
    ) -> float:
        """
        the history is short, so we also remember when each visit started.

        Parameters:
            network_on_interface: (interface, router, subnets).
            last_time_left: the last time the history shows we weren't on
                this network, before the flow.
            flow_time: when the flow started.

        Returns:
            the start of the visit the flow belongs to.
        """
        saved_start = self.network_visit_starts.get(network_on_interface, 0.0)
        visit_start = last_time_left
        if saved_start <= flow_time:
            visit_start = max(visit_start, saved_start)

        # a delayed flow of an older visit must not move the start backwards
        if visit_start >= saved_start:
            self._save_with_limit(
                self.network_visit_starts,
                network_on_interface,
                visit_start,
                self.MAX_NETWORKS,
            )
        return visit_start

    def _get_first_ip_of_mac(
        self, mac_on_visit: tuple, flow_time: float, ip: str
    ) -> str:
        """
        compares the IP with the first one this MAC used in this visit, and
        only does that once per IP.

        Parameters:
            mac_on_visit: (interface, router, subnets, visit start, mac).
            flow_time: when the flow started.
            ip: the source IP of the flow.

        Returns:
            the first IP of the MAC, or an empty string if there is nothing
            new to compare with.
        """
        first_seen = self.first_ip_of_each_mac.get(mac_on_visit)
        if first_seen:
            self.first_ip_of_each_mac.move_to_end(mac_on_visit)
            first_time, first_ip = first_seen
            # long connections are logged late, this one is older than what
            # we have, so it becomes the first
            if flow_time < first_time:
                self._save_with_limit(
                    self.first_ip_of_each_mac,
                    mac_on_visit,
                    (flow_time, ip),
                    self.MAX_FIRST_IPS,
                )
                return ""

        mac_and_ip = (*mac_on_visit, ip)
        if mac_and_ip in self.checked_mac_ips:
            self.checked_mac_ips.move_to_end(mac_and_ip)
            return ""
        self._save_with_limit(
            self.checked_mac_ips, mac_and_ip, None, self.MAX_CHECKED_IPS
        )

        self._save_with_limit(
            self.first_ip_of_each_mac,
            mac_on_visit,
            first_seen or (flow_time, ip),
            self.MAX_FIRST_IPS,
        )
        if not first_seen:
            return ""
        return first_seen[1]

    @staticmethod
    def _are_both_ips_of_this_computer(
        flow: Any, network_state: dict[str, Any], first_ip: str
    ) -> bool:
        """
        our own interface can have several IPs at the same time.

        Parameters:
            flow: the flow's source IP and MAC are checked.
            network_state: the interface settings at the time of the flow.
            first_ip: the first IP the MAC used.
        """
        assigned_ips = {
            address.get("ip")
            for address in network_state.get("addresses", [])
            if isinstance(address, dict)
        }
        own_mac = str(network_state.get("mac") or "").lower()
        return (
            flow.smac.lower() == own_mac
            and {first_ip, flow.saddr} <= assigned_ips
        )

    def find_previous_ip_on_this_network(self, flow: Any) -> tuple[bool, str]:
        """
        compares the IP of the flow's MAC only with what it used during the
        same visit to the same network.

        Parameters:
            flow: a flow with a private IPv4 source and a MAC.

        Returns:
            (was the flow handled here, the other IP of this MAC if the
            flow is suspicious or an empty string).
            handled is False when we don't know the flow's network.
        """
        current_network_state = self.db.get_network_state(flow.interface)
        if not isinstance(current_network_state, dict):
            return False, ""
        network_state = get_network_state_for_flow(
            self.db, flow, current_network_state
        )
        if not network_state:
            return False, ""
        if network_state.get("connected") is False:
            return True, ""

        router_and_subnets = self.get_router_and_subnets(network_state)
        if not router_and_subnets:
            return False, ""
        subnets = router_and_subnets[1]
        if not self._is_host_ip_of_subnets(flow.saddr, subnets):
            return False, ""
        if self._is_flow_from_router(flow, network_state):
            return True, ""

        flow_time = self._read_flow_time(flow)
        if flow_time is None:
            return False, ""

        network_on_interface = (flow.interface, *router_and_subnets)
        last_time_left = self._get_last_time_we_left_the_network(
            current_network_state, router_and_subnets, flow_time
        )
        visit_start = self._get_visit_start(
            network_on_interface, last_time_left, flow_time
        )
        mac_on_visit = (
            *network_on_interface,
            visit_start,
            flow.smac.lower(),
        )

        first_ip = self._get_first_ip_of_mac(
            mac_on_visit, flow_time, flow.saddr
        )
        if not first_ip or first_ip == flow.saddr:
            return True, ""
        if self._are_both_ips_of_this_computer(flow, network_state, first_ip):
            return True, ""
        return True, first_ip
