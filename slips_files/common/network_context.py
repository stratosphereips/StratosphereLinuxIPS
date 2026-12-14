"""Select bounded capture-time network settings across interface changes."""

import ipaddress
import math
import time
from typing import Any, Callable

from slips_files.common.mac import normalize_mac

NETWORK_POLL_GRACE_SECONDS = 10.0


# a private IP is only looked up in the DNS of its network when it belongs
# to 1 network. these limit how much of the network states we read.
MAX_NETWORK_STATES_TO_CHECK = 32
MAX_ADDRESSES_PER_INTERFACE = 64
MAX_DNS_SERVERS_PER_NETWORK = 4
REVERSE_DNS_SCOPE_FIELDS = ("network_id", "mac", "dns_servers")


def build_private_ip_reverse_dns_scope(
    ip: str, network_states: list[dict], mac: str
) -> dict:
    """
    The same private IP can be a different device on every network. So
    before asking for the name of a private IP, we tie the lookup to the
    network the IP is in, the DNS servers of that network and the MAC of
    the device. The answer is only used again for this same network and
    device.

    Parameters:
        ip: the IP to look up.
        network_states: the current settings of each monitored interface.
        mac: the MAC that we saw using this IP.

    Returns:
        {"network_id", "mac", "dns_servers"}. empty when the IP is public,
        its MAC is unknown, or it is in 0 or several connected networks.
    """
    address = ipaddress.ip_address(ip)
    device_mac = normalize_mac(mac)
    if address.is_global or not device_mac:
        return {}
    scopes_by_network_id = {}
    for network_state in network_states[:MAX_NETWORK_STATES_TO_CHECK]:
        if not isinstance(network_state, dict):
            continue
        if not network_state.get("connected"):
            continue
        if not _is_ip_in_network_of_interface(address, network_state):
            continue
        gateway_mac = str(network_state.get("gateway_mac") or "")
        gateway_mac = gateway_mac.strip().lower()
        dns_servers = list(
            dict.fromkeys(network_state.get("dns_servers") or [])
        )[:MAX_DNS_SERVERS_PER_NETWORK]
        if gateway_mac and dns_servers:
            network_id = f"gateway:{gateway_mac}"
            scopes_by_network_id[network_id] = {
                "network_id": network_id,
                "mac": device_mac,
                "dns_servers": dns_servers,
            }
    if len(scopes_by_network_id) != 1:
        return {}
    return next(iter(scopes_by_network_id.values()))


def _is_ip_in_network_of_interface(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    network_state: dict,
) -> bool:
    """
    Parameters:
        address: the private IP.
        network_state: the settings of 1 monitored interface.

    Returns:
        True if the IP is link-local, or is in the local network or in the
        network of any address of the interface.
    """
    if address.is_link_local:
        return True
    networks = [network_state.get("local_network", "")]
    interface_addresses = network_state.get("addresses", [])
    networks.extend(
        interface_address.get("network", "")
        for interface_address in interface_addresses[
            :MAX_ADDRESSES_PER_INTERFACE
        ]
    )
    for network in networks:
        try:
            if address in ipaddress.ip_network(network, strict=False):
                return True
        except ValueError:
            continue
    return False


def is_lookup_in_reverse_dns_scope(lookup: Any, lookup_scope: dict) -> bool:
    """
    Tells if a saved reverse DNS lookup of a private IP was done in the
    same scope as the one we are in now. The same private IP can belong to
    a different device on another network, so a saved name or failure is
    only safe to reuse when the scope matches.

    Parameters:
        lookup: the saved result of an earlier lookup of a private IP.
        lookup_scope: the current scope of the IP, see
            build_private_ip_reverse_dns_scope().

    Returns:
        True if the earlier lookup was done in the same network, with the
        same DNS servers and for the same device. Only then can we use
        its name, or its failure, again.
    """
    if not lookup_scope or not isinstance(lookup, dict):
        return False
    return all(
        lookup.get(field) == lookup_scope.get(field)
        for field in REVERSE_DNS_SCOPE_FIELDS
    )


def was_reverse_dns_looked_up_recently(
    previous_lookup: Any,
    is_public_ip: bool,
    get_lookup_scope: Callable[[], dict],
) -> bool:
    """
    Tells if we should wait before looking up the name of an IP again.

    Parameters:
        previous_lookup: the saved result of the last lookup of the IP.
        is_public_ip: True if the IP is public.
        get_lookup_scope: returns the current scope of a private IP. it is
            only called when needed, because it reads redis.

    Returns:
        True if the retry time of the last lookup didn't come yet. for
        private IPs, the last lookup must also be of the same network and
        device, otherwise it says nothing about the device we see now.
    """
    if not isinstance(previous_lookup, dict):
        return False
    if previous_lookup.get("retry_after", 0) <= time.time():
        return False
    if is_public_ip:
        return True
    return is_lookup_in_reverse_dns_scope(previous_lookup, get_lookup_scope())


def _snapshot_time(state: dict) -> float | None:
    """Read a finite snapshot timestamp from state; return None if invalid."""
    try:
        value = float(state.get("changed_at") or 0)
    except (TypeError, ValueError):
        return None
    return value if math.isfinite(value) else None


def _matches_link(state: dict, flow: Any) -> bool:
    """Return whether flow IP/MAC pairs corroborate the supplied settings."""
    if flow is None or state.get("connected") is False:
        return False
    own_mac = normalize_mac(state.get("mac"))
    gateway_mac = normalize_mac(state.get("gateway_mac"))
    own_ips = {state.get("host_ip")}
    own_ips.update(
        item.get("ip")
        for item in (state.get("addresses") or [])[:64]
        if isinstance(item, dict)
    )
    for ip_field, mac_field, arp_field, other_field in (
        ("saddr", "smac", "src_hw", "daddr"),
        ("daddr", "dmac", "dst_hw", "saddr"),
    ):
        address = getattr(flow, ip_field, "")
        mac = normalize_mac(
            getattr(flow, arp_field, "") or getattr(flow, mac_field, "")
        )
        if not address or not mac:
            continue
        if own_mac and mac == own_mac and address in own_ips:
            return True
        if (
            gateway_mac
            and mac == gateway_mac
            and address == state.get("gateway_ip")
        ):
            try:
                other = ipaddress.ip_address(getattr(flow, other_field, ""))
                subnet = ipaddress.ip_network(
                    state.get("local_network", ""), strict=False
                )
            except ValueError:
                continue
            if other in subnet:
                return True
    return False


def network_state_at(
    state: dict | None, observed_at: float, flow: Any = None
) -> dict | None:
    """Select settings at packet time, resolving corroborated polling delays.

    Parameters:
        state: Current interface settings and at most ten recent snapshots.
        observed_at: Packet's Unix timestamp.
        flow: Optional packet endpoints and Ethernet or ARP hardware addresses.

    Returns:
        Recorded settings, or None when capture-time settings are unknown.
    """
    if not isinstance(state, dict):
        return None
    try:
        timestamp = float(observed_at)
    except (TypeError, ValueError):
        return state
    if not math.isfinite(timestamp):
        return None
    history = state.get("history") or []
    if not isinstance(history, list):
        history = []
    snapshots = sorted(
        (changed_at, index, item)
        for index, item in enumerate([*history[-10:], state])
        if isinstance(item, dict)
        and (changed_at := _snapshot_time(item)) is not None
    )
    previous = [
        item for changed_at, _, item in snapshots if changed_at <= timestamp
    ]
    active = previous[-1] if previous else None
    upcoming = [
        candidate
        for changed_at, _, candidate in snapshots
        if timestamp < changed_at <= timestamp + NETWORK_POLL_GRACE_SECONDS
    ]
    if not upcoming or (active is not None and _matches_link(active, flow)):
        return active
    for candidate in upcoming:
        if _matches_link(candidate, flow):
            return candidate
    return active
