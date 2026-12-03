"""Small checks and helpers shared by the parts of ARP scan detection."""

import ipaddress
import math
from collections import OrderedDict
from typing import Any

from slips_files.common.mac import classify_mac, normalize_mac

SECONDS_PER_DAY = 86400
MAX_UID_LENGTH = 256
SINGLE_DEVICE_MAC_TYPES = {"universally_administered", "locally_administered"}


def get_unicast_mac(value: Any) -> str:
    """
    Cleans up a MAC address, refusing broadcast, multicast and invalid ones.

    Parameters:
        value: the MAC address to check.

    Returns:
        the MAC in the format slips uses, or an empty string.
    """
    if classify_mac(value) in SINGLE_DEVICE_MAC_TYPES:
        return normalize_mac(value)
    return ""


def get_unicast_ip(value: Any) -> str:
    """
    Accepts only an IPv4 address that belongs to one device.

    Parameters:
        value: the IP address to check.

    Returns:
        the IPv4 address as a string, or an empty string.
    """
    try:
        address = ipaddress.ip_address(value)
    except (ValueError, TypeError):
        return ""
    if (
        address.version != 4
        or address.is_multicast
        or address.is_unspecified
        or address.is_loopback
        or str(address) == "255.255.255.255"
    ):
        return ""
    return str(address)


def is_valid_time(value: float) -> bool:
    """Checks that a timestamp or duration is a normal, non-negative number."""
    return math.isfinite(value) and value >= 0


def is_valid_uid(uid: Any) -> bool:
    """Checks that a flow uid is a non-empty string of a sane length."""
    return isinstance(uid, str) and 0 < len(uid) <= MAX_UID_LENGTH


def is_network_or_broadcast_address(
    subnet: ipaddress.IPv4Network | ipaddress.IPv6Network, ip: str
) -> bool:
    """
    Checks for the first and last address of a subnet. No device owns them,
    so asking for them says nothing about scanning.

    Parameters:
        subnet: the local network. /31 and /32 don't have these addresses.
        ip: the address to check.

    Returns:
        True if the IP is one of the two.
    """
    if subnet.prefixlen >= 31:
        return False
    return ip in {str(subnet.network_address), str(subnet.broadcast_address)}


def drop_oldest_entries(cache: OrderedDict, limit: int) -> list:
    """
    Shrinks a cache to its limit, which keeps the detector's memory fixed.

    Parameters:
        cache: the cache to shrink, least recently used first.
        limit: the maximum number of entries to keep.

    Returns:
        the keys that were removed.
    """
    dropped = []
    while len(cache) > limit:
        key, _ = cache.popitem(last=False)
        dropped.append(key)
    return dropped
