# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
from typing import Any
import ipaddress
from datetime import datetime

from slips_files.common.ips import SPECIAL_IPV4_ADDRESSES
from slips_files.common.network_context import network_state_at
from slips_files.common.slips_utils import utils
from slips_files.core.database.database_manager import DBManager
from slips_files.core.structures.evidence import (
    Attacker,
    Direction,
    Evidence,
    EvidenceType,
    IoCType,
    ProfileID,
    ThreatLevel,
    TimeWindow,
    Victim,
)

DHCPV6_PORTS = {"546", "547"}
SPECIAL_IPV4 = SPECIAL_IPV4_ADDRESSES


def get_network_state_for_flow(
    db: DBManager, flow: Any, current_network_state: dict | None = None
) -> dict | None:
    """
    gets the network settings that were used when the flow was captured,
    because the computer may have changed networks since then.

    Parameters:
        db: holds the current and recent network settings.
        flow: the flow with an interface and optionally a unix start time.
        current_network_state: pass it if it's already loaded.

    Returns:
        the matching settings, or None when we don't know them.
    """
    if current_network_state is None:
        current_network_state = db.get_network_state(
            getattr(flow, "interface", "")
        )
    if not isinstance(current_network_state, dict):
        return None
    try:
        timestamp = float(flow.starttime)
    except (AttributeError, TypeError, ValueError):
        return current_network_state
    return network_state_at(current_network_state, timestamp, flow)


def get_ip_to_check(flow: Any, what_to_check: str) -> str:
    """
    Get the source or destination IP selected by the check direction.

    Parameters:
    flow: Flow-like object being analyzed.
    what_to_check: IP direction being evaluated, either srcip or dstip.

    Return:
    str: Selected IP address, or an empty string for unsupported directions.
    """
    if what_to_check == "srcip":
        return getattr(flow, "saddr", "")
    if what_to_check == "dstip":
        return getattr(flow, "daddr", "")
    return ""


def is_dns_flow(flow: Any) -> bool:
    """
    Check whether a flow is DNS traffic to destination port 53/UDP.

    Parameters:
    flow: Flow-like object being analyzed.

    Return:
    bool: True when the flow is DNS traffic.
    """
    return (
        str(getattr(flow, "dport", "")) == "53"
        and getattr(flow, "proto", "").lower() == "udp"
    )


def is_ignored_localnet_ip(
    ip: str,
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None,
) -> bool:
    """
    Check whether an IP should be skipped for local-network evidence.

    Parameters:
    ip: IP address string.
    ip_obj: Parsed IP address object, if the caller already has one.

    Return:
    bool: True for special IPv4, loopback, multicast, or link-local IPs.
    """
    ip_obj = ip_obj or ipaddress.ip_address(ip)
    return (
        (ip_obj.version == 4 and ip in SPECIAL_IPV4)
        or ip_obj.is_loopback
        or ip_obj.is_multicast
        or ip_obj.is_link_local
    )


def is_ip_allowed_outside_localnet(ip: str) -> bool:
    """
    Check whether an IP is expected outside the configured local network.

    Parameters:
    ip: IP address string.

    Return:
    bool: True when different-localnet evidence should be skipped for this IP.
    """
    ip_obj = ipaddress.ip_address(ip)
    return is_ignored_localnet_ip(ip, ip_obj) or not ip_obj.is_private


def should_check_different_localnet(
    flow: Any,
    db: DBManager | None = None,
    skip_dns_flows: bool = False,
    ignore_official_dns_servers: bool = False,
) -> bool:
    """
    Check whether a flow has an ip outside of the used local network

    Parameters:
    flow: Flow-like object being analyzed.
    db: Database manager used when official DNS servers should be skipped.
    skip_dns_flows: Skip DNS flows because another analyzer handles them.
    ignore_official_dns_servers: Skip flows involving detected DNS servers.

    Return:
    bool: True when the flow has private-to-private or public-to-private
    addresses that should be compared with the configured local network.
    """
    if skip_dns_flows and is_dns_flow(flow):
        return False

    saddr = getattr(flow, "saddr", "")
    daddr = getattr(flow, "daddr", "")
    saddr_obj = ipaddress.ip_address(saddr)
    daddr_obj = ipaddress.ip_address(daddr)

    if saddr_obj.version != daddr_obj.version:
        return False

    for ip, ip_obj in ((saddr, saddr_obj), (daddr, daddr_obj)):
        if (
            ignore_official_dns_servers
            and db
            and db.is_official_dns_server(ip)
        ):
            return False

        if is_ignored_localnet_ip(ip, ip_obj):
            return False

    is_saddr_private = utils.is_private_ip(saddr_obj)
    is_daddr_private = utils.is_private_ip(daddr_obj)

    return (is_saddr_private and is_daddr_private) or (
        not is_saddr_private and is_daddr_private
    )


def get_local_network_for_flow(db: DBManager, flow: Any) -> str:
    """
    gets the local subnet that was used when the flow was captured.

    Parameters:
        db: holds the network history of live traffic, or the subnet of the
            recording.
        flow: the flow with an interface and optionally a start time.

    Returns:
        the subnet, or an empty string when we don't know it.
    """
    interface = getattr(flow, "interface", "")
    current_network_state = db.get_network_state(interface)
    if not isinstance(current_network_state, dict):
        return db.get_local_network(interface) or ""

    state_at_capture = get_network_state_for_flow(
        db, flow, current_network_state
    )
    if not state_at_capture:
        return ""
    return state_at_capture.get("local_network", "") or ""


def is_ip_outside_local_network(
    db: DBManager,
    flow: Any,
    ip_to_check: str,
) -> bool:
    """
    compares the IP with the local subnet used when the flow was captured.

    Parameters:
        db: holds the interface subnet.
        flow: the flow with an interface and optionally a start time.
        ip_to_check: the IP to compare with that subnet.

    Returns:
        True if we know the subnet, and the IP has the same version but
        isn't in it.
    """
    if not (own_local_network := get_local_network_for_flow(db, flow)):
        return False

    ip_obj = ipaddress.ip_address(ip_to_check)
    own_local_network_obj = ipaddress.ip_network(
        own_local_network, strict=False
    )
    if own_local_network_obj.version != ip_obj.version:
        return False

    return ip_obj not in own_local_network_obj


def check_if_src_or_dstip_outside_localnet(
    db: DBManager, flow: Any
) -> tuple[str, str]:
    """
    checks both IPs of the flow against the same local subnet. known dns
    servers on port 53 aren't counted.

    Parameters:
        db: holds the network settings and the detected dns servers.
        flow: a connection with private IPs.

    Returns:
        (local subnet, which side is outside it: "srcip", "dstip", "both"
        or an empty string).
    """
    local_network = get_local_network_for_flow(db, flow)
    if not local_network:
        return "", ""
    network = ipaddress.ip_network(local_network, strict=False)
    ips_outside_localnet = []
    for side in ("srcip", "dstip"):
        ip = get_ip_to_check(flow, side)
        ip_obj = ipaddress.ip_address(ip)
        if (
            ip_obj.version != network.version
            or is_ip_allowed_outside_localnet(ip)
            or ip_obj in network
            or is_official_dns_server(db, flow, side)
        ):
            continue
        ips_outside_localnet.append(side)

    if len(ips_outside_localnet) == 2:
        return local_network, "both"
    return local_network, next(iter(ips_outside_localnet), "")


def _describe_ips_outside_localnet(
    flow: Any, ip_outside_localnet: str, local_network: str
) -> str:
    """
    writes the part of the evidence description that both hosts share.

    Parameters:
        flow: the flow with its protocol and ports.
        ip_outside_localnet: "srcip", "dstip" or "both".
        local_network: the subnet the IPs were compared with.
    """
    which_ips_are_outside = {
        "srcip": "the private source address is",
        "dstip": "the private destination address is",
        "both": "both private addresses are",
    }[ip_outside_localnet]
    proto = flow.proto.lower()
    description = (
        f" using {proto.upper()}: "
        f"{which_ips_are_outside} outside the local network {local_network}."
    )
    if proto in {"tcp", "udp"}:
        description += f" Destination port: {flow.dport}/{proto.upper()}."
    elif proto in {"icmp", "icmp6", "icmpv6"}:
        # zeek puts the icmp type and code in the port fields
        description += f" ICMP type: {flow.sport}; code: {flow.dport}."
    return description


def _build_localnet_evidence_of_one_host(
    twid: str,
    flow: Any,
    attacker: Attacker,
    victim: Victim,
    threat_level: ThreatLevel,
    description: str,
) -> Evidence:
    """
    Parameters:
        twid: the timewindow of the flow.
        flow: the flow that caused the detection.
        attacker: the host this evidence is about.
        victim: the other host of the connection.
        threat_level: depends on the role of the host.
        description: what the user reads.
    """
    return Evidence(
        evidence_type=EvidenceType.DIFFERENT_LOCALNET,
        attacker=attacker,
        victim=victim,
        threat_level=threat_level,
        description=description,
        profile=ProfileID(ip=attacker.value),
        timewindow=TimeWindow(number=int(twid.replace("timewindow", ""))),
        uid=[flow.uid],
        timestamp=flow.starttime,
        interface=flow.interface,
        proto=flow.proto,
        confidence=1.0,
        src_port=flow.sport,
        dst_port=flow.dport,
    )


def build_different_localnet_evidence(
    twid: str, flow: Any, ip_outside_localnet: str, local_network: str
) -> tuple[Evidence, ...]:
    """
    builds one high evidence for the source and one info evidence for the
    destination, linked to each other.

    Parameters:
        twid: the timewindow of the flow.
        flow: the connection that caused the detection.
        ip_outside_localnet: "srcip", "dstip" or "both".
        local_network: the subnet the IPs were compared with.

    Returns:
        (source evidence, destination evidence), or nothing when a host
        connected to its own IP.
    """
    if ipaddress.ip_address(flow.saddr) == ipaddress.ip_address(flow.daddr):
        return ()
    shared_description = _describe_ips_outside_localnet(
        flow, ip_outside_localnet, local_network
    )
    source = _build_localnet_evidence_of_one_host(
        twid,
        flow,
        Attacker(
            direction=Direction.SRC, ioc_type=IoCType.IP, value=flow.saddr
        ),
        Victim(direction=Direction.DST, ioc_type=IoCType.IP, value=flow.daddr),
        ThreatLevel.HIGH,
        f"{flow.saddr} initiated a connection to {flow.daddr}"
        f"{shared_description}",
    )
    destination = _build_localnet_evidence_of_one_host(
        twid,
        flow,
        Attacker(
            direction=Direction.DST, ioc_type=IoCType.IP, value=flow.daddr
        ),
        Victim(direction=Direction.SRC, ioc_type=IoCType.IP, value=flow.saddr),
        ThreatLevel.INFO,
        f"{flow.daddr} received a connection from {flow.saddr}"
        f"{shared_description}",
    )
    source.rel_id = [destination.id]
    destination.rel_id = [source.id]
    return source, destination


def is_interface_timeout_reached(
    db: DBManager,
    is_running_non_stop: bool,
    wait_time: int | float,
) -> bool:
    """
    Check whether interface startup grace time has elapsed.

    Parameters:
    db: Database manager used to get the Slips start time.
    is_running_non_stop: True when Slips is running on an interface.
    wait_time: Grace period in minutes.

    Return:
    bool: True when evidence can be emitted.
    """
    if not is_running_non_stop:
        return True

    start_time = db.get_slips_start_time()
    now = datetime.now()
    diff = utils.get_time_diff(start_time, now, return_type="minutes")
    return diff >= wait_time


def _get_port_53_ip(flow: Any, what_to_check: str) -> str:
    """
    Parameters:
        flow: the flow with addresses and ports.
        what_to_check: side of the flow, either srcip or dstip.

    Returns:
        the IP of that side if it used port 53, or an empty string.
    """
    if what_to_check == "dstip":
        ip = getattr(flow, "daddr", "")
        port = getattr(flow, "dport", "")
    elif what_to_check == "srcip":
        ip = getattr(flow, "saddr", "")
        port = getattr(flow, "sport", "")
    else:
        return ""

    if str(port) != "53":
        return ""
    return ip


def _is_dns_server_of_network(
    server_ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    network_state: dict,
) -> bool:
    """
    Parameters:
        server_ip_obj: the IP to look for.
        network_state: the interface settings with its dns servers.
    """
    for configured_ip in network_state.get("dns_servers", []):
        try:
            if server_ip_obj == ipaddress.ip_address(configured_ip):
                return True
        except ValueError:
            continue
    return False


def is_official_dns_server(
    db: DBManager,
    flow: Any,
    what_to_check: str,
) -> bool:
    """
    checks if one side of the flow is a dns server we know, using the
    servers that were configured when the flow was captured.

    Parameters:
        db: holds the interface dns settings and the servers seen in pcaps.
        flow: the flow with protocol, addresses and ports.
        what_to_check: side of the flow, either srcip or dstip.

    Returns:
        True if that side is a known dns server on TCP or UDP port 53.
    """
    if str(getattr(flow, "proto", "")).lower() not in {"tcp", "udp"}:
        return False
    dns_server_ip = _get_port_53_ip(flow, what_to_check)
    if not dns_server_ip:
        return False

    try:
        server_ip_obj = ipaddress.ip_address(dns_server_ip)
    except ValueError:
        return False
    current_network_state = db.get_network_state(
        getattr(flow, "interface", "")
    )
    if not isinstance(current_network_state, dict):
        return db.is_official_dns_server(str(server_ip_obj))

    state_at_capture = get_network_state_for_flow(
        db, flow, current_network_state
    )
    if not state_at_capture:
        return False
    return _is_dns_server_of_network(server_ip_obj, state_at_capture)


def should_ignore_dns_or_dhcpv6_flow(
    db: DBManager,
    flow: Any,
) -> bool:
    """
    Check whether private-IP connection evidence should be skipped.

    Parameters:
    db: Database manager used to check known official DNS servers.
    flow: Flow-like object being analyzed.

    Return:
    bool: True for DHCPv6 traffic, and for port 53 traffic that zeek labeled
    as dns or that uses a known dns server.
    """
    proto = getattr(flow, "proto", "").lower()
    if proto not in {"udp", "tcp"}:
        return False

    daddr = getattr(flow, "daddr", "")
    saddr = getattr(flow, "saddr", "")
    dport = str(getattr(flow, "dport", ""))
    sport = str(getattr(flow, "sport", ""))

    detected_services = str(getattr(flow, "appproto", "")).lower().split(",")
    is_labeled_as_dns = "dns" in detected_services
    if (
        dport == "53"
        and daddr
        and (is_labeled_as_dns or is_official_dns_server(db, flow, "dstip"))
    ):
        return True

    if (
        sport == "53"
        and saddr
        and (is_labeled_as_dns or is_official_dns_server(db, flow, "srcip"))
    ):
        return True

    if proto == "udp" and (sport in DHCPV6_PORTS or dport in DHCPV6_PORTS):
        return True

    return False
