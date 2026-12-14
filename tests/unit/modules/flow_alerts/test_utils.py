# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
"""Unit tests for modules/flow_alerts/utils.py"""

from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from tests.module_factory import ModuleFactory


@pytest.mark.parametrize(
    "dport, proto, expected_result",
    [
        ("53", "udp", True),
        (53, "UDP", True),
        ("53", "tcp", False),
        ("443", "udp", False),
    ],
)
def test_is_dns_flow(
    dport: str | int, proto: str, expected_result: bool
) -> None:
    """Test DNS flow detection by destination port and protocol."""
    module_factory = ModuleFactory()
    flow_alert_utils = module_factory.create_flow_alert_utils_obj()
    flow = SimpleNamespace(dport=dport, proto=proto)

    assert flow_alert_utils.is_dns_flow(flow) is expected_result


@pytest.mark.parametrize(
    "ip, expected_result",
    [
        ("0.0.0.0", True),
        ("255.255.255.255", True),
        ("127.0.0.1", True),
        ("224.0.0.1", True),
        ("169.254.1.1", True),
        ("192.168.1.10", False),
    ],
)
def test_is_ignored_localnet_ip(ip: str, expected_result: bool) -> None:
    """Test IPs ignored by different-localnet detection."""
    module_factory = ModuleFactory()
    flow_alert_utils = module_factory.create_flow_alert_utils_obj()

    assert flow_alert_utils.is_ignored_localnet_ip(ip) is expected_result


@pytest.mark.parametrize(
    "ip, expected_result",
    [
        ("8.8.8.8", True),
        ("127.0.0.1", True),
        ("169.254.1.1", True),
        ("192.168.1.10", False),
        ("fd00:1::10", False),
    ],
)
def test_is_ip_allowed_outside_localnet(
    ip: str, expected_result: bool
) -> None:
    """Test IPs that should not produce different-localnet evidence."""
    module_factory = ModuleFactory()
    flow_alert_utils = module_factory.create_flow_alert_utils_obj()

    assert (
        flow_alert_utils.is_ip_allowed_outside_localnet(ip) is expected_result
    )


@pytest.mark.parametrize(
    "saddr, daddr, dport, proto, skip_dns_flows, expected_result",
    [
        ("192.168.1.10", "192.168.2.20", "80", "tcp", True, True),
        ("8.8.8.8", "192.168.2.20", "80", "tcp", True, True),
        ("192.168.1.10", "8.8.8.8", "80", "tcp", True, False),
        ("192.168.1.10", "192.168.2.20", "53", "udp", True, False),
        ("192.168.1.10", "192.168.2.20", "53", "udp", False, True),
        ("fd00:1::10", "192.168.2.20", "80", "tcp", True, False),
    ],
)
def test_should_check_different_localnet(
    saddr: str,
    daddr: str,
    dport: str,
    proto: str,
    skip_dns_flows: bool,
    expected_result: bool,
) -> None:
    """Test common eligibility checks for different-localnet evidence."""
    module_factory = ModuleFactory()
    flow_alert_utils = module_factory.create_flow_alert_utils_obj()
    flow = SimpleNamespace(
        saddr=saddr,
        daddr=daddr,
        dport=dport,
        proto=proto,
    )

    assert (
        flow_alert_utils.should_check_different_localnet(
            flow,
            skip_dns_flows=skip_dns_flows,
        )
        is expected_result
    )


def test_should_check_different_localnet_ignores_dns_server() -> None:
    """Test skipping flows involving detected official DNS servers."""
    module_factory = ModuleFactory()
    flow_alert_utils = module_factory.create_flow_alert_utils_obj()
    db = Mock()
    db.is_official_dns_server.side_effect = lambda ip: ip == "192.168.2.53"
    flow = SimpleNamespace(
        saddr="192.168.1.10",
        daddr="192.168.2.53",
        dport="53",
        proto="udp",
    )

    assert (
        flow_alert_utils.should_check_different_localnet(
            flow,
            db=db,
            ignore_official_dns_servers=True,
        )
        is False
    )


@pytest.mark.parametrize(
    "ip_to_check, local_network, expected_result",
    [
        ("192.168.2.20", "192.168.1.0/24", True),
        ("192.168.1.20", "192.168.1.0/24", False),
        ("fd00:2::20", "fd00:1::/64", True),
        ("192.168.2.20", "fd00:1::/64", False),
        ("192.168.2.20", "", False),
    ],
)
def test_is_ip_outside_local_network(
    ip_to_check: str, local_network: str, expected_result: bool
) -> None:
    """Test local-network membership checks."""
    module_factory = ModuleFactory()
    flow_alert_utils = module_factory.create_flow_alert_utils_obj()
    db = Mock()
    db.get_local_network.return_value = local_network
    flow = SimpleNamespace(interface="eth0")

    assert (
        flow_alert_utils.is_ip_outside_local_network(db, flow, ip_to_check)
        is expected_result
    )


@pytest.mark.parametrize(
    "saddr, daddr, subnet, resolver, expected",
    [
        ("10.0.2.2", "10.0.2.15", "192.168.0.0/16", "", "both"),
        ("192.168.1.5", "10.0.2.2", "192.168.0.0/16", "", "dstip"),
        ("10.0.2.2", "192.168.1.5", "192.168.0.0/16", "", "srcip"),
        ("192.168.1.5", "192.168.1.6", "192.168.0.0/16", "", ""),
        ("192.168.1.5", "8.8.8.8", "192.168.0.0/16", "", ""),
        ("10.0.2.2", "169.254.1.1", "192.168.0.0/16", "", "srcip"),
        ("10.0.2.2", "10.0.2.53", "192.168.0.0/16", "10.0.2.53", "srcip"),
        ("192.168.1.5", "10.0.2.53", "192.168.0.0/16", "10.0.2.53", ""),
        ("10.0.2.2", "10.0.2.15", "", "", ""),
        ("10.0.2.2", "10.0.2.15", "fd00:1::/64", "", ""),
    ],
)
def test_check_if_src_or_dstip_outside_localnet(
    saddr: str,
    daddr: str,
    subnet: str,
    resolver: str,
    expected: str,
) -> None:
    """
    says which side of a flow is outside the local network. public and
    link-local IPs and known dns servers don't count.

    Parameters:
        saddr: source IP.
        daddr: destination IP.
        subnet: the local network, empty when we don't know it yet.
        resolver: IP of a known dns server, if any.
        expected: the side outside the network, empty when none is.
    """
    module_factory = ModuleFactory()
    flow_alert_utils = module_factory.create_flow_alert_utils_obj()
    mock_db = Mock()
    mock_db.get_network_state.return_value = None
    mock_db.get_local_network.return_value = subnet
    mock_db.is_official_dns_server.side_effect = lambda ip: ip == resolver
    flow = SimpleNamespace(
        saddr=saddr,
        daddr=daddr,
        interface="eth0",
        proto="tcp",
        sport=40000,
        dport=53 if resolver else 80,
    )

    assert flow_alert_utils.check_if_src_or_dstip_outside_localnet(
        mock_db, flow
    ) == (
        subnet,
        expected,
    )
    mock_db.get_local_network.assert_called_once_with("eth0")


@pytest.mark.parametrize(
    "timestamp, expected_outside, expected_old_dns",
    [
        (150.0, False, True),
        (250.0, True, False),
        (50.0, False, False),
    ],
)
def test_network_checks_use_settings_at_flow_time(
    timestamp: float, expected_outside: bool, expected_old_dns: bool
) -> None:
    """
    flows can be analyzed after the computer moved to another wifi, so we
    use the subnet and dns servers it had when the flow was captured. the
    dns servers seen in general must not override them.

    Parameters:
        timestamp: capture time of the flow.
        expected_outside: the old host IP is outside the subnet of that time.
        expected_old_dns: the old dns server was configured at that time.
    """
    module_factory = ModuleFactory()
    flow_alert_utils = module_factory.create_flow_alert_utils_obj()
    mock_db = Mock()
    mock_db.get_network_state.return_value = {
        "changed_at": 200.0,
        "local_network": "10.0.0.0/24",
        "dns_servers": ["10.0.0.53"],
        "history": [
            {
                "changed_at": 100.0,
                "local_network": "192.168.1.0/24",
                "dns_servers": ["192.168.1.53"],
            }
        ],
    }
    mock_db.is_official_dns_server.return_value = True
    flow = SimpleNamespace(
        interface="wlan0",
        starttime=timestamp,
        saddr="192.168.1.20",
        daddr="192.168.1.53",
        dport=53,
        sport=40000,
        proto="udp",
    )

    assert (
        flow_alert_utils.is_ip_outside_local_network(
            mock_db, flow, "192.168.1.20"
        )
        is expected_outside
    )
    assert (
        flow_alert_utils.is_official_dns_server(mock_db, flow, "dstip")
        is expected_old_dns
    )
    mock_db.is_official_dns_server.assert_not_called()


@pytest.mark.parametrize(
    "is_running_non_stop, time_diff, expected_result",
    [
        (False, 0, True),
        (True, 40, True),
        (True, 20, False),
    ],
)
def test_is_interface_timeout_reached(
    is_running_non_stop: bool, time_diff: int, expected_result: bool
) -> None:
    """Test interface startup grace-period handling."""
    module_factory = ModuleFactory()
    flow_alert_utils = module_factory.create_flow_alert_utils_obj()
    db = Mock()
    db.get_slips_start_time.return_value = "2026-06-04 12:00:00"

    with patch(
        "slips_files.common.slips_utils.utils.get_time_diff",
        return_value=time_diff,
    ):
        assert (
            flow_alert_utils.is_interface_timeout_reached(
                db,
                is_running_non_stop,
                wait_time=30,
            )
            is expected_result
        )


@pytest.mark.parametrize(
    "proto, resolver_port, is_from_resolver, expected",
    [
        ("tcp", 53, False, True),
        ("tcp", 53, True, True),
        ("udp", 53, False, True),
        ("udp", 53, True, True),
        ("tcp", 443, False, False),
        ("tcp", 547, False, False),
        ("udp", 547, False, True),
    ],
)
def test_private_ip_exemptions_use_flow_time_resolver(
    proto: str, resolver_port: int, is_from_resolver: bool, expected: bool
) -> None:
    """
    dns over tcp and udp with the dns server of that time, and DHCPv6, are
    skipped.

    Parameters:
        proto: tcp or udp.
        resolver_port: port used on the dns server side.
        is_from_resolver: the dns server is the source of the flow.
        expected: the flow should be skipped.
    """
    module_factory = ModuleFactory()
    flow_alert_utils = module_factory.create_flow_alert_utils_obj()
    mock_db = Mock()
    mock_db.is_official_dns_server.return_value = False
    mock_db.get_network_state.return_value = {
        "changed_at": 200,
        "dns_servers": ["10.0.0.53"],
        "history": [{"changed_at": 100, "dns_servers": ["192.168.1.1"]}],
    }
    resolver = ("192.168.1.1", resolver_port)
    client = ("192.168.1.247", 62254)
    if is_from_resolver:
        source, destination = resolver, client
    else:
        source, destination = client, resolver
    flow = SimpleNamespace(
        proto=proto,
        starttime=150,
        interface="en0",
        saddr=source[0],
        sport=source[1],
        daddr=destination[0],
        dport=destination[1],
    )

    assert (
        flow_alert_utils.should_ignore_dns_or_dhcpv6_flow(mock_db, flow)
        is expected
    )


@pytest.mark.parametrize(
    "proto, port, expected",
    [
        ("udp", 53, True),
        ("tcp", 53, True),
        ("TCP", "53", True),
        ("icmp", 53, False),
        ("udp", 443, False),
    ],
)
@pytest.mark.parametrize("is_from_resolver", [False, True])
def test_official_resolver_exception_matches_service(
    proto: str,
    port: int | str,
    expected: bool,
    is_from_resolver: bool,
) -> None:
    """
    a dns server only counts as one on port 53 with tcp or udp, on either
    side of the flow. the same IPv6 written in long form still matches.

    Parameters:
        proto: protocol of the flow.
        port: port used on the dns server side.
        expected: this is the dns service of the server.
        is_from_resolver: the dns server is the source of the flow.
    """
    module_factory = ModuleFactory()
    flow_alert_utils = module_factory.create_flow_alert_utils_obj()
    mock_db = Mock()
    mock_db.get_network_state.return_value = {"dns_servers": ["fd00::53"]}
    resolver = ("fd00:0000:0000:0000:0000:0000:0000:0053", port)
    client = ("fd00::10", 40000)
    if is_from_resolver:
        source, destination, side = resolver, client, "srcip"
    else:
        source, destination, side = client, resolver, "dstip"
    flow = SimpleNamespace(
        interface="eth0",
        proto=proto,
        saddr=source[0],
        sport=source[1],
        daddr=destination[0],
        dport=destination[1],
    )

    assert (
        flow_alert_utils.is_official_dns_server(mock_db, flow, side)
        is expected
    )
    mock_db.is_official_dns_server.assert_not_called()


@pytest.mark.parametrize(
    "proto, application, expected",
    [
        ("udp", "", False),
        ("tcp", "", False),
        ("udp", "dns", True),
        ("tcp", "dns", True),
        ("udp", "http", False),
    ],
)
def test_private_dns_exception_requires_resolver_or_dns_protocol(
    proto: str, application: str, expected: bool
) -> None:
    """
    port 53 alone isn't enough, a private IP that isn't a known dns server
    is only skipped when zeek saw dns in the connection.

    Parameters:
        proto: protocol of the flow.
        application: application protocol detected by zeek.
        expected: the flow should be skipped.
    """
    module_factory = ModuleFactory()
    flow_alert_utils = module_factory.create_flow_alert_utils_obj()
    mock_db = Mock()
    mock_db.get_network_state.return_value = {"dns_servers": ["192.168.1.1"]}
    flow = SimpleNamespace(
        interface="eth0",
        proto=proto,
        appproto=application,
        saddr="192.168.1.247",
        daddr="192.168.1.99",
        sport=62254,
        dport=53,
    )

    assert (
        flow_alert_utils.should_ignore_dns_or_dhcpv6_flow(mock_db, flow)
        is expected
    )
