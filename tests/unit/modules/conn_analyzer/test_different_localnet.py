# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
"""tests for the different local network evidence of both hosts."""

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from slips_files.core.input_profilers.zeek import ZeekJSON
from slips_files.core.structures.evidence import (
    Direction,
    EvidenceType,
    ThreatLevel,
)
from tests.module_factory import ModuleFactory


@pytest.mark.parametrize(
    "saddr, daddr, subnet, expected_text",
    [
        (
            "10.0.2.2",
            "10.0.2.15",
            "192.168.0.0/16",
            "both private addresses are",
        ),
        (
            "10.0.2.2",
            "192.168.1.5",
            "192.168.0.0/16",
            "source address is",
        ),
        (
            "192.168.1.5",
            "10.0.2.2",
            "192.168.0.0/16",
            "destination address is",
        ),
        (
            "fd00:2::2",
            "fd00:2::15",
            "fd00:1::/64",
            "both private addresses are",
        ),
        (
            "fd00:1::5",
            "fd00:2::2",
            "fd00:1::/64",
            "destination address is",
        ),
    ],
)
@pytest.mark.parametrize(
    "proto, dport", [("tcp", 80), ("udp", 53), ("icmp", 0)]
)
def test_one_evidence_per_host_across_connection_and_dns_analyzers(
    saddr: str,
    daddr: str,
    subnet: str,
    expected_text: str,
    proto: str,
    dport: int,
) -> None:
    """
    the source gets a high evidence and the destination an info one, no
    matter which analyzer saw the flow.

    Parameters:
        subnet: the local subnet.
        expected_text: how the description says which IPs are outside it.
        dport: destination port, or the ICMP code.
    """
    module_factory = ModuleFactory()
    conn = module_factory.create_conn_analyzer_obj()
    dns = module_factory.create_dns_analyzer_obj()
    dns.db = conn.db
    dns.set_evidence.db = conn.db
    conn.db.get_network_state.return_value = None
    conn.db.get_local_network.return_value = subnet
    conn.db.is_official_dns_server.return_value = False
    flow = SimpleNamespace(
        saddr=saddr,
        daddr=daddr,
        proto=proto,
        sport=11,
        dport=dport,
        interface="default",
        starttime=147.026993,
        uid="C6VlUE4fyYvUJHu3ei",
    )

    conn.check_different_localnet_usage("timewindow1", flow)
    dns.check_different_localnet_usage("timewindow1", flow)

    evidence_list = [
        call.args[0] for call in conn.db.set_evidence.call_args_list
    ]
    assert len(evidence_list) == 2
    assert {evidence.profile.ip for evidence in evidence_list} == {
        saddr,
        daddr,
    }
    source, destination = evidence_list
    assert source.threat_level == ThreatLevel.HIGH
    assert source.profile.ip == source.attacker.value == saddr
    assert source.attacker.direction == Direction.SRC
    assert source.victim.value == daddr
    assert source.victim.direction == Direction.DST
    assert destination.threat_level == ThreatLevel.INFO
    assert destination.profile.ip == destination.attacker.value == daddr
    assert destination.attacker.direction == Direction.DST
    assert destination.victim.value == saddr
    assert destination.victim.direction == Direction.SRC
    assert source.rel_id == [destination.id]
    assert destination.rel_id == [source.id]
    assert source.description.startswith(
        f"{saddr} initiated a connection to {daddr}"
    )
    assert destination.description.startswith(
        f"{daddr} received a connection from {saddr}"
    )
    for evidence in evidence_list:
        assert evidence.evidence_type == EvidenceType.DIFFERENT_LOCALNET
        assert evidence.uid == [flow.uid]
        assert expected_text in evidence.description
        assert subnet in evidence.description
        if proto == "icmp":
            assert "ICMP type: 11; code: 0" in evidence.description
            assert "port" not in evidence.description.lower()
        else:
            assert (
                f"Destination port: {dport}/{proto.upper()}"
                in evidence.description
            )


async def test_recorded_icmp_flow_produces_one_evidence_per_host_in_main() -> (
    None
):
    """an icmp flow of our test dataset, read by the module's main()."""
    module_factory = ModuleFactory()
    conn = module_factory.create_conn_analyzer_obj()
    conn.db.get_network_state.return_value = None
    conn.db.get_local_network.return_value = "192.168.0.0/16"
    conn.db.is_official_dns_server.return_value = False
    zeek_record = json.loads(
        Path("dataset/test13-malicious-dhcpscan-zeek-dir/conn.log")
        .read_text()
        .splitlines()[0]
    )
    flow, error = ZeekJSON(module_factory.logger).process_line(
        {
            "type": "conn.log",
            "interface": "default",
            "data": zeek_record,
        }
    )
    assert not error
    conn.classifier.convert_to_flow_obj = Mock(return_value=flow)
    conn.get_msg = Mock(
        side_effect=lambda channel: (
            {
                "data": json.dumps(
                    {
                        "profileid": "profile_10.0.2.2",
                        "twid": "timewindow1",
                        "flow": {},
                    }
                )
            }
            if channel == "new_flow"
            else None
        )
    )
    for method in (
        "check_long_connection",
        "check_unknown_port",
        "check_multiple_reconnection_attempts",
        "check_multiple_telnet_reconnection_attempts",
        "check_conn_to_port_0",
        "detect_connection_to_multiple_ports",
        "check_data_upload",
        "check_tor_exit_node",
        "check_connection_to_local_ip",
        "check_device_changing_ips",
        "remove_old_entries_from_ssl_recognized_flows",
        "create_task",
    ):
        setattr(conn, method, Mock())

    await conn.main()

    evidence_list = [
        call.args[0] for call in conn.db.set_evidence.call_args_list
    ]
    assert len(evidence_list) == 2
    assert [
        (evidence.profile.ip, evidence.threat_level)
        for evidence in evidence_list
    ] == [
        ("10.0.2.2", ThreatLevel.HIGH),
        ("10.0.2.15", ThreatLevel.INFO),
    ]
    for evidence in evidence_list:
        assert evidence.uid == ["C6VlUE4fyYvUJHu3ei"]
        assert "both private addresses are outside" in evidence.description


@pytest.mark.parametrize("analyzer", ["conn", "dns"])
def test_delayed_flow_description_uses_the_original_subnet(
    analyzer: str,
) -> None:
    """
    a flow processed late is checked and described with the subnet used at
    the time of the flow.
    """
    module_factory = ModuleFactory()
    module = (
        module_factory.create_conn_analyzer_obj()
        if analyzer == "conn"
        else module_factory.create_dns_analyzer_obj()
    )
    module.db.get_network_state.return_value = {
        "changed_at": 200,
        "local_network": "10.0.2.0/24",
        "dns_servers": [],
        "history": [
            {
                "changed_at": 100,
                "local_network": "192.168.0.0/16",
                "dns_servers": [],
            }
        ],
    }
    module.db.get_local_network.return_value = "10.0.2.0/24"
    module.db.is_official_dns_server.return_value = False
    flow = SimpleNamespace(
        saddr="10.0.2.2",
        daddr="10.0.2.15",
        proto="udp",
        sport=53000,
        dport=53 if analyzer == "dns" else 80,
        interface="eth0",
        starttime=150,
        uid="delayed-flow",
    )

    module.check_different_localnet_usage("timewindow1", flow)

    evidence_list = [
        call.args[0] for call in module.db.set_evidence.call_args_list
    ]
    assert len(evidence_list) == 2
    for evidence in evidence_list:
        assert "192.168.0.0/16" in evidence.description
        assert "10.0.2.0/24" not in evidence.description
    assert [evidence.threat_level for evidence in evidence_list] == [
        ThreatLevel.HIGH,
        ThreatLevel.INFO,
    ]
    module.db.get_local_network.assert_not_called()


@pytest.mark.parametrize(
    "saddr, daddr",
    [
        ("10.0.2.2", "10.0.2.2"),
        ("fd00:2::a", "FD00:2:0:0:0:0:0:A"),
    ],
)
@pytest.mark.parametrize("proto, dport", [("tcp", 80), ("udp", 53)])
def test_same_host_cannot_receive_both_roles(
    saddr: str,
    daddr: str,
    proto: str,
    dport: int,
) -> None:
    """
    a host connecting to itself is ignored, even if its IPv6 is written in
    2 different ways.
    """
    module_factory = ModuleFactory()
    conn = module_factory.create_conn_analyzer_obj()
    dns = module_factory.create_dns_analyzer_obj()
    dns.db = conn.db
    dns.set_evidence.db = conn.db
    conn.db.get_network_state.return_value = None
    conn.db.get_local_network.return_value = (
        "fd00:1::/64" if ":" in saddr else "192.168.0.0/16"
    )
    conn.db.is_official_dns_server.return_value = False
    flow = SimpleNamespace(
        saddr=saddr,
        daddr=daddr,
        proto=proto,
        sport=40000,
        dport=dport,
        interface="default",
        starttime=147.026993,
        uid="self-connection",
    )

    conn.check_different_localnet_usage("timewindow1", flow)
    dns.check_different_localnet_usage("timewindow1", flow)

    conn.db.set_evidence.assert_not_called()


@pytest.mark.parametrize("delayed", [False, True])
@pytest.mark.parametrize("matching_mac", [False, True])
@pytest.mark.parametrize("analyzer", ["conn", "dns"])
def test_roaming_poll_gap_does_not_create_different_localnet_evidence(
    delayed: bool,
    matching_mac: bool,
    analyzer: str,
) -> None:
    """
    a hotspot packet captured 1.6 seconds before slips read the new network
    settings.

    Parameters:
        delayed: the flow is processed after going back to the home wifi.
        matching_mac: the flow's MACs prove it belongs to the hotspot.
        analyzer: which module checks the flow.
    """
    factory = ModuleFactory()
    module = (
        factory.create_conn_analyzer_obj()
        if analyzer == "conn"
        else factory.create_dns_analyzer_obj()
    )
    home = {
        "changed_at": 1793385000,
        "local_network": "192.168.1.0/24",
        "host_ip": "192.168.1.100",
        "mac": "50:ed:3c:39:bc:d9",
    }
    hotspot = {
        "changed_at": 1793385863.053489,
        "local_network": "172.20.10.0/28",
        "host_ip": "172.20.10.2",
        "mac": "12:5b:07:66:c0:22",
        "gateway_ip": "172.20.10.1",
        "gateway_mac": "ce:3f:36:4b:ad:64",
    }
    module.db.get_network_state.return_value = (
        dict(home, changed_at=1793385953.500989, history=[home, hotspot])
        if delayed
        else dict(hotspot, history=[home])
    )
    module.db.is_official_dns_server.return_value = False
    flow = SimpleNamespace(
        saddr="172.20.10.1",
        daddr="172.20.10.2",
        proto="udp" if analyzer == "dns" else "tcp",
        sport=59357,
        dport=53 if analyzer == "dns" else 57059,
        interface="en0",
        starttime=1793385861.47659,
        uid="CJafrb3AGdGjJpO91f",
        smac="ce:3f:36:4b:ad:64" if matching_mac else "",
        dmac="12:5b:07:66:c0:22" if matching_mac else "",
    )

    module.check_different_localnet_usage("timewindow1", flow)

    if matching_mac:
        module.db.set_evidence.assert_not_called()
    else:
        evidence_list = [
            call.args[0] for call in module.db.set_evidence.call_args_list
        ]
        assert [evidence.threat_level for evidence in evidence_list] == [
            ThreatLevel.HIGH,
            ThreatLevel.INFO,
        ]
        assert all(
            "192.168.1.0/24" in evidence.description
            for evidence in evidence_list
        )
    module.db.get_local_network.assert_not_called()


def test_roaming_does_not_exempt_connections_outside_the_new_subnet() -> None:
    """an IP outside the new subnet is still reported while changing networks."""
    factory = ModuleFactory()
    module = factory.create_conn_analyzer_obj()
    module.db.get_network_state.return_value = {
        "changed_at": 1793385863.053489,
        "local_network": "172.20.10.0/28",
        "host_ip": "172.20.10.2",
        "mac": "12:5b:07:66:c0:22",
        "history": [
            {"changed_at": 1793385000, "local_network": "192.168.1.0/24"}
        ],
    }
    module.db.is_official_dns_server.return_value = False
    flow = SimpleNamespace(
        saddr="172.20.10.2",
        daddr="10.1.2.3",
        smac="12:5b:07:66:c0:22",
        dmac="ce:3f:36:4b:ad:64",
        proto="tcp",
        sport=59357,
        dport=57059,
        interface="en0",
        starttime=1793385861.47659,
        uid="outside-hotspot",
    )

    module.check_different_localnet_usage("timewindow1", flow)

    evidence_list = [
        call.args[0] for call in module.db.set_evidence.call_args_list
    ]
    assert len(evidence_list) == 2
    assert all(
        "private destination address" in evidence.description
        for evidence in evidence_list
    )
    assert all(
        "172.20.10.0/28" in evidence.description for evidence in evidence_list
    )
