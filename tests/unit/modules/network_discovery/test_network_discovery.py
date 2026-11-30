# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import json
import pytest
from types import SimpleNamespace
from unittest.mock import (
    Mock,
    patch,
)

from slips_files.core.flows.zeek import (
    DHCP,
)
from slips_files.core.structures.evidence import (
    EvidenceType,
)
from tests.module_factory import ModuleFactory
from tests.unit.modules.network_discovery.test_horizontal_portscans import (
    conn,
)


def dhcp_request(index: int, **changes: object) -> DHCP:
    """
    Returns a DHCP request of the client 192.0.2.1.

    Parameters:
        index: makes the requested IP, uid and start time of each request
            different.
        changes: the fields of the request to change.
    """
    fields = dict(
        starttime=1000 + index / 10000,
        uids=[f"dhcp-{index}"],
        client_addr="192.0.2.1",
        server_addr="",
        host_name="",
        smac="02:00:00:00:00:01",
        requested_addr=f"198.18.{index // 256}.{index % 256}",
    )
    fields.update(changes)
    return DHCP(**fields)


@pytest.mark.parametrize("count", [1, 3])
def test_check_dhcp_scan_no_evidence(count: int) -> None:
    """Fewer than 4 requested IPs set no evidence."""
    module = ModuleFactory().create_network_discovery_obj()
    for i in range(count):
        module.check_dhcp_scan(
            "profile_192.0.2.1", "timewindow1", dhcp_request(i)
        )
    module.db.set_evidence.assert_not_called()


def test_check_dhcp_scan_with_evidence() -> None:
    """
    The 4th requested IP sets a DHCP scan evidence that links to the 4
    requests. The 5th IP doesn't set another one.
    """
    module = ModuleFactory().create_network_discovery_obj()
    for i in range(5):
        module.check_dhcp_scan(
            "profile_192.0.2.1", "timewindow5", dhcp_request(i)
        )

    module.db.set_evidence.assert_called_once()
    evidence = module.db.set_evidence.call_args.args[0]
    assert evidence.evidence_type == EvidenceType.DHCP_SCAN
    assert evidence.attacker.value == "192.0.2.1"
    assert evidence.profile.ip == "192.0.2.1"
    assert evidence.timewindow.number == 5
    assert set(evidence.uid) == {"dhcp-0", "dhcp-1", "dhcp-2", "dhcp-3"}
    assert evidence.timestamp == dhcp_request(3).starttime


def test_dhcp_scan_that_keeps_going_is_reported_as_it_grows() -> None:
    """
    12000 requested IPs set 5 evidence: at 4, 20 and 100 IPs, then at
    around 1000 and 10000 with an approximate count.
    """
    module = ModuleFactory().create_network_discovery_obj()
    for i in range(12000):
        module.check_dhcp_scan(
            "profile_192.0.2.1", "timewindow1", dhcp_request(i)
        )
    all_evidence = [c.args[0] for c in module.db.set_evidence.call_args_list]
    assert [e.confidence for e in all_evidence] == [0.8, 0.95, 1, 1, 1]
    assert all("approximately" in e.description for e in all_evidence[-2:])
    assert all(len(e.uid) <= 20 for e in all_evidence)


def test_dhcp_renewals_and_other_clients_are_not_added_up() -> None:
    """
    Asking for the same IP 20 times is one IP, and 4 IPs asked for by 4
    different MACs are not a scan by one client.
    """
    module = ModuleFactory().create_network_discovery_obj()
    for i in range(20):
        request = dhcp_request(
            i, starttime=1000 + i, requested_addr="192.0.2.2"
        )
        module.check_dhcp_scan("profile_192.0.2.1", "timewindow1", request)
    for i in range(4):
        request = dhcp_request(
            i, starttime=1400, smac=f"02:00:00:00:00:{i + 1:02x}"
        )
        module.check_dhcp_scan("profile_192.0.2.1", "timewindow1", request)
    module.db.set_evidence.assert_not_called()


def test_icmp_scan_is_reported_again_only_when_it_grows() -> None:
    """
    zeek repeats its ICMP scan notice. A notice with the same number of
    hosts, or a few more, doesn't set another evidence.
    """
    module = ModuleFactory().create_network_discovery_obj()
    for hosts in (5, 5, 20, 100, 100, 1000, 2000, 10000):
        notice = SimpleNamespace(
            note="ICMPAddressScan",
            msg=f"ICMP scan on {hosts} hosts",
            saddr="192.0.2.1",
            uid=f"notice-{hosts}",
            starttime=1000 + hosts / 10000,
            interface="eth0",
        )
        module.check_icmp_sweep("timewindow1", notice)
    all_evidence = [c.args[0] for c in module.db.set_evidence.call_args_list]
    # reported at 5, 20, 100, 1000 and 10000 hosts
    assert [e.confidence for e in all_evidence] == [0.65, 0.95, 1, 1, 1]


@pytest.mark.parametrize(
    "scan_type,evictions_counter",
    [("horizontal", "capacity_evictions"), ("vertical", "evictions")],
)
def test_memory_limit_warning_is_printed_once_a_minute(
    scan_type: str, evictions_counter: str
) -> None:
    """
    When a port scan detector drops what it follows because it's full, the
    user is told which settings to raise, but not on every flow.
    """
    module = ModuleFactory().create_network_discovery_obj()
    new_flow = dict(
        data=json.dumps(
            dict(
                profileid="profile_192.168.1.2",
                twid="timewindow0",
                flow=conn(0),
            )
        )
    )
    # each main() reads the 4 channels, only new_flow has a msg
    module.get_msg = Mock(side_effect=[new_flow, None, None, None] * 2)
    module.horizontal_ps.check = Mock()
    module.vertical_ps.check = Mock()
    module.print = Mock()
    detector = getattr(module, f"{scan_type}_ps").detector

    with patch(
        "modules.network_discovery.network_discovery.time.monotonic"
    ) as clock:
        clock.return_value = 0
        setattr(detector, evictions_counter, 4)
        module.main()
        # more is dropped a second later
        clock.return_value = 1
        setattr(detector, evictions_counter, 8)
        module.main()

    warnings = [
        call.args[0]
        for call in module.print.call_args_list
        if f"{scan_type}_max_groups" in call.args[0]
    ]
    assert len(warnings) == 1
    assert warnings[0].startswith(f"The {scan_type} port scan detection")
    # the flows are still checked
    assert module.vertical_ps.check.call_count == 2


@pytest.mark.parametrize(
    "timestamp, profileid, twid, uids, "
    "number_of_requested_addrs, expected_description",
    [
        # Testcase 1: Minimum DHCP requests
        (
            "2023-04-01 12:00:00",
            "profile_192.168.1.100",
            "timewindow5",
            ["uid1234", "uid5678"],
            4,
            "Performing a DHCP scan by requesting 4 "
            "different IP addresses. Confidence: 0.8. by Slips",
        ),
        # Testcase 2: Multiple DHCP requests
        (
            "2023-04-01 13:00:00",
            "profile_10.0.0.1",
            "timewindow10",
            ["uid9012", "uid1357"],
            8,
            "Performing a DHCP scan by requesting 8 "
            "different IP addresses. Confidence: 0.8. by Slips",
        ),
        # Testcase 3: Large number of DHCP requests
        (
            "2023-04-02 10:00:00",
            "profile_172.16.1.50",
            "timewindow25",
            ["uid1111", "uid2222", "uid3333"],
            16,
            "Performing a DHCP scan by requesting 16 "
            "different IP addresses. Confidence: 0.8. by Slips",
        ),
    ],
)
def test_set_evidence_dhcp_scan(
    timestamp,
    profileid,
    twid,
    uids,
    number_of_requested_addrs,
    expected_description,
):
    network_discovery = ModuleFactory().create_network_discovery_obj()
    network_discovery.db.set_evidence = Mock()
    saddr = profileid.split("_")[-1]
    flow = DHCP(
        starttime=timestamp,
        uids=uids,
        client_addr=saddr,
        server_addr="",
        host_name="",
        smac="",
        requested_addr="",
    )

    network_discovery.set_evidence_dhcp_scan(
        profileid, twid, flow, number_of_requested_addrs
    )

    assert network_discovery.db.set_evidence.call_count == 1

    called_evidence = network_discovery.db.set_evidence.call_args[0][0]
    assert called_evidence.evidence_type == EvidenceType.DHCP_SCAN
    assert called_evidence.attacker.value == profileid.split("_")[-1]
    assert called_evidence.profile.ip == profileid.split("_")[-1]
    assert called_evidence.timewindow.number == int(
        twid.replace("timewindow", "")
    )
    assert set(called_evidence.uid) == set(uids)
    assert called_evidence.timestamp == timestamp
    assert called_evidence.description == expected_description
