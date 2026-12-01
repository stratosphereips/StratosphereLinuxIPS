# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import pytest

from slips_files.core.probes.zeek import (
    DHCP,
)
from slips_files.core.structures.evidence import (
    EvidenceType,
)
from tests.module_factory import ModuleFactory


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
def test_check_no_evidence(count: int) -> None:
    """Fewer than 4 requested IPs set no evidence."""
    dhcp_scan = ModuleFactory().create_dhcp_scan_obj()
    for i in range(count):
        dhcp_scan.check("profile_192.0.2.1", "timewindow1", dhcp_request(i))
    dhcp_scan.db.set_evidence.assert_not_called()


def test_check_with_evidence() -> None:
    """
    The 4th requested IP sets a DHCP scan evidence that links to the 4
    requests. The 5th IP doesn't set another one.
    """
    dhcp_scan = ModuleFactory().create_dhcp_scan_obj()
    for i in range(5):
        dhcp_scan.check("profile_192.0.2.1", "timewindow5", dhcp_request(i))

    dhcp_scan.db.set_evidence.assert_called_once()
    evidence = dhcp_scan.db.set_evidence.call_args.args[0]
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
    dhcp_scan = ModuleFactory().create_dhcp_scan_obj()
    for i in range(12000):
        dhcp_scan.check("profile_192.0.2.1", "timewindow1", dhcp_request(i))
    all_evidence = [
        c.args[0] for c in dhcp_scan.db.set_evidence.call_args_list
    ]
    assert [e.confidence for e in all_evidence] == [0.8, 0.95, 1, 1, 1]
    assert all("approximately" in e.description for e in all_evidence[-2:])
    assert all(len(e.uid) <= 20 for e in all_evidence)


def test_dhcp_renewals_and_other_clients_are_not_added_up() -> None:
    """
    Asking for the same IP 20 times is one IP, and 4 IPs asked for by 4
    different MACs are not a scan by one client.
    """
    dhcp_scan = ModuleFactory().create_dhcp_scan_obj()
    for i in range(20):
        request = dhcp_request(
            i, starttime=1000 + i, requested_addr="192.0.2.2"
        )
        dhcp_scan.check("profile_192.0.2.1", "timewindow1", request)
    for i in range(4):
        request = dhcp_request(
            i, starttime=1400, smac=f"02:00:00:00:00:{i + 1:02x}"
        )
        dhcp_scan.check("profile_192.0.2.1", "timewindow1", request)
    dhcp_scan.db.set_evidence.assert_not_called()


@pytest.mark.parametrize(
    "closed_profileid_tw, expected_evidence",
    [
        # the counted requests are dropped, so the count starts again
        ("profile_192.0.2.1_timewindow1", 0),
        # another timewindow or profile doesn't touch the count
        ("profile_192.0.2.1_timewindow2", 1),
        ("profile_192.0.2.9_timewindow1", 1),
    ],
)
def test_forget_closed_timewindow(
    closed_profileid_tw: str, expected_evidence: int
) -> None:
    """
    Only the requests counted in the closed timewindow of that profile
    are forgotten.
    """
    dhcp_scan = ModuleFactory().create_dhcp_scan_obj()
    for i in range(3):
        dhcp_scan.check("profile_192.0.2.1", "timewindow1", dhcp_request(i))
    dhcp_scan.forget_closed_timewindow(closed_profileid_tw)
    dhcp_scan.check("profile_192.0.2.1", "timewindow1", dhcp_request(3))
    assert dhcp_scan.db.set_evidence.call_count == expected_evidence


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
    timestamp: str,
    profileid: str,
    twid: str,
    uids: list[str],
    number_of_requested_addrs: int,
    expected_description: str,
) -> None:
    dhcp_scan = ModuleFactory().create_dhcp_scan_obj()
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

    dhcp_scan.set_evidence_dhcp_scan(
        profileid, twid, flow, number_of_requested_addrs
    )

    assert dhcp_scan.db.set_evidence.call_count == 1

    called_evidence = dhcp_scan.db.set_evidence.call_args[0][0]
    assert called_evidence.evidence_type == EvidenceType.DHCP_SCAN
    assert called_evidence.attacker.value == saddr
    assert called_evidence.profile.ip == saddr
    assert called_evidence.timewindow.number == int(
        twid.replace("timewindow", "")
    )
    assert set(called_evidence.uid) == set(uids)
    assert called_evidence.timestamp == timestamp
    assert called_evidence.description == expected_description
