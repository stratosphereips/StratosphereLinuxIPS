# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import pytest
from types import SimpleNamespace

from slips_files.core.structures.evidence import (
    EvidenceType,
)
from tests.module_factory import ModuleFactory


def icmp_scan_notice(hosts: int, **changes: object) -> SimpleNamespace:
    """
    Returns a zeek ICMP scan notice of the source 192.0.2.1.

    Parameters:
        hosts: how many hosts zeek says were scanned.
        changes: the fields of the notice to change.
    """
    fields = dict(
        note="ICMPAddressScan",
        msg=f"ICMP scan on {hosts} hosts",
        saddr="192.0.2.1",
        uid=f"notice-{hosts}",
        starttime=1000 + hosts / 10000,
        interface="eth0",
    )
    fields.update(changes)
    return SimpleNamespace(**fields)


def test_icmp_scan_is_reported_again_only_when_it_grows() -> None:
    """
    zeek repeats its ICMP scan notice. A notice with the same number of
    hosts, or a few more, doesn't set another evidence.
    """
    icmp_sweep = ModuleFactory().create_icmp_sweep_obj()
    for hosts in (5, 5, 20, 100, 100, 1000, 2000, 10000):
        icmp_sweep.check("timewindow1", icmp_scan_notice(hosts))
    all_evidence = [
        c.args[0] for c in icmp_sweep.db.set_evidence.call_args_list
    ]
    # reported at 5, 20, 100, 1000 and 10000 hosts
    assert [e.confidence for e in all_evidence] == [0.65, 0.95, 1, 1, 1]


@pytest.mark.parametrize(
    "note, expected_evidence_type",
    [
        ("ICMP::TimestampScan", EvidenceType.ICMP_TIMESTAMP_SCAN),
        ("ICMP::ICMPAddressScan", EvidenceType.ICMP_ADDRESS_SCAN),
        ("ICMP::AddressMaskScan", EvidenceType.ICMP_ADDRESS_MASK_SCAN),
    ],
)
def test_check_sets_the_evidence_of_the_notice_type(
    note: str, expected_evidence_type: EvidenceType
) -> None:
    """Each of the 3 ICMP scan notices of zeek has its own evidence type."""
    icmp_sweep = ModuleFactory().create_icmp_sweep_obj()
    notice = icmp_scan_notice(20, note=note)
    icmp_sweep.check("timewindow3", notice)

    icmp_sweep.db.set_evidence.assert_called_once()
    evidence = icmp_sweep.db.set_evidence.call_args.args[0]
    assert evidence.evidence_type == expected_evidence_type
    assert evidence.attacker.value == "192.0.2.1"
    assert evidence.timewindow.number == 3
    assert evidence.uid == ["notice-20"]
    assert evidence.description == notice.msg


@pytest.mark.parametrize(
    "changes",
    [
        # not an ICMP scan notice
        dict(note="SSL::Invalid_Server_Cert"),
        # fewer hosts than pingscan_minimum_scanned_ips
        dict(msg="ICMP scan on 4 hosts"),
        # the number of hosts can't be read
        dict(msg="ICMP scan"),
        dict(starttime="not a time"),
    ],
)
def test_check_ignores_notices_it_cannot_use(changes: dict) -> None:
    """Other notices, small scans and broken notices set no evidence."""
    icmp_sweep = ModuleFactory().create_icmp_sweep_obj()
    icmp_sweep.check("timewindow1", icmp_scan_notice(20, **changes))
    icmp_sweep.db.set_evidence.assert_not_called()
