# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
"""Unit test for modules/arp.py"""

from tests.module_factory import ModuleFactory
from tests.unit.modules.arp.test_scan_detector import (
    SCOPE,
    SOURCE,
    burst,
    request,
    train,
)
from dataclasses import asdict
from unittest.mock import Mock, patch
import json
import ipaddress
import sqlite3
from pathlib import Path
import pytest
from modules.arp.scan_history import ARPHistoryStore
from slips_files.core.structures.evidence import EvidenceType
from slips_files.core.flows.zeek import ARP

profileid = "profile_192.168.1.1"
twid = "timewindow1"


@pytest.mark.parametrize(
    "daddr, saddr, expected_result",
    [
        # Test case 1: IP outside local network
        ("1.1.1.1", "192.168.1.1", True),
        # Test case 2: IP inside local network
        ("192.168.1.2", "192.168.1.1", False),
        # Test case 3: Multicast address
        ("224.0.0.1", "192.168.1.1", False),
        # Test case 4: Link-local address
        ("169.254.1.1", "192.168.1.1", False),
        # Test case 5: Same subnet, different IP
        ("192.168.1.100", "192.168.1.1", False),
        # Test case 6: ARP probe (source 0.0.0.0)
        ("192.168.1.2", "0.0.0.0", False),
        # Test case 7: ARP probe (destination 0.0.0.0)
        ("0.0.0.0", "192.168.1.1", False),
    ],
)
def test_check_dstip_outside_localnet(daddr, saddr, expected_result):
    arp = ModuleFactory().create_arp_obj()
    flow = ARP(
        starttime="1726238443.1344972",
        uid="123",
        saddr=saddr,
        daddr=daddr,
        smac="",
        dmac="",
        src_hw="",
        dst_hw="",
        operation="",
    )
    twid = "timewindow1"

    arp.home_network = [ipaddress.IPv4Network("192.168.0.0/16")]

    result = arp.check_dstip_outside_localnet(twid, flow)
    assert result == expected_result


@pytest.mark.parametrize(
    "dst_mac, dst_hw, src_mac, src_hw, expected_result",
    [
        # Test case 1: Valid unsolicited ARP
        (
            "ff:ff:ff:ff:ff:ff",
            "ff:ff:ff:ff:ff:ff",
            "44:11:44:11:44:11",
            "44:11:44:11:44:11",
            True,
        ),
        # Test case 2: Invalid dst_mac
        (
            "00:11:22:33:44:55",
            "ff:ff:ff:ff:ff:ff",
            "44:11:44:11:44:11",
            "44:11:44:11:44:11",
            None,
        ),
        # Test case 3: Invalid dst_hw
        (
            "ff:ff:ff:ff:ff:ff",
            "00:11:22:33:44:55",
            "44:11:44:11:44:11",
            "44:11:44:11:44:11",
            None,
        ),
        # Test case 4: Invalid src_mac
        # (all zeros)
        (
            "ff:ff:ff:ff:ff:ff",
            "ff:ff:ff:ff:ff:ff",
            "00:00:00:00:00:00",
            "44:11:44:11:44:11",
            None,
        ),
        # Test case 5: Invalid src_hw
        # (all zeros)
        (
            "ff:ff:ff:ff:ff:ff",
            "ff:ff:ff:ff:ff:ff",
            "44:11:44:11:44:11",
            "00:00:00:00:00:00",
            None,
        ),
        # Test case 6: Alternative valid case
        # (dst_hw all zeros)
        (
            "ff:ff:ff:ff:ff:ff",
            "00:00:00:00:00:00",
            "44:11:44:11:44:11",
            "44:11:44:11:44:11",
            None,
        ),
    ],
)
def test_detect_unsolicited_arp(
    dst_mac, dst_hw, src_mac, src_hw, expected_result
):
    arp = ModuleFactory().create_arp_obj()
    flow = ARP(
        starttime="1726238443.1344972",
        uid="123",
        saddr="192.168.1.1",
        daddr="1.1.1.1",
        smac=src_mac,
        dmac=dst_mac,
        src_hw=src_hw,
        dst_hw=dst_hw,
        operation="",
    )
    twid = "timewindow1"

    result = arp.detect_unsolicited_arp(twid, flow)
    assert result == expected_result


def test_detect_mitm_arp_attack_with_original_ip():
    arp = ModuleFactory().create_arp_obj()
    flow = ARP(
        starttime="1726238443.1344972",
        uid="123",
        saddr="192.168.1.3",
        daddr="1.1.1.1",
        smac="44:11:44:11:44:11",
        dmac="",
        src_hw="",
        dst_hw="",
        operation="",
    )

    twid = "timewindow1"
    original_ip = "192.168.1.1"
    gateway_ip = "192.168.1.254"
    gateway_mac = "aa:bb:cc:dd:ee:ff"

    arp.db.get_ip_of_mac.return_value = json.dumps([f"profile_{original_ip}"])
    arp.db.get_gateway_ip.return_value = gateway_ip
    arp.db.get_gateway_mac.return_value = gateway_mac

    result = arp.detect_mitm_arp_attack(twid, flow)
    assert result is True


def test_detect_mitm_arp_attack_same_ip():
    arp = ModuleFactory().create_arp_obj()
    flow = ARP(
        starttime="1726238443.1344972",
        uid="123",
        saddr="192.168.1.1",
        daddr="1.1.1.1",
        smac="44:11:44:11:44:11",
        dmac="",
        src_hw="",
        dst_hw="",
        operation="",
    )
    twid = "timewindow1"
    original_ip = "192.168.1.1"
    gateway_ip = "192.168.1.254"
    gateway_mac = "aa:bb:cc:dd:ee:ff"

    arp.db.get_ip_of_mac.return_value = json.dumps([f"profile_{original_ip}"])
    arp.db.get_gateway_ip.return_value = gateway_ip
    arp.db.get_gateway_mac.return_value = gateway_mac

    result = arp.detect_mitm_arp_attack(twid, flow)
    assert result is None


def test_detect_mitm_arp_attack_gateway_mac():
    arp = ModuleFactory().create_arp_obj()
    flow = ARP(
        starttime="1726238443.1344972",
        uid="123",
        saddr="192.168.1.3",
        daddr="1.1.1.1",
        smac="44:11:44:11:44:11",
        dmac="",
        src_hw="",
        dst_hw="",
        operation="",
    )
    twid = "timewindow1"
    original_ip = "192.168.1.1"
    gateway_ip = "192.168.1.254"
    gateway_mac = "44:11:44:11:44:11"

    arp.db.get_ip_of_mac.return_value = json.dumps([f"profile_{original_ip}"])
    arp.db.get_gateway_ip.return_value = gateway_ip
    arp.db.get_gateway_mac.return_value = gateway_mac

    result = arp.detect_mitm_arp_attack(twid, flow)
    assert result is True


def test_detect_mitm_arp_attack_gateway_ip_as_victim():
    arp = ModuleFactory().create_arp_obj()
    flow = ARP(
        starttime="1726238443.1344972",
        uid="123",
        saddr="192.168.1.3",
        daddr="1.1.1.1",
        smac="44:11:44:11:44:11",
        dmac="",
        src_hw="",
        dst_hw="",
        operation="",
    )
    twid = "timewindow1"
    original_ip = "192.168.1.254"
    gateway_ip = "192.168.1.254"
    gateway_mac = "aa:bb:cc:dd:ee:ff"

    arp.db.get_ip_of_mac.return_value = json.dumps([f"profile_{original_ip}"])
    arp.db.get_gateway_ip.return_value = gateway_ip
    arp.db.get_gateway_mac.return_value = gateway_mac

    result = arp.detect_mitm_arp_attack(twid, flow)
    assert result is True


def test_detect_mitm_arp_attack_no_original_ip():
    arp = ModuleFactory().create_arp_obj()
    flow = ARP(
        starttime="1726238443.1344972",
        uid="123",
        saddr="192.168.1.3",
        daddr="1.1.1.1",
        smac="44:11:44:11:44:11",
        dmac="",
        src_hw="",
        dst_hw="",
        operation="",
    )
    twid = "timewindow1"
    gateway_ip = "192.168.1.254"
    gateway_mac = "aa:bb:cc:dd:ee:ff"

    arp.db.get_ip_of_mac.return_value = None
    arp.db.get_gateway_ip.return_value = gateway_ip
    arp.db.get_gateway_mac.return_value = gateway_mac

    result = arp.detect_mitm_arp_attack(twid, flow)
    assert result is None


@pytest.mark.parametrize(
    "operation, dst_hw, expected_result",
    [
        # Test case 1: Valid gratuitous ARP
        # (reply, broadcast dst_hw)
        ("reply", "ff:ff:ff:ff:ff:ff", True),
        # Test case 2: Valid gratuitous ARP
        # (reply, all-zero dst_hw)
        ("reply", "00:00:00:00:00:00", True),
        # Test case 3: Not gratuitous (request)
        ("request", "ff:ff:ff:ff:ff:ff", False),
        # Test case 4: Not gratuitous (unicast dst_hw)
        ("reply", "00:11:22:33:44:55", False),
    ],
)
def test_check_if_gratutitous_arp(operation, dst_hw, expected_result):
    flow = ARP(
        starttime="1726238443.1344972",
        uid="123",
        saddr="192.168.1.3",
        daddr="1.1.1.1",
        smac="44:11:44:11:44:11",
        dmac="",
        src_hw="",
        dst_hw=dst_hw,
        operation=operation,
    )
    arp = ModuleFactory().create_arp_obj()
    result = arp.check_if_gratutitous_arp(flow)
    assert result == expected_result


@pytest.mark.parametrize(
    "familiar, count, evidence_type, threat_level",
    [
        # 15 IPs the host never talked to, asked for in order
        (False, 15, "ARP_SCAN", "LOW"),
        # 40 neighbours the host already uses
        (True, 40, "ARP_DISCOVERY", "INFO"),
    ],
)
def test_check_arp_scan_sets_evidence(
    familiar: bool, count: int, evidence_type: str, threat_level: str
) -> None:
    """
    A scan is reported as a low ARP_SCAN, and a large burst to known
    neighbours as an info-only ARP_DISCOVERY.
    """
    arp = ModuleFactory().create_arp_obj()
    if familiar:
        scope = arp._get_scan_context("eth0", 1000)[0]
        train(arp.scan_detector, list(range(1, count + 1)), scope)

    for target in range(1, count + 1):
        arp.check_arp_scan(
            f"profile_{SOURCE}", "timewindow2", request(target, 1000)
        )
    arp.shutdown_gracefully()

    arp.db.set_evidence.assert_called_once()
    evidence = arp.db.set_evidence.call_args.args[0]
    assert evidence.evidence_type.name == evidence_type
    assert evidence.threat_level.name == threat_level
    assert evidence.profile.ip == SOURCE
    assert evidence.timewindow.number == 2
    assert evidence.interface == "eth0"
    # one evidence never carries more than 20 uids
    assert len(set(evidence.uid)) == min(count, 20)
    assert evidence.detection_details["arp_scan"]["targets"] == count


def test_packet_is_matched_to_the_network_it_was_sent_on() -> None:
    """
    After the host moves to another network, an older packet is still
    judged against the network it was sent on.
    """
    arp = ModuleFactory().create_arp_obj()
    arp.live = True
    arp.db.get_network_state.return_value = {
        "gateway_mac": "02:00:00:00:00:02",
        "gateway_ip": "192.168.1.1",
        "local_network": "192.168.1.0/24",
        # the host moved to this network at t=200
        "changed_at": 200,
        "history": [
            {
                "gateway_mac": "02:00:00:00:00:01",
                "local_network": "192.168.1.0/24",
                "changed_at": 50,
            }
        ],
    }

    before_the_move = arp._get_scan_context("default", 100)[0]
    after_the_move = arp._get_scan_context("default", 300)[0]
    before_any_known_network = arp._get_scan_context("default", 10)[0]

    assert before_the_move.startswith("gateway:02:00:00:00:00:01")
    assert after_the_move.startswith("gateway:02:00:00:00:00:02")
    # no gateway is known for that time, so no saved network is used
    assert before_any_known_network.startswith("run:")
    # the db is asked once, the next packets use the cached answer
    arp.db.get_network_state.assert_called_once_with("eth0")


def test_main_reports_a_scan_read_from_new_arp() -> None:
    """15 ARP requests to new IPs in new_arp end up as one evidence."""
    arp = ModuleFactory().create_arp_obj()
    msgs = []
    for target in range(1, 16):
        flow = ARP(**vars(request(target, 1000)))
        msg = {
            "flow": asdict(flow),
            "profileid": f"profile_{SOURCE}",
            "twid": "timewindow1",
        }
        msgs.append({"data": json.dumps(msg)})
    arp.get_msg = Mock(
        side_effect=lambda channel: (
            msgs.pop(0) if channel == "new_arp" and msgs else None
        )
    )
    arp.check_dstip_outside_localnet = Mock()

    arp.main()
    arp.shutdown_gracefully()

    assert arp.db.set_evidence.call_count == 1
    # the other detections still run on every request
    assert arp.check_dstip_outside_localnet.call_count == 15


def test_busy_contacts_file_is_retried_later() -> None:
    """
    When the file of saved contacts is locked, the module prints a
    warning and keeps going. The contacts are saved on shutdown.
    """
    arp = ModuleFactory().create_arp_obj()
    arp.get_msg = Mock(return_value=None)
    store = Mock()
    store.save.side_effect = [
        sqlite3.OperationalError("database is locked"),
        None,
    ]
    arp.history_store = store

    arp.main()
    assert any("will retry" in str(call) for call in arp.print.call_args_list)

    arp.shutdown_gracefully()
    assert store.save.call_count == 2
    store.close.assert_called_once()


def test_recorded_arp_scan_is_detected() -> None:
    """
    Replays the ARP scan saved in fixtures/arp_scan.jsonl. The scanner
    must be reported, in a few evidence and not one per packet.
    """
    arp = ModuleFactory().create_arp_obj()
    fixture = Path(__file__).with_name("fixtures") / "arp_scan.jsonl"
    for index, line in enumerate(fixture.read_text().splitlines()):
        raw = json.loads(line)
        flow = ARP(
            starttime=raw["ts"],
            uid=f"recorded-{index}",
            operation=raw["operation"],
            saddr=raw["orig_h"],
            daddr=raw["resp_h"],
            smac=raw["src_mac"],
            dmac=raw["dst_mac"],
            src_hw=raw["orig_hw"],
            dst_hw=raw["resp_hw"],
        )
        if flow.operation == "request":
            arp.check_arp_scan(f"profile_{flow.saddr}", "timewindow1", flow)
        else:
            scope = arp._get_scan_context(
                flow.interface, float(flow.starttime)
            )[0]
            arp.scan_detector.process_reply(flow, scope)
    arp.shutdown_gracefully()

    scans = [
        call.args[0]
        for call in arp.db.set_evidence.call_args_list
        if call.args[0].evidence_type == EvidenceType.ARP_SCAN
    ]
    assert any(evidence.profile.ip == "1.2.3.4" for evidence in scans)
    assert len(scans) <= 3
    assert all(len(evidence.uid) >= 10 for evidence in scans)


@pytest.mark.parametrize("live", [True, False])
def test_saved_contacts_are_only_loaded_on_live_traffic(
    tmp_path: Path, live: bool
) -> None:
    """
    After a restart on an interface, the neighbours a host used before
    are still known, so asking for them again is not a scan.
    A PCAP or zeek dir never loads saved contacts, so the same requests
    are a scan there.
    """
    root = tmp_path / "contacts"
    previous_run = ModuleFactory().create_arp_obj()
    train(previous_run.scan_detector, list(range(1, 16)))
    store = ARPHistoryStore(root / previous_run.name / "contacts.sqlite")
    store.save(previous_run.scan_detector, 1000)
    store.close()

    arp = ModuleFactory().create_arp_obj()
    arp.live = live
    arp.parent_output_dir = str(root)
    arp.conf.permanent_dir.return_value = str(root)
    with (
        patch("modules.arp.arp.utils.drop_root_privs_permanently"),
        patch("modules.arp.arp.time.time", return_value=1000),
    ):
        arp.pre_main()
        try:
            findings = burst(
                arp.scan_detector, list(range(1, 16)), scope=SCOPE
            )
            is_scan = any(finding.scan for finding in findings)
            assert is_scan is (not live)
        finally:
            arp.shutdown_gracefully()


@pytest.mark.parametrize("channel", ["new_flow", "new_arp"])
def test_main_skips_malformed_msgs(channel: str) -> None:
    """Msgs that can't be parsed are skipped without crashing the module."""
    arp = ModuleFactory().create_arp_obj()
    msgs = [
        {"data": "[]"},
        {"data": "null"},
        {"data": "bad-json"},
        {"data": '{"flow": []}'},
    ]
    arp.get_msg = Mock(
        side_effect=lambda name: (
            msgs.pop(0) if name == channel and msgs else None
        )
    )

    arp.main()

    assert not msgs
    arp.db.set_evidence.assert_not_called()


def test_scan_details_survive_evidence_and_p2p_serialization() -> None:
    """Keep ARP decision facts through the actual evidence facade's annotation."""
    arp = ModuleFactory().create_arp_obj()
    from unittest.mock import Mock
    from tests.unit.modules.arp.test_scan_detector import burst
    from slips_files.core.database.database_manager import DBManager
    from slips_files.core.structures.evidence import dict_to_evidence
    from slips_files.common.slips_utils import utils
    findings = burst(arp.scan_detector, list(range(1, 16)))
    arp.set_evidence_arp_scan(findings[0])
    evidence = arp.db.set_evidence.call_args.args[0]
    manager = DBManager.__new__(DBManager)
    manager.rdb = Mock()
    manager.rdb.get_network_state.return_value = {"gateway_mac": "02:00:00:00:00:01", "local_network": "192.168.1.0/24"}
    manager.sqlite = Mock()
    manager.sqlite.is_evidence_whitelisted.return_value = False
    manager.conf = Mock()
    manager.conf.disabled_detections.return_value = []
    manager.trust_db = Mock()
    manager.output_dir = "output/arp-scan-context"
    manager.main_pid = 1234
    manager.source_module = arp.name
    manager._get_evidence_interface = Mock(return_value="eth0")
    manager.update_threat_level = Mock()
    assert manager.set_evidence(evidence)
    restored = dict_to_evidence(utils.to_dict(evidence))
    assert restored.detection_details["arp_scan"]["targets"] == 15
    assert restored.detection_provenance["module"] == arp.name
    assert restored.detection_provenance["evidence_type"] == "ARP_SCAN"
