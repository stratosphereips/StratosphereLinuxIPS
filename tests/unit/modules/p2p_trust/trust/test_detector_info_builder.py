"""Tests of the detector info we attach to the reports we send to peers."""

import time

import pytest

from modules.p2p_trust.trust.detector_info_builder import build_detector_info
from modules.p2p_trust.trust.detector_info_validator import (
    validate_detector_info_from_peer,
)
from modules.p2p_trust.trust.observation_record_builder import (
    build_observation_record,
)
from modules.supported_module_names import Modules
from tests.module_factory import ModuleFactory


@pytest.mark.parametrize("proto", ["icmp", "icmp6", "icmpv6"])
@pytest.mark.parametrize("is_from_old_slips", [False, True])
def test_icmp_type_and_code_are_sent_instead_of_ports(
    proto: str, is_from_old_slips: bool
) -> None:
    """
    ICMP evidence goes out with icmp_type/icmp_code, and reports of old slips
    that put the type in src_port are still read.
    """
    _factory = ModuleFactory()
    evidence = {
        "evidence_type": "DIFFERENT_LOCALNET",
        "source_module": Modules.CONN_ANALYZER.value,
        "threat_level": "high",
        "id": "local-icmp",
        "observed_at": time.time(),
        "proto": proto,
        "src_port": 11,
        "dst_port": 0,
        "description": f"A connection on port 0/{proto} outside the network",
    }
    sent = build_detector_info(evidence, "version")
    assert "src_port" not in sent and "dst_port" not in sent
    assert sent["icmp_type"] == 11 and sent["icmp_code"] == 0
    if is_from_old_slips:
        sent.pop("icmp_type")
        sent.pop("icmp_code")
        sent["src_port"] = 11

    received = validate_detector_info_from_peer([sent])[0]
    assert received["icmp_type"] == 11
    assert received["icmp_code"] == (None if is_from_old_slips else 0)
    assert not received["src_port"] and not received["dst_port"]
    assert "port" not in received["description"]

    with pytest.raises(ValueError, match="ICMP type/code"):
        validate_detector_info_from_peer([{**sent, "icmp_code": 256}])


@pytest.mark.parametrize("attacker_direction", ["SRC", "DST"])
@pytest.mark.parametrize(
    "src_ip,dst_ip",
    [("192.0.2.10", "192.0.2.20"), ("2001:db8::10", "2001:db8::20")],
)
def test_src_and_dst_ips_keep_their_roles(
    attacker_direction: str, src_ip: str, dst_ip: str
) -> None:
    """
    The src and dst of the flow stay src and dst for the peer, whichever of
    them is the attacker.
    """
    _factory = ModuleFactory()
    if attacker_direction == "SRC":
        attacker_ip, victim_ip, victim_direction = src_ip, dst_ip, "DST"
    else:
        attacker_ip, victim_ip, victim_direction = dst_ip, src_ip, "SRC"
    evidence = {
        "evidence_type": "UNKNOWN_PORT",
        "source_module": Modules.CONN_ANALYZER.value,
        "threat_level": "high",
        "id": "original",
        "observed_at": time.time(),
        "proto": "tcp",
        "src_port": 6668,
        "dst_port": 6668,
        "attacker": {
            "direction": attacker_direction,
            "ioc_type": "IP",
            "value": attacker_ip,
        },
        "victim": {
            "direction": victim_direction,
            "ioc_type": "IP",
            "value": victim_ip,
        },
    }
    sent = build_detector_info(evidence, "version")
    assert sent["src_ip"] == src_ip and sent["dst_ip"] == dst_ip
    received = validate_detector_info_from_peer([sent])[0]
    assert received["src_ip"] == src_ip and received["dst_ip"] == dst_ip
    assert received["proto"] == "tcp"


def test_info_evidence_is_not_shared_or_recorded() -> None:
    """
    Evidence with threat level info is not worth a report, so nothing is built
    for it.
    """
    _factory = ModuleFactory()
    assert (
        build_detector_info(
            {"evidence_type": "ARP_SCAN", "threat_level": "info"}, "version"
        )
        == {}
    )
    info_evidence = {
        "id": "info",
        "timestamp": time.time(),
        "attacker": {"value": "192.168.1.2"},
        "evidence_type": "CONNECTION_TO_PRIVATE_IP",
        "threat_level": "info",
    }
    assert build_observation_record(info_evidence, "gateway:home") == {}
