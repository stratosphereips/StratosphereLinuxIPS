"""Tests of the checks done on the detector info that peers send us."""

import pytest

from modules.p2p_trust.trust.detector_info_validator import (
    is_unsupported_long_connection,
    validate_detector_info_from_peer,
)
from tests.module_factory import ModuleFactory
from tests.unit.modules.p2p_trust.trust.test_report_validator import (
    build_peer_report,
)


@pytest.mark.parametrize(
    "evidence_type,dst_ip,proto,expected",
    [
        ("LONG_CONNECTION", "255.255.255.255", None, True),
        ("LONG_CONNECTION", "224.0.0.251", None, True),
        ("LONG_CONNECTION", "ff02::1", None, True),
        # a subnet broadcast can't be told apart from a normal IP
        ("LONG_CONNECTION", "192.168.1.255", None, False),
        ("LONG_CONNECTION", "192.168.1.135", None, False),
        ("LONG_CONNECTION", "", None, False),
        ("LONG_CONNECTION", "192.168.1.135", "icmp", True),
        ("LONG_CONNECTION", "192.168.1.135", "ICMP", True),
        ("LONG_CONNECTION", "192.168.1.135", "icmp6", True),
        ("LONG_CONNECTION", "192.168.1.135", "ICMPv6", True),
        ("LONG_CONNECTION", "192.168.1.135", 1, True),
        ("LONG_CONNECTION", "192.168.1.135", 58, True),
        ("LONG_CONNECTION", "192.168.1.135", "1", True),
        ("LONG_CONNECTION", "192.168.1.135", "58", True),
        ("LONG_CONNECTION", "192.168.1.135", "tcp", False),
        ("LONG_CONNECTION", "192.168.1.135", "udp", False),
        # other evidence types are never dropped by this check
        ("ARP_SCAN", "255.255.255.255", None, False),
        ("ARP_SCAN", "192.168.1.135", "icmp", False),
    ],
)
def test_long_connection_is_unsupported_for_icmp_multicast_and_broadcast(
    evidence_type: str,
    dst_ip: str,
    proto: str | int | None,
    expected: bool,
) -> None:
    """
    Only long connections over ICMP or to a multicast/broadcast IP are dropped.
    """
    _factory = ModuleFactory()
    detection = {
        "evidence_type": evidence_type,
        "src_ip": "192.168.1.135",
        "dst_ip": dst_ip,
        "proto": proto,
    }
    assert is_unsupported_long_connection(detection) is expected


@pytest.mark.parametrize(
    "field,bad_value",
    [
        ("module", "unknown"),
        # a peer must not report evidence that was made from a peer report
        ("evidence_type", "P2P_REPORT"),
        ("rule_version", "a" * 161),
        ("observed_at", float("nan")),
        # an int too big to fit in a float
        ("observed_at", 10**400),
    ],
)
def test_detector_info_with_bad_field_is_rejected(
    field: str, bad_value: object
) -> None:
    """
    An unknown module, a forbidden evidence type, a too long version or a nan
    or huge time raise ValueError.
    """
    _factory = ModuleFactory()
    detector_info = build_peer_report()["provenance"][0]
    detector_info[field] = bad_value
    with pytest.raises(ValueError):
        validate_detector_info_from_peer([detector_info])


@pytest.mark.parametrize(
    "bad_ip",
    [
        None,
        True,
        123,
        "example.org",
        "192.0.2.999",
        "<img src=x>",
        "1" * 46,
    ],
)
@pytest.mark.parametrize("field", ["src_ip", "dst_ip"])
def test_detector_info_with_bad_ip_is_rejected(
    field: str, bad_ip: object
) -> None:
    """
    src_ip and dst_ip are optional, but when a peer sends them they have to be
    real IPs.
    """
    _factory = ModuleFactory()
    detector_info = build_peer_report()["provenance"][0]
    assert validate_detector_info_from_peer([detector_info])
    with pytest.raises(ValueError, match="address"):
        validate_detector_info_from_peer([{**detector_info, field: bad_ip}])


def test_family_sent_by_peer_is_ignored() -> None:
    """
    A peer can't claim its detector is independent, we work out the family
    ourselves.
    """
    _factory = ModuleFactory()
    detector_info = build_peer_report()["provenance"][0]
    detector_info["family"] = "forged-independent-family"
    validated = validate_detector_info_from_peer([detector_info])
    assert validated[0]["family"] == "network_discovery"
