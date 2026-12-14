# SPDX-License-Identifier: GPL-2.0-only
"""
Checks the "which detector made this evidence" info that a peer sent with
its report, because nothing a peer sends can be trusted as is.
"""

import ipaddress
import math
import time
from typing import Any

from modules.p2p_trust.trust.detector_info_builder import (
    EVIDENCE_TYPES_MADE_FROM_PEER_REPORTS,
    SUPPORTED_PROTOCOLS,
    get_detector_family,
    is_int_between,
)
from modules.supported_module_names import Modules
from slips_files.core.structures.evidence import (
    EvidenceType,
    is_icmp_protocol,
    normalize_icmp_evidence,
)


def is_unsupported_long_connection(detection: dict[str, Any]) -> bool:
    """
    True for a long connection detection about ICMP, multicast or broadcast
    traffic. how long such a "connection" lasted means nothing, so we don't
    use these reports.
    detection is the detector info of a report (evidence_type, proto,
    src_ip, dst_ip).
    """
    if detection.get("evidence_type") != EvidenceType.LONG_CONNECTION.name:
        return False
    if is_icmp_protocol(detection.get("proto")):
        return True
    for field in ("src_ip", "dst_ip"):
        try:
            address = ipaddress.ip_address(detection.get(field))
        except (TypeError, ValueError):
            continue
        if address.is_multicast or str(address) == "255.255.255.255":
            return True
    return False


def is_short_printable_text(text: Any, max_length: int) -> bool:
    """True for a str of at most max_length chars with no control chars."""
    return (
        isinstance(text, str)
        and len(text) <= max_length
        and not any(ord(char) < 32 for char in text)
    )


def validate_detector_names_from_peer(item: dict[str, Any]) -> dict[str, Any]:
    """
    Checks the text fields a peer sent about one detection (evidence type,
    module, detector version, method, evidence id) and returns them.
    raises ValueError if any of them is not something slips could have sent.
    """
    fields = {}
    for key in (
        "evidence_type",
        "module",
        "rule_version",
        "method",
        "evidence_id",
    ):
        text = item.get(key, "")
        if not is_short_printable_text(text, 160):
            raise ValueError("Invalid report provenance field")
        fields[key] = text
    if (
        fields["evidence_type"] not in EvidenceType.__members__
        or fields["evidence_type"] in EVIDENCE_TYPES_MADE_FROM_PEER_REPORTS
    ):
        raise ValueError("Invalid reported evidence type")
    if fields["module"] not in {module.value for module in Modules}:
        raise ValueError("Unknown reported detector module")
    return fields


def validate_observation_time_from_peer(item: dict[str, Any]) -> float:
    """
    Returns the unix time the peer says it saw the detection.
    raises ValueError if it is missing, or more than 5 mins in the future.
    """
    try:
        observed_at = float(item.get("observed_at", 0))
    except OverflowError:
        # an int too big to be a float, e.g. 10**400
        raise ValueError("Invalid observation time")
    if (
        not math.isfinite(observed_at)
        or observed_at <= 0
        or observed_at > time.time() + 300
    ):
        raise ValueError("Invalid observation time")
    return observed_at


def validate_flow_details_from_peer(
    item: dict[str, Any], fields: dict[str, Any]
) -> None:
    """
    Checks the optional flow details a peer sent about one detection
    (description, proto, IPs, ports, ICMP type and code) and copies the ones
    that are there into fields.
    raises ValueError on the first bad value.
    """
    description = item.get("description", "")
    if not is_short_printable_text(description, 1024):
        raise ValueError("Invalid reported detection description")
    if description:
        fields["description"] = description

    proto = item.get("proto", "")
    if not isinstance(proto, str) or (
        proto and proto not in SUPPORTED_PROTOCOLS
    ):
        raise ValueError("Invalid reported detection protocol")
    if proto:
        fields["proto"] = proto

    for key in ("src_ip", "dst_ip"):
        if key not in item:
            continue
        address = item[key]
        # 45 is the longest an IPv6 address can be as text
        if not isinstance(address, str) or len(address) > 45:
            raise ValueError("Invalid reported detection address")
        try:
            fields[key] = str(ipaddress.ip_address(address))
        except ValueError as error:
            raise ValueError("Invalid reported detection address") from error

    for key in ("src_port", "dst_port"):
        if key not in item:
            continue
        if not is_int_between(item[key], 1, 65535):
            raise ValueError("Invalid reported detection port")
        fields[key] = item[key]

    for key in ("icmp_type", "icmp_code"):
        if key not in item:
            continue
        if not is_icmp_protocol(proto) or not is_int_between(
            item[key], 0, 255
        ):
            raise ValueError("Invalid reported ICMP type/code")
        fields[key] = item[key]


def validate_detector_info_from_peer(value: Any) -> list[dict[str, Any]]:
    """
    Checks the "provenance" list of a peer report. each item says which
    detector of the peer made a detection and when. we don't trust any of it,
    so every field is checked, and "family" is always computed here instead of
    taken from the peer.

    returns the cleaned list. reports from old slips versions don't have the
    list (None), for them we return [].
    raises ValueError when the list has more than 16 detections or any field
    is bad.
    """
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > 16:
        raise ValueError(
            "Report provenance must contain at most 16 detections"
        )
    detections = []
    for item in value:
        if not isinstance(item, dict):
            raise ValueError("Invalid report provenance")
        fields = validate_detector_names_from_peer(item)
        fields["observed_at"] = validate_observation_time_from_peer(item)
        validate_flow_details_from_peer(item, fields)
        normalize_icmp_evidence(fields)
        fields["family"] = get_detector_family(
            fields["evidence_type"], fields["module"]
        )
        detections.append(fields)
    return detections
