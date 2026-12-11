# SPDX-License-Identifier: GPL-2.0-only
"""
Builds the "which detector made this evidence" info (detection_provenance)
that is stored with our evidence and sent to peers with our reports.
"""

import hashlib
import ipaddress
from functools import lru_cache
from pathlib import Path
from typing import Any

from modules.supported_module_names import Modules
from slips_files.core.structures.evidence import (
    is_icmp_protocol,
    normalize_icmp_evidence,
)

# evidence slips makes from what peers reported, not from its own detectors
EVIDENCE_TYPES_MADE_FROM_PEER_REPORTS = {
    "P2P_REPORT",
    "MALICIOUS_IP_FROM_P2P_NETWORK",
}
# the only protocols we store or accept in the detector info of a report
SUPPORTED_PROTOCOLS = {"tcp", "udp", "icmp", "icmp6", "arp"}


def is_info_or_made_from_peer_report(record: dict[str, Any]) -> bool:
    """
    True for evidence that we don't validate or tell peers about: info
    evidence, and evidence that slips made from peer reports instead of
    from its own detectors.
    """
    return (
        str(record.get("evidence_type", ""))
        in EVIDENCE_TYPES_MADE_FROM_PEER_REPORTS
        or str(record.get("threat_level", "info")).lower() == "info"
    )


def build_detector_info_of_old_evidence(
    record: dict[str, Any],
) -> dict[str, Any]:
    """
    Evidence stored before slips started saving "detection_provenance" has
    no detector info, so we make a small one from what the evidence has.
    "legacy" means we don't know the version of the detector.
    """
    evidence_type = str(record.get("evidence_type", ""))
    detector_info = {
        "evidence_type": evidence_type,
        "module": str(record.get("source_module", "")),
        "rule_version": "legacy",
        "method": str(record.get("method", "HEURISTIC")).upper(),
    }
    detector_info["family"] = get_detector_family(
        evidence_type, detector_info["module"]
    )
    return detector_info


@lru_cache(maxsize=128)
def get_detector_version(module: str, version: str) -> str:
    """
    Returns a short hash of the slips version and the .py files in
    modules/<module>/, so 2 peers can tell if they run the same detector
    code without sending the code itself.
    returns "legacy" when a file of the module can't be read.
    """
    digest = hashlib.sha256(version.encode())
    if module in {item.value for item in Modules}:
        directory = Path("modules") / module
        for path in sorted(directory.glob("*.py")):
            digest.update(path.name.encode())
            try:
                digest.update(path.read_bytes())
            except OSError:
                return "legacy"
    return digest.hexdigest()[:24]


def get_detector_family(evidence_type: str, module: str) -> str:
    """
    Returns the name of the group of detectors this evidence belongs to.
    detectors of the same group look at the same kind of traffic or use the
    same feeds, so they are likely to be wrong together. 2 detections of the
    same family don't count as 2 independent confirmations, even when the
    detector versions differ.
    """
    if module in {
        Modules.THREAT_INTELLIGENCE,
        Modules.IP_INFO,
        Modules.VIRUSTOTAL,
    }:
        return "threat_intelligence"
    if any(token in evidence_type for token in ("DNS", "DGA", "NXDOMAIN")):
        return "dns_analysis"
    if any(token in evidence_type for token in ("SCAN", "ARP", "DHCP")):
        return "network_discovery"
    if module == Modules.CONN_ANALYZER:
        return "connection_policy"
    if "PASSWORD" in evidence_type or "SSH" in evidence_type:
        return "ssh_analysis"
    return module or "unknown"


def is_int_between(value: Any, lowest: int, highest: int) -> bool:
    """True for a real int (bools don't count) in [lowest, highest]."""
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and lowest <= value <= highest
    )


def get_ip_of_attacker_or_victim(entity: Any) -> tuple[str, str] | None:
    """
    entity is the attacker or the victim dict of an evidence.
    returns ("src_ip" or "dst_ip", the IP), or None when the entity is not
    an IP with a known direction.
    """
    if not isinstance(entity, dict) or entity.get("ioc_type") != "IP":
        return None
    direction = entity.get("direction")
    if direction not in {"SRC", "DST"}:
        return None
    if not isinstance(entity.get("value"), str):
        return None
    try:
        address = str(ipaddress.ip_address(entity.get("value")))
    except (TypeError, ValueError):
        return None
    return ("src_ip" if direction == "SRC" else "dst_ip"), address


def add_ips_to_detector_info(
    detector_info: dict[str, Any], record: dict[str, Any]
) -> None:
    """
    Adds src_ip and dst_ip from the attacker and the victim of the evidence.
    if the attacker and the victim claim the same side with different IPs,
    we can't tell which is right, so that side is left out.
    """
    for role in ("attacker", "victim"):
        side_and_ip = get_ip_of_attacker_or_victim(record.get(role))
        if not side_and_ip:
            continue
        side, address = side_and_ip
        if side in detector_info and detector_info[side] != address:
            detector_info.pop(side)
        else:
            detector_info[side] = address


def add_ports_and_icmp_to_detector_info(
    detector_info: dict[str, Any], record: dict[str, Any], proto: str
) -> None:
    """Adds the ports, and for ICMP the type and code, when they are valid."""
    for key in ("src_port", "dst_port"):
        if is_int_between(record.get(key), 1, 65535):
            detector_info[key] = record.get(key)
    if not is_icmp_protocol(proto):
        return
    for key in ("icmp_type", "icmp_code"):
        if is_int_between(record.get(key), 0, 255):
            detector_info[key] = record.get(key)


def build_detector_info(
    record: dict[str, Any], version: str
) -> dict[str, Any]:
    """
    Builds the dict that says which detector made this evidence and when.
    it is stored with the evidence as "detection_provenance" and sent to
    peers with our reports, so it only has small fields that are safe to
    share (no flow contents).

    record is the evidence as a dict, version is the slips version.
    returns {} for info evidence, for evidence that was made from peer
    reports, and for evidence of a module we don't know.
    """
    if is_info_or_made_from_peer_report(record):
        return {}
    module = str(record.get("source_module", ""))
    if module not in {item.value for item in Modules}:
        return {}
    evidence_type = str(record.get("evidence_type", ""))
    detector_info = {
        "evidence_type": evidence_type,
        "module": module,
        "rule_version": get_detector_version(module, version),
        "family": get_detector_family(evidence_type, module),
        "method": str(record.get("method", "HEURISTIC")).upper(),
        "observed_at": record.get("observed_at", 0),
        "evidence_id": str(record.get("id", "")),
    }
    # work on a copy, normalize_icmp_evidence() changes the dict it is given
    record = dict(record)
    normalize_icmp_evidence(record)
    description = record.get("description")
    if isinstance(description, str) and description:
        # 1 line, max 1024 chars
        detector_info["description"] = " ".join(description.split())[:1024]
    proto = str(record.get("proto") or "").lower()
    if proto == "icmpv6":
        proto = "icmp6"
    if proto in SUPPORTED_PROTOCOLS:
        detector_info["proto"] = proto
    add_ips_to_detector_info(detector_info, record)
    add_ports_and_icmp_to_detector_info(detector_info, record, proto)
    return detector_info
