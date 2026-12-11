# SPDX-License-Identifier: GPL-2.0-only
"""
Turns a stored evidence into the small record that ReportValidator keeps
to compare detections with each other.
"""

import ipaddress
import math
from typing import Any

from modules.p2p_trust.trust.detector_info_builder import (
    build_detector_info_of_old_evidence,
    is_info_or_made_from_peer_report,
)
from slips_files.common.slips_utils import utils


def is_number_between_0_and_1(number: float) -> bool:
    return math.isfinite(number) and 0 <= number <= 1


def get_score_of_evidence(record: dict[str, Any], peer: dict) -> float:
    """
    Returns the score the peer reported. evidence of our own detectors has
    no peer score, so its threat level is used as the score (0 to 1).
    """
    return float(
        peer.get(
            "score",
            utils.threat_levels.get(
                str(record.get("threat_level")).lower(), 0
            ),
        )
    )


def build_observation_record(
    record: dict[str, Any], network_id: str
) -> dict[str, Any]:
    """
    Turns a stored evidence into the small record that ReportValidator
    keeps to compare detections with each other.
    works for evidence of our own detectors, and for evidence that was made
    from a peer report (it has a "peer_report" dict).

    network_id is the network slips is in now. it is used only when the
    evidence doesn't say which network it was seen in.
    returns {} for info evidence and for evidence with missing or bad
    fields.
    """
    evidence_type = str(record.get("evidence_type", ""))
    peer = record.get("peer_report") or {}
    detector_info = record.get("detection_provenance") or {}
    if not isinstance(peer, dict) or not isinstance(detector_info, dict):
        return {}
    try:
        observed_at = float(
            record.get("observed_at")
            or utils.convert_ts_format(record["timestamp"], "unixtimestamp")
        )
        target = str(ipaddress.ip_address(record["attacker"]["value"]))
        evidence_id = str(record["id"])
        score = get_score_of_evidence(record, peer)
        confidence = float(peer.get("confidence", record.get("confidence", 0)))
    except (KeyError, TypeError, ValueError, OverflowError):
        return {}
    if (
        not evidence_id
        or not math.isfinite(observed_at)
        or not is_number_between_0_and_1(score)
        or not is_number_between_0_and_1(confidence)
    ):
        return {}
    if not peer and is_info_or_made_from_peer_report(record):
        return {}
    if not detector_info and not peer:
        detector_info = build_detector_info_of_old_evidence(record)
    network_id = str(
        peer.get("network_id") or detector_info.get("network_id") or network_id
    )
    return {
        "id": evidence_id,
        "target": target,
        "target_key": f"{network_id}|{target}",
        "network_id": network_id,
        "evidence_type": evidence_type,
        "observed_at": observed_at,
        "score": score,
        "confidence": confidence,
        "provenance": peer.get("provenance", []) if peer else detector_info,
        "peer_id": str(peer.get("peer_id", "")),
        "message_type": str(peer.get("message_type", "")),
    }
