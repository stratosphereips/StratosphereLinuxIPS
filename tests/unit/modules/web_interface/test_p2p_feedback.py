"""
Tests that the reviews an analyst saves in the web interface change how
much Slips trusts the detections of the peer that reported the evidence.
"""

import json
import sqlite3
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from modules.p2p_trust.trust.report_validator import ReportValidator
from modules.supported_module_names import Modules
from modules.web_interface.server import RunDataReader
from tests.module_factory import ModuleFactory


def create_reader_with_local_and_peer_evidence(
    directory: Path,
) -> RunDataReader:
    """
    Returns a reader of a run that has two ARP_SCAN evidence about the same
    attacker, each with its own alert: "local" was detected by this Slips
    and "remote" was reported by the peer "peer-A".

    Parameters:
        directory: where the flows db of the test is created.
    """
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = directory / "flows.sqlite"
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.executescript(
            "CREATE TABLE alerts(alert_id TEXT PRIMARY KEY);"
            "CREATE TABLE evidence(evidence_id TEXT PRIMARY KEY,data TEXT);"
            "CREATE TABLE alert_evidence(alert_id TEXT,evidence_id TEXT);"
            "CREATE TABLE evidence_flows(evidence_id TEXT,uid TEXT);"
            "CREATE TABLE flows(uid TEXT); CREATE TABLE altflows(uid TEXT);"
            "INSERT INTO alerts VALUES ('local-alert'),('peer-alert');"
            "INSERT INTO alert_evidence VALUES ('local-alert','local'),('peer-alert','remote');"
        )
        now = time.time()
        detector_info = {
            "evidence_type": "ARP_SCAN",
            "module": Modules.ARP.value,
            "rule_version": "rule-v1",
            "family": "network_discovery",
            "method": "HEURISTIC",
            "observed_at": now,
            "network_id": "gateway:home",
        }
        for identifier in ("local", "remote"):
            raw = {
                "id": identifier,
                "timestamp": now,
                "attacker": {"value": "192.168.1.185"},
                "evidence_type": "ARP_SCAN",
                "threat_level": "low",
                "confidence": 0.8,
                "source_module": Modules.ARP.value,
                "detection_provenance": detector_info,
            }
            if identifier == "remote":
                raw.update(
                    {
                        "evidence_type": "P2P_REPORT",
                        "detection_provenance": {},
                        "peer_report": {
                            "peer_id": "peer-A",
                            "score": 0.2,
                            "confidence": 0.8,
                            "message_type": "blame",
                            "network_id": "gateway:home",
                            "provenance": [detector_info],
                        },
                    }
                )
            connection.execute(
                "INSERT INTO evidence VALUES (?,?)",
                (identifier, json.dumps(raw)),
            )
    return reader


@pytest.mark.parametrize(
    "verdict,expected",
    [
        ("true_positive", 1),
        ("false_positive", -1),
        ("expected_behavior", -1),
        ("inconclusive", 0),
    ],
)
def test_reviewing_peer_evidence_counts_for_or_against_the_peer_until_reopened(
    tmp_path: Path, verdict: str, expected: int
) -> None:
    """
    When the analyst says that evidence reported by a peer is a true
    positive, it counts as a confirmed detection of that peer. A false
    positive or expected behavior counts against it, and a review without a
    clear verdict doesn't count. Reopening the review takes it back.

    Parameters:
        verdict: what the analyst chose for the evidence.
        expected: confirmed detections minus false positives of the peer
            after the review.
    """
    _factory = ModuleFactory()
    reader = create_reader_with_local_and_peer_evidence(tmp_path)
    result = reader.save_review_action(
        "evidence",
        {
            "id": "remote",
            "action": "review",
            "status": verdict,
            "note": "Checked the traffic",
        },
    )
    assert result["p2p_feedback"] == "applied"
    validator = ReportValidator(reader._get_report_validation_db_path())
    adjustment = validator.get_detector_trust_adjustment_of_peer(
        "peer-A", "ARP_SCAN", "rule-v1"
    )
    assert adjustment["confirmed"] - adjustment["false_positive"] == expected
    reader.save_review_action(
        "evidence",
        {
            "id": "remote",
            "action": "review",
            "status": "unreviewed",
            "note": "Reopened",
        },
    )
    assert (
        validator.get_detector_trust_adjustment_of_peer(
            "peer-A", "ARP_SCAN", "rule-v1"
        )["adjustment"]
        == 0
    )


def test_peer_feedback_is_paused_while_alert_and_evidence_reviews_disagree(
    tmp_path: Path,
) -> None:
    """
    The evidence of the peer is reviewed as a true positive, then its alert
    as a false positive. While they disagree nothing counts for the peer.
    When the alert is reopened, the true positive counts again.
    """
    _factory = ModuleFactory()
    reader = create_reader_with_local_and_peer_evidence(tmp_path)
    reader.save_review_action(
        "evidence",
        {"id": "remote", "action": "review", "status": "true_positive"},
    )
    reader.save_review_action(
        "alert",
        {
            "id": "peer-alert",
            "action": "review",
            "status": "resolved",
            "verdict": "false_positive",
            "note": "False alarm",
        },
    )
    validator = ReportValidator(reader._get_report_validation_db_path())
    assert (
        validator.get_detector_trust_adjustment_of_peer(
            "peer-A", "ARP_SCAN", "rule-v1"
        )["adjustment"]
        == 0
    )
    reader.save_review_action(
        "alert",
        {
            "id": "peer-alert",
            "action": "review",
            "status": "active",
            "verdict": "",
            "note": "Reopened",
        },
    )
    assert (
        validator.get_detector_trust_adjustment_of_peer(
            "peer-A", "ARP_SCAN", "rule-v1"
        )["confirmed"]
        == 1
    )


def test_deleting_an_alert_keeps_the_review_of_evidence_that_another_alert_has(
    tmp_path: Path,
) -> None:
    """
    Deleting an alert with its evidence doesn't delete evidence that
    another alert also has, so its review still counts for the peer. It
    stops counting when the evidence itself is deleted.
    """
    _factory = ModuleFactory()
    reader = create_reader_with_local_and_peer_evidence(tmp_path)
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute(
            "INSERT INTO alert_evidence VALUES ('local-alert','remote')"
        )
    reader.save_review_action(
        "evidence",
        {"id": "remote", "action": "review", "status": "true_positive"},
    )
    result = reader.save_review_action(
        "alert",
        {
            "id": "peer-alert",
            "action": "delete",
            "depth": "evidence",
            "note": "Duplicate alert",
        },
    )
    validator = ReportValidator(reader._get_report_validation_db_path())
    assert result["shared_preserved"] == 1
    assert (
        validator.get_detector_trust_adjustment_of_peer(
            "peer-A", "ARP_SCAN", "rule-v1"
        )["confirmed"]
        == 1
    )
    reader.save_review_action(
        "evidence",
        {
            "id": "remote",
            "action": "delete",
            "depth": "evidence",
            "note": "Remove evidence",
        },
    )
    assert (
        validator.get_detector_trust_adjustment_of_peer(
            "peer-A", "ARP_SCAN", "rule-v1"
        )["adjustment"]
        == 0
    )


def test_review_is_saved_and_applied_later_when_the_p2p_database_is_locked(
    tmp_path: Path,
) -> None:
    """
    The review of the analyst is saved even when the P2P database can't be
    opened. The answer says the feedback is pending, and it is applied to
    the peer the next time the queued reviews are read.
    """
    _factory = ModuleFactory()
    reader = create_reader_with_local_and_peer_evidence(tmp_path)
    with patch(
        "modules.web_interface.server.ReportValidator",
        side_effect=sqlite3.OperationalError("locked"),
    ):
        result = reader.save_review_action(
            "evidence",
            {"id": "remote", "action": "review", "status": "false_positive"},
        )
    assert result["p2p_feedback"] == "pending"
    with sqlite3.connect(reader.sqlite_path) as connection:
        assert (
            connection.execute(
                "SELECT status FROM evidence_reviews WHERE evidence_id='remote'"
            ).fetchone()[0]
            == "false_positive"
        )
    validator = ReportValidator(reader._get_report_validation_db_path())
    assert validator.apply_queued_web_reviews(reader.sqlite_path) == 1
    assert (
        validator.get_detector_trust_adjustment_of_peer(
            "peer-A", "ARP_SCAN", "rule-v1"
        )["false_positive"]
        == 1
    )
