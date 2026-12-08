"""Tests of ReportValidator. They use a real sqlite db in tmp_path."""

import base64
import json
import sqlite3
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from modules.p2p_trust.catchup_exchanger import CatchupExchanger
from modules.p2p_trust.catchup_incidents_keeper import CatchupIncidentsKeeper
from modules.p2p_trust.catchup_settings import CatchupSettings
from modules.p2p_trust.p2p_trust import Trust
from modules.p2p_trust.trust.base_model import BaseModel
from modules.p2p_trust.trust.detector_info_builder import get_detector_family
from modules.p2p_trust.trust.detector_info_validator import (
    validate_detector_info_from_peer,
)
from modules.p2p_trust.trust.observation_record_builder import (
    build_observation_record,
)
from modules.p2p_trust.trust.report_validation_settings import (
    TRUST_CREDIT_HALF_LIFE_SECONDS,
)
from modules.p2p_trust.trust.report_validator import ReportValidator
from modules.p2p_trust.trust.web_reviews_importer import queue_review_event
from modules.supported_module_names import Modules
from tests.module_factory import ModuleFactory

TIME_PATCH_TARGET = "modules.p2p_trust.trust.report_validator.time.time"


def build_local_observation(
    identifier: str = "local",
    target: str = "192.168.1.185",
    kind: str = "ARP_SCAN",
    module: str = Modules.ARP,
    version: str = "rule-v1",
    method: str = "HEURISTIC",
) -> dict:
    """Returns an observation that our own slips made about target."""
    now = time.time()
    return {
        "id": identifier,
        "target": target,
        "target_key": f"gateway:home|{target}",
        "network_id": "gateway:home",
        "evidence_type": kind,
        "observed_at": now,
        "score": 1.0,
        "confidence": 1.0,
        "peer_id": "",
        "message_type": "",
        "provenance": {
            "evidence_type": kind,
            "module": module.value if isinstance(module, Modules) else module,
            "rule_version": version,
            "family": get_detector_family(kind, module),
            "method": method,
            "observed_at": now,
            "evidence_id": identifier,
        },
    }


def build_peer_report(
    identifier: str = "peer-record", peer: str = "peer-A", **kwargs: str
) -> dict:
    """
    Returns a blame that peer sent us. kwargs are passed to
    build_local_observation().
    """
    observation = build_local_observation(identifier, **kwargs)
    return {
        **observation,
        "peer_id": peer,
        "message_type": "blame",
        "raw_report_id": 10,
        "provenance": [observation["provenance"]],
    }


def build_review_event(
    reviewed_record: dict,
    verdict: str,
    revision: int = 1,
    source: str = "evidence:local",
) -> dict:
    """Returns the event the web interface queues when an analyst reviews."""
    return {
        "source": source,
        "revision": revision,
        "verdict": verdict,
        "records": [reviewed_record],
    }


@pytest.mark.parametrize("has_other_evidence", [False, True])
@pytest.mark.parametrize(
    "destination,proto",
    [
        ("255.255.255.255", None),
        ("192.168.1.135", "icmp"),
        ("fe80::44f:cfe7:e270:b19d", "icmp6"),
    ],
)
def test_unsupported_long_connections_are_not_shared_with_peers(
    tmp_path: Path,
    has_other_evidence: bool,
    destination: str,
    proto: str | None,
) -> None:
    """
    A stored broadcast or ICMP long connection stays out of our opinion and out
    of catch-up.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    long_connection = build_local_observation(
        kind="LONG_CONNECTION", module=Modules.CONN_ANALYZER
    )
    long_connection["provenance"].update(
        src_ip=long_connection["target"], dst_ip=destination, proto=proto
    )
    validator.store_local_observation(long_connection)
    if has_other_evidence:
        arp_scan = build_local_observation(identifier="valid")
        arp_scan["score"] = 0.2
        validator.store_local_observation(arp_scan)

    opinion = validator.get_local_opinion_of_target(
        long_connection["target_key"]
    )
    if has_other_evidence:
        assert opinion[:2] == (0.2, 1)
        assert [item["evidence_type"] for item in opinion[2]] == ["ARP_SCAN"]
    else:
        assert opinion == (None, None, [])
    with validator.connect() as connection:
        assert connection.execute(
            "SELECT COUNT(*) FROM observations"
        ).fetchone()[0] == 1 + int(has_other_evidence)

    incidents_keeper = CatchupIncidentsKeeper(
        tmp_path / "catchup.sqlite", CatchupSettings()
    )
    catchup_exchanger = CatchupExchanger(
        incidents_keeper, lambda: "gateway:home", lambda: "me", Mock()
    )
    catchup_exchanger.import_own_past_observations(validator)
    assert CatchupIncidentsKeeper.read_incidents_for_web(
        incidents_keeper.path, "gateway:home"
    )["total"] == int(has_other_evidence)


@pytest.mark.parametrize(
    "age_hours,half_life_hours,expected_confidence",
    [
        (0, 24, 1),
        (1, 24, 1),
        (25, 24, 0.5),
        (49, 24, 0.25),
        (97, 24, 0.0625),
        (49, 48, 0.5),
    ],
)
def test_confidence_in_old_local_evidence_halves_every_half_life(
    tmp_path: Path,
    age_hours: float,
    half_life_hours: float,
    expected_confidence: float,
) -> None:
    """
    Old evidence about a peer counts less after the first hour, but the score
    and the stored row stay the same.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    old_observation = build_local_observation()
    now = old_observation["observed_at"]
    old_observation["observed_at"] -= age_hours * 3600
    old_observation["provenance"]["observed_at"] = old_observation[
        "observed_at"
    ]
    validator.store_local_observation(old_observation)
    with patch(TIME_PATCH_TARGET, return_value=now):
        score, confidence, _ = validator.get_local_opinion_of_target(
            old_observation["target_key"],
            max_age=None,
            decay_half_life=half_life_hours * 3600,
        )
        assert score == 1
        assert confidence == pytest.approx(expected_confidence)
        # without a half life nothing fades
        assert validator.get_local_opinion_of_target(
            old_observation["target_key"], max_age=None
        )[:2] == (1, 1)
        model = BaseModel.__new__(BaseModel)
        model.reliability_weight = 0.7
        trust = model.compute_peer_trust(1, score, confidence)
        assert trust == pytest.approx(0.35 - expected_confidence / 2)
        assert trust < 0.35
    with validator.connect() as connection:
        stored = connection.execute(
            "SELECT data FROM observations"
        ).fetchone()[0]
        assert json.loads(stored) == old_observation
    if age_hours > 1:
        # new evidence about the same peer brings full confidence back
        fresh_observation = build_local_observation(identifier="fresh")
        fresh_observation["observed_at"] = now
        validator.store_local_observation(fresh_observation)
        with patch(TIME_PATCH_TARGET, return_value=now):
            assert validator.get_local_opinion_of_target(
                old_observation["target_key"],
                max_age=None,
                decay_half_life=86400,
            )[:2] == (1, 1)


@pytest.mark.parametrize(
    "age_hours,expected_confidence", [(0, 0), (97, 0.31875)]
)
def test_reports_of_peer_we_detected_long_ago_count_again(
    tmp_path: Path,
    age_hours: float,
    expected_confidence: float,
) -> None:
    """
    The fading of our evidence about a reporter also changes how much its
    reports weigh.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    evidence_about_reporter = build_local_observation()
    now = evidence_about_reporter["observed_at"]
    evidence_about_reporter["observed_at"] -= age_hours * 3600
    validator.store_local_observation(evidence_about_reporter)
    reported_ip = "198.51.100.10"
    validator.store_peer_report(build_peer_report(target=reported_ip))
    trustdb = Mock()
    trustdb.get_ip_of_peer.return_value = (
        now,
        evidence_about_reporter["target"],
    )
    trustdb.get_reporter_reliability.return_value = 1
    model = BaseModel(
        Mock(), trustdb, Mock(), validator, lambda: "gateway:home"
    )
    with patch(TIME_PATCH_TARGET, return_value=now):
        score, confidence = model.get_opinion_on_ip(reported_ip)
    assert score == 1
    assert confidence == pytest.approx(expected_confidence)


@pytest.mark.parametrize(
    "verdict,confirmed,false_positives",
    [
        ("true_positive", 1, 0),
        ("false_positive", 0, 1),
        ("expected_behavior", 0, 1),
        ("in_review", 0, 0),
        ("resolved", 0, 0),
        ("inconclusive", 0, 0),
        ("unreviewed", 0, 0),
    ],
)
def test_only_true_and_false_positive_reviews_change_trust(
    tmp_path: Path, verdict: str, confirmed: int, false_positives: int
) -> None:
    """
    Verdicts like in_review or resolved neither credit the peer nor lower the
    detector weight.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    validator.store_peer_report(build_peer_report())
    validator.apply_review(
        build_review_event(build_local_observation(), verdict)
    )
    adjustment = validator.get_detector_trust_adjustment_of_peer(
        "peer-A", "ARP_SCAN", "rule-v1"
    )
    assert (adjustment["confirmed"], adjustment["false_positive"]) == (
        confirmed,
        false_positives,
    )
    expected_weight = 0.5 if false_positives else 1
    assert (
        validator.get_detector_weight("ARP_SCAN", "rule-v1", "gateway:home|")
        == expected_weight
    )


def test_review_changes_are_applied_in_order_and_survive_restart(
    tmp_path: Path,
) -> None:
    """
    Conflicting, withdrawn and replayed reviews end in the right credit, and
    the credit keeps its first date.
    """
    _factory = ModuleFactory()
    path = tmp_path / "validation.sqlite"
    validator = ReportValidator(path)
    peer_report, local = build_peer_report(), build_local_observation()

    def get_adjustment() -> dict:
        return validator.get_detector_trust_adjustment_of_peer(
            "peer-A", "ARP_SCAN", "rule-v1"
        )

    validator.store_peer_report(peer_report)
    validator.apply_review(build_review_event(local, "true_positive"))
    with validator.connect() as connection:
        earned_at = connection.execute(
            "SELECT earned_at FROM credits"
        ).fetchone()[0]

    validator = ReportValidator(path)
    # an alert review that disagrees with the evidence review
    validator.apply_review(
        build_review_event(local, "false_positive", 2, "alert:case")
    )
    assert (
        validator.get_report_verdict(
            {**peer_report, "detector": peer_report["provenance"][0]}
        )
        == "conflict"
    )
    assert get_adjustment()["adjustment"] == 0

    validator.apply_review(
        build_review_event(local, "inconclusive", 3, "alert:case")
    )
    assert get_adjustment()["confirmed"] == 1

    validator.apply_review(build_review_event(local, "false_positive", 4))
    assert get_adjustment()["false_positive"] == 1

    # a replay of an old revision is ignored
    validator.apply_review(build_review_event(local, "true_positive", 1))
    validator.apply_review(build_review_event(local, "unreviewed", 5))
    assert get_adjustment()["adjustment"] == 0
    with validator.connect() as connection:
        assert (
            connection.execute("SELECT earned_at FROM credits").fetchone()[0]
            == earned_at
        )
    assert validator.get_feedback_revision() == 5


def test_peer_is_credited_once_per_host(tmp_path: Path) -> None:
    """
    Repeating a confirmed report with new detector versions gives no extra
    credit.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    validator.store_peer_report(build_peer_report())
    validator.apply_review(
        build_review_event(build_local_observation(), "true_positive")
    )
    for index in range(8):
        repeated_report = build_peer_report(
            f"repeat-{index}", version=f"new-{index}"
        )
        validator.store_peer_report(repeated_report)
        validator.apply_review(
            build_review_event(
                repeated_report,
                "true_positive",
                index + 2,
                f"evidence:{index}",
            )
        )
    with validator.connect() as connection:
        assert (
            connection.execute("SELECT COUNT(*) FROM credits").fetchone()[0]
            == 1
        )
    assert (
        validator.get_detector_trust_adjustment_of_peer(
            "peer-A", "ARP_SCAN", "rule-v1"
        )["confirmed"]
        == 1
    )
    assert (
        validator.get_detector_trust_adjustment_of_peer(
            "peer-A", "UNKNOWN_PORT", "rule-v1"
        )["adjustment"]
        == 0
    )
    assert (
        validator.get_detector_trust_adjustment_of_peer(
            "peer-A", "ARP_SCAN", "new-1"
        )["adjustment"]
        == 0
    )


@pytest.mark.parametrize(
    "method,family,confirmed_when_peer_was_first",
    [
        ("HEURISTIC", "other", 0),
        ("SIGNATURE", "other", 1),
        ("SIGNATURE", "network_discovery", 0),
        ("INTEGRITY", "other", 1),
        ("HONEYPOT", "unknown", 0),
    ],
)
@pytest.mark.parametrize("peer_first", [False, True])
def test_peer_is_confirmed_only_by_later_independent_local_evidence(
    tmp_path: Path,
    method: str,
    family: str,
    confirmed_when_peer_was_first: int,
    peer_first: bool,
) -> None:
    """
    Our own detection confirms a peer only if it is a signature or integrity
    check of another family and the peer reported first.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    local = build_local_observation(method=method)
    local["provenance"]["family"] = family
    if peer_first:
        validator.store_peer_report(build_peer_report())
    validator.store_local_observation(local)
    if not peer_first:
        validator.store_peer_report(build_peer_report())
    expected_confirmed = confirmed_when_peer_was_first if peer_first else 0
    adjustment = validator.get_detector_trust_adjustment_of_peer(
        "peer-A", "ARP_SCAN", "rule-v1"
    )
    assert adjustment["confirmed"] == expected_confirmed
    assert adjustment["adjustment"] == pytest.approx(0.05 * expected_confirmed)


def test_review_of_one_peer_report_does_not_credit_other_peers(
    tmp_path: Path,
) -> None:
    """
    A true positive review of peer-B's report gives nothing to peer-A who said
    the same.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    report_of_peer_a = build_peer_report()
    report_of_peer_b = build_peer_report("other", peer="peer-B")
    validator.store_peer_report(report_of_peer_a)
    validator.apply_review(
        build_review_event(report_of_peer_b, "true_positive")
    )
    assert (
        validator.get_detector_trust_adjustment_of_peer(
            "peer-A", "ARP_SCAN", "rule-v1"
        )["confirmed"]
        == 0
    )
    assert (
        validator.get_detector_trust_adjustment_of_peer(
            "peer-B", "ARP_SCAN", "rule-v1"
        )["confirmed"]
        == 1
    )


def test_detector_weight_counts_each_host_once_per_network(
    tmp_path: Path,
) -> None:
    """
    20 false positives about 1 host halve the weight once, and only for that
    detector, version and network.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    for index in range(20):
        validator.apply_review(
            build_review_event(
                build_local_observation(f"record-{index}"),
                "false_positive",
                index + 1,
                f"evidence:{index}",
            )
        )
    assert validator.get_detector_weight("ARP_SCAN", "rule-v1") == 0.5
    assert validator.get_detector_weight("ARP_SCAN", "other") == 1
    assert validator.get_detector_weight("UNKNOWN_PORT", "rule-v1") == 1
    assert (
        validator.get_detector_weight("ARP_SCAN", "rule-v1", "gateway:away|")
        == 1
    )


def test_trust_adjustment_is_capped_and_decays(tmp_path: Path) -> None:
    """
    10 confirmed hosts give at most +0.2, old credit fades, and 10 false
    positives give at most -0.3.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")

    def get_adjustment() -> float:
        return validator.get_detector_trust_adjustment_of_peer(
            "peer-A", "ARP_SCAN", "rule-v1"
        )["adjustment"]

    for index in range(10):
        peer_report = build_peer_report(
            str(index), target=f"192.168.1.{index + 10}"
        )
        validator.store_peer_report(peer_report)
        validator.apply_review(
            build_review_event(
                peer_report, "true_positive", index + 1, f"evidence:{index}"
            )
        )
    assert get_adjustment() == 0.2

    with validator.connect() as connection:
        connection.execute(
            "UPDATE credits SET earned_at=?",
            (time.time() - 4 * TRUST_CREDIT_HALF_LIFE_SECONDS,),
        )
    assert get_adjustment() == pytest.approx(0.03125, abs=0.0001)

    for index in range(10):
        peer_report = build_peer_report(
            str(index), target=f"192.168.1.{index + 10}"
        )
        validator.apply_review(
            build_review_event(
                peer_report,
                "false_positive",
                index + 100,
                f"evidence:{index}",
            )
        )
    with validator.connect() as connection:
        connection.execute("UPDATE credits SET earned_at=?", (time.time(),))
    assert get_adjustment() == -0.3


def test_failed_web_review_stays_queued_and_is_applied_once(
    tmp_path: Path,
) -> None:
    """
    A review that fails to apply is not lost, and applying it later twice
    counts once.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    flows_db_path = tmp_path / "flows.sqlite"
    with sqlite3.connect(flows_db_path) as connection:
        queue_review_event(
            connection,
            "evidence:local",
            "false_positive",
            [build_local_observation()],
        )
    with patch.object(
        validator,
        "apply_review",
        side_effect=sqlite3.OperationalError("locked"),
    ):
        with pytest.raises(sqlite3.OperationalError):
            validator.apply_queued_web_reviews(flows_db_path)
    with sqlite3.connect(flows_db_path) as connection:
        assert (
            connection.execute(
                "SELECT COUNT(*) FROM p2p_review_outbox"
            ).fetchone()[0]
            == 1
        )
    assert validator.apply_queued_web_reviews(flows_db_path) == 1
    assert validator.apply_queued_web_reviews(flows_db_path) == 0
    assert validator.get_detector_weight("ARP_SCAN", "rule-v1") == 0.5


def test_saved_web_reviews_are_imported_in_pages(tmp_path: Path) -> None:
    """
    Reviews made before p2p started are imported limit by limit, and a restart
    continues where it stopped.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    flows_db_path = tmp_path / "flows.sqlite"
    with sqlite3.connect(flows_db_path) as connection:
        connection.executescript(
            "CREATE TABLE evidence(evidence_id TEXT PRIMARY KEY,data TEXT);"
            "CREATE TABLE evidence_reviews("
            "evidence_id TEXT PRIMARY KEY,status TEXT,updated_at REAL);"
            "CREATE TABLE alert_reviews("
            "alert_id TEXT PRIMARY KEY,verdict TEXT,updated_at REAL);"
            "CREATE TABLE alert_evidence(alert_id TEXT,evidence_id TEXT);"
        )
        for index in range(3):
            evidence = {
                "id": str(index),
                "attacker": {"value": f"192.168.1.{index + 10}"},
                "timestamp": time.time(),
                "threat_level": "low",
                "confidence": 1,
                "evidence_type": "ARP_SCAN",
                "source_module": Modules.ARP.value,
            }
            connection.execute(
                "INSERT INTO evidence VALUES (?,?)",
                (str(index), json.dumps(evidence)),
            )
            connection.execute(
                "INSERT INTO evidence_reviews VALUES (?,?,?)",
                (str(index), "false_positive", index + 1),
            )

    def build_observation_in_home_network(evidence: dict) -> dict:
        return build_observation_record(evidence, "gateway:home")

    assert (
        validator.import_saved_web_reviews(
            flows_db_path, build_observation_in_home_network, limit=2
        )
        == 2
    )
    validator = ReportValidator(validator.path)
    assert (
        validator.import_saved_web_reviews(
            flows_db_path, build_observation_in_home_network, limit=2
        )
        == 1
    )
    assert (
        validator.import_saved_web_reviews(
            flows_db_path, build_observation_in_home_network, limit=2
        )
        == 0
    )
    assert (
        validator.get_detector_weight("ARP_SCAN", "rule-v1", "gateway:home|")
        == 0.25
    )


@pytest.mark.parametrize(
    "families,expected_support",
    [
        (
            ["network_discovery", "network_discovery", "network_discovery"],
            0.35,
        ),
        (
            ["network_discovery", "connection_policy", "threat_intelligence"],
            1.05,
        ),
    ],
)
def test_reports_from_same_detector_family_count_once(
    tmp_path: Path, families: list[str], expected_support: float
) -> None:
    """
    3 peers using the same kind of detector support a block as much as 1 peer
    does.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    for index, family in enumerate(families):
        peer_report = build_peer_report(str(index), peer=f"peer-{index}")
        peer_report["provenance"][0]["family"] = family
        validator.store_peer_report(peer_report)
    trustdb = Mock()
    trustdb.get_ip_of_peer.side_effect = lambda peer: (
        time.time(),
        f"192.168.1.{int(peer[-1]) + 10}",
    )
    trustdb.get_reporter_reliability.return_value = 1
    trustdb.get_reporter_reputation.return_value = (None, None)
    model = BaseModel(
        Mock(), trustdb, Mock(), validator, lambda: "gateway:home"
    )
    score, confidence = model.get_opinion_on_ip("192.168.1.185")
    assert score == 1
    assert confidence == pytest.approx(0.35)
    assert model.last_corroboration["support"] == pytest.approx(
        expected_support
    )


def test_false_report_is_penalized_after_earlier_credit(
    tmp_path: Path,
) -> None:
    """
    A credit for a host does not protect the peer from a later false report
    about the same host.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    correct_report = build_peer_report()
    validator.store_peer_report(correct_report)
    validator.apply_review(build_review_event(correct_report, "true_positive"))
    wrong_report = build_peer_report(
        "wrong", kind="UNKNOWN_PORT", module=Modules.CONN_ANALYZER
    )
    validator.store_peer_report(wrong_report)
    validator.apply_review(
        build_review_event(wrong_report, "false_positive", 2, "evidence:wrong")
    )
    assert (
        validator.get_detector_trust_adjustment_of_peer(
            "peer-A", "ARP_SCAN", "rule-v1"
        )["confirmed"]
        == 1
    )
    assert (
        validator.get_detector_trust_adjustment_of_peer(
            "peer-A", "UNKNOWN_PORT", "rule-v1"
        )["false_positive"]
        == 1
    )
    # changing the review to true positive gives no second credit
    validator.apply_review(
        build_review_event(wrong_report, "true_positive", 3, "evidence:wrong")
    )
    assert (
        validator.get_detector_trust_adjustment_of_peer(
            "peer-A", "UNKNOWN_PORT", "rule-v1"
        )["adjustment"]
        == 0
    )
    with validator.connect() as connection:
        assert (
            connection.execute("SELECT COUNT(*) FROM credits").fetchone()[0]
            == 1
        )


def test_later_review_wins_when_clock_goes_back(tmp_path: Path) -> None:
    """
    A correction queued after the wall clock moved backwards is still applied.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    flows_db_path = tmp_path / "flows.sqlite"
    time_ns_target = (
        "modules.p2p_trust.trust.web_reviews_importer.time.time_ns"
    )
    with patch(time_ns_target, return_value=100):
        with sqlite3.connect(flows_db_path) as connection:
            queue_review_event(
                connection,
                "evidence:local",
                "false_positive",
                [build_local_observation()],
            )
    validator.apply_queued_web_reviews(flows_db_path)
    revision_before = validator.get_feedback_revision()
    with patch(time_ns_target, return_value=10):
        with sqlite3.connect(flows_db_path) as connection:
            queue_review_event(
                connection,
                "evidence:local",
                "true_positive",
                [build_local_observation()],
            )
    validator.apply_queued_web_reviews(flows_db_path)
    assert validator.get_feedback_revision() > revision_before
    assert validator.get_detector_weight("ARP_SCAN", "rule-v1") == 1


def test_shared_report_passes_peer_checks_and_stops_after_false_positive(
    tmp_path: Path,
) -> None:
    """
    What we answer to a peer request passes the peer side checks, and we stop
    answering once the evidence is a false positive.
    """
    director = ModuleFactory().create_go_director_obj()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    director.report_validator = validator
    director.get_network_id = lambda: "gateway:home"
    local = build_local_observation()
    validator.store_local_observation(local)
    with patch(
        "modules.p2p_trust.utils.go_director.utils.get_own_ips",
        return_value=[],
    ):
        director.respond_to_message_request("192.168.1.185", "remote")
    envelope = json.loads(director.db.publish.call_args.args[1])
    message = json.loads(base64.b64decode(envelope["message"]))
    detector_info = validate_detector_info_from_peer(
        message["evaluation"]["provenance"]
    )[0]
    assert detector_info["module"] == Modules.ARP.value
    assert message["evaluation"]["score"] == 1
    assert envelope["recipient"] == "remote"

    # feed the same message back as if a peer sent it to us
    director.trustdb.get_ip_of_peer.return_value = (
        time.time(),
        "192.168.1.10",
    )
    director.trustdb.get_latest_report_id.return_value = 20
    director.db.get_tw_of_ts.return_value = ["timewindow1"]
    director.process_message_report("remote", int(time.time()), message)
    received_reports = validator.get_recent_reports_about_target(
        "gateway:home|192.168.1.185"
    )
    assert received_reports[0]["detector"]["evidence_type"] == "ARP_SCAN"
    assert received_reports[0]["raw_report_id"] == 20
    assert (
        director.db.set_evidence.call_args.args[0].peer_report["peer_id"]
        == "remote"
    )

    validator.apply_review(build_review_event(local, "false_positive"))
    director.db.publish.reset_mock()
    with patch(
        "modules.p2p_trust.utils.go_director.utils.get_own_ips",
        return_value=[],
    ):
        director.respond_to_message_request("192.168.1.185", "remote")
    director.db.publish.assert_not_called()


def test_false_positive_does_not_hide_other_evidence_of_same_host(
    tmp_path: Path,
) -> None:
    """
    After 1 evidence is rejected, our opinion uses only the score of the
    evidence that is left.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    rejected = build_local_observation(
        "bad", kind="UNKNOWN_PORT", module=Modules.CONN_ANALYZER
    )
    accepted = build_local_observation("other")
    accepted["score"] = 0.2
    validator.store_local_observation(rejected)
    validator.store_local_observation(accepted)
    validator.apply_review(build_review_event(rejected, "false_positive"))
    assert validator.get_local_opinion_of_target(accepted["target_key"])[
        :2
    ] == (0.2, 1)
    # the same IP in another network is another host
    assert validator.get_local_opinion_of_target(
        "gateway:another|192.168.1.185"
    ) == (None, None, [])


@pytest.mark.parametrize(
    "same_family,is_blame_forwarded", [(True, False), (False, True)]
)
def test_blame_is_not_forwarded_when_local_and_peers_share_a_detector_family(
    tmp_path: Path, same_family: bool, is_blame_forwarded: bool
) -> None:
    """
    Our heuristic and a peer's same heuristic can be wrong together, so they
    don't count as 2 confirmations.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    local = build_local_observation()
    local["score"] = 0.8
    validator.store_local_observation(local)
    trust = Trust.__new__(Trust)
    trust.report_validator = validator
    trust._get_network_id = lambda: "gateway:home"
    trust.db = Mock()
    trust.print = Mock()
    trust.reputation_model = Mock()
    trust.reputation_model.get_opinion_on_ip.return_value = (1, 0.35)
    if same_family:
        family = "network_discovery"
    else:
        family = "connection_policy"
    trust.reputation_model.last_corroboration = {
        "target": local["target_key"],
        "support": 0.35,
        "families": {
            family: {"score": 1, "confidence": 0.35, "validated": False}
        },
    }
    with patch(
        "modules.p2p_trust.p2p_trust.p2p_utils.get_ip_info_from_slips",
        return_value=(1, 1),
    ):
        trust.evaluate_blame_report(
            "peer-A",
            time.time(),
            {"message_type": "blame", "key": "192.168.1.185"},
        )
    assert trust.db.publish.called is is_blame_forwarded


@pytest.mark.parametrize(
    "supported_ip,support,is_blame_forwarded",
    [
        ("192.168.1.185", 1.05, True),
        ("192.168.1.185", 0.35, False),
        # support that was computed for another host must not be reused
        ("192.168.1.99", 1.05, False),
    ],
)
def test_blame_is_forwarded_only_with_enough_support_for_same_host(
    tmp_path: Path,
    supported_ip: str,
    support: float,
    is_blame_forwarded: bool,
) -> None:
    """
    Without local evidence, a blame needs enough independent peer support about
    that exact host.
    """
    _factory = ModuleFactory()
    trust = Trust.__new__(Trust)
    trust.report_validator = ReportValidator(tmp_path / "validation.sqlite")
    trust._get_network_id = lambda: "gateway:home"
    trust.db = Mock()
    trust.print = Mock()
    trust.reputation_model = Mock()
    trust.reputation_model.get_opinion_on_ip.return_value = (1, 0.35)
    trust.reputation_model.last_corroboration = {
        "target": f"gateway:home|{supported_ip}",
        "support": support,
    }
    with patch(
        "modules.p2p_trust.p2p_trust.p2p_utils.get_ip_info_from_slips",
        return_value=(None, None),
    ):
        trust.evaluate_blame_report(
            "peer-A",
            time.time(),
            {"message_type": "blame", "key": "192.168.1.185"},
        )
    assert trust.db.publish.called is is_blame_forwarded


def test_later_routine_report_keeps_time_of_earlier_blame(
    tmp_path: Path,
) -> None:
    """
    A routine report after a blame neither renews nor erases the blame, but a
    report with confidence 0 clears it.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    blame = build_peer_report()
    validator.store_peer_report(blame)
    routine_report = build_peer_report("later")
    routine_report["message_type"] = "report"
    validator.store_peer_report(routine_report)
    latest_report = validator.get_recent_reports_about_target(
        blame["target_key"]
    )[0]
    assert latest_report["blame_at"] == blame["provenance"][0]["observed_at"]
    routine_report["confidence"] = 0
    validator.store_peer_report(routine_report)
    latest_report = validator.get_recent_reports_about_target(
        blame["target_key"]
    )[0]
    assert not latest_report.get("blame_at")


def test_reports_of_peer_we_detected_are_ignored_despite_earned_credit(
    tmp_path: Path,
) -> None:
    """
    Credit a peer earned before does not make up for our own evidence that the
    peer is malicious.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    for index in range(5):
        peer_report = build_peer_report(
            str(index), target=f"192.168.1.{index + 20}"
        )
        validator.store_peer_report(peer_report)
        validator.apply_review(
            build_review_event(
                peer_report, "true_positive", index + 1, f"evidence:{index}"
            )
        )
    validator.store_peer_report(build_peer_report())
    evidence_about_reporter = build_local_observation(
        "compromised", target="192.168.1.10"
    )
    validator.store_local_observation(evidence_about_reporter)
    trustdb = Mock()
    trustdb.get_ip_of_peer.return_value = (time.time(), "192.168.1.10")
    trustdb.get_reporter_reliability.return_value = 1
    model = BaseModel(
        Mock(), trustdb, Mock(), validator, lambda: "gateway:home"
    )
    assert model.get_opinion_on_ip("192.168.1.185")[1] == 0
    # once that evidence is a false positive, the credit counts again
    validator.apply_review(
        build_review_event(
            evidence_about_reporter,
            "false_positive",
            10,
            "evidence:compromised",
        )
    )
    assert model.get_opinion_on_ip("192.168.1.185")[1] == pytest.approx(
        (0.35 + 0.20) * 0.5, abs=0.001
    )
    model.main_slips_db.set_peer_trust.assert_called_with("192.168.1.10", 0.35)


def test_opinion_cache_is_cleared_when_web_applied_the_review_first(
    tmp_path: Path,
) -> None:
    """
    The p2p module notices a new review even when the web interface already
    emptied the queue.
    """
    _factory = ModuleFactory()
    trust = Trust.__new__(Trust)
    trust.report_validator = ReportValidator(tmp_path / "validation.sqlite")
    trust.parent_output_dir = "output/test"
    trust.args = SimpleNamespace(interface="en0")
    trust.db = Mock()
    trust.db.main_pid = 123
    trust.db.get_network_state.return_value = {"gateway_mac": "home"}
    flows_db_path = tmp_path / "flows.sqlite"
    with sqlite3.connect(flows_db_path) as connection:
        queue_review_event(
            connection,
            "evidence:local",
            "false_positive",
            [build_local_observation()],
        )
    trust.db.sqlite.get_db_path.return_value = flows_db_path
    trust.trust_db = Mock()
    trust.print = Mock()
    trust._apply_web_review_feedback()
    assert trust._get_network_id() == "gateway:home"
    trust.trust_db.execute.reset_mock()
    with sqlite3.connect(flows_db_path) as connection:
        queue_review_event(
            connection,
            "evidence:local",
            "true_positive",
            [build_local_observation()],
        )
    # the web interface applies the review before the p2p module looks
    trust.report_validator.apply_queued_web_reviews(flows_db_path)
    trust.last_web_review_check = 0
    trust._apply_web_review_feedback()
    trust.trust_db.execute.assert_called_once_with("DELETE FROM opinion_cache")
