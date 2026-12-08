"""
Tests of the small trust credit that peers earn when they and our own
detection agree about an IP.
"""

from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from modules.p2p_trust.trust.base_model import (
    BaseModel,
    compute_peer_trust_details,
)
from modules.p2p_trust.trust.report_validator import ReportValidator
from tests.module_factory import ModuleFactory
from tests.unit.modules.p2p_trust.trust.test_report_validator import (
    TIME_PATCH_TARGET,
    build_local_observation,
    build_peer_report,
    build_review_event,
)

NOW = 1793000000


@pytest.mark.parametrize(
    "condition,expected_targets",
    [
        ("matching", 1),
        ("slight_skew", 1),
        ("no_local", 0),
        ("one_peer", 0),
        ("same_peer", 0),
        ("other_target", 0),
        ("other_type", 0),
        ("other_port", 0),
        ("missing_anchor_port", 0),
        ("other_network", 0),
        ("stale", 0),
        ("spread", 0),
        ("low_local_confidence", 0),
        ("low_peer_confidence", 0),
        ("low_reporter_confidence", 0),
        ("local_fp", 0),
        ("peer_fp", 0),
        ("disabled", 0),
        ("three_required", 0),
        ("lower_confidence", 1),
    ],
)
def test_agreement_credit_needs_local_evidence_and_enough_matching_peers(
    tmp_path: Path,
    condition: str,
    expected_targets: int,
) -> None:
    """
    peer-A is credited only when our own evidence and another peer report
    the same thing about the same IP, close in time and with enough
    confidence. each condition breaks (or keeps) one of these rules.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(
        tmp_path / "validation.sqlite",
        {"enabled": condition != "disabled"},
    )
    if condition == "three_required":
        validator.agreement = replace(validator.agreement, min_peers=3)
    if condition == "lower_confidence":
        validator.agreement = replace(validator.agreement, min_confidence=0.5)
    with patch(TIME_PATCH_TARGET, return_value=NOW):
        local = build_local_observation()
        first_report = build_peer_report()
        second_report = build_peer_report("second", peer="peer-B")
        if condition == "slight_skew":
            first_report["provenance"][0]["observed_at"] += 1
            second_report["provenance"][0]["observed_at"] += 2
        if condition == "same_peer":
            second_report["peer_id"] = first_report["peer_id"]
            second_report["provenance"][0]["rule_version"] = "other-version"
        if condition == "other_target":
            second_report = build_peer_report(
                "second", peer="peer-B", target="192.168.1.186"
            )
        if condition == "other_type":
            second_report["provenance"][0]["evidence_type"] = "UNKNOWN_PORT"
        if condition in {"other_port", "missing_anchor_port"}:
            local["provenance"]["dst_port"] = 445
            if condition == "other_port":
                first_report["provenance"][0]["dst_port"] = 445
            second_report["provenance"][0]["dst_port"] = 443
        if condition == "other_network":
            second_report["network_id"] = "gateway:office"
            second_report["target_key"] = "gateway:office|192.168.1.185"
        if condition == "stale":
            second_report["provenance"][0]["observed_at"] -= 3601
        if condition == "spread":
            second_report["provenance"][0]["observed_at"] -= 3500
            local["observed_at"] += 3500
        if condition in {"low_local_confidence", "lower_confidence"}:
            local["confidence"] = 0.6
        if condition in {"low_peer_confidence", "lower_confidence"}:
            second_report["confidence"] = 0.6
        if condition == "low_reporter_confidence":
            first_report["confidence"] = 0.6
        if condition == "local_fp":
            validator.apply_review(build_review_event(local, "false_positive"))
        validator.store_peer_report(first_report)
        if condition != "one_peer":
            validator.store_peer_report(second_report)
        if condition != "no_local":
            validator.store_local_observation(local)
        if condition == "peer_fp":
            validator.apply_review(
                build_review_event(second_report, "false_positive")
            )
        credit = validator.get_agreement_trust_adjustment_of_peer("peer-A")
        assert credit["targets"] == expected_targets
        assert credit["adjustment"] == pytest.approx(0.025 * expected_targets)
        # agreeing with us is not the same as being confirmed
        assert (
            validator.get_detector_trust_adjustment_of_peer(
                "peer-A", "ARP_SCAN", "rule-v1"
            )["confirmed"]
            == 0
        )


def test_agreement_credit_is_given_once_per_peer_and_ip(
    tmp_path: Path,
) -> None:
    """
    Repeating the reports, restarting slips, a new detector version or
    another network never give a second credit for the same IP or renew it.
    """
    _factory = ModuleFactory()
    path = tmp_path / "validation.sqlite"
    with patch(TIME_PATCH_TARGET, return_value=NOW):
        validator = ReportValidator(path)
        local = build_local_observation()
        first_report = build_peer_report()
        second_report = build_peer_report("second", peer="peer-B")
        validator.store_peer_report(first_report)
        validator.store_peer_report(second_report)
        validator.store_local_observation(local)
        with validator.connect() as connection:
            earned_at = connection.execute(
                "SELECT earned_at FROM credits WHERE peer_id='peer-A'"
            ).fetchone()[0]
        for _ in range(20):
            validator.store_peer_report(first_report)
            validator.store_peer_report(second_report)

        validator = ReportValidator(path)
        assert validator.get_agreement_trust_adjustment_of_peer("peer-A") == {
            "adjustment": 0.025,
            "targets": 1,
        }

        local["id"] = "new-local"
        local["network_id"] = "gateway:office"
        local["target_key"] = "gateway:office|192.168.1.185"
        local["provenance"]["rule_version"] = "new-version"
        validator.store_local_observation(local)
        for peer_report in (first_report, second_report):
            peer_report["network_id"] = local["network_id"]
            peer_report["target_key"] = local["target_key"]
            peer_report["provenance"][0]["rule_version"] = "new-version"
            validator.store_peer_report(peer_report)
        assert (
            validator.get_agreement_trust_adjustment_of_peer("peer-A")[
                "targets"
            ]
            == 1
        )
        with validator.connect() as connection:
            assert (
                connection.execute(
                    "SELECT COUNT(*) FROM credits WHERE peer_id='peer-A'"
                ).fetchone()[0]
                == 1
            )
            assert (
                connection.execute(
                    "SELECT earned_at FROM credits WHERE peer_id='peer-A'"
                ).fetchone()[0]
                == earned_at
            )
    # 30 days later the credit is worth half
    with patch(TIME_PATCH_TARGET, return_value=NOW + 30 * 86400):
        assert validator.get_agreement_trust_adjustment_of_peer("peer-A")[
            "adjustment"
        ] == pytest.approx(0.0125)


def test_false_positive_review_removes_agreement_credit_until_withdrawn(
    tmp_path: Path,
) -> None:
    """
    The credit goes away when our evidence is a false positive and comes
    back, once, when the review is withdrawn.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    with patch(TIME_PATCH_TARGET, return_value=NOW):
        local = build_local_observation()
        validator.store_peer_report(build_peer_report())
        validator.store_peer_report(build_peer_report("second", peer="peer-B"))
        validator.store_local_observation(local)
        validator.apply_review(build_review_event(local, "false_positive"))
        assert (
            validator.get_agreement_trust_adjustment_of_peer("peer-A")[
                "adjustment"
            ]
            == 0
        )
        validator.apply_review(
            build_review_event(local, "unreviewed", revision=2)
        )
        assert validator.get_agreement_trust_adjustment_of_peer("peer-A") == {
            "adjustment": 0.025,
            "targets": 1,
        }
        validator.apply_review(
            build_review_event(local, "true_positive", revision=3)
        )
        assert (
            validator.get_agreement_trust_adjustment_of_peer("peer-A")[
                "adjustment"
            ]
            == 0.025
        )


def test_agreement_credit_raises_report_weight_and_is_capped(
    tmp_path: Path,
) -> None:
    """
    1 agreement makes the reports of the peer weigh a bit more, and 10 of
    them stop at +0.2.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    with patch(TIME_PATCH_TARGET, return_value=NOW):
        for index in range(10):
            target = f"192.168.1.{100 + index}"
            validator.store_peer_report(
                build_peer_report(f"first-{index}", target=target)
            )
            validator.store_peer_report(
                build_peer_report(
                    f"second-{index}", peer="peer-B", target=target
                )
            )
            validator.store_local_observation(
                build_local_observation(f"local-{index}", target=target)
            )
            if index == 0:
                trustdb = Mock()
                trustdb.get_ip_of_peer.return_value = (NOW, "192.0.2.1")
                trustdb.get_reporter_reliability.return_value = 1
                model = BaseModel(
                    Mock(), trustdb, Mock(), validator, lambda: "gateway:home"
                )
                score, confidence = model.get_opinion_on_ip(target)
                assert score == 1
                assert confidence == pytest.approx(0.375)
                assert (
                    validator.get_detector_trust_adjustment_of_peer(
                        "peer-A", "ARP_SCAN", "rule-v1"
                    )["adjustment"]
                    == 0
                )
        assert validator.get_agreement_trust_adjustment_of_peer("peer-A") == {
            "adjustment": 0.2,
            "targets": 10,
        }
        assert compute_peer_trust_details(1, 0.5, 0, agreement_credit=0.2)[
            "trust"
        ] == pytest.approx(0.55)
        # the credit does not save a peer we detected as malicious
        assert compute_peer_trust_details(1, 1, 1, agreement_credit=0.2)[
            "trust"
        ] == pytest.approx(-0.15)


def test_agreement_credit_survives_newer_reports_about_same_ip(
    tmp_path: Path,
) -> None:
    """
    Newer reports replace the stored ones, but the credit stays with its
    first date and the reports that earned it.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    with patch(TIME_PATCH_TARGET, return_value=NOW):
        validator.store_peer_report(build_peer_report())
        validator.store_peer_report(build_peer_report("second", peer="peer-B"))
        validator.store_local_observation(build_local_observation())
        revision = validator.get_feedback_revision()
        validator.store_peer_report(build_peer_report())
        assert validator.get_feedback_revision() == revision
    with patch(TIME_PATCH_TARGET, return_value=NOW + 7200):
        validator.store_peer_report(build_peer_report("new-first"))
        validator.store_peer_report(
            build_peer_report("new-second", peer="peer-B")
        )
        validator.update_peer_credits_of_target("gateway:home|192.168.1.185")
        credit = validator.get_agreement_trust_adjustment_of_peer("peer-A")
        assert credit["targets"] == 1
        assert credit["adjustment"] == pytest.approx(
            0.025 * 2 ** (-7200 / (30 * 86400))
        )
        with validator.connect() as connection:
            assert (
                connection.execute(
                    "SELECT COUNT(*) FROM observations "
                    "WHERE json_extract(data, '$.peer_id')<>''"
                ).fetchone()[0]
                == 2
            )


def test_duplicate_credits_from_old_db_count_once(tmp_path: Path) -> None:
    """
    An older slips gave 1 credit per network, a db like that still counts
    the IP once.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    with patch(TIME_PATCH_TARGET, return_value=NOW):
        validator.store_peer_report(build_peer_report())
        validator.store_peer_report(build_peer_report("second", peer="peer-B"))
        validator.store_local_observation(build_local_observation())
        with validator.connect() as connection:
            connection.execute("DELETE FROM positive_targets")
            connection.execute(
                "INSERT INTO credits SELECT peer_id, "
                "'gateway:office|192.168.1.185', evidence_type, "
                "rule_version, verdict, reason, report_data, earned_at+1, "
                "changed_at FROM credits WHERE peer_id='peer-A'"
            )
        credit = validator.get_agreement_trust_adjustment_of_peer("peer-A")
        assert credit["targets"] == 1
        assert credit["adjustment"] == 0.025


@pytest.mark.parametrize(
    "seconds_from_local_evidence,expected_targets",
    [((-3500, 3500), 0), ((-1700, 1700), 1), ((-3500, -3400), 1)],
)
def test_all_reports_must_fit_in_one_time_window(
    tmp_path: Path,
    seconds_from_local_evidence: tuple[int, int],
    expected_targets: int,
) -> None:
    """
    With min_peers 3, each report being close to ours is not enough, all
    of them have to be within 1 window.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    validator.agreement = replace(validator.agreement, min_peers=3)
    with patch(TIME_PATCH_TARGET, return_value=NOW):
        validator.store_peer_report(build_peer_report())
        for index, offset in enumerate(seconds_from_local_evidence):
            other_report = build_peer_report(
                f"witness-{index}", peer=f"peer-{index}"
            )
            other_report["provenance"][0]["observed_at"] += offset
            validator.store_peer_report(other_report)
        validator.store_local_observation(build_local_observation())
        assert (
            validator.get_agreement_trust_adjustment_of_peer("peer-A")[
                "targets"
            ]
            == expected_targets
        )


def test_ipv6_written_two_ways_is_one_target(tmp_path: Path) -> None:
    """The short and the full form of an IPv6 earn 1 credit, not 2."""
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    with patch(TIME_PATCH_TARGET, return_value=NOW):
        for target in (
            "2001:db8::1",
            "2001:0db8:0000:0000:0000:0000:0000:0001",
        ):
            validator.store_peer_report(
                build_peer_report(f"first-{target}", target=target)
            )
            validator.store_peer_report(
                build_peer_report(
                    f"second-{target}", peer="peer-B", target=target
                )
            )
            validator.store_local_observation(
                build_local_observation(f"local-{target}", target=target)
            )
        assert validator.get_agreement_trust_adjustment_of_peer("peer-A") == {
            "adjustment": 0.025,
            "targets": 1,
        }


@pytest.mark.parametrize("is_backdated", [False, True])
@pytest.mark.parametrize("restart", [False, True])
def test_reports_copied_after_our_detection_earn_nothing(
    tmp_path: Path, is_backdated: bool, restart: bool
) -> None:
    """
    Peers that repeat what we already detected get no credit, also when
    they lie about the time or the arrival order, and also after a restart.
    """
    _factory = ModuleFactory()
    path = tmp_path / "validation.sqlite"
    validator = ReportValidator(path)
    local = build_local_observation()
    validator.store_local_observation(local)
    if restart:
        validator = ReportValidator(path)
    for index in range(5):
        for peer in ("peer-A", "peer-B"):
            copied_report = build_peer_report(
                f"copy-{peer}-{index}", peer=peer
            )
            copied_report["received_order"] = -1
            if is_backdated:
                copied_report["provenance"][0]["observed_at"] = (
                    local["observed_at"] - 10
                )
            validator.store_peer_report(copied_report)
        validator.store_local_observation(
            build_local_observation(f"next-{index}")
        )
    for peer in ("peer-A", "peer-B"):
        assert validator.get_agreement_trust_adjustment_of_peer(peer) == {
            "adjustment": 0,
            "targets": 0,
        }


def test_late_copy_does_not_help_first_reporter(tmp_path: Path) -> None:
    """
    A second peer that reports after our detection is not a witness for
    the peer that reported before it.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    validator.store_peer_report(build_peer_report())
    validator.store_local_observation(build_local_observation())
    validator.store_peer_report(build_peer_report("mirror", peer="peer-B"))
    for peer in ("peer-A", "peer-B"):
        assert (
            validator.get_agreement_trust_adjustment_of_peer(peer)["targets"]
            == 0
        )


@pytest.mark.parametrize("changed_field", ["score", "confidence", "detector"])
def test_changed_report_with_reused_id_counts_as_new_arrival(
    tmp_path: Path, changed_field: str
) -> None:
    """
    A peer can't send a vague report early and fix it after seeing ours,
    the changed report counts as arriving late.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    early_report = build_peer_report()
    if changed_field == "detector":
        early_report["provenance"][0]["dst_port"] = 80
    else:
        early_report[changed_field] = 0
    validator.store_peer_report(early_report)
    local = build_local_observation()
    local["provenance"]["dst_port"] = 445
    validator.store_local_observation(local)
    changed_report = build_peer_report()
    changed_report["provenance"][0]["dst_port"] = 445
    validator.store_peer_report(changed_report)
    validator.store_peer_report(build_peer_report("other-peer", peer="peer-B"))
    assert (
        validator.get_agreement_trust_adjustment_of_peer("peer-A")["targets"]
        == 0
    )
    with validator.connect() as connection:
        report_arrival_order = connection.execute(
            "SELECT json_extract(data, '$.received_order') FROM reports "
            "WHERE peer_id='peer-A'"
        ).fetchone()[0]
        local_evidence_order = connection.execute(
            "SELECT first_order FROM local_targets"
        ).fetchone()[0]
    assert report_arrival_order > local_evidence_order


def test_agreement_from_before_upgrade_earns_nothing(tmp_path: Path) -> None:
    """
    A db of an older slips has no arrival order, so we can't know who
    reported first. its credits stop counting, but the IP stays used up so
    replaying the reports after the upgrade earns nothing.
    """
    _factory = ModuleFactory()
    path = tmp_path / "validation.sqlite"
    validator = ReportValidator(path)
    validator.store_peer_report(build_peer_report())
    validator.store_peer_report(build_peer_report("second", peer="peer-B"))
    validator.store_local_observation(build_local_observation())
    assert (
        validator.get_agreement_trust_adjustment_of_peer("peer-A")["targets"]
        == 1
    )
    # make the db look like the one of an older slips
    with validator.connect() as connection:
        connection.execute("DROP TABLE arrival_clock")
        connection.execute("DROP TABLE local_targets")
        connection.execute(
            "UPDATE credits SET "
            "report_data=json_remove(report_data, '$.received_order')"
        )
    validator = ReportValidator(path)
    assert (
        validator.get_agreement_trust_adjustment_of_peer("peer-A")["targets"]
        == 0
    )
    with validator.connect() as connection:
        assert (
            connection.execute(
                "SELECT COUNT(*) FROM positive_targets WHERE peer_id='peer-A'"
            ).fetchone()[0]
            == 1
        )
        assert (
            connection.execute(
                "SELECT first_order FROM local_targets"
            ).fetchone()[0]
            == 0
        )
    validator.store_peer_report(build_peer_report("replayed-after-upgrade"))
    validator.store_local_observation(build_local_observation("after-upgrade"))
    assert (
        validator.get_agreement_trust_adjustment_of_peer("peer-A")["targets"]
        == 0
    )


@pytest.mark.parametrize("arrival_order", ["late", "missing"])
def test_old_credits_without_valid_arrival_order_are_dropped(
    tmp_path: Path,
    arrival_order: str,
) -> None:
    """
    A stored credit whose report arrived after our evidence, or has no
    arrival order at all, stops counting after a restart and can't be
    earned again.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    local = build_local_observation()
    local["provenance"].update(method="SIGNATURE", family="independent")
    validator.store_peer_report(build_peer_report())
    validator.store_local_observation(local)

    def get_adjustment() -> dict:
        return validator.get_detector_trust_adjustment_of_peer(
            "peer-A", "ARP_SCAN", "rule-v1"
        )

    assert get_adjustment()["confirmed"] == 1
    with validator.connect() as connection:
        if arrival_order == "late":
            connection.execute(
                "UPDATE credits SET "
                "report_data=json_set(report_data,'$.received_order',999)"
            )
        else:
            connection.execute(
                "UPDATE credits SET "
                "report_data=json_remove(report_data,'$.received_order')"
            )
    validator = ReportValidator(validator.path)
    assert get_adjustment()["adjustment"] == 0
    validator.store_peer_report(build_peer_report("copied-again"))
    validator.store_local_observation(build_local_observation("local-again"))
    assert get_adjustment()["confirmed"] == 0
    with validator.connect() as connection:
        assert (
            connection.execute(
                "SELECT COUNT(*) FROM positive_targets"
            ).fetchone()[0]
            == 1
        )


def test_late_peer_report_is_credited_only_by_its_own_review(
    tmp_path: Path,
) -> None:
    """
    A report that came after our evidence is not confirmed by a review of
    our evidence, only by a review of the report itself, and withdrawing
    that review removes the credit.
    """
    _factory = ModuleFactory()
    validator = ReportValidator(tmp_path / "validation.sqlite")
    local, peer_report = build_local_observation(), build_peer_report()
    validator.store_local_observation(local)
    validator.store_peer_report(peer_report)

    def get_confirmed() -> int:
        return validator.get_detector_trust_adjustment_of_peer(
            "peer-A", "ARP_SCAN", "rule-v1"
        )["confirmed"]

    validator.apply_review(build_review_event(local, "true_positive"))
    assert get_confirmed() == 0
    validator.apply_review(
        build_review_event(
            peer_report, "true_positive", source="evidence:peer"
        )
    )
    assert get_confirmed() == 1
    assert (
        validator.get_agreement_trust_adjustment_of_peer("peer-A")["targets"]
        == 0
    )
    validator.apply_review(
        build_review_event(
            peer_report, "unreviewed", revision=2, source="evidence:peer"
        )
    )
    assert get_confirmed() == 0
