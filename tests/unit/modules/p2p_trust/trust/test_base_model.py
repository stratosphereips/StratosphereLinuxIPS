# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import pytest
from unittest.mock import Mock
from tests.module_factory import ModuleFactory
from modules.p2p_trust.trust.base_model import compute_peer_trust_details


@pytest.mark.parametrize(
    "reliability,score,confidence,communication,local,expected",
    [
        (0.5, None, None, 0.175, 0, 0.175),
        (0.8, None, 0, 0.28, 0, 0.28),
        (0.978, None, 0, 0.3423, 0, 0.3423),
        (1.0, 0.5, 0, 0.35, 0, 0.35),
        (1.0, 0.0, 0, 0.35, 0, 0.35),
        (1.0, 0.0, 1, 0.35, 0.5, 0.85),
        (1.0, 1.0, 1, 0.35, -0.5, -0.15),
        (0.0, 1.0, 1, 0, -0.5, -0.5),
        (0.978, 0.2, 0.8, 0.3423, 0.24, 0.5823),
    ],
)
def test_peer_trust_details_match_worker(
    reliability: float, score: float | None, confidence: float | None,
    communication: float, local: float, expected: float,
) -> None:
    """Explain thesis trust without mistaking unknown behavior for benign behavior.

    Parameters:
        reliability: Measured communication reliability.
        score: Local maliciousness, or an unknown assessment.
        confidence: Local assessment confidence.
        communication: Expected communication contribution.
        local: Expected local behavior contribution.
        expected: Expected total trust.
    """
    model = ModuleFactory().create_base_model_obj()
    details = compute_peer_trust_details(reliability, score, confidence)
    assert details["trust"] == pytest.approx(expected)
    assert details["communication"] == pytest.approx(communication)
    assert details["local_behavior"] == pytest.approx(local)
    assert details["communication_limit"] == 0.35
    assert details["local_assessed"] == (score is not None and bool(confidence))
    assert model.compute_peer_trust(
        reliability, score if score is not None else 0.5, confidence or 0
    ) == pytest.approx(expected)


def test_time_alone_does_not_raise_peer_trust() -> None:
    """Raise trust for improved measurements, not repeated sampling or uptime."""
    model = ModuleFactory().create_base_model_obj()
    initial = model.compute_peer_trust(0.978, 0.5, 0)
    for _ in range(100):
        assert model.compute_peer_trust(0.978, 0.5, 0) == initial
    assert model.compute_peer_trust(1, 0.5, 0) > initial
    assert model.compute_peer_trust(1, 0.5, 0) == 0.35
    assert model.compute_peer_trust(1, 0, 1) > 0.35
    assert model.compute_peer_trust(1, 1, 1) < initial


@pytest.mark.parametrize(
    "ipaddr, reports, expected_score, expected_confidence",
    [  # testcase1:  get opinion with one report
        ("192.168.1.1", [(0.8, 0.9, 0.7, 0.8, 0.9)], 0.8, 0.9),
        # testcase2: get opinion with multiple reports
        (
            "172.16.0.1",
            [(0.6, 0.7, 0.8, 0.7, 0.8), (0.7, 0.8, 0.9, 0.8, 0.9)],
            0.65,
            0.75,
        ),
    ],
)
def test_get_opinion_on_ip_with_reports(
    ipaddr, reports, expected_score, expected_confidence
):
    base_model = ModuleFactory().create_base_model_obj()
    base_model.trustdb.get_opinion_on_ip.return_value = reports
    base_model.assemble_peer_opinion = Mock(
        return_value=(expected_score, expected_confidence)
    )

    score, confidence = base_model.get_opinion_on_ip(ipaddr)

    base_model.trustdb.get_opinion_on_ip.assert_called_once_with(ipaddr)
    base_model.assemble_peer_opinion.assert_called_once_with(reports)
    base_model.trustdb.update_cached_network_opinion.assert_called_once_with(
        "ip", ipaddr, expected_score, expected_confidence, 0
    )
    assert score == expected_score
    assert confidence == expected_confidence


def test_get_opinion_on_ip_no_reports():
    base_model = ModuleFactory().create_base_model_obj()
    base_model.trustdb.get_opinion_on_ip.return_value = []

    base_model.assemble_peer_opinion = Mock()
    base_model.trustdb.update_cached_network_opinion = Mock()

    ipaddr = "10.0.0.1"
    score, confidence = base_model.get_opinion_on_ip(ipaddr)

    base_model.trustdb.get_opinion_on_ip.assert_called_once_with(ipaddr)
    base_model.assemble_peer_opinion.assert_not_called()
    base_model.trustdb.update_cached_network_opinion.assert_not_called()
    assert score is None
    assert confidence is None


@pytest.mark.parametrize(
    "reliability, score, confidence, expected_trust",
    [
        # testcase1: compute peer trust with normal values
        (0.8, 0.9, 0.7, 0.0),
        # testcase2: compute peer trust with mid-range values
        (0.5, 0.6, 0.8, 0.095),
        # testcase3: compute peer trust with maximum values
        (1.0, 1.0, 1.0, -0.15),
        # testcase4: compute peer trust with minimum values
        (0.0, 0.0, 0.0, 0.0),
    ],
)
def test_compute_peer_trust(reliability, score, confidence, expected_trust):
    base_model = ModuleFactory().create_base_model_obj()
    result = base_model.compute_peer_trust(reliability, score, confidence)
    assert pytest.approx(result, 0.001) == expected_trust


def test_local_maliciousness_reduces_peer_trust() -> None:
    """A locally malicious reporter must receive less trust than a benign one."""
    base_model = ModuleFactory().create_base_model_obj()
    benign = base_model.compute_peer_trust(0.8, 0.0, 1.0)
    malicious = base_model.compute_peer_trust(0.8, 1.0, 1.0)
    assert benign == pytest.approx(0.78)
    assert malicious == pytest.approx(-0.22)


def test_locally_benign_reporter_has_more_weight_in_network_opinion() -> None:
    """The corrected trust polarity must affect the final network score."""
    base_model = ModuleFactory().create_base_model_obj()
    score, confidence = base_model.assemble_peer_opinion(
        [
            (1.0, 1.0, 1.0, 0.0, 1.0, "192.0.2.10"),
            (0.0, 1.0, 1.0, 1.0, 1.0, "192.0.2.11"),
        ]
    )

    assert score == pytest.approx(0.925 / (0.925 + 0.425))
    assert confidence == pytest.approx(0.425)


@pytest.mark.parametrize(
    "data, expected_score, expected_confidence",
    [
        # testcase1: assemble opinion with one report
        ([(0.8, 0.9, 0.7, 0.8, 0.9, "192.168.1.2")], 0.8, 0.0),
        # testcase2: assemble opinion with multiple reports
        (
            [
                (0.6, 0.7, 0.8, 0.7, 0.8, "192.168.1.2"),
                (0.7, 0.8, 0.9, 0.8, 0.9, "192.168.1.3"),
            ],
            0.6482678983833718,
            0.05999999999999997,
        ),
        # testcase3: assemble opinion with diverse reports
        (
            [
                (0.9, 0.8, 0.6, 0.7, 0.8, "192.168.1.2"),
                (0.5, 0.6, 0.9, 0.8, 0.7, "192.168.1.3"),
                (0.3, 0.4, 0.7, 0.6, 0.5, "192.168.1.4"),
            ],
            0.5540298507462686,
            0.06033333333333333,
        ),
    ],
)
def test_assemble_peer_opinion(data, expected_score, expected_confidence):
    base_model = ModuleFactory().create_base_model_obj()

    score, confidence = base_model.assemble_peer_opinion(data)

    assert pytest.approx(score, 0.0001) == expected_score
    assert pytest.approx(confidence, 0.0001) == expected_confidence


def test_aggregated_peer_reports_match_the_raw_report_opinion():
    base_model = ModuleFactory().create_base_model_obj()
    raw_reports = [
        (0.4, 0.8, 0.7, 0.6, 0.9, "192.168.1.2"),
        (0.8, 0.2, 0.7, 0.6, 0.9, "192.168.1.2"),
        (0.3, 0.5, 0.9, 0.8, 0.7, "192.168.1.3"),
    ]
    aggregated_reports = [
        (1.2, 1.0, 0.7, 0.6, 0.9, "192.168.1.2", 2),
        (0.3, 0.5, 0.9, 0.8, 0.7, "192.168.1.3", 1),
    ]

    raw_opinion = base_model.assemble_peer_opinion(raw_reports)
    aggregated_opinion = base_model.assemble_peer_opinion(
        aggregated_reports
    )

    assert aggregated_opinion == pytest.approx(
        raw_opinion, rel=1e-12, abs=1e-12
    )


@pytest.mark.parametrize(
    "peers, expected_weighted_trust",
    [
        # testcase1: normalize single peer reputation
        ([0.5], [1.0]),
        # testcase2: normalize multiple peer reputations
        (
            [0.7, 0.3, -0.2],
            [0.4473684210526316, 0.34210526315789475, 0.2105263157894737],
        ),
        # testcase3: normalize peer reputations including extremes
        ([1.0, 0.0, -1.0], [0.6666666666666666, 0.3333333333333333, 0.0]),
        # testcase4: normalize peer reputations with all negative values
        (
            [-0.2, -0.5, -0.8],
            [0.5333333333333333, 0.3333333333333333, 0.1333333333333333],
        ),
    ],
)
def test_normalize_peer_reputations(peers, expected_weighted_trust):
    base_model = ModuleFactory().create_base_model_obj()

    weighted_trust = base_model.normalize_peer_reputations(peers)

    assert len(weighted_trust) == len(expected_weighted_trust)
    for calculated, expected in zip(weighted_trust, expected_weighted_trust):
        assert pytest.approx(calculated, 0.0001) == expected

    assert pytest.approx(sum(weighted_trust), 0.0001) == 1.0
