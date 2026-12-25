# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import math
from unittest.mock import Mock

import numpy as np
import pytest

from modules.federated_nn_detector.federated_nn_detector import (
    FederatedNNDetector,
)
from tests.module_factory import ModuleFactory


def create_module_with_peers(
    merge_rule: str, own: float, peers: dict[str, float]
) -> FederatedNNDetector:
    """A module whose shared model and peer models hold one value each."""
    module = ModuleFactory().create_federated_nn_detector_obj()
    module.merge_rule = merge_rule
    module.shared_weights = {
        name: np.full_like(weights, own)
        for name, weights in module.shared_weights.items()
    }
    module.peer_weights = {
        peer: {
            name: np.full_like(weights, value)
            for name, weights in module.shared_weights.items()
        }
        for peer, value in peers.items()
    }
    return module


@pytest.mark.parametrize(
    "merge_rule, peers, expected",
    [
        ("average", {"a": 1.0, "b": 2.0}, 1.0),
        # the median distance is 2, so the peers weigh exp(-1/8), exp(-9/8)
        (
            "proximity",
            {"a": 1.0, "b": 3.0},
            (math.exp(-1 / 8) + 3 * math.exp(-9 / 8))
            / (1 + math.exp(-1 / 8) + math.exp(-9 / 8)),
        ),
        ("proximity", {"a": 0.0}, 0.0),
        # half ours, the peers split the rest 1:3 by their distance to ours
        ("distance_weighted", {"a": 1.0, "b": 3.0}, 0.125 * 1 + 0.375 * 3),
        ("distance_weighted", {"a": 0.0}, 0.0),
    ],
)
def test_merge_rules(
    merge_rule: str, peers: dict[str, float], expected: float
) -> None:
    """Each rule combines our model and the peers' models as documented."""
    module = create_module_with_peers(merge_rule, 0.0, peers)

    assert module.merge_with_peers(None) == len(peers)

    for weights in module.merged_model.weights.values():
        assert np.allclose(weights, expected)


def test_trust_weighted_merge_weighs_each_peer_by_its_trust() -> None:
    """Our model weighs 1 and a peer (trust + 1) / 2. A peer p2p_trust
    saved no trust for yet is left out."""
    module = create_module_with_peers(
        "trust_weighted", 2.0, {"trusted": 5.0, "unknown": 3.0}
    )
    module.db.get_latest_peer_trust.side_effect = {"trusted": 0.85}.get

    assert module.merge_with_peers(None) == 1

    weight = (0.85 + 1) / 2
    for weights in module.merged_model.weights.values():
        assert np.allclose(weights, (2.0 + weight * 5.0) / (1 + weight))


def test_without_any_trust_there_is_no_merged_model() -> None:
    """With trust_weighted, peers without a trust count as no peers."""
    module = create_module_with_peers("trust_weighted", 2.0, {"peer": 5.0})
    module.db.get_latest_peer_trust.return_value = None
    # merged at an earlier window
    module.merged_model = Mock()

    assert module.merge_with_peers(None) == 0
    assert module.merged_model is None
