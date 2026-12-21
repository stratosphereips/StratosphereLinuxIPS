# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import math

import numpy as np
import pytest

from modules.federated_nn_module.federated_nn_module import (
    FederatedNNModule,
)
from tests.module_factory import ModuleFactory


def create_module_with_peers(
    merge_rule: str, own: float, peers: dict[str, float]
) -> FederatedNNModule:
    """A module whose shared model and peer models hold one value each."""
    module = ModuleFactory().create_federated_nn_module_obj()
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
        # one peer: ours weighs 1, the peer exp(-1/2), normalized
        ("proximity", {"a": 1.0}, math.exp(-0.5) / (1 + math.exp(-0.5))),
        ("proximity", {"a": 0.0}, 0.0),
        # half ours, the peers split the rest 1:3 by their distance to ours
        ("distance_weighted", {"a": 1.0, "b": 3.0}, 0.125 * 1 + 0.375 * 3),
        ("distance_weighted", {"a": 0.0}, 0.0),
    ],
)
def test_merge_rules(
    merge_rule: str, peers: dict[str, float], expected: float
) -> None:
    module = create_module_with_peers(merge_rule, 0.0, peers)

    module.merge_with_peers(None)

    for weights in module.merged_model.weights.values():
        assert np.allclose(weights, expected)


def test_trust_weighted_merge_weighs_each_peer_by_its_trust() -> None:
    """A peer weighs (trust + 1) / 2, and a peer p2p_trust saved no trust
    for yet is left out."""
    module = create_module_with_peers(
        "trust_weighted", 0.0, {"trusted": 1.0, "unknown": 3.0}
    )
    module.db.get_latest_peer_trust.side_effect = {"trusted": 0.85}.get

    module.merge_with_peers(None)

    weight = (0.85 + 1) / 2
    for weights in module.merged_model.weights.values():
        assert np.allclose(weights, weight * 1.0 / (1 + weight))


def test_without_any_trust_only_our_model_counts() -> None:
    module = create_module_with_peers("trust_weighted", 2.0, {"peer": 5.0})
    module.db.get_latest_peer_trust.return_value = None

    module.merge_with_peers(None)

    for weights in module.merged_model.weights.values():
        assert np.allclose(weights, 2.0)
