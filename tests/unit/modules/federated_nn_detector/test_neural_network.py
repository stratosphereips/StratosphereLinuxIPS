# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import base64

import numpy as np
import pytest

from modules.federated_nn_detector.neural_network import (
    NeuralNetwork,
    decode_weights,
    encode_weights,
)
from tests.module_factory import ModuleFactory

# outputs of the torch code the module was developed with, for the start,
# batch and test rows create_known_example() makes
OUTPUT_AFTER_TRAINING = [
    [0.12683520, -0.35330743],
    [-0.23480678, -0.14662962],
    [0.22132050, -0.39786011],
]
OUTPUT_AFTER_FINETUNE = [
    [0.36574239, -0.54026091],
    [-0.16280472, -0.19791616],
    [0.47499457, -0.60113239],
]


def create_known_example(
    projection: np.ndarray,
) -> tuple[NeuralNetwork, np.ndarray, np.ndarray, np.ndarray]:
    """A network, a batch with its labels and test rows, all drawn from
    seed 7 in the same order as when the torch outputs were computed."""
    rng = np.random.default_rng(7)
    weights = {
        "hidden_weight": rng.uniform(-1 / 16, 1 / 16, (16, 256)),
        "hidden_bias": rng.uniform(-1 / 16, 1 / 16, 16),
        "output_weight": rng.uniform(-1 / 4, 1 / 4, (2, 16)),
        "output_bias": rng.uniform(-1 / 4, 1 / 4, 2),
    }
    weights = {
        name: value.astype(np.float32) for name, value in weights.items()
    }
    features = rng.normal(0, 1, (64, 18)).astype(np.float32)
    labels = (features[:, 0] + features[:, 3] > 0.5).astype(np.int64)
    test_rows = rng.normal(0, 1, (3, 18)).astype(np.float32)
    return NeuralNetwork(projection, weights), features, labels, test_rows


def test_training_gives_the_same_model_as_the_torch_code() -> None:
    """15 AdamW steps and 5 more give the outputs the torch code gave."""
    module = ModuleFactory().create_federated_nn_detector_obj()
    network, features, labels, test_rows = create_known_example(
        module.local_model.projection
    )

    network.train(features, labels, 15, 0.015)
    output_after_training = network.compute_layers(test_rows)[3]
    network.train(features, labels, 5, 0.015)

    assert np.allclose(output_after_training, OUTPUT_AFTER_TRAINING, atol=2e-6)
    assert np.allclose(
        network.compute_layers(test_rows)[3], OUTPUT_AFTER_FINETUNE, atol=2e-6
    )


def test_every_peer_starts_from_the_same_model() -> None:
    """Merging only works when the models started from the same weights."""
    first_peer = ModuleFactory().create_federated_nn_detector_obj()
    second_peer = ModuleFactory().create_federated_nn_detector_obj()

    for name, weights in first_peer.local_model.weights.items():
        assert np.array_equal(weights, second_peer.local_model.weights[name])


@pytest.mark.parametrize(
    "case", ["too few weights", "not finite", "not whole numbers", "missing"]
)
def test_weights_that_dont_fit_are_refused(case: str) -> None:
    """Weights of another size, values that aren't finite, and missing
    weights are refused."""
    module = ModuleFactory().create_federated_nn_detector_obj()
    weights = module.local_model.weights
    texts = {
        "too few weights": base64.b64encode(
            np.zeros(10, dtype="<f4").tobytes()
        ).decode(),
        "not finite": encode_weights(
            {
                name: np.full_like(value, np.nan)
                for name, value in weights.items()
            }
        ),
        # 5 bytes don't make whole float32 numbers
        "not whole numbers": base64.b64encode(b"short").decode(),
        "missing": None,
    }

    assert decode_weights(texts[case], weights) is None
