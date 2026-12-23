# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
"""
A small neural network that tells malicious flows from benign ones.

The 18 scaled features go through a fixed random projection to 256 numbers,
a LeakyReLU, a hidden layer of 16 units with a ReLU, and an output layer of
2 (benign, malicious). Only the hidden and the output layer learn, and they
are what peers send each other. Training takes one AdamW step per epoch on
the whole batch, with the loss weighted so both classes count the same.
"""

import base64

import numpy as np

PROJECTION_SLOPE = 0.2
HIDDEN_UNITS = 16
WEIGHT_DECAY = 1e-4
BETA1 = 0.9
BETA2 = 0.999
EPSILON = 1e-8
# every peer starts from the same weights, because averaging models that
# started apart averages unrelated hidden units
INITIAL_WEIGHTS_SEED = 1111
WEIGHT_NAMES = ("hidden_weight", "hidden_bias", "output_weight", "output_bias")


class NeuralNetwork:
    def __init__(self, projection: np.ndarray, weights: dict) -> None:
        """
        Create a network with the given learned weights.

        Parameters:
            projection: the fixed (18, 256) random projection.
            weights: the learned weights, named as in WEIGHT_NAMES.
        """
        self.projection = projection
        self.weights = weights
        # AdamW's moving averages and step count of each weight
        self.optimizer_state = {}

    @classmethod
    def create(cls, projection: np.ndarray) -> "NeuralNetwork":
        """
        Create the network every peer starts from. Each layer starts the
        way torch's nn.Linear does: uniform in +-1/sqrt(its inputs).

        Parameters:
            projection: the fixed (18, 256) random projection.

        Returns:
            The network with the initial weights.
        """
        rng = np.random.default_rng(INITIAL_WEIGHTS_SEED)
        inputs = projection.shape[1]
        shapes = {
            "hidden_weight": ((HIDDEN_UNITS, inputs), inputs),
            "hidden_bias": ((HIDDEN_UNITS,), inputs),
            "output_weight": ((2, HIDDEN_UNITS), HIDDEN_UNITS),
            "output_bias": ((2,), HIDDEN_UNITS),
        }
        weights = {}
        for name in WEIGHT_NAMES:
            shape, layer_inputs = shapes[name]
            limit = 1 / np.sqrt(layer_inputs)
            weights[name] = rng.uniform(-limit, limit, shape).astype(
                np.float32
            )
        return cls(projection, weights)

    def compute_layers(self, features: np.ndarray) -> tuple:
        """
        Run the network on scaled features.

        Parameters:
            features: scaled features, one row per flow.

        Returns:
            The projection after its LeakyReLU, the hidden layer before and
            after its ReLU, and the output.
        """
        projected = (
            features
            @ self.projection
            / np.float32(np.sqrt(self.projection.shape[1]))
        )
        projected = np.where(
            projected > 0, projected, PROJECTION_SLOPE * projected
        )
        hidden_input = (
            projected @ self.weights["hidden_weight"].T
            + self.weights["hidden_bias"]
        )
        hidden = np.maximum(hidden_input, 0)
        output = (
            hidden @ self.weights["output_weight"].T
            + self.weights["output_bias"]
        )
        return projected.astype(np.float32), hidden_input, hidden, output

    def predict_malicious(self, features: np.ndarray) -> np.ndarray:
        """
        Tell for each row of scaled features whether it's malicious.

        Parameters:
            features: scaled features, one row per flow.
        """
        return self.compute_layers(features)[3].argmax(axis=1) == 1

    def compute_gradients(
        self, features: np.ndarray, labels: np.ndarray
    ) -> dict:
        """
        Get the gradient of the class weighted cross entropy loss of each
        weight.

        Parameters:
            features: scaled features, one row per flow.
            labels: 1 for malicious, 0 for benign.

        Returns:
            The gradient of each learned weight, named as in WEIGHT_NAMES.
        """
        projected, hidden_input, hidden, output = self.compute_layers(features)
        malicious = int(labels.sum())
        benign = len(labels) - malicious
        class_weights = np.array(
            [
                len(labels) / (2 * max(benign, 1)),
                len(labels) / (2 * max(malicious, 1)),
            ],
            dtype=np.float32,
        )
        row_weights = class_weights[labels]
        probabilities = np.exp(output - output.max(axis=1, keepdims=True))
        probabilities /= probabilities.sum(axis=1, keepdims=True)
        probabilities[np.arange(len(labels)), labels] -= 1
        output_gradient = (
            probabilities * (row_weights / row_weights.sum())[:, None]
        )
        hidden_gradient = (output_gradient @ self.weights["output_weight"]) * (
            hidden_input > 0
        )
        return {
            "hidden_weight": hidden_gradient.T @ projected,
            "hidden_bias": hidden_gradient.sum(axis=0),
            "output_weight": output_gradient.T @ hidden,
            "output_bias": output_gradient.sum(axis=0),
        }

    def train(
        self,
        features: np.ndarray,
        labels: np.ndarray,
        epochs: int,
        learning_rate: float,
    ) -> None:
        """
        Train with AdamW: one step per epoch on the whole batch.

        Parameters:
            features: scaled features, one row per flow.
            labels: 1 for malicious, 0 for benign.
            epochs: how many steps to take.
            learning_rate: AdamW's learning rate.
        """
        for _ in range(epochs):
            gradients = self.compute_gradients(features, labels)
            for name, gradient in gradients.items():
                state = self.optimizer_state.setdefault(
                    name,
                    {
                        "m": np.zeros_like(gradient),
                        "v": np.zeros_like(gradient),
                        "step": 0,
                    },
                )
                state["step"] += 1
                state["m"] = BETA1 * state["m"] + (1 - BETA1) * gradient
                state["v"] = BETA2 * state["v"] + (1 - BETA2) * gradient**2
                m_hat = state["m"] / (1 - BETA1 ** state["step"])
                v_hat = state["v"] / (1 - BETA2 ** state["step"])
                self.weights[name] *= np.float32(
                    1 - learning_rate * WEIGHT_DECAY
                )
                self.weights[name] -= (
                    learning_rate * m_hat / (np.sqrt(v_hat) + EPSILON)
                ).astype(np.float32)


def encode_weights(weights: dict) -> str:
    """
    Turn the learned weights into text a P2P message can carry.

    Parameters:
        weights: the learned weights, named as in WEIGHT_NAMES.

    Returns:
        The weights as base64 of little-endian float32 values.
    """
    vector = np.concatenate([weights[name].ravel() for name in WEIGHT_NAMES])
    return base64.b64encode(vector.astype("<f4").tobytes()).decode()


def decode_weights(text: str | None, template: dict) -> dict | None:
    """
    Read weights a peer sent.

    Parameters:
        text: what encode_weights() made.
        template: weights with the shapes the peer's must have.

    Returns:
        The weights, or None when they don't fit the template or hold
        values that aren't finite.
    """
    try:
        vector = np.frombuffer(base64.b64decode(text), dtype="<f4")
    except (TypeError, ValueError):
        return None
    sizes = [template[name].size for name in WEIGHT_NAMES]
    if len(vector) != sum(sizes) or not np.isfinite(vector).all():
        return None
    weights = {}
    start = 0
    for name, size in zip(WEIGHT_NAMES, sizes):
        weights[name] = (
            vector[start : start + size]
            .reshape(template[name].shape)
            .astype(np.float32)
        )
        start += size
    return weights
