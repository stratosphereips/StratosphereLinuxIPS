# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
"""
The ways a peer can combine its own model with the models of its peers.
Each rule takes the learned weights of our model and of every peer, and
returns the weights of the merged model.
"""

import numpy as np


def merge_average(own: dict, peers: dict) -> dict:
    """
    Average our model and every peer's model.

    Parameters:
        own: our model's weights.
        peers: each peer's model weights.

    Returns:
        The merged weights.
    """
    models = [own, *peers.values()]
    return {
        name: np.mean([model[name] for model in models], axis=0).astype(
            np.float32
        )
        for name in own
    }


def merge_proximity(own: dict, peers: dict) -> dict:
    """
    Weigh each model by how close it is to ours, layer by layer, so models
    far from ours count less. A model at distance d weighs
    exp(-d^2 / (2 * s^2)), where s is the median distance between all pairs
    of models for that layer. When all models are the same, it's an average.

    Parameters:
        own: our model's weights.
        peers: each peer's model weights.

    Returns:
        The merged weights.
    """
    models = [own, *peers.values()]
    merged = {}
    for name in own:
        layers = [model[name].ravel().astype(np.float64) for model in models]
        pair_distances = [
            np.linalg.norm(first - second)
            for index, first in enumerate(layers)
            for second in layers[index + 1 :]
        ]
        spread = float(np.median(pair_distances)) if pair_distances else 0.0
        if spread <= 1e-12:
            merged[name] = np.mean([model[name] for model in models], axis=0)
        else:
            weights = np.array(
                [
                    np.exp(
                        -(np.linalg.norm(layer - layers[0]) ** 2)
                        / (2 * spread**2)
                    )
                    for layer in layers
                ]
            )
            weights /= weights.sum()
            merged[name] = sum(
                weight * model[name] for weight, model in zip(weights, models)
            )
        merged[name] = merged[name].astype(np.float32)
    return merged


def merge_distance_weighted(own: dict, peers: dict) -> dict:
    """
    Keep half of our model, and split the other half between the peers in
    proportion to how far each peer's model is from ours, so peers that
    learned something different count more. All layers form one distance.

    Parameters:
        own: our model's weights.
        peers: each peer's model weights.

    Returns:
        The merged weights.
    """
    own_vector = np.concatenate([own[name].ravel() for name in own])
    distances = {
        peer: float(
            np.linalg.norm(
                np.concatenate([model[name].ravel() for name in own])
                - own_vector
            )
        )
        for peer, model in peers.items()
    }
    total = sum(distances.values())
    if total <= 1e-12:
        return merge_average(own, peers)
    return {
        name: (
            0.5 * own[name]
            + sum(
                0.5 * distances[peer] / total * model[name]
                for peer, model in peers.items()
            )
        ).astype(np.float32)
        for name in own
    }


def merge_trust_weighted(own: dict, peers: dict, trusts: dict) -> dict:
    """
    Weigh our model 1 and each peer's model by how much we trust the peer.
    The trust is the one p2p_trust computes for every peer, between -0.5
    and 0.85, turned into a weight between 0.25 and 0.925 the way p2p_trust
    weighs a peer's reports.

    Parameters:
        own: our model's weights.
        peers: each peer's model weights.
        trusts: the trust of each of these peers.

    Returns:
        The merged weights.
    """
    weights = {peer: (trusts[peer] + 1) / 2 for peer in peers}
    total = 1 + sum(weights.values())
    return {
        name: (
            (
                own[name]
                + sum(
                    weight * peers[peer][name]
                    for peer, weight in weights.items()
                )
            )
            / total
        ).astype(np.float32)
        for name in own
    }


MERGE_RULES = {
    "average": merge_average,
    "proximity": merge_proximity,
    "distance_weighted": merge_distance_weighted,
}
