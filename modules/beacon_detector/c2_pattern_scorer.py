"""Loads the trained random forest from c2_pattern_model.json and uses it to score
how much a beaconing pattern looks like known C2 traffic."""

import json
import math
import struct
from pathlib import Path
from typing import Any

# The numbers given to the model, in this exact order. A name starting with
# "log_" means log(1 + x) of that statistic is used instead of x itself.
FEATURE_NAMES = (
    "jitter",
    "missed",
    "sent_variation",
    "received_variation",
    "duration_variation",
    "packets_sent_variation",
    "packets_received_variation",
    "log_period",
    "log_sent",
    "log_received",
    "log_duration",
    "answered",
    "overlap",
)

# the model file is refused if it is bigger than this (1 MB)
MAX_MODEL_FILE_BYTES = 1048576
MAX_TREES = 64
MAX_NODES_PER_TREE = 127
# value of the "feature" field of a tree node that is a leaf. this is what
# sklearn uses.
LEAF_NODE = -2


def build_feature_vector(stats: dict[str, Any]) -> list[float]:
    """
    Picks the statistics the model needs and returns them as a list of
    floats, ordered like FEATURE_NAMES. IPs and ports are never part of it,
    so the model can only learn from timing and sizes.
    The training tool and slips both use this function, so that they always
    give the model the same numbers.

    Parameters:
        stats: the dict returned by extract_timing_features().
    """
    feature_vector = []
    for name in FEATURE_NAMES:
        if name.startswith("log_"):
            name_without_log = name[4:]
            feature_vector.append(math.log1p(float(stats[name_without_log])))
        else:
            feature_vector.append(float(stats[name]))
    return feature_vector


class C2PatternScorer:
    """
    A small random forest that scores how much a beaconing pattern looks
    like the C2 traffic it was trained on. The score is not the
    probability of the traffic being malware.

    Usage:
    - BeaconDetector loads c2_pattern_model.json with it and calls
      score() for every repeating connection history.
    - The tools/ scripts use it to check a newly trained model.

    Why it is needed:
    - A lot of normal software is periodic too, so a schedule alone does
      not mean C2.
    - The trees are plain lists in a json file, so slips does not need
      sklearn or any other ML library to use them.
    """

    def __init__(self, path: str) -> None:
        """
        Reads the model file and checks everything in it before trusting
        it. Raises ValueError if anything looks wrong.

        Parameters:
            path: path of the model's json file.
        """
        if Path(path).stat().st_size > MAX_MODEL_FILE_BYTES:
            raise ValueError("Beaconing model is too large")
        model_json = json.loads(Path(path).read_text())
        if model_json.get("schema") != 1 or model_json.get("features") != list(
            FEATURE_NAMES
        ):
            raise ValueError("Unsupported beaconing model schema")
        self.version = str(model_json["version"])
        # the model is only used for the protocols it was trained on
        self.protocols = model_json["protocols"]
        if not self.protocols or not set(self.protocols) <= {"tcp", "udp"}:
            raise ValueError("Invalid trained protocols")
        if model_json.get("algorithm") != "random_forest":
            raise ValueError("Unsupported beaconing model algorithm")
        self.trees = model_json["trees"]
        self._validate_trees()
        # the lowest score that the training tool found safe to alert on
        self.minimum_threshold = float(model_json["minimum_threshold"])
        if not 0.5 <= self.minimum_threshold <= 1:
            raise ValueError("Invalid calibrated threshold")

    def _validate_trees(self) -> None:
        """
        Raises ValueError if there are too many trees or nodes, or if any
        node of any tree is not valid.
        """
        if not 1 <= len(self.trees) <= MAX_TREES:
            raise ValueError("Invalid beaconing tree count")
        for tree in self.trees:
            if not 1 <= len(tree) <= MAX_NODES_PER_TREE:
                raise ValueError("Invalid beaconing tree size")
            for node_index, node in enumerate(tree):
                self._validate_tree_node(node, node_index, len(tree))

    @staticmethod
    def _validate_tree_node(
        node: list, node_index: int, nodes_in_tree: int
    ) -> None:
        """
        Raises ValueError if this tree node is not valid.
        A node is a list of [feature, threshold, left, right, score]:
        - feature: index in FEATURE_NAMES of the number this node looks at,
          or LEAF_NODE if the node is a leaf.
        - threshold: go to the left child if the number is <= threshold,
          otherwise go to the right child.
        - left, right: indexes of the child nodes. They must come after
          this node in the list, so that walking a tree can never loop.
        - score: the score between 0 and 1 to use if this node is a leaf.
        """
        if len(node) != 5:
            raise ValueError("Invalid beaconing tree node")
        feature, threshold, left, right, score = node
        if (
            not isinstance(score, (float, int))
            or not math.isfinite(score)
            or not 0 <= score <= 1
        ):
            raise ValueError("Invalid leaf score")
        if feature == LEAF_NODE:
            return
        if (
            not isinstance(feature, int)
            or not 0 <= feature < len(FEATURE_NAMES)
            or not math.isfinite(threshold)
        ):
            raise ValueError("Invalid split feature")
        if not all(
            isinstance(child, int) and node_index < child < nodes_in_tree
            for child in (left, right)
        ):
            raise ValueError("Invalid tree child")

    def score(self, stats: dict[str, Any]) -> float:
        """
        Returns how much this beaconing pattern looks like known C2, as a
        number between 0 and 1. It is the average of the scores of all the
        trees, not a probability.

        Parameters:
            stats: the dict returned by extract_timing_features().
        """
        feature_values = build_feature_vector(stats)
        if not all(math.isfinite(value) for value in feature_values):
            return 0.0
        # sklearn compares float32 features with float64 thresholds, so
        # round to float32 here too to get the same answers it gets
        feature_values = [
            struct.unpack("f", struct.pack("f", value))[0]
            for value in feature_values
        ]
        tree_scores = []
        for tree in self.trees:
            node_index = 0
            while tree[node_index][0] != LEAF_NODE:
                feature, threshold, left, right, _ = tree[node_index]
                if feature_values[feature] <= threshold:
                    node_index = left
                else:
                    node_index = right
            tree_scores.append(tree[node_index][4])
        return sum(tree_scores) / len(tree_scores)
