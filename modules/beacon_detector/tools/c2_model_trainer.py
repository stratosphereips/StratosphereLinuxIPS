"""
Trains the C2 model of the beaconing module from a report written by
modules/beacon_detector/tools/capture_replay_evaluator.py, and saves it as a json file.
"""

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import numpy as np
from sklearn.ensemble import RandomForestClassifier

from modules.beacon_detector.c2_pattern_scorer import (
    FEATURE_NAMES,
    C2PatternScorer,
    build_feature_vector,
)
from modules.beacon_detector.tools import MIN_ANSWERED_FRACTION

# a window with its label (1 for c2, 0 for benign) and the name of the
# capture it came from
LabeledWindow = tuple[dict[str, Any], int, str]

# settings of the random forest. the note saved in the model file
# mentions these numbers.
TREES_COUNT = 32
MAX_TREE_DEPTH = 3
MIN_WINDOWS_PER_LEAF = 3
# fixed so that training twice on the same report gives the same model
RANDOM_SEED = 17
# the threshold is never set lower than this
LOWEST_ALLOWED_THRESHOLD = 0.5
# how far above the highest benign score the threshold is put
THRESHOLD_MARGIN = 0.02


def select_labeled_windows(
    capture: dict[str, Any],
) -> list[tuple[dict[str, Any], int]]:
    """
    Picks the windows of a capture that we know the right label of.
    Every window of a benign capture is benign. In a malicious capture
    only the windows to the servers listed in "c2_endpoints" are C2, and
    the rest are left out because infected machines also do a lot of
    normal traffic.

    Parameters:
        capture: the report of one capture as written by evaluate.py.

    Returns:
        list of (window, label) where label is 1 for C2 and 0 for benign.
    """
    labeled_windows = []
    for window in capture["windows"]:
        # the history is a json list that ends with daddr, dport, proto
        history = json.loads(window["history"])
        endpoint = f"{history[2]}:{history[3]}/{history[4]}"
        if capture["label"] == "benign":
            labeled_windows.append((window, 0))
        elif endpoint in capture.get("c2_endpoints", []):
            labeled_windows.append((window, 1))
    return labeled_windows


def collect_training_and_validation_windows(
    report: dict[str, Any],
) -> tuple[list[LabeledWindow], list[LabeledWindow]]:
    """
    Goes over the captures of the report and collects the labeled
    windows of the "train" and "validation" captures. Captures of any
    other split, like "test", are not opened at all.

    It refuses a report where the same capture, or two captures of the
    same group, are in different splits. Otherwise the model would be
    checked on traffic it already saw in training.

    Returns:
        (training windows, validation windows)
    """
    split_of_each_capture_hash: dict[str, str] = {}
    split_of_each_capture_group: dict[str, str] = {}
    training_windows = []
    validation_windows = []
    for capture in report["captures"]:
        capture_hash = capture["sha256"]
        split = capture["split"]
        if (
            capture_hash in split_of_each_capture_hash
            and split_of_each_capture_hash[capture_hash] != split
        ):
            raise ValueError("A capture appears in more than one split")
        split_of_each_capture_hash[capture_hash] = split
        # captures without a group are a group of their own
        capture_group = capture.get("group", capture["name"])
        if (
            capture_group in split_of_each_capture_group
            and split_of_each_capture_group[capture_group] != split
        ):
            raise ValueError(
                "Related capture group appears in more than one split"
            )
        split_of_each_capture_group[capture_group] = split
        if split not in {"train", "validation"}:
            continue
        for window, label in select_labeled_windows(capture):
            if window["features"]["answered"] < MIN_ANSWERED_FRACTION:
                continue
            labeled_window = (window, label, capture["name"])
            if split == "train":
                training_windows.append(labeled_window)
            else:
                validation_windows.append(labeled_window)
    return training_windows, validation_windows


def get_training_weights(
    training_windows: list[LabeledWindow], labels: np.ndarray
) -> np.ndarray:
    """
    Returns how much each training window counts when fitting the model.

    A connection that lasted long gives many windows, so each window
    counts less the more windows its history has. This way one long
    connection does not matter more than many short ones. Then the
    weights are scaled so that benign and C2 windows matter the same in
    total, even when there are far more benign ones.
    """
    windows_per_history = Counter(
        (capture_name, window["history"])
        for window, _, capture_name in training_windows
    )
    weights = np.asarray(
        [
            1 / windows_per_history[capture_name, window["history"]]
            for window, _, capture_name in training_windows
        ]
    )
    for label in (0, 1):
        has_this_label = labels == label
        weights[has_this_label] /= weights[has_this_label].sum()
    weights *= len(weights) / 2
    return weights


def fit_random_forest(
    training_windows: list[LabeledWindow],
) -> RandomForestClassifier:
    """Trains a random forest on the timing features of the windows."""
    labels = np.asarray([label for _, label, _ in training_windows])
    weights = get_training_weights(training_windows, labels)
    features_of_each_window = np.asarray(
        [
            build_feature_vector(window["features"])
            for window, _, _ in training_windows
        ]
    )
    return RandomForestClassifier(
        n_estimators=TREES_COUNT,
        max_depth=MAX_TREE_DEPTH,
        min_samples_leaf=MIN_WINDOWS_PER_LEAF,
        max_features=1.0,
        random_state=RANDOM_SEED,
        n_jobs=1,
    ).fit(features_of_each_window, labels, sample_weight=weights)


def convert_forest_to_lists(
    classifier: RandomForestClassifier,
) -> list[list[list[float]]]:
    """
    Converts the trained trees to plain lists that can be saved as json,
    so slips can use the model without having scikit-learn installed.

    Returns:
        one list per tree. each node of a tree is [index of the feature
        it checks, threshold, index of the left child, index of the
        right child, fraction of C2 windows that reached this node].
    """
    trees = []
    for estimator in classifier.estimators_:
        tree = estimator.tree_
        trees.append(
            [
                [
                    int(tree.feature[i]),
                    float(tree.threshold[i]),
                    int(tree.children_left[i]),
                    int(tree.children_right[i]),
                    float(tree.value[i][0][1] / tree.value[i][0].sum()),
                ]
                for i in range(tree.node_count)
            ]
        )
    return trees


def describe_model(
    report: dict[str, Any],
    training_windows: list[LabeledWindow],
    trees: list[list[list[float]]],
) -> dict[str, Any]:
    """
    Builds the content of the model file: the trees, plus what is needed
    to use them and to know which captures they were trained on.
    """
    return {
        "schema": 1,
        "algorithm": "random_forest",
        "version": "numeric-c2-2026-10-25",
        "features": list(FEATURE_NAMES),
        "trees": trees,
        # the model is only used for the protocols it saw C2 on
        "protocols": sorted(
            {
                json.loads(window["history"])[4]
                for window, label, _ in training_windows
                if label == 1
            }
        ),
        "minimum_threshold": LOWEST_ALLOWED_THRESHOLD,
        "training": [
            {
                "name": capture["name"],
                "sha256": capture["sha256"],
                "split": capture["split"],
                "label": capture["label"],
                "c2_endpoints": capture.get("c2_endpoints", []),
            }
            for capture in report["captures"]
            if capture["split"] in {"train", "validation"}
        ],
        "note": "Experimental pattern score, not malware probability. Labels are curated capture endpoints, not all flows in malicious captures. No IP/port/name features. Selected depth 3 with 32 trees and minimum 3 windows per leaf on validation captures; no test-set model selection.",
    }


def load_as_slips_would(
    model_description: dict[str, Any], output_dir: Path
) -> C2PatternScorer:
    """
    Writes the model to a temporary file and loads it with the same code
    slips uses, so the scores we check are the scores slips will give.
    """
    with TemporaryDirectory(dir=output_dir, prefix=".beaconing-") as temp_dir:
        temp_model_path = Path(temp_dir) / "c2_pattern_model.json"
        temp_model_path.write_text(
            json.dumps(model_description, allow_nan=False)
        )
        return C2PatternScorer(str(temp_model_path))


def get_validation_scores(
    c2_scorer: C2PatternScorer,
    validation_windows: list[LabeledWindow],
    label: int,
) -> list[float]:
    """Returns the model score of each validation window with this label."""
    return [
        c2_scorer.score(window["features"])
        for window, window_label, _ in validation_windows
        if window_label == label
        and window["features"]["answered"] >= MIN_ANSWERED_FRACTION
    ]


def write_model_file(model_description: dict[str, Any], output: Path) -> None:
    """
    Saves the model. It is written to a temporary file first and then
    moved, so a half written model file is never left behind.
    """
    with TemporaryDirectory(
        dir=output.parent, prefix=".beaconing-"
    ) as temp_dir:
        temp_model_path = Path(temp_dir) / "c2_pattern_model.json"
        temp_model_path.write_text(
            json.dumps(model_description, indent=2, allow_nan=False) + "\n"
        )
        temp_model_path.replace(output)


def train_and_save_model(
    report: dict[str, Any], output: Path
) -> dict[str, Any]:
    """
    Trains the C2 model on the "train" captures of the report, picks its
    threshold with the "validation" captures and saves it. The "test"
    captures are never looked at here.

    The threshold is put a bit above the highest score any benign
    validation window got, so the model gives no false alarm on the
    benign captures we have.

    Parameters:
        report: the json report written by evaluate.py, where every
            capture has a split and a label.
        output: where to save the model json file.

    Returns:
        how the model did on the validation captures: how many benign
        and C2 windows there were, how many of each scored over the
        threshold, and the threshold.
    """
    training_windows, validation_windows = (
        collect_training_and_validation_windows(report)
    )
    if (
        not training_windows
        or not validation_windows
        or {label for _, label, _ in training_windows} != {0, 1}
        or {label for _, label, _ in validation_windows} != {0, 1}
    ):
        raise ValueError(
            "Both classes are required in training and validation captures"
        )
    classifier = fit_random_forest(training_windows)
    model_description = describe_model(
        report, training_windows, convert_forest_to_lists(classifier)
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    c2_scorer = load_as_slips_would(model_description, output.parent)
    benign_scores = get_validation_scores(c2_scorer, validation_windows, 0)
    threshold = max(
        LOWEST_ALLOWED_THRESHOLD,
        max(benign_scores, default=0) + THRESHOLD_MARGIN,
    )
    if threshold >= 1:
        raise ValueError(
            "No usable conservative threshold; more labeled data is required"
        )
    model_description["minimum_threshold"] = threshold
    c2_scores = get_validation_scores(c2_scorer, validation_windows, 1)
    model_description["validation"] = {
        "benign_windows": len(benign_scores),
        "c2_windows": len(c2_scores),
        "c2_windows_over_threshold": sum(
            score >= threshold for score in c2_scores
        ),
        "benign_windows_over_threshold": sum(
            score >= threshold for score in benign_scores
        ),
        "threshold": threshold,
    }
    # the id is a hash of the whole model, so two different models never
    # share an id
    model_description["id"] = hashlib.sha256(
        json.dumps(model_description, sort_keys=True).encode()
    ).hexdigest()
    write_model_file(model_description, output)
    return model_description["validation"]


def main() -> None:
    """Trains a model from the report file given on the command line."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    validation_results = train_and_save_model(
        json.loads(args.report.read_text()), args.output
    )
    print(json.dumps(validation_results, indent=2))


if __name__ == "__main__":
    main()
