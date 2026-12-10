# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
"""
Benign and malicious labels, and the metrics computed from them.

This file imports nothing heavy, so any module can use it without
loading numpy or matplotlib.
"""

from typing import Any, Dict

BACKGROUND = "Background"
BENIGN = "Benign"
MALICIOUS = "Malicious"


def normalize_binary_label(label: Any) -> Any:
    """
    Gives the labels used by datasets one spelling, e.g. "normal" and
    "benign" both become BENIGN.

    Parameters:
        label: a label as written in a dataset or by a model.

    Returns:
        BENIGN or MALICIOUS, or the label unchanged when it is neither,
        e.g. "Background" or "unknown".
    """
    if isinstance(label, str):
        normalized = label.strip().lower()
        if normalized in {"benign", "normal"}:
            return BENIGN
        if normalized in {"malicious", "malware"}:
            return MALICIOUS
    return label


def compute_binary_metrics(counts: Dict[str, int]) -> Dict[str, float]:
    """
    Given a dict with integer counts: {'TP':..., 'FP':..., 'TN':..., 'FN':...}
    return a dict with:
      accuracy, precision, recall, f1
    """
    tp = int(counts.get("TP", 0))
    fp = int(counts.get("FP", 0))
    tn = int(counts.get("TN", 0))
    fn = int(counts.get("FN", 0))

    total = tp + tn + fp + fn
    accuracy = (tp + tn) / total if total > 0 else 0.0

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (
        (2 * precision * recall / (precision + recall))
        if (precision + recall) > 0
        else 0.0
    )

    numerator = (tp * tn) - (fp * fn)
    denominator = ((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)) ** 0.5
    mcc = numerator / denominator if denominator > 0 else 0.0

    return {
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "mcc": mcc,
        "error_rate": (fp + fn) / total if total > 0 else 0.0,
        "FPR": fp / (fp + tn) if (fp + tn) > 0 else 0.0,
        "FNR": fn / (fn + tp) if (fn + tp) > 0 else 0.0,
    }
