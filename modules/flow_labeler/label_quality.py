# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
"""
Compares the alert labels of a window with the ground truth its flows
came with, e.g. the labels of a labeled Zeek dataset.
"""

from typing import Optional

from slips_files.common.ml_modules_utils.binary_classification import (
    BENIGN,
    MALICIOUS,
    compute_binary_metrics,
    normalize_binary_label,
)
from slips_files.common.slips_utils import utils

TIME_FORMAT = "%Y/%m/%d %H:%M:%S"


def count_label_outcomes(
    label_counts: list[tuple[str, Optional[str], int]],
) -> dict[str, int]:
    """
    Counts the malicious and benign labels of a window, and how they
    compare with the ground truth of the flows.

    Only the ground truth a flow came with is used, not the label
    setting of slips.yaml: that one applies to every flow, also on a live
    interface where nothing is known about the traffic. Flows whose
    ground truth is missing or neither benign nor malicious, e.g.
    "Background", are counted as labeled but left out of the comparison.

    Parameters:
        label_counts: (alert label, ground truth label or None, number
            of flows) rows of one window.

    Returns:
        the number of "malicious" and "benign" flows, and the TP, FP, TN
        and FN counts, malicious being the positive class.
    """
    outcomes = {
        "malicious": 0,
        "benign": 0,
        "TP": 0,
        "FP": 0,
        "TN": 0,
        "FN": 0,
    }
    for alert_label, ground_truth, flow_count in label_counts:
        labeled_malicious = alert_label == "malicious"
        if labeled_malicious:
            outcomes["malicious"] += flow_count
        else:
            outcomes["benign"] += flow_count

        ground_truth = normalize_binary_label(ground_truth)
        if ground_truth == MALICIOUS:
            outcomes["TP" if labeled_malicious else "FN"] += flow_count
        elif ground_truth == BENIGN:
            outcomes["FP" if labeled_malicious else "TN"] += flow_count
    return outcomes


def describe_label_quality(
    window_start: float, window_end: float, outcomes: dict[str, int]
) -> str:
    """
    Builds the log line about the labels of a window. The metrics are
    only added when some flows had a ground truth.

    Parameters:
        window_start: unix time the window started.
        window_end: unix time the window ended.
        outcomes: the counts given by count_label_outcomes().

    Returns:
        the line, without a newline.
    """
    with_ground_truth = sum(
        outcomes[outcome] for outcome in ("TP", "FP", "TN", "FN")
    )
    line = (
        f"{utils.convert_ts_format(window_start, TIME_FORMAT)} - "
        f"{utils.convert_ts_format(window_end, TIME_FORMAT)} | "
        f"malicious {outcomes['malicious']} | "
        f"benign {outcomes['benign']} | "
        f"with ground truth {with_ground_truth}"
    )
    if not with_ground_truth:
        return line

    metrics = compute_binary_metrics(outcomes)
    return (
        f"{line} | TP {outcomes['TP']} FP {outcomes['FP']} "
        f"TN {outcomes['TN']} FN {outcomes['FN']} | "
        f"precision {metrics['precision']:.3f} "
        f"recall {metrics['recall']:.3f} "
        f"F1 {metrics['f1']:.3f}"
    )
