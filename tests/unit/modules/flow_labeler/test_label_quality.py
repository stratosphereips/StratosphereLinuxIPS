# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import pytest

from modules.flow_labeler.label_quality import (
    count_label_outcomes,
    describe_label_quality,
)
from tests.module_factory import ModuleFactory


@pytest.mark.parametrize(
    "label_counts, expected",
    [
        (
            [
                ("malicious", "Malicious", 4),
                ("malicious", "normal", 1),
                ("benign", "Benign", 6),
                ("benign", "malware", 2),
            ],
            {"malicious": 5, "benign": 8, "TP": 4, "FP": 1, "TN": 6, "FN": 2},
        ),
        # flows without a benign or malicious ground truth are only counted
        (
            [
                ("malicious", "Background", 3),
                ("benign", None, 2),
                ("benign", "", 1),
            ],
            {"malicious": 3, "benign": 3, "TP": 0, "FP": 0, "TN": 0, "FN": 0},
        ),
    ],
)
def test_count_label_outcomes(
    label_counts: list[tuple[str, str | None, int]], expected: dict[str, int]
) -> None:
    """Labels are counted, and compared where the ground truth is binary."""
    _module_factory = ModuleFactory()
    assert count_label_outcomes(label_counts) == expected


@pytest.mark.parametrize(
    "outcomes, expected_end",
    [
        (
            {"malicious": 41, "benign": 3079, "TP": 38, "FP": 3, "TN": 3070, "FN": 9},
            "malicious 41 | benign 3079 | with ground truth 3120 | "
            "TP 38 FP 3 TN 3070 FN 9 | "
            "precision 0.927 recall 0.809 F1 0.864",
        ),
        (
            {"malicious": 2, "benign": 7, "TP": 0, "FP": 0, "TN": 0, "FN": 0},
            "malicious 2 | benign 7 | with ground truth 0",
        ),
    ],
)
def test_describe_label_quality(
    outcomes: dict[str, int], expected_end: str
) -> None:
    """The metrics are logged only when some flows had a ground truth."""
    _module_factory = ModuleFactory()
    line = describe_label_quality(1765274400.0, 1765274700.0, outcomes)
    assert line.split(" | ", 1)[1] == expected_end
