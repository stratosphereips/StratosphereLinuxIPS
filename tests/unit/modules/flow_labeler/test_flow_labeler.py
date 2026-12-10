# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from modules.flow_labeler.flow_labeler import FlowLabeler
from tests.module_factory import ModuleFactory

WINDOW_START = 1000.0
WINDOW_SECONDS = 300.0


def start_labeler(
    tmp_path: Path, wait_windows: int = 1, lookback_windows: int = 1
) -> FlowLabeler:
    """Create a labeler whose first window starts at WINDOW_START."""
    labeler = ModuleFactory().create_flow_labeler_obj()
    labeler.quality_log_path = str(tmp_path / "quality.log")
    labeler.window_seconds = WINDOW_SECONDS
    labeler.wait_windows = wait_windows
    labeler.lookback_windows = lookback_windows
    labeler.ignored_modules = []
    labeler.window_start = WINDOW_START
    labeler.last_rowids = {"flows": 0, "altflows": 0}
    return labeler


@pytest.mark.parametrize("wait_windows", [0, 1, 2])
def test_a_window_is_labeled_after_waiting_for_late_alerts(
    tmp_path: Path, wait_windows: int
) -> None:
    """The first window is labeled at the close of window
    wait_windows + 1, from the alerts of one window before it until then.
    """
    labeler = start_labeler(tmp_path, wait_windows=wait_windows)
    labeler.db.get_last_flow_rowids.side_effect = [
        {"flows": 10 * close, "altflows": close}
        for close in range(1, wait_windows + 2)
    ]
    labeling_time = 5000.0

    for _ in range(wait_windows):
        labeler.close_window()
    labeler.db.label_flows_from_alerts.assert_not_called()

    with patch("modules.flow_labeler.flow_labeler.time.time") as now:
        now.return_value = labeling_time
        labeler.close_window()

    labeler.db.label_flows_from_alerts.assert_called_once_with(
        WINDOW_START + WINDOW_SECONDS,
        {"flows": 0, "altflows": 0},
        {"flows": 10, "altflows": 1},
        WINDOW_START - WINDOW_SECONDS,
        labeling_time,
        [],
    )
    assert len(labeler.waiting_windows) == wait_windows


def test_rowids_start_again_after_a_table_was_emptied(
    tmp_path: Path,
) -> None:
    """When flow retention empties a table, sqlite reuses rowids from 1,
    so the window takes the table's rows from the start."""
    labeler = start_labeler(tmp_path, wait_windows=1)
    labeler.last_rowids = {"flows": 50, "altflows": 7}
    labeler.db.get_last_flow_rowids.return_value = {
        "flows": 3,
        "altflows": 9,
    }

    labeler.close_window()

    assert labeler.waiting_windows[0].after_rowids == {
        "flows": 0,
        "altflows": 7,
    }


def test_a_labeled_window_is_announced_and_logged(tmp_path: Path) -> None:
    """The window and its label counts go to the channel, and its
    comparison with the ground truth goes to the log."""
    labeler = start_labeler(tmp_path, wait_windows=0)
    labeler.db.get_last_flow_rowids.return_value = {
        "flows": 5,
        "altflows": 0,
    }
    labeler.db.count_alert_labels_by_ground_truth.return_value = [
        ("malicious", "Malicious", 2),
        ("benign", "Benign", 3),
    ]

    labeler.close_window()

    channel, message = labeler.db.publish.call_args.args
    assert channel == "new_window_flows_labeled"
    assert json.loads(message) == {
        "window_start": WINDOW_START,
        "window_end": WINDOW_START + WINDOW_SECONDS,
        "malicious": 2,
        "benign": 3,
    }
    log_line = (tmp_path / "quality.log").read_text()
    assert "| TP 2 FP 0 TN 3 FN 0 |" in log_line


@pytest.mark.parametrize(
    "seconds_since_start, closes_the_window",
    [(WINDOW_SECONDS - 10, False), (WINDOW_SECONDS, True)],
)
def test_main_closes_the_window_only_when_it_ends(
    tmp_path: Path, seconds_since_start: float, closes_the_window: bool
) -> None:
    labeler = start_labeler(tmp_path)
    with patch(
        "modules.flow_labeler.flow_labeler.time.time"
    ) as now, patch.object(labeler, "close_window") as close_window:
        now.return_value = WINDOW_START + seconds_since_start
        labeler.main()

    assert close_window.called is closes_the_window
    assert labeler.termination_event.wait.called is not closes_the_window
