# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
"""
Labels the flows Slips stores as malicious or benign using Slips' own
alerts, one window at a time, and announces every labeled window.
"""

import json
import time
from collections import deque
from dataclasses import dataclass

from modules.flow_labeler.label_quality import (
    count_label_outcomes,
    describe_label_quality,
)
from modules.supported_module_names import Modules
from slips_files.common.abstracts.imodule import IModule
from slips_files.common.parsers.config_parser import ConfigParser
from slips_files.common.slips_utils import utils


@dataclass(frozen=True)
class LabelingWindow:
    """
    The flows Slips stored during one window: the rows of each flow
    table with after_rowids[table] < rowid <= last_rowids[table].
    """

    start: float
    end: float
    after_rowids: dict[str, int]
    last_rowids: dict[str, int]


class FlowLabeler(IModule):
    name = Modules.FLOW_LABELER.value
    description = "Labels flows malicious or benign from Slips alerts"
    authors = ["Jan Svoboda"]

    def init(self) -> None:
        """Read the settings. The first window starts in pre_main()."""
        self.read_configuration()
        # closed windows still waiting for late alerts, oldest first
        self.waiting_windows: deque[LabelingWindow] = deque()
        self.quality_log_path = self.get_module_specific_output_path(
            "alert_labels_vs_ground_truth.log"
        )

    def read_configuration(self) -> None:
        """Read the labeler settings from slips.yaml."""
        conf = ConfigParser()
        self.window_seconds = conf.flow_labeler_window_seconds()
        self.wait_windows = conf.flow_labeler_wait_windows()
        self.lookback_windows = conf.flow_labeler_lookback_windows()
        self.ignored_modules = conf.flow_labeler_ignored_modules()

    def subscribe_to_channels(self) -> None:
        """
        The labeler subscribes to nothing: it keeps its own clock and
        reads the alerts from the database.
        """
        self.channels = {}

    def pre_main(self) -> None:
        """Start the first window with the flows stored from now on."""
        utils.drop_root_privs_permanently()
        utils.initialize_logfile(
            self.quality_log_path,
            getattr(self.args, "is_slips_started_by_an_update", False),
        )
        self.window_start = time.time()
        self.window_start_rowids = self.db.get_last_flow_rowids()

    def main(self) -> None:
        """Wait for the current window to end, then close it."""
        seconds_left = self.window_start + self.window_seconds - time.time()
        if seconds_left > 0:
            self.termination_event.wait(timeout=min(seconds_left, 1))
            return
        self.close_window()

    def close_window(self) -> None:
        """
        End the current window, and label the window that has waited
        wait_windows windows for late alerts.
        """
        window_end = self.window_start + self.window_seconds
        last_rowids = self.db.get_last_flow_rowids()
        after_rowids = {}
        for table, rowid in self.window_start_rowids.items():
            # once flow retention empties a table, sqlite starts its
            # rowids from 1 again
            if rowid > last_rowids[table]:
                rowid = 0
            after_rowids[table] = rowid
        self.waiting_windows.append(
            LabelingWindow(
                self.window_start, window_end, after_rowids, last_rowids
            )
        )
        self.window_start = window_end
        self.window_start_rowids = last_rowids
        if len(self.waiting_windows) > self.wait_windows:
            self.label_window(self.waiting_windows.popleft())

    def label_window(self, window: LabelingWindow) -> None:
        """
        Label the flows of a window from the alerts raised from
        lookback_windows windows before it until now, and announce it.

        Parameters:
            window: the window to label.
        """
        alerts_since = (
            window.start - self.lookback_windows * self.window_seconds
        )
        self.db.label_flows_from_alerts(
            window_end=window.end,
            after_rowids=window.after_rowids,
            last_rowids=window.last_rowids,
            alerts_since=alerts_since,
            alerts_until=time.time(),
            ignored_modules=self.ignored_modules,
        )
        outcomes = count_label_outcomes(
            self.db.count_alert_labels_by_ground_truth(window.end)
        )
        self.db.publish(
            self.db.channels.NEW_WINDOW_FLOWS_LABELED,
            json.dumps(
                {
                    "window_start": window.start,
                    "window_end": window.end,
                    "malicious": outcomes["malicious"],
                    "benign": outcomes["benign"],
                }
            ),
        )
        with open(self.quality_log_path, "a") as quality_log:
            quality_log.write(
                describe_label_quality(window.start, window.end, outcomes)
                + "\n"
            )
