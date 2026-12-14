# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import time

from slips_files.common.abstracts.isqlite import ISQLite
from slips_files.common.printer import Printer
from slips_files.core.output import Output


class AlertSummariesDB(ISQLite):
    """
    The sqlite db that keeps the LLM summary of each alert, one row per
    alert ID.

    Why we need it: alerts_summary.log keeps growing, and searching it for
    one alert gets slow. With this db the web interface can get the summary
    of any alert directly, even an old one.

    How we use it: the alert_summary module saves a row after it writes a
    summary to the log, and the web interface reads it when you open the
    alert. If saving the same alert twice, the newer summary wins.

    Path of the db: <output_dir>/alerts/alert_summaries.sqlite
    """

    name = "alert_summaries_db"

    def __init__(self, logger: Output, db_path: str, main_pid: int):
        """
        Parameters:
            logger: where this db prints its errors.
            db_path: path of the sqlite file, created if it doesn't exist.
            main_pid: pid of slips.py, used to name the db lock file.
        """
        self.printer = Printer(logger, self.name)
        self.db_path = db_path
        super().__init__(self.name, main_pid, db_path)
        self.create_table(
            "summaries",
            "alert_id TEXT PRIMARY KEY, "
            "text TEXT NOT NULL, "
            "available INTEGER NOT NULL, "
            "created_at REAL NOT NULL",
        )

    def save_summary(
        self, alert_id: str, text: str, is_summary_available: bool
    ) -> None:
        """
        Saves the summary of one alert, replacing the old one if there is any.

        Parameters:
            alert_id: ID of the summarized alert.
            text: the summary, or why there is no summary.
            is_summary_available: False when text is an error and not a
                summary.
        """
        self.execute(
            "INSERT OR REPLACE INTO summaries VALUES (?,?,?,?)",
            (alert_id, text, int(is_summary_available), time.time()),
        )
