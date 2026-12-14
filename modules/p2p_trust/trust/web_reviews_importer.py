# SPDX-License-Identifier: GPL-2.0-only
"""
Brings the verdicts that analysts set in the web interface into the
ReportValidator db: the queue the web interface writes to, and the code
that reads that queue and the saved reviews of a run.
"""

import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable


def queue_review_event(
    connection: sqlite3.Connection,
    source: str,
    verdict: str,
    records: list[dict[str, Any]],
    withdrawn: list[str] | None = None,
) -> None:
    """
    Saves an analyst review in the p2p_review_outbox table so the p2p module
    picks it up later. uses the connection of the web review, so the review
    and this row are committed together or not at all.

    - source: id of the reviewed alert/evidence. a new review of the same
      source replaces the old row.
    - verdict: the analyst verdict, "" takes back an earlier one.
    - records: copies of the reviewed detections, kept here because the
      evidence itself may be deleted before the p2p module reads the row.
    - withdrawn: ids of deleted evidence, any feedback about them is taken
      back.
    """
    connection.execute(
        "CREATE TABLE IF NOT EXISTS p2p_review_outbox (source TEXT PRIMARY KEY, revision INTEGER NOT NULL, payload TEXT NOT NULL)"
    )
    connection.execute(
        "CREATE TABLE IF NOT EXISTS p2p_review_clock (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL)"
    )
    previous = connection.execute(
        "SELECT revision FROM p2p_review_clock WHERE id=1"
    ).fetchone()
    revision = max(time.time_ns(), previous[0] + 1 if previous else 0)
    connection.execute(
        "INSERT INTO p2p_review_clock VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET revision=excluded.revision",
        (revision,),
    )
    event = {
        "source": source,
        "revision": revision,
        "verdict": verdict,
        "records": records,
        "withdrawn": withdrawn or [],
    }
    connection.execute(
        "INSERT INTO p2p_review_outbox VALUES (?, ?, ?) ON CONFLICT(source) DO UPDATE SET revision=excluded.revision, payload=excluded.payload",
        (source, revision, json.dumps(event)),
    )


class WebReviewsImporter:
    """
    The part of ReportValidator that reads the verdicts analysts set in
    the web interface and applies them.

    Path of the db it reads (the flows db of the run, where the web
    interface saves the reviews):
        <output dir>/flows.sqlite
    it doesn't create a db of its own. what it applies ends up in the db
    of ReportValidator.

    Why we need it:
        - the web interface and the p2p module are different processes.
          the web interface only writes the review next to the alerts of
          the run, somebody has to bring it to the p2p module.
        - reviews can be set while the p2p module is not running, so the
          reviews saved before it started have to be read too.

    How we use it:
        - it is only used as a parent class of ReportValidator. it calls
          self.connect() and self.apply_review() of ReportValidator.
        - P2PTrust calls apply_queued_web_reviews() for the reviews that
          were queued with queue_review_event(), and
          import_saved_web_reviews() for the reviews that were saved
          without being queued.
    """

    def apply_queued_web_reviews(
        self, run_path: str | Path, limit: int = 100
    ) -> int:
        """
        The web interface puts every analyst review in the
        p2p_review_outbox table of the flows sqlite db of the run. This
        applies up to `limit` of them, oldest first, and removes each one
        from that table.

        If one of them fails, nothing is removed from the table in this
        call, so all of them are tried again next time (the ones that were
        already applied are skipped then).

        run_path is the path of that flows sqlite db.
        Returns the number of reviews handled.
        """
        applied = 0
        with sqlite3.connect(str(run_path), timeout=2) as connection:
            if not connection.execute(
                "SELECT 1 FROM sqlite_master WHERE name='p2p_review_outbox'"
            ).fetchone():
                return 0
            queued_reviews = connection.execute(
                "SELECT source, revision, payload FROM p2p_review_outbox ORDER BY revision LIMIT ?",
                (limit,),
            ).fetchall()
            for source, revision, payload in queued_reviews:
                self.apply_review(json.loads(payload))
                connection.execute(
                    "DELETE FROM p2p_review_outbox WHERE source=? AND revision=?",
                    (source, revision),
                )
                applied += 1
        return applied

    def import_saved_web_reviews(
        self,
        run_path: str | Path,
        record_builder: Callable[[dict[str, Any]], dict[str, Any]],
        limit: int = 100,
    ) -> int:
        """
        Applies the reviews that analysts already saved in the flows sqlite
        db of a run (evidence_reviews and alert_reviews tables), up to
        `limit` per call.

        The last review imported from each db is remembered in the
        review_imports table, so every call continues where the last one
        stopped and doesn't read all the reviews again.

        record_builder gets one evidence dict as stored in the run db and
        returns the observation record to store for it, or something empty
        to skip that evidence.
        Returns the number of reviews handled in this call, 0 when there is
        nothing new.
        """
        last_updated_at, last_source = self._get_last_imported_review(run_path)
        connection = sqlite3.connect(str(run_path), timeout=2)
        connection.row_factory = sqlite3.Row
        try:
            saved_reviews_query = self._build_saved_reviews_query(connection)
            if not saved_reviews_query:
                return 0
            reviews = connection.execute(
                "SELECT * FROM ("
                + saved_reviews_query
                + ") WHERE updated_at>? OR (updated_at=? AND source>?) ORDER BY updated_at, source LIMIT ?",
                (last_updated_at, last_updated_at, last_source, limit),
            ).fetchall()
            for review in reviews:
                records = self._build_records_of_reviewed_evidence(
                    connection, review, record_builder
                )
                self.apply_review(
                    {
                        "source": review["source"],
                        "revision": int(review["updated_at"] * 1e9),
                        "verdict": self._get_verdict_to_apply(review, records),
                        "records": records,
                    }
                )
                self._store_last_imported_review(run_path, review)
            return len(reviews)
        finally:
            connection.close()

    def _get_last_imported_review(
        self, run_path: str | Path
    ) -> tuple[float, str]:
        """
        Returns (updated_at, source) of the last review we imported from
        this run db, or (0.0, "") if we never imported from it.
        """
        with self.connect() as connection:
            last_imported = connection.execute(
                "SELECT updated_at, source FROM review_imports WHERE run_path=?",
                (str(run_path),),
            ).fetchone()
        return tuple(last_imported) if last_imported else (0.0, "")

    def _store_last_imported_review(
        self, run_path: str | Path, review: sqlite3.Row
    ) -> None:
        """Remembers that every review up to this one was imported."""
        with self.connect() as connection:
            connection.execute(
                "INSERT INTO review_imports VALUES (?, ?, ?) ON CONFLICT(run_path) DO UPDATE SET updated_at=excluded.updated_at, source=excluded.source",
                (str(run_path), review["updated_at"], review["source"]),
            )

    @staticmethod
    def _get_column_names(
        connection: sqlite3.Connection, table: str
    ) -> set[str]:
        """Returns the names of the columns of a table of the run db."""
        return {
            row[1] for row in connection.execute(f"PRAGMA table_info({table})")
        }

    def _build_saved_reviews_query(
        self, connection: sqlite3.Connection
    ) -> str:
        """
        Builds the SELECT that reads the saved evidence reviews and alert
        reviews of a run db as rows of (source, id, verdict, updated_at).

        Returns "" when there is nothing we can import: the db has no
        evidence table with a data column, or it has no review tables.
        Run dbs made by older slips versions can miss these.
        """
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        if "evidence" not in tables or "data" not in self._get_column_names(
            connection, "evidence"
        ):
            return ""
        queries = []
        if "evidence_reviews" in tables:
            queries.append(
                "SELECT 'evidence:'||evidence_id AS source, evidence_id AS id, status AS verdict, updated_at FROM evidence_reviews"
            )
        if "alert_reviews" in tables and "verdict" in self._get_column_names(
            connection, "alert_reviews"
        ):
            queries.append(
                "SELECT 'alert:'||alert_id AS source, alert_id AS id, verdict, updated_at FROM alert_reviews"
            )
        return " UNION ALL ".join(queries)

    @staticmethod
    def _build_records_of_reviewed_evidence(
        connection: sqlite3.Connection,
        review: sqlite3.Row,
        record_builder: Callable[[dict[str, Any]], dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """
        Returns the observation records of the evidence that this review
        is about: one evidence for an evidence review, all the evidence of
        the alert for an alert review.
        """
        is_alert_review = review["source"].startswith("alert:")
        condition = (
            "evidence_id IN (SELECT evidence_id FROM alert_evidence WHERE alert_id=?)"
            if is_alert_review
            else "evidence_id=?"
        )
        records = []
        for evidence_row in connection.execute(
            f"SELECT evidence_id, data FROM evidence WHERE {condition}",
            (review["id"],),
        ):
            evidence = json.loads(evidence_row["data"])
            evidence.setdefault("id", evidence_row["evidence_id"])
            record = record_builder(evidence)
            if record:
                records.append(record)
        return records

    @staticmethod
    def _get_verdict_to_apply(
        review: sqlite3.Row, records: list[dict[str, Any]]
    ) -> str:
        """
        Returns the verdict of the review, except for an alert reviewed as
        true positive that has more than one evidence type. That review
        doesn't say which of the detectors was right, so it becomes
        "inconclusive" and no detector gets the true positive.
        """
        is_alert_review = review["source"].startswith("alert:")
        evidence_types = {record["evidence_type"] for record in records}
        if (
            is_alert_review
            and review["verdict"] == "true_positive"
            and len(evidence_types) > 1
        ):
            return "inconclusive"
        return review["verdict"]
