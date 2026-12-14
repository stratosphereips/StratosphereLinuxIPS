"""Exercise durable, restartable detection rotation and exact hourly summaries."""

import json
import os
import sqlite3
import time
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from tests.module_factory import ModuleFactory
from slips_files.common.parsers.config_parser import ConfigParser
from slips_files.core.database.sqlite_db.database import SQLiteDB
from modules.supported_module_names import Modules
from slips_files.core.database.sqlite_db.detection_history import (
    PEER_REPORT_MIGRATION_BATCH_SIZE,
    PEER_REPORT_MIGRATION_DONE_KEY,
    DetectionHistory,
    _find_peer_report_type,
    migrate_peer_report_types,
)
from slips_files.core.database.sqlite_db.detection_queries import (
    build_hourly_evidence_source_sql,
    count_active_detection_records,
)


@pytest.fixture(autouse=True)
def isolated_writer_locks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep parallel test databases from sharing a synthetic process lock.

    Parameters:
        tmp_path: Per-test storage root.
        monkeypatch: Scope the lock directory override to one test.
    """
    monkeypatch.setattr(
        "slips_files.common.sqlite_flock.SLIPS_LOCKS_DIR", str(tmp_path / "locks")
    )


def test_ignored_review_is_copied_to_an_archive_created_before_the_ignored_column(
    tmp_path: Path,
) -> None:
    """
    The web interface adds an "ignored" column to evidence_reviews. An
    archive created before that gets the column when it is opened again, so
    an ignored review is archived instead of being lost.
    """
    factory = ModuleFactory()
    db = SQLiteDB(factory.logger, str(tmp_path), 12345)
    history = DetectionHistory(db.conn, str(tmp_path))
    archive_filename = "detections-2033-05-0001.sqlite"
    # the archive is created while evidence_reviews has no "ignored" column
    history._open_archive_db(archive_filename).close()
    db.execute(
        "ALTER TABLE evidence_reviews "
        "ADD COLUMN ignored INTEGER NOT NULL DEFAULT 0"
    )
    db.execute(
        "INSERT INTO evidence_reviews "
        "VALUES ('kept','false_positive','checked',1,1)"
    )

    with history._open_archive_db(archive_filename) as archive:
        assert history._copy_row_to_archive(
            archive, "evidence_reviews", "evidence_id", "kept"
        )
        archived_review = archive.execute(
            "SELECT status,note,ignored FROM evidence_reviews "
            "WHERE evidence_id='kept'"
        ).fetchone()
    assert archived_review == ("false_positive", "checked", 1)
    db.close()


@pytest.mark.parametrize("timeout_ms", [17, 20000])
def test_maintenance_writer_contention_leaves_connection_reusable(
    tmp_path: Path,
    timeout_ms: int,
) -> None:
    """Yield immediately to a writer and resume from a clean connection.

    Parameters:
        tmp_path: Isolated run database.
        timeout_ms: Existing timeout that must survive a maintenance attempt.
    """
    factory = ModuleFactory()
    db = SQLiteDB(factory.logger, str(tmp_path), 12345)
    db.conn.execute(f"PRAGMA busy_timeout={timeout_ms}")
    policy = ConfigParser().detection_history_policy()
    competing_writer = sqlite3.connect(db._flows_db)
    competing_writer.execute("BEGIN IMMEDIATE")
    try:
        started = time.monotonic()
        status = db.maintain_detection_history(policy, 2_000_000_000.0)
        assert time.monotonic() - started < 0.1
        assert status["deferred"] is True
        assert status["phase"] == "cleanup"
        assert status["sqlite_errorcode"] == getattr(sqlite3, "SQLITE_BUSY", None)
        assert not db.conn.in_transaction
        assert db.conn.execute("PRAGMA busy_timeout").fetchone() == (timeout_ms,)
    finally:
        competing_writer.rollback()
        competing_writer.close()
    status = db.maintain_detection_history(policy, 2_000_000_000.0)
    assert not status["interrupted"]
    db.execute("INSERT INTO flows(uid,flow) VALUES ('after-contention','{}')")
    assert db.conn.execute(
        "SELECT uid FROM flows WHERE uid='after-contention'"
    ).fetchone() == ("after-contention",)
    db.close()


def test_busy_archive_keeps_uncommitted_evidence_active(tmp_path: Path) -> None:
    """Defer a busy archive without removing the only durable evidence copy.

    Parameters:
        tmp_path: Isolated run output and monthly archive.
    """
    factory = ModuleFactory()
    db = SQLiteDB(factory.logger, str(tmp_path), 12345)
    db.execute("INSERT INTO evidence(evidence_id,evidence_time) VALUES ('protected',1)")
    history = DetectionHistory(db.conn, str(tmp_path))
    filename = "detections-2033-05-0001.sqlite"
    archive = history._open_archive_db(filename)
    archive.execute("INSERT INTO archive_metadata VALUES ('updated_at','2000000000')")
    archive.commit()
    archive.close()
    competing_writer = sqlite3.connect(history.archives_dir / filename)
    competing_writer.execute("BEGIN IMMEDIATE")
    policy = ConfigParser().detection_history_policy()
    try:
        started = time.monotonic()
        status = db.maintain_detection_history(policy, 2_000_000_000.0)
        assert time.monotonic() - started < 0.1
        assert status["deferred"] is True
        assert status["phase"] == "archive_evidence"
        assert db.conn.execute("SELECT evidence_id FROM evidence").fetchall() == [
            ("protected",)
        ]
        assert not db.conn.in_transaction
    finally:
        competing_writer.rollback()
        competing_writer.close()
    assert not db.maintain_detection_history(policy, 2_000_000_000.0)["deferred"]
    with sqlite3.connect(history.archives_dir / filename) as archive:
        assert archive.execute("SELECT evidence_id FROM evidence").fetchall() == [
            ("protected",)
        ]
    db.close()


def test_new_archive_file_is_reported_only_when_it_is_new(
    tmp_path: Path,
) -> None:
    """Report the archive file once, not on every pass that writes to it.

    Parameters:
        tmp_path: Isolated run output and monthly archive.
    """
    factory = ModuleFactory()
    db = SQLiteDB(factory.logger, str(tmp_path), 12345)
    policy = ConfigParser().detection_history_policy()
    db.execute("INSERT INTO evidence(evidence_id,evidence_time) VALUES ('old-1',1)")

    first_pass = db.maintain_detection_history(policy, 2_000_000_000.0)

    assert first_pass["new_archive_file"].startswith("detections-2033-05-")
    db.execute("INSERT INTO evidence(evidence_id,evidence_time) VALUES ('old-2',2)")

    second_pass = db.maintain_detection_history(policy, 2_000_000_100.0)

    assert "new_archive_file" not in second_pass
    db.close()


@pytest.mark.parametrize("incomplete_table", ["evidence", "alerts"])
def test_archive_schema_failure_rolls_back_new_tables(
    tmp_path: Path, incomplete_table: str
) -> None:
    """Preserve an existing archive when schema initialization fails.

    Parameters:
        tmp_path: Isolated run and archive directory.
        incomplete_table: Existing incompatible table that prevents indexing.
    """
    factory = ModuleFactory()
    db = SQLiteDB(factory.logger, str(tmp_path), 12345)
    history = DetectionHistory(db.conn, str(tmp_path))
    history.archives_dir.mkdir()
    filename = "detections-2033-05-0001.sqlite"
    with sqlite3.connect(history.archives_dir / filename) as archive:
        archive.execute(f"CREATE TABLE {incomplete_table}(saved TEXT)")
        archive.execute(f"INSERT INTO {incomplete_table} VALUES ('retained')")
    try:
        with pytest.raises(sqlite3.OperationalError, match="no such column"):
            history._open_archive_db(filename)
        with sqlite3.connect(history.archives_dir / filename) as archive:
            tables = archive.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
            assert tables == [(incomplete_table,)]
            assert archive.execute(
                f"SELECT saved FROM {incomplete_table}"
            ).fetchall() == [("retained",)]
    finally:
        db.close()


@pytest.mark.parametrize("phase", ["summary", "archive_evidence", "checkpoint"])
def test_maintenance_defers_busy_phases_and_resumes(tmp_path: Path, phase: str) -> None:
    """Recover real writer collisions at each transaction boundary.

    Parameters:
        tmp_path: Isolated database directory.
        phase: Maintenance phase in which a competing writer starts.
    """
    factory = ModuleFactory()
    db = SQLiteDB(factory.logger, str(tmp_path), 12345)
    db.execute("INSERT INTO evidence(evidence_id,evidence_time) VALUES ('retained',1)")
    policy = ConfigParser().detection_history_policy()
    competing_writer = sqlite3.connect(db._flows_db)
    method = {
        "summary": "update_hourly_summaries_batch",
        "archive_evidence": "archive_next_batch",
        "checkpoint": "_set_checkpoint",
    }[phase]
    original = getattr(DetectionHistory, method)

    def collide(history: DetectionHistory, *args: object, **kwargs: object) -> object:
        """Hold the writer lock just before the selected maintenance write.

        Parameters:
            history: Maintenance instance under test.
            args: Original operation arguments.
            kwargs: Original named arguments.

        Returns:
            Original maintenance operation result.
        """
        if phase != "checkpoint" or args[0] == "maintenance":
            competing_writer.execute("BEGIN IMMEDIATE")
        return original(history, *args, **kwargs)

    try:
        with patch.object(DetectionHistory, method, collide):
            started = time.monotonic()
            status = db.maintain_detection_history(policy, 2_000_000_000.0)
            assert time.monotonic() - started < 0.3
        assert status["deferred"] is True
        assert status["phase"] == phase
        assert status["sqlite_errorcode"] == getattr(sqlite3, "SQLITE_BUSY", None)
        assert not db.conn.in_transaction
    finally:
        competing_writer.rollback()
        competing_writer.close()
    for _ in range(20):
        status = db.maintain_detection_history(policy, 2_000_000_000.0)
        if count_active_detection_records(db.conn, "evidence") == 0:
            break
    assert not status["deferred"]
    assert count_active_detection_records(db.conn, "evidence") == 0
    with sqlite3.connect(
        next((tmp_path / "databases" / "archives").glob("*.sqlite"))
    ) as archive:
        assert archive.execute("SELECT evidence_id FROM evidence").fetchall() == [
            ("retained",)
        ]
    db.close()


@pytest.mark.parametrize("lock_kind", ["connection", "writer"])
def test_maintenance_never_queues_behind_capture_locks(
    tmp_path: Path, lock_kind: str
) -> None:
    """Skip a pass without touching SQLite while capture owns a lock.

    Parameters:
        tmp_path: Isolated database directory.
        lock_kind: Thread or process lock held by a capture writer.
    """
    factory = ModuleFactory()
    db = SQLiteDB(factory.logger, str(tmp_path), 12345)
    policy = ConfigParser().detection_history_policy()
    if lock_kind == "connection":
        lock = db.conn_lock
        lock.acquire()
    else:
        lock = open(db.lockfile_path, "w")
        import fcntl

        fcntl.flock(lock, fcntl.LOCK_EX)
    try:
        with patch.object(DetectionHistory, "run_maintenance_pass") as maintenance:
            started = time.monotonic()
            status = db.maintain_detection_history(policy)
            assert time.monotonic() - started < 0.1
            maintenance.assert_not_called()
        assert status["deferred"] is True
        assert status["phase"] == f"{lock_kind}_lock"
    finally:
        if lock_kind == "connection":
            lock.release()
        else:
            fcntl.flock(lock, fcntl.LOCK_UN)
            lock.close()
    assert not db.maintain_detection_history(policy)["deferred"]
    db.close()


@pytest.mark.parametrize(
    "code,deferred,raises",
    [
        (5, True, False),
        (517, True, False),
        (9, False, False),
        (6, False, True),
        (1, False, True),
    ],
)
def test_maintenance_interruption_classification(
    code: int, deferred: bool, raises: bool
) -> None:
    """Preserve genuine errors while recognizing extended busy codes.

    Parameters:
        code: SQLite result code.
        deferred: Expected retry classification.
        raises: Whether the error must remain visible to the operator.
    """
    _factory = ModuleFactory()
    error = sqlite3.OperationalError("controlled SQLite failure")
    error.sqlite_errorcode = code
    status = {"phase": "checkpoint"}
    if raises:
        with pytest.raises(sqlite3.OperationalError):
            DetectionHistory._handle_maintenance_sqlite_error(error, status)
        assert error.history_phase == "checkpoint"
    else:
        DetectionHistory._handle_maintenance_sqlite_error(error, status)
        assert status["deferred"] is deferred
        assert status["interrupted"] is True


@pytest.mark.parametrize("disk_pressure", [False, True])
def test_maintenance_respects_disk_pressure_and_rotates_by_size(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, disk_pressure: bool
) -> None:
    """Archive older records under size pressure while protecting the last day.

    Parameters:
        tmp_path: Isolated database directory.
        monkeypatch: Supply predictable disk availability.
        disk_pressure: Pause archival when the disk reserve is unavailable.
    """
    factory = ModuleFactory()
    db = SQLiteDB(factory.logger, str(tmp_path), 12345)
    now = 2_000_000_000.0
    db.execute(
        "INSERT INTO evidence(evidence_id,evidence_time,data) VALUES ('old',?,?)",
        (now - 2 * 86400, "x" * 2 * 1024 * 1024),
    )
    db.execute(
        "INSERT INTO evidence(evidence_id,evidence_time) VALUES ('recent',?)",
        (now,),
    )
    policy = ConfigParser().detection_history_policy(
        {"max_active_size_mb": 1, "work_budget_ms": 1000}
    )
    monkeypatch.setattr(
        "slips_files.core.database.sqlite_db.detection_history.shutil.disk_usage",
        lambda _: Mock(free=0 if disk_pressure else 10 * 1024**3),
    )
    status = db.maintain_detection_history(policy, now)
    assert status["size_pressure"] is True
    assert status["disk_pressure"] is disk_pressure
    expected_count = 2 if disk_pressure else 1
    assert count_active_detection_records(db.conn, "evidence") == expected_count
    assert db.conn.execute(
        "SELECT 1 FROM evidence WHERE evidence_id='recent'"
    ).fetchone()
    db.close()


def test_archive_size_rotation_and_cap(tmp_path: Path) -> None:
    """Split large monthly archives and expire the oldest completed segment.

    Parameters:
        tmp_path: Isolated database directory.
    """
    factory = ModuleFactory()
    db = SQLiteDB(factory.logger, str(tmp_path), 12345)
    now = 2_000_000_000.0
    for identifier in ("first", "second"):
        db.execute(
            "INSERT INTO evidence(evidence_id,evidence_time,data) VALUES (?,1,?)",
            (identifier, "x" * 2 * 1024 * 1024),
        )
    history = DetectionHistory(db.conn, str(tmp_path))
    for _ in range(20):
        if not history.archive_next_batch(
            "evidence", 100, 1, now, max_archive_file_size_mb=1
        ):
            break
    files = sorted(history.archives_dir.glob("*.sqlite"))
    assert len(files) == 2
    assert (
        history.delete_one_expired_archive(now, 30, max_total_archives_size_mb=3) == 1
    )
    assert len(list(history.archives_dir.glob("*.sqlite"))) == 1
    assert count_active_detection_records(db.conn, "evidence") == 0
    db.close()


def test_several_old_evidence_are_archived_together_with_their_flows_and_reviews(
    tmp_path: Path,
) -> None:
    """One archiving step moves several old evidence to the archive, each
    with the uids of its flows and its review, and nothing of them is left
    in flows.sqlite. Moving them one by one is too slow when a lot of
    evidence is waiting.

    Parameters:
        tmp_path: The output directory of this test.
    """
    factory = ModuleFactory()
    db = SQLiteDB(factory.logger, str(tmp_path), 12345)
    for evidence_id in ("first", "second", "third"):
        db.execute(
            "INSERT INTO evidence(evidence_id,evidence_time) VALUES (?,1)",
            (evidence_id,),
        )
        db.execute(
            "INSERT INTO evidence_flows VALUES (?,?)",
            (evidence_id, f"uid-{evidence_id}"),
        )
    db.execute(
        "INSERT INTO evidence_reviews VALUES ('second','true_positive','verified',1)"
    )
    history = DetectionHistory(db.conn, str(tmp_path))

    archived_evidence_count = history.archive_next_batch("evidence", 100, 10, 2000)

    assert archived_evidence_count == 3
    assert count_active_detection_records(db.conn, "evidence") == 0
    assert db.conn.execute("SELECT * FROM evidence_flows").fetchall() == []
    assert db.conn.execute("SELECT * FROM evidence_reviews").fetchall() == []
    with sqlite3.connect(next(history.archives_dir.glob("*.sqlite"))) as archive_db:
        assert archive_db.execute(
            "SELECT evidence_id FROM evidence ORDER BY evidence_id"
        ).fetchall() == [("first",), ("second",), ("third",)]
        assert archive_db.execute(
            "SELECT evidence_id,uid FROM evidence_flows ORDER BY evidence_id"
        ).fetchall() == [
            ("first", "uid-first"),
            ("second", "uid-second"),
            ("third", "uid-third"),
        ]
        assert archive_db.execute(
            "SELECT evidence_id,note FROM evidence_reviews"
        ).fetchall() == [("second", "verified")]
    db.close()


def test_nullable_summary_keys_are_aggregated(tmp_path: Path) -> None:
    """Combine nullable legacy rows without converting nulls to empty strings.

    Parameters:
        tmp_path: Isolated database directory.
    """
    factory = ModuleFactory()
    db = SQLiteDB(factory.logger, str(tmp_path), 12345)
    db.execute(
        "INSERT INTO evidence(evidence_id,evidence_time) VALUES ('a',3700),('b',3800)"
    )
    history = DetectionHistory(db.conn, str(tmp_path))
    for _ in range(20):
        if not history.update_hourly_summaries_batch(1):
            break
    assert db.conn.execute(
        "SELECT profile_ip,record_count FROM evidence_hourly"
    ).fetchall() == [(None, 2)]
    db.close()


def test_active_alert_protects_older_supporting_evidence(
    tmp_path: Path,
) -> None:
    """Keep older evidence queryable while a recent alert still cites it.

    Parameters:
        tmp_path: Isolated database directory.
    """
    factory = ModuleFactory()
    db = SQLiteDB(factory.logger, str(tmp_path), 12345)
    db.execute("INSERT INTO evidence(evidence_id,evidence_time) VALUES ('old',1)")
    db.execute("INSERT INTO alerts(alert_id,alert_time) VALUES ('recent',1000)")
    db.execute("INSERT INTO alert_evidence VALUES ('recent','old')")
    history = DetectionHistory(db.conn, str(tmp_path))
    assert history.archive_next_batch("evidence", 100, 10, 2000) == 0
    assert count_active_detection_records(db.conn, "evidence") == 1
    for _ in range(5):
        history.archive_next_batch("alerts", 1100, 10, 2000)
    for _ in range(5):
        history.archive_next_batch("evidence", 1100, 10, 2000)
    assert count_active_detection_records(db.conn, "evidence") == 0
    db.close()


@pytest.mark.parametrize("batch", [1, 2, 20])
def test_rotation_preserves_records_reviews_and_every_relationship(
    tmp_path: Path, batch: int
) -> None:
    """Rotate a detection graph without expiring its raw flow separately.

    Parameters:
        tmp_path: Isolated run directory.
        batch: Maximum relationships handled in a maintenance step.
    """
    factory = ModuleFactory()
    db = SQLiteDB(factory.logger, str(tmp_path), 12345)
    now = 2_000_000_000.0
    old = now - 100 * 86400
    db.execute(
        "INSERT INTO evidence(evidence_id,evidence_time) VALUES ('old',?)",
        (old,),
    )
    db.execute(
        "INSERT INTO evidence(evidence_id,evidence_time) VALUES ('recent',?)",
        (now,),
    )
    db.execute("INSERT INTO alerts(alert_id,alert_time) VALUES ('alert',?)", (old,))
    db.execute("INSERT INTO alert_evidence VALUES ('alert','old')")
    db.execute(
        "INSERT INTO evidence_reviews VALUES ('old','true_positive','verified',1)"
    )
    db.execute(
        "INSERT INTO alert_reviews VALUES ('alert','resolved','done',1,'true_positive')"
    )
    for index in range(7):
        db.execute("INSERT INTO evidence_flows VALUES ('old',?)", (f"uid-{index}",))
    db.execute(
        "INSERT INTO flows(uid,flow,event_time) VALUES ('uid-0','{}',?)",
        (old,),
    )
    history = DetectionHistory(db.conn, str(tmp_path))
    for _ in range(50):
        progress = sum(
            history.archive_next_batch(entity, now - 90 * 86400, batch, now)
            for entity in ("evidence", "alerts")
        )
        if not progress:
            break
    assert db.conn.execute("SELECT evidence_id FROM evidence").fetchall() == [
        ("recent",)
    ]
    assert db.conn.execute("SELECT * FROM evidence_flows").fetchall() == []
    assert db.conn.execute("SELECT * FROM alert_evidence").fetchall() == []
    assert db.conn.execute("SELECT * FROM history_archive_queue").fetchall() == []
    assert db.conn.execute("SELECT uid FROM flows").fetchall() == [("uid-0",)]
    assert count_active_detection_records(db.conn, "evidence") == 1
    with sqlite3.connect(next(history.archives_dir.glob("*.sqlite"))) as archive:
        assert archive.execute("SELECT evidence_id FROM evidence").fetchall() == [
            ("old",)
        ]
        assert archive.execute("SELECT COUNT(*) FROM evidence_flows").fetchone()[0] == 7
        assert archive.execute("SELECT * FROM alert_evidence").fetchall() == [
            ("alert", "old")
        ]
        assert (
            archive.execute("SELECT note FROM evidence_reviews").fetchone()[0]
            == "verified"
        )
        assert (
            archive.execute("SELECT verdict FROM alert_reviews").fetchone()[0]
            == "true_positive"
        )
    db.close()


def test_copy_failure_keeps_active_detection_and_links(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keep the source intact if the durable destination cannot be written.

    Parameters:
        tmp_path: Isolated run directory.
        monkeypatch: Inject an archive write failure.
    """
    factory = ModuleFactory()
    db = SQLiteDB(factory.logger, str(tmp_path), 12345)
    db.execute("INSERT INTO evidence(evidence_id,evidence_time) VALUES ('old',1)")
    db.execute("INSERT INTO evidence_flows VALUES ('old','flow')")
    history = DetectionHistory(db.conn, str(tmp_path))
    monkeypatch.setattr(
        history,
        "_copy_row_to_archive",
        Mock(side_effect=sqlite3.OperationalError("disk full")),
    )
    with pytest.raises(sqlite3.OperationalError, match="disk full"):
        history.archive_next_batch("evidence", 100, 10, 200)
    db.conn.rollback()
    assert db.conn.execute("SELECT evidence_id FROM evidence").fetchall() == [("old",)]
    assert db.conn.execute("SELECT * FROM evidence_flows").fetchall() == [
        ("old", "flow")
    ]
    db.close()


def test_links_added_behind_copy_cursor_are_preserved(tmp_path: Path) -> None:
    """Restart an incomplete copy when a concurrent writer changes its links.

    Parameters:
        tmp_path: Isolated run directory.
    """
    factory = ModuleFactory()
    db = SQLiteDB(factory.logger, str(tmp_path), 12345)
    db.execute("INSERT INTO evidence(evidence_id,evidence_time) VALUES ('old',1)")
    for uid in ("b", "c", "d"):
        db.execute("INSERT INTO evidence_flows VALUES ('old',?)", (uid,))
    history = DetectionHistory(db.conn, str(tmp_path))
    history.archive_next_batch("evidence", 100, 1, 200)
    db.execute("INSERT INTO evidence_flows VALUES ('old','a')")
    for _ in range(30):
        if not history.archive_next_batch("evidence", 100, 1, 200):
            break
    with sqlite3.connect(next(history.archives_dir.glob("*.sqlite"))) as archive:
        assert archive.execute(
            "SELECT uid FROM evidence_flows ORDER BY uid"
        ).fetchall() == [("a",), ("b",), ("c",), ("d",)]
    db.close()


@pytest.mark.parametrize(
    "age_days,queued,expected", [(29, False, 0), (31, False, 1), (31, True, 0)]
)
def test_archive_expiration_respects_age_and_incomplete_copies(
    tmp_path: Path,
    age_days: int,
    queued: bool,
    expected: int,
) -> None:
    """Expire complete rotated files only after the configured archive age.

    Parameters:
        tmp_path: Isolated run directory.
        age_days: Time since the archive's last write.
        queued: Whether a transfer still uses the archive.
        expected: Number of files eligible for expiration.
    """
    factory = ModuleFactory()
    db = SQLiteDB(factory.logger, str(tmp_path), 12345)
    history = DetectionHistory(db.conn, str(tmp_path))
    history.archives_dir.mkdir()
    path = history.archives_dir / "detections-2020-01.sqlite"
    path.touch()
    now = 2_000_000_000.0
    os.utime(path, (now - age_days * 86400, now - age_days * 86400))
    if queued:
        db.execute(
            "INSERT INTO history_archive_queue(entity,record_id,filename) VALUES ('evidence','old',?)",
            (path.name,),
        )
    assert history.delete_one_expired_archive(now, 30) == expected
    assert path.exists() is (expected == 0)
    db.close()


def test_hourly_summary_handles_partial_hours_and_invalidates_updates(
    tmp_path: Path,
) -> None:
    """Use exact boundary rows and rebuild summaries after evidence changes.

    Parameters:
        tmp_path: Isolated run directory.
    """
    factory = ModuleFactory()
    db = SQLiteDB(factory.logger, str(tmp_path), 12345)
    for identifier, timestamp in (
        ("first", 3500),
        ("inside", 3700),
        ("last", 7300),
    ):
        db.execute(
            "INSERT INTO evidence(evidence_id,evidence_time,profile_ip,threat_level,accumulated_ratl) "
            "VALUES (?,?,'192.0.2.1','low',0.5)",
            (identifier, timestamp),
        )
    db.execute("INSERT INTO alert_evidence VALUES ('alert','inside')")
    history = DetectionHistory(db.conn, str(tmp_path))
    for _ in range(50):
        if not history.update_hourly_summaries_batch(1):
            break
    source = build_hourly_evidence_source_sql(db.conn, 3550, 7350)
    assert source is not None
    assert db.conn.execute(
        f"SELECT SUM(weight),SUM(summarized_alerts) FROM {source}"
    ).fetchone() == (2, 1)
    db.execute("UPDATE evidence SET whitelisted=1 WHERE evidence_id='inside'")
    assert build_hourly_evidence_source_sql(db.conn, 3550, 7350) is None
    for _ in range(50):
        if not history.update_hourly_summaries_batch(1):
            break
    source = build_hourly_evidence_source_sql(db.conn, 3550, 7350)
    assert (
        db.conn.execute(
            f"SELECT SUM(weight) FROM {source} WHERE COALESCE(whitelisted,0)=0"
        ).fetchone()[0]
        == 1
    )
    assert count_active_detection_records(db.conn, "evidence") == 3
    db.close()


@pytest.mark.parametrize("score", [None, 0.0, 1.28])
def test_hourly_scores_preserve_missing_and_real_zero(
    tmp_path: Path, score: float | None
) -> None:
    """Keep null snapshots distinct from genuine zero in materialized summaries.

    Parameters:
        tmp_path: Isolated run database.
        score: Saved score, including a missing value.
    """
    factory = ModuleFactory()
    db = SQLiteDB(factory.logger, str(tmp_path), 12345)
    for index in range(2):
        db.execute(
            "INSERT INTO evidence(evidence_id,evidence_time,profile_ip,evidence_type,source_module,threat_level,accumulated_threat_level,accumulated_ratl) VALUES (?,3700,'1.2.3.4','ARP_SCAN','arp','low',?,?)",
            (str(index), score, score),
        )
    history = DetectionHistory(db.conn, str(tmp_path))
    for _ in range(20):
        if not history.update_hourly_summaries_batch(10):
            break
    assert db.conn.execute(
        "SELECT max_atl,max_ratl FROM evidence_hourly"
    ).fetchone() == (score, score)
    assert build_hourly_evidence_source_sql(db.conn, 3600, 7200) is not None
    db.close()


def test_legacy_zero_summaries_are_rebuilt_from_nullable_snapshots(
    tmp_path: Path,
) -> None:
    """Invalidate old fabricated zeros once, then rebuild under the work budget.

    Parameters:
        tmp_path: Isolated older database.
    """
    factory = ModuleFactory()
    from slips_files.core.database.sqlite_db.detection_history import (
        NULLABLE_SCORE_SUMMARIES_MIGRATION_KEY,
        initialize_detection_history,
    )

    db = SQLiteDB(factory.logger, str(tmp_path), 12345)
    for index in range(2):
        db.execute(
            "INSERT INTO evidence(evidence_id,evidence_time,profile_ip,evidence_type,source_module,threat_level) VALUES (?,3700,'1.2.3.4','ARP_SCAN','arp','low')",
            (str(index),),
        )
    history = DetectionHistory(db.conn, str(tmp_path))
    for _ in range(20):
        if not history.update_hourly_summaries_batch(10):
            break
    db.execute("UPDATE evidence_hourly SET max_atl=0,max_ratl=0")
    db.execute(
        "DELETE FROM history_state WHERE key=?",
        (NULLABLE_SCORE_SUMMARIES_MIGRATION_KEY,),
    )
    assert build_hourly_evidence_source_sql(db.conn, 3600, 7200) is None
    initialize_detection_history(db.conn)
    assert build_hourly_evidence_source_sql(db.conn, 3600, 7200) is None
    for _ in range(20):
        if not history.update_hourly_summaries_batch(10):
            break
    assert db.conn.execute(
        "SELECT max_atl,max_ratl FROM evidence_hourly"
    ).fetchone() == (None, None)
    assert build_hourly_evidence_source_sql(db.conn, 3600, 7200) is not None
    db.close()


def peer_report_json(*evidence_types: str) -> str:
    """Build a stored evidence data column holding one peer report.

    Parameters:
        evidence_types: Detection types listed in the report's provenance.

    Returns:
        JSON text as older Slips versions stored it.
    """
    return json.dumps(
        {
            "peer_report": {
                "provenance": [
                    {"evidence_type": evidence_type} for evidence_type in evidence_types
                ]
            }
        }
    )


@pytest.mark.parametrize(
    "evidence_json, expected_type",
    [
        (peer_report_json("ARP_SCAN", "HORIZONTAL_PORT_SCAN"), "ARP_SCAN"),
        (peer_report_json(), None),
        (json.dumps({"peer_report": {}}), None),
        (json.dumps(["not", "a", "dict"]), None),
        ("{broken json", None),
        (None, None),
    ],
)
def test_find_peer_report_type(
    evidence_json: str | None, expected_type: str | None
) -> None:
    """Return the first reported type, or None when the row keeps its type.

    Parameters:
        evidence_json: Stored evidence data column.
        expected_type: Type the migration should store, if any.
    """
    assert _find_peer_report_type(evidence_json) == expected_type


def test_migrate_peer_report_types_rewrites_old_reports_once(
    tmp_path: Path,
) -> None:
    """Rewrite old peer reports in batches, leave others alone, run once.

    Parameters:
        tmp_path: Isolated database directory.
    """
    factory = ModuleFactory()
    db = SQLiteDB(factory.logger, str(tmp_path), 12345)
    # SQLiteDB already ran the migration on the empty db, so forget it
    db.execute(
        "DELETE FROM history_state WHERE key=?",
        (PEER_REPORT_MIGRATION_DONE_KEY,),
    )
    insert = (
        "INSERT INTO evidence(evidence_id,evidence_time,evidence_type,"
        "source_module,data) VALUES (?,?,?,?,?)"
    )
    db.execute(insert, ("good", 10, "P2P_REPORT", "old", peer_report_json("ARP_SCAN")))
    db.execute(insert, ("broken", 10, "P2P_REPORT", "old", "{broken json"))
    db.execute(insert, ("empty", 10, "P2P_REPORT", "old", peer_report_json()))
    db.execute(
        insert, ("local", 10, "ARP_SCAN", "arp", peer_report_json("VERTICAL_PORT_SCAN"))
    )
    # more rows than one batch, so the loop must run several times
    bulk_count = PEER_REPORT_MIGRATION_BATCH_SIZE * 2 + 1
    for index in range(bulk_count):
        db.execute(
            insert,
            (
                f"bulk{index:04d}",
                10,
                "P2P_REPORT",
                "old",
                peer_report_json("VERTICAL_PORT_SCAN"),
            ),
        )
    db.conn.commit()

    assert migrate_peer_report_types(db.conn) == bulk_count + 1
    db.conn.commit()

    rows = dict(
        (evidence_id, (evidence_type, source_module))
        for evidence_id, evidence_type, source_module in db.conn.execute(
            "SELECT evidence_id,evidence_type,source_module FROM evidence"
        )
    )
    assert rows["good"] == ("ARP_SCAN", Modules.P2P_TRUST.value)
    assert rows["broken"] == ("P2P_REPORT", "old")
    assert rows["empty"] == ("P2P_REPORT", "old")
    assert rows["local"] == ("ARP_SCAN", "arp")
    assert all(
        rows[f"bulk{index:04d}"] == ("VERTICAL_PORT_SCAN", Modules.P2P_TRUST.value)
        for index in range(bulk_count)
    )
    # the data column is never touched
    assert db.conn.execute(
        "SELECT data FROM evidence WHERE evidence_id='good'"
    ).fetchone() == (peer_report_json("ARP_SCAN"),)
    # the temp to-do table is dropped
    assert not db.conn.execute(
        "SELECT 1 FROM sqlite_temp_master WHERE name='peer_type_upgrade'"
    ).fetchone()

    # a second run does nothing, even for rows that look old again
    db.execute(
        "UPDATE evidence SET evidence_type='P2P_REPORT' WHERE evidence_id='good'"
    )
    assert migrate_peer_report_types(db.conn) == 0
    db.close()


def test_migrate_peer_report_types_retries_after_failure(
    tmp_path: Path,
) -> None:
    """Skip the done marker when a batch fails, and let a retry succeed.

    Parameters:
        tmp_path: Isolated database directory.
    """
    factory = ModuleFactory()
    db = SQLiteDB(factory.logger, str(tmp_path), 12345)
    db.execute(
        "DELETE FROM history_state WHERE key=?",
        (PEER_REPORT_MIGRATION_DONE_KEY,),
    )
    db.execute(
        "INSERT INTO evidence(evidence_id,evidence_time,evidence_type,data) "
        "VALUES ('good',10,'P2P_REPORT',?)",
        (peer_report_json("ARP_SCAN"),),
    )
    db.conn.commit()
    with patch(
        "slips_files.core.database.sqlite_db.detection_history."
        "_migrate_peer_reports_batch",
        side_effect=sqlite3.OperationalError("disk full"),
    ):
        with pytest.raises(sqlite3.OperationalError, match="disk full"):
            migrate_peer_report_types(db.conn)
    # the caller rolls back on failure, which also undoes the DROP of the
    # to-do table, so the table may still exist here
    db.conn.rollback()
    assert not db.conn.execute(
        "SELECT 1 FROM history_state WHERE key=?",
        (PEER_REPORT_MIGRATION_DONE_KEY,),
    ).fetchone()
    # a retry on the same connection must still work
    assert migrate_peer_report_types(db.conn) == 1
    db.conn.commit()
    assert db.conn.execute(
        "SELECT evidence_type FROM evidence WHERE evidence_id='good'"
    ).fetchone() == ("ARP_SCAN",)
    db.close()
