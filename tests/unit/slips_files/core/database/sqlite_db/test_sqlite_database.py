# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import json
import sqlite3
from datetime import datetime
from pathlib import Path
from threading import RLock
from types import SimpleNamespace
import os
from unittest.mock import MagicMock
from unittest.mock import patch

import pytest

from slips_files.core.database.sqlite_db.database import SQLiteDB
from tests.module_factory import ModuleFactory
from slips_files.core.flows.zeek import (
    Conn,
    HTTP,
    Weird,
)


@pytest.fixture
def db(tmp_path):
    logger = MagicMock()
    return SQLiteDB(logger, str(tmp_path), 12345)


@pytest.mark.parametrize(
    "stored_flow", ["matching", "wrong-mac", "older", "missing", "malformed"]
)
def test_evidence_near_a_network_change_is_matched_by_its_first_flow(
    tmp_path: Path, stored_flow: str
) -> None:
    """
    The new network is used only if the first flow of the evidence has its
    IPs and MACs. any other flow keeps the network of the evidence time.
    """
    factory = ModuleFactory()
    database = SQLiteDB(factory.logger, str(tmp_path), 12345)
    home = {
        "changed_at": 1793385000,
        "local_network": "192.168.1.0/24",
        "gateway_mac": "d8:58:d7:1:ff:e1",
    }
    hotspot = {
        "changed_at": 1793385863.053489,
        "local_network": "172.20.10.0/28",
        "host_ip": "172.20.10.2",
        "mac": "12:5b:07:66:c0:22",
        "gateway_ip": "172.20.10.1",
        "gateway_mac": "ce:3f:36:4b:ad:64",
    }
    network_state = dict(
        home, changed_at=1793385953.500989, history=[home, hotspot]
    )
    evidence_ts = 1793385861.47659
    flow = {
        "starttime": (
            evidence_ts if stored_flow != "older" else evidence_ts - 60
        ),
        "saddr": "172.20.10.1",
        "daddr": "172.20.10.2",
        "smac": "ce:3f:36:4b:ad:64" if stored_flow != "wrong-mac" else "",
        "dmac": "12:5b:07:66:c0:22" if stored_flow != "wrong-mac" else "",
    }
    if stored_flow != "missing":
        flow_json = json.dumps(flow) if stored_flow != "malformed" else "{"
        database.execute(
            "INSERT INTO flows(uid,flow) VALUES (?,?)",
            ("roaming", flow_json),
        )
    with patch.object(
        database, "get_flow", wraps=database.get_flow
    ) as get_flow:
        used_network = database.get_network_state_at_evidence_time(
            network_state, evidence_ts, ["roaming", "unread"]
        )
        assert used_network is (
            hotspot if stored_flow == "matching" else home
        )
        get_flow.assert_called_once_with("roaming")
    database.close()


@pytest.mark.parametrize(
    "evidence_ts, uids", [(1793385900, ["unread"]), (1793385861.47659, [])]
)
def test_no_flow_is_read_for_evidence_far_from_a_change_or_without_uids(
    tmp_path: Path,
    evidence_ts: float,
    uids: list[str],
) -> None:
    """The flows db is only read when the network changed near the evidence."""
    factory = ModuleFactory()
    database = SQLiteDB(factory.logger, str(tmp_path), 12345)
    network_state = {
        "changed_at": 1793385863.053489,
        "local_network": "172.20.10.0/28",
    }
    with patch.object(database, "get_flow") as get_flow:
        used_network = database.get_network_state_at_evidence_time(
            network_state, evidence_ts, uids
        )
        is_after_change = evidence_ts > network_state["changed_at"]
        assert used_network is (network_state if is_after_change else None)
        get_flow.assert_not_called()
    database.close()


@pytest.mark.parametrize("table", ["flows", "altflows"])
def test_profile_timewindow_lookup_avoids_retained_flow_scan(
    tmp_path: Path, table: str
) -> None:
    """Keep detector lookups indexed when unrelated traffic has accumulated.

    Parameters:
        tmp_path: Isolated run database.
        table: Connection or protocol flow table.
    """
    factory = ModuleFactory()
    database = SQLiteDB(factory.logger, str(tmp_path), 12345)
    database.execute(
        f"INSERT INTO {table}(uid,flow,profileid,twid) VALUES "
        "('match','{\"daddr\":\"198.51.100.1\"}','profile_192.0.2.1','timewindow1'),"
        "('other-host','{}','profile_192.0.2.2','timewindow1'),"
        "('other-window','{}','profile_192.0.2.1','timewindow2')"
    )
    rows = database.conn.execute(
        f"SELECT uid FROM {table} WHERE profileid=? AND twid=?",
        ("profile_192.0.2.1", "timewindow1"),
    ).fetchall()
    plan = database.conn.execute(
        f"EXPLAIN QUERY PLAN SELECT * FROM {table} WHERE profileid=? AND twid=?",
        ("profile_192.0.2.1", "timewindow1"),
    ).fetchall()
    assert rows == [("match",)]
    assert any(
        f"SEARCH {table} USING INDEX {table}_profile_tw_idx" in row[3]
        for row in plan
    )
    assert not any(f"SCAN {table}" in row[3] for row in plan)
    database.execute(f"DROP INDEX {table}_profile_tw_idx")
    database.close()
    database = SQLiteDB(factory.logger, str(tmp_path), 12345)
    assert database.conn.execute(
        "SELECT 1 FROM sqlite_master WHERE name=?", (f"{table}_profile_tw_idx",)
    ).fetchone()
    database.close()


@pytest.mark.parametrize("new_evidence", [False, True])
def test_legacy_priority_migration_resumes_large_link_sets(
    tmp_path: Path, new_evidence: bool
) -> None:
    """Checkpoint a heavily referenced UID without exposing an unknown priority.

    Parameters:
        tmp_path: Isolated run database.
        new_evidence: Add a newer canonical decision while migration is pending.
    """
    factory = ModuleFactory()
    database = SQLiteDB(factory.logger, str(tmp_path), 12345)
    for index in range(9):
        database.execute(
            "INSERT INTO evidence(evidence_id,evidence_time) VALUES (?,?)",
            (str(index), index + 10),
        )
        database.execute(
            "INSERT INTO evidence_flows VALUES (?,'shared')", (str(index),)
        )
    database.execute(
        "INSERT INTO flows(uid,flow,event_time) VALUES ('shared','{}',1)"
    )
    database.execute("UPDATE flows SET retention_priority=NULL")
    database.conn.execute("BEGIN IMMEDIATE")
    database._backfill_retention_times(database.conn.cursor(), "flows", 3)
    database.conn.commit()
    assert database.conn.execute(
        "SELECT retention_priority FROM flows"
    ).fetchone() == (None,)
    assert database.conn.execute(
        "SELECT link_rowid FROM flow_retention_jobs"
    ).fetchone() == (3,)
    database.close()
    database = SQLiteDB(factory.logger, str(tmp_path), 12345)
    if new_evidence:
        database.execute(
            "INSERT INTO evidence(evidence_id,evidence_time) VALUES ('new',1000)"
        )
        database.execute("INSERT INTO evidence_flows VALUES ('new','shared')")
    for _ in range(10):
        database.conn.execute("BEGIN IMMEDIATE")
        database._backfill_retention_times(database.conn.cursor(), "flows", 3)
        database.conn.commit()
    assert database.conn.execute(
        "SELECT retention_class,retention_priority FROM flows"
    ).fetchone() == (1, 1000 if new_evidence else 18)
    assert (
        database.conn.execute("SELECT * FROM flow_retention_jobs").fetchall()
        == []
    )
    database.close()


def test_completed_migration_batches_survive_later_interruption(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Preserve committed classification progress if a later prune times out.

    Parameters:
        tmp_path: Isolated run database.
        monkeypatch: Interrupt pruning after the migration commits.
    """
    factory = ModuleFactory()
    database = SQLiteDB(factory.logger, str(tmp_path), 12345)
    database.execute(
        "INSERT INTO flows(uid,flow,event_time) VALUES ('old','{}',1)"
    )
    database.execute("UPDATE flows SET retention_priority=NULL")
    monkeypatch.setattr(
        database,
        "_prune_flow_table",
        MagicMock(side_effect=sqlite3.OperationalError("interrupted")),
    )
    assert database.maintain_flow_retention(100, 0) == []
    assert database.conn.execute(
        "SELECT retention_priority FROM flows"
    ).fetchone() == (1,)
    assert database.conn.execute(
        "SELECT backfill_rowid FROM flow_retention_state WHERE table_name='flows'"
    ).fetchone() == (-1,)
    database.close()


def test_sqlite_lockfile_is_world_writable(tmp_path):
    """The lock file must be openable by both root and non-root Slips
    processes/modules regardless of which one created it, so it's created
    world read/write (it's only ever used as an flock() mutex, never holds
    sensitive data).
    """
    logger = MagicMock()
    locks_dir = tmp_path / "locks"
    locks_dir.mkdir()

    with patch(
        "slips_files.common.sqlite_flock.SLIPS_LOCKS_DIR", str(locks_dir)
    ):
        db = SQLiteDB(logger, str(tmp_path), 12345)

    assert locks_dir.exists()
    assert db.lockfile_path.endswith("sqlite_db.lock")
    assert oct(os.stat(db.lockfile_path).st_mode & 0o777) == "0o666"


def test_review_schema_migrates_existing_alert_reviews(tmp_path):
    """Opening an existing run adds the alert verdict before Slips starts."""
    _module_factory = ModuleFactory()
    database = SQLiteDB(MagicMock(), str(tmp_path), 12345)
    path = database.get_db_path()
    assert "verdict" in database.get_columns("alert_reviews")
    database.close()

    with sqlite3.connect(path) as connection:
        connection.execute("DROP TABLE alert_reviews")
        connection.execute(
            "CREATE TABLE alert_reviews (alert_id TEXT PRIMARY KEY, "
            "status TEXT NOT NULL, note TEXT NOT NULL, updated_at REAL NOT NULL)"
        )
        connection.execute(
            "INSERT INTO alert_reviews VALUES ('old-alert', 'resolved', 'checked', 1)"
        )

    migrated = SQLiteDB(MagicMock(), str(tmp_path), 12345)
    assert "verdict" in migrated.get_columns("alert_reviews")
    assert migrated.conn.execute(
        "SELECT status, note, verdict FROM alert_reviews "
        "WHERE alert_id = 'old-alert'"
    ).fetchone() == ("resolved", "checked", "")
    migrated.close()


@pytest.mark.parametrize("parameterized", [False, True])
def test_locked_snapshot_retries_with_a_fresh_transaction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    parameterized: bool,
) -> None:
    """Recover writes after another connection invalidates a WAL snapshot.

    Parameters:
        tmp_path: Isolated database directory.
        monkeypatch: Replace retry delays with a recording mock.
        parameterized: Use query parameters instead of a literal value.
    """
    module_factory = ModuleFactory()
    database = SQLiteDB(module_factory.logger, str(tmp_path), 12345)
    sleep = MagicMock()
    monkeypatch.setattr("slips_files.common.abstracts.isqlite.sleep", sleep)
    try:
        database.execute("CREATE TABLE retry_test(value TEXT)")
        database.conn.execute("BEGIN")
        database.conn.execute("SELECT * FROM retry_test").fetchall()
        with sqlite3.connect(database.get_db_path()) as writer:
            writer.execute("INSERT INTO retry_test VALUES ('other writer')")

        cursor = database.execute(
            (
                "INSERT INTO retry_test VALUES (?)"
                if parameterized
                else "INSERT INTO retry_test VALUES ('retried')"
            ),
            ("retried",) if parameterized else None,
        )

        assert cursor is not None
        assert not database.conn.in_transaction
        assert database.conn.execute(
            "SELECT value FROM retry_test ORDER BY rowid"
        ).fetchall() == [
            ("other writer",),
            ("retried",),
        ]
        sleep.assert_called_once_with(5)
    finally:
        database.close()


@pytest.mark.parametrize("table", ["flows", "altflows"])
def test_get_flows_after_rowid_reads_bounded_batches_in_order(
    db, table: str
) -> None:
    """Follow a flow table in small steps without rereading old rows.

    Parameters:
        db: SQLite database of an isolated run.
        table: Flow table being followed.
    """
    _module_factory = ModuleFactory()
    stored_flows = [
        json.dumps({"uid": "first"}),
        "not json",
        json.dumps(["not", "a", "flow"]),
        json.dumps({"uid": "last"}),
    ]
    for position, serialized_flow in enumerate(stored_flows):
        db.execute(
            f"INSERT INTO {table} (uid, flow, profileid, twid) "
            "VALUES (?, ?, 'profile-a', 'tw-1')",
            (f"uid-{position}", serialized_flow),
        )

    first_batch = db.get_flows_after_rowid(table, 0, 3)
    last_rowid_of_first_batch, _ = first_batch[-1]
    second_batch = db.get_flows_after_rowid(
        table, last_rowid_of_first_batch, 3
    )

    assert [flow for _, flow in first_batch] == [{"uid": "first"}, {}, {}]
    assert [flow for _, flow in second_batch] == [{"uid": "last"}]
    assert db.get_flows_after_rowid(table, second_batch[-1][0], 3) == []


def test_get_flows_after_rowid_rejects_unknown_tables(db) -> None:
    """Refuse table names that aren't one of the flow tables."""
    _module_factory = ModuleFactory()
    with pytest.raises(ValueError):
        db.get_flows_after_rowid("flows; DROP TABLE flows", 0, 1)


def test_get_flow_uses_parameterized_query(db):
    flow = Conn(
        starttime="1.0",
        uid='uid" OR 1=1 --',
        saddr="192.168.1.10",
        daddr="8.8.8.8",
        dur=1,
        proto="tcp",
        appproto="http",
        sport="12345",
        dport="80",
        spkts=1,
        dpkts=1,
        sbytes=10,
        dbytes=10,
        state="EST",
        history="ShADadf",
        interface="eth0",
    )

    db.add_flow(flow, "profile-a", "tw-1")

    result = db.get_flow(flow.uid)

    assert json.loads(result[flow.uid])["uid"] == flow.uid


def test_flow_retention_preserves_evidence_and_expires_old_raw_rows(
    db,
) -> None:
    """Keep linked flows longer while retaining all detection records."""
    _module_factory = ModuleFactory()
    timestamps = {
        "recent": 150000.0,
        "ordinary": 50000.0,
        "linked": 50000.0,
        "excluded": 50000.0,
        "ancient-linked": 500.0,
    }
    for uid, timestamp in timestamps.items():
        flow = Conn(
            starttime=str(timestamp),
            uid=uid,
            saddr="192.0.2.10",
            daddr="198.51.100.10",
            dur=1,
            proto="tcp",
            appproto="http",
            sport="50000",
            dport="80",
            spkts=1,
            dpkts=1,
            sbytes=10,
            dbytes=10,
            state="EST",
            history="ShADadf",
            interface="eth0",
        )
        db.add_flow(flow, "profile-a", "tw-1")
    for evidence_id, uid, whitelisted in (
        ("e-linked", "linked", 0),
        ("e-excluded", "excluded", 1),
        ("e-ancient", "ancient-linked", 0),
    ):
        db.execute(
            "INSERT INTO evidence (evidence_id, whitelisted) VALUES (?, ?)",
            (evidence_id, whitelisted),
        )
        db.execute(
            "INSERT INTO evidence_flows (evidence_id, uid) VALUES (?, ?)",
            (evidence_id, uid),
        )

    deleted = db.maintain_flow_retention(
        ordinary_cutoff=100000.0,
        linked_cutoff=1000.0,
        batch_size=10,
    )

    assert set(deleted) == {"ordinary", "excluded", "ancient-linked"}
    assert set(row[0] for row in db.select("flows", columns="uid")) == {
        "recent",
        "linked",
    }
    assert (
        db.select(
            "flows",
            columns="retention_class",
            condition="uid = ?",
            params=("linked",),
            limit=1,
        )[0]
        == 1
    )
    assert db.get_count("evidence") == 3
    assert db.get_count("evidence_flows") == 3


def test_flow_retention_applies_to_protocol_flows(db) -> None:
    """Keep protocol details for evidence while expiring ordinary records."""
    _module_factory = ModuleFactory()
    for uid in ("linked-http", "ordinary-http"):
        db.add_altflow(
            HTTP(
                starttime="50000",
                uid=uid,
                saddr="192.0.2.10",
                daddr="198.51.100.10",
                method="GET",
                host="example.test",
                uri="/",
                version=1,
                user_agent="pytest",
                request_body_len=0,
                response_body_len=0,
                status_code="200",
                status_msg="OK",
                resp_mime_types="text/html",
                resp_fuids="",
                interface="eth0",
            ),
            "profile-a",
            "tw-1",
        )
    db.execute(
        "INSERT INTO evidence (evidence_id, whitelisted) VALUES (?, 0)",
        ("e-http",),
    )
    db.execute(
        "INSERT INTO evidence_flows (evidence_id, uid) VALUES (?, ?)",
        ("e-http", "linked-http"),
    )

    assert db.maintain_flow_retention(100000.0, 1000.0) == []
    assert set(row[0] for row in db.select("altflows", columns="uid")) == {
        "linked-http"
    }


def test_size_retention_prunes_oldest_row_across_flow_tables(db) -> None:
    """Choose the oldest flow across both tables before pruning newer data."""
    _module_factory = ModuleFactory()
    for uid, starttime in (("old-connection", "100"),):
        db.add_flow(
            Conn(
                starttime=starttime,
                uid=uid,
                saddr="192.0.2.10",
                daddr="198.51.100.10",
                dur=1,
                proto="tcp",
                appproto="http",
                sport="50000",
                dport="80",
                spkts=1,
                dpkts=1,
                sbytes=10,
                dbytes=10,
                state="EST",
                history="ShADadf",
                interface="eth0",
            ),
            "profile-a",
            "tw-1",
        )
    db.add_altflow(
        HTTP(
            starttime="200",
            uid="newer-http",
            saddr="192.0.2.10",
            daddr="198.51.100.10",
            method="GET",
            host="example.test",
            uri="/",
            version=1,
            user_agent="pytest",
            request_body_len=0,
            response_body_len=0,
            status_code="200",
            status_msg="OK",
            resp_mime_types="text/html",
            resp_fuids="",
            interface="eth0",
        ),
        "profile-a",
        "tw-1",
    )

    deleted = db._prune_for_size(
        db.conn.cursor(), 1, linked_only=False, linked_size_cutoff=1000.0
    )

    assert deleted == {"flows": ["old-connection"], "altflows": []}
    assert db.get_count("flows") == 0
    assert db.get_count("altflows") == 1


def test_size_retention_protects_recent_evidence_flows(db) -> None:
    """Keep flows cited by new evidence even when the flow itself is old."""
    _module_factory = ModuleFactory()
    for uid, event_time, evidence_time in (
        ("old-linked", 50, 50),
        ("recent-linked", 150, 150),
        ("old-flow-new-evidence", 50, 150),
    ):
        db.execute(
            "INSERT INTO flows (uid, flow, event_time) VALUES (?, ?, ?)",
            (uid, "{}", event_time),
        )
        db.execute(
            "INSERT INTO evidence (evidence_id, evidence_time, whitelisted) "
            "VALUES (?, ?, 0)",
            (uid, evidence_time),
        )
        db.execute(
            "INSERT INTO evidence_flows (evidence_id, uid) VALUES (?, ?)",
            (uid, uid),
        )

    deleted = db.maintain_flow_retention(
        ordinary_cutoff=100,
        linked_cutoff=0,
        batch_size=10,
        max_size_bytes=1,
    )

    assert deleted == ["old-linked"]
    assert db.get_flow("recent-linked")["recent-linked"] == "{}"
    assert (
        db.get_flow("old-flow-new-evidence")["old-flow-new-evidence"] == "{}"
    )
    assert db.maintain_flow_retention(100, 0, max_size_bytes=1) == []
    assert db.get_count("flows") == 2


@pytest.mark.parametrize(
    "max_size_bytes,linked_cutoff,batch_size", [(1, 0, 1), (0, 100, 10)]
)
def test_retention_prioritizes_latest_evidence_for_shared_flow(
    db, max_size_bytes: int, linked_cutoff: int, batch_size: int
) -> None:
    """Keep a flow with newer evidence before a newer flow with old evidence.

    Parameters:
        db: Isolated SQLite database fixture.
        max_size_bytes: Size target for this retention pass.
        linked_cutoff: Age cutoff for linked records.
        batch_size: Maximum number of linked records to prune in a pass.
    """
    _module_factory = ModuleFactory()
    for uid, flow_time in (("old-flow", 10), ("newer-flow", 40)):
        db.execute(
            "INSERT INTO flows (uid, flow, event_time) VALUES (?, ?, ?)",
            (uid, "{}", flow_time),
        )
    for evidence_id, uid, evidence_time in (
        ("old-evidence", "old-flow", 30),
        ("latest-evidence", "old-flow", 150),
        ("other-evidence", "newer-flow", 80),
    ):
        db.execute(
            "INSERT INTO evidence (evidence_id, evidence_time, whitelisted) "
            "VALUES (?, ?, 0)",
            (evidence_id, evidence_time),
        )
        db.execute(
            "INSERT INTO evidence_flows (evidence_id, uid) VALUES (?, ?)",
            (evidence_id, uid),
        )

    deleted = db.maintain_flow_retention(
        ordinary_cutoff=1000,
        linked_cutoff=linked_cutoff,
        batch_size=batch_size,
        max_size_bytes=max_size_bytes,
    )

    assert deleted == ["newer-flow"]
    assert db.get_flow("old-flow")["old-flow"] == "{}"


def test_size_pressure_keeps_recent_unlinked_flows(db) -> None:
    """Do not delete a fresh flow before its detector can link evidence.

    Parameters:
        db: Isolated SQLite database fixture.
    """
    _module_factory = ModuleFactory()
    db.execute(
        "INSERT INTO flows (uid, flow, event_time) VALUES (?, ?, ?)",
        ("recent-connection", "{}", 150),
    )
    db.execute(
        "INSERT INTO flows (uid, flow, event_time) VALUES (?, ?, ?)",
        ("old-connection", "{}", 110),
    )

    assert db.maintain_flow_retention(
        ordinary_cutoff=100,
        linked_cutoff=0,
        batch_size=10,
        max_size_bytes=1,
        unlinked_size_cutoff=120,
    ) == ["old-connection"]
    assert db.get_flow("recent-connection")["recent-connection"] == "{}"


def test_retention_backfills_legacy_flow_timestamps(db) -> None:
    """Bound migration work and retain evidence links from older runs."""
    _module_factory = ModuleFactory()
    flow = Conn(
        starttime="50000",
        uid="legacy-linked",
        saddr="192.0.2.10",
        daddr="198.51.100.10",
        dur=1,
        proto="tcp",
        appproto="http",
        sport="50000",
        dport="80",
        spkts=1,
        dpkts=1,
        sbytes=10,
        dbytes=10,
        state="EST",
        history="ShADadf",
        interface="eth0",
    )
    db.add_flow(flow, "profile-a", "tw-1")
    db.execute("UPDATE flows SET event_time = NULL WHERE uid = ?", (flow.uid,))
    db.execute(
        "INSERT INTO evidence (evidence_id, whitelisted) VALUES (?, 0)",
        ("e-legacy",),
    )
    db.execute(
        "INSERT INTO evidence_flows (evidence_id, uid) VALUES (?, ?)",
        ("e-legacy", flow.uid),
    )

    assert db.maintain_flow_retention(100000.0, 1000.0) == []
    row = db.select(
        "flows",
        columns="event_time, retention_class",
        condition="uid = ?",
        params=(flow.uid,),
        limit=1,
    )
    assert row == (50000.0, 1)


def test_retention_removes_only_deleted_uids_from_web_index(db) -> None:
    """Keep historical host traffic totals aligned with retained raw flows."""
    _module_factory = ModuleFactory()
    history_path = os.path.join(
        db.output_dir, "web_interface", "history.sqlite"
    )
    os.makedirs(os.path.dirname(history_path))
    with sqlite3.connect(history_path) as history:
        history.execute("CREATE TABLE flow_index (uid TEXT PRIMARY KEY)")
        history.executemany(
            "INSERT INTO flow_index(uid) VALUES (?)",
            [("expired",), ("kept",)],
        )

    assert db.remove_flow_index_uids(["expired"]) == 1
    with sqlite3.connect(history_path) as history:
        assert history.execute("SELECT uid FROM flow_index").fetchall() == [
            ("kept",)
        ]


def test_flows_db_of_an_old_run_gets_the_retention_columns_when_opened(
    tmp_path: Path,
) -> None:
    """
    A flows db saved before flow retention existed is upgraded when slips
    opens it, and the flows it already had are still there.
    """
    _module_factory = ModuleFactory()
    database_dir = tmp_path / "databases"
    database_dir.mkdir()
    with sqlite3.connect(database_dir / "flows.sqlite") as old_db:
        old_db.execute(
            "CREATE TABLE flows (uid TEXT PRIMARY KEY, flow TEXT, label TEXT, "
            "profileid TEXT, twid TEXT, aid TEXT)"
        )
        old_db.execute(
            "CREATE TABLE altflows (uid TEXT PRIMARY KEY, flow TEXT, "
            "label TEXT, profileid TEXT, twid TEXT, flow_type TEXT)"
        )
        old_db.execute(
            "CREATE TABLE alerts (alert_id TEXT PRIMARY KEY, "
            "alert_time REAL, ip_alerted TEXT)"
        )
        old_db.execute("INSERT INTO flows(uid, flow) VALUES ('old-flow', '{}')")

    upgraded_db = SQLiteDB(MagicMock(), str(tmp_path), 12345)

    for table in ("flows", "altflows"):
        assert {"event_time", "retention_class"}.issubset(
            upgraded_db.get_columns(table)
        )
    assert upgraded_db.get_flow("old-flow") == {"old-flow": "{}"}
    upgraded_db.close()


def test_new_run_enables_incremental_vacuum(db) -> None:
    """Return freed pages gradually without blocking active profiling."""
    _module_factory = ModuleFactory()
    assert db.conn.execute("PRAGMA auto_vacuum").fetchone()[0] == 2


def test_set_flow_label_and_altflow_lookup_handle_quoted_values(db):
    uid = 'uid" OR 1=1 --'
    altflow = HTTP(
        starttime="1.0",
        uid=uid,
        saddr="192.168.1.10",
        daddr="8.8.8.8",
        method="GET",
        host='example"host.test',
        uri="/index.html",
        version=1,
        user_agent="pytest",
        request_body_len=0,
        response_body_len=0,
        status_code="200",
        status_msg="OK",
        resp_mime_types="text/html",
        resp_fuids="",
        interface="eth0",
    )

    db.add_altflow(altflow, "profile-a", "tw-1")
    db.set_flow_label([uid], 'malicious"label')

    fetched_altflow = db.get_altflow_from_uid(uid)
    stored_label = db.select(
        "altflows",
        columns="label",
        condition="uid = ?",
        params=(uid,),
        limit=1,
    )

    assert fetched_altflow["uid"] == uid
    assert stored_label[0] == 'malicious"label'


def test_get_flows_count_handles_quoted_filters(db):
    first_flow = Conn(
        starttime="1.0",
        uid="flow-1",
        saddr="192.168.1.10",
        daddr="8.8.8.8",
        dur=1,
        proto="tcp",
        appproto="http",
        sport="12345",
        dport="80",
        spkts=1,
        dpkts=1,
        sbytes=10,
        dbytes=10,
        state="EST",
        history="ShADadf",
        interface="eth0",
    )
    second_flow = Conn(
        starttime="2.0",
        uid="flow-2",
        saddr="192.168.1.11",
        daddr="1.1.1.1",
        dur=1,
        proto="tcp",
        appproto="http",
        sport="12346",
        dport="443",
        spkts=1,
        dpkts=1,
        sbytes=10,
        dbytes=10,
        state="EST",
        history="ShADadf",
        interface="eth0",
    )

    db.add_flow(first_flow, 'profile"quoted', 'tw"quoted')
    db.add_flow(second_flow, 'profile"quoted', "tw-other")

    assert db.get_flows_count(profileid='profile"quoted') == 2
    assert (
        db.get_flows_count(profileid='profile"quoted', twid='tw"quoted') == 1
    )


def test_get_columns_rejects_unknown_tables(db):
    with pytest.raises(ValueError, match="Invalid SQLiteDB table name"):
        db.get_columns("flows; DROP TABLE flows;")


def test_detection_transaction_rolls_back_the_whole_group(db) -> None:
    _module_factory = ModuleFactory()
    db.execute("CREATE TABLE transaction_test (value TEXT)")

    with pytest.raises(sqlite3.Error):
        db._execute_detection_transaction(
            [
                ("INSERT INTO transaction_test VALUES (?)", ("kept-out",)),
                ("INSERT INTO missing_table VALUES (?)", ("failure",)),
            ]
        )

    assert db.select("transaction_test") == []


def test_evidence_and_alert_relationships_are_persisted(db) -> None:
    _module_factory = ModuleFactory()
    profile = SimpleNamespace(ip="10.0.0.1")
    evidence = SimpleNamespace(
        id="evidence-1",
        timestamp=datetime.now(),
        profile=profile,
        timewindow="timewindow1",
        threat_level="high",
        evidence_type="UNKNOWN_PORT",
        source_module="flow_alerts",
        description="Test evidence",
        confidence=0.9,
        uid=["flow-1", "flow-2"],
    )
    alert_timewindow = SimpleNamespace(
        start_time="1",
        end_time="2",
    )
    alert_timewindow.__str__ = lambda self: "timewindow1"
    alert = SimpleNamespace(
        id="alert-1",
        profile=profile,
        timewindow=alert_timewindow,
        correl_id=["evidence-1"],
    )

    with patch(
        "slips_files.core.database.sqlite_db.database.utils.to_dict",
        return_value={"id": "evidence-1"},
    ):
        db.add_evidence(evidence)
        db.execute(
            "UPDATE evidence SET whitelisted=1,accumulated_ratl=2 WHERE evidence_id='evidence-1'"
        )
        db.add_evidence(evidence)
    db.add_alert(alert)
    db.add_alert(alert)
    assert dict(
        db.conn.execute("SELECT entity,count FROM history_totals")
    ) == {"evidence": 1, "alerts": 1}
    assert db.conn.execute(
        "SELECT whitelisted,accumulated_ratl FROM evidence"
    ).fetchone() == (1, 2)

    assert db.select("evidence")[0][0] == "evidence-1"
    assert (
        db.execute(
            "SELECT source_module FROM evidence WHERE evidence_id = ?",
            ("evidence-1",),
        ).fetchone()[0]
        == "flow_alerts"
    )
    assert set(db.select("evidence_flows")) == {
        ("evidence-1", "flow-1"),
        ("evidence-1", "flow-2"),
    }
    assert db.select("alert_evidence") == [("alert-1", "evidence-1")]


def test_whitelist_decision_is_persisted_with_evidence(db) -> None:
    """Retain Evidence Handler's exclusion decision after Redis expires."""
    _module_factory = ModuleFactory()
    profile = SimpleNamespace(ip="10.0.0.1")
    evidence = SimpleNamespace(
        id="evidence-whitelisted",
        timestamp=datetime.now(),
        profile=profile,
        timewindow="timewindow1",
        threat_level="low",
        evidence_type="UNKNOWN_PORT",
        description="Whitelisted destination",
        confidence=1.0,
        uid=[],
    )
    with patch(
        "slips_files.core.database.sqlite_db.database.utils.to_dict",
        return_value={"id": evidence.id},
    ):
        db.add_evidence(evidence)

    db.mark_evidence_whitelisted(evidence.id)

    columns = db.get_columns("evidence")
    record = dict(zip(columns, db.select("evidence")[0]))
    assert record["whitelisted"] == 1


def test_get_whitelisted_evidence_ids_in_tw_scopes_by_ip_and_twid(
    db,
) -> None:
    """Resolve whitelisted evidence for one profile+timewindow in one query."""
    profile = SimpleNamespace(ip="10.0.0.1")
    other_profile = SimpleNamespace(ip="10.0.0.2")

    def make_evidence(evidence_id, profile, timewindow):
        return SimpleNamespace(
            id=evidence_id,
            timestamp=datetime.now(),
            profile=profile,
            timewindow=timewindow,
            threat_level="low",
            evidence_type="UNKNOWN_PORT",
            description="d",
            confidence=1.0,
            uid=[],
        )

    with patch(
        "slips_files.core.database.sqlite_db.database.utils.to_dict",
        side_effect=lambda ev: {"id": ev.id},
    ):
        db.add_evidence(make_evidence("ev1", profile, "timewindow1"))
        db.add_evidence(make_evidence("ev2", profile, "timewindow1"))
        # same evidence id space, different timewindow -> must not leak in
        db.add_evidence(make_evidence("ev3", profile, "timewindow2"))
        # same timewindow, different ip -> must not leak in
        db.add_evidence(make_evidence("ev4", other_profile, "timewindow1"))

    db.mark_evidence_whitelisted("ev1")
    db.mark_evidence_whitelisted("ev3")
    db.mark_evidence_whitelisted("ev4")

    assert db.get_whitelisted_evidence_ids_in_tw(
        "10.0.0.1", "timewindow1"
    ) == {"ev1"}
    assert db.get_whitelisted_evidence_ids_in_tw(
        "10.0.0.1", "timewindow2"
    ) == {"ev3"}
    assert db.get_whitelisted_evidence_ids_in_tw(
        "10.0.0.2", "timewindow1"
    ) == {"ev4"}
    assert (
        db.get_whitelisted_evidence_ids_in_tw("10.0.0.3", "timewindow1")
        == set()
    )


@pytest.mark.parametrize("score", [0.0, 1.28])
def test_processed_evidence_score_is_persisted_without_replacing_record(tmp_path: Path, score: float) -> None:
    """Keep genuine zero scores, canonical data and deleted-record boundaries.

    Parameters:
        tmp_path: Isolated detector database.
        score: Exact raw accumulator returned by Evidence Handler.
    """
    factory = ModuleFactory()
    database = SQLiteDB(factory.logger, str(tmp_path), 12345)
    database.execute("INSERT INTO evidence(evidence_id,data) VALUES ('scored','{\"canonical\":true}')")
    database.set_evidence_score('scored', score, score * .32)
    database.set_evidence_score('deleted', score, score * .32)
    row = database.conn.execute("SELECT accumulated_threat_level,accumulated_ratl,data FROM evidence WHERE evidence_id='scored'").fetchone()
    assert row == (score, score * .32, '{"canonical":true}')
    assert database.conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == 1
    database.close()


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("ipv6", [False, True])
@pytest.mark.parametrize(
    "variant",
    [
        "match",
        "old",
        "future",
        "wrong_port",
        "wrong_proto",
        "ambiguous",
        "reused",
    ],
)
def test_find_packet_flow_respects_tuple_interval_and_ambiguity(
    reverse: bool,
    ipv6: bool,
    variant: str,
) -> None:
    """Resolve request and response packets without guessing between connections.

    Parameters:
        reverse: Match a response packet against the original connection direction.
        ipv6: Use IPv6 endpoints.
        variant: Matching, stale, mismatched or reused connection scenario.
    """
    _factory = ModuleFactory()
    src, dst = (
        ("2001:db8::1", "2001:db8::2") if ipv6 else ("192.0.2.1", "192.0.2.2")
    )
    packet = {
        "saddr": src,
        "daddr": dst,
        "sport": 12345,
        "dport": 80,
        "proto": "tcp",
        "timestamp": 100.5,
    }
    flow = {
        "saddr": src,
        "daddr": dst,
        "sport": "12345",
        "dport": "80",
        "proto": "TCP",
        "dur": 1.0,
    }
    if reverse:
        packet.update(saddr=dst, daddr=src, sport=80, dport=12345)
    if variant == "old":
        packet["timestamp"] = 102
    elif variant == "future":
        packet["timestamp"] = 99
    elif variant == "wrong_port":
        packet["dport"] = 443
    elif variant == "wrong_proto":
        packet["proto"] = "udp"
    with sqlite3.connect(":memory:") as db:
        db.executescript(
            "CREATE TABLE flows(uid TEXT,flow TEXT,profileid TEXT,twid TEXT,event_time REAL);"
            "CREATE INDEX flows_profile_tw_idx ON flows(profileid,twid);"
        )
        db.execute(
            "INSERT INTO flows VALUES (?,?,?,?,?)",
            ("real", json.dumps(flow), f"profile_{src}", "timewindow1", 100),
        )
        if variant in {"ambiguous", "reused"}:
            db.execute(
                "INSERT INTO flows VALUES (?,?,?,?,?)",
                (
                    "other",
                    json.dumps(flow),
                    f"profile_{src}",
                    "timewindow1",
                    100 if variant == "ambiguous" else 80,
                ),
            )
        queries = []
        db.set_trace_callback(queries.append)
        result = SQLiteDB.get_flow_for_packet(
            SimpleNamespace(conn_lock=RLock(), conn=db), packet
        )
        if variant in {"match", "reused"}:
            assert result["uid"] == "real"
            assert result["flow"] == flow
            assert result["profileid"] == f"profile_{src}"
        else:
            assert result is None
        plan = db.execute("EXPLAIN QUERY PLAN " + queries[0]).fetchall()
        assert any("flows_profile_tw_idx" in row[3] for row in plan)


@pytest.mark.parametrize(
    "packet",
    [
        {},
        {
            "saddr": "a",
            "daddr": "b",
            "sport": 1,
            "dport": 2,
            "proto": "icmp",
            "timestamp": 100,
        },
        {
            "saddr": "a",
            "daddr": "b",
            "sport": 1,
            "dport": 2,
            "proto": "tcp",
            "timestamp": float("nan"),
        },
        {
            "saddr": "a",
            "daddr": "b",
            "sport": -1,
            "dport": 2,
            "proto": "tcp",
            "timestamp": 100,
        },
    ],
)
def test_find_packet_flow_rejects_invalid_packet_or_missing_schema(
    packet: dict,
) -> None:
    """Leave unresolved packets unlinked instead of fabricating an identifier.

    Parameters:
        packet: Incomplete or invalid packet metadata.
    """
    _factory = ModuleFactory()
    with sqlite3.connect(":memory:") as db:
        stand_in = SimpleNamespace(conn_lock=RLock(), conn=db)
        assert SQLiteDB.get_flow_for_packet(stand_in, packet) is None
        assert (
            SQLiteDB.get_flow_for_packet(
                stand_in,
                {
                    "saddr": "a",
                    "daddr": "b",
                    "sport": 1,
                    "dport": 2,
                    "proto": "tcp",
                    "timestamp": 100,
                },
            )
            is None
        )


def test_weird_flow_does_not_replace_the_http_flow(db: SQLiteDB) -> None:
    """zeek logs a weird line with the same uid as the http request."""
    _factory = ModuleFactory()
    connection = {
        "starttime": "1.0",
        "uid": "Cabc",
        "saddr": "192.0.2.1",
        "daddr": "198.51.100.1",
    }
    http_flow = HTTP(
        **connection,
        method="Get",
        host="example.com",
        uri="/",
        version=1,
        user_agent="agent",
        request_body_len=0,
        response_body_len=0,
        status_code="200",
        status_msg="OK",
        resp_mime_types="",
        resp_fuids="",
    )
    weird_flow = Weird(**connection, name="unknown_HTTP_method", addl="Get")

    db.add_altflow(http_flow, "profile_192.0.2.1", "timewindow1")
    db.add_altflow(weird_flow, "profile_192.0.2.1", "timewindow1")

    assert db.get_altflow_from_uid("Cabc")["type_"] == "http"
    saved_weird_flow = db.get_altflow_from_uid(weird_flow.record_id)
    assert saved_weird_flow["type_"] == "weird"
    assert saved_weird_flow["uid"] == "Cabc"


def store_flow(
    db: SQLiteDB,
    table: str,
    uid: str,
    ground_truth: str = "",
    flow_type: str | None = None,
) -> None:
    """Store a flow with the given ground truth in a flow table."""
    flow = json.dumps({"uid": uid, "ground_truth_label": ground_truth})
    if table == "flows":
        db.execute(
            "INSERT INTO flows (uid, flow, profileid, twid) "
            "VALUES (?, ?, 'profile', 'tw')",
            (uid, flow),
        )
        return
    db.execute(
        "INSERT INTO altflows (uid, flow, profileid, twid, flow_type) "
        "VALUES (?, ?, 'profile', 'tw', ?)",
        (uid, flow, flow_type),
    )


def raise_alert(
    db: SQLiteDB, alert_time: float, source_module: str, cited_uids: list[str]
) -> None:
    """Store an alert caused by one evidence that cites the given flows."""
    db.execute(
        "INSERT INTO evidence (evidence_id, evidence_time, source_module) "
        "VALUES ('evidence', ?, ?)",
        (alert_time, source_module),
    )
    for uid in cited_uids:
        db.execute(
            "INSERT INTO evidence_flows (evidence_id, uid) "
            "VALUES ('evidence', ?)",
            (uid,),
        )
    db.execute(
        "INSERT INTO alerts (alert_id, alert_time) VALUES ('alert', ?)",
        (alert_time,),
    )
    db.execute(
        "INSERT INTO alert_evidence (alert_id, evidence_id) "
        "VALUES ('alert', 'evidence')"
    )


def get_alert_labels(db: SQLiteDB) -> dict[str, str]:
    """Get {uid: label} of every stored alert label."""
    return dict(db.execute("SELECT uid, label FROM alert_labels").fetchall())


@pytest.mark.parametrize(
    "alert_time, source_module, expected_label",
    [
        (150.0, "conn_analyzer", "malicious"),
        # the span includes both of its ends
        (100.0, "conn_analyzer", "malicious"),
        (200.0, "conn_analyzer", "malicious"),
        # raised before or after the alerts that can label the window
        (50.0, "conn_analyzer", "benign"),
        (250.0, "conn_analyzer", "benign"),
        (150.0, "ignored_module", "benign"),
    ],
)
def test_label_flows_from_alerts(
    db: SQLiteDB, alert_time: float, source_module: str, expected_label: str
) -> None:
    """Only the window's conn flows and ARP records are labeled, and only
    alerts of the given time span and modules make them malicious."""
    _module_factory = ModuleFactory()
    store_flow(db, "flows", "C_before_the_window")
    after_rowids = db.get_last_flow_rowids()
    store_flow(db, "flows", "C_cited")
    store_flow(db, "flows", "C_not_cited")
    store_flow(db, "altflows", "A_arp", flow_type="arp")
    store_flow(db, "altflows", "C_http", flow_type="http")
    raise_alert(
        db, alert_time, source_module, ["C_before_the_window", "C_cited", "A_arp"]
    )

    db.label_flows_from_alerts(
        300.0,
        after_rowids,
        db.get_last_flow_rowids(),
        100.0,
        200.0,
        ["ignored_module"],
    )

    assert get_alert_labels(db) == {
        "C_cited": expected_label,
        "A_arp": expected_label,
        "C_not_cited": "benign",
    }


def test_an_alert_label_is_deleted_only_with_its_flow(db: SQLiteDB) -> None:
    """Deleting an http record that shares a conn flow's uid keeps the
    label, deleting the conn flow or the ARP record deletes it."""
    _module_factory = ModuleFactory()
    after_rowids = db.get_last_flow_rowids()
    assert after_rowids == {"flows": 0, "altflows": 0}
    store_flow(db, "flows", "C_flow")
    store_flow(db, "altflows", "C_flow", flow_type="http")
    store_flow(db, "altflows", "A_arp", flow_type="arp")
    db.label_flows_from_alerts(
        300.0, after_rowids, db.get_last_flow_rowids(), 0.0, 1.0, []
    )

    db.execute("DELETE FROM altflows WHERE uid = 'C_flow'")
    assert set(get_alert_labels(db)) == {"C_flow", "A_arp"}

    db.execute("DELETE FROM flows WHERE uid = 'C_flow'")
    db.execute("DELETE FROM altflows WHERE uid = 'A_arp'")
    assert get_alert_labels(db) == {}


def test_a_flow_keeps_its_first_label(db: SQLiteDB) -> None:
    """Labeling the same rows again, e.g. after sqlite reused rowids,
    never changes a label that was already written."""
    _module_factory = ModuleFactory()
    after_rowids = db.get_last_flow_rowids()
    store_flow(db, "flows", "C_flow")
    last_rowids = db.get_last_flow_rowids()
    db.label_flows_from_alerts(300.0, after_rowids, last_rowids, 0.0, 1.0, [])
    raise_alert(db, 400.0, "conn_analyzer", ["C_flow"])

    db.label_flows_from_alerts(
        600.0, after_rowids, last_rowids, 300.0, 500.0, []
    )

    assert db.execute(
        "SELECT uid, label, window_end FROM alert_labels"
    ).fetchall() == [("C_flow", "benign", 300.0)]


def test_read_the_flows_of_a_labeled_window(db: SQLiteDB) -> None:
    """Each labeled flow is read once with its label, including ARP
    records, and flows that can't be parsed or belong to other windows
    are left out."""
    _module_factory = ModuleFactory()
    after_rowids = db.get_last_flow_rowids()
    store_flow(db, "flows", "C_malicious", ground_truth="Malicious")
    store_flow(db, "flows", "C_benign", ground_truth="Benign")
    store_flow(db, "altflows", "C_benign", flow_type="http")
    store_flow(db, "altflows", "A_arp", flow_type="arp")
    store_flow(db, "flows", "C_broken")
    db.execute("UPDATE flows SET flow = 'not json' WHERE uid = 'C_broken'")
    raise_alert(db, 150.0, "conn_analyzer", ["C_malicious"])
    db.label_flows_from_alerts(
        300.0, after_rowids, db.get_last_flow_rowids(), 100.0, 200.0, []
    )

    assert sorted(
        db.count_alert_labels_by_ground_truth(300.0), key=str
    ) == sorted(
        [
            ("benign", None, 1),
            ("benign", "", 1),
            ("benign", "Benign", 1),
            ("malicious", "Malicious", 1),
        ],
        key=str,
    )
    labeled_flows = db.get_alert_labeled_flows(300.0)
    assert sorted((flow["uid"], label) for flow, label in labeled_flows) == [
        ("A_arp", "benign"),
        ("C_benign", "benign"),
        ("C_malicious", "malicious"),
    ]
    assert db.get_alert_labeled_flows(600.0) == []
