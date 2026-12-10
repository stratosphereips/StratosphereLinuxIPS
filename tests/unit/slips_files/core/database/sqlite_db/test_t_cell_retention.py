"""Exercise disk reclamation against real T-cell databases and WAL files."""

import time
from pathlib import Path

import pytest

from slips_files.core.database.sqlite_db.t_cell_db import TCellStorage
from tests.module_factory import ModuleFactory


def build_observation(observed_at: float, payload_size: int = 0) -> dict:
    """Build an observation with a known age and configurable disk footprint.

    Parameters:
        observed_at: Processing timestamp.
        payload_size: Bytes of raw evidence content.

    Returns:
        Observation accepted by the T-cell store.
    """
    return {
        "evidence_id": str(observed_at),
        "evidence_type": "TEST",
        "evidence_signal": "PAMP",
        "profile_ip": "192.0.2.1",
        "timewindow_number": 1,
        "timestamp": "test",
        "observed_at": observed_at,
        "confidence": 1,
        "threat_level": "high",
        "threat_level_value": 1,
        "raw_evidence": {"description": "x" * payload_size},
    }


@pytest.mark.parametrize("legacy", [False, True])
def test_pressure_removes_old_history_and_reclaims_disk(
    tmp_path: Path, legacy: bool
) -> None:
    """Retain recent context and physically shrink both new and legacy stores.

    Parameters:
        tmp_path: Isolated database location.
        legacy: Whether to simulate a database without automatic vacuum support.
    """
    t_cell = ModuleFactory().create_t_cell_obj()
    t_cell.conf.t_cell_store_dir.return_value = "output/t_cell"
    t_cell.conf.t_cell_max_store_size_mb.return_value = 2
    storage = TCellStorage(t_cell.logger, t_cell.conf, str(tmp_path), 12345)
    connection = storage.db.conn
    if legacy:
        connection.execute("PRAGMA auto_vacuum=NONE")
        connection.execute("VACUUM")
    now = time.time()
    for index in range(300):
        storage.db.insert_observation(build_observation(now + index, 16000))
    newest_id = storage.db.insert_observation(
        build_observation(now + 301, 16000)
    )
    before_bytes = storage.retention.measure_disk_bytes()
    assert before_bytes > storage.retention.maximum_bytes
    removed = 0
    for _ in range(30):
        removed += storage.retention.enforce_retention(now, force=True)
        if (
            storage.retention.measure_disk_bytes()
            < storage.retention.maximum_bytes
        ):
            break
    assert removed > 0
    assert storage.get_observation(1) is None
    assert storage.get_observation(newest_id) is not None
    assert (
        storage.retention.measure_disk_bytes()
        < storage.retention.maximum_bytes
    )
    assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert connection.execute("PRAGMA auto_vacuum").fetchone()[0] == 2
    storage.close()


@pytest.mark.parametrize("table", ["cells", "memories", "transitions"])
def test_cap_also_bounds_tables_without_observations(
    tmp_path: Path, table: str
) -> None:
    """A store made only of accumulated state or transitions cannot grow forever.

    Parameters:
        tmp_path: Isolated database location.
        table: Non-observation table responsible for growth.
    """
    t_cell = ModuleFactory().create_t_cell_obj()
    t_cell.conf.t_cell_store_dir.return_value = "output/t_cell"
    t_cell.conf.t_cell_max_store_size_mb.return_value = 2
    storage = TCellStorage(t_cell.logger, t_cell.conf, str(tmp_path), 12345)
    now = time.time()
    for index in range(300):
        record = {
            "cell_key": str(index),
            "profile_ip": "192.0.2.1",
            "regex_type": "uri",
            "antigen_value": "/test",
            "state": 0,
            "state_name": "mature",
            "created_at": now + index,
            "updated_at": now + index,
            "context": {"description": "x" * 16000},
            "evidence_id": str(index),
            "reason": "test",
            "scores": {"raw": "x" * 16000},
            "regex_hash": "hash",
            "regex": "pattern",
            "matched_value": "/test",
        }
        if table == "cells":
            storage.db.upsert_cell(record)
        elif table == "memories":
            storage.db.upsert_memory(record)
        else:
            storage.db.insert_transition(record)
    removed = 0
    for _ in range(30):
        removed += storage.retention.enforce_retention(now, force=True)
        if (
            storage.retention.measure_disk_bytes()
            < storage.retention.maximum_bytes
        ):
            break
    assert removed > 0
    assert (
        storage.retention.measure_disk_bytes()
        < storage.retention.maximum_bytes
    )
    assert storage.db.select(table, condition="cell_key = ?", params=("299",))
    storage.close()


def test_oversized_record_is_skipped_without_exceeding_budget(
    tmp_path: Path,
) -> None:
    """Refuse a record larger than the entire budget and recover for smaller ones.

    Parameters:
        tmp_path: Isolated database location.
    """
    t_cell = ModuleFactory().create_t_cell_obj()
    t_cell.conf.t_cell_store_dir.return_value = "output/t_cell"
    t_cell.conf.t_cell_max_store_size_mb.return_value = 1
    storage = TCellStorage(t_cell.logger, t_cell.conf, str(tmp_path), 12345)
    now = time.time()
    retained_id = storage.insert_observation(build_observation(now, 100))
    assert retained_id > 0
    assert storage.insert_observation(build_observation(now, 1024 * 1024)) == 0
    assert storage.get_observation(retained_id) is not None
    assert storage.retention.writes_paused is True
    assert storage.insert_observation(build_observation(now, 100)) > 0
    assert storage.retention.writes_paused is False
    assert storage.retention.measure_disk_bytes() < 1024 * 1024
    storage.close()


def test_expiry_keeps_recent_observations_and_throttles_maintenance(
    tmp_path: Path,
) -> None:
    """Expire old processing times without repeatedly scanning on every evidence.

    Parameters:
        tmp_path: Isolated database location.
    """
    t_cell = ModuleFactory().create_t_cell_obj()
    t_cell.conf.t_cell_store_dir.return_value = "output/t_cell"
    storage = TCellStorage(t_cell.logger, t_cell.conf, str(tmp_path), 12345)
    now = time.time()
    oldest_id = storage.db.insert_observation(build_observation(now - 604801))
    recent_id = storage.db.insert_observation(build_observation(now))
    assert storage.enforce_retention(now) == 1
    assert storage.get_observation(oldest_id) is None
    assert storage.get_observation(recent_id) is not None
    later_id = storage.db.insert_observation(build_observation(now - 604801))
    assert storage.enforce_retention(now + 1) == 0
    assert storage.get_observation(later_id) is not None
    assert storage.enforce_retention(now + 31) == 1
    storage.close()


def test_blocked_checkpoint_pauses_writes_then_recovers(
    tmp_path: Path,
) -> None:
    """A held SQLite reader cannot make the writer exhaust disk space.

    Parameters:
        tmp_path: Isolated database location.
    """
    t_cell = ModuleFactory().create_t_cell_obj()
    import sqlite3

    t_cell.conf.t_cell_store_dir.return_value = "output/t_cell"
    t_cell.conf.t_cell_max_store_size_mb.return_value = 2
    storage = TCellStorage(t_cell.logger, t_cell.conf, str(tmp_path), 12345)
    now = time.time()
    storage.db.insert_observation(build_observation(now, 16000))
    reader = sqlite3.connect(storage.db.db_path)
    reader.execute("BEGIN")
    reader.execute("SELECT * FROM observations").fetchone()
    for index in range(200):
        storage.db.insert_observation(
            build_observation(now + index + 1, 16000)
        )
    assert storage.insert_observation(build_observation(now, 100)) == 0
    reader.rollback()
    reader.close()
    for _ in range(30):
        storage.retention.enforce_retention(now, force=True)
        if (
            storage.retention.measure_disk_bytes()
            < storage.retention.maximum_bytes * 0.8
        ):
            break
    assert storage.insert_observation(build_observation(now, 100)) > 0
    storage.close()


def test_pressure_evicts_oldest_history_across_tables(tmp_path: Path) -> None:
    """An old transition must not cause newer transitions to be deleted first.

    Parameters:
        tmp_path: Isolated database location.
    """
    t_cell = ModuleFactory().create_t_cell_obj()
    t_cell.conf.t_cell_store_dir.return_value = "output/t_cell"
    t_cell.conf.t_cell_max_store_size_mb.return_value = 2
    storage = TCellStorage(t_cell.logger, t_cell.conf, str(tmp_path), 12345)
    now = time.time()
    for index in range(300):
        storage.db.insert_observation(build_observation(now + index, 16000))
    for index in range(100):
        storage.db.insert_transition(
            {
                "cell_key": str(index),
                "profile_ip": "192.0.2.1",
                "regex_type": "uri",
                "antigen_value": "/test",
                "evidence_id": str(index),
                "reason": "test",
                "created_at": now - 1 if index == 0 else now + 1000,
            }
        )
    for _ in range(30):
        storage.retention.enforce_retention(now, force=True)
        if (
            storage.retention.measure_disk_bytes()
            < storage.retention.maximum_bytes
        ):
            break
    transitions = storage.get_transitions()
    assert len(transitions) == 99
    assert all(transition["cell_key"] != "0" for transition in transitions)
    storage.close()
