"""Checkpoint ownership, retention and recovery without production databases."""

import json
import sqlite3
from pathlib import Path

import pytest

from modules.beacon_detector.connection_history_saver import (
    ConnectionHistorySaver,
)
from modules.beacon_detector.repeating_connection_finder import (
    RepeatingConnectionFinder,
)
from tests.module_factory import ModuleFactory
from tests.unit.modules.beacon_detector.test_repeating_connection_finder import (
    event,
)


def test_checkpoint_restore_and_writer_ownership(tmp_path: Path) -> None:
    """Checkpoint restore and writer ownership.

    Parameters:
        tmp_path: Isolated test directory.
    """
    module = ModuleFactory().create_beacon_detector_obj()
    path = tmp_path / "channels.sqlite"
    saver = ConnectionHistorySaver(path)
    try:
        for i in range(20):
            module.connection_finder.add_connection(event(i), "network", i)
        key = next(iter(module.connection_finder.checked_histories))
        module.connection_finder.should_alert(key, "periodic", event(19).timestamp)
        saver.save(module.connection_finder)
        assert not module.connection_finder.changed_history_keys
        with pytest.raises(BlockingIOError):
            ConnectionHistorySaver(path)
        restored = RepeatingConnectionFinder(module.settings)
        saver.load(restored, event(19).timestamp)
        assert restored.convert_history_to_saved_dict(
            key
        ) == module.connection_finder.convert_history_to_saved_dict(key)
        assert not restored.should_alert(key, "periodic", event(20).timestamp)
    finally:
        saver.close()
    assert path.stat().st_mode & 0o777 == 0o600
    saver = ConnectionHistorySaver(path)
    saver.close()


def test_expiration_capacity_and_busy_retry(tmp_path: Path) -> None:
    """Expiration capacity and busy retry.

    Parameters:
        tmp_path: Isolated test directory.
    """
    module = ModuleFactory().create_beacon_detector_obj(
        max_checked_histories=16, max_short_histories=16
    )
    saver = ConnectionHistorySaver(tmp_path / "channels.sqlite")
    try:
        for i in range(30):
            module.connection_finder.add_connection(
                event(i, dst=f"10.0.0.{i + 1}"), "network", i
            )
        saver.save(module.connection_finder)
        assert (
            saver.connection.execute("SELECT count(*) FROM channels").fetchone()[0]
            == 16
        )
        module.connection_finder.add_connection(
            event(100, timestamp=1800000000), "network", 100
        )
        saver.save(module.connection_finder)
        assert (
            len(module.connection_finder.checked_histories)
            + len(module.connection_finder.short_histories)
            == 1
        )
        assert (
            saver.connection.execute("SELECT count(*) FROM channels").fetchone()[0] == 1
        )
        writer = sqlite3.connect(tmp_path / "channels.sqlite", timeout=0)
        writer.execute("BEGIN IMMEDIATE")
        module.connection_finder.add_connection(
            event(101, timestamp=1800000060), "network", 101
        )
        with pytest.raises(sqlite3.OperationalError):
            saver.save(module.connection_finder)
        assert module.connection_finder.changed_history_keys
        writer.rollback()
        writer.close()
        saver.save(module.connection_finder)
        assert not module.connection_finder.changed_history_keys
    finally:
        saver.close()


def test_dropped_history_returning_before_checkpoint(tmp_path: Path) -> None:
    """Retain a returning history even if its earlier window was evicted.

    Parameters:
        tmp_path: Isolated checkpoint directory.
    """
    module = ModuleFactory().create_beacon_detector_obj(
        max_checked_histories=16, max_short_histories=16
    )
    saver = ConnectionHistorySaver(tmp_path / "channels.sqlite")
    try:
        module.connection_finder.add_connection(event(0), "network", 0)
        original = next(iter(module.connection_finder.short_histories))
        saver.save(module.connection_finder)
        for index in range(20):
            module.connection_finder.add_connection(
                event(index + 1, dst=f"10.0.0.{index + 1}"), "network", index
            )
        assert original in module.connection_finder.deleted_history_keys
        module.connection_finder.add_connection(event(100), "network", 100)
        saver.save(module.connection_finder)
        assert (
            saver.connection.execute(
                "SELECT count(*) FROM channels WHERE key=?", (original,)
            ).fetchone()[0]
            == 1
        )
    finally:
        saver.close()


def test_progress_restore_and_unchanged_checkpoint_avoids_writes(
    tmp_path: Path,
) -> None:
    """Preserve cumulative milestones through restarts and skip idle transactions.

    Parameters:
        tmp_path: Isolated checkpoint directory.
    """
    module = ModuleFactory().create_beacon_detector_obj(
        stable_evaluate_every=4, stable_evaluate_interval_seconds=0
    )
    finder = module.connection_finder
    with_store = ConnectionHistorySaver(tmp_path / "channels.sqlite")
    try:
        for i in range(90):
            result = finder.add_connection(event(i), "network", i * 60)
            if result:
                finder.should_alert(
                    result[0], "periodic", event(i).timestamp, result[1]
                )
        key = next(iter(finder.checked_histories))
        with_store.save(finder)
        statements = []
        with_store.connection.set_trace_callback(statements.append)
        with_store.save(finder)
        assert statements == []
        restored = RepeatingConnectionFinder(module.settings)
        with_store.load(restored, event(89).timestamp)
        assert restored.checked_histories[key].total_connections == 90
        assert restored.checked_histories[key].reports["periodic"]["next_count"] == 100
        reports = []
        for i in range(90, 108):
            result = restored.add_connection(event(i), "network", i * 60)
            if result and restored.should_alert(
                key, "periodic", event(i).timestamp, result[1]
            ):
                reports.append(
                    restored.checked_histories[key].reports["periodic"]["count"]
                )
        assert len(reports) == 1 and 100 <= reports[0] <= 104
    finally:
        with_store.close()


def test_legacy_checkpoint_restores_short_and_checked_histories(
    tmp_path: Path,
) -> None:
    """Read old snapshots without growth fields and separate their short sequences.

    Parameters:
        tmp_path: Isolated checkpoint directory.
    """
    module = ModuleFactory().create_beacon_detector_obj()
    for i in range(20):
        module.connection_finder.add_connection(event(i), "network", i)
    module.connection_finder.add_connection(event(100, dst="10.0.0.1"), "network", 100)
    saver = ConnectionHistorySaver(tmp_path / "channels.sqlite")
    try:
        for key in [
            *module.connection_finder.checked_histories,
            *module.connection_finder.short_histories,
        ]:
            snapshot = module.connection_finder.convert_history_to_saved_dict(key)
            snapshot.pop("count")
            snapshot.pop("reports")
            saver.connection.execute(
                "INSERT INTO channels VALUES (?,?,?)",
                (key, event(100).timestamp, json.dumps(snapshot)),
            )
        saver.connection.commit()
        restored = RepeatingConnectionFinder(module.settings)
        saver.load(restored, event(100).timestamp)
        assert len(restored.checked_histories) == 1
        assert len(restored.short_histories) == 1
        assert next(iter(restored.checked_histories.values())).total_connections == 20
    finally:
        saver.close()


def test_short_history_churn_cannot_restore_stale_saved_windows(
    tmp_path: Path,
) -> None:
    """Reconcile saved keys even when more evictions occur than queued deletions.

    Parameters:
        tmp_path: Isolated checkpoint directory.
    """
    module = ModuleFactory().create_beacon_detector_obj(
        max_checked_histories=16, max_short_histories=16
    )
    saver = ConnectionHistorySaver(tmp_path / "channels.sqlite")
    try:
        for i in range(16):
            module.connection_finder.add_connection(
                event(i, dst=f"10.0.0.{i+1}"), "network", i
            )
        saver.save(module.connection_finder)
        for i in range(16, 150):
            module.connection_finder.add_connection(
                event(i, dst=f"10.0.0.{i+1}"), "network", i
            )
        saver.save(module.connection_finder)
        saved = {row[0] for row in saver.connection.execute("SELECT key FROM channels")}
        assert saved == set(module.connection_finder.short_histories)
        assert len(saved) == 16
    finally:
        saver.close()
