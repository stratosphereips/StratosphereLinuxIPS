"""Keep T-cell history and SQLite sidecars within a fixed disk budget."""

import json
import shutil
import sqlite3
import time
from pathlib import Path

from slips_files.common.abstracts.isqlite import ISQLite


class TCellRetention:
    """Remove old history before sacrificing stale cells and immune memory."""

    def __init__(
        self, database: ISQLite, maximum_bytes: int, retention_seconds: int
    ) -> None:
        """Bind maintenance to the existing store and its writer locks.

        Parameters:
            database: T-cell database connection.
            maximum_bytes: Budget including the database, WAL and shared memory.
            retention_seconds: Maximum observation age.
        """
        self.database = database
        self.maximum_bytes = maximum_bytes
        self.retention_seconds = retention_seconds
        self.next_check = 0.0
        self.writes_paused = False
        self.database_path = Path(database.db_path)
        with database.conn_lock, database._acquire_flock():
            connection = database.conn
            if connection.execute("PRAGMA page_count").fetchone()[0] == 0:
                connection.execute("PRAGMA auto_vacuum=INCREMENTAL")
            connection.execute("PRAGMA wal_autocheckpoint=256")
            connection.execute("PRAGMA journal_size_limit=1048576")

    def measure_disk_bytes(self) -> int:
        """Return the physical size of the store and its SQLite sidecars."""
        total_bytes = 0
        for suffix in ("", "-wal", "-shm"):
            try:
                total_bytes += (
                    Path(str(self.database_path) + suffix).stat().st_size
                )
            except FileNotFoundError:
                continue
        return total_bytes

    def prepare_write(self, pending_values: dict | list) -> bool:
        """Make room before a write, pausing when readers prevent reclamation.

        Parameters:
            pending_values: Values about to be serialized by the store.

        Returns:
            Whether the write fits with room for SQLite index and WAL updates.
        """
        required_bytes = (
            len(json.dumps(pending_values).encode("utf-8")) * 4 + 65536
        )
        if required_bytes < self.maximum_bytes * 0.7:
            self.enforce_retention(time.time(), required_bytes=required_bytes)
        can_write = (
            required_bytes < self.maximum_bytes * 0.7
            and self.measure_disk_bytes() + required_bytes
            < self.maximum_bytes * 0.9
        )
        if not can_write and not self.writes_paused:
            self.database.print(
                "T-cell storage paused: the database disk limit leaves no "
                "room for this record. Old records will be removed; writes "
                "resume when SQLite readers release the space.",
                0,
                1,
            )
        elif can_write and self.writes_paused:
            self.database.print(
                "T-cell storage resumed after disk cleanup.", 1, 0
            )
        self.writes_paused = not can_write
        return can_write

    def enforce_retention(
        self, now: float, required_bytes: int = 0, force: bool = False
    ) -> int:
        """Age out observations and reclaim old records when space runs low.

        Parameters:
            now: Processing time used for observation expiry.
            required_bytes: Space reserved for the next write.
            force: Run a maintenance pass even before the next scheduled check.

        Returns:
            Number of records removed during this pass.
        """
        if not force and now < self.next_check:
            return 0
        disk_bytes = self.measure_disk_bytes()
        under_pressure = (
            disk_bytes + required_bytes >= self.maximum_bytes * 0.85
        )
        self.next_check = now + 30
        deleted_records = 0
        database = self.database
        try:
            with database.conn_lock, database._acquire_flock():
                connection = database.conn
                connection.execute("PRAGMA busy_timeout=50")
                deleted_records += connection.execute(
                    "DELETE FROM observations WHERE id IN (SELECT id FROM "
                    "observations WHERE observed_at < ? ORDER BY observed_at LIMIT 1000)",
                    (now - self.retention_seconds,),
                ).rowcount
                connection.commit()
                if under_pressure:
                    deleted_records += self._prune_for_space(required_bytes)
                self._reclaim_space(under_pressure)
                page_size = connection.execute("PRAGMA page_size").fetchone()[
                    0
                ]
                # Leave space for WAL, indexes and the next transaction.
                maximum_pages = max(
                    1, int(self.maximum_bytes * 0.95) // page_size
                )
                connection.execute(f"PRAGMA max_page_count={maximum_pages}")
        except sqlite3.Error as error:
            with database.conn_lock:
                database.conn.rollback()
            database.print(f"T-cell storage cleanup deferred: {error}", 0, 1)
        finally:
            with database.conn_lock:
                database.conn.execute("PRAGMA busy_timeout=20000")
        if deleted_records and under_pressure:
            database.print(
                f"T-cell disk cleanup removed {deleted_records} old records; "
                f"store uses {self.measure_disk_bytes()} of {self.maximum_bytes} bytes.",
                1,
                0,
            )
        return deleted_records

    def _prune_for_space(self, required_bytes: int) -> int:
        """Delete oldest history, then least recently updated state, in bounded batches.

        Parameters:
            required_bytes: Space needed for the pending write.

        Returns:
            Number of deleted records. Caller holds both database locks.
        """
        connection = self.database.conn
        target_bytes = max(0, int(self.maximum_bytes * 0.7) - required_bytes)
        deadline = time.monotonic() + 0.25
        deleted_records = 0
        for tables in (
            (("observations", "observed_at"), ("transitions", "created_at")),
            (("cells", "updated_at"), ("memories", "updated_at")),
        ):
            while time.monotonic() < deadline:
                page_count = connection.execute(
                    "PRAGMA page_count"
                ).fetchone()[0]
                free_pages = connection.execute(
                    "PRAGMA freelist_count"
                ).fetchone()[0]
                page_size = connection.execute("PRAGMA page_size").fetchone()[
                    0
                ]
                if (page_count - free_pages) * page_size <= target_bytes:
                    return deleted_records
                oldest_rows = []
                for table, timestamp_column in tables:
                    oldest = connection.execute(
                        f"SELECT {timestamp_column} FROM {table} "
                        f"ORDER BY {timestamp_column} LIMIT 1"
                    ).fetchone()
                    if oldest:
                        oldest_rows.append(
                            (oldest[0], table, timestamp_column)
                        )
                if not oldest_rows:
                    break
                _, table, timestamp_column = min(oldest_rows)
                next_oldest_time = min(
                    (
                        timestamp
                        for timestamp, other_table, _ in oldest_rows
                        if other_table != table
                    ),
                    default=float("inf"),
                )
                oldest_ids = connection.execute(
                    f"SELECT rowid FROM {table} ORDER BY {timestamp_column} LIMIT 1000"
                ).fetchall()
                batch_count = max(1, len(oldest_ids) // 10)
                deleted_records += connection.execute(
                    f"DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} "
                    f"WHERE {timestamp_column} <= ? ORDER BY {timestamp_column} LIMIT ?)",
                    (next_oldest_time, batch_count),
                ).rowcount
                connection.commit()
        return deleted_records

    def _reclaim_space(self, under_pressure: bool) -> None:
        """Return free pages to disk; migrate old stores only when needed.

        Parameters:
            under_pressure: Whether physical storage is near the budget.
        """
        connection = self.database.conn
        free_pages = connection.execute("PRAGMA freelist_count").fetchone()[0]
        page_size = connection.execute("PRAGMA page_size").fetchone()[0]
        if free_pages and (
            under_pressure or free_pages * page_size >= 16 * 1024 * 1024
        ):
            auto_vacuum = connection.execute("PRAGMA auto_vacuum").fetchone()[
                0
            ]
            if auto_vacuum == 0:
                # Legacy stores need one rebuild before incremental vacuum works.
                if (
                    shutil.disk_usage(self.database_path.parent).free
                    > self.measure_disk_bytes()
                ):
                    connection.execute("PRAGMA auto_vacuum=INCREMENTAL")
                    connection.execute("VACUUM")
            else:
                deadline = time.monotonic() + 0.25
                for _ in range(min(free_pages, 4096)):
                    connection.execute("PRAGMA incremental_vacuum(1)")
                    if time.monotonic() >= deadline:
                        break
        connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
