"""Saves what the service anomaly module learned in its own SQLite file, so
it is remembered after a restart."""

import fcntl
import json
import sqlite3
from pathlib import Path
from typing import Any

from .learned_service_habits import ServiceHabits
from .detection_settings_reader import ServiceAnomalySettings
from .new_service_finder import HostPorts, NewServiceFinder
from .service_habit_tracker import ServiceHabitTracker

DATABASE_VERSION = 1
SERVICES_TABLE = "services"
HOSTS_TABLE = "host_services"


class LearnedHabitsSaver:
    """
    Saves every ServiceHabits and HostPorts record as json in an SQLite db,
    in the "services" and "host_services" tables, and loads them back.

    Path of the db (see ServiceAnomalyDetector._get_database_path):
        - live traffic (interface or growing zeek dir):
          <permanent_dir>/service_anomaly_detector/baseline.sqlite
          permanent_dir is "permanent" by default in slips.yaml. it is kept
          between runs.
        - old pcaps and zeek files:
          <output_dir>/service_anomaly_detector/baseline.sqlite
          so each analysis starts clean.
        - baseline.sqlite.lock is created next to it.

    Why we need it:
        - learning what is normal takes days, we can't lose it on every
          restart.
        - redis is flushed when slips starts, so it can't be kept there.

    How we use it:
        - the module creates it in pre_main(), then calls load_services() and
          load_hosts() to refill the trackers.
        - save() is called every seconds_between_saves and on shutdown. it only
          writes what changed, and deletes what is old or over the limits.
        - only 1 process can use the file at a time, and we never wait for a
          busy db, the next save tries again.
    """

    def __init__(self, path: Path, settings: ServiceAnomalySettings) -> None:
        """
        Opens or creates the file and locks it.

        Parameters:
            path: the SQLite file.
            settings: how many records to keep.
        """
        self.path = path
        self.settings = settings
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.lock_file = path.with_suffix(path.suffix + ".lock").open("a")
        self.connection: sqlite3.Connection | None = None
        try:
            fcntl.flock(self.lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._open_database()
        except BaseException:
            self.close()
            raise

    def _open_database(self) -> None:
        """
        Connects to the file and creates what is missing. Raises ValueError
        for a file of an unknown version.
        """
        # never wait for a lock, the module tries again later
        self.connection = sqlite3.connect(self.path, timeout=0)
        self.path.chmod(0o600)
        version = self.connection.execute("PRAGMA user_version").fetchone()[0]
        if version not in (0, DATABASE_VERSION):
            raise ValueError("Unsupported service anomaly database version")
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.execute("PRAGMA synchronous=NORMAL")
        self.connection.execute("PRAGMA wal_autocheckpoint=256")
        self.connection.execute("PRAGMA journal_size_limit=2097152")
        self._create_table(SERVICES_TABLE, "service_age")
        self._create_table(HOSTS_TABLE, "host_service_age")
        self.connection.execute(f"PRAGMA user_version={DATABASE_VERSION}")
        self.connection.commit()

    def _create_table(self, table: str, age_index: str) -> None:
        """
        Parameters:
            table: the table to create if missing.
            age_index: name of its index on the update time.
        """
        self.connection.execute(
            f"CREATE TABLE IF NOT EXISTS {table} ("
            "key TEXT PRIMARY KEY, updated REAL NOT NULL, data TEXT NOT NULL)"
        )
        self.connection.execute(
            f"CREATE INDEX IF NOT EXISTS {age_index} ON {table}(updated)"
        )

    def load_services(self) -> dict[str, ServiceHabits]:
        """Returns the most recently used saved services, up to the limit."""
        return {
            key: ServiceHabits.build_from_dict(data, self.settings)
            for key, data in self._read_newest(
                SERVICES_TABLE, self.settings.max_services_kept_in_memory
            )
        }

    def load_hosts(self) -> dict[str, HostPorts]:
        """Returns the most recently seen saved computers, up to the limit."""
        return {
            key: HostPorts.build_from_dict(data, self.settings)
            for key, data in self._read_newest(
                HOSTS_TABLE, self.settings.max_hosts_kept_in_memory
            )
        }

    def _read_newest(self, table: str, limit: int) -> list[tuple[str, Any]]:
        """
        Parameters:
            table: the table to read.
            limit: the most rows to read.

        Returns:
            (key, saved data) of the newest rows.
        """
        rows = self.connection.execute(
            f"SELECT key, data FROM {table} ORDER BY updated DESC LIMIT ?",
            (limit,),
        )
        return [(key, json.loads(data)) for key, data in rows]

    def save(
        self,
        habit_tracker: ServiceHabitTracker,
        new_service_finder: NewServiceFinder | None = None,
    ) -> None:
        """
        Writes what changed and deletes what was forgotten, all or nothing.

        Parameters:
            habit_tracker: holds the learned services.
            new_service_finder: holds the learned computers.
        """
        if not self._has_unsaved_changes(habit_tracker, new_service_finder):
            return
        with self.connection:
            self._save_table(
                SERVICES_TABLE,
                habit_tracker.services,
                habit_tracker.unsaved_keys,
                habit_tracker.forgotten_keys,
            )
            self._remove_old_rows(
                SERVICES_TABLE,
                habit_tracker.latest_timestamp,
                self.settings.max_services_kept_in_memory,
            )
            if new_service_finder is not None:
                self._save_table(
                    HOSTS_TABLE,
                    new_service_finder.hosts,
                    new_service_finder.unsaved_keys,
                    new_service_finder.forgotten_hosts,
                )
                self._remove_old_rows(
                    HOSTS_TABLE,
                    new_service_finder.latest_timestamp,
                    self.settings.max_hosts_kept_in_memory,
                )
        habit_tracker.unsaved_keys.clear()
        habit_tracker.forgotten_keys.clear()
        if new_service_finder is not None:
            new_service_finder.unsaved_keys.clear()
            new_service_finder.forgotten_hosts.clear()

    @staticmethod
    def _has_unsaved_changes(
        habit_tracker: ServiceHabitTracker,
        new_service_finder: NewServiceFinder | None,
    ) -> bool:
        """
        Parameters:
            habit_tracker: holds the learned services.
            new_service_finder: holds the learned computers.

        Returns:
            True if something changed since the last save.
        """
        if habit_tracker.unsaved_keys or habit_tracker.forgotten_keys:
            return True
        return bool(
            new_service_finder
            and (
                new_service_finder.unsaved_keys
                or new_service_finder.forgotten_hosts
            )
        )

    def _save_table(
        self,
        table: str,
        records: dict,
        unsaved_keys: set[str],
        forgotten_keys: set[str] | dict,
    ) -> None:
        """
        Parameters:
            table: where to write.
            records: {key: ServiceHabits or HostPorts}.
            unsaved_keys: records to insert or update.
            forgotten_keys: records to delete.
        """
        self.connection.executemany(
            f"INSERT INTO {table} VALUES (?, ?, ?) ON CONFLICT(key) "
            "DO UPDATE SET updated=excluded.updated, data=excluded.data",
            (
                (
                    key,
                    records[key].last_seen,
                    json.dumps(
                        records[key].convert_to_dict(),
                        allow_nan=False,
                        separators=(",", ":"),
                    ),
                )
                for key in unsaved_keys
                if key in records
            ),
        )
        self.connection.executemany(
            f"DELETE FROM {table} WHERE key=?",
            ((key,) for key in forgotten_keys),
        )

    def _remove_old_rows(
        self, table: str, latest_timestamp: float, max_rows: int
    ) -> None:
        """
        Deletes expired rows, and the oldest ones beyond the limit.

        Parameters:
            table: the table to trim.
            latest_timestamp: newest connection time seen.
            max_rows: the most rows to keep.
        """
        kept_seconds = self.settings.days_before_forgetting_inactive * 86400
        self.connection.execute(
            f"DELETE FROM {table} WHERE updated < ?",
            (latest_timestamp - kept_seconds,),
        )
        self.connection.execute(
            f"DELETE FROM {table} WHERE key NOT IN "
            f"(SELECT key FROM {table} ORDER BY updated DESC LIMIT ?)",
            (max_rows,),
        )

    def close(self) -> None:
        """Closes the file and releases the lock."""
        if self.connection is not None:
            self.connection.close()
            self.connection = None
        if not self.lock_file.closed:
            self.lock_file.close()
