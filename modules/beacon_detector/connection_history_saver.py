"""Saves the connection histories of the beacon detector to a sqlite file,
so that slow beacons are still found after slips restarts."""

import fcntl
import json
import sqlite3
from pathlib import Path

from .repeating_connection_finder import RepeatingConnectionFinder


class ConnectionHistorySaver:
    """
    Saves the connection histories of a RepeatingConnectionFinder in a
    sqlite file, and loads them back. Only the histories that changed are
    written, and the expired or dropped ones are removed.

    Usage:
    - BeaconDetector calls load() when it starts on live traffic, save()
      every few seconds, and close() on shutdown.

    Why it is needed:
    - The finder keeps its histories only in memory. Slow beacons (for
      example one connection per hour) need days of connections, so
      without this file every restart of slips would lose them.

    Where the file is:
    - On live traffic it is inside the permanent dir, so it survives
      restarts. When reading a file or PCAP it is inside the output dir,
      so what is learned there does not leak into the live data.
    - Only one process can use it at a time (see the lock in __init__).
    - It is a different file than the main slips sqlite db. Its name and
      table are still called "channels", so older saved files load.
    """

    def __init__(self, path: Path) -> None:
        """
        Opens the sqlite file, creating it if needed.
        Raises BlockingIOError if another process already uses this file,
        and sqlite3.OperationalError if the file is locked, because this
        never waits for a lock.

        Parameters:
            path: where the sqlite file is, or should be created.
        """
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        # holding a lock on this file is what tells other processes that
        # the sqlite file is in use
        self.lock_file = path.with_suffix(".lock").open("a")
        self.connection: sqlite3.Connection | None = None
        try:
            fcntl.flock(self.lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.connection = sqlite3.connect(path, timeout=0)
            # the file has IPs in it, only the user running slips may
            # read it
            path.chmod(0o600)
            self._create_tables()
            # keys of the histories that are in the file right now
            self.saved_history_keys = {
                key
                for (key,) in self.connection.execute(
                    "SELECT key FROM channels"
                )
            }
        except BaseException:
            self.close()
            raise

    def _create_tables(self) -> None:
        """
        Creates the histories table if this is a new file. The table has
        one row per history:
        - key: the history key.
        - updated: start time of the newest connection of the history.
        - data: the json of convert_history_to_saved_dict().
        The format version is kept in sqlite's user_version: 0 is a new
        file, 1 is the current format. Raises ValueError for any other.
        """
        format_version = self.connection.execute(
            "PRAGMA user_version"
        ).fetchone()[0]
        if format_version not in (0, 1):
            raise ValueError("Unsupported beaconing checkpoint version")
        # WAL makes the frequent small writes cheap. the other pragmas
        # keep the WAL file from growing past about 2 MB.
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.execute("PRAGMA synchronous=NORMAL")
        self.connection.execute("PRAGMA wal_autocheckpoint=256")
        self.connection.execute("PRAGMA journal_size_limit=2097152")
        self.connection.execute(
            "CREATE TABLE IF NOT EXISTS channels (key TEXT PRIMARY KEY, updated REAL NOT NULL, data TEXT NOT NULL)"
        )
        self.connection.execute(
            "CREATE INDEX IF NOT EXISTS channels_age ON channels(updated)"
        )
        self.connection.execute("PRAGMA user_version=1")
        self.connection.commit()

    def load(self, finder: RepeatingConnectionFinder, now: float) -> None:
        """
        Reads the saved histories into the finder. Histories with no
        connection in the last retention_hours are skipped, and when
        there are more histories than the finder can hold, the newest
        ones are used.

        Parameters:
            finder: a new finder with no histories yet.
            now: the current time as a unix timestamp.
        """
        settings = finder.settings
        saved_rows = self.connection.execute(
            "SELECT key, data FROM channels WHERE updated >= ? ORDER BY updated DESC LIMIT ?",
            (
                now - settings.retention_hours * 3600,
                settings.max_checked_histories + settings.max_short_histories,
            ),
        )
        finder.load_saved_histories(
            [
                (history_key, json.loads(history_json))
                for history_key, history_json in saved_rows
            ]
        )

    def save(self, finder: RepeatingConnectionFinder) -> None:
        """
        Writes the histories that changed since the last save, and deletes
        from the file the histories the finder no longer has.
        Before that, it drops from the finder the histories and
        connections that are older than retention_hours.
        If the write fails, the finder still remembers what changed, so
        the next save tries again.
        """
        self._drop_expired_connections(finder)
        keys_in_memory = (
            finder.checked_histories.keys() | finder.short_histories.keys()
        )
        # also delete what is in the file but not in memory anymore, in
        # case the finder lost track of some of its deleted histories
        keys_to_delete = finder.deleted_history_keys | (
            self.saved_history_keys - keys_in_memory
        )
        if not finder.changed_history_keys and not keys_to_delete:
            return
        rows_to_write = []
        for history_key in finder.changed_history_keys:
            if history_key not in keys_in_memory:
                continue
            history = (
                finder.checked_histories.get(history_key)
                or finder.short_histories[history_key]
            )
            history_json = json.dumps(
                finder.convert_history_to_saved_dict(history_key),
                separators=(",", ":"),
                allow_nan=False,
            )
            rows_to_write.append(
                (history_key, history.last_seen, history_json)
            )
        # both statements are in one transaction: all of it is written or
        # none of it
        with self.connection:
            self.connection.executemany(
                "INSERT INTO channels VALUES (?,?,?) ON CONFLICT(key) DO UPDATE SET updated=excluded.updated, data=excluded.data",
                rows_to_write,
            )
            self.connection.executemany(
                "DELETE FROM channels WHERE key=?",
                ((history_key,) for history_key in keys_to_delete),
            )
        finder.changed_history_keys.clear()
        finder.deleted_history_keys.clear()
        self.saved_history_keys = keys_in_memory

    @staticmethod
    def _drop_expired_connections(finder: RepeatingConnectionFinder) -> None:
        """
        Removes from the finder the histories whose newest connection is
        older than retention_hours, and the connections older than that
        from the histories that stay.
        """
        oldest_time_to_keep = (
            finder.newest_flow_time - finder.settings.retention_hours * 3600
        )
        for histories in (finder.checked_histories, finder.short_histories):
            for history_key, history in list(histories.items()):
                if history.last_seen < oldest_time_to_keep:
                    del histories[history_key]
                    finder.mark_history_as_deleted(history_key)
                    continue
                dropped_any = False
                while (
                    history.connections
                    and history.connections[0].timestamp < oldest_time_to_keep
                ):
                    history.connections.popleft()
                    dropped_any = True
                if dropped_any:
                    finder.changed_history_keys.add(history_key)

    def close(self) -> None:
        """Closes the sqlite file and lets other processes use it."""
        if self.connection is not None:
            self.connection.close()
            self.connection = None
        if not self.lock_file.closed:
            self.lock_file.close()
