"""Saves the channels of the beaconing detector to a sqlite file, so that
slow beacons are still found after slips restarts."""

import fcntl
import json
import sqlite3
from pathlib import Path

from .detector import BeaconEngine


class ConnectionHistoryStore:
    """
    Reads and writes the channels of a BeaconEngine in a sqlite file.

    What it does:
    - Saves each channel (the connections between one source and one
      destination) as one row, and loads them back into a new BeaconEngine.
    - Writes only the channels that changed, and removes the ones that
      expired or were dropped.

    Why it exists:
    - The BeaconEngine keeps its channels only in memory. Slow beacons
      (for example one connection per hour) need hours or days of history,
      so without this file every restart of slips would throw that history
      away and the beacon would have to be learned again.

    Where the file is:
    - On live traffic it is inside the permanent dir, so it survives
      restarts. When reading a file or PCAP it is inside the output dir,
      so what is learned there does not leak into the live data.
    - Only one process can use it at a time (see the lock in __init__).
    - It is a different file than the main slips sqlite db.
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
            # keys of the channels that are in the file right now
            self.saved_channel_keys = {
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
        Creates the channels table if this is a new file. The table has
        one row per channel:
        - key: the channel key.
        - updated: start time of the newest connection of the channel.
        - data: the json of get_channel_snapshot().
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

    def load(self, detector: BeaconEngine, now: float) -> None:
        """
        Reads the saved channels into the detector. Channels with no
        connection in the last retention_hours are skipped, and when
        there are more channels than the detector can hold, the newest
        ones are used.

        Parameters:
            detector: a new detector with no channels yet.
            now: the current time as a unix timestamp.
        """
        settings = detector.settings
        saved_rows = self.connection.execute(
            "SELECT key, data FROM channels WHERE updated >= ? ORDER BY updated DESC LIMIT ?",
            (
                now - settings.retention_hours * 3600,
                settings.max_channels + settings.max_candidates,
            ),
        )
        detector.restore(
            [
                (channel_key, json.loads(channel_json))
                for channel_key, channel_json in saved_rows
            ]
        )

    def save(self, detector: BeaconEngine) -> None:
        """
        Writes the channels that changed since the last save, and deletes
        from the file the channels the detector no longer has.
        Before that, it drops from the detector the channels and
        connections that are older than retention_hours.
        If the write fails, the detector still remembers what changed, so
        the next save tries again.
        """
        self._drop_expired_connections(detector)
        keys_in_memory = detector.channels.keys() | detector.candidates.keys()
        # also delete what is in the file but not in memory anymore, in
        # case the detector lost track of some of its deleted channels
        keys_to_delete = detector.deleted_channel_keys | (
            self.saved_channel_keys - keys_in_memory
        )
        if not detector.changed_channel_keys and not keys_to_delete:
            return
        rows_to_write = []
        for channel_key in detector.changed_channel_keys:
            if channel_key not in keys_in_memory:
                continue
            channel = (
                detector.channels.get(channel_key)
                or detector.candidates[channel_key]
            )
            channel_json = json.dumps(
                detector.get_channel_snapshot(channel_key),
                separators=(",", ":"),
                allow_nan=False,
            )
            rows_to_write.append(
                (channel_key, channel.last_seen, channel_json)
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
                ((channel_key,) for channel_key in keys_to_delete),
            )
        detector.changed_channel_keys.clear()
        detector.deleted_channel_keys.clear()
        self.saved_channel_keys = keys_in_memory

    @staticmethod
    def _drop_expired_connections(detector: BeaconEngine) -> None:
        """
        Removes from the detector the channels whose newest connection is
        older than retention_hours, and the connections older than that
        from the channels that stay.
        """
        oldest_time_to_keep = (
            detector.newest_flow_time
            - detector.settings.retention_hours * 3600
        )
        for channels in (detector.channels, detector.candidates):
            for channel_key, channel in list(channels.items()):
                if channel.last_seen < oldest_time_to_keep:
                    del channels[channel_key]
                    detector.mark_channel_deleted(channel_key)
                    continue
                dropped_any = False
                while (
                    channel.connections
                    and channel.connections[0].timestamp < oldest_time_to_keep
                ):
                    channel.connections.popleft()
                    dropped_any = True
                if dropped_any:
                    detector.changed_channel_keys.add(channel_key)

    def close(self) -> None:
        """Closes the sqlite file and lets other processes use it."""
        if self.connection is not None:
            self.connection.close()
            self.connection = None
        if not self.lock_file.closed:
            self.lock_file.close()
