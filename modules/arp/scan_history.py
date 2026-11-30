"""
Saves the contacts learned by the ARP scan detector to disk, and loads
them back when slips starts.
"""

import fcntl
import json
import sqlite3
from pathlib import Path
from typing import Any

from .scan_detector import ARPScanDetector, SECONDS_PER_DAY

SUPPORTED_VERSIONS = (0, 1)


class ARPHistoryStore:
    """
    Keeps the contacts learned by the ARP scan detector in a small sqlite
    file, so slips still knows who talks to whom after a restart.

    Only one slips instance can use a file at a time. The file belongs to
    the ARP module only, so saving never waits for the main slips
    databases.
    """

    def __init__(self, path: Path) -> None:
        """
        Opens the contacts file, and creates it if it isn't there. Raises
        an error if another slips instance is already using it.

        Parameters:
            path: where the sqlite file is, or should be created.
        """
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # held for as long as this instance uses the file
        self.lock = path.with_suffix(path.suffix + ".lock").open("a")
        self.connection: sqlite3.Connection | None = None
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.connection = sqlite3.connect(path, timeout=0)
            path.chmod(0o600)

            self._check_version()
            self._create_tables()
        except BaseException:
            self.close()
            raise

    def _check_version(self) -> None:
        """
        Refuses a contacts file in a format this slips doesn't know, e.g.
        one written by a newer slips.
        """
        version = self.connection.execute("PRAGMA user_version").fetchone()[0]
        if version not in SUPPORTED_VERSIONS:
            raise ValueError("Unsupported ARP contact history version")

    def _create_tables(self) -> None:
        """
        Creates the contacts table if it's missing, and sets sqlite up so
        that its temp files stay small.
        """
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.execute("PRAGMA synchronous=NORMAL")
        self.connection.execute("PRAGMA wal_autocheckpoint=256")
        self.connection.execute("PRAGMA journal_size_limit=2097152")
        self.connection.execute(
            "CREATE TABLE IF NOT EXISTS contacts (id INTEGER PRIMARY KEY, "
            "updated REAL NOT NULL, data TEXT NOT NULL)"
        )
        self.connection.execute(
            "CREATE INDEX IF NOT EXISTS contact_age ON contacts(updated)"
        )
        self.connection.execute("PRAGMA user_version=1")
        self.connection.commit()

    def _read_recent_contacts(
        self, detector: ARPScanDetector, timestamp: float
    ) -> list[dict[str, Any]]:
        """
        Reads the saved contacts that aren't too old, and not more than
        the detector is allowed to keep. Rows that aren't valid json
        are skipped.

        Parameters:
            detector: the detector the contacts will be loaded into.
            timestamp: the current time.

        Returns:
            the contacts, most recently used first.
        """
        settings = detector.settings
        oldest_allowed = (
            timestamp - settings.scan_familiar_retention_days * SECONDS_PER_DAY
        )
        rows = self.connection.execute(
            "SELECT data FROM contacts WHERE updated >= ? AND updated "
            "<= ? ORDER BY updated DESC LIMIT ?",
            (oldest_allowed, timestamp, settings.scan_max_relationships),
        )
        contacts = []
        for (data,) in rows:
            try:
                contact = json.loads(data)
            except (ValueError, TypeError):
                continue
            if isinstance(contact, dict):
                contacts.append(contact)
        return contacts

    def load(self, detector: ARPScanDetector, timestamp: float) -> None:
        """
        Loads the saved contacts into the detector.

        Parameters:
            detector: the detector to load the contacts into.
            timestamp: the current time, used to skip old contacts.
        """
        contacts = self._read_recent_contacts(detector, timestamp)
        detector.restore_contacts(list(reversed(contacts)), timestamp)
        saved_count = self.connection.execute(
            "SELECT COUNT(*) FROM contacts"
        ).fetchone()[0]
        # if some saved contacts were skipped, the next save should
        # remove them from the file
        detector.dirty = saved_count != len(detector.contacts)

    def save(self, detector: ARPScanDetector, timestamp: float) -> None:
        """
        Replaces the saved contacts with the ones the detector has now.
        Nothing is written if they didn't change since the last save. If
        writing fails, the file keeps its old contents and the next save
        tries again.

        Parameters:
            detector: the detector to save the contacts of.
            timestamp: the current time, used to drop old contacts.
        """
        contacts = detector.export_contacts(timestamp)
        if not detector.dirty:
            return
        rows = [
            (
                contact["seen"],
                json.dumps(contact, separators=(",", ":"), allow_nan=False),
            )
            for contact in contacts
        ]
        with self.connection:
            self.connection.execute("DELETE FROM contacts")
            self.connection.executemany(
                "INSERT INTO contacts(updated,data) VALUES (?,?)", rows
            )
        detector.dirty = False

    def close(self) -> None:
        """Closes the contacts file and lets other instances use it."""
        if self.connection is not None:
            self.connection.close()
            self.connection = None
        if not self.lock.closed:
            self.lock.close()
