"""Saves and restores the backup copy of the local whitelist."""

# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import fcntl
import os
import shutil
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional


class WhitelistBackup:
    """
    Keeps a backup copy of the whitelist next to it
    (<whitelist file>.bak), and restores the whitelist from it.
    """

    @classmethod
    def get_whitelist_backup_path(cls, local_path: str) -> Path:
        """
        Parameters:
            local_path: path of the whitelist.

        Returns:
            Path of the backup copy of the whitelist. It sits next to the
            whitelist, e.g. config/whitelist.conf.bak
        """
        path = Path(local_path)
        return path.with_name(path.name + ".bak")

    @classmethod
    def _copy_file_safely(cls, source: Path, destination: Path) -> None:
        """
        Copies source to destination. The copy is written to a temp file
        first and then renamed, so if slips is killed halfway the destination
        is never left half written.

        Parameters:
            source: the file to copy.
            destination: where to copy it to. Replaced if it exists.
        """
        with tempfile.NamedTemporaryFile(
            dir=destination.parent, delete=False
        ) as handle:
            temporary = Path(handle.name)
        try:
            shutil.copy2(source, temporary)
            os.replace(temporary, destination)
        finally:
            temporary.unlink(missing_ok=True)

    @classmethod
    def backup_local_whitelist(cls, path: Path) -> None:
        """
        Copies the whole whitelist to its backup file, replacing the old
        backup.

        Parameters:
            path: path of an existing whitelist.
        """
        cls._copy_file_safely(path, cls.get_whitelist_backup_path(str(path)))

    @classmethod
    def read_web_managed_lines(cls, path: Path) -> set[str]:
        """
        Reads the rules that were added from the web interface. They are
        kept in their own section of the whitelist, between a "Begin" and an
        "End" comment. Comments and disabled rules are skipped.

        Parameters:
            path: the whitelist, or its backup copy.

        Returns:
            The rule lines, or an empty set if the file has no such section.
        """
        lines = path.read_text(encoding="utf-8").splitlines()
        start = "; Begin rules added from the Slips web interface"
        end = "; End rules added from the Slips web interface"
        if start not in lines or end not in lines:
            return set()
        first = lines.index(start) + 1
        last = lines.index(end, first)
        return {
            line.strip()
            for line in lines[first:last]
            if line.strip() and not line.lstrip().startswith((";", "#"))
        }

    @classmethod
    def _has_lost_web_rules(cls, path: Path, backup: Path) -> bool:
        """
        Parameters:
            path: path of the whitelist.
            backup: path of its backup copy.

        Returns:
            True if the backup has rules added from the web interface that
            are no longer in the whitelist.
        """
        return backup.is_file() and bool(
            cls.read_web_managed_lines(backup)
            - cls.read_web_managed_lines(path)
        )

    @classmethod
    @contextmanager
    def _lock_whitelist(cls, path: Path) -> Iterator[None]:
        """
        Holds the lock of the given whitelist until the with block ends, so
        that two processes never back it up or restore it at the same time.

        Parameters:
            path: path of the whitelist.
        """
        lock_path = path.with_name(path.name + ".lock")
        with lock_path.open("a", encoding="utf-8") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield

    @classmethod
    def restore_whitelist_file_from_backup(cls, local_path: str) -> Path:
        """Bring back a deleted whitelist so Slips never runs without it.

        Slips keeps a backup copy next to your whitelist, named
        <whitelist file>.bak (e.g. config/whitelist.conf.bak). It is saved when
        Slips shuts down, and used here to restore the file if it's missing.
        Slips stops with an error if the whitelist and its backup are both
        gone, or if the backup has web-interface rules the whitelist lost.

        Parameters:
            local_path: Path configured for the local whitelist.

        Returns:
            Existing or restored whitelist path.
        """
        path = Path(local_path)
        backup = cls.get_whitelist_backup_path(local_path)
        with cls._lock_whitelist(path):
            if not path.exists():
                if not backup.is_file():
                    raise FileNotFoundError(
                        f"Configured local whitelist {path} is missing and "
                        f"there is no recovery copy at {backup}. "
                        "Slips will not start without its whitelist."
                    )
                cls._copy_file_safely(backup, path)
            if not path.is_file():
                raise ValueError(
                    f"Configured local whitelist {path} is not a file"
                )
            if cls._has_lost_web_rules(path, backup):
                raise ValueError(
                    f"Configured local whitelist {path} has lost web-managed "
                    f"rules preserved in {backup}. Restore those rules before "
                    "starting Slips; the backup has not been overwritten."
                )
        return path

    @classmethod
    def backup_whitelist_file(cls, local_path: str) -> Optional[Path]:
        """Save a backup copy of your whitelist, to restore it if deleted.

        Called when Slips shuts down. The copy is saved next to the whitelist,
        named <whitelist file>.bak (e.g. config/whitelist.conf.bak). It is not
        saved if the whitelist file is missing, or if the existing backup holds
        web-interface rules the whitelist lost, so those rules are never
        erased.

        Parameters:
            local_path: Path configured for the local whitelist.

        Returns:
            Path of the backup, or None if there was no whitelist to back up.
        """
        path = Path(local_path)
        if not path.is_file():
            return None
        backup = cls.get_whitelist_backup_path(local_path)
        with cls._lock_whitelist(path):
            if cls._has_lost_web_rules(path, backup):
                raise ValueError(
                    f"Configured local whitelist {path} has lost web-managed "
                    f"rules preserved in {backup}. The backup was not "
                    "overwritten."
                )
            cls.backup_local_whitelist(path)
        return backup
