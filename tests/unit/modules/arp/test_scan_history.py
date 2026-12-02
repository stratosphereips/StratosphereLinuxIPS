"""Tests for saving the ARP familiar neighbours to disk and loading them."""

import json
import sqlite3
from pathlib import Path
import pytest

from modules.arp.scan_history import ARPHistoryStore
from tests.module_factory import ModuleFactory
from tests.unit.modules.arp.test_scan_detector import train, burst


def count_saved_contacts(store: ARPHistoryStore) -> int:
    """Returns how many contacts are in the file of the given store."""
    return store.connection.execute(
        "SELECT COUNT(*) FROM contacts"
    ).fetchone()[0]


def test_familiar_neighbours_survive_a_restart(tmp_path: Path) -> None:
    """
    Neighbours saved by one detector are still familiar to a new detector
    that loads the same file, and are removed from the file once they
    are too old.
    """
    factory = ModuleFactory()
    path = tmp_path / "contacts.sqlite"
    detector = factory.create_arp_scan_detector(scan_familiar_retention_days=1)
    train(detector, list(range(1, 16)))
    store = ARPHistoryStore(path)
    store.save(detector, 1000)
    store.close()

    restarted = factory.create_arp_scan_detector(scan_familiar_retention_days=1)
    store = ARPHistoryStore(path)
    try:
        store.load(restarted, 1000)
        assert burst(restarted, list(range(1, 16))) == []

        # more than one day later
        store.save(restarted, 90000)
        assert count_saved_contacts(store) == 0
    finally:
        store.close()


def test_failed_save_loses_nothing(tmp_path: Path) -> None:
    """
    When the file is locked the save fails, the old file is left as it
    was, and the next save writes everything.
    """
    detector = ModuleFactory().create_arp_scan_detector()
    path = tmp_path / "contacts.sqlite"
    store = ARPHistoryStore(path)
    train(detector, [1])
    store.save(detector, 1000)
    other_connection = sqlite3.connect(path, timeout=0)
    try:
        train(detector, [2])
        other_connection.execute("BEGIN IMMEDIATE")
        with pytest.raises(sqlite3.OperationalError):
            store.save(detector, 1000)
        # still marked as having unsaved changes
        assert detector.dirty

        other_connection.rollback()
        store.save(detector, 1000)
        assert not detector.dirty
        # each connection is learned in both directions
        assert count_saved_contacts(store) == 4
    finally:
        other_connection.close()
        store.close()


def test_file_can_only_be_opened_by_one_store(tmp_path: Path) -> None:
    """A second Slips can't open a contacts file that is already in use."""
    path = tmp_path / "contacts.sqlite"
    first = ARPHistoryStore(path)
    try:
        with pytest.raises(BlockingIOError):
            ARPHistoryStore(path)
        # the first store still works
        assert count_saved_contacts(first) == 0
    finally:
        first.close()


def test_load_skips_broken_rows_and_respects_the_limit(tmp_path: Path) -> None:
    """
    Rows that are not valid contacts or are dated in the future are
    skipped, and no more than scan_max_relationships contacts are loaded.
    """
    factory = ModuleFactory()
    detector = factory.create_arp_scan_detector(scan_max_relationships=4)
    train(detector, list(range(1, 10)))
    store = ARPHistoryStore(tmp_path / "contacts.sqlite")
    try:
        store.save(detector, 1000)
        store.connection.executemany(
            "INSERT INTO contacts(updated,data) VALUES (?,?)",
            [
                (500, "not-json"),
                (500, json.dumps({"invalid": True})),
                (99999, "{}"),
            ],
        )
        store.connection.commit()

        restarted = factory.create_arp_scan_detector(scan_max_relationships=4)
        store.load(restarted, 1000)

        assert len(restarted.contacts) <= 4
        assert all(
            contact.seen <= 1000 for contact in restarted.contacts.values()
        )
    finally:
        store.close()


def test_too_old_contacts_are_not_loaded_and_get_deleted(
    tmp_path: Path,
) -> None:
    """
    Contacts older than the retention time are not loaded, and the next
    save removes them from the file.
    """
    factory = ModuleFactory()
    detector = factory.create_arp_scan_detector(scan_familiar_retention_days=1)
    train(detector, [1, 2])
    store = ARPHistoryStore(tmp_path / "contacts.sqlite")
    try:
        store.save(detector, 1000)

        restarted = factory.create_arp_scan_detector(
            scan_familiar_retention_days=1
        )
        store.load(restarted, 90000)
        assert not restarted.contacts

        store.save(restarted, 90000)
        assert count_saved_contacts(store) == 0
    finally:
        store.close()
