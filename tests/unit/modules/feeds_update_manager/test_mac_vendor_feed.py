"""Verify complete offline snapshots and preserve the previous feed on failure."""

import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from tests.module_factory import ModuleFactory


@pytest.mark.parametrize("chunk_size", [1, 17, 4096])
def test_mac_feed_preserves_unicode_brackets_and_all_block_sizes(
    tmp_path: Path, chunk_size: int
) -> None:
    """Decode split records and multibyte names without stripping name characters.

    Parameters:
        tmp_path: Isolated feed destination.
        chunk_size: Simulated network chunk length.
    """
    updater = ModuleFactory().create_update_manager_obj()
    updater.path_to_mac_db = str(tmp_path / "mac.json")
    entries = [
        {"macPrefix": prefix, "vendorName": "München [IoT] Inc."}
        for prefix in ("F0:4D:A2", "1C:87:76:D", "00:50:C2:00:0")
    ]
    payload = json.dumps(entries, ensure_ascii=False).encode()
    response = Mock()
    response.iter_content.return_value = [
        payload[index : index + chunk_size]
        for index in range(0, len(payload), chunk_size)
    ]
    assert updater._write_mac_db(response) == len(payload)
    assert [
        json.loads(line)
        for line in Path(updater.path_to_mac_db).read_text().splitlines()
    ] == entries


@pytest.mark.parametrize(
    "payload",
    [
        b"[]",
        b"<html>unavailable</html>",
        b'[{"macPrefix":"F0:4D:A2","vendorName":"Dell"}',
        b'[{"macPrefix":"F0:4D:A2","vendorName":"Dell"},]',
        b'[{"macPrefix":"F0:4D:A2","vendorName":"Dell"}]junk',
        b"[{}]",
    ],
)
def test_invalid_or_partial_feed_cannot_replace_the_offline_copy(
    tmp_path: Path, payload: bytes
) -> None:
    """Keep the last usable snapshot when a remote response is incomplete.

    Parameters:
        tmp_path: Isolated feed destination.
        payload: Failed or invalid response body.
    """
    updater = ModuleFactory().create_update_manager_obj()
    database = tmp_path / "mac.json"
    database.write_text("previous offline database\n")
    updater.path_to_mac_db = str(database)
    response = Mock()
    response.iter_content.return_value = [
        payload[index : index + 3] for index in range(0, len(payload), 3)
    ]
    with pytest.raises(ValueError):
        updater._write_mac_db(response)
    assert database.read_text() == "previous offline database\n"
    assert not list(tmp_path.glob("*.tmp"))
