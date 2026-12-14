"""Verify offline coverage and refresh without online vendor lookups."""

import json
from pathlib import Path

import pytest

from tests.module_factory import ModuleFactory


@pytest.mark.parametrize(
    "address,expected",
    [
        ("F0:4D:A2:AE:F1:87", "Dell Inc."),
        ("f04d.a2ae.f187", "Dell Inc."),
        ("F0-4D-A2-AE-F1-87", "Dell Inc."),
        ("F04DA2AEF187", "Dell Inc."),
        ("00:50:C2:00:00:01", "Specific small vendor"),
        ("1C:87:76:D0:00:01", "Specific medium vendor"),
        ("02:00:00:00:00:01", None),
        ("ff:ff:ff:ff:ff:ff", None),
        ("invalid", None),
    ],
)
def test_lookup_uses_specific_assignments_offline(
    tmp_path: Path, address: str, expected: str | None
) -> None:
    """Use MA-S/IAB and MA-M assignments before their shared MA-L parent.

    Parameters:
        tmp_path: Isolated vendor database.
        address: Hardware address in a supported notation.
        expected: Most specific vendor or no public manufacturer.
    """
    utilities = ModuleFactory().create_utils_obj()
    database = tmp_path / "mac.json"
    assignments = [
        ("F0:4D:A2", "Dell Inc."),
        ("00:50:C2", "Parent owner"),
        ("00:50:C2:00:0", "Specific small vendor"),
        ("1C:87:76", "Parent owner"),
        ("1C:87:76:D", "Specific medium vendor"),
        ("02:00:00", "Must not identify a private address"),
    ]
    database.write_text(
        "".join(
            json.dumps({"macPrefix": prefix, "vendorName": vendor}) + "\n"
            for prefix, vendor in assignments
        )
    )
    assert (
        utilities.get_mac_vendor_from_mac_addr(address, str(database))
        == expected
    )


def test_atomic_feed_replacement_invalidates_cached_index(
    tmp_path: Path,
) -> None:
    """A running reader discovers new assignments after the feed is replaced.

    Parameters:
        tmp_path: Isolated vendor database directory.
    """
    utilities = ModuleFactory().create_utils_obj()
    database = tmp_path / "mac.json"
    database.write_text(
        json.dumps({"macPrefix": "00:11:22", "vendorName": "Previous vendor"})
        + "\n"
    )
    assert (
        utilities.get_mac_vendor_from_mac_addr(
            "F0:4D:A2:AE:F1:87", str(database)
        )
        is None
    )
    replacement = tmp_path / "replacement.json"
    replacement.write_text(
        json.dumps({"macPrefix": "F0:4D:A2", "vendorName": "Dell Inc."}) + "\n"
    )
    replacement.replace(database)
    assert (
        utilities.get_mac_vendor_from_mac_addr(
            "F0:4D:A2:AE:F1:87", str(database)
        )
        == "Dell Inc."
    )
    database.unlink()
    with pytest.raises(OSError):
        utilities.get_mac_vendor_from_mac_addr(
            "F0:4D:A2:AE:F1:87", str(database)
        )
