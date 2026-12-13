"""Recover host vendors from the offline registry after enrichment expires."""

from unittest.mock import Mock

import pytest

from modules.web_interface.server import RunDataReader
from tests.module_factory import ModuleFactory


@pytest.mark.parametrize("cached_vendor", [None, "", "Unknown"])
def test_host_identity_recovers_vendor_from_offline_database(
    mocker, cached_vendor: str | None
) -> None:
    """The known host MAC is enough even when Redis has no vendor.

    Parameters:
        mocker: Isolated permanent host store and offline registry.
        cached_vendor: Missing vendor metadata.
    """
    _factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader._get_networks_of_saved_host_names = Mock(return_value=[])
    mocker.patch(
        "modules.web_interface.server.run_read_only_host_profiles_query",
        return_value={},
    )
    lookup = mocker.patch(
        "modules.web_interface.server.utils.get_mac_vendor_from_mac_addr",
        return_value="Dell Inc.",
    )
    hosts = [
        {
            "ip": "192.168.1.175",
            "scope": "local",
            "mac": "f0:4d:a2:ae:f1:87",
            "mac_vendor": cached_vendor,
        }
    ]
    reader._restore_host_identities(hosts, {})
    assert hosts[0]["mac_vendor"] == "Dell Inc."
    lookup.assert_called_once_with("f0:4d:a2:ae:f1:87")


def test_unreadable_offline_database_does_not_break_host_inventory(
    mocker,
) -> None:
    """A missing snapshot must not turn a host page into an error.

    Parameters:
        mocker: Isolated missing registry file.
    """
    _factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader._get_networks_of_saved_host_names = Mock(return_value=[])
    mocker.patch(
        "modules.web_interface.server.run_read_only_host_profiles_query",
        return_value={},
    )
    mocker.patch(
        "modules.web_interface.server.utils.get_mac_vendor_from_mac_addr",
        side_effect=FileNotFoundError(),
    )
    hosts = [{"ip": "192.168.1.175", "mac": "f0:4d:a2:ae:f1:87"}]
    reader._restore_host_identities(hosts, {})
    assert not hosts[0].get("mac_vendor")
