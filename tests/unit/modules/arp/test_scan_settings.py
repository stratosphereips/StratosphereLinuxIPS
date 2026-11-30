"""Tests for reading and checking the ARP scan settings."""

from dataclasses import fields
from unittest.mock import Mock
import pytest

from modules.arp.scan_settings import ARP_SCAN_EXPLANATIONS, ARPScanSettings
from tests.module_factory import ModuleFactory


@pytest.mark.parametrize(
    "name,value",
    [
        # out of the allowed range
        ("scan_window_seconds", 0),
        ("scan_min_unfamiliar_ratio", 1.1),
        ("scan_checkpoint_seconds", 0),
        ("scan_max_relationships", 0),
        # not a number
        ("scan_window_seconds", float("nan")),
        ("scan_min_targets", True),
        ("scan_min_unfamiliar_ratio", "0.8"),
        # must be a whole number
        ("scan_max_sources", 1.5),
        # lower than scan_broad_targets (32)
        ("scan_max_targets", 10),
        # lower than scan_min_unfamiliar_targets (10)
        ("scan_broad_targets", 9),
    ],
)
def test_invalid_settings_are_refused(name: str, value: object) -> None:
    """A wrong value in the config stops the detector from starting."""
    with pytest.raises(ValueError):
        ModuleFactory().create_arp_scan_detector(**{name: value})


def test_settings_are_read_from_the_arp_section() -> None:
    """
    Values set in the arp section of the config are used, and the
    settings that are not there keep their defaults.
    """
    conf = Mock()
    conf.read_configuration.side_effect = lambda section, name, default: (
        60 if name == "scan_window_seconds" else default
    )

    settings = ARPScanSettings.load_from_config(conf)

    assert settings.scan_window_seconds == 60
    assert settings.scan_min_unfamiliar_targets == 10
    sections_read = {
        call.args[0] for call in conf.read_configuration.call_args_list
    }
    assert sections_read == {"arp"}


def test_every_arp_setting_is_explained_in_the_web_interface() -> None:
    """The Configuration tab shows an explanation for each arp setting."""
    from modules.web_interface.server import RunDataReader

    setting_names = {setting.name for setting in fields(ARPScanSettings)}
    assert set(ARP_SCAN_EXPLANATIONS) == setting_names
    for name in setting_names:
        shown = RunDataReader._setting_explanation("arp", name)
        assert shown == ARP_SCAN_EXPLANATIONS[name]
