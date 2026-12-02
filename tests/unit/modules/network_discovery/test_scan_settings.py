"""Tests for reading and checking the network_discovery settings."""

from pathlib import Path
from unittest.mock import Mock

import pytest
import yaml

from modules.network_discovery.scan_settings import ScanSettings
from tests.module_factory import ModuleFactory


@pytest.mark.parametrize("option,value", [
    # out of range
    ("horizontal_fast_min_targets", 0),
    ("horizontal_min_failure_ratio", 0.1),
    ("vertical_window_seconds", 0),
    ("dhcp_min_addresses", 101),
    # not a number, or not a whole number where one is needed
    ("horizontal_fast_min_targets", 10.1),
    ("horizontal_fast_window_seconds", float("nan")),
    ("horizontal_max_source_port_pairs", True),
    ("dhcp_icmp_max_sources", True),
    ("horizontal_alert_cooldown_seconds", "300"),
    # fine alone, but too small for the other settings
    ("horizontal_max_targets", 10),
    ("horizontal_slow_window_seconds", 1),
    ("vertical_max_ports", 5),
])
def test_invalid_settings_are_refused(option: str, value: object) -> None:
    """The module doesn't start with a setting it can't work with."""
    with pytest.raises(ValueError):
        ModuleFactory().create_horizontal_portscan_obj(**{option: value})


def test_load_from_config_uses_defaults_for_missing_settings() -> None:
    """Settings are read from the network_discovery section of the config."""
    conf = Mock()
    conf.read_configuration.side_effect = lambda section, name, default: (
        50 if name == "horizontal_fast_min_targets" else default
    )
    settings = ScanSettings.load_from_config(conf)
    assert settings.horizontal_fast_min_targets == 50
    assert settings.horizontal_slow_min_targets == ScanSettings().horizontal_slow_min_targets
    sections = {call.args[0] for call in conf.read_configuration.call_args_list}
    assert sections == {"network_discovery"}


def test_slips_yaml_has_the_same_defaults_as_the_code() -> None:
    """The values shipped in config/slips.yaml are valid and match ScanSettings."""
    options = yaml.safe_load(Path("config/slips.yaml").read_text())["network_discovery"]
    settings = ScanSettings(**options)
    settings.validate()
    assert settings == ScanSettings()
