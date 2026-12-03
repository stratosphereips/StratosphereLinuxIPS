"""Tests for reading the module options from slips.yaml."""

from pathlib import Path

import pytest
import yaml

from modules.anomaly_detection_services.detection_settings_reader import (
    ServiceAnomalySettings,
)
from tests.module_factory import ModuleFactory


@pytest.mark.parametrize(
    "name,value",
    [
        ("mode", "wrong"),
        ("timezone", "Not/A_Timezone"),
        ("detect_new_services", "true"),
        ("max_clients_kept_in_memory", 1.5),
        ("training_hours", "nan"),
        ("training_hours", -1),
        ("max_services_kept_in_memory", 0),
        ("max_clients_kept_in_memory", 99999999),
        ("unusual_duration_min_times_longer_or_shorter", 0),
        ("unusual_hour_probability_threshold", 0),
        ("unusual_hour_min_routine_strength", 1.1),
        ("unusual_duration_min_connections", 9999),
    ],
)
def test_invalid_setting_is_rejected(name: str, value: object) -> None:
    """The module refuses to start with a wrong or out-of-range setting.

    Parameters:
        name: Setting name.
        value: Invalid value.
    """
    factory = ModuleFactory()
    with pytest.raises((ValueError, KeyError)):
        factory.create_anomaly_detection_services_obj(**{name: value})


def test_shipped_config_matches_default_settings() -> None:
    """The values in config/slips.yaml are the same as the code defaults."""
    module = ModuleFactory().create_anomaly_detection_services_obj()
    shipped = yaml.safe_load(Path("config/slips.yaml").read_text())[
        module.name
    ]
    module.conf.read_configuration.side_effect = (
        lambda section, key, default: shipped.get(key, default)
    )
    assert (
        ServiceAnomalySettings.read_from_config(module.conf) == module.settings
    )
