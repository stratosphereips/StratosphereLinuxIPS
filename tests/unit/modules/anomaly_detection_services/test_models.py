"""Tests for reading Zeek flows and checking the module settings."""

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
import yaml

from modules.anomaly_detection_services.models import Observation, Settings
from tests.module_factory import ModuleFactory


def flow(day: int = 0, hour: int = 10, **changes: Any) -> dict:
    """Build a Zeek connection that starts on or after a known Monday.

    Parameters:
        day: Days after Monday 5 January 2026.
        hour: UTC hour of the connection.
        changes: Flow fields to override, e.g. a unique uid.

    Returns:
        The connection fields, as sent in the new_flow channel.
    """
    timestamp = (
        datetime(2026, 1, 5, tzinfo=timezone.utc).timestamp()
        + day * 86400
        + hour * 3600
    )
    return {
        "type_": "conn",
        "uid": f"flow-{day}-{hour}",
        "saddr": "192.0.2.10",
        "daddr": "192.0.2.20",
        "sport": 40000,
        "dport": 22,
        "proto": "tcp",
        "dur": 120,
        "starttime": timestamp,
        "state": "SF",
        "history": "ShADadFf",
        "spkts": 10,
        "dpkts": 10,
        "interface": "eth0",
        **changes,
    }


@pytest.mark.parametrize(
    "changes",
    [
        {"state": "OTH", "history": "Dd"},
        {"state": "SF", "history": "AdDTafF"},
        {"state": "SF", "history": "ShA^Dd"},
        {"proto": "icmp"},
        {"daddr": "224.0.0.251"},
        {"daddr": "255.255.255.255"},
        {"daddr": "ff02::1", "saddr": "fe80::1"},
        {"dmac": "ff:ff:ff:ff:ff:ff"},
        {"smac": "01:00:5e:00:00:01"},
        {"dport": 0},
        {"dur": "nan"},
        {"starttime": 1e30},
        {"starttime": -1},
        {"saddr": "bad"},
        {"type_": "ssl"},
        {"flow_source": "suricata"},
    ],
)
def test_unusable_flows_are_ignored(changes: dict) -> None:
    """Skip flows with no clear client and server, or with bad fields.

    Parameters:
        changes: Flow fields that make the flow unusable.
    """
    _module = ModuleFactory().create_service_anomaly_obj()
    assert Observation.from_zeek(flow(**changes)) is None


@pytest.mark.parametrize(
    "changes,reply,accepted,complete",
    [
        ({}, True, True, True),
        ({"state": "S1", "history": "ShA"}, True, True, False),
        ({"state": "S0", "history": "S", "dpkts": 0}, False, False, False),
        ({"state": "REJ", "history": "Sr"}, False, False, False),
        ({"state": "RSTR", "history": "Sr"}, False, False, False),
        ({"state": "RSTR", "history": "ShAr"}, True, True, False),
        ({"state": "SF", "history": "H^SADadFf"}, True, True, True),
        ({"proto": "udp", "history": "Dd"}, True, True, False),
        ({"proto": "udp", "dpkts": 0}, False, False, False),
        ({"daddr": "2001:db8::20", "saddr": "2001:db8::10"}, True, True, True),
    ],
)
def test_connection_outcome_is_read_from_flow(
    changes: dict, reply: bool, accepted: bool, complete: bool
) -> None:
    """Tell answered, established and finished connections apart.

    Parameters:
        changes: Flow fields to override.
        reply: Whether the server answered.
        accepted: Whether the connection can be learned as normal.
        complete: Whether its duration can be compared.
    """
    _module = ModuleFactory().create_service_anomaly_obj()
    observation = Observation.from_zeek(flow(**changes))
    assert observation is not None
    assert (
        observation.service_reply,
        observation.accepted,
        observation.complete,
    ) == (reply, accepted, complete)


@pytest.mark.parametrize(
    "name,value",
    [
        ("mode", "wrong"),
        ("timezone", "Not/A_Timezone"),
        ("detect_new_services", "true"),
        ("max_clients", 1.5),
        ("training_hours", "nan"),
        ("training_hours", -1),
        ("max_services", 0),
        ("max_clients", 99999999),
        ("duration_ratio", 0),
        ("time_probability_threshold", 0),
        ("time_min_concentration", 1.1),
        ("duration_min_samples", 9999),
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
        factory.create_service_anomaly_obj(**{name: value})


def test_shipped_config_matches_default_settings() -> None:
    """The values in config/slips.yaml are the same as the code defaults."""
    module = ModuleFactory().create_service_anomaly_obj()
    shipped = yaml.safe_load(Path("config/slips.yaml").read_text())[
        module.name
    ]
    module.conf.read_configuration.side_effect = (
        lambda section, key, default: shipped.get(key, default)
    )
    assert Settings.from_config(module.conf) == module.settings
