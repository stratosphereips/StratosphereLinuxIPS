"""Tests for reading Zeek flows."""

from datetime import datetime, timezone
from typing import Any

import pytest

from modules.anomaly_detection_services.service_connection_reader import (
    ServiceConnection,
)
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
    _module = ModuleFactory().create_anomaly_detection_services_obj()
    assert ServiceConnection.build_from_zeek_flow(flow(**changes)) is None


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
    _module = ModuleFactory().create_anomaly_detection_services_obj()
    connection = ServiceConnection.build_from_zeek_flow(flow(**changes))
    assert connection is not None
    assert (
        connection.server_replied,
        connection.is_accepted,
        connection.is_finished_normally,
    ) == (reply, accepted, complete)
