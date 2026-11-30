"""Tests for reading which side started a connection from Zeek's history."""

import pytest

from slips_files.common.flow_direction import (
    is_tcp_initiator_known,
    get_zeek_history_in_final_direction,
)


@pytest.mark.parametrize("history,normalized", [
    ("ShADadFf", "ShADadFf"),
    ("^ShADadFf", "^ShADadFf"),
    ("H^SADadFf", "h^SADadFf"),
    ("Hs^ADdFf", "hS^ADdFf"),
    ("ShA^Dd", "sHa^Dd"),
    ("S^A^h", "S^a^h"),
    ("AdDTafF", "AdDTafF"),
])
def test_get_zeek_history_in_final_direction(
    history: str, normalized: str
) -> None:
    """Letters written before Zeek swapped the two sides get their case fixed."""
    assert get_zeek_history_in_final_direction(history) == normalized


@pytest.mark.parametrize("proto,history,known", [
    ("tcp", "ShADadFf", True),
    ("TCP", "Sr", True),
    ("tcp", "^ShA", True),
    ("tcp", "H^ADadFf", True),
    ("tcp", "Hs^ADdFf", True),
    ("tcp", "hADadFf", True),
    ("tcp", "ShA^Dd", False),
    ("tcp", "AdDTafF", False),
    ("tcp", "^AdDTafF", False),
    ("tcp", "S^", False),
    ("tcp", "", False),
    ("tcp", "-", False),
    ("tcp", 123, False),
    ("tcp", None, True),
    ("udp", "Dd", True),
    ("icmp", "", True),
])
def test_is_tcp_initiator_known(
    proto: str, history: str | None, known: bool
) -> None:
    """
    We only know who started a TCP connection when its handshake was seen.
    Flows that aren't TCP or have no history are always trusted.
    """
    assert is_tcp_initiator_known(proto, history) is known
