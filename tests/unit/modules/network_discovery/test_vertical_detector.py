"""Tests for how the vertical port scan detector decides."""

from unittest.mock import patch

import pytest

from tests.module_factory import ModuleFactory
from tests.unit.modules.network_discovery.test_horizontal_portscans import (
    conn,
    send,
)

TARGET = "198.51.100.1"


def get_evidence(module: object) -> list:
    """Returns every evidence the module has set so far, oldest first."""
    return [call.args[0] for call in module.db.set_evidence.call_args_list]


@pytest.mark.parametrize(
    "proto,history,state,highest_confidence",
    [
        # SYNs and udp with no answer can be confirmed
        ("tcp", "S", "S0", 1.0),
        ("udp", "D", "S0", 1.0),
        # flows without packet history, and FIN only probes, can't
        ("tcp", "", "S0", 0.45),
        ("tcp", "F", "SH", 0.65),
    ],
)
def test_confidence_after_100_failed_ports(
    proto: str, history: str, state: str, highest_confidence: float
) -> None:
    """Only probes we are sure about reach 100%, however many ports are tried."""
    module = ModuleFactory().create_vertical_portscan_obj()
    for i in range(100):
        send(
            module,
            conn(
                i,
                daddr=TARGET,
                dport=i + 1,
                proto=proto,
                history=history,
                state=state,
                starttime=1000 + i / 10000,
            ),
        )
    assert (
        max(e.confidence for e in get_evidence(module)) == highest_confidence
    )


def test_scan_that_keeps_going_is_reported_at_1000_and_10000_ports() -> None:
    """After 100% a new evidence is only set when the scan grows 10 times."""
    module = ModuleFactory().create_vertical_portscan_obj()
    with patch(
        "modules.network_discovery.vertical_portscan.time.monotonic",
        return_value=0,
    ):
        for i in range(12000):
            send(
                module,
                conn(i, daddr=TARGET, dport=i + 1, starttime=1000 + i / 10000),
            )
    evidence = get_evidence(module)
    assert [e.confidence for e in evidence[:3]] == [0.85, 0.95, 1.0]
    assert len(evidence) == 5
    assert all("approximately" in e.description for e in evidence[-2:])
    assert all(len(e.uid) <= 20 for e in evidence)
    # 12000 ports were not kept, and that is not reported as a hit limit
    candidate = next(iter(module.detector.candidates.values()))
    assert not candidate.failed_probe_per_port
    assert module.detector.dropped_due_to_memory_limit == 0
    # the list of slips P2P connections is cached, not read for every flow
    module.db.get_authenticated_p2p_connections.assert_called_once()


def test_retries_to_one_port_are_not_a_scan() -> None:
    """100 attempts to the same port count as one port."""
    module = ModuleFactory().create_vertical_portscan_obj()
    for i in range(100):
        send(
            module, conn(i, daddr=TARGET, dport=1, starttime=1000 + i / 10000)
        )
    module.db.set_evidence.assert_not_called()


def test_confirmed_scan_is_over_after_a_quiet_period() -> None:
    """Probes that come after the cooldown are judged from zero, at 85%."""
    module = ModuleFactory().create_vertical_portscan_obj()
    for i in range(100):
        send(
            module,
            conn(i, daddr=TARGET, dport=i + 1, starttime=1000 + i / 10000),
        )
    assert module.db.set_evidence.call_args.args[0].confidence == 1
    for i in range(10):
        send(
            module,
            conn(i, daddr=TARGET, dport=i + 1, starttime=1400 + i / 10000),
        )
    assert module.db.set_evidence.call_args.args[0].confidence == 0.85


def test_port_that_later_works_is_not_counted() -> None:
    """A successful retry removes the earlier failure on that port."""
    module = ModuleFactory().create_vertical_portscan_obj()
    for i in range(9):
        send(module, conn(i, daddr=TARGET, dport=i + 1))
    send(
        module,
        conn(
            0,
            daddr=TARGET,
            dport=1,
            history="ShADadFf",
            state="SF",
            sbytes=100,
            dbytes=100,
            starttime=1010,
        ),
    )
    send(module, conn(9, daddr=TARGET, dport=10, starttime=1011))
    module.db.set_evidence.assert_not_called()
    send(module, conn(10, daddr=TARGET, dport=11, starttime=1012))
    module.db.set_evidence.assert_called_once()


def test_slips_p2p_connections_are_not_counted() -> None:
    """A flow that belongs to a Slips P2P connection is not a failed port."""
    module = ModuleFactory().create_vertical_portscan_obj()
    module.db.get_authenticated_p2p_connections.return_value = [
        dict(
            local_ip="192.168.1.2",
            local_port=40000,
            remote_ip=TARGET,
            remote_port=1,
        )
    ]
    # the first of these 10 flows is the P2P connection
    for i in range(10):
        send(module, conn(i, daddr=TARGET, dport=i + 1))
    module.db.set_evidence.assert_not_called()
    send(module, conn(10, daddr=TARGET, dport=11))
    module.db.set_evidence.assert_called_once()


def test_ports_seen_on_different_interfaces_are_not_added_up() -> None:
    """8 ports on each of two interfaces are not a scan of 16 ports."""
    module = ModuleFactory().create_vertical_portscan_obj()
    for i in range(16):
        send(
            module,
            conn(
                i, daddr=TARGET, dport=i + 1, interface="a" if i < 8 else "b"
            ),
        )
    module.db.set_evidence.assert_not_called()


def test_memory_limits_are_respected() -> None:
    """Groups and ports over the limits are dropped, and the drop is counted."""
    module = ModuleFactory().create_vertical_portscan_obj(
        vertical_max_source_destination_pairs=2, vertical_max_ports=25
    )
    for dst in ("198.51.100.1", "198.51.100.2", "198.51.100.3"):
        for i in range(40):
            send(
                module,
                conn(
                    i,
                    daddr=dst,
                    dport=i + 1,
                    history="",
                    starttime=1000 + i / 10000,
                ),
            )
    assert len(module.detector.candidates) == 2
    assert all(
        len(candidate.failed_probe_per_port) <= 25
        for candidate in module.detector.candidates.values()
    )
    assert module.detector.dropped_due_to_memory_limit > 0


def test_horizontal_scan_does_not_use_up_the_vertical_groups() -> None:
    """12000 hosts tried on one port each are not followed as vertical scans."""
    module = ModuleFactory().create_vertical_portscan_obj()
    for i in range(12000):
        send(
            module,
            conn(
                i,
                daddr=f"198.18.{i//256}.{i%256}",
                dport=445,
                starttime=1000 + i / 10000,
            ),
        )
    module.db.set_evidence.assert_not_called()
    assert not module.detector.candidates
    assert (
        len(module.detector.first_failed_probes)
        <= 4 * module.settings.vertical_max_source_destination_pairs
    )
    assert module.detector.dropped_due_to_memory_limit == 0
