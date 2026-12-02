"""Tests for the evidence of horizontal port scans."""

from unittest.mock import patch

import pytest

from modules.network_discovery.scan_detector import ScanFlow
from slips_files.core.structures.evidence import (
    EvidenceType,
    ProfileID,
    ThreatLevel,
    TimeWindow,
)
from tests.module_factory import ModuleFactory

# a connection that worked and carried data in both directions
SUCCESSFUL = dict(history="ShADadFf", state="SF", sbytes=200, dbytes=200)


def conn(index: int, **changes: object) -> dict:
    """
    Returns a TCP SYN to port 443 that got no answer, the way flows are
    sent in the new_flow channel.

    Parameters:
        index: makes the destination IP, source port, uid and start time
            of each flow different.
        changes: the fields of the flow to change.
    """
    flow = dict(
        uid=f"uid-{index}",
        saddr="192.168.1.2",
        daddr=f"10.0.0.{index + 1}",
        sport=40000 + index,
        dport=443,
        proto="tcp",
        starttime=1000 + index,
        dur=0,
        state="S0",
        history="S",
        spkts=1,
        dpkts=0,
        sbytes=0,
        dbytes=0,
    )
    flow.update(changes)
    return flow


def send(module: object, flow: dict, window: int = 0) -> None:
    """
    Gives a flow to a port scan check, in the profile of its source IP.

    Parameters:
        module: the HorizontalPortscan or VerticalPortscan to use.
        flow: the flow to check, see conn().
        window: the number of the timewindow the flow is in.
    """
    module.check(ProfileID(ip=flow["saddr"]), TimeWindow(number=window), flow)


@pytest.mark.parametrize(
    "state,history,spkts,dpkts,sbytes,dbytes,duration",
    [
        # a FIN that is sent again and again
        ("SH", "F", 4, 0, 0, 0, 3.4),
        ("SH", "AF", 3, 0, 0, 0, 3),
        # an ACK or a FIN answered by a reset
        ("RSTRH", "Ar", 1, 1, 0, 0, 0.05),
        ("RSTR", "Fr", 1, 1, 0, 0, 0.01),
        # data then a FIN, with no answer
        ("SH", "DTF", 8, 0, 63, 0, 3.2),
        # a FIN that was acked
        ("SH", "Fa", 1, 1, 0, 0, 0.01),
        # the middle of a connection with data in both directions
        ("OTH", "Dd", 8, 8, 500, 600, 30),
        # a SYN that zeek decided was sent by the destination
        ("S0", "S^", 1, 0, 0, 0, 0),
    ],
)
def test_leftovers_of_old_connections_are_not_a_scan(
    state: str,
    history: str,
    spkts: int,
    dpkts: int,
    sbytes: int,
    dbytes: int,
    duration: float,
) -> None:
    """Flows to 30 IPs that have no new SYN from the source set no evidence."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(30):
        send(
            module,
            conn(
                i,
                state=state,
                history=history,
                spkts=spkts,
                dpkts=dpkts,
                sbytes=sbytes,
                dbytes=dbytes,
                dur=duration,
            ),
        )
    module.db.set_evidence.assert_not_called()
    module.db.mark_ip_as_port_scanner.assert_not_called()


@pytest.mark.parametrize(
    "state,history,threat_level",
    [
        # SYNs with no answer
        ("S0", "S", ThreatLevel.HIGH),
        # the same, in a flow that zeek reversed
        ("S0", "^S", ThreatLevel.HIGH),
        # SYNs answered by a reset
        ("REJ", "Sr", ThreatLevel.HIGH),
        # connections opened and closed without sending data
        ("SF", "ShAFf", ThreatLevel.MEDIUM),
        # one ACK or one FIN with no answer
        ("OTH", "A", ThreatLevel.MEDIUM),
        ("SH", "F", ThreatLevel.MEDIUM),
    ],
)
def test_scan_sets_one_evidence(
    state: str, history: str, threat_level: ThreatLevel
) -> None:
    """
    10 probes to 10 IPs set one evidence, even when they are the first
    flows slips sees and are split over two timewindows.
    """
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(10):
        send(module, conn(i, state=state, history=history), window=i // 5)

    module.db.set_evidence.assert_called_once()
    evidence = module.db.set_evidence.call_args.args[0]
    assert evidence.evidence_type == EvidenceType.HORIZONTAL_PORT_SCAN
    assert evidence.threat_level == threat_level
    assert evidence.profile.ip == "192.168.1.2"
    # the timewindow and the timestamp of the last probe
    assert evidence.timewindow.number == 1
    assert evidence.timestamp == 1009
    assert len(evidence.uid) == 10
    assert "within 60 seconds" in evidence.description


def test_scan_done_in_less_than_a_second_is_detected() -> None:
    """A fast scan is reported at its 10th probe, not at the next flow."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(10):
        send(module, conn(i, starttime=1000 + i / 10000))
    module.db.set_evidence.assert_called_once()


@pytest.mark.parametrize("packets", [1, 1000])
def test_retries_and_packets_do_not_count_as_targets(packets: int) -> None:
    """
    100 flows to the same IP are one target. The number of packets
    doesn't change the confidence of the scan either.
    """
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(100):
        send(module, conn(i, daddr="10.0.0.1", spkts=packets))
    module.db.set_evidence.assert_not_called()

    for i in range(1, 10):
        send(module, conn(i, starttime=1100 + i, spkts=packets))
    evidence = module.db.set_evidence.call_args.args[0]
    assert evidence.confidence == 0.85
    assert len(evidence.uid) == 10


def test_failed_reconnections_to_used_ips_are_not_a_scan() -> None:
    """IPs the source just connected to successfully aren't new targets."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(30):
        send(module, conn(i, **SUCCESSFUL))
    for i in range(30):
        send(module, conn(i, uid=f"retry-{i}", starttime=1100 + i))
    module.db.set_evidence.assert_not_called()


def test_retry_that_works_removes_the_failed_target() -> None:
    """9 failed targets plus one that worked on the second try is no scan."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(9):
        send(module, conn(i))
    send(module, conn(0, uid="retry-that-works", starttime=1010, **SUCCESSFUL))
    send(module, conn(9, starttime=1011))
    module.db.set_evidence.assert_not_called()


def test_p2p_connection_is_not_counted_as_a_target() -> None:
    """10 probes are only 9 targets when one of them is slips' own P2P."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    module.db.is_p2p_related_flow_batch.side_effect = lambda flows: [True] + [
        False
    ] * (len(flows) - 1)
    for i in range(10):
        send(module, conn(i))
    module.db.set_evidence.assert_not_called()
    module.db.mark_ip_as_port_scanner.assert_not_called()


def test_p2p_connections_are_removed_from_all_kinds_of_probes() -> None:
    """FIN probes and SYN probes that are all P2P set no evidence."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(9):
        send(module, conn(i, history="F", state="SH"))
    for i in range(9, 18):
        send(module, conn(i))
    module.db.is_p2p_related_flow_batch.side_effect = lambda flows: [
        True
    ] * len(flows)
    send(module, conn(18))
    module.db.set_evidence.assert_not_called()


def test_flows_in_the_profile_of_the_destination_are_not_counted() -> None:
    """Each flow is counted once, in the profile of its source."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(20):
        flow = conn(i)
        module.check(ProfileID(ip=flow["daddr"]), TimeWindow(number=0), flow)
    module.db.set_evidence.assert_not_called()


@pytest.mark.parametrize("proto,history", [("tcp", "S"), ("udp", "D")])
def test_targets_of_two_interfaces_are_not_added_up(
    proto: str, history: str
) -> None:
    """9 targets on eth0 and 9 on eth1 don't make a scan of 18 targets."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(18):
        send(
            module,
            conn(i, proto=proto, history=history, interface=f"eth{i // 9}"),
        )
    module.db.set_evidence.assert_not_called()


def test_late_flow_is_counted_in_the_network_it_was_sent_in() -> None:
    """
    After the interface moves to another gateway, new flows are counted
    apart from the old ones. A flow that started before the move and
    arrives late still belongs to the old network.
    """
    module = ModuleFactory().create_horizontal_portscan_obj()
    module.is_live = True
    module.interfaces = ("eth0",)
    old_network = dict(
        gateway_mac="aa:aa:aa:aa:aa:aa",
        local_network="192.168.1.0/24",
        changed_at=900,
    )
    new_network = dict(
        gateway_mac="bb:bb:bb:bb:bb:bb",
        local_network="192.168.1.0/24",
        changed_at=1010,
        history=[old_network],
    )
    module.db.get_network_state.side_effect = [old_network, new_network]
    # the network of an interface is asked for again after 5 seconds
    with patch(
        "modules.network_discovery.horizontal_portscan.time.monotonic",
        side_effect=[0, 6, 7],
    ):
        before_the_move = module.get_network_id(
            ScanFlow.build_from_flow(conn(0))
        )
        after_the_move = module.get_network_id(
            ScanFlow.build_from_flow(conn(15))
        )
        late_flow = module.get_network_id(ScanFlow.build_from_flow(conn(1)))
    assert before_the_move != after_the_move
    assert late_flow == before_the_move


def test_broadcast_of_the_local_network_is_not_a_target() -> None:
    """9 targets plus the broadcast IP of the local network is no scan."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    module.is_live = True
    module.db.get_network_state.return_value = dict(
        local_network="192.168.1.0/24"
    )
    for i in range(9):
        send(module, conn(i))
    send(module, conn(9, daddr="192.168.1.255"))
    module.db.set_evidence.assert_not_called()

    # a 10th real target is enough
    send(module, conn(10))
    module.db.set_evidence.assert_called_once()
