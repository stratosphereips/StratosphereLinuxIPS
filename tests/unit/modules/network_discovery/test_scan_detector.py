"""Tests for how the horizontal port scan detector reads flows and decides."""

import pytest

from modules.network_discovery.scan_detector import ScanFlow
from slips_files.core.structures.evidence import ProfileID, TimeWindow
from tests.module_factory import ModuleFactory
from tests.unit.modules.network_discovery.test_horizontal_portscans import (
    conn,
    send,
)


def get_evidence(module: object) -> list:
    """Returns every evidence the module has set so far, oldest first."""
    return [call.args[0] for call in module.db.set_evidence.call_args_list]


def send_unrelated_failures(module: object) -> None:
    """Makes the source fail on two other ports, as if its network is down."""
    send(module, conn(0, dport=80))
    send(module, conn(1, dport=22))


@pytest.mark.parametrize(
    "change,kind",
    [
        # a SYN that got no answer, and one that was rejected
        ({"history": "S", "state": "S0"}, "syn"),
        ({"history": "Sr", "state": "REJ"}, "rejected"),
        # a handshake that was closed without sending any data
        ({"history": "ShAFf", "state": "SF"}, "connect"),
        # a normal connection with data
        (
            {
                "history": "ShADadFf",
                "state": "SF",
                "sbytes": 100,
                "dbytes": 20,
            },
            "success",
        ),
        # packets of connections that started before slips did
        ({"history": "F", "state": "SH", "spkts": 4, "dur": 3}, "background"),
        ({"history": "Ar", "state": "RSTRH", "dpkts": 1}, "background"),
        (
            {
                "history": "AdDTafF",
                "state": "SF",
                "sbytes": 100,
                "dbytes": 100,
            },
            "background",
        ),
        (
            {
                "history": "^aDdFfA",
                "state": "SF",
                "sbytes": 100,
                "dbytes": 100,
            },
            "background",
        ),
        # one or two ACK/FIN packets with no answer
        ({"history": "F", "state": "SH"}, "flags"),
        # failed flows with no packet history
        ({"history": "", "state_hist": "S0", "state": "S0"}, "unknown"),
        ({"history": "", "state_hist": "", "state": "REJ"}, "unknown"),
        # zeek swapped the two sides ("^"): only a SYN of the final source counts
        ({"history": "S^", "state": "S0"}, "background"),
        ({"history": "^S", "state": "S0"}, "syn"),
        ({"history": "H^SADadFf", "state": "SF", "sbytes": 100}, "success"),
        ({"history": "Hs^ADdFf", "state": "SF", "sbytes": 100}, "success"),
        # udp with and without an answer
        ({"proto": "udp", "history": "D"}, "udp"),
        ({"proto": "udp", "history": "Dd", "dpkts": 1}, "success"),
    ],
)
def test_flow_kind(change: dict, kind: str) -> None:
    """Each flow is read as the right kind of probe or as normal traffic."""
    assert ScanFlow.build_from_flow(conn(0, **change)).kind == kind


@pytest.mark.parametrize(
    "change",
    [
        {"saddr": "255.255.255.255"},
        {"daddr": "224.0.0.1"},
        {"daddr": "::"},
        {"daddr": "127.0.0.1"},
        {"proto": "icmp"},
        {"proto": "icmp6"},
        {"proto": "unknown_transport"},
        {"starttime": float("nan")},
        {"dur": float("inf")},
        {"dur": -1},
        {"dport": 65536},
        {"sport": "bad"},
        {"spkts": 0},
        {"spkts": -1},
        {"uid": ""},
        {"saddr": "bad"},
        {"daddr": "2001:db8::1"},
    ],
)
def test_broken_and_non_host_flows_are_skipped(change: dict) -> None:
    """Flows with bad values, or that don't go to one host, are not used."""
    assert ScanFlow.build_from_flow(conn(0, **change)) is None


def test_slow_scan_is_detected_across_time_windows() -> None:
    """25 targets spread over 30 minutes are caught by the slow check."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(25):
        send(module, conn(i, starttime=1000 + i * 65), window=i)
    evidence = module.db.set_evidence.call_args.args[0]
    assert "within 1800 seconds" in evidence.description
    assert len(evidence.uid) == 20
    assert evidence.timewindow.number == 24


def test_targets_too_far_apart_are_never_a_scan() -> None:
    """Targets that are further apart than the slow check don't add up."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(50):
        send(module, conn(i, starttime=1000 + i * 2000))
    module.db.set_evidence.assert_not_called()


def test_old_failure_arriving_late_does_not_undo_a_success() -> None:
    """A failed flow that is older than a successful one is not counted."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(20):
        send(
            module,
            conn(
                i,
                starttime=1100 + i,
                history="ShADadFf",
                state="SF",
                sbytes=5,
                dbytes=5,
            ),
        )
    for i in range(20):
        send(module, conn(i, starttime=1000 + i))
    module.db.set_evidence.assert_not_called()


def test_scattered_targets_with_no_answer_are_low_threat() -> None:
    """Unanswered SYNs to unrelated networks may just be a network problem."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(10):
        send(module, conn(i, daddr=f"10.{i}.0.1"))
    evidence = module.db.set_evidence.call_args.args[0]
    assert str(evidence.threat_level) == "low"
    assert evidence.confidence < 0.5
    module.db.mark_ip_as_port_scanner.assert_not_called()


def test_targets_in_one_subnet_but_far_apart_are_low_threat() -> None:
    """Sharing a subnet (e.g. a CDN) is not enough, the IPs must be close."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(10):
        send(module, conn(i, daddr=f"10.0.0.{1 + i * 20}"))
    assert str(module.db.set_evidence.call_args.args[0].threat_level) == "low"


def test_flows_without_packet_history_are_low_threat() -> None:
    """Without the history we can't tell that a SYN was really sent."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(10):
        send(module, conn(i, history="", state_hist="S0"))
    evidence = module.db.set_evidence.call_args.args[0]
    assert str(evidence.threat_level) == "low"
    assert "without packet history" in evidence.description


@pytest.mark.parametrize("state", ["closed", "S_R", "......"])
def test_non_zeek_flows_use_the_profiler_state(state: str) -> None:
    """Argus and netflow flows are judged by "Not Established" only."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(10):
        flow = conn(i, history="", state=state, sbytes=40, dbytes=40)
        module.check(
            ProfileID(ip=flow["saddr"]),
            TimeWindow(number=0),
            flow,
            "Not Established",
        )
    evidence = module.db.set_evidence.call_args.args[0]
    assert str(evidence.threat_level) == "low"
    assert "without packet history" in evidence.description


@pytest.mark.parametrize("state,proto", [("REQ", "tcp"), ("INT", "udp")])
def test_flows_with_only_a_total_packet_count_are_still_used(
    state: str, proto: str
) -> None:
    """Old argus files don't say which side sent the packets."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(10):
        flow = conn(
            i,
            history="",
            state=state,
            proto=proto,
            spkts=0,
            dpkts=0,
            pkts=1,
            type_="argus",
        )
        module.check(
            ProfileID(ip=flow["saddr"]),
            TimeWindow(number=0),
            flow,
            "Not Established",
        )
    assert str(module.db.set_evidence.call_args.args[0].threat_level) == "low"


def test_many_successful_connections_hide_a_few_failures() -> None:
    """10 failed targets out of 30 are below the needed share of failures."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(20):
        send(
            module, conn(i, history="ShADadFf", state="SF", sbytes=5, dbytes=5)
        )
    for i in range(20, 30):
        send(module, conn(i))
    module.db.set_evidence.assert_not_called()


def test_failures_on_several_ports_look_like_a_network_problem() -> None:
    """The scan is reported once as low threat, and not again while it goes on."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    send_unrelated_failures(module)
    for i in range(30):
        send(module, conn(i, starttime=1002 + i))
    module.db.set_evidence.assert_called_once()
    evidence = module.db.set_evidence.call_args.args[0]
    assert str(evidence.threat_level) == "low"
    assert (
        "unanswered attempts across several services" in evidence.description
    )


def test_empty_connections_to_open_ports_are_detected_on_ipv6() -> None:
    """Handshakes closed right away with no data are a scan of open services."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(10):
        send(
            module,
            conn(
                i,
                saddr="2001:db8:1::1",
                daddr=f"2001:db8:2::{i+1}",
                history="ShAFf",
                state="SF",
            ),
        )
    module.db.set_evidence.assert_called_once()
    assert (
        "short connections"
        in module.db.set_evidence.call_args.args[0].description
    )


def test_scattered_quic_with_no_answer_is_not_a_scan() -> None:
    """UDP to unrelated networks is normal for QUIC, even with no answers."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(30):
        send(
            module,
            conn(
                i, daddr=f"10.{i}.0.1", proto="udp", history="D", sbytes=1200
            ),
        )
    module.db.set_evidence.assert_not_called()


def test_udp_with_no_answer_to_nearby_ips_is_a_scan() -> None:
    """Unanswered UDP to IPs that are next to each other is medium threat."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(10):
        send(module, conn(i, proto="udp", history="D", sbytes=50))
    evidence = module.db.set_evidence.call_args.args[0]
    assert str(evidence.threat_level) == "medium"
    assert (
        "unanswered UDP traffic to many nearby addresses"
        in evidence.description
    )


def test_cooldown_only_lets_stronger_evidence_through() -> None:
    """
    During the cooldown a new evidence is only set when the threat level
    or the confidence goes up. After the cooldown the scan is reported again.
    """
    module = ModuleFactory().create_horizontal_portscan_obj()
    # low threat: scattered targets that didn't answer
    for i in range(10):
        send(module, conn(i, daddr=f"10.{i}.0.1"))
    assert module.db.set_evidence.call_count == 1
    # rejections make it high threat, then more of them raise the confidence
    for i in range(10, 20):
        send(module, conn(i, daddr=f"10.{i}.0.1", state="REJ", history="Sr"))
    assert module.db.set_evidence.call_count == 3
    assert str(module.db.set_evidence.call_args.args[0].threat_level) == "high"
    assert module.db.set_evidence.call_args.args[0].confidence == 0.95
    # more of the same adds nothing new
    for i in range(20, 40):
        send(module, conn(i, daddr=f"10.{i}.0.1", state="REJ", history="Sr"))
    assert module.db.set_evidence.call_count == 3
    # 400 seconds later the cooldown is over
    send(module, conn(40, starttime=1400, state="REJ", history="Sr"))
    assert module.db.set_evidence.call_count == 4


def test_memory_limits_are_respected() -> None:
    """Candidates and targets over the limits are dropped, idle ones too."""
    module = ModuleFactory().create_horizontal_portscan_obj(
        horizontal_max_source_port_pairs=2, horizontal_max_targets=25
    )
    for port in (443, 80, 22):
        for i in range(40):
            send(module, conn(i, dport=port))
    assert len(module.detector.candidates) == 2
    assert all(
        len(g.targets) <= 25 for g in module.detector.candidates.values()
    )
    assert module.detector.dropped_due_to_memory_limit > 0
    # much later, the old candidates are gone and only the new one is left
    send(module, conn(0, starttime=10000, dport=53, proto="udp", dpkts=1))
    assert len(module.detector.candidates) == 1


def test_other_probes_do_not_delay_a_scan_within_one_second() -> None:
    """A SYN scan is caught on its 10th target even after 6 FIN probes."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(6):
        send(
            module,
            conn(i, history="F", state="SH", starttime=1000 + i / 10000),
        )
    for i in range(6, 16):
        send(module, conn(i, starttime=1000 + i / 10000))
    module.db.set_evidence.assert_called_once()
    assert str(module.db.set_evidence.call_args.args[0].threat_level) == "high"


def test_targets_older_than_the_fast_check_are_left_out() -> None:
    """Only the 10 targets of the last minute are counted and linked."""
    module = ModuleFactory().create_horizontal_portscan_obj(
        horizontal_evaluation_interval_seconds=60
    )
    for i in range(7):
        send(module, conn(i, starttime=1000 + i / 10000))
    for i in range(7, 17):
        send(module, conn(i, starttime=1060.1 + i / 10000))
    module.db.set_evidence.assert_called_once()
    assert len(module.db.set_evidence.call_args.args[0].uid) == 10


def test_long_timeouts_do_not_hide_a_fast_scan() -> None:
    """The start time of each probe is used, not when it timed out."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(10):
        send(module, conn(i, dur=120))
    module.db.set_evidence.assert_called_once()
    assert (
        "within 60 seconds"
        in module.db.set_evidence.call_args.args[0].description
    )


def test_late_long_connection_does_not_expire_recent_probes() -> None:
    """An old flow that lasted hours doesn't move the detector's time forward."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(9):
        send(module, conn(i))
    send(
        module,
        conn(
            20,
            starttime=900,
            dur=10000,
            state="SF",
            history="ShADadFf",
            sbytes=10,
            dbytes=10,
        ),
    )
    send(module, conn(9))
    module.db.set_evidence.assert_called_once()


@pytest.mark.parametrize("packets", [1, 1000])
def test_confidence_grows_with_targets_not_packets(packets: int) -> None:
    """
    10, 20 then 100 targets give 85%, 95% then 100%, however many packets
    each probe has. At 100% the list of targets is dropped.
    """
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(100):
        send(module, conn(i, starttime=1000 + i / 10000, spkts=packets))
    assert [e.confidence for e in get_evidence(module)] == [0.85, 0.95, 1.0]
    candidate = next(iter(module.detector.candidates.values()))
    assert candidate.confirmed_scan is not None
    assert not candidate.targets
    assert module.detector.dropped_due_to_memory_limit == 0


@pytest.mark.parametrize(
    "successes,confidence", [(0, 1.0), (8, 0.95), (25, 0.85)]
)
def test_successful_connections_cap_the_confidence(
    successes: int, confidence: float
) -> None:
    """100% needs 95% of the targets to fail, and 95% needs 90% of them."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(successes):
        send(
            module,
            conn(
                i,
                daddr=f"172.16.0.{i+1}",
                starttime=1000,
                history="ShADadFf",
                state="SF",
                sbytes=100,
                dbytes=100,
            ),
        )
    for i in range(100):
        send(module, conn(i, starttime=1001 + i / 10000))
    assert max(e.confidence for e in get_evidence(module)) == confidence


@pytest.mark.parametrize("history,state", [("", "S0"), ("S", "S0")])
def test_unclear_scans_never_reach_full_confidence(
    history: str, state: str
) -> None:
    """Missing history, or a network that may be down, stay at 45% or less."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    send_unrelated_failures(module)
    for i in range(100):
        send(
            module,
            conn(i, starttime=1002 + i / 10000, history=history, state=state),
        )
    assert max(e.confidence for e in get_evidence(module)) <= 0.45


def test_scan_that_keeps_going_is_reported_at_1000_and_10000_targets() -> None:
    """After 100% a new evidence is only set when the scan grows 10 times."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(12000):
        send(
            module,
            conn(
                i, daddr=f"198.18.{i//256}.{i%256}", starttime=1000 + i / 10000
            ),
        )
    evidence = get_evidence(module)
    growth = [e for e in evidence if "approximately" in e.description]
    assert len(evidence) == 5
    assert len(growth) == 2
    for record, milestone in zip(growth, (1000, 10000)):
        count = int(record.description.split("approximately ")[1].split()[0])
        assert milestone * 0.9 <= count <= milestone * 1.1
        assert record.confidence == 1.0
        assert len(record.uid) <= 20
        assert "continuing previously confirmed" in record.description
        assert "fraction" not in record.description
    # 12000 targets were not kept, and that is not reported as a hit limit
    candidate = next(iter(module.detector.candidates.values()))
    assert not candidate.targets
    assert module.detector.dropped_due_to_memory_limit == 0


@pytest.mark.parametrize(
    "proto,history,state,base",
    [("tcp", "ShAFf", "SF", 0.7), ("udp", "D", "S0", 0.65)],
)
def test_empty_connection_and_udp_scans_also_keep_going(
    proto: str, history: str, state: str, base: float
) -> None:
    """They reach 100% and report growth like SYN scans, as medium threat."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(1200):
        send(
            module,
            conn(
                i,
                daddr=f"198.18.{i//256}.{i%256}",
                proto=proto,
                history=history,
                state=state,
                starttime=1000 + i / 10000,
            ),
        )
    evidence = get_evidence(module)
    assert [e.confidence for e in evidence] == [base, 0.95, 1, 1]
    assert all(str(e.threat_level) == "medium" for e in evidence)
    assert "approximately" in evidence[-1].description
    assert module.detector.dropped_due_to_memory_limit == 0


def test_retries_do_not_make_a_confirmed_scan_bigger() -> None:
    """2000 retries to the same 100 targets don't reach the 1000 report."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(100):
        send(module, conn(i, starttime=1000 + i / 10000))
    for i in range(2000):
        send(module, conn(i % 100, starttime=1001 + i / 10000))
    assert module.db.set_evidence.call_count == 3


def test_p2p_flows_do_not_make_a_confirmed_scan_bigger() -> None:
    """2000 new targets that are Slips P2P peers don't reach the 1000 report."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(100):
        send(module, conn(i, starttime=1000 + i / 10000))
    module.db.is_p2p_related_flow_batch.side_effect = lambda flows: [
        True
    ] * len(flows)
    for i in range(2000):
        send(
            module,
            conn(
                i + 100,
                daddr=f"198.18.{i//256}.{i%256}",
                starttime=1001 + i / 10000,
            ),
        )
    assert module.db.set_evidence.call_count == 3


def test_confirmed_scan_is_over_after_a_quiet_period() -> None:
    """Probes that come after the cooldown are judged from zero, at 85%."""
    module = ModuleFactory().create_horizontal_portscan_obj()
    for i in range(100):
        send(module, conn(i, starttime=1000 + i / 10000))
    for i in range(10):
        send(module, conn(i, starttime=1400 + i / 10000))
    assert module.db.set_evidence.call_count == 4
    assert module.db.set_evidence.call_args.args[0].confidence == 0.85
