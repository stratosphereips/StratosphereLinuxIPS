"""Check how the module reads flows, tells devices apart and sets evidence."""

import json
from unittest.mock import Mock, patch

import pytest

from modules.service_anomaly_detector.service_connection_reader import (
    ServiceConnection,
)
from slips_files.core.structures.evidence import (
    EvidenceType,
    Method,
    ThreatLevel,
)
from tests.module_factory import ModuleFactory
from tests.unit.modules.service_anomaly_detector.test_service_connection_reader import (
    flow,
)


def fit(module: object, **changes: object) -> None:
    """Teach the module three days of normal connections.

    Parameters:
        module: Module under test.
        changes: Flow fields to override.
    """
    for day in range(3):
        for index in range(20):
            module.handle_flow(
                {
                    "twid": "timewindow1",
                    "flow": flow(day, uid=f"normal-{day}-{index}", **changes),
                }
            )


def test_full_memory_warning_is_only_printed_for_new_skips() -> None:
    """The warning says how much wasn't learned since the last warning, and
    isn't printed again when nothing else was skipped."""
    module = ModuleFactory().create_service_anomaly_detector_obj()
    module.saver = Mock()
    module.habit_tracker.skipped_because_full_count = 2

    module._save_learned_habits(force=True)
    assert "2 services or clients" in module.print.call_args.args[0]
    assert module.habit_tracker.skipped_because_full_count == 0
    module._save_learned_habits(force=True)
    assert module.print.call_count == 1


@pytest.mark.parametrize("accepted", [True, False])
def test_new_client_sets_evidence(accepted: bool) -> None:
    """The evidence blames the new client and points to its flow.

    Parameters:
        accepted: Whether the new client's connection was answered.
    """
    module = ModuleFactory().create_service_anomaly_detector_obj(
        training_hours=24
    )
    fit(module)
    module.handle_flow(
        {
            "twid": "timewindow7",
            "flow": flow(
                4,
                uid="new-b",
                interface="default",
                saddr="192.0.2.11",
                state="SF" if accepted else "S0",
                history="ShADadFf" if accepted else "S",
                dpkts=10 if accepted else 0,
            ),
        }
    )
    evidence = module.db.set_evidence.call_args.args[0]
    assert evidence.evidence_type is EvidenceType.ANOMALOUS_FLOW_UNKNOWN_CLIENT
    assert evidence.method is Method.STATISTICAL
    assert evidence.threat_level is ThreatLevel.LOW
    assert evidence.profile.ip == "192.0.2.11"
    assert evidence.attacker.value == "192.0.2.11"
    assert evidence.victim.value == "192.0.2.20"
    assert evidence.dst_port == 22
    assert evidence.interface == "eth0"
    assert evidence.timewindow.number == 7
    assert evidence.uid == ["new-b"]
    assert "learned for this service" in evidence.description
    assert (
        "answered connection" if accepted else "connection attempt"
    ) in evidence.description


def test_devices_are_told_apart_by_mac_address() -> None:
    """A new IP with the same MAC is the same server, a new MAC is not."""
    module = ModuleFactory().create_service_anomaly_detector_obj(
        training_hours=24
    )
    fit(module, smac="02:00:00:00:00:10", dmac="02:00:00:00:00:20")
    module.handle_flow(
        {
            "twid": "timewindow1",
            "flow": flow(
                4,
                uid="aliases",
                saddr="192.0.2.11",
                daddr="192.0.2.21",
                smac="02:00:00:00:00:10",
                dmac="02:00:00:00:00:20",
            ),
        }
    )
    assert len(module.habit_tracker.services) == 1
    module.db.set_evidence.assert_not_called()
    module.handle_flow(
        {
            "twid": "timewindow1",
            "flow": flow(
                4,
                uid="replacement",
                smac="02:00:00:00:00:10",
                dmac="02:00:00:00:00:99",
            ),
        }
    )
    assert len(module.habit_tracker.services) == 2
    module.db.set_evidence.assert_not_called()


def test_each_network_is_learned_separately() -> None:
    """Two networks that use the same local addresses are not mixed."""
    module = ModuleFactory().create_service_anomaly_detector_obj(
        training_hours=24
    )
    fit(module)
    module.db.get_network_state.return_value = {
        "gateway_mac": "02:00:00:00:00:99",
        "local_network": "192.0.2.0/24",
        "changed_at": 0,
    }
    module.device_identifier.cached_network_states.clear()
    module.handle_flow(
        {
            "twid": "timewindow1",
            "flow": flow(4, uid="other-network", saddr="192.0.2.11"),
        }
    )
    assert len(module.habit_tracker.services) == 2
    module.db.set_evidence.assert_not_called()


def test_late_flow_belongs_to_the_network_it_happened_on() -> None:
    """A flow that arrives after a network change stays on the old network."""
    module = ModuleFactory().create_service_anomaly_detector_obj()
    module.db.get_network_state.return_value = {
        "gateway_mac": "02:00:00:00:00:02",
        "local_network": "192.0.2.0/24",
        "changed_at": flow(10)["starttime"],
        "history": [
            {
                "gateway_mac": "02:00:00:00:00:01",
                "local_network": "192.0.2.0/24",
                "changed_at": 0,
            }
        ],
    }
    module.handle_flow({"twid": "timewindow1", "flow": flow()})
    assert "02:00:00:00:00:01" in next(iter(module.habit_tracker.services))
    module.db.get_mac_addr_from_profile.assert_not_called()


@pytest.mark.parametrize(
    "first_server,second_server",
    [("198.51.100.1", "198.51.100.2"), ("192.0.2.20", "192.0.2.21")],
)
def test_router_mac_does_not_merge_servers(
    first_server: str, second_server: str
) -> None:
    """Servers seen with the router's MAC address stay separate.

    Parameters:
        first_server: Outside or local server IP.
        second_server: Another server IP of the same kind.
    """
    module = ModuleFactory().create_service_anomaly_detector_obj()
    router_mac = module.db.get_network_state.return_value["gateway_mac"]
    for server in (first_server, second_server):
        module.handle_flow(
            {
                "twid": "timewindow1",
                "flow": flow(uid=server, daddr=server, dmac=router_mac),
            }
        )
    assert len(module.habit_tracker.services) == 2


@pytest.mark.parametrize(
    "changes", [{"daddr": "192.0.2.255"}, {"saddr": "192.0.2.0"}]
)
def test_subnet_broadcast_flows_are_ignored(changes: dict) -> None:
    """Nothing is learned from the subnet's first and last addresses.

    Parameters:
        changes: Source or destination address override.
    """
    module = ModuleFactory().create_service_anomaly_detector_obj()
    module.handle_flow({"twid": "timewindow1", "flow": flow(**changes)})
    assert not module.habit_tracker.services


def test_main_skips_broken_messages() -> None:
    """Bad messages do not stop the good ones from being read."""
    module = ModuleFactory().create_service_anomaly_detector_obj()
    messages = [
        {"data": "{"},
        {"data": json.dumps([])},
        {"data": json.dumps({"flow": flow(), "twid": "bad"})},
        {"data": json.dumps({"flow": flow(), "twid": "timewindow1"})},
        None,
    ]
    with patch.object(module, "get_msg", side_effect=messages):
        module.main()
    assert len(module.habit_tracker.services) == 1
    module.db.set_evidence.assert_not_called()


@pytest.mark.parametrize("field", ["label", "ground_truth_label"])
def test_flows_labeled_malicious_are_not_learned(field: str) -> None:
    """A labeled attack does not become normal, and can still set evidence.

    Parameters:
        field: Where the label is, in the message or in the flow.
    """
    module = ModuleFactory().create_service_anomaly_detector_obj(
        training_hours=24
    )
    bad_flow = flow(uid="bad-training")
    payload = {"twid": "timewindow1", "flow": bad_flow}
    if field == "label":
        payload[field] = "Malicious"
    else:
        bad_flow[field] = "Malware"
    module.handle_flow(payload)
    assert (
        next(
            iter(module.habit_tracker.services.values())
        ).all_clients_habits.connection_count
        == 0
    )
    fit(module)
    bad_flow.update(flow(4, uid="bad-client", saddr="192.0.2.11"))
    module.handle_flow(payload)
    module.db.set_evidence.assert_called_once()
    assert module.habit_tracker.total_client_count == 1


def test_each_reason_sets_its_own_evidence() -> None:
    """Two odd things about one flow set two types that share confidence."""
    module = ModuleFactory().create_service_anomaly_detector_obj()
    module.evidence_reporter.set_service_anomaly_evidence(
        ServiceConnection.build_from_zeek_flow(flow()),
        1,
        [
            {
                "kind": "unusual_time",
                "compared_with": "client",
                "local_time": "2026-01-05T03:00:00+00:00",
                "observed_days": 20,
            },
            {
                "kind": "unusual_duration",
                "compared_with": "client",
                "direction": "long",
                "seconds": 3600,
                "usual_low_seconds": 90,
                "usual_high_seconds": 150,
                "samples": 80,
            },
        ],
    )
    hour, length = [
        call.args[0] for call in module.db.set_evidence.call_args_list
    ]
    assert hour.evidence_type is EvidenceType.ANOMALOUS_FLOW_UNUSUAL_HOUR
    assert length.evidence_type is EvidenceType.ANOMALOUS_FLOW_UNUSUAL_LENGTH
    assert "03:00" in hour.description
    assert "3600.000s" not in hour.description
    assert "3600.000s" in length.description
    assert hour.confidence + length.confidence <= 0.65
