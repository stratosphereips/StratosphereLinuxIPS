"""Tests for learning local hosts and spotting new open ports."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import pytest

from modules.anomaly_detection_services.new_service_finder import (
    HostPorts,
    NewServiceFinder,
)
from modules.anomaly_detection_services.learned_habits_saver import (
    LearnedHabitsSaver,
)
from slips_files.core.structures.evidence import EvidenceType
from tests.module_factory import ModuleFactory
from tests.unit.modules.anomaly_detection_services.test_service_connection_reader import (
    flow,
)


@pytest.mark.parametrize(
    "changes",
    [
        {},
        {"state": "SH", "history": "Sh", "dpkts": 1},
        {"proto": "udp", "history": "Dd"},
    ],
    ids=["tcp", "tcp-half-open", "udp"],
)
def test_new_port_on_quiet_host_creates_evidence(changes: dict) -> None:
    """Report a new port on a host that had no traffic during training.

    Parameters:
        changes: Connection fields of the answered flow.
    """
    module = ModuleFactory().create_anomaly_detection_services_obj(
        training_hours=0.0167
    )
    start = flow()["starttime"]
    module.capture_start_time = start
    module.db.get_network_state.return_value.update(
        host_ip="192.0.2.20",
        mac="02:00:00:00:00:20",
    )
    with patch(
        "modules.anomaly_detection_services.anomaly_detection_services.time.time",
        return_value=start,
    ):
        module._record_capture_host_activity()
    assert len(module.new_service_finder.hosts) == 1
    assert not next(iter(module.new_service_finder.hosts.values())).ports
    candidate = flow(
        uid="quiet-first-service",
        starttime=start + 61,
        dport=23423,
        dmac="02:00:00:00:00:20",
        **changes,
    )
    module.handle_flow({"twid": "timewindow7", "flow": candidate})

    module.db.set_evidence.assert_called_once()
    evidence = module.db.set_evidence.call_args.args[0]
    assert evidence.evidence_type == EvidenceType.ANOMALOUS_FLOW
    assert evidence.uid == [candidate["uid"]]
    assert evidence.profile.ip == candidate["saddr"]
    assert evidence.victim.value == candidate["daddr"]
    assert evidence.dst_port == 23423
    assert evidence.timewindow.number == 7
    assert "new service" in evidence.description
    assert "known services: 0" in evidence.description
    assert (
        next(
            iter(module.habit_checker.services.values())
        ).all_clients_habits.connection_count
        == 0
    )
    assert module.habit_checker.total_client_count == 0


@pytest.mark.parametrize(
    "changes",
    [
        {"state": "S0", "history": "S", "dpkts": 0},
        {"state": "REJ", "history": "Sr"},
        {"proto": "udp", "dpkts": 0},
    ],
    ids=["tcp-no-reply", "tcp-refused", "udp-no-reply"],
)
def test_unanswered_port_is_ignored(changes: dict) -> None:
    """Learn nothing and create no evidence for a port that did not answer.

    Parameters:
        changes: Connection fields of the unanswered or refused flow.
    """
    module = ModuleFactory().create_anomaly_detection_services_obj(
        training_hours=0.0167
    )
    start = flow()["starttime"]
    module.handle_flow(
        {
            "twid": "timewindow1",
            "flow": flow(
                uid="probe",
                starttime=start + 61,
                **changes,
            ),
        }
    )
    module.db.set_evidence.assert_not_called()
    assert not module.new_service_finder.total_port_count
    assert all(
        "192.0.2.20" not in host.recent_ips
        for host in module.new_service_finder.hosts.values()
    )


@pytest.mark.parametrize("live", [True, False], ids=["live", "offline"])
def test_outgoing_traffic_starts_host_training(live: bool) -> None:
    """Start a host's training from its first outgoing connection.

    Parameters:
        live: Whether Slips is reading live traffic.
    """
    module = ModuleFactory().create_anomaly_detection_services_obj(
        training_hours=0.0167, is_live_capture=live
    )
    start = flow()["starttime"]
    module.handle_flow(
        {
            "twid": "timewindow1",
            "flow": flow(
                uid="outgoing-ssh",
                saddr="192.0.2.20",
                daddr="192.0.2.10",
            ),
        }
    )
    module.handle_flow(
        {
            "twid": "timewindow1",
            "flow": flow(
                uid="incoming-ncat",
                starttime=start + 61,
                dport=23423,
            ),
        }
    )
    module.db.set_evidence.assert_called_once()
    assert (
        "new service" in module.db.set_evidence.call_args.args[0].description
    )


def test_new_hosts_and_internet_servers_create_no_evidence() -> None:
    """Train each new local host first and never learn Internet servers."""
    module = ModuleFactory().create_anomaly_detection_services_obj(
        training_hours=0.0167
    )
    start = flow()["starttime"]
    for index, destination in enumerate(("8.8.8.8", "1.1.1.1", "192.0.2.30")):
        module.handle_flow(
            {
                "twid": "timewindow1",
                "flow": flow(
                    uid=f"discovery-{index}",
                    starttime=start + index * 120,
                    daddr=destination,
                    dport=443,
                ),
            }
        )
    module.db.set_evidence.assert_not_called()
    assert all(
        not address.startswith(("8.8.", "1.1."))
        for host in module.new_service_finder.hosts.values()
        for address in host.recent_ips
    )


def test_new_port_is_reported_again_after_cooldown() -> None:
    """Keep reporting a new port until train mode marks it as normal."""
    module = ModuleFactory().create_anomaly_detection_services_obj(
        training_hours=0.0167,
        seconds_before_repeating_evidence=60,
    )
    finder = module.new_service_finder
    start = flow()["starttime"]
    host = finder.record_host_activity(
        "network", "ip:192.0.2.20", "192.0.2.20", start
    )
    assert finder.check_answering_port(host, "tcp", 23423, start + 61)
    assert finder.check_answering_port(host, "tcp", 23423, start + 62) is None
    assert finder.check_answering_port(host, "tcp", 23423, start + 121)
    module.settings.mode = "train"
    assert finder.check_answering_port(host, "tcp", 23423, start + 122) is None
    module.settings.mode = "auto"
    assert finder.check_answering_port(host, "tcp", 23423, start + 200) is None


def test_known_ports_and_repeated_flows_create_no_extra_evidence() -> None:
    """Report a new port once per flow, and not at all when turned off."""
    module = ModuleFactory().create_anomaly_detection_services_obj(
        training_hours=0.0167,
        seconds_before_repeating_evidence=0,
    )
    start = flow()["starttime"]
    module.handle_flow(
        {"twid": "timewindow1", "flow": flow(uid="known-training")}
    )
    candidate = {
        "twid": "timewindow1",
        "flow": flow(uid="known-later", starttime=start + 61),
    }
    module.handle_flow(candidate)
    module.db.set_evidence.assert_not_called()
    candidate["flow"].update(uid="new-port", dport=23423)
    module.handle_flow(candidate)
    module.handle_flow(candidate)
    module.db.set_evidence.assert_called_once()
    module.settings.detect_new_services = False
    candidate["flow"].update(uid="disabled", dport=23424)
    module.handle_flow(candidate)
    assert module.db.set_evidence.call_count == 1


def test_ports_belong_to_one_device_on_one_network() -> None:
    """Keep ports when the MAC or IP changes, but not for another device."""
    module = ModuleFactory().create_anomaly_detection_services_obj(
        training_hours=0.0167
    )
    finder = module.new_service_finder
    start = flow()["starttime"]
    key = finder.record_host_activity(
        "network", "ip:192.0.2.20", "192.0.2.20", start
    )
    assert finder.check_answering_port(key, "tcp", 22, start) is None
    key = finder.record_host_activity(
        "network", "mac:02:00:00:00:00:20", "192.0.2.20", start + 10
    )
    assert len(finder.hosts) == 1
    assert (
        finder.record_host_activity(
            "network", "ip:192.0.2.20", "192.0.2.20", start + 20
        )
        == key
    )
    assert (
        finder.record_host_activity(
            "network", "mac:02:00:00:00:00:20", "192.0.2.21", start + 30
        )
        == key
    )
    assert finder.check_answering_port(key, "tcp", 22, start + 61) is None
    assert finder.check_answering_port(key, "udp", 22, start + 61)
    replacement = finder.record_host_activity(
        "network", "mac:02:00:00:00:00:99", "192.0.2.20", start + 61
    )
    roaming = finder.record_host_activity(
        "another-network", "mac:02:00:00:00:00:20", "192.0.2.21", start + 61
    )
    assert replacement != key != roaming
    assert (
        finder.check_answering_port(replacement, "tcp", 22, start + 61) is None
    )
    assert finder.check_answering_port(roaming, "tcp", 22, start + 61) is None


def test_host_address_and_port_limits() -> None:
    """Stay within the limits without reporting ports that did not fit."""
    module = ModuleFactory().create_anomaly_detection_services_obj(
        max_hosts_kept_in_memory=1,
        max_services_kept_in_memory=1,
        training_hours=0.0167,
    )
    finder = module.new_service_finder
    start = flow()["starttime"]
    key = finder.record_host_activity(
        "network", "mac:02:00:00:00:00:20", "192.0.2.20", start
    )
    for index in range(20):
        finder.record_host_activity(
            "network", "mac:02:00:00:00:00:20", f"192.0.2.{index}", start
        )
    assert (
        len(finder.hosts[key].recent_ips) == len(finder.host_key_per_ip) == 8
    )
    assert (
        finder.record_host_activity(
            "network", "ip:192.0.2.100", "192.0.2.100", start
        )
        is None
    )
    assert finder.check_answering_port(key, "tcp", 22, start) is None
    assert finder.check_answering_port(key, "tcp", 23423, start + 61) is None
    assert not finder.hosts[key].is_port_list_complete
    assert finder.total_port_count == 1


def test_new_port_evidence_is_limited_per_host_per_hour() -> None:
    """Count all new ports of a host towards the same hourly limit."""
    module = ModuleFactory().create_anomaly_detection_services_obj(
        training_hours=0.0167,
        max_new_service_evidence_per_host_per_hour=2,
    )
    finder = module.new_service_finder
    start = flow()["starttime"]
    key = finder.record_host_activity(
        "network", "ip:192.0.2.20", "192.0.2.20", start
    )
    results = [
        finder.check_answering_port(key, "tcp", port, start + 61)
        for port in (23423, 23424, 23425)
    ]
    assert [bool(result) for result in results] == [True, True, False]
    assert finder.check_answering_port(key, "tcp", 23425, start + 3661)


def test_restart_keeps_host_training_and_new_ports(tmp_path: Path) -> None:
    """Remember when training started and which ports are new after a restart.

    Parameters:
        tmp_path: Temporary directory for the saved file.
    """
    module = ModuleFactory().create_anomaly_detection_services_obj(
        training_hours=0.0167
    )
    start = flow()["starttime"]
    key = module.new_service_finder.record_host_activity(
        "network", "ip:192.0.2.20", "192.0.2.20", start
    )
    path = tmp_path / "baseline.sqlite"
    with closing(LearnedHabitsSaver(path, module.settings)) as saver:
        saver.save(module.habit_checker, module.new_service_finder)
    restored = NewServiceFinder(module.settings)
    with closing(LearnedHabitsSaver(path, module.settings)) as saver:
        restored.restore_saved_hosts(saver.load_hosts())
        module.settings.mode = "detect"
        assert restored.check_answering_port(key, "tcp", 23423, start + 61)
        saver.save(module.habit_checker, restored)
    again = NewServiceFinder(module.settings)
    with closing(LearnedHabitsSaver(path, module.settings)) as saver:
        again.restore_saved_hosts(saver.load_hosts())
    assert again.hosts[key].first_seen == start
    assert not again.hosts[key].ports["tcp:23423"]["is_normal"]
    assert again.check_answering_port(key, "tcp", 23423, start + 62) is None


def test_old_database_keeps_learned_services(tmp_path: Path) -> None:
    """Open a database without a hosts table and keep what it already has.

    Parameters:
        tmp_path: Temporary directory for the old database.
    """
    module = ModuleFactory().create_anomaly_detection_services_obj()
    module.handle_flow({"twid": "timewindow1", "flow": flow()})
    service_key, service = next(iter(module.habit_checker.services.items()))
    original = json.dumps(service.convert_to_dict())
    path = tmp_path / "baseline.sqlite"
    with sqlite3.connect(path) as connection:
        connection.execute(
            "CREATE TABLE services(key TEXT PRIMARY KEY,updated REAL,data TEXT)"
        )
        connection.execute("PRAGMA user_version=1")
        connection.execute(
            "INSERT INTO services VALUES (?,?,?)",
            (service_key, service.last_seen, original),
        )
    with closing(LearnedHabitsSaver(path, module.settings)) as saver:
        assert saver.load_hosts() == {}
        assert (
            saver.load_services()[
                service_key
            ].all_clients_habits.connection_count
            == 1
        )
        assert (
            saver.connection.execute("SELECT data FROM services").fetchone()[0]
            == original
        )


def test_unused_ports_and_hosts_expire() -> None:
    """Forget old ports of an active host, and later the idle host itself."""
    module = ModuleFactory().create_anomaly_detection_services_obj(
        days_before_forgetting_inactive=1
    )
    finder = module.new_service_finder
    start = flow()["starttime"]
    key = finder.record_host_activity(
        "network", "ip:192.0.2.20", "192.0.2.20", start
    )
    finder.check_answering_port(key, "tcp", 22, start)
    finder.record_host_activity(
        "network", "ip:192.0.2.20", "192.0.2.20", start + 43200
    )
    finder.forget_inactive_hosts(start + 95040)
    assert key in finder.hosts
    assert not finder.hosts[key].ports
    assert finder.total_port_count == 0
    finder.forget_inactive_hosts(start + 3 * 86400)
    assert not finder.hosts and not finder.host_key_per_ip


def test_removed_host_list_stays_small_without_saving() -> None:
    """Limit the removed hosts waiting to be deleted when saving never runs."""
    module = ModuleFactory().create_anomaly_detection_services_obj(
        max_hosts_kept_in_memory=1, days_before_forgetting_inactive=1
    )
    finder = module.new_service_finder
    start = flow()["starttime"]
    for day in range(100):
        finder.record_host_activity(
            f"network-{day}",
            "ip:192.0.2.20",
            "192.0.2.20",
            start + day * 2 * 86400,
        )
        assert len(finder.hosts) <= 1
        assert len(finder.forgotten_hosts) <= 2


def test_training_skips_malicious_flows_and_accepts_late_ones() -> None:
    """Ignore ports from malicious flows and judge late flows by start time."""
    module = ModuleFactory().create_anomaly_detection_services_obj(
        training_hours=0.0167
    )
    start = flow()["starttime"]
    module.handle_flow(
        {
            "twid": "timewindow1",
            "flow": flow(
                uid="bad-training-port",
                ground_truth_label="Malware",
            ),
        }
    )
    module.handle_flow(
        {
            "twid": "timewindow1",
            "flow": flow(
                uid="after-training",
                starttime=start + 61,
            ),
        }
    )
    module.db.set_evidence.assert_called_once()
    assert (
        "new service" in module.db.set_evidence.call_args.args[0].description
    )
    assert module.habit_checker.total_client_count == 0
    module.db.set_evidence.reset_mock()
    module.handle_flow(
        {
            "twid": "timewindow1",
            "flow": flow(
                uid="late-normal",
                starttime=start + 20,
                dur=1000,
                dport=2222,
            ),
        }
    )
    module.handle_flow(
        {
            "twid": "timewindow1",
            "flow": flow(
                uid="known-late-port",
                starttime=start + 80,
                dport=2222,
            ),
        }
    )
    module.db.set_evidence.assert_not_called()


def test_reused_ip_goes_to_most_recent_device() -> None:
    """Without a MAC, match a restored IP to the device that used it last."""
    module = ModuleFactory().create_anomaly_detection_services_obj()
    finder = module.new_service_finder
    newest = json.dumps(
        ["network", "mac:02:00:00:00:00:20"], separators=(",", ":")
    )
    oldest = json.dumps(
        ["network", "mac:02:00:00:00:00:99"], separators=(",", ":")
    )
    finder.restore_saved_hosts(
        {
            newest: HostPorts(100, 200, ["192.0.2.20"]),
            oldest: HostPorts(50, 150, ["192.0.2.20"]),
        }
    )
    assert (
        finder.record_host_activity(
            "network", "ip:192.0.2.20", "192.0.2.20", 201
        )
        == newest
    )


def test_full_port_list_is_remembered(tmp_path: Path) -> None:
    """Mark a host's port list as incomplete when the port limit is reached.

    Parameters:
        tmp_path: Temporary directory for the saved file.
    """
    module = ModuleFactory().create_anomaly_detection_services_obj(
        max_services_kept_in_memory=1, training_hours=0.0167
    )
    finder = module.new_service_finder
    start = flow()["starttime"]
    key = finder.record_host_activity(
        "network", "ip:192.0.2.20", "192.0.2.20", start
    )
    finder.check_answering_port(key, "tcp", 22, start)
    path = tmp_path / "baseline.sqlite"
    with closing(LearnedHabitsSaver(path, module.settings)) as saver:
        saver.save(module.habit_checker, finder)
        assert (
            finder.check_answering_port(key, "tcp", 23423, start + 61) is None
        )
        saver.save(module.habit_checker, finder)
        assert not saver.load_hosts()[key].is_port_list_complete
    data = finder.hosts[key].convert_to_dict()
    data["ports"]["udp:53"] = {
        "first_reply_time": start,
        "last_seen": start,
        "is_normal": True,
    }
    assert not HostPorts.build_from_dict(
        data, module.settings
    ).is_port_list_complete


def test_ipv6_host_is_trained_separately_per_network() -> None:
    """Report a new IPv6 port, but start training again behind a new router."""
    module = ModuleFactory().create_anomaly_detection_services_obj(
        training_hours=0.0167
    )
    start = flow()["starttime"]
    module.capture_start_time = start
    state = module.db.get_network_state.return_value
    state.update(
        host_ip="192.0.2.20",
        mac="02:00:00:00:00:20",
        addresses=[
            {"ip": "fd00:1::20", "network": "fd00:1::/64"},
        ],
    )
    with patch(
        "modules.anomaly_detection_services.anomaly_detection_services.time.time",
        return_value=start,
    ):
        module._record_capture_host_activity()
    candidate = {
        "twid": "timewindow1",
        "flow": flow(
            uid="ipv6-new-port",
            starttime=start + 61,
            saddr="fd00:1::10",
            daddr="fd00:1::20",
            dport=23423,
            dmac="02:00:00:00:00:20",
        ),
    }
    module.handle_flow(candidate)
    module.db.set_evidence.assert_called_once()
    module.db.set_evidence.reset_mock()
    state.update(gateway_mac="02:00:00:00:00:99", changed_at=start + 100)
    module.device_identifier.cached_network_states.clear()
    candidate["flow"].update(uid="other-network", starttime=start + 101)
    module.handle_flow(candidate)
    module.db.set_evidence.assert_not_called()


@pytest.mark.parametrize(
    "changes",
    [
        {"first_seen": -1},
        {"last_seen": float("nan")},
        {"ports": {"tcp:0": {"first_reply_time": 1, "is_normal": True}}},
        {"ports": {"tcp:22": {"first_reply_time": 1, "is_normal": "true"}}},
    ],
    ids=["negative-time", "nan-time", "port-zero", "text-flag"],
)
def test_invalid_saved_host_is_rejected(changes: dict) -> None:
    """Raise an error for saved host data with impossible values.

    Parameters:
        changes: Invalid saved field.
    """
    module = ModuleFactory().create_anomaly_detection_services_obj()
    data = {"first_seen": 100, "last_seen": 200, **changes}
    with pytest.raises((ValueError, TypeError)):
        HostPorts.build_from_dict(data, module.settings)
