"""Tests for what the module learns about services and what it finds
unusual."""

from copy import deepcopy
from datetime import datetime
from pathlib import Path

import pytest
import yaml

from modules.service_anomaly_detector.service_connection_reader import (
    ServiceConnection,
)
from modules.service_anomaly_detector.unusual_hour_checker import (
    find_unusual_hour,
)
from tests.module_factory import ModuleFactory
from tests.unit.modules.service_anomaly_detector.test_service_connection_reader import (
    flow,
)


@pytest.mark.parametrize(
    "kind,offset,changes,client",
    [
        (
            "new_client",
            61,
            {"saddr": "192.0.2.11", "state": "S0", "history": "S", "dpkts": 0},
            "client-b",
        ),
        ("unusual_duration", 61, {"dur": 3600}, "client-a"),
        ("unusual_time", 10 * 3600, {}, "client-a"),
    ],
)
def test_short_test_settings_in_docs_work(
    kind: str, offset: float, changes: dict, client: str
) -> None:
    """The short test settings in the docs report anomalies after one minute.

    Parameters:
        kind: Expected anomaly reason.
        offset: Seconds between the first training flow and the tested one.
        changes: Flow fields that make the tested flow unusual.
        client: Client that made the tested flow.
    """
    factory = ModuleFactory()
    guide = Path("docs/service_anomaly_detection.md").read_text()
    section = guide.split("## Short tests", 1)[1]
    snippet = section.split("```yaml", 1)[1].split("```", 1)[0]
    settings = yaml.safe_load(snippet)["service_anomaly_detector"]
    assert settings.pop("enabled") is True
    module = factory.create_service_anomaly_detector_obj(**settings)
    start = flow()["starttime"]
    for index in range(10):
        if index == 9:
            assert not module.habit_tracker.services[
                "service"
            ].has_learned_enough(start + 61, module.settings)
        connection = ServiceConnection.build_from_zeek_flow(
            flow(uid=f"quick-{index}", starttime=start + index * 5)
        )
        assert (
            module.habit_tracker.check_connection(
                connection, "service", "client-a"
            )
            == []
        )
    service = module.habit_tracker.services["service"]
    assert not service.has_learned_enough(start + 59, module.settings)
    assert service.has_learned_enough(start + 61, module.settings)
    early = ServiceConnection.build_from_zeek_flow(
        flow(
            uid="early-b",
            starttime=start + 59,
            state="S0",
            history="S",
            dpkts=0,
        )
    )
    assert (
        module.habit_tracker.check_connection(early, "service", "client-b")
        == []
    )
    connection = ServiceConnection.build_from_zeek_flow(
        flow(uid="quick-anomaly", starttime=start + offset, **changes)
    )
    reasons = module.habit_tracker.check_connection(
        connection, "service", client
    )
    assert [reason["kind"] for reason in reasons] == [kind]
    assert len(service.days_with_connections) == 1
    assert service.all_clients_habits.connection_count == 10


def train(
    module: object, days: int = 3, samples: int = 20, **changes: object
) -> None:
    """Feed the detector normal connections spread over several days.

    Parameters:
        module: Test module with a real detector.
        days: Number of days with traffic.
        samples: Connections per day.
        changes: Flow fields to override.
    """
    for day in range(days):
        for index in range(samples):
            connection = ServiceConnection.build_from_zeek_flow(
                flow(day, uid=f"train-{day}-{index}", **changes)
            )
            assert (
                module.habit_tracker.check_connection(
                    connection, "service", "client-a"
                )
                == []
            )


@pytest.mark.parametrize(
    "state,history,packets,accepted",
    [
        ("SF", "ShADadFf", 10, True),
        ("S0", "S", 0, False),
        ("REJ", "Sr", 1, False),
    ],
)
def test_new_client_is_reported_and_not_learned(
    state: str, history: str, packets: int, accepted: bool
) -> None:
    """A new client of a trained service is reported, even if it failed.

    Parameters:
        state: Zeek connection state.
        history: Zeek connection history.
        packets: Packets sent by the server.
        accepted: Whether the connection was established.
    """
    module = ModuleFactory().create_service_anomaly_detector_obj(
        training_hours=24
    )
    train(module)
    connection = ServiceConnection.build_from_zeek_flow(
        flow(4, uid="new-b", state=state, history=history, dpkts=packets)
    )
    reasons = module.habit_tracker.check_connection(
        connection, "service", "client-b"
    )
    assert reasons == [
        {"kind": "new_client", "accepted": accepted, "known_clients": 1}
    ]
    assert "client-b" not in module.habit_tracker.services["service"].clients


def test_failed_connections_do_not_create_services() -> None:
    """Rejected or unanswered connections do not prove a service exists."""
    module = ModuleFactory().create_service_anomaly_detector_obj()
    for state in ("REJ", "S0"):
        connection = ServiceConnection.build_from_zeek_flow(
            flow(uid=state, state=state, history="Sr", dpkts=1)
        )
        assert (
            module.habit_tracker.check_connection(connection, state, "client")
            == []
        )
    assert not module.habit_tracker.services


def test_one_busy_day_is_not_enough_training() -> None:
    """Training needs several days of traffic, and old flows raise nothing."""
    module = ModuleFactory().create_service_anomaly_detector_obj(
        training_hours=24
    )
    train(module, days=1, samples=100)
    connection = ServiceConnection.build_from_zeek_flow(
        flow(20, uid="later", saddr="192.0.2.11")
    )
    assert (
        module.habit_tracker.check_connection(connection, "service", "b") == []
    )
    assert not module.habit_tracker.services["service"].has_learned_enough(
        connection.start_time, module.settings
    )
    train(module, days=3, samples=2)
    old = ServiceConnection.build_from_zeek_flow(flow(uid="old-completion"))
    assert (
        module.habit_tracker.check_connection(old, "service", "late-original")
        == []
    )


@pytest.mark.parametrize("duration,direction", [(3600, "long"), (1, "short")])
def test_unusual_duration_is_reported_and_not_learned(
    duration: float, direction: str
) -> None:
    """Too long and too short connections are reported but not learned.

    Parameters:
        duration: Connection length in seconds.
        direction: Whether it is expected to be long or short.
    """
    module = ModuleFactory().create_service_anomaly_detector_obj(
        training_hours=24
    )
    train(module)
    client = module.habit_tracker.services["service"].clients["client-a"]
    previous = deepcopy(client.convert_to_dict())
    connection = ServiceConnection.build_from_zeek_flow(
        flow(4, uid="duration", dur=duration)
    )
    reasons = module.habit_tracker.check_connection(
        connection, "service", "client-a"
    )
    assert len(reasons) == 1
    assert reasons[0]["kind"] == "unusual_duration"
    assert reasons[0]["direction"] == direction
    assert client.connection_count == previous["count"]
    assert client.log_durations == previous["durations"]
    assert client.active_half_hours_per_day == previous["activity"]


@pytest.mark.parametrize(
    "state,history,proto",
    [("S1", "ShA", "tcp"), ("SF", "Dd", "udp")],
)
def test_unfinished_and_udp_flows_do_not_teach_durations(
    state: str, history: str, proto: str
) -> None:
    """Their real length is unknown, so only finished TCP flows count.

    Parameters:
        state: Zeek connection state.
        history: Zeek connection history.
        proto: Transport protocol.
    """
    module = ModuleFactory().create_service_anomaly_detector_obj()
    train(module, days=3, state=state, history=history, proto=proto)
    summary = module.habit_tracker.services["service"].all_clients_habits
    assert summary.connection_count == 60
    assert not summary.log_durations


def test_both_common_durations_stay_normal() -> None:
    """A service with short and long sessions accepts both lengths."""
    module = ModuleFactory().create_service_anomaly_detector_obj(
        mode="train", training_hours=24
    )
    train(module, dur=60)
    for index in range(20):
        connection = ServiceConnection.build_from_zeek_flow(
            flow(4, uid=f"long-{index}", dur=3600)
        )
        module.habit_tracker.check_connection(
            connection, "service", "client-a"
        )
    module.settings.mode = "detect"
    for duration in (60, 3600):
        connection = ServiceConnection.build_from_zeek_flow(
            flow(5, uid=f"normal-{duration}", dur=duration)
        )
        assert (
            module.habit_tracker.check_connection(
                connection, "service", "client-a"
            )
            == []
        )


@pytest.mark.parametrize("hour,expected", [(10, False), (3, True)])
def test_unusual_hour_is_reported_for_a_regular_client(
    hour: int, expected: bool
) -> None:
    """After weeks at the same hour, only a far-off hour is reported.

    Parameters:
        hour: Hour of the new connection.
        expected: Whether that hour is expected to be reported.
    """
    module = ModuleFactory().create_service_anomaly_detector_obj(
        mode="train", min_connections_before_checking=10
    )
    train(module, days=28, samples=1)
    module.settings.mode = "detect"
    connection = ServiceConnection.build_from_zeek_flow(
        flow(28, hour, uid="time-check")
    )
    reasons = module.habit_tracker.check_connection(
        connection, "service", "client-a"
    )
    assert bool(reasons) is expected
    if expected:
        assert reasons[0]["kind"] == "unusual_time"
        assert reasons[0]["observed_days"] == 20


def test_midnight_and_irregular_schedules_are_not_unusual() -> None:
    """23:00 is close to 00:00, and an all-day client has no routine."""
    module = ModuleFactory().create_service_anomaly_detector_obj(mode="train")
    train(module, days=28, samples=1, hour=23)
    module.settings.mode = "detect"
    client = module.habit_tracker.services["service"].clients["client-a"]
    timestamp = flow(28, 0)["starttime"]
    assert find_unusual_hour(client, timestamp, module.settings) is None
    module.settings.mode = "train"
    for day in range(28):
        for hour in range(24):
            connection = ServiceConnection.build_from_zeek_flow(
                flow(day, hour, uid=f"variable-{day}-{hour}")
            )
            module.habit_tracker.check_connection(
                connection, "service", "client-a"
            )
    assert (
        find_unusual_hour(client, flow(28, 3)["starttime"], module.settings)
        is None
    )


def test_weekend_hour_is_not_judged_without_weekend_history() -> None:
    """A client seen only on weekdays has no known weekend routine."""
    module = ModuleFactory().create_service_anomaly_detector_obj(mode="train")
    for day in range(28):
        if day % 7 < 5:
            connection = ServiceConnection.build_from_zeek_flow(
                flow(day, uid=f"weekday-{day}")
            )
            module.habit_tracker.check_connection(
                connection, "service", "client-a"
            )
    client = module.habit_tracker.services["service"].clients["client-a"]
    assert (
        find_unusual_hour(client, flow(33, 3)["starttime"], module.settings)
        is None
    )


def test_hour_is_not_judged_without_recent_past_history() -> None:
    """History that is too old, or later than the flow, is not used."""
    module = ModuleFactory().create_service_anomaly_detector_obj(mode="train")
    train(module, days=28, samples=1)
    client = module.habit_tracker.services["service"].clients["client-a"]
    assert (
        find_unusual_hour(client, flow(100, 3)["starttime"], module.settings)
        is None
    )
    assert (
        find_unusual_hour(client, flow(1, 3)["starttime"], module.settings)
        is None
    )


def test_full_client_list_stops_new_client_reports() -> None:
    """When some clients could not be saved, nobody can be called new."""
    module = ModuleFactory().create_service_anomaly_detector_obj(
        mode="train", training_hours=0, max_clients_kept_in_memory=1
    )
    train(module)
    connection = ServiceConnection.build_from_zeek_flow(flow(4, uid="at-cap"))
    module.habit_tracker.check_connection(connection, "service", "b")
    module.settings.mode = "auto"
    connection = ServiceConnection.build_from_zeek_flow(
        flow(5, uid="after-cap")
    )
    assert (
        module.habit_tracker.check_connection(connection, "service", "c") == []
    )
    assert module.habit_tracker.total_client_count == 1
    assert not module.habit_tracker.services["service"].is_client_list_complete


def test_repeated_flows_service_limit_and_expiry() -> None:
    """Count a flow once, cap the services and forget inactive ones."""
    module = ModuleFactory().create_service_anomaly_detector_obj(
        max_services_kept_in_memory=1, days_before_forgetting_inactive=1
    )
    connection = ServiceConnection.build_from_zeek_flow(flow(uid="same"))
    module.habit_tracker.check_connection(connection, "a", "client")
    module.habit_tracker.check_connection(connection, "a", "client")
    assert (
        module.habit_tracker.services["a"].all_clients_habits.connection_count
        == 1
    )
    second = ServiceConnection.build_from_zeek_flow(flow(uid="capacity"))
    assert module.habit_tracker.check_connection(second, "b", "client") == []
    assert list(module.habit_tracker.services) == ["a"]
    later = ServiceConnection.build_from_zeek_flow(flow(3, uid="expire"))
    module.habit_tracker.check_connection(later, "a", "client")
    assert (
        module.habit_tracker.services["a"].all_clients_habits.connection_count
        == 1
    )
    assert "a" not in module.habit_tracker.forgotten_keys


@pytest.mark.parametrize("full_list", ["services", "clients"])
def test_remote_service_is_dropped_to_learn_a_local_one(
    full_list: str,
) -> None:
    """When memory is full, a service outside our network is forgotten so a
    local service, or a new client of a local service, can still be learned.

    Parameters:
        full_list: which limit is reached, the services or the clients.
    """
    module = ModuleFactory().create_service_anomaly_detector_obj(
        max_services_kept_in_memory=2 if full_list == "services" else 3,
        max_clients_kept_in_memory=2,
    )
    tracker = module.habit_tracker
    tracker.check_connection(
        ServiceConnection.build_from_zeek_flow(flow(uid="local-first")),
        "local-a",
        "client-a",
        is_local_service=True,
    )
    tracker.check_connection(
        ServiceConnection.build_from_zeek_flow(flow(uid="remote-first")),
        "remote",
        "client-a",
    )
    learned_service = "local-b" if full_list == "services" else "local-a"
    tracker.check_connection(
        ServiceConnection.build_from_zeek_flow(flow(uid="local-new")),
        learned_service,
        "client-b",
        is_local_service=True,
    )

    assert "remote" not in tracker.services
    assert "remote" in tracker.forgotten_keys
    assert tracker.total_client_count == 2
    assert tracker.services[learned_service].is_client_list_complete
    assert tracker.skipped_because_full_count == 0


@pytest.mark.parametrize(
    "is_local_service,expected_skipped_count", [(True, 1), (False, 0)]
)
def test_full_services_list_keeps_the_service_it_has(
    is_local_service: bool, expected_skipped_count: int
) -> None:
    """A local service is never dropped for another local one, and a service
    outside our network is never dropped for another one outside. Only the
    local service that couldn't be learned is counted for the warning.

    Parameters:
        is_local_service: whether both services are in our network.
        expected_skipped_count: services counted as not learned.
    """
    module = ModuleFactory().create_service_anomaly_detector_obj(
        max_services_kept_in_memory=1
    )
    tracker = module.habit_tracker
    for service_key in ("first", "second"):
        tracker.check_connection(
            ServiceConnection.build_from_zeek_flow(flow(uid=service_key)),
            service_key,
            "client",
            is_local_service=is_local_service,
        )

    assert list(tracker.services) == ["first"]
    assert not tracker.forgotten_keys
    assert tracker.skipped_because_full_count == expected_skipped_count


def test_local_service_missing_clients_is_learned_again() -> None:
    """A local service whose client list is incomplete is forgotten and
    trained again, so the clients we missed are not reported as new."""
    module = ModuleFactory().create_service_anomaly_detector_obj(
        training_hours=24,
        min_connections_before_checking=1,
        min_days_before_checking=1,
    )
    tracker = module.habit_tracker
    tracker.check_connection(
        ServiceConnection.build_from_zeek_flow(flow(uid="known")),
        "local",
        "client-a",
        is_local_service=True,
    )
    tracker.services["local"].is_client_list_complete = False

    assert tracker.forget_local_services_missing_clients() == 1
    assert tracker.total_client_count == 0
    assert "local" in tracker.forgotten_keys

    reasons = tracker.check_connection(
        ServiceConnection.build_from_zeek_flow(flow(2, uid="returning")),
        "local",
        "client-b",
        is_local_service=True,
    )
    assert reasons == []
    assert tracker.services["local"].is_client_list_complete
    assert "local" not in tracker.forgotten_keys


def test_detect_mode_limits_reports_and_does_not_learn() -> None:
    """Detect mode learns nothing and caps the reports per service."""
    module = ModuleFactory().create_service_anomaly_detector_obj(
        mode="train", training_hours=0, max_evidence_per_service_per_hour=2
    )
    train(module)
    module.settings.mode = "detect"
    for index in range(5):
        connection = ServiceConnection.build_from_zeek_flow(
            flow(4, uid=f"client-{index}")
        )
        reasons = module.habit_tracker.check_connection(
            connection, "service", f"new-{index}"
        )
        assert bool(reasons) is (index < 2)
    connection = ServiceConnection.build_from_zeek_flow(flow(4, uid="again"))
    assert (
        module.habit_tracker.check_connection(connection, "service", "new-0")
        == []
    )
    assert len(module.habit_tracker.services["service"].clients) == 1
    assert not module.habit_tracker.check_connection(
        connection, "unknown-service", "new"
    )
    assert "unknown-service" not in module.habit_tracker.services


def test_detect_mode_keeps_active_services_unchanged() -> None:
    """A service still in use is not expired and its counts stay the same."""
    module = ModuleFactory().create_service_anomaly_detector_obj(
        training_hours=24, days_before_forgetting_inactive=10
    )
    train(module)
    module.settings.mode = "detect"
    for day in (4, 9, 15):
        connection = ServiceConnection.build_from_zeek_flow(
            flow(day, uid=f"keep-{day}")
        )
        assert not module.habit_tracker.check_connection(
            connection, "service", "client-a"
        )
    assert (
        module.habit_tracker.services[
            "service"
        ].all_clients_habits.connection_count
        == 60
    )
    assert (
        module.habit_tracker.services["service"]
        .clients["client-a"]
        .connection_count
        == 60
    )


def test_missing_mac_does_not_make_a_client_new() -> None:
    """A device known by its MAC is not new when only its IP is seen."""
    module = ModuleFactory().create_service_anomaly_detector_obj(
        training_hours=24
    )
    train(module)
    service = module.habit_tracker.services["service"]
    service.clients["mac:02:00:00:00:00:10"] = service.clients.pop("client-a")
    connection = ServiceConnection.build_from_zeek_flow(
        flow(4, uid="missing-mac")
    )
    assert not module.habit_tracker.check_connection(
        connection, "service", "ip:192.0.2.10"
    )
    assert len(service.clients) == 1


def test_repeated_clock_change_hour_counts_once() -> None:
    """The hour repeated when clocks go back is not counted twice."""
    module = ModuleFactory().create_service_anomaly_detector_obj(
        mode="train", timezone="Europe/Prague"
    )
    for index, utc in enumerate(
        ("2026-10-25T00:30:00+00:00", "2026-10-25T01:30:00+00:00")
    ):
        connection = ServiceConnection.build_from_zeek_flow(
            flow(
                uid=f"dst-{index}",
                starttime=datetime.fromisoformat(utc).timestamp(),
            )
        )
        module.habit_tracker.check_connection(
            connection, "service", "client-a"
        )
    activity = (
        module.habit_tracker.services["service"]
        .clients["client-a"]
        .active_half_hours_per_day
    )
    assert len(activity) == 1
    assert next(iter(activity.values())).bit_count() == 1
