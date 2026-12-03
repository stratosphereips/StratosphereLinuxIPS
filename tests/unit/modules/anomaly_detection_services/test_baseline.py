"""Tests for what the service detector learns and what it reports."""

from copy import deepcopy
from datetime import datetime
from pathlib import Path

import pytest
import yaml

from modules.anomaly_detection_services.models import Observation
from tests.module_factory import ModuleFactory
from tests.unit.modules.anomaly_detection_services.test_models import flow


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
def test_quick_test_settings_from_docs_detect_anomalies(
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
    section = guide.split("## Short functional tests", 1)[1]
    snippet = section.split("```yaml", 1)[1].split("```", 1)[0]
    settings = yaml.safe_load(snippet)["anomaly_detection_services"]
    assert settings.pop("enabled") is True
    module = factory.create_service_anomaly_obj(**settings)
    start = flow()["starttime"]
    for index in range(10):
        if index == 9:
            assert not module.detector.services["service"].ready(
                start + 61, module.settings
            )
        observation = Observation.from_zeek(
            flow(uid=f"quick-{index}", starttime=start + index * 5)
        )
        assert (
            module.detector.process(observation, "service", "client-a") == []
        )
    service = module.detector.services["service"]
    assert not service.ready(start + 59, module.settings)
    assert service.ready(start + 61, module.settings)
    early = Observation.from_zeek(
        flow(
            uid="early-b",
            starttime=start + 59,
            state="S0",
            history="S",
            dpkts=0,
        )
    )
    assert module.detector.process(early, "service", "client-b") == []
    observation = Observation.from_zeek(
        flow(uid="quick-anomaly", starttime=start + offset, **changes)
    )
    reasons = module.detector.process(observation, "service", client)
    assert [reason["kind"] for reason in reasons] == [kind]
    assert len(service.training_days) == 1
    assert service.summary.count == 10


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
            observation = Observation.from_zeek(
                flow(day, uid=f"train-{day}-{index}", **changes)
            )
            assert (
                module.detector.process(observation, "service", "client-a")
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
    module = ModuleFactory().create_service_anomaly_obj(training_hours=24)
    train(module)
    observation = Observation.from_zeek(
        flow(4, uid="new-b", state=state, history=history, dpkts=packets)
    )
    reasons = module.detector.process(observation, "service", "client-b")
    assert reasons == [
        {"kind": "new_client", "accepted": accepted, "known_clients": 1}
    ]
    assert "client-b" not in module.detector.services["service"].clients


def test_failed_connections_do_not_create_services() -> None:
    """Rejected or unanswered connections do not prove a service exists."""
    module = ModuleFactory().create_service_anomaly_obj()
    for state in ("REJ", "S0"):
        observation = Observation.from_zeek(
            flow(uid=state, state=state, history="Sr", dpkts=1)
        )
        assert module.detector.process(observation, state, "client") == []
    assert not module.detector.services


def test_one_busy_day_is_not_enough_training() -> None:
    """Training needs several days of traffic, and old flows raise nothing."""
    module = ModuleFactory().create_service_anomaly_obj(training_hours=24)
    train(module, days=1, samples=100)
    observation = Observation.from_zeek(
        flow(20, uid="later", saddr="192.0.2.11")
    )
    assert module.detector.process(observation, "service", "b") == []
    assert not module.detector.services["service"].ready(
        observation.timestamp, module.settings
    )
    train(module, days=3, samples=2)
    old = Observation.from_zeek(flow(uid="old-completion"))
    assert module.detector.process(old, "service", "late-original") == []


@pytest.mark.parametrize("duration,direction", [(3600, "long"), (1, "short")])
def test_unusual_duration_is_reported_and_not_learned(
    duration: float, direction: str
) -> None:
    """Too long and too short connections are reported but not learned.

    Parameters:
        duration: Connection length in seconds.
        direction: Whether it is expected to be long or short.
    """
    module = ModuleFactory().create_service_anomaly_obj(training_hours=24)
    train(module)
    client = module.detector.services["service"].clients["client-a"]
    previous = deepcopy(client.to_dict())
    observation = Observation.from_zeek(flow(4, uid="duration", dur=duration))
    reasons = module.detector.process(observation, "service", "client-a")
    assert len(reasons) == 1
    assert reasons[0]["kind"] == "unusual_duration"
    assert reasons[0]["direction"] == direction
    assert client.count == previous["count"]
    assert client.durations == previous["durations"]
    assert client.activity == previous["activity"]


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
    module = ModuleFactory().create_service_anomaly_obj()
    train(module, days=3, state=state, history=history, proto=proto)
    summary = module.detector.services["service"].summary
    assert summary.count == 60
    assert not summary.durations


def test_both_common_durations_stay_normal() -> None:
    """A service with short and long sessions accepts both lengths."""
    module = ModuleFactory().create_service_anomaly_obj(
        mode="train", training_hours=24
    )
    train(module, dur=60)
    for index in range(20):
        observation = Observation.from_zeek(
            flow(4, uid=f"long-{index}", dur=3600)
        )
        module.detector.process(observation, "service", "client-a")
    module.settings.mode = "detect"
    for duration in (60, 3600):
        observation = Observation.from_zeek(
            flow(5, uid=f"normal-{duration}", dur=duration)
        )
        assert (
            module.detector.process(observation, "service", "client-a") == []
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
    module = ModuleFactory().create_service_anomaly_obj(
        mode="train", min_training_connections=10
    )
    train(module, days=28, samples=1)
    module.settings.mode = "detect"
    observation = Observation.from_zeek(flow(28, hour, uid="time-check"))
    reasons = module.detector.process(observation, "service", "client-a")
    assert bool(reasons) is expected
    if expected:
        assert reasons[0]["kind"] == "unusual_time"
        assert reasons[0]["observed_days"] == 20


def test_midnight_and_irregular_schedules_are_not_unusual() -> None:
    """23:00 is close to 00:00, and an all-day client has no routine."""
    module = ModuleFactory().create_service_anomaly_obj(mode="train")
    train(module, days=28, samples=1, hour=23)
    module.settings.mode = "detect"
    client = module.detector.services["service"].clients["client-a"]
    timestamp = flow(28, 0)["starttime"]
    assert client.unusual_time(timestamp, module.settings) is None
    module.settings.mode = "train"
    for day in range(28):
        for hour in range(24):
            observation = Observation.from_zeek(
                flow(day, hour, uid=f"variable-{day}-{hour}")
            )
            module.detector.process(observation, "service", "client-a")
    assert (
        client.unusual_time(flow(28, 3)["starttime"], module.settings) is None
    )


def test_weekend_hour_is_not_judged_without_weekend_history() -> None:
    """A client seen only on weekdays has no known weekend routine."""
    module = ModuleFactory().create_service_anomaly_obj(mode="train")
    for day in range(28):
        if day % 7 < 5:
            observation = Observation.from_zeek(
                flow(day, uid=f"weekday-{day}")
            )
            module.detector.process(observation, "service", "client-a")
    client = module.detector.services["service"].clients["client-a"]
    assert (
        client.unusual_time(flow(33, 3)["starttime"], module.settings) is None
    )


def test_hour_is_not_judged_without_recent_past_history() -> None:
    """History that is too old, or later than the flow, is not used."""
    module = ModuleFactory().create_service_anomaly_obj(mode="train")
    train(module, days=28, samples=1)
    client = module.detector.services["service"].clients["client-a"]
    assert (
        client.unusual_time(flow(100, 3)["starttime"], module.settings) is None
    )
    assert (
        client.unusual_time(flow(1, 3)["starttime"], module.settings) is None
    )


def test_full_client_list_stops_new_client_reports() -> None:
    """When some clients could not be saved, nobody can be called new."""
    module = ModuleFactory().create_service_anomaly_obj(
        mode="train", training_hours=0, max_clients=1
    )
    train(module)
    observation = Observation.from_zeek(flow(4, uid="at-cap"))
    module.detector.process(observation, "service", "b")
    module.settings.mode = "auto"
    observation = Observation.from_zeek(flow(5, uid="after-cap"))
    assert module.detector.process(observation, "service", "c") == []
    assert module.detector.client_count == 1
    assert not module.detector.services["service"].clients_complete


def test_repeated_flows_service_limit_and_expiry() -> None:
    """Count a flow once, cap the services and forget inactive ones."""
    module = ModuleFactory().create_service_anomaly_obj(
        max_services=1, retention_days=1
    )
    observation = Observation.from_zeek(flow(uid="same"))
    module.detector.process(observation, "a", "client")
    module.detector.process(observation, "a", "client")
    assert module.detector.services["a"].summary.count == 1
    second = Observation.from_zeek(flow(uid="capacity"))
    assert module.detector.process(second, "b", "client") == []
    assert list(module.detector.services) == ["a"]
    later = Observation.from_zeek(flow(3, uid="expire"))
    module.detector.process(later, "a", "client")
    assert module.detector.services["a"].summary.count == 1
    assert "a" not in module.detector.deleted


def test_detect_mode_limits_reports_and_does_not_learn() -> None:
    """Detect mode learns nothing and caps the reports per service."""
    module = ModuleFactory().create_service_anomaly_obj(
        mode="train", training_hours=0, max_alerts_per_service_hour=2
    )
    train(module)
    module.settings.mode = "detect"
    for index in range(5):
        observation = Observation.from_zeek(flow(4, uid=f"client-{index}"))
        reasons = module.detector.process(
            observation, "service", f"new-{index}"
        )
        assert bool(reasons) is (index < 2)
    observation = Observation.from_zeek(flow(4, uid="again"))
    assert module.detector.process(observation, "service", "new-0") == []
    assert len(module.detector.services["service"].clients) == 1
    assert not module.detector.process(observation, "unknown-service", "new")
    assert "unknown-service" not in module.detector.services


def test_detect_mode_keeps_active_services_unchanged() -> None:
    """A service still in use is not expired and its counts stay the same."""
    module = ModuleFactory().create_service_anomaly_obj(
        training_hours=24, retention_days=10
    )
    train(module)
    module.settings.mode = "detect"
    for day in (4, 9, 15):
        observation = Observation.from_zeek(flow(day, uid=f"keep-{day}"))
        assert not module.detector.process(observation, "service", "client-a")
    assert module.detector.services["service"].summary.count == 60
    assert module.detector.services["service"].clients["client-a"].count == 60


def test_missing_mac_does_not_make_a_client_new() -> None:
    """A device known by its MAC is not new when only its IP is seen."""
    module = ModuleFactory().create_service_anomaly_obj(training_hours=24)
    train(module)
    service = module.detector.services["service"]
    service.clients["mac:02:00:00:00:00:10"] = service.clients.pop("client-a")
    observation = Observation.from_zeek(flow(4, uid="missing-mac"))
    assert not module.detector.process(observation, "service", "ip:192.0.2.10")
    assert len(service.clients) == 1


def test_repeated_clock_change_hour_counts_once() -> None:
    """The hour repeated when clocks go back is not counted twice."""
    module = ModuleFactory().create_service_anomaly_obj(
        mode="train", timezone="Europe/Prague"
    )
    for index, utc in enumerate(
        ("2026-10-25T00:30:00+00:00", "2026-10-25T01:30:00+00:00")
    ):
        observation = Observation.from_zeek(
            flow(
                uid=f"dst-{index}",
                starttime=datetime.fromisoformat(utc).timestamp(),
            )
        )
        module.detector.process(observation, "service", "client-a")
    activity = module.detector.services["service"].clients["client-a"].activity
    assert len(activity) == 1
    assert next(iter(activity.values())).bit_count() == 1
