"""Numeric rhythm regression tests independent of Redis and TensorFlow."""

import random
from dataclasses import replace

import pytest

from modules.beacon_detector.repeating_connection_finder import (
    ConnectionMeasurements,
    RepeatingConnectionFinder,
    extract_timing_features,
    find_repeating_interval,
)
from tests.module_factory import ModuleFactory


def event(
    index: int, timestamp: float | None = None, **changes: object
) -> ConnectionMeasurements:
    """Build an original-direction connection.

    Parameters:
        index: Unique flow number.
        timestamp: Optional packet start time.
        changes: ConnectionMeasurements field overrides.

    Returns:
        Independent numeric observation.
    """
    return replace(
        ConnectionMeasurements(
            str(index),
            1700000000 + index * 60 if timestamp is None else timestamp,
            0.2,
            "192.168.1.2",
            "8.8.8.8",
            443,
            "tcp",
            386,
            115,
            5,
            5,
            True,
        ),
        **changes,
    )


@pytest.mark.parametrize(
    "gaps,expected",
    [
        ([60.0] * 15, True),
        ([60, 62, 59, 58, 61] * 3, True),
        ([60, 60, 120, 60, 180] * 3, True),
        ([0.0] * 15, False),
        ([1, 1, 10, 100, 1000] * 3, False),
    ],
)
def test_rhythm(gaps: list[float], expected: bool) -> None:
    """Rhythm.

    Parameters:
        gaps: Observed interval test case.
        expected: Whether the intervals should form a recurring pattern.
    """
    module = ModuleFactory().create_beacon_detector_obj()
    result = find_repeating_interval(gaps, module.settings)
    assert bool(result) == expected
    if result:
        assert result["period"] == pytest.approx(60, abs=3)


@pytest.mark.parametrize(
    "mode", ["regular", "after-reply", "bursts", "random", "too-short"]
)
def test_numeric_features(mode: str) -> None:
    """Numeric features.

    Parameters:
        mode: Traffic pattern being exercised.
    """
    module = ModuleFactory().create_beacon_detector_obj()
    rng = random.Random(73)
    if mode == "bursts":
        events = [
            event(3 * i + j, 1700000000 + 60 * i + j * 0.2)
            for i in range(16)
            for j in range(3)
        ]
    elif mode == "random":
        times = sorted(rng.uniform(0, 2000) for _ in range(60))
        events = [event(i, 1700000000 + t) for i, t in enumerate(times)]
    elif mode == "after-reply":
        events = []
        clock = 1700000000.0
        for i in range(32):
            duration = rng.uniform(1, 180)
            events.append(event(i, clock, duration=duration))
            clock += duration + 30
    else:
        events = [event(i) for i in range(32 if mode == "regular" else 4)]
    result = extract_timing_features(events, module.settings)
    assert bool(result) == (mode not in {"random", "too-short"})
    if mode == "bursts":
        assert result["mode"] == "burst-to-burst"
        assert result["period"] == pytest.approx(60)
    if mode == "after-reply":
        assert result["mode"] == "after-reply"
        assert result["period"] == pytest.approx(30)


def test_pauses_resume_and_changed_behavior() -> None:
    """Pauses resume and changed behavior."""
    module = ModuleFactory().create_beacon_detector_obj(evaluate_interval_seconds=0.0)
    finder = module.connection_finder
    results = []
    for i in range(32):
        if result := finder.add_connection(event(i), "wifi", i):
            results.append(result)
    assert results
    key = results[-1][0]
    assert finder.should_alert(key, "periodic", event(31).timestamp)
    assert not finder.should_alert(key, "periodic", event(32).timestamp)
    assert finder.should_alert(key, "c2", event(32).timestamp)
    for i in range(32, 80):
        finder.add_connection(event(i, 1700000000 + 86400 + i * 60), "wifi", i)
    assert extract_timing_features(
        list(finder.checked_histories[key].connections), module.settings
    )["period"] == pytest.approx(60)
    rng = random.Random(92)
    times = sorted(rng.uniform(0, 5000) for _ in range(128))
    for i, offset in enumerate(times, 100):
        finder.add_connection(event(i, 1700000000 + 200000 + offset), "wifi", i)
    assert not extract_timing_features(
        list(finder.checked_histories[key].connections), module.settings
    )


def test_dedup_network_rollover_capacity_and_restore() -> None:
    """Dedup network rollover capacity and restore."""
    module = ModuleFactory().create_beacon_detector_obj(
        max_checked_histories=16,
        max_short_histories=16,
        window_connections=16,
        evaluate_interval_seconds=0.0,
    )
    finder = module.connection_finder
    for i in range(20):
        finder.add_connection(event(i), "wifi", i)
        finder.add_connection(event(i), "wifi", i)
    key = next(iter(finder.checked_histories))
    assert len(finder.checked_histories[key].connections) == 16
    finder.add_connection(event(20), "phone", 21)
    assert len(finder.checked_histories) == 1
    assert len(finder.short_histories) == 1
    finder.add_connection(event(200, event(18).timestamp + 1), "wifi", 22)
    assert len(finder.checked_histories[key].connections) == 16
    assert finder.late_flows == 1
    finder.should_alert(key, "periodic", event(20).timestamp)
    records = [
        (k, finder.convert_history_to_saved_dict(k))
        for k in reversed([*finder.checked_histories, *finder.short_histories])
    ]
    restored = RepeatingConnectionFinder(module.settings)
    restored.load_saved_histories(records)
    assert restored.convert_history_to_saved_dict(
        key
    ) == finder.convert_history_to_saved_dict(key)
    restored.add_connection(event(19), "wifi", 23)
    assert len(restored.checked_histories[key].connections) == 16
    for i in range(1000):
        finder.add_connection(
            event(i + 1000, dst=f"10.0.{i // 250}.{i % 250 + 1}"), "wifi", i
        )
    assert len(finder.checked_histories) <= 16
    assert len(finder.short_histories) <= 16
    assert len(finder.deleted_history_keys) <= 32
    assert len(finder.changed_history_keys) <= 32
    assert len(finder.seen_uids) <= 16 * 16


@pytest.mark.parametrize(
    "changes",
    [
        {"proto": "icmp"},
        {"daddr": "224.0.0.1"},
        {"dport": 0},
        {"dur": float("nan")},
        {"smac": "ff:ff:ff:ff:ff:ff"},
        {"uid": ""},
    ],
)
def test_reject_invalid_flow(changes: dict) -> None:
    """Reject invalid flow.

    Parameters:
        changes: Invalid values or field overrides being tested.
    """
    module = ModuleFactory().create_beacon_detector_obj()
    flow = {
        "type_": "conn",
        "uid": "x",
        "starttime": 1700000000,
        "dur": 1,
        "saddr": "192.168.1.2",
        "daddr": "8.8.8.8",
        "dport": 443,
        "proto": "tcp",
        **changes,
    }
    assert ConnectionMeasurements.from_flow(flow) is None
    assert not module.connection_finder.checked_histories


@pytest.mark.parametrize(
    "changes",
    [
        {"min_connections": 1},
        {"jitter_tolerance": True},
        {"max_checked_histories": 16.5},
        {"max_period_seconds": float("inf")},
        {"window_connections": 16, "min_connections": 20},
        {"max_period_seconds": 86400, "retention_hours": 1},
        {"max_short_histories": 0},
        {"report_growth_factor": 1},
    ],
)
def test_reject_invalid_settings(changes: dict) -> None:
    """Reject invalid settings.

    Parameters:
        changes: Invalid values or field overrides being tested.
    """
    factory = ModuleFactory()
    with pytest.raises(ValueError):
        factory.create_beacon_detector_obj(**changes)


def test_runtime_cadence_and_constant_epochs() -> None:
    """Runtime cadence and constant epochs."""
    module = ModuleFactory().create_beacon_detector_obj()
    finder = module.connection_finder
    result = None
    for i in range(20):
        result = (
            finder.add_connection(event(i, 1700000000 + i * 0.001), "scope", 0)
            or result
        )
    assert result is None
    key = next(iter(finder.checked_histories))
    assert len({e.timestamp for e in finder.checked_histories[key].connections}) == 20
    assert not find_repeating_interval([0] * 30, module.settings)


def test_short_connection_flood_preserves_checked_histories() -> None:
    """One-off destinations and short retry bursts cannot evict a mature window."""
    module = ModuleFactory().create_beacon_detector_obj(
        max_checked_histories=16, max_short_histories=16
    )
    finder = module.connection_finder
    for i in range(20):
        finder.add_connection(event(i), "network", i)
    key = next(iter(finder.checked_histories))
    for i in range(100):
        for retry in range(4):
            finder.add_connection(
                event(
                    1000 + i * 4 + retry,
                    timestamp=1700002000 + i,
                    dst=f"10.0.0.{i + 1}",
                ),
                "network",
                100 + i,
            )
    assert key in finder.checked_histories
    assert len(finder.checked_histories) == 1
    assert finder.dropped_checked_histories == 0
    assert finder.dropped_short_histories == 84
    assert len(finder.short_histories) == 16
    assert all(
        len(history.connections) == 4 for history in finder.short_histories.values()
    )
    assert all(
        history.connections.maxlen == 12 for history in finder.short_histories.values()
    )


def test_long_silence_requires_new_observations() -> None:
    """A resumed history earns a new finding from fresh connections."""
    module = ModuleFactory().create_beacon_detector_obj()
    finder = module.connection_finder
    for i in range(12):
        result = finder.add_connection(event(i), "network", i * 60)
    key, stats = result
    assert finder.should_alert(key, "periodic", event(11).timestamp, stats)
    for i in range(11):
        assert (
            finder.add_connection(
                event(i + 100, timestamp=1700010000 + i * 60),
                "network",
                10000 + i * 60,
            )
            is None
        )
    result = finder.add_connection(event(111, timestamp=1700010660), "network", 10660)
    assert result
    key, stats = result
    assert finder.should_alert(key, "periodic", 1700010660, stats)
    assert finder.checked_histories[key].reports["periodic"]["count"] == 12
    assert not finder.checked_histories[key].reports["periodic"]["continuation"]


def test_checked_history_capacity_still_bounds_retained_windows() -> None:
    """Promotion at a full mature pool discards one window and records the loss."""
    module = ModuleFactory().create_beacon_detector_obj(
        max_checked_histories=16, max_short_histories=16
    )
    for destination in range(17):
        for i in range(12):
            module.connection_finder.add_connection(
                event(
                    destination * 100 + i,
                    timestamp=1700000000 + destination * 1000 + i * 60,
                    dst=f"10.0.0.{destination+1}",
                ),
                "network",
                destination * 1000 + i * 60,
            )
    assert len(module.connection_finder.checked_histories) == 16
    assert not module.connection_finder.short_histories
    assert module.connection_finder.dropped_checked_histories == 1
    assert len(module.connection_finder.deleted_history_keys) == 1


@pytest.mark.parametrize("change", ["period", "mode", "interrupted"])
def test_changed_rhythm_and_interrupted_progress(change: str) -> None:
    """Changed timing bypasses old progress; a recovered same pattern uses cooldown.

    Parameters:
        change: New period, new timing method, or recovery after a failed check.
    """
    module = ModuleFactory().create_beacon_detector_obj()
    finder = module.connection_finder
    for i in range(12):
        result = finder.add_connection(event(i), "network", i * 60)
    key, stats = result
    assert finder.should_alert(key, "periodic", event(11).timestamp, stats)
    history = finder.checked_histories[key]
    if change == "period":
        stats = {**stats, "period": stats["period"] * 2}
    elif change == "mode":
        stats = {**stats, "mode": "after-reply"}
    else:
        history.reports["periodic"]["interrupted"] = True
    assert finder.should_alert(key, "periodic", event(12).timestamp, stats) is (
        change != "interrupted"
    )
    if change == "interrupted":
        assert finder.should_alert(key, "periodic", event(12).timestamp + 3600, stats)
    assert not history.reports["periodic"]["continuation"]
