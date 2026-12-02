"""Tests for the helpers that follow a scan that keeps going."""

import pytest

from slips_files.common.scan_progress import ConfirmedScan, get_scan_confidence


@pytest.mark.parametrize(
    "target_count,scan_like_ratio,can_be_confirmed,expected",
    [
        # only the minimum number of targets
        (10, 1, True, 0.85),
        # twice the minimum
        (20, 1, True, 0.95),
        # 10 times the minimum
        (100, 1, True, 1),
        # many targets, but not enough of them look like scanning
        (100, 0.92, True, 0.95),
        (100, 0.85, True, 0.85),
        # many targets, but the detector isn't sure it's a scan
        (100, 1, False, 0.85),
    ],
)
def test_get_scan_confidence(
    target_count: int,
    scan_like_ratio: float,
    can_be_confirmed: bool,
    expected: float,
) -> None:
    """The confidence only goes up when there are enough good targets."""
    assert (
        get_scan_confidence(
            0.85, target_count, 10, scan_like_ratio, can_be_confirmed
        )
        == expected
    )


def test_confirmed_scan_reports_every_power_of_ten() -> None:
    """
    A scan seeded with 100 targets is due again at 1000 targets, then
    waits for 10000. Seeing the same target again changes nothing.
    """
    targets = ((str(i), f"uid-{i}") for i in range(100))
    scan = ConfirmedScan.start_from_targets(targets, 1000, 1001)
    assert not scan.has_reached_next_milestone()

    for i in range(100, 1200):
        scan.add_target(str(i), f"uid-{i}", 1002)
    assert scan.has_reached_next_milestone()

    scan.raise_next_milestone()
    assert not scan.has_reached_next_milestone()
    assert scan.next_milestone == 10000

    count = scan.distinct_targets.estimate()
    for _ in range(5000):
        scan.add_target("100", "uid-100", 1003)
    assert scan.distinct_targets.estimate() == count
    assert len(scan.uid_per_recent_target) == 20
    assert scan.last_flow_time == 1003
