"""Tests for the helpers that follow a scan that keeps going."""

import pytest

from slips_files.common.scan_progress import ConfirmedScan, get_scan_confidence


@pytest.mark.parametrize(
    "count,quality,strong,expected",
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
    count: int, quality: float, strong: bool, expected: float
) -> None:
    """The confidence only goes up when there are enough good targets."""
    assert get_scan_confidence(0.85, count, 10, quality, strong) == expected


def test_confirmed_scan_reports_every_power_of_ten() -> None:
    """
    A scan seeded with 100 targets is due again at 1000 targets, then
    waits for 10000. Seeing the same target again changes nothing.
    """
    targets = ((str(i), f"uid-{i}") for i in range(100))
    scan = ConfirmedScan.seed(targets, 1000, 1001)
    assert not scan.is_due()

    for i in range(100, 1200):
        scan.observe(str(i), f"uid-{i}", 1002)
    assert scan.is_due()

    scan.mark_reported()
    assert not scan.is_due()
    assert scan.next_milestone == 10000

    count = scan.counter.estimate()
    for _ in range(5000):
        scan.observe("100", "uid-100", 1003)
    assert scan.counter.estimate() == count
    assert len(scan.samples) == 20
    assert scan.last == 1003
