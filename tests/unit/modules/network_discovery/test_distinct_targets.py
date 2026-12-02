"""Tests for the counter that follows how big a confirmed scan is."""

import pytest

from modules.network_discovery.distinct_targets import DistinctTargets


@pytest.mark.parametrize("count", [0, 100, 1000, 10000, 100000])
def test_estimate_is_within_10_percent(count: int) -> None:
    """The count stays close to the real one, from a few IPs to 100k."""
    counter = DistinctTargets()
    for i in range(count):
        counter.add(f"198.{i//65536}.{(i//256)%256}.{i%256}")
    assert abs(counter.estimate() - count) <= max(1, count * 0.1)


def test_order_of_the_values_does_not_change_the_estimate() -> None:
    """Flows that arrive in another order give the same count."""
    first, second = DistinctTargets(), DistinctTargets()
    for i in range(10000):
        first.add(f"2001:db8::{i:x}")
        second.add(f"2001:db8::{9999-i:x}")
    assert first.estimate() == second.estimate()
