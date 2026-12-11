"""Tests for the shared statistics helpers and the HTTPS detector's math."""

from copy import deepcopy

import pytest

from modules.https_anomaly_detector.https_anomaly_detector import UsualValueTracker
from modules.service_anomaly_detector.utils import (
    get_quantile,
    get_median_and_spread,
)
from tests.module_factory import ModuleFactory


@pytest.mark.parametrize(
    "values,probability,method,expected",
    [
        ([], 0.5, "linear", 0.0),
        ([7.0], 0.1, "linear", 7.0),
        ([10.0, 0.0], 0.25, "linear", 2.5),
        ([10.0, 0.0], 0.25, "lower", 0.0),
        ([10.0, 0.0], 0.25, "higher", 10.0),
        ([0.0, 10.0, 20.0], 0.5, "higher", 10.0),
        ([1.0, 8.0], -1.0, "linear", 1.0),
        ([1.0, 8.0], 2.0, "linear", 8.0),
    ],
)
def test_get_quantile(
    values: list[float], probability: float, method: str, expected: float
) -> None:
    """Return the right quantile and leave the given list unchanged.

    Parameters:
        values: Numbers to look at, maybe empty or unsorted.
        probability: Wanted fraction.
        method: How to pick a value between two numbers.
        expected: Expected result.
    """
    _module = ModuleFactory().create_service_anomaly_detector_obj()
    original = deepcopy(values)
    assert get_quantile(values, probability, method) == pytest.approx(expected)
    assert get_quantile(
        sorted(values), probability, method, presorted=True
    ) == pytest.approx(expected)
    assert values == original


def test_get_quantile_rejects_unknown_method() -> None:
    """An unknown method name raises an error."""
    _module = ModuleFactory().create_service_anomaly_detector_obj()
    with pytest.raises(ValueError, match="quantile method"):
        get_quantile([1.0, 2.0], 0.5, "nearest")


@pytest.mark.parametrize(
    "values,floor,center,scale",
    [
        ([], 0.25, 0.0, 0.25),
        ([2.0] * 10, 0.0, 2.0, 0.0),
        ([1.0, 2.0, 3.0, 4.0, 100000.0], 0.25, 3.0, 1.4826),
        ([1.0, 2.0, 3.0, 4.0], 0.25, 2.5, 1.4826),
        ([1.0, 2.0, 3.0, 4.0], 10.0, 2.5, 10.0),
    ],
)
def test_get_median_and_spread(
    values: list[float], floor: float, center: float, scale: float
) -> None:
    """Big outliers barely matter and the spread never goes below the floor.

    Parameters:
        values: Numbers to look at.
        floor: Smallest spread allowed.
        center: Expected median.
        scale: Expected spread.
    """
    _module = ModuleFactory().create_service_anomaly_detector_obj()
    assert get_median_and_spread(values, floor) == pytest.approx(
        (center, scale)
    )


def test_https_score_threshold_and_floor() -> None:
    """Check the HTTPS detector's score, learned threshold and spread floor."""
    _module = ModuleFactory().create_service_anomaly_detector_obj()
    stats = UsualValueTracker(
        min_std_floor=0.25,
        value_window=[float(value) for value in range(11)],
        training_values=[float(value) for value in range(10)] + [50.0],
        residuals=[1.0, 2.0, 3.0, 4.0, 5.0],
        floor_update_beta=1.0,
    )
    assert stats.robust_zscore(20.0) == pytest.approx(15.0 / (3 * 1.4826))
    stats.calibrate_empirical_threshold(3.5, quantile=0.95)
    assert stats.empirical_threshold == pytest.approx(25.0 / (3 * 1.4826))
    stats.update_min_std_floor()
    assert stats.min_std_floor == pytest.approx(1.4826)


def test_https_fallbacks_with_little_or_constant_data() -> None:
    """Too few or identical values fall back to simple defaults."""
    _module = ModuleFactory().create_service_anomaly_detector_obj()
    stats = UsualValueTracker(mean=2.0, var=4.0, value_window=[2.0])
    assert stats.robust_zscore(8.0) == 3.0
    stats.calibrate_empirical_threshold(3.5)
    assert stats.empirical_threshold == 3.5
    stats.training_values = [2.0] * 10
    stats.min_std_floor = 0.0
    stats.calibrate_empirical_threshold(4.0)
    assert stats.empirical_threshold == 4.0
