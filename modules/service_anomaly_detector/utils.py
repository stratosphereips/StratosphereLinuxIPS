"""Small statistics helpers shared by the anomaly detectors of Slips."""

import math
from collections.abc import Sequence
from statistics import median
from typing import Literal

# multiplying the median absolute deviation by this number makes it
# comparable to a standard deviation when the values follow a normal
# distribution
MAD_TO_STANDARD_DEVIATION = 1.4826


def get_quantile(
    values: Sequence[float],
    probability: float,
    method: Literal["linear", "lower", "higher"] = "linear",
    *,
    presorted: bool = False,
) -> float:
    """
    Returns the value below which the given fraction of the values fall.
    For example probability=0.5 returns the median. The given list is
    not changed.

    Parameters:
        values: the numbers to look at.
        probability: a fraction between 0 and 1. anything outside that
            range is treated as 0 or 1.
        method: what to do when the answer falls between two values.
            "linear" mixes the two, "lower" takes the smaller one and
            "higher" takes the bigger one.
        presorted: set it to True when values are already sorted from
            smallest to biggest, to skip sorting them again.

    Returns:
        the quantile, or 0 when there are no values.
    """
    if method not in {"linear", "lower", "higher"}:
        raise ValueError("Unsupported quantile method")
    if not values:
        return 0.0
    sorted_values = values if presorted else sorted(values)
    clamped_probability = min(1.0, max(0.0, float(probability)))
    # the wanted position usually falls between two neighbouring values
    position = clamped_probability * (len(sorted_values) - 1)
    lower_index, higher_index = math.floor(position), math.ceil(position)
    if method == "lower" or lower_index == higher_index:
        return sorted_values[lower_index]
    if method == "higher":
        return sorted_values[higher_index]
    distance_from_lower = position - lower_index
    return (
        sorted_values[lower_index] * (1.0 - distance_from_lower)
        + sorted_values[higher_index] * distance_from_lower
    )


def get_median_and_spread(
    values: Sequence[float], min_spread: float
) -> tuple[float, float]:
    """
    Returns the median of the values and how spread out they are around
    it. The median is used instead of the average so that a few very big
    or very small values do not change the answer much.

    Parameters:
        values: the numbers to look at.
        min_spread: the smallest spread to return, so callers that
            divide by the spread never divide by a tiny number.

    Returns:
        (median, spread). the spread is the median distance from the
        median, scaled to be comparable to a standard deviation. when
        there are no values it returns (0, min_spread).
    """
    if not values:
        return 0.0, min_spread
    middle = median(values)
    median_distance_from_middle = median(
        [abs(value - middle) for value in values]
    )
    return middle, max(
        MAD_TO_STANDARD_DEVIATION * median_distance_from_middle, min_spread
    )
