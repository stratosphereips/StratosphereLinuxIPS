"""Checks whether a finished connection lasted much longer or shorter than
usual."""

import math

from modules.anomaly_detection_services.utils import (
    get_median_and_spread,
    get_quantile,
)

from .detection_settings_reader import ServiceAnomalySettings

# the smallest spread assumed, so that very steady connections don't make a
# small change look huge. in logarithm units
MIN_LOG_SPREAD = 0.25
USUAL_SHORTEST_QUANTILE = 0.01
USUAL_LONGEST_QUANTILE = 0.99


def find_unusual_duration(
    log_durations: list[float],
    duration: float,
    settings: ServiceAnomalySettings,
) -> dict | None:
    """
    A length is unusual only if it passes all three checks: far beyond the
    usual range, far from the typical length, and different by enough
    seconds.

    Parameters:
        log_durations: learned lengths, stored as logarithms.
        duration: the length of the checked connection in seconds.
        settings: the limits of the three checks.

    Returns:
        the reason to report, or None if the length is normal or too few
        were learned.
    """
    if len(log_durations) < settings.unusual_duration_min_connections:
        return None
    sorted_log_durations = sorted(log_durations)
    usual_shortest, usual_longest = _get_usual_duration_range(
        sorted_log_durations
    )
    ratio = settings.unusual_duration_min_times_longer_or_shorter
    is_longer = duration > usual_longest * ratio
    is_shorter = duration * ratio < usual_shortest
    nearest_usual = (
        usual_longest if duration > usual_longest else usual_shortest
    )
    score = _calc_difference_score(sorted_log_durations, duration)
    if (
        not (is_longer or is_shorter)
        or score < settings.unusual_duration_min_score
        or abs(duration - nearest_usual)
        < settings.unusual_duration_min_difference_seconds
    ):
        return None
    return {
        "kind": "unusual_duration",
        "direction": "long" if is_longer else "short",
        "seconds": duration,
        "usual_low_seconds": round(usual_shortest, 3),
        "usual_high_seconds": round(usual_longest, 3),
        "samples": len(sorted_log_durations),
        "difference_score": round(score, 3),
    }


def _get_usual_duration_range(
    sorted_log_durations: list[float],
) -> tuple[float, float]:
    """
    Parameters:
        sorted_log_durations: learned lengths, smallest first.

    Returns:
        (shortest, longest) usual length in seconds, ignoring the most
        extreme 1% on each side.
    """
    shortest = get_quantile(
        sorted_log_durations,
        USUAL_SHORTEST_QUANTILE,
        "lower",
        presorted=True,
    )
    longest = get_quantile(
        sorted_log_durations,
        USUAL_LONGEST_QUANTILE,
        "higher",
        presorted=True,
    )
    return math.expm1(shortest), math.expm1(longest)


def _calc_difference_score(
    sorted_log_durations: list[float], duration: float
) -> float:
    """
    Parameters:
        sorted_log_durations: learned lengths, smallest first.
        duration: the length being checked, in seconds.

    Returns:
        how far the length is from the typical one, measured in how much
        the learned lengths usually vary.
    """
    typical, spread = get_median_and_spread(
        sorted_log_durations, min_spread=MIN_LOG_SPREAD
    )
    return abs(math.log1p(duration) - typical) / spread
