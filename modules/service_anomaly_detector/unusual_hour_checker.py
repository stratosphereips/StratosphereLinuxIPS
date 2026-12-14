"""Checks whether a connection starts at an unusual hour for a client or a
service. Weekdays and weekends are learned separately."""

from datetime import datetime
from zoneinfo import ZoneInfo

from .learned_service_habits import (
    HALF_HOURS_PER_DAY,
    ConnectionTimingHabits,
    get_half_hour_of_day,
)
from .detection_settings_reader import ServiceAnomalySettings

# (distance in half hours, weight). activity at 09:00 also makes 08:30 and
# 09:30 look normal
NEIGHBOUR_WEIGHTS = ((-2, 1), (-1, 2), (0, 3), (1, 2), (2, 1))
NEIGHBOUR_WEIGHTS_TOTAL = 9
# added to every half hour, so that none is treated as impossible
STARTING_WEIGHT_PER_HALF_HOUR = 0.2
# 12 half hours are a quarter of the day
BUSIEST_HALF_HOURS = 12


def find_unusual_hour(
    habits: ConnectionTimingHabits,
    start_time: float,
    settings: ServiceAnomalySettings,
) -> dict | None:
    """
    Parameters:
        habits: what is known about the client or service.
        start_time: when the connection started.
        settings: how much history and how regular a routine is needed.

    Returns:
        the reason to report, or None if the hour is normal or there isn't
        enough regular history to judge.
    """
    local_time = datetime.fromtimestamp(
        start_time, ZoneInfo(settings.timezone)
    )
    today = local_time.toordinal()
    recent_days = _get_recent_days(habits, today, settings)
    if len(recent_days) < settings.unusual_hour_min_days:
        return None
    probabilities, similar_days, routine_strength = _get_hour_profile(
        habits, recent_days, local_time
    )
    if (
        similar_days < settings.unusual_hour_min_weekdays_or_weekend_days
        or routine_strength < settings.unusual_hour_min_routine_strength
    ):
        return None
    probability = probabilities[get_half_hour_of_day(local_time)]
    if probability >= settings.unusual_hour_probability_threshold:
        return None
    return {
        "kind": "unusual_time",
        "local_time": local_time.isoformat(),
        "probability": round(probability, 6),
        "observed_days": similar_days,
    }


def _get_recent_days(
    habits: ConnectionTimingHabits,
    today: int,
    settings: ServiceAnomalySettings,
) -> dict[int, int]:
    """
    Parameters:
        habits: what is known about the client or service.
        today: day number of the connection being checked.
        settings: how many days count as recent.

    Returns:
        {day number: active half hours} for the recent days up to today.
    """
    oldest_day = today - settings.days_of_connection_hours_kept
    return {
        day: bits
        for day, bits in habits.active_half_hours_per_day.items()
        if oldest_day < day <= today
    }


def _get_hour_profile(
    habits: ConnectionTimingHabits,
    recent_days: dict[int, int],
    local_time: datetime,
) -> tuple[list[float], int, float]:
    """
    Builds, or reuses, how likely each half hour is on this kind of day.

    Parameters:
        habits: what is known about the client or service.
        recent_days: the days to learn from.
        local_time: when the checked connection started.

    Returns:
        (chance of each half hour, number of similar days, how strong the
        daily routine is).
    """
    is_weekend = int(local_time.weekday() >= 5)
    cache_key = is_weekend, local_time.toordinal()
    if cache_key not in habits.cached_hour_profiles:
        days_per_half_hour, similar_days = _count_days_per_half_hour(
            recent_days, is_weekend
        )
        probabilities = _calc_half_hour_probabilities(days_per_half_hour)
        if len(habits.cached_hour_profiles) >= 2:
            habits.cached_hour_profiles.clear()
        habits.cached_hour_profiles[cache_key] = (
            probabilities,
            similar_days,
            _calc_routine_strength(probabilities),
        )
    return habits.cached_hour_profiles[cache_key]


def _count_days_per_half_hour(
    recent_days: dict[int, int], is_weekend: int
) -> tuple[list[int], int]:
    """
    Parameters:
        recent_days: {day number: active half hours}.
        is_weekend: 1 to count weekend days only, 0 for weekdays only.

    Returns:
        (on how many days each half hour was active, number of days).
    """
    days_per_half_hour = [0] * HALF_HOURS_PER_DAY
    similar_days = 0
    for day, bits in recent_days.items():
        if int(datetime.fromordinal(day).weekday() >= 5) != is_weekend:
            continue
        similar_days += 1
        for half_hour in range(HALF_HOURS_PER_DAY):
            days_per_half_hour[half_hour] += bool(bits & (1 << half_hour))
    return days_per_half_hour, similar_days


def _calc_half_hour_probabilities(
    days_per_half_hour: list[int],
) -> list[float]:
    """
    Parameters:
        days_per_half_hour: on how many days each half hour was active.

    Returns:
        the chance of activity in each half hour, after spreading some of it
        to the half hours around it. the chances add up to 1.
    """
    weights = [
        STARTING_WEIGHT_PER_HALF_HOUR
        + sum(
            weight
            * days_per_half_hour[(half_hour + distance) % HALF_HOURS_PER_DAY]
            for distance, weight in NEIGHBOUR_WEIGHTS
        )
        / NEIGHBOUR_WEIGHTS_TOTAL
        for half_hour in range(HALF_HOURS_PER_DAY)
    ]
    total = sum(weights)
    return [weight / total for weight in weights]


def _calc_routine_strength(probabilities: list[float]) -> float:
    """
    Parameters:
        probabilities: the chance of activity in each half hour.

    Returns:
        0 when activity is spread evenly over the day, 1 when all of it is
        in the busiest quarter of the day.
    """
    busiest_share = sum(sorted(probabilities)[-BUSIEST_HALF_HOURS:])
    return (busiest_share - 0.25) / 0.75
