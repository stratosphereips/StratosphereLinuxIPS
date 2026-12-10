"""Reads the service_anomaly_detector options from slips.yaml and checks
their values."""

import math
from dataclasses import dataclass, fields
from typing import Any
from zoneinfo import ZoneInfo

from modules.supported_module_names import Modules

SUPPORTED_MODES = ("auto", "train", "detect")


@dataclass
class ServiceAnomalySettings:
    """
    The service_anomaly_detector section of slips.yaml, read and checked:
    the mode, the timezone, how long to train, when an hour or a length
    counts as unusual, evidence limits, memory limits and how often to save.
    each field has the same name as its option there, where it is explained.

    Why we need it:
        - the module has a lot of options, and many classes need them.
        - a wrong value stops us here with a ValueError that says which option
          is wrong, instead of causing weird detections later.

    How we use it:
        - the module calls read_from_config() once in init(). options missing
          from slips.yaml get the defaults written here.
        - the same object is then passed to the habit tracker, the new service
          finder and the saver.
    """

    mode: str = "auto"
    timezone: str = "UTC"
    training_hours: float = 168.0
    detect_new_services: bool = True
    max_hosts_kept_in_memory: int = 2048
    max_new_service_evidence_per_host_per_hour: int = 10
    min_connections_before_checking: int = 30
    min_days_before_checking: int = 3
    unusual_hour_min_days: int = 14
    unusual_hour_min_weekdays_or_weekend_days: int = 3
    unusual_hour_probability_threshold: float = 0.01
    unusual_hour_min_routine_strength: float = 0.35
    unusual_duration_min_connections: int = 50
    max_durations_kept_per_client: int = 128
    unusual_duration_min_score: float = 4.5
    unusual_duration_min_times_longer_or_shorter: float = 3.0
    unusual_duration_min_difference_seconds: float = 30.0
    keep_learning_from_known_clients: bool = True
    days_of_connection_hours_kept: int = 56
    days_before_forgetting_inactive: int = 90
    max_services_kept_in_memory: int = 8192
    max_clients_kept_in_memory: int = 8192
    max_clients_kept_per_service: int = 64
    seconds_before_repeating_evidence: float = 3600.0
    max_evidence_per_service_per_hour: int = 10
    seconds_between_saves: float = 30.0

    @classmethod
    def read_from_config(cls, conf: Any) -> "ServiceAnomalySettings":
        """
        Reads every option from slips.yaml, using the default for the ones
        that aren't there.

        Parameters:
            conf: the slips configuration reader.

        Returns:
            the checked settings. raises ValueError if a value is wrong.
        """
        configured_values = {}
        for option in fields(cls):
            value = conf.read_configuration(
                Modules.SERVICE_ANOMALY_DETECTOR.value,
                option.name,
                option.default,
            )
            configured_values[option.name] = cls._convert_option_value(
                option.name, value, type(option.default)
            )
        settings = cls(**configured_values)
        settings.validate()
        return settings

    @staticmethod
    def _convert_option_value(
        name: str, value: Any, expected_type: type
    ) -> Any:
        """
        Checks that an option has the right type.

        Parameters:
            name: the option, used in the error message.
            value: what slips.yaml has for it.
            expected_type: bool, int, float or str.

        Returns:
            the value, with numbers converted to the expected type.
            raises ValueError for a wrong type or a negative number.
        """
        if expected_type is bool:
            if not isinstance(value, bool):
                raise ValueError(f"{name} must be a boolean")
            return value
        if expected_type is str:
            if not isinstance(value, str):
                raise ValueError(f"{name} must be a string")
            return value
        if isinstance(value, bool):
            raise ValueError(f"{name} must be numeric")
        number = float(value)
        if not math.isfinite(number) or number < 0:
            raise ValueError(f"Invalid {name}")
        if expected_type is int and number != int(number):
            raise ValueError(f"{name} must be an integer")
        return expected_type(number)

    def validate(self) -> None:
        """
        Raises an error for an unknown mode or timezone, or a number
        outside its allowed range.
        """
        if self.mode not in SUPPORTED_MODES:
            raise ValueError(
                "Service anomaly mode must be auto, train or detect"
            )
        ZoneInfo(self.timezone)
        for name, (lowest, highest) in self._get_allowed_ranges().items():
            if not lowest <= getattr(self, name) <= highest:
                raise ValueError(
                    f"{name} must be between {lowest} and {highest}"
                )

    def _get_allowed_ranges(self) -> dict[str, tuple[float, float]]:
        """
        Returns the lowest and highest value accepted for each number.
        Some limits depend on other options.
        """
        kept_days = self.days_of_connection_hours_kept
        kept_durations = self.max_durations_kept_per_client
        return {
            "max_hosts_kept_in_memory": (1, 16384),
            "max_new_service_evidence_per_host_per_hour": (1, 100),
            "max_services_kept_in_memory": (1, 16384),
            "max_clients_kept_in_memory": (1, 16384),
            "max_clients_kept_per_service": (1, 512),
            "max_durations_kept_per_client": (10, 512),
            "days_of_connection_hours_kept": (1, 90),
            "days_before_forgetting_inactive": (1, 3650),
            "min_connections_before_checking": (1, 1000000),
            "min_days_before_checking": (1, kept_days),
            "unusual_hour_min_days": (1, kept_days),
            "unusual_hour_min_weekdays_or_weekend_days": (1, kept_days),
            "unusual_duration_min_connections": (10, kept_durations),
            "max_evidence_per_service_per_hour": (1, 100),
            "seconds_between_saves": (1, 300),
            "unusual_duration_min_times_longer_or_shorter": (1.01, 1000),
            "training_hours": (0, 87600),
            "seconds_before_repeating_evidence": (0, 2592000),
            "unusual_duration_min_difference_seconds": (0, 31536000),
            "unusual_duration_min_score": (1, 100),
            "unusual_hour_probability_threshold": (0.000001, 0.1),
            "unusual_hour_min_routine_strength": (0, 1),
        }
