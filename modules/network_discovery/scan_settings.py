"""The settings of the network_discovery module and the values they accept."""

import math
from dataclasses import Field, dataclass, fields
from typing import Any

from modules.supported_module_names import Modules

# the lowest and the highest value each setting accepts
ALLOWED_RANGES = {
    "horizontal_fast_window_seconds": (1, 3600),
    "horizontal_slow_window_seconds": (1, 86400),
    "horizontal_fast_min_targets": (5, 4096),
    "horizontal_slow_min_targets": (5, 4096),
    "horizontal_min_failure_ratio": (0.5, 1),
    "horizontal_success_history_seconds": (1, 86400),
    "horizontal_alert_cooldown_seconds": (1, 86400),
    "horizontal_evaluation_interval_seconds": (0, 60),
    "horizontal_max_source_port_pairs": (1, 4096),
    "horizontal_max_targets": (5, 4096),
    "vertical_window_seconds": (1, 86400),
    "vertical_min_ports": (5, 4096),
    "vertical_alert_cooldown_seconds": (1, 86400),
    "vertical_max_source_destination_pairs": (1, 4096),
    "vertical_max_ports": (5, 4096),
    "dhcp_icmp_max_sources": (1, 4096),
    "dhcp_icmp_quiet_seconds": (1, 86400),
    "dhcp_min_addresses": (2, 100),
}


@dataclass(frozen=True)
class ScanSettings:
    """
    The network_discovery settings of slips.yaml. They decide how many
    failed targets or ports make a scan, how often a scan is reported, and
    how much the detectors are allowed to remember.
    """

    horizontal_fast_window_seconds: float = 60.0
    horizontal_slow_window_seconds: float = 1800.0
    horizontal_fast_min_targets: int = 10
    horizontal_slow_min_targets: int = 25
    horizontal_min_failure_ratio: float = 0.8
    horizontal_success_history_seconds: float = 3600.0
    horizontal_alert_cooldown_seconds: float = 300.0
    horizontal_evaluation_interval_seconds: float = 1.0
    horizontal_max_source_port_pairs: int = 256
    horizontal_max_targets: int = 256
    vertical_window_seconds: float = 3600.0
    vertical_min_ports: int = 10
    vertical_alert_cooldown_seconds: float = 300.0
    vertical_max_source_destination_pairs: int = 256
    vertical_max_ports: int = 256
    dhcp_icmp_max_sources: int = 256
    dhcp_icmp_quiet_seconds: float = 300.0
    dhcp_min_addresses: int = 4

    @classmethod
    def load_from_config(cls, conf: Any) -> "ScanSettings":
        """
        Reads the network_discovery section of the config file.

        Parameters:
            conf: the slips ConfigParser.

        Returns:
            the settings. the ones missing from the config file keep
            their default values.
        """
        settings = cls(
            **{
                setting.name: conf.read_configuration(
                    Modules.NETWORK_DISCOVERY.value,
                    setting.name,
                    setting.default,
                )
                for setting in fields(cls)
            }
        )
        settings.validate()
        return settings

    def validate(self) -> None:
        """
        Raises a ValueError if a setting is outside its allowed range, or
        if two settings contradict each other.
        """
        for setting in fields(self):
            self._validate_range(setting)
        if (
            self.horizontal_slow_window_seconds
            < self.horizontal_fast_window_seconds
        ):
            raise ValueError("The slow scan period must cover the fast period")
        if self.horizontal_max_targets < max(
            self.horizontal_fast_min_targets, self.horizontal_slow_min_targets
        ):
            raise ValueError(
                "horizontal_max_targets must cover both target thresholds"
            )
        if self.vertical_max_ports < self.vertical_min_ports:
            raise ValueError(
                "vertical_max_ports must cover vertical_min_ports"
            )

    def _validate_range(self, setting: Field) -> None:
        """
        Raises a ValueError if the value of a setting isn't a number within
        its allowed range. Settings with a whole number as default only
        accept whole numbers.

        Parameters:
            setting: the dataclass field of the setting to check.
        """
        value = getattr(self, setting.name)
        low, high = ALLOWED_RANGES[setting.name]
        is_number = not isinstance(value, bool) and isinstance(
            value, (float, int)
        )
        must_be_whole = isinstance(setting.default, int)
        if (
            not is_number
            or not math.isfinite(value)
            or not low <= value <= high
            or (must_be_whole and not isinstance(value, int))
        ):
            raise ValueError(
                f"{setting.name} must be between {low} and {high}"
            )
