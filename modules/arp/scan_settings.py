"""
The settings of ARP scan detection: their defaults, their allowed values
and the help text shown for each of them.
"""

import math
from dataclasses import dataclass, fields
from typing import Any

from modules.supported_module_names import Modules

# shown to the user next to each setting, keep them short and plain
ARP_SCAN_EXPLANATIONS = {
    "scan_window_seconds": "ARP requests sent within this many seconds are looked at together as one burst. A longer window catches slower scans but uses more memory.",
    "scan_min_targets": "How many different IPs a device has to ask for before Slips takes a closer look. Reaching this number alone never causes an alert.",
    "scan_min_unfamiliar_targets": "How many of the requested IPs must be new to the device, meaning it never exchanged data with them, to call the burst a scan. Raise it to get fewer alerts.",
    "scan_min_unfamiliar_ratio": "The share of requested IPs, from 0 to 1, that must be new to the device. With 0.8, a device that mostly asks for neighbours it already uses is not reported.",
    "scan_broad_targets": "A device asking for this many new IPs is reported as a scan even if it doesn't go through them in order. A burst this large that doesn't look like a scan is shown as an info-only ARP_DISCOVERY, which doesn't raise the threat level.",
    "scan_ordered_ratio": "The share of requests, from 0 to 1, that must go to the IP right next to the previous one (.1, .2, .3) for a small burst to count as a scan. Large bursts don't need to be in order.",
    "scan_context_wait_seconds": "How long Slips waits before deciding on a burst, so the replies and connections that follow it are taken into account. Raising it delays the alert.",
    "scan_alert_cooldown_seconds": "Minimum seconds between two alerts about the same device. A scan that gets stronger or keeps growing is still reported. A confirmed scan is considered over after this many seconds without new requests.",
    "scan_familiar_min_interval_seconds": "A neighbour becomes familiar to a device after two connections with data in both directions that are at least this many seconds apart. ARP requests alone never make a neighbour familiar.",
    "scan_familiar_retention_days": "A familiar neighbour is forgotten after this many days without a connection. On live traffic, familiar neighbours are kept across restarts.",
    "scan_checkpoint_seconds": "How often, in seconds, the familiar neighbours are saved to disk. They are also saved when Slips stops. After a crash, what was learned since the last save is lost.",
    "scan_max_sources": "Maximum number of devices whose ARP requests are tracked at the same time. When it's reached, the device that was quiet the longest is dropped and Slips prints a warning.",
    "scan_max_targets": "Maximum number of requested IPs remembered per device. When it's reached, the oldest are dropped and the counts in the alert are marked as partial.",
    "scan_max_relationships": "Maximum number of familiar neighbours remembered, for all devices together. Higher values remember more but use more memory and disk.",
}

# setting -> (lowest allowed value, highest allowed value)
ALLOWED_RANGES = {
    "scan_window_seconds": (1, 3600),
    "scan_min_targets": (2, 4096),
    "scan_min_unfamiliar_targets": (2, 4096),
    "scan_min_unfamiliar_ratio": (0.5, 1),
    "scan_broad_targets": (2, 4096),
    "scan_ordered_ratio": (0.5, 1),
    "scan_context_wait_seconds": (0, 60),
    "scan_alert_cooldown_seconds": (1, 86400),
    "scan_familiar_min_interval_seconds": (1, 86400),
    "scan_familiar_retention_days": (1, 365),
    "scan_checkpoint_seconds": (10, 3600),
    "scan_max_sources": (1, 4096),
    "scan_max_targets": (2, 4096),
    "scan_max_relationships": (1, 65536),
}


@dataclass(frozen=True)
class ARPScanSettings:
    """
    The settings of ARP scan detection, read from the arp section of
    slips.yaml. ARP_SCAN_EXPLANATIONS says what each one does.
    Settings annotated as int count things, so they can't be fractions.
    """

    scan_window_seconds: float = 30
    scan_min_targets: int = 5
    scan_min_unfamiliar_targets: int = 10
    scan_min_unfamiliar_ratio: float = 0.8
    scan_broad_targets: int = 32
    scan_ordered_ratio: float = 0.7
    scan_context_wait_seconds: float = 3
    scan_alert_cooldown_seconds: float = 300
    scan_familiar_min_interval_seconds: float = 300
    scan_familiar_retention_days: float = 30
    scan_checkpoint_seconds: float = 120
    scan_max_sources: int = 256
    scan_max_targets: int = 512
    scan_max_relationships: int = 8192

    @classmethod
    def load_from_config(cls, conf: Any) -> "ARPScanSettings":
        """
        Reads the settings from the arp section of slips.yaml. The ones
        that aren't there keep their default value.

        Parameters:
            conf: the slips ConfigParser.

        Returns:
            the settings.
        """
        return cls(
            **{
                setting.name: conf.read_configuration(
                    Modules.ARP.value, setting.name, setting.default
                )
                for setting in fields(cls)
            }
        )

    def __post_init__(self) -> None:
        """Refuses to create settings with values that aren't allowed."""
        self.validate()

    def _check_value(self, name: str, minimum: float, maximum: float) -> None:
        """
        Raises a ValueError if a setting isn't a number in its allowed
        range, or is a fraction when it has to be a whole number.

        Parameters:
            name: the name of the setting.
            minimum: the lowest allowed value.
            maximum: the highest allowed value.
        """
        value = getattr(self, name)
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or not minimum <= value <= maximum
        ):
            raise ValueError(
                f"arp.{name} must be between {minimum} and {maximum}"
            )
        is_count = type(self).__annotations__[name] is int
        if is_count and not isinstance(value, int):
            raise ValueError(f"arp.{name} must be a whole number")

    def validate(self) -> None:
        """
        Raises a ValueError that names the first setting with a value
        that isn't allowed, or if the target counts contradict each other.
        """
        for name, (minimum, maximum) in ALLOWED_RANGES.items():
            self._check_value(name, minimum, maximum)
        if (
            not self.scan_min_targets
            <= self.scan_min_unfamiliar_targets
            <= self.scan_broad_targets
            <= self.scan_max_targets
        ):
            raise ValueError(
                "ARP counts must satisfy min_targets <= min_unfamiliar_targets <= broad_targets <= max_targets"
            )
