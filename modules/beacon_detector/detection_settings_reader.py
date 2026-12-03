"""Holds the options of the beaconing module and checks their values."""

import math
from dataclasses import Field, dataclass, fields
from typing import Any

from modules.supported_module_names import Modules

# The only options users may set in slips.yaml. Every other field below is
# a fixed internal tuning value, kept as the dataclass default.
USER_OPTIONS = (
    "min_connections",
    "min_span_seconds",
    "min_period_seconds",
    "max_period_seconds",
    "jitter_tolerance",
    "min_support",
    "retention_hours",
    "alert_cooldown_seconds",
    "model_file",
    "c2_score_threshold",
)

PACKET_TIMING_USER_OPTIONS = (
    "enabled",
    "include_acks",
    "expected_tls_ports",
    "suspicious_threat_level",
)

# slips.yaml sections used before this module was called beacon_detector.
# Still read, so that existing config files keep working.
LEGACY_SECTION = "beaconing"


def read_option(conf: Any, name: str, default: Any) -> Any:
    """
    Reads one option from the beacon_detector section of slips.yaml. If
    the option is not there, it is read from the old beaconing section.

    Parameters:
        conf: the ConfigParser of slips.
        name: the option to read.
        default: returned when neither section has the option.
    """
    missing = object()
    value = conf.read_configuration(
        Modules.BEACON_DETECTOR.value, name, missing
    )
    if value is missing:
        return conf.read_configuration(LEGACY_SECTION, name, default)
    return value


# lowest and highest value accepted for each number in
# RepeatingConnectionSettings
BEACONING_ALLOWED_RANGES = {
    "min_connections": (6, 512),
    "window_connections": (12, 512),
    "min_span_seconds": (0, 31536000),
    "min_period_seconds": (0.001, 86400),
    "max_period_seconds": (0.001, 604800),
    "jitter_tolerance": (0.01, 0.45),
    "min_support": (0.6, 1),
    "max_missed": (0, 4),
    "evaluate_every": (1, 128),
    "evaluate_interval_seconds": (0, 3600),
    "max_checked_histories": (16, 16384),
    "max_short_histories": (16, 65536),
    "report_growth_factor": (2, 100),
    "stable_evaluate_every": (1, 512),
    "stable_evaluate_interval_seconds": (0, 3600),
    "retention_hours": (1, 8760),
    "alert_cooldown_seconds": (1, 2592000),
    "flush_interval_seconds": (5, 300),
    "c2_score_threshold": (0.5, 1),
}

# lowest and highest value accepted for each number in RepeatingPacketSettings
PACKET_TIMING_ALLOWED_RANGES = {
    "min_events": (8, 256),
    "window_events": (12, 256),
    "emit_every": (1, 256),
    "max_connections": (16, 16384),
    "min_connection_age_seconds": (0, 86400),
    "min_interval_seconds": (0.01, 86400),
    "min_span_seconds": (0, 604800),
    "max_payload_bytes": (1, 65535),
    "min_support": (0.8, 1),
    "jitter_tolerance": (0.01, 0.25),
    "suspicious_min_support": (0.9, 1),
    "suspicious_max_jitter": (0.001, 0.1),
    "small_payload_bytes": (1, 4096),
    "uniform_size_fraction": (0.8, 1),
    "suspicious_confidence": (0, 1),
    "periodic_confidence": (0, 1),
}

ALLOWED_THREAT_LEVELS = {"info", "low", "medium", "high", "critical"}


@dataclass(frozen=True)
class RepeatingConnectionSettings:
    """
    The options used when looking for connections that repeat on a
    schedule. A "connection history" is all the connections from one
    source IP to one destination IP, port and protocol.
    The options listed in USER_OPTIONS are explained in config/slips.yaml.

    Usage:
    - Created with from_config() by BeaconDetector, then given to
      RepeatingConnectionFinder and RepeatingPacketFinder.
    - The tools/ scripts use the default values.

    Why it is needed:
    - It keeps all the limits in one place and refuses bad values before
      any traffic is looked at.
    """

    min_connections: int = 12
    # how many of the latest connections we keep for each history
    window_connections: int = 128
    min_span_seconds: float = 30.0
    min_period_seconds: float = 0.1
    max_period_seconds: float = 86400.0
    jitter_tolerance: float = 0.25
    min_support: float = 0.8
    # how many beacons in a row may be missing and the gap still counts
    # as following the schedule
    max_missed: int = 2
    # a history is checked again after this many new connections, and not
    # sooner than this many seconds after the last check
    evaluate_every: int = 4
    evaluate_interval_seconds: float = 5.0
    # how many histories with at least min_connections we keep in memory
    max_checked_histories: int = 2048
    # how many histories with fewer than min_connections we keep in memory
    max_short_histories: int = 4096
    # a history that keeps beaconing is reported again each time its number
    # of connections grows by this factor (10, 100, 1000, ...)
    report_growth_factor: int = 10
    # same as evaluate_every and evaluate_interval_seconds, but for histories
    # that already beacon. they are checked less often to save CPU.
    stable_evaluate_every: int = 32
    stable_evaluate_interval_seconds: float = 60.0
    retention_hours: float = 72.0
    alert_cooldown_seconds: float = 3600.0
    # how often the histories are saved to disk
    flush_interval_seconds: float = 30.0
    model_file: str = "modules/beacon_detector/c2_pattern_model.json"
    c2_score_threshold: float = 0.5

    @classmethod
    def from_config(cls, conf: Any) -> "RepeatingConnectionSettings":
        """
        Reads the beaconing options that users are allowed to set from
        slips.yaml. Options missing from the file keep their default.
        Raises ValueError if any value is not acceptable.

        Parameters:
            conf: the ConfigParser of slips.
        """
        options_from_config = {
            option.name: read_option(conf, option.name, option.default)
            for option in fields(cls)
            if option.name in USER_OPTIONS
        }
        settings = cls(**options_from_config)
        settings.validate()
        return settings

    def validate(self) -> None:
        """
        Raises ValueError if an option has the wrong type, is outside its
        allowed range, or does not fit with another option.
        """
        for option in fields(self):
            value = getattr(self, option.name)
            if isinstance(option.default, str):
                if not isinstance(value, str):
                    raise ValueError(f"{option.name} must be a filename")
                continue
            self._validate_number(option, value)
        if self.window_connections < self.min_connections:
            raise ValueError("window_connections must cover min_connections")
        if self.max_period_seconds < self.min_period_seconds:
            raise ValueError(
                "max_period_seconds must cover min_period_seconds"
            )
        if self.retention_hours * 3600 < self.max_period_seconds:
            raise ValueError("retention_hours must cover max_period_seconds")

    @staticmethod
    def _validate_number(option: Field, value: Any) -> None:
        """
        Raises ValueError if the value of this option is not a real number
        inside its allowed range. Options with an integer default must be
        integers.
        """
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
        ):
            raise ValueError(f"{option.name} must be a finite number")
        if isinstance(option.default, int) and not isinstance(value, int):
            raise ValueError(f"{option.name} must be an integer")
        lowest, highest = BEACONING_ALLOWED_RANGES[option.name]
        if not lowest <= value <= highest:
            raise ValueError(
                f"{option.name} must be between {lowest} and {highest}"
            )


@dataclass(frozen=True)
class RepeatingPacketSettings:
    """
    The options used when looking for packets that repeat on a schedule
    inside one TCP connection.
    The options listed in PACKET_TIMING_USER_OPTIONS are explained in
    config/slips.yaml.

    Usage:
    - BeaconDetector gives them to RepeatingPacketFinder.
    - The zeek input process reads them to decide whether to load
      zeek-scripts/packet-timing.zeek, and passes the limits to it with
      get_zeek_overrides().

    Why it is needed:
    - Zeek and slips must use the same limits, so both read them from
      here.
    """

    enabled: bool = True
    include_acks: bool = False
    # how many packets are needed before we look for a schedule
    min_events: int = 12
    # how many of the latest packets are kept for each connection
    window_events: int = 64
    # zeek logs the connection again after this many new packets
    emit_every: int = 8
    # how many connections are tracked at the same time
    max_connections: int = 2048
    min_connection_age_seconds: float = 30.0
    # shortest time between two packets, and shortest period we look for
    min_interval_seconds: float = 1.0
    min_span_seconds: float = 60.0
    # packets carrying more bytes than this are not tracked
    max_payload_bytes: int = 512
    # part of the packets that must follow the schedule, and how far a
    # packet can be from it
    min_support: float = 0.9
    jitter_tolerance: float = 0.1
    # stricter limits used for the "suspicious heartbeat" evidence
    suspicious_min_support: float = 0.95
    suspicious_max_jitter: float = 0.05
    # a heartbeat is only suspicious when its packets are this small, and
    # at least this part of them have the exact same size
    small_payload_bytes: int = 128
    uniform_size_fraction: float = 0.9
    expected_tls_ports: tuple[int, ...] = (443,)
    suspicious_threat_level: str = "medium"
    # confidence of the two kinds of evidence
    suspicious_confidence: float = 0.85
    periodic_confidence: float = 0.6

    @classmethod
    def from_config(cls, conf: Any) -> "RepeatingPacketSettings":
        """
        Reads the options under beacon_detector -> packet_timing in slips.yaml.
        Raises ValueError if there is an option users are not allowed to
        set, or a value that is not acceptable.

        Parameters:
            conf: the ConfigParser of slips.
        """
        options_from_config = read_option(conf, "packet_timing", {})
        if not isinstance(options_from_config, dict) or set(
            options_from_config
        ) - set(PACKET_TIMING_USER_OPTIONS):
            raise ValueError("Invalid beacon_detector.packet_timing options")
        settings = cls(**options_from_config)
        settings.validate()
        return settings

    def validate(self) -> None:
        """
        Raises ValueError if an option has the wrong type, is outside its
        allowed range, or does not fit with another option.
        """
        for option in fields(self):
            value = getattr(self, option.name)
            if option.name == "suspicious_threat_level":
                self._validate_threat_level(value)
            elif option.name == "expected_tls_ports":
                self._validate_tls_ports(value)
            elif isinstance(option.default, bool):
                if type(value) is not bool:
                    raise ValueError(
                        f"packet_timing.{option.name} must be boolean"
                    )
            else:
                self._validate_number(option, value)
        if (
            self.window_events < self.min_events
            or self.small_payload_bytes > self.max_payload_bytes
        ):
            raise ValueError(
                "packet_timing window/payload limits do not cover their minimums"
            )

    @staticmethod
    def _validate_threat_level(threat_level: Any) -> None:
        """Raises ValueError if this is not a threat level slips knows."""
        if (
            not isinstance(threat_level, str)
            or threat_level not in ALLOWED_THREAT_LEVELS
        ):
            raise ValueError("Invalid packet_timing suspicious_threat_level")

    @staticmethod
    def _validate_tls_ports(ports: Any) -> None:
        """
        Raises ValueError if this is not a list of at most 64 valid port
        numbers.
        """
        if (
            not isinstance(ports, (list, tuple))
            or len(ports) > 64
            or any(
                type(port) is not int or not 1 <= port <= 65535
                for port in ports
            )
        ):
            raise ValueError(
                "packet_timing.expected_tls_ports must contain TCP ports"
            )

    @staticmethod
    def _validate_number(option: Field, value: Any) -> None:
        """
        Raises ValueError if the value of this option is not a real number
        inside its allowed range. Options with an integer default must be
        integers.
        """
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
        ):
            raise ValueError(f"packet_timing.{option.name} must be finite")
        if isinstance(option.default, int) and not isinstance(value, int):
            raise ValueError(f"packet_timing.{option.name} must be an integer")
        lowest, highest = PACKET_TIMING_ALLOWED_RANGES[option.name]
        if not lowest <= value <= highest:
            raise ValueError(
                f"packet_timing.{option.name} is outside its supported range"
            )

    def get_zeek_overrides(self) -> str:
        """
        Returns the zeek statements that make zeek-scripts/packet-timing.zeek
        use the limits in these settings instead of its own defaults.
        The returned string is added to the zeek command line, so the values
        are validated first to make sure only numbers and T/F end up in it.
        """
        self.validate()
        # zeek constant name -> value written the way zeek expects it
        zeek_constants = {
            name: str(getattr(self, name))
            for name in (
                "min_events",
                "window_events",
                "emit_every",
                "max_connections",
                "max_payload_bytes",
            )
        }
        zeek_constants.update(
            {
                "min_age": f"{self.min_connection_age_seconds:g}secs",
                "min_gap": f"{self.min_interval_seconds:g}secs",
                "min_span": f"{self.min_span_seconds:g}secs",
                "include_acks": "T" if self.include_acks else "F",
            }
        )
        return " ".join(
            f"redef SlipsPacketTiming::{name}={value};"
            for name, value in zeek_constants.items()
        )
