"""Reads the smb_analyzer section of slips.yaml and checks its values."""

import ipaddress
import math
from dataclasses import dataclass, field, fields
from typing import Any

from modules.supported_module_names import Modules

# {evidence name: (threat level, confidence)} used when slips.yaml has no
# other value in smb_analyzer.threat_level_and_confidence_per_evidence
DEFAULT_THREAT_LEVELS_AND_CONFIDENCES = {
    "SMB_SCAN": ("medium", 0.85),
    "SMB_SHARE_SWEEP": ("medium", 0.8),
    "SMB_SHARE_PATH_MISMATCH": ("medium", 0.75),
    "SMB_SHARE_IP_MISMATCH": ("low", 0.9),
    "SMB_SUSPECTED_PROPAGATION": ("high", 0.9),
    "SMB_EXTERNAL_CONNECTION": ("low", 0.8),
    "SMB_LARGE_CONNECTION": ("info", 0.95),
    "SMB_LARGE_FILE": ("info", 0.8),
    "SMB_SUSPICIOUS_UPLOAD": ("high", 0.85),
    "SMB_REMOTE_EXECUTION": ("high", 0.85),
    "SMB_PASSWORD_GUESSING": ("medium", 0.85),
    "SMB_PASSWORD_SPRAYING": ("high", 0.85),
    "SMB_RAPID_FILE_CHANGES": ("medium", 0.8),
    "SMB_RANSOMWARE_BEHAVIOR": ("high", 0.85),
}
ON_OFF_OPTIONS = {
    "enabled",
    "log_file_operations",
    "log_authentication_failures",
}
TEXT_LIST_OPTIONS = (
    "admin_shares",
    "remote_service_operations",
    "executable_extensions",
    "external_allowed_networks",
    "authentication_failure_statuses",
)
# these counts must be reachable with what is remembered about one client
MINIMUM_COUNT_OPTIONS = (
    "scan_min_servers",
    "share_sweep_min_servers",
    "share_sweep_min_share_names",
    "path_mismatch_min_servers",
    "propagation_min_servers",
    "password_guessing_min_failed_logins",
    "rapid_changes_min_files",
    "ransomware_min_renamed_files",
    "ransomware_min_written_or_deleted_files",
    "password_spraying_min_accounts",
    "password_spraying_min_servers",
)
MEMORY_LIMIT_OPTIONS = (
    "max_clients_kept_in_memory",
    "max_actions_kept_per_client",
    "max_actions_kept_for_all_clients",
    "max_smb_connections_kept_in_memory",
    "max_reported_evidence_kept_in_memory",
)
HIGHEST_MEMORY_LIMIT = 1_000_000
VALID_THREAT_LEVELS = {"info", "low", "medium", "high", "critical"}


@dataclass(frozen=True)
class SMBDetectionSettings:
    """
    All the options of the smb_analyzer module. What each one means is
    explained next to it in config/slips.yaml.

    Usage:
    - Built from slips.yaml with from_config(), then given to
      SMBBehaviorFinder.

    Why it is needed:
    - A wrong value in slips.yaml must stop the module at start instead of
      silently changing what it detects.
    """

    enabled: bool = True
    log_file_operations: bool = True
    log_authentication_failures: bool = True
    smb_server_ports: list[int] = field(default_factory=lambda: [139, 445])
    counting_window_seconds: float = 60
    max_seconds_between_related_actions: float = 900
    max_flow_delay_seconds: float = 1800
    scan_min_servers: int = 20
    scan_min_failure_ratio: float = 0.8
    share_sweep_min_servers: int = 8
    share_sweep_min_share_names: int = 10
    path_mismatch_min_servers: int = 3
    propagation_min_servers: int = 20
    large_connection_bytes: int = 4 * 1024 * 1024
    large_file_bytes: int = 100 * 1024 * 1024
    password_guessing_min_failed_logins: int = 10
    authentication_failure_statuses: list[str] = field(
        default_factory=lambda: [
            "LOGON_FAILURE",
            "WRONG_PASSWORD",
            "NO_SUCH_USER",
        ]
    )
    password_spraying_min_accounts: int = 5
    password_spraying_min_servers: int = 5
    rapid_changes_min_files: int = 30
    ransomware_min_renamed_files: int = 20
    ransomware_min_written_or_deleted_files: int = 10
    executable_extensions: list[str] = field(
        default_factory=lambda: [
            ".exe",
            ".dll",
            ".scr",
            ".ps1",
            ".bat",
            ".cmd",
            ".vbs",
            ".msi",
        ]
    )
    external_allowed_networks: list[str] = field(default_factory=list)
    admin_shares: list[str] = field(default_factory=lambda: ["admin$", "c$"])
    remote_service_operations: list[str] = field(
        default_factory=lambda: [
            "CreateServiceW",
            "CreateServiceA",
            "CreateServiceWOW64W",
            "StartServiceW",
            "StartServiceA",
        ]
    )
    seconds_before_repeating_evidence: float = 300
    connection_check_interval_seconds: float = 1
    max_clients_kept_in_memory: int = 256
    max_actions_kept_per_client: int = 2048
    max_actions_kept_for_all_clients: int = 32768
    max_smb_connections_kept_in_memory: int = 4096
    max_reported_evidence_kept_in_memory: int = 4096
    threat_level_and_confidence_per_evidence: dict[str, dict] = field(
        default_factory=dict
    )

    @classmethod
    def from_config(cls, conf: Any) -> "SMBDetectionSettings":
        """
        Reads every option from slips.yaml, using the default for the ones
        that aren't there.

        Parameters:
            conf: the slips configuration reader.

        Return:
            the checked settings. raises ValueError if a value is wrong.
        """
        defaults = cls()
        configured_values = {
            option.name: conf.read_configuration(
                Modules.SMB_ANALYZER.value,
                option.name,
                getattr(defaults, option.name),
            )
            for option in fields(cls)
        }
        settings = cls(**configured_values)
        settings.validate()
        return settings

    def validate(self) -> None:
        """
        Raises ValueError for the first option that has a wrong type, an
        impossible number or an unknown name.
        """
        self._validate_value_types()
        self._validate_time_options()
        self._validate_ports()
        self._validate_text_lists()
        self._validate_minimum_counts()
        self._validate_memory_limits()
        self._validate_threat_lvls_and_confidence()

    def _validate_value_types(self) -> None:
        """Checks that each option has the same kind of value as its
        default."""
        defaults = SMBDetectionSettings()
        for option in fields(self):
            value = getattr(self, option.name)
            default = getattr(defaults, option.name)
            if option.name in ON_OFF_OPTIONS:
                if not isinstance(value, bool):
                    raise ValueError(
                        f"smb_analyzer.{option.name} must be boolean"
                    )
            elif option.name == "threat_level_and_confidence_per_evidence":
                if not isinstance(value, dict) or set(value) - set(
                    DEFAULT_THREAT_LEVELS_AND_CONFIDENCES
                ):
                    raise ValueError("Unknown SMB rule configuration")
            elif isinstance(default, list):
                if not isinstance(value, list):
                    raise ValueError(
                        f"smb_analyzer.{option.name} must be a list"
                    )
            else:
                self._validate_positive_number(option.name, value, default)

    @staticmethod
    def _validate_positive_number(
        option_name: str, value: Any, default: float
    ) -> None:
        """
        Checks a number option.

        Parameters:
            option_name: used in the error message.
            value: what the user configured.
            default: tells whether the option must be a whole number.
        """
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or value <= 0
        ):
            raise ValueError(
                f"smb_analyzer.{option_name} must be a finite positive number"
            )
        if isinstance(default, int) and not isinstance(value, int):
            raise ValueError(f"smb_analyzer.{option_name} must be an integer")

    def _validate_time_options(self) -> None:
        """Checks the options that depend on each other: ratio and times."""
        if self.scan_min_failure_ratio > 1:
            raise ValueError("scan_min_failure_ratio must be at most 1")
        if (
            self.max_seconds_between_related_actions
            < self.counting_window_seconds
            or self.max_flow_delay_seconds < self.counting_window_seconds
        ):
            raise ValueError(
                "SMB correlation and lateness must cover "
                "counting_window_seconds"
            )

    def _validate_ports(self) -> None:
        """Checks that there is at least one port and all of them exist."""
        if not self.smb_server_ports or any(
            type(port) is not int or not 1 <= port <= 65535
            for port in self.smb_server_ports
        ):
            raise ValueError("SMB ports must be between 1 and 65535")

    def _validate_text_lists(self) -> None:
        """Checks the lists of names and networks."""
        for option_name in TEXT_LIST_OPTIONS:
            if any(
                not isinstance(list_entry, str) or not list_entry
                for list_entry in getattr(self, option_name)
            ):
                raise ValueError(
                    f"{option_name} must contain nonempty strings"
                )
        for network in self.external_allowed_networks:
            ipaddress.ip_network(network, strict=False)

    def _validate_minimum_counts(self) -> None:
        """
        Checks that the counts that raise an evidence are at least 2 and can
        be reached with the memory limit of one client.
        """
        for option_name in MINIMUM_COUNT_OPTIONS:
            count = getattr(self, option_name)
            if count < 2 or count > self.max_actions_kept_per_client:
                raise ValueError(
                    f"{option_name} must be between 2 and "
                    "max_actions_kept_per_client"
                )

    def _validate_memory_limits(self) -> None:
        """Checks that the memory limits aren't huge and fit each other."""
        for option_name in MEMORY_LIMIT_OPTIONS:
            if getattr(self, option_name) > HIGHEST_MEMORY_LIMIT:
                raise ValueError(
                    f"{option_name} cannot exceed {HIGHEST_MEMORY_LIMIT}"
                )
        if (
            self.max_actions_kept_for_all_clients
            < self.max_actions_kept_per_client
        ):
            raise ValueError(
                "max_actions_kept_for_all_clients must cover "
                "max_actions_kept_per_client"
            )

    def _validate_threat_lvls_and_confidence(self) -> None:
        """Checks the threat levels and confidences the user changed."""
        allowed_keys = {"threat_level", "confidence"}
        for (
            evidence_name,
            options,
        ) in self.threat_level_and_confidence_per_evidence.items():
            if not isinstance(options, dict) or set(options) - allowed_keys:
                raise ValueError(f"Invalid options for {evidence_name}")
            threat_level, confidence = self.get_threat_level_and_confidence(
                evidence_name
            )
            if (
                threat_level not in VALID_THREAT_LEVELS
                or type(confidence) not in (float, int)
                or not math.isfinite(confidence)
                or not 0 <= confidence <= 1
            ):
                raise ValueError(
                    f"Invalid threat_level/confidence for {evidence_name}"
                )

    def get_threat_level_and_confidence(
        self, evidence_name: str
    ) -> tuple[str, float]:
        """
        Parameters:
            evidence_name: name of the SMB evidence, e.g. "SMB_SCAN".

        Return:
            (threat level, confidence) of this evidence. for
            scans the confidence is only the starting value.
        """
        configured_options = self.threat_level_and_confidence_per_evidence.get(
            evidence_name, {}
        )
        threat_level, confidence = DEFAULT_THREAT_LEVELS_AND_CONFIDENCES[
            evidence_name
        ]
        return (
            configured_options.get("threat_level", threat_level),
            configured_options.get("confidence", confidence),
        )
