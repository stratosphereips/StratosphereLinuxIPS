# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import re
from datetime import timedelta
import os
import sys
import ipaddress
from typing import (
    List,
    Union,
    Optional,
)
import yaml
from ipaddress import IPv4Network, IPv6Network, IPv4Address, IPv6Address

from modules.supported_module_names import Modules
from slips_files.common.ips import LOCALHOST_HOSTNAME
from slips_files.common.parsers.arg_parser import (
    ArgumentParser,
    get_auto_web_port,
    get_web_port_override,
)
from slips_files.run_profiles.run_profiles import (
    apply_run_profile,
    get_run_profile,
)
from slips_files.common.input_type import InputType
from slips_files.common.slips_utils import utils


class ConfigParser(object):
    name = "ConfigParser"
    description = "Parse and sanitize slips.yaml values. used by all modules"
    authors = ["Alya Gomaa"]
    UPDATE_BRANCH_ALIASES = {
        "stable": "origin/master",
        "unstable": "origin/develop",
    }
    _instance = None
    _initialized = False

    def __new__(cls, *args, **kwargs):
        if not cls._instance:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __init__(self):
        if self._initialized:
            return
        configfile: str = self.get_config_file()
        # holds what slips.yaml says, with the --profile settings on top.
        # values decided at runtime (e.g. whether this is an isolated
        # analysis) are stored in Redis
        self.config = self.read_config_file(configfile)
        self.run_profile, self.is_lite_live_capture = get_run_profile()
        if self.run_profile:
            self.config = apply_run_profile(
                self.config, self.is_lite_live_capture, self.run_profile
            )
        self.home_network_ranges = (
            "192.168.0.0/16",
            "172.16.0.0/12",
            "10.0.0.0/8",
        )

        self.home_network_ranges = list(
            map(ipaddress.ip_network, self.home_network_ranges)
        )
        self._initialized = True

    def read_config_file(self, configfile: str) -> dict:
        """
        reads slips configuration file, slips.conf/slips.yaml is the default file
        """
        with open(configfile) as source:
            return yaml.safe_load(source)

    def get_config_file(self):
        """
        uses the arg parser to get the config file specified by -c or the
        path of the default one
        """
        parser = self.get_parser()
        return parser.get_configfile()

    def get_parser(self, help=False):
        return ArgumentParser(
            usage="./slips.py -c <configfile> [options]", add_help=help
        )

    def get_args(self):
        """
        Returns the args given to slips parsed by ArgumentParser
        """
        parser = self.get_parser()
        return parser.parse_arguments()

    def read_configuration(self, section, name, default_value):
        """
        Read the configuration file for what slips.py needs.
         Other processes also access the configuration
        """
        try:
            section_data: dict = self.config.get(section, None)
            if section_data is None:
                return default_value
            return section_data.get(name, default_value)
        except (NameError, ValueError):
            # There is a conf, but there is no option,
            # or no section or no configuration file specified
            return default_value

    def read_module_configuration(
        self, section: str, legacy_section: str, name: str, default_value
    ):
        """
        Read a module configuration value with support for a legacy section.

        Parameters:
            section: Preferred module section name.
            legacy_section: Backward-compatible section name.
            name: Configuration key to read.
            default_value: Value returned when neither section defines the key.

        Returns:
            The configured value from the preferred or legacy section.
        """
        value = self.read_configuration(section, name, default_value)
        if value != default_value:
            return value
        return self.read_configuration(legacy_section, name, default_value)

    @property
    def web_interface_port(self) -> int:
        """Read the web interface port.

        --web-port wins, then the free port this run picked because the
        configured one was busy, then slips.yaml.
        """
        port = get_web_port_override()
        if port is not None:
            return port
        port = get_auto_web_port()
        if port is not None:
            return port
        port = self.read_configuration("web_interface", "port", 55000)
        try:
            return int(port)
        except Exception:
            return 55000

    @property
    def web_interface_bind(self) -> str:
        """Read where the web interface accepts connections.

        Returns:
            ``localhost`` or ``interface``; invalid values use localhost.
        """
        value = self.read_configuration("web_interface", "bind", "localhost")
        normalized = str(value).strip().lower()
        return (
            normalized
            if normalized in {"localhost", "interface"}
            else "localhost"
        )

    def web_interface_enabled(self) -> bool:
        """
        Check whether the local web interface is enabled in configuration.

        Returns:
            True when web_interface.enabled is enabled.
        """
        value = self.read_configuration("web_interface", "enabled", True)
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("true", "1", "yes", "on")

    def web_interface_require_password(self) -> bool:
        """
        Check whether the web interface requires the shared redis/web
        password to log in before granting access. Defaults to True; only
        meant to be disabled for CI/tests, never on a machine reachable
        beyond localhost.

        Returns:
            True unless web_interface.require_password is explicitly false.
        """
        value = self.read_configuration(
            "web_interface", "require_password", True
        )
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("true", "1", "yes", "on")

    def get_entropy_threshold(self):
        """
        gets the shannon entropy used in detecting C&C over DNS TXT records from slips.conf/slips.yaml
        """
        threshold = self.read_module_configuration(
            "flow_alerts", "flowalerts", "entropy_threshold", 5
        )

        try:
            return float(threshold)
        except Exception:
            return 5

    def get_pastebin_download_threshold(self):
        threshold = self.read_module_configuration(
            "flow_alerts", "flowalerts", "pastebin_download_threshold", 700
        )

        try:
            return int(threshold)
        except Exception:
            return 700

    def get_all_homenet_ranges(self):
        return self.home_network_ranges

    def evidence_detection_threshold(self):
        default_value = 0.25
        threshold = self.read_configuration(
            "detection", "evidence_detection_threshold", default_value
        )
        try:
            threshold = float(threshold)
        except ValueError:
            threshold = default_value
        return threshold

    def risk_accumulated_threat_level(self) -> float:
        default_value = 15.0
        threshold = self.read_configuration(
            "detection", "risk_accumulated_threat_level", default_value
        )
        try:
            return float(threshold)
        except (TypeError, ValueError):
            return default_value

    def _read_detection_float(
        self, name: str, default_value: Optional[float]
    ) -> Optional[float]:
        """
        Read a floating-point value from the detection configuration section.

        Parameters:
            name: Detection configuration key to read.
            default_value: Value returned when the key is unset or invalid.

        Return value:
            Parsed float value, or the provided default.
        """
        value = self.read_configuration("detection", name, default_value)
        try:
            return float(value)
        except (TypeError, ValueError):
            return default_value

    def low_risk_weight(self) -> Optional[float]:
        return self._read_detection_float("low_risk_weight", None)

    def medium_risk_weight(self) -> Optional[float]:
        return self._read_detection_float("medium_risk_weight", None)

    def high_risk_weight(self) -> Optional[float]:
        return self._read_detection_float("high_risk_weight", None)

    def packet_filter(self):
        return self.read_configuration("parameters", "pcapfilter", False)

    def auto_update_slips(self) -> bool:
        """
        Read whether live Slips version auto-updates are enabled.

        Returns:
            True when automatic live updates are enabled, otherwise False.
        """
        return self.read_configuration("update", "auto_update_slips", False)

    def channel_to_update_slips_from(self) -> str:
        """
        Read which update channel Slips should auto-update from.

        Returns:
            The configured channel name, or "stable" when unset.
        """
        return self._sanitize_update_channel(
            self.read_configuration(
                "update", "channel_to_update_slips_from", "stable"
            )
        )

    def _sanitize_update_branch(self, branch_name: str) -> Optional[str]:
        """
        Resolve and sanitize the configured update branch.

        Parameters:
            branch_name: Raw branch selector from the configuration file.

        Returns:
            A safe origin/<branch> reference, or None when the value
            cannot be sanitized safely.
        """
        if not isinstance(branch_name, str):
            return None

        normalized_branch_name = branch_name.strip()
        # is it master or develop??
        branch_alias = self.UPDATE_BRANCH_ALIASES.get(
            normalized_branch_name.lower()
        )
        if branch_alias:
            return branch_alias

        if not normalized_branch_name.startswith("origin/"):
            return None

        if (
            ".." in normalized_branch_name
            or "@{" in normalized_branch_name
            or "\\" in normalized_branch_name
            or normalized_branch_name.endswith("/")
            or "//" in normalized_branch_name
            or normalized_branch_name.endswith(".lock")
        ):
            return None

        if not re.fullmatch(
            r"origin/[A-Za-z0-9._/-]+", normalized_branch_name
        ):
            return None

        branch_without_remote = normalized_branch_name.removeprefix("origin/")
        if branch_without_remote.startswith(("-", "/", ".")):
            return None

        return normalized_branch_name

    def _sanitize_update_channel(self, channel_name: str) -> str:
        """
        Resolve and sanitize the configured update channel.

        Parameters:
            channel_name: Raw channel name from the configuration file.

        Returns:
            A supported update channel name.
        """
        if not isinstance(channel_name, str):
            return "stable"

        normalized_channel_name = channel_name.strip().lower()
        if normalized_channel_name in (
            "stable",
            "unstable",
            "testing",
        ):
            return normalized_channel_name

        self.print(
            "Warning: Invalid update.channel_to_update_slips_from "
            f"value {channel_name!r}. Falling back to stable."
        )
        return "stable"

    def testing_branch_to_update_slips_from(self) -> str:
        """
        Read which testing branch Slips should auto-update from.

        Returns:
            The configured testing branch ref, or
            "origin/your_branch_here" when unset.
        """
        return self._sanitize_update_branch(
            self.read_configuration(
                "update",
                "testing_branch_to_update_slips_from",
                "origin/your_branch_here",
            )
        )

    def online_whitelist(self):
        return self.read_configuration("whitelists", "online_whitelist", False)

    def tcp_inactivity_timeout(self):
        timeout = self.read_configuration(
            "parameters", "tcp_inactivity_timeout", "5"
        )
        try:
            timeout = int(timeout)
        except ValueError:
            timeout = 5
        return timeout

    def online_whitelist_update_period(self):
        update_period = self.read_configuration(
            "whitelists", "online_whitelist_update_period", 604800
        )
        try:
            update_period = int(update_period)
        except ValueError:
            update_period = 604800
        return update_period

    def tranco_top_benign_limit(self):
        limit = self.read_configuration(
            "whitelists", "tranco_top_benign_limit", 1000
        )
        try:
            limit = int(limit)
        except ValueError:
            limit = 1000
        return max(0, limit)

    def popup_alerts(self):
        return self.read_configuration("detection", "popup_alerts", False)

    def export_labeled_flows(self):
        return self.read_configuration(
            "parameters", "export_labeled_flows", False
        )

    def export_labeled_flows_to(self):
        export = self.read_configuration(
            "parameters", "export_format", "None"
        ).lower()
        if "tsv" in export:
            return "tsv"
        if "json" in export:
            return "json"
        return False

    def rotation(self):
        return self.read_configuration("parameters", "rotation", True)

    def store_a_copy_of_zeek_files(self):
        return self.read_configuration(
            "parameters", "store_a_copy_of_zeek_files", False
        )

    def local_whitelist_path(self):
        return self.read_configuration(
            "whitelists", "local_whitelist_path", "config/whitelist.conf"
        )

    def enable_online_whitelist(self):
        return self.read_configuration(
            "whitelists", "enable_online_whitelist", True
        )

    def enable_local_whitelist(self):
        return self.read_configuration(
            "whitelists", "enable_local_whitelist", True
        )

    def logs_file(self):
        return self.read_configuration(
            "output",
            "logs",
            self.read_configuration("modes", "logs", "slips.log"),
        )

    def stdout(self):
        return self.read_configuration(
            "output",
            "stdout",
            self.read_configuration("modes", "stdout", "slips.log"),
        )

    def stderr(self):
        return self.read_configuration(
            "output",
            "stderr",
            self.read_configuration("modes", "stderr", "errors.log"),
        )

    def create_p2p_logfile(self):
        return self.read_configuration(
            "local_p2p", "create_p2p_logfile", False
        )

    def p2p_listen_port(self) -> int:
        """Return the dedicated TCP port used by the local P2P listener."""
        value = self.read_configuration("local_p2p", "listen_port", 6668)
        try:
            port = int(value)
        except (TypeError, ValueError):
            return 6668
        return port if 1 <= port <= 65535 else 6668

    def ts_format(self):
        return self.read_configuration("timestamp", "format", None)

    def delete_zeek_files(self):
        return self.read_configuration(
            "parameters", "delete_zeek_files", False
        )

    def flow_retention_policy(self) -> dict[str, int | bool]:
        """Read the flow retention settings, falling back to the defaults
        for missing or out-of-range values.

        Returns:
            The enabled flag, ordinary_hours, linked_days, max_size_mb and
            size_min_age_minutes.
        """
        defaults = {
            "ordinary_hours": 24,
            "size_min_age_minutes": 60,
            "linked_days": 30,
            "max_size_mb": 512,
        }
        policy: dict[str, int | bool] = {
            "enabled": self.read_configuration(
                "flow_retention", "enabled", True
            )
            is True
        }
        limits = {
            "ordinary_hours": (1, 24 * 365),
            "size_min_age_minutes": (1, 24 * 60),
            "linked_days": (1, 3650),
            "max_size_mb": (0, 1024 * 1024),
        }
        for key, default in defaults.items():
            raw = self.read_configuration("flow_retention", key, default)
            try:
                value = int(raw)
            except (TypeError, ValueError):
                value = default
            lower, upper = limits[key]
            policy[key] = value if lower <= value <= upper else default
        if policy["linked_days"] * 24 < policy["ordinary_hours"]:
            policy["linked_days"] = (policy["ordinary_hours"] + 23) // 24
        return policy

    def detection_history_policy(
        self, settings: dict | None = None
    ) -> dict[str, int | bool]:
        """Read limits for active detections, rotated archives and maintenance.

        Parameters:
            settings: Optional captured settings for a run-scoped web server.

        Returns:
            Validated retention ages, batch sizes and work budgets.
        """
        policy: dict[str, int | bool] = {
            "enabled": (
                settings.get("enabled", True)
                if settings is not None
                else self.read_configuration(
                    "detection_history", "enabled", True
                )
            )
            is True
        }
        limits = {
            "active_days": (90, 1, 3650),
            "max_active_size_mb": (2048, 0, 1024 * 1024),
            "min_active_hours": (24, 1, 24 * 365),
            "archive_retention_days": (30, 1, 3650),
            "archive_file_size_mb": (256, 1, 65536),
            "max_archive_size_mb": (4096, 0, 1024 * 1024),
            "min_free_disk_mb": (1024, 0, 1024 * 1024),
            "log_max_size_mb": (64, 1, 4096),
            "log_backup_count": (30, 1, 1000),
        }
        for key, (default, minimum, maximum) in limits.items():
            try:
                value = int(
                    settings.get(key, default)
                    if settings is not None
                    else self.read_configuration(
                        "detection_history", key, default
                    )
                )
            except (TypeError, ValueError):
                value = default
            policy[key] = value if minimum <= value <= maximum else default
        return policy

    def store_zeek_files_copy(self):
        return self.read_configuration(
            "parameters", "store_a_copy_of_zeek_files", True
        )

    def get_tw_width_in_seconds(self):
        try:
            twid_width = self.read_configuration(
                "parameters", "time_window_width", 3600
            )
        except (NameError, ValueError):
            # There is a conf, but there is no option,
            # or no section or no configuration file specified
            twid_width = 3600

        try:
            twid_width = float(twid_width)
        except ValueError:
            # Its not a float
            if "only_one_tw" in twid_width:
                # Only one tw. Width is 10 9s, wich is ~11,500 days, ~311 years
                twid_width = 9999999999
        return twid_width

    @staticmethod
    def _simplify_detection_name(name: str) -> str:
        """
        Parameters:
            name: evidence type name as written by the user or in the code.

        Returns:
            the name without case, "_" and "-" differences.
        """
        return str(name).replace("_", "").replace("-", "").lower()

    def disabled_detections(self) -> list:
        """
        the evidence types the user turned off. slips compares evidence types,
        not text, so the configured names are converted here.

        Returns:
            the matching evidence types. ConnectionWithoutDNS and
            CONNECTION_WITHOUT_DNS are the same, unknown names are skipped.
        """
        # imported here because evidence.py imports this file
        from slips_files.core.structures.evidence import EvidenceType

        configured_names = self.read_configuration(
            "DisabledAlerts", "disabled_detections", []
        )
        if not isinstance(configured_names, list):
            return []

        # __members__ also has the old names kept as aliases
        types_by_name = {
            self._simplify_detection_name(name): evidence_type
            for name, evidence_type in EvidenceType.__members__.items()
        }
        disabled_types = []
        for configured_name in configured_names:
            simple_name = self._simplify_detection_name(configured_name)
            if simple_name in types_by_name:
                disabled_types.append(types_by_name[simple_name])
        return disabled_types

    def evidence_signal_default(self) -> str:
        value = self.read_configuration(
            "EvidenceSignals", "default_signal", "PAMP"
        )
        if not isinstance(value, str):
            return "PAMP"
        value = value.strip().upper()
        if value not in ("PAMP", "DAMP"):
            return "PAMP"
        return value

    def evidence_signal_overrides(self) -> dict:
        overrides = self.read_configuration("EvidenceSignals", "overrides", {})
        if not isinstance(overrides, dict):
            return {}

        sanitized = {}
        for evidence_type, signal in overrides.items():
            if not isinstance(evidence_type, str):
                continue
            if not isinstance(signal, str):
                continue
            normalized_signal = signal.strip().upper()
            if normalized_signal not in ("PAMP", "DAMP"):
                continue
            sanitized[evidence_type.strip().upper()] = normalized_signal
        return sanitized

    def get_tw_width(self) -> str:
        twid_width = self.get_tw_width_in_seconds()
        # timedelta puts it in the form of X days, hours:minutes:seconds
        total_seconds = int(timedelta(seconds=twid_width).total_seconds())
        days, remainder = divmod(
            total_seconds, 86400
        )  # 86400 seconds in a day
        hrs, remainder = divmod(remainder, 3600)  # 3600 seconds in an hour
        mins, sec = divmod(remainder, 60)

        time_dict = {"day": days, "hr": hrs, "min": mins, "second": sec}

        # Build the result string, correctly handling singular/plural
        time_parts = [
            f"{value} {key}{'s' if value != 1 else ''}"
            for key, value in time_dict.items()
            if value > 0
        ]
        return " ".join(time_parts) if time_parts else "0 seconds"

    def enable_metadata(self):
        return self.read_configuration("parameters", "metadata_dir", False)

    def permanent_dir(self) -> str:
        """
        Return the directory used for persistent runtime data.

        Returns:
            Relative path where databases and runtime-generated files that
            must persist across different Slips runs are stored.
        """
        permanent_dir = self.read_configuration(
            "parameters", "permanent_dir", "permanent"
        )
        if not permanent_dir:
            permanent_dir = "permanent"
        return os.path.normpath(permanent_dir)

    def is_smb_analyzer_enabled(self) -> bool:
        """
        Returns True if smb_analyzer.enabled is true or not set in
        slips.yaml. Anything other than a real boolean true counts as
        disabled.
        """
        return (
            self.read_configuration(
                Modules.SMB_ANALYZER.value, "enabled", True
            )
            is True
        )

    def is_beacon_detector_enabled(self) -> bool:
        """
        Returns True if beacon_detector.enabled is set to true in slips.yaml.
        Anything other than a real boolean true counts as disabled.
        """
        missing = object()
        enabled = self.read_configuration(
            Modules.BEACON_DETECTOR.value, "enabled", missing
        )
        if enabled is missing:
            # the old section name, from before the module was renamed
            enabled = self.read_configuration("beaconing", "enabled", True)
        return enabled is True

    def is_service_anomaly_detector_enabled(self) -> bool:
        """
        Returns True if service_anomaly_detector.enabled is true or not
        set in slips.yaml. Anything other than a real boolean true counts
        as disabled.
        """
        return (
            self.read_configuration(
                Modules.SERVICE_ANOMALY_DETECTOR.value, "enabled", True
            )
            is True
        )

    def use_local_p2p(self):
        return self.read_configuration("local_p2p", "use_p2p", False)

    def use_global_p2p(self):
        return self.read_configuration("global_p2p", "use_global_p2p", False)

    def cesnet_conf_file(self):
        return self.read_configuration("cesnet", "configuration_file", False)

    def poll_delay(self):
        poll_delay = self.read_configuration("cesnet", "receive_delay", 86400)
        try:
            poll_delay = int(poll_delay)
        except ValueError:
            # By default push every 1 day
            poll_delay = 86400

        return poll_delay

    def send_to_warden(self):
        return self.read_configuration("cesnet", "send_alerts", False)

    def receive_from_warden(self):
        return self.read_configuration("cesnet", "receive_alerts", False)

    def verbose(self):
        verbose = self.read_configuration("parameters", "verbose", 1)
        try:
            verbose = int(verbose)
            return max(verbose, 1)
        except ValueError:
            return 1

    def debug(self):
        debug = self.read_configuration("parameters", "debug", 0)
        try:
            debug = int(debug)
            debug = max(debug, 0)
        except ValueError:
            debug = 0
        return debug

    def generate_performance_plots(self) -> bool:
        return self.read_configuration(
            "Debug", "generate_performance_plots", False
        )

    def export_to(self):
        return self.read_configuration("exporting_alerts", "export_to", [])

    def export_strato_letters(self) -> bool:
        return self.read_configuration(
            "parameters", "export_strato_letters", False
        )

    def slack_token_filepath(self):
        return self.read_configuration(
            "exporting_alerts", "slack_api_path", False
        )

    def slack_channel_name(self):
        return self.read_configuration(
            "exporting_alerts", "slack_channel_name", False
        )

    def sensor_name(self):
        return self.read_configuration(
            "exporting_alerts", "sensor_name", False
        )

    def idmef_manager_config(self) -> dict:
        """
        Returns the nested 'idmef_manager' mapping from the exporting_alerts
        section (url, client_certificate, client_private_key, trusted_ca,
        timeout), or an empty dict if it's not configured.
        """
        conf = self.read_configuration("exporting_alerts", "idmef_manager", {})
        return conf if isinstance(conf, dict) else {}

    def idmef_manager_url(self):
        return self.idmef_manager_config().get(
            "url", f"https://{LOCALHOST_HOSTNAME}:8443/"
        )

    def idmef_manager_client_certificate(self):
        return self.idmef_manager_config().get("client_certificate", "")

    def idmef_manager_client_private_key(self):
        return self.idmef_manager_config().get("client_private_key", "")

    def idmef_manager_trusted_ca(self):
        return self.idmef_manager_config().get("trusted_ca", "")

    def idmef_manager_timeout(self):
        timeout = self.idmef_manager_config().get("timeout", 10)
        try:
            timeout = float(timeout)
        except (ValueError, TypeError):
            timeout = 10
        return max(1.0, timeout)

    def taxii_server(self):
        taxii_server = self.read_configuration(
            "exporting_alerts", "TAXII_server", False
        )
        return taxii_server.replace("www.", "")

    def taxii_port(self):
        return self.read_configuration("exporting_alerts", "port", False)

    def use_https(self):
        return self.read_configuration("exporting_alerts", "use_https", False)

    def discovery_path(self):
        return self.read_configuration(
            "exporting_alerts", "discovery_path", False
        )

    def push_delay(self):
        # 3600 = 1h
        delay = self.read_configuration("exporting_alerts", "push_delay", 3600)
        try:
            delay = float(delay)
        except ValueError:
            delay = 3600
        return delay

    def collection_name(self):
        return self.read_configuration(
            "exporting_alerts", "collection_name", False
        )

    def taxii_username(self):
        return self.read_configuration(
            "exporting_alerts", "taxii_username", False
        )

    def taxii_password(self):
        return self.read_configuration(
            "exporting_alerts", "taxii_password", False
        )

    def taxii_timeout(self):
        timeout = self.read_configuration(
            "exporting_alerts", "taxii_timeout", 10
        )
        try:
            timeout = float(timeout)
        except ValueError:
            timeout = 10
        return max(1.0, timeout)

    def taxii_version(self):
        return self.read_configuration("exporting_alerts", "taxii_version", 2)

    def taxii_direct_export(self):
        return self.read_configuration(
            "exporting_alerts", "direct_export", False
        )

    def taxii_direct_export_workers(self):
        workers = self.read_configuration(
            "exporting_alerts", "direct_export_workers", 2
        )
        try:
            workers = int(workers)
        except ValueError:
            workers = 2
        return max(1, workers)

    def taxii_direct_export_max_workers(self):
        workers = self.read_configuration(
            "exporting_alerts", "direct_export_max_workers", 8
        )
        try:
            workers = int(workers)
        except ValueError:
            workers = 8
        return max(1, workers)

    def taxii_direct_export_retry_max(self):
        retries = self.read_configuration(
            "exporting_alerts", "direct_export_retry_max", 0
        )
        try:
            retries = int(retries)
        except ValueError:
            retries = 0
        return max(0, retries)

    def taxii_direct_export_retry_backoff(self):
        backoff = self.read_configuration(
            "exporting_alerts", "direct_export_retry_backoff", 0.5
        )
        try:
            backoff = float(backoff)
        except ValueError:
            backoff = 0.5
        return max(0.0, backoff)

    def taxii_direct_export_retry_max_delay(self):
        delay = self.read_configuration(
            "exporting_alerts", "direct_export_retry_max_delay", 5.0
        )
        try:
            delay = float(delay)
        except ValueError:
            delay = 5.0
        return max(0.0, delay)

    def long_connection_threshold(self):
        """
        returns threshold in seconds
        """
        # 1500 is in seconds, =25 mins
        threshold = self.read_module_configuration(
            "flow_alerts", "flowalerts", "long_connection_threshold", 1500
        )
        try:
            threshold = int(threshold)
        except ValueError:
            threshold = 1500
        return threshold

    def ssh_succesful_detection_threshold(self):
        """
        returns threshold in seconds
        """
        threshold = self.read_module_configuration(
            "flow_alerts",
            "flowalerts",
            "ssh_succesful_detection_threshold",
            4290,
        )
        try:
            threshold = int(threshold)
        except ValueError:
            threshold = 4290

        return threshold

    def ssh_brute_force_detector_threshold(self):
        threshold = self.read_configuration(
            "brute_force_detector", "ssh_attempt_threshold", 9
        )
        try:
            threshold = int(threshold)
        except ValueError:
            threshold = 9
        return max(1, threshold)

    def data_exfiltration_threshold(self):
        """
        returns threshold in MBs
        """
        # threshold in MBs
        threshold = self.read_module_configuration(
            "flow_alerts", "flowalerts", "data_exfiltration_threshold", 500
        )
        try:
            threshold = int(threshold)
        except ValueError:
            threshold = 500
        return threshold

    @staticmethod
    def _to_bool(value, default: bool) -> bool:
        if isinstance(value, bool):
            return value
        if value is None:
            return default
        if isinstance(value, (int, float)):
            return bool(value)
        text = str(value).strip().lower()
        if text in {"1", "true", "yes", "y", "on"}:
            return True
        if text in {"0", "false", "no", "n", "off"}:
            return False
        return default

    def ml_module_mode(self, section: str, default: str = "test") -> str:
        value = self.read_configuration(section, "mode", default)
        value = str(value).strip().lower()
        if value not in ("train", "test"):
            return default
        return value

    def ml_module_enable_logs(
        self, section: str, default: bool = False
    ) -> bool:
        value = self.read_configuration(
            section,
            "create_performance_metrics_log_files",
            default,
        )
        return self._to_bool(value, default)

    def ml_module_validate_on_train(
        self,
        section: str,
        default: bool = True,
    ) -> bool:
        value = self.read_configuration(section, "validate_on_train", default)
        return self._to_bool(value, default)

    def ml_module_validation_percentage(
        self,
        section: str,
        default: float = 0.1,
    ) -> float:
        value = self.read_configuration(
            section, "validation_percentage", default
        )
        try:
            value = float(value)
        except (TypeError, ValueError):
            value = default

        if value > 1.0:
            value = value / 100.0

        return min(max(value, 0.0), 0.9)

    def ml_module_training_batch_size(
        self,
        section: str,
        default: int = 50,
    ) -> int:
        value = self.read_configuration(
            section, "training_batch_size", default
        )
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = default
        return max(1, value)

    def ml_module_seed(
        self,
        section: str,
        default: int = 1111,
    ) -> int:
        value = self.read_configuration(section, "seed", default)
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = default
        return value

    def ml_module_train_from_scratch(
        self,
        section: str,
        default: bool = False,
    ) -> bool:
        value = self.read_configuration(section, "train_from_scratch", default)
        return self._to_bool(value, default)

    def ml_module_log_suffix(self, section: str, default: str) -> str:
        value = self.read_configuration(section, "log_suffix", default)
        return str(value).strip()

    def ml_module_test_log_batch_size(
        self,
        section: str,
        default: int,
    ) -> int:
        value = self.read_configuration(
            section, "test_log_batch_size", default
        )
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = default
        return max(1, value)

    def ml_module_model_load_path(self, section: str, default: str) -> str:
        return str(
            self.read_configuration(section, "model_load_path", default)
        ).strip()

    def ml_module_preprocess_load_path(
        self, section: str, default: str
    ) -> str:
        return str(
            self.read_configuration(section, "preprocess_load_path", default)
        ).strip()

    def ml_module_pca_n_components(
        self,
        section: str,
        default: Optional[int] = None,
    ) -> Optional[int]:
        value = self.read_configuration(section, "pca_n_components", default)
        if value in (None, "", "null", "None"):
            return None
        try:
            n_components = int(value)
        except (TypeError, ValueError):
            return default
        return max(1, n_components)

    def ml_module_pca_batch_size(
        self,
        section: str,
        default: int,
    ) -> int:
        value = self.read_configuration(section, "pca_batch_size", default)
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = default
        return max(1, value)

    def ml_module_pca_load_path(self, section: str, default: str) -> str:
        return str(
            self.read_configuration(section, "pca_load_path", default)
        ).strip()

    def ml_module_benign_target_value(
        self,
        section: str,
        default: float = 0.0,
    ) -> float:
        value = self.read_configuration(section, "benign_target_value", None)
        try:
            return float(value)
        except (TypeError, ValueError):
            return default

    def ml_module_malicious_target_value(
        self,
        section: str,
        default: float = 1.0,
    ) -> float:
        value = self.read_configuration(
            section, "malicious_target_value", None
        )
        try:
            return float(value)
        except (TypeError, ValueError):
            return default

    def https_anomaly_training_hours(self) -> int:
        training_hours = self.read_configuration(
            "https_anomaly_detector", "training_hours", 24
        )
        try:
            training_hours = int(training_hours)
        except (TypeError, ValueError):
            training_hours = 24
        return max(0, training_hours)

    def https_anomaly_training_alpha(self) -> float:
        alpha = self.read_configuration(
            "https_anomaly_detector", "training_alpha", 1.0
        )
        try:
            alpha = float(alpha)
        except (TypeError, ValueError):
            alpha = 1.0
        return min(max(alpha, 0.001), 1.0)

    def https_anomaly_training_fit_method(self) -> str:
        method = self.read_configuration(
            "https_anomaly_detector", "training_fit_method", "welford"
        )
        method = str(method).strip().lower()
        if method not in ("welford", "ewma"):
            return "welford"
        return method

    def https_anomaly_hourly_zscore_thr(self) -> float:
        threshold = self.read_configuration(
            "https_anomaly_detector", "hourly_zscore_threshold", 3.0
        )
        try:
            threshold = float(threshold)
        except (TypeError, ValueError):
            threshold = 3.0
        return max(0.5, threshold)

    def https_anomaly_flow_zscore_thr(self) -> float:
        threshold = self.read_configuration(
            "https_anomaly_detector", "flow_zscore_threshold", 3.5
        )
        try:
            threshold = float(threshold)
        except (TypeError, ValueError):
            threshold = 3.5
        return max(0.5, threshold)

    def https_anomaly_adapt_score_thr(self) -> float:
        threshold = self.read_configuration(
            "https_anomaly_detector", "adaptation_score_threshold", 2.0
        )
        try:
            threshold = float(threshold)
        except (TypeError, ValueError):
            threshold = 2.0
        return max(0.0, threshold)

    def https_anomaly_baseline_alpha(self) -> float:
        alpha = self.read_configuration(
            "https_anomaly_detector", "baseline_alpha", 0.1
        )
        try:
            alpha = float(alpha)
        except (TypeError, ValueError):
            alpha = 0.1
        return min(max(alpha, 0.001), 1.0)

    def https_anomaly_drift_alpha(self) -> float:
        alpha = self.read_configuration(
            "https_anomaly_detector", "drift_alpha", 0.05
        )
        try:
            alpha = float(alpha)
        except (TypeError, ValueError):
            alpha = 0.05
        return min(max(alpha, 0.001), 1.0)

    def https_anomaly_suspicious_alpha(self) -> float:
        alpha = self.read_configuration(
            "https_anomaly_detector", "suspicious_alpha", 0.005
        )
        try:
            alpha = float(alpha)
        except (TypeError, ValueError):
            alpha = 0.005
        return min(max(alpha, 0.0), 1.0)

    def https_anomaly_min_baseline_points(self) -> int:
        points = self.read_configuration(
            "https_anomaly_detector", "min_baseline_points", 6
        )
        try:
            points = int(points)
        except (TypeError, ValueError):
            points = 6
        return max(1, points)

    def https_anomaly_max_small_flow_anomalies(self) -> int:
        threshold = self.read_configuration(
            "https_anomaly_detector", "max_small_flow_anomalies", 1
        )
        try:
            threshold = int(threshold)
        except (TypeError, ValueError):
            threshold = 1
        return max(0, threshold)

    def https_anomaly_ja3_min_variants_per_server(self) -> int:
        threshold = self.read_configuration(
            "https_anomaly_detector", "ja3_min_variants_per_server", 3
        )
        try:
            threshold = int(threshold)
        except (TypeError, ValueError):
            threshold = 3
        return max(1, threshold)

    def https_anomaly_use_adwin_drift(self) -> bool:
        value = self.read_configuration(
            "https_anomaly_detector", "use_adwin_drift", True
        )
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("true", "1", "yes", "on")

    def https_anomaly_adwin_delta(self) -> float:
        delta = self.read_configuration(
            "https_anomaly_detector", "adwin_delta", 0.01
        )
        try:
            delta = float(delta)
        except (TypeError, ValueError):
            delta = 0.01
        return min(max(delta, 0.000001), 1.0)

    def https_anomaly_adwin_clock(self) -> int:
        clock = self.read_configuration(
            "https_anomaly_detector", "adwin_clock", 1
        )
        try:
            clock = int(clock)
        except (TypeError, ValueError):
            clock = 1
        return max(1, clock)

    def https_anomaly_adwin_grace_period(self) -> int:
        grace = self.read_configuration(
            "https_anomaly_detector", "adwin_grace_period", 5
        )
        try:
            grace = int(grace)
        except (TypeError, ValueError):
            grace = 5
        return max(1, grace)

    def https_anomaly_adwin_min_window_length(self) -> int:
        min_win = self.read_configuration(
            "https_anomaly_detector", "adwin_min_window_length", 5
        )
        try:
            min_win = int(min_win)
        except (TypeError, ValueError):
            min_win = 5
        return max(1, min_win)

    def https_anomaly_empirical_threshold_quantile(self) -> float:
        value = self.read_configuration(
            "https_anomaly_detector", "empirical_threshold_quantile", 0.995
        )
        try:
            value = float(value)
        except (TypeError, ValueError):
            value = 0.995
        return min(max(value, 0.90), 0.9999)

    def https_anomaly_log_verbosity(self) -> int:
        verbosity = self.read_configuration(
            "https_anomaly_detector", "log_verbosity", 3
        )
        try:
            verbosity = int(verbosity)
        except (TypeError, ValueError):
            verbosity = 3
        return min(max(verbosity, 0), 3)

    def https_anomaly_log_emojis(self) -> bool:
        value = self.read_configuration(
            "https_anomaly_detector", "log_emojis", True
        )
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("true", "1", "yes", "on")

    def https_anomaly_log_colors(self) -> bool:
        value = self.read_configuration(
            "https_anomaly_detector", "log_colors", True
        )
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("true", "1", "yes", "on")

    def RiskIQ_credentials_path(self):
        return self.read_configuration(
            "threatintelligence", "RiskIQ_credentials_path", ""
        )

    def local_ti_data_path(self):
        return self.read_configuration(
            "threatintelligence",
            "local_threat_intelligence_files",
            "config/local_ti_files/",
        )

    def wait_for_TI_to_finish(self) -> bool:
        return self.read_configuration(
            "threatintelligence", "wait_for_TI_to_finish", False
        )

    def remote_ti_data_path(self):
        path = self.read_configuration(
            "threatintelligence",
            "download_path_for_remote_threat_intelligence",
            "",
        )
        if not path:
            return os.path.join(self.permanent_dir(), "remote_data_files")
        return utils.sanitize(path)

    def ti_files(self):
        return self.read_configuration("threatintelligence", "ti_files", False)

    def ja3_feeds(self):
        return self.read_configuration(
            "threatintelligence", "ja3_feeds", False
        )

    def ssl_feeds(self):
        return self.read_configuration(
            "threatintelligence", "ssl_feeds", False
        )

    def timeline_human_timestamp(self):
        return self.read_configuration(
            "modules", "timeline_human_timestamp", False
        )

    def llm_enabled(self) -> bool:
        value = self.read_configuration("llm_proxy", "enabled", False)
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("true", "1", "yes", "on")

    def llm_default_backend(self) -> str:
        value = self.read_configuration("llm_proxy", "default_backend", "")
        return str(value or "").strip()

    def llm_worker_threads(self) -> int:
        value = self.read_configuration("llm_proxy", "worker_threads", 2)
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = 2
        return max(1, value)

    def llm_queue_size(self) -> int:
        value = self.read_configuration("llm_proxy", "queue_size", 100)
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = 100
        return max(1, value)

    def llm_backends(self) -> dict:
        backends = self.read_configuration("llm_proxy", "backends", {})
        return backends if isinstance(backends, dict) else {}

    def regex_generator_enabled(self) -> bool:
        value = self.read_configuration("regex_generator", "enabled", False)
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("true", "1", "yes", "on")

    def regex_generator_generation_interval_seconds(self) -> float:
        value = self.read_configuration(
            "regex_generator", "generation_interval_seconds", 5
        )
        try:
            value = float(value)
        except (TypeError, ValueError):
            value = 5
        return max(0.0, value)

    def regex_generator_create_log_file(self) -> bool:
        value = self.read_configuration(
            "regex_generator", "create_log_file", False
        )
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("true", "1", "yes", "on")

    def regex_generator_allowed_backends(self) -> list:
        value = self.read_configuration(
            "regex_generator", "allowed_backends", []
        )
        if not isinstance(value, list):
            return []
        return [
            str(backend).strip() for backend in value if str(backend).strip()
        ]

    def regex_generator_llm_temperature(self) -> float:
        value = self.read_configuration(
            "regex_generator", "llm_temperature", 1.2
        )
        try:
            value = float(value)
        except (TypeError, ValueError):
            value = 1.2
        return max(0.0, value)

    def regex_generator_llm_max_tokens(self) -> int:
        value = self.read_configuration(
            "regex_generator", "llm_max_tokens", 80
        )
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = 80
        return max(1, value)

    def regex_generator_llm_response_timeout_seconds(self) -> int:
        value = self.read_configuration(
            "regex_generator", "llm_response_timeout_seconds", 90
        )
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = 90
        return max(0, value)

    def regex_generator_recent_history_size(self) -> int:
        value = self.read_configuration(
            "regex_generator", "recent_history_size", 0
        )
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = 0
        return max(0, value)

    def regex_generator_max_regex_length(self) -> int:
        value = self.read_configuration(
            "regex_generator", "max_regex_length", 180
        )
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = 180
        return max(1, value)

    def regex_generator_regex_validation_timeout_seconds(self) -> float:
        value = self.read_configuration(
            "regex_generator", "regex_validation_timeout_seconds", 2
        )
        try:
            value = float(value)
        except (TypeError, ValueError):
            value = 2.0
        return max(0.0, value)

    def regex_generator_benign_match_strength_threshold(self) -> float:
        value = self.read_configuration(
            "regex_generator", "benign_match_strength_threshold", 75
        )
        try:
            value = float(value)
        except (TypeError, ValueError):
            value = 75.0
        return max(0.0, min(100.0, value))

    def regex_generator_type_weights(self) -> dict:
        default_weights = {
            "dns_domain": 1,
            "uri": 1,
            "filename": 1,
            "tls_sni": 1,
            "certificate_cn": 1,
        }
        value = self.read_configuration(
            "regex_generator", "type_weights", default_weights
        )
        if not isinstance(value, dict):
            return default_weights

        sanitized_weights = {}
        for regex_type, default_weight in default_weights.items():
            raw_weight = value.get(regex_type, default_weight)
            try:
                raw_weight = float(raw_weight)
            except (TypeError, ValueError):
                raw_weight = default_weight
            sanitized_weights[regex_type] = max(0.0, raw_weight)

        if not any(sanitized_weights.values()):
            return default_weights
        return sanitized_weights

    def regex_generator_store_dir(self) -> str:
        value = self.read_configuration(
            "regex_generator", "store_dir", "output/regex_generator"
        )
        if not isinstance(value, str) or not value.strip():
            return "output/regex_generator"
        return value.strip()

    def regex_generator_persistent_store_dir(self) -> str:
        value = self.read_configuration(
            "regex_generator",
            "persistent_store_dir",
            "databases/regex_store",
        )
        if not isinstance(value, str) or not value.strip():
            return ""
        return value.strip()

    def get_regex_generator_max_store_size_mb(self) -> int:
        """
        Returns:
            how big the generated regexes db may get in MiB, 0 means no
            limit.
        """
        value = self.read_configuration(
            "regex_generator", "max_store_size_mb", 2048
        )
        try:
            return max(0, int(value))
        except (TypeError, ValueError):
            return 2048

    def regex_generator_store_rejected_regexes(self) -> bool:
        value = self.read_configuration(
            "regex_generator", "store_rejected_regexes", False
        )
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("true", "1", "yes", "on")

    def regex_generator_max_stored_rejected_regexes(self) -> int:
        value = self.read_configuration(
            "regex_generator", "max_stored_rejected_regexes", 10000
        )
        try:
            value = int(value)
        except (TypeError, ValueError):
            return 10000
        return max(0, value)

    def regex_generator_seed_benign_samples(self) -> bool:
        value = self.read_configuration(
            "regex_generator", "seed_benign_samples", True
        )
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("true", "1", "yes", "on")

    def alert_summary_enabled(self) -> bool:
        value = self.read_configuration("alert_summary", "enabled", False)
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("true", "1", "yes", "on")

    def is_alert_explanation_enabled(self) -> bool:
        """
        Returns:
            True if new alerts should be summarized automatically.
        """
        value = self.read_configuration(
            "alert_summary", "explain_alerts", True
        )
        return str(value).strip().lower() in ("true", "1", "yes", "on")

    def alert_summary_allowed_backends(self) -> list:
        value = self.read_configuration(
            "alert_summary", "allowed_backends", []
        )
        if not isinstance(value, list):
            return []
        return [
            str(backend).strip() for backend in value if str(backend).strip()
        ]

    def alert_summary_prompt_style(self) -> str:
        """Select the prompt format used for generated alert summaries.

        Returns:
            Configured format, falling back to the standard alert prompt.
        """
        value = (
            str(
                self.read_configuration(
                    "alert_summary", "prompt_style", "standard"
                )
            )
            .strip()
            .lower()
        )
        return value if value in {"standard", "slips_incident"} else "standard"

    def alert_summary_llm_temperature(self) -> float:
        value = self.read_configuration(
            "alert_summary", "llm_temperature", 0.2
        )
        try:
            value = float(value)
        except (TypeError, ValueError):
            value = 0.2
        return max(0.0, value)

    def alert_summary_llm_max_tokens(self) -> int:
        value = self.read_configuration("alert_summary", "llm_max_tokens", 220)
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = 220
        return max(1, value)

    def alert_summary_llm_response_timeout_seconds(self) -> int:
        value = self.read_configuration(
            "alert_summary", "llm_response_timeout_seconds", 120
        )
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = 120
        return max(0, value)

    def alert_summary_log_verbosity(self) -> int:
        value = self.read_configuration("alert_summary", "log_verbosity", 2)
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = 2
        return min(max(value, 0), 3)

    def alert_summary_history_enabled(self) -> bool:
        value = self.read_configuration(
            "alert_summary", "history_enabled", False
        )
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("true", "1", "yes", "on")

    def alert_summary_history_max_alerts(self) -> int:
        value = self.read_configuration(
            "alert_summary", "history_max_alerts", 3
        )
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = 3
        return max(0, value)

    def alert_summary_history_max_tokens(self) -> int:
        value = self.read_configuration(
            "alert_summary", "history_max_tokens", 700
        )
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = 700
        return max(0, value)

    def alert_summary_history_patterns_per_alert(self) -> int:
        value = self.read_configuration(
            "alert_summary", "history_patterns_per_alert", 2
        )
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = 2
        return max(0, value)

    def flow_labeler_enabled(self) -> bool:
        """Tell whether the flow labeler module should run."""
        value = self.read_configuration("flow_labeler", "enabled", False)
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("true", "1", "yes", "on")

    def flow_labeler_window_seconds(self) -> float:
        """Read the length of a labeling window. Defaults to 5 minutes."""
        value = self.read_configuration("flow_labeler", "window_seconds", 300)
        try:
            value = float(value)
        except (TypeError, ValueError):
            return 300.0
        if value > 0:
            return value
        return 300.0

    def flow_labeler_wait_windows(self) -> int:
        """Read how many windows the labeler waits for late alerts."""
        return self._read_non_negative_int("flow_labeler", "wait_windows", 1)

    def flow_labeler_lookback_windows(self) -> int:
        """Read how many windows before a flow an alert can label it."""
        return self._read_non_negative_int(
            "flow_labeler", "lookback_windows", 1
        )

    def _read_non_negative_int(
        self, section: str, name: str, default: int
    ) -> int:
        """
        Read a setting that is a count.

        Parameters:
            section: Section of slips.yaml the setting is in.
            name: Name of the setting.
            default: The count to use when it's missing, negative or not a
                number.

        Returns:
            The count, or the default.
        """
        value = self.read_configuration(section, name, default)
        try:
            value = int(value)
        except (TypeError, ValueError):
            return default
        if value >= 0:
            return value
        return default

    def flow_labeler_ignored_modules(self) -> List[str]:
        """Read the modules whose evidence never labels a flow."""
        value = self.read_configuration(
            "flow_labeler",
            "ignored_modules",
            [Modules.FEDERATED_NN_MODULE.value],
        )
        if not isinstance(value, list):
            return []
        return [str(module).strip() for module in value if str(module).strip()]

    def federated_nn_merge_rule(self) -> str:
        """Read how federated_nn_module merges its model with its peers'."""
        value = self.read_configuration(
            "federated_nn_module", "merge_rule", "average"
        )
        value = str(value).strip().lower()
        if value in (
            "average",
            "proximity",
            "distance_weighted",
            "trust_weighted",
        ):
            return value
        return "average"

    def federated_nn_learning_rate(self) -> float:
        """Read the learning rate of federated_nn_module's network."""
        value = self.read_configuration(
            "federated_nn_module", "learning_rate", 0.015
        )
        try:
            value = float(value)
        except (TypeError, ValueError):
            return 0.015
        if value > 0:
            return value
        return 0.015

    def federated_nn_local_training_epochs(self) -> int:
        """Read how many steps federated_nn_module trains on a window."""
        return self._read_federated_nn_epochs("local_training_epochs", 15)

    def federated_nn_finetune_epochs(self) -> int:
        """Read how many steps federated_nn_module fine-tunes its models."""
        return self._read_federated_nn_epochs("finetune_epochs", 5)

    def _read_federated_nn_epochs(self, setting: str, default: int) -> int:
        """
        Read a federated_nn_module setting that counts training steps.

        Parameters:
            setting: Name of the setting in the federated_nn_module section.
            default: The count to use when it's missing, negative or not a
                number.
        """
        value = self.read_configuration(
            "federated_nn_module", setting, default
        )
        try:
            value = int(value)
        except (TypeError, ValueError):
            return default
        if value >= 0:
            return value
        return default

    def t_cell_enabled(self) -> bool:
        value = self.read_configuration("t_cell", "enabled", True)
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("true", "1", "yes", "on")

    def t_cell_create_log_file(self) -> bool:
        value = self.read_configuration("t_cell", "create_log_file", True)
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("true", "1", "yes", "on")

    def t_cell_log_colors(self) -> bool:
        value = self.read_configuration("t_cell", "log_colors", True)
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("true", "1", "yes", "on")

    def t_cell_log_verbosity(self) -> int:
        value = self.read_configuration("t_cell", "log_verbosity", 1)
        if isinstance(value, bool):
            return 1
        if isinstance(value, (int, float)):
            value = int(value)
        else:
            normalized = str(value).strip().lower()
            named_levels = {
                "summary": 1,
                "decision": 2,
                "decisions": 2,
                "debug": 3,
            }
            if normalized in named_levels:
                value = named_levels[normalized]
            else:
                try:
                    value = int(normalized)
                except (TypeError, ValueError):
                    value = 1
        return max(1, min(3, int(value)))

    def t_cell_decision_trace_mode(self) -> int:
        value = self.read_configuration("t_cell", "decision_trace_mode", "off")
        if isinstance(value, bool):
            return 1 if value else 0
        if isinstance(value, (int, float)):
            return max(0, min(2, int(value)))

        normalized = str(value).strip().lower()
        named_levels = {
            "off": 0,
            "disabled": 0,
            "none": 0,
            "transitions": 1,
            "transition": 1,
            "state_changes": 1,
            "changes": 1,
            "all": 2,
            "full": 2,
            "debug": 2,
        }
        if normalized in named_levels:
            return named_levels[normalized]
        try:
            return max(0, min(2, int(normalized)))
        except (TypeError, ValueError):
            return 0

    def t_cell_decision_trace_file(self) -> str:
        value = self.read_configuration(
            "t_cell", "decision_trace_file", "t_cell_trace.jsonl"
        )
        if not isinstance(value, str) or not value.strip():
            return "t_cell_trace.jsonl"
        return value.strip()

    def t_cell_decision_trace_max_evidence(self) -> int:
        value = self.read_configuration(
            "t_cell", "decision_trace_max_evidence", 10
        )
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = 10
        return max(1, value)

    def t_cell_store_dir(self) -> str:
        value = self.read_configuration("t_cell", "store_dir", "output/t_cell")
        if not isinstance(value, str) or not value.strip():
            return "output/t_cell"
        return value.strip()

    def t_cell_persistent_store_dir(self) -> str:
        value = self.read_configuration("t_cell", "persistent_store_dir", "")
        if not isinstance(value, str) or not value.strip():
            return ""
        return value.strip()

    def t_cell_observation_retention_seconds(self) -> int:
        value = self.read_configuration(
            "t_cell", "observation_retention_seconds", 604800
        )
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = 604800
        return max(0, value)

    def t_cell_anergy_ttl_seconds(self) -> int:
        value = self.read_configuration("t_cell", "anergy_ttl_seconds", 21600)
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = 21600
        return max(0, value)

    def t_cell_related_lookback_seconds(self) -> int:
        value = self.read_configuration(
            "t_cell", "related_lookback_seconds", 3600
        )
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = 3600
        return max(1, value)

    def t_cell_related_pamps_saturation(self) -> float:
        value = self.read_configuration(
            "t_cell", "related_pamps_saturation", 5
        )
        try:
            value = float(value)
        except (TypeError, ValueError):
            value = 5.0
        return max(0.01, value)

    def t_cell_danger_saturation(self) -> float:
        value = self.read_configuration("t_cell", "danger_saturation", 2.5)
        try:
            value = float(value)
        except (TypeError, ValueError):
            value = 2.5
        return max(0.01, value)

    def t_cell_damp_danger_weight(self) -> float:
        value = self.read_configuration("t_cell", "damp_danger_weight", 1.5)
        try:
            value = float(value)
        except (TypeError, ValueError):
            value = 1.5
        return max(0.0, value)

    def t_cell_co_stimulation_threshold(self) -> float:
        value = self.read_configuration(
            "t_cell", "co_stimulation_threshold", 0.65
        )
        try:
            value = float(value)
        except (TypeError, ValueError):
            value = 0.65
        return max(0.0, min(1.0, value))

    def t_cell_co_stimulation_weights(self) -> dict:
        default_weights = {
            "confidence": 0.35,
            "related_pamps": 0.25,
            "danger": 0.40,
        }
        value = self.read_configuration(
            "t_cell", "co_stimulation_weights", default_weights
        )
        if not isinstance(value, dict):
            return default_weights

        sanitized_weights = {}
        for weight_name, default_weight in default_weights.items():
            raw_weight = value.get(weight_name, default_weight)
            try:
                raw_weight = float(raw_weight)
            except (TypeError, ValueError):
                raw_weight = default_weight
            sanitized_weights[weight_name] = max(0.0, raw_weight)

        if not any(sanitized_weights.values()):
            return default_weights
        return sanitized_weights

    def t_cell_priming_profiles(self) -> dict:
        default_profiles = {
            "PAMP": {
                "strength": 1.0,
                "co_stimulation_threshold_offset": 0.0,
                "effector_threshold_offset": 0.0,
                "memory_threshold_offset": 0.0,
                "state_wait_timeout_factor": 1.0,
                "effector_min_related_count_offset": 0,
                "memory_min_related_count_offset": 0,
            },
            "DAMP": {
                "strength": 0.6,
                "co_stimulation_threshold_offset": 0.15,
                "effector_threshold_offset": 0.10,
                "memory_threshold_offset": 0.05,
                "state_wait_timeout_factor": 0.5,
                "effector_min_related_count_offset": 1,
                "memory_min_related_count_offset": 1,
            },
        }
        value = self.read_configuration(
            "t_cell", "priming_profiles", default_profiles
        )
        if not isinstance(value, dict):
            return default_profiles
        return value

    def t_cell_novelty_window_seconds(self) -> int:
        value = self.read_configuration(
            "t_cell", "novelty_window_seconds", 86400
        )
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = 86400
        return max(1, value)

    def t_cell_context_recent_window_seconds(self) -> int:
        value = self.read_configuration(
            "t_cell", "context_recent_window_seconds", 1800
        )
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = 1800
        return max(1, value)

    def t_cell_effector_threshold(self) -> float:
        value = self.read_configuration("t_cell", "effector_threshold", 0.70)
        try:
            value = float(value)
        except (TypeError, ValueError):
            value = 0.70
        return max(0.0, min(1.0, value))

    def t_cell_effector_min_related_count(self) -> int:
        value = self.read_configuration(
            "t_cell", "effector_min_related_count", 4
        )
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = 4
        return max(1, value)

    def t_cell_effector_cooldown_seconds(self) -> int:
        value = self.read_configuration(
            "t_cell", "effector_cooldown_seconds", 1800
        )
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = 1800
        return max(0, value)

    def t_cell_memory_threshold(self) -> float:
        value = self.read_configuration("t_cell", "memory_threshold", 0.60)
        try:
            value = float(value)
        except (TypeError, ValueError):
            value = 0.60
        return max(0.0, min(1.0, value))

    def t_cell_memory_trend_ratio_max(self) -> float:
        value = self.read_configuration(
            "t_cell", "memory_trend_ratio_max", 0.60
        )
        try:
            value = float(value)
        except (TypeError, ValueError):
            value = 0.60
        return max(0.0, value)

    def t_cell_memory_min_related_count(self) -> int:
        value = self.read_configuration(
            "t_cell", "memory_min_related_count", 3
        )
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = 3
        return max(1, value)

    def t_cell_simulate_effector_without_blocking(self) -> bool:
        value = self.read_configuration(
            "t_cell", "simulate_effector_without_blocking", True
        )
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("true", "1", "yes", "on")

    def analysis_direction(self):
        """
        Controls which traffic flows are processed and analyzed by SLIPS.

        Determines whether SLIPS should focus on:
        - 'out' mode: Analyzes only outbound traffic (potential data exfiltration)
        - 'all' mode: Analyzes traffic in both directions (inbound and outbound)

        Returns:
            str or False: The value of the 'analysis_direction' parameter, or False if not found.
        """
        return self.read_configuration(
            "parameters", "analysis_direction", False
        )

    def update_period(self):
        update_period = self.read_configuration(
            "threatintelligence", "TI_files_update_period", 86400
        )
        try:
            update_period = float(update_period)
        except ValueError:
            update_period = 86400  # 1 day
        return update_period

    def vt_api_key_file(self):
        return self.read_configuration("virustotal", "api_key_file", None)

    def virustotal_update_period(self):
        update_period = self.read_configuration(
            "virustotal", "virustotal_update_period", 259200
        )
        try:
            update_period = int(update_period)
        except ValueError:
            update_period = 259200
        return update_period

    def riskiq_update_period(self):
        update_period = self.read_configuration(
            "threatintelligence", "riskiq_update_period", 604800
        )
        try:
            update_period = float(update_period)
        except ValueError:
            update_period = 604800  # 1 week
        return update_period

    def mac_db_update_period(self):
        update_period = self.read_configuration(
            "threatintelligence", "mac_db_update", 1209600
        )
        try:
            update_period = float(update_period)
        except ValueError:
            update_period = 1209600  # 2 weeks
        return update_period

    def delete_prev_db(self):
        return self.read_configuration("parameters", "deletePrevdb", True)

    def rotation_period(self):
        """
        Read the configured log rotation interval.

        Returns:
            Sanitized interval string from `parameters.rotation_period` or the
            legacy `parameters.default_rotation_interval` key.
        """
        rotation_period = self.read_configuration(
            "parameters", "rotation_period", ""
        )
        if rotation_period in ("", None):
            rotation_period = self.read_configuration(
                "parameters", "default_rotation_interval", "1 day"
            )
        return utils.sanitize(str(rotation_period))

    def default_rotation_interval(self):
        """
        Read the legacy Zeek rotation interval setting.

        Returns:
            Sanitized interval string using the modern `rotation_period`
            accessor with backward-compatible key lookup.
        """
        return self.rotation_period()

    def parse_ip(self, ip: str):
        """converts the given IP address or CIDR to an obj"""
        try:
            return (
                ipaddress.ip_network(ip, strict=False)
                if "/" in ip
                else ipaddress.ip_address(ip)
            )
        except ValueError:
            raise ValueError(f"Invalid IP or CIDR format: {ip}")

    def client_ips(
        self,
    ) -> List[Union[IPv4Network, IPv6Network, IPv4Address, IPv6Address]]:
        client_ips: str = self.read_configuration(
            "parameters", "client_ips", []
        )
        client_ips: str = utils.sanitize(str(client_ips))
        client_ips: List[str] = (
            client_ips.replace("[", "").replace("]", "").split(",")
        )
        client_ips: List[str] = [
            client_ip.strip().strip("'") for client_ip in client_ips
        ]
        # Remove empty strings if any
        client_ips: List[str] = [
            client_ip for client_ip in client_ips if client_ip
        ]
        # convert client ips to ip and network objs
        client_ips: List = [self.parse_ip(ip) for ip in client_ips]
        return client_ips

    def keep_rotated_files_for(self) -> int:
        """returns period in seconds"""
        keep_rotated_files_for = self.read_configuration(
            "parameters", "keep_rotated_files_for", "1 day"
        )
        try:
            period = utils.sanitize(keep_rotated_files_for)
            period = (
                period.replace("day", "").replace(" ", "").replace("s", "")
            )
            period = int(period)
        except ValueError:
            period = 1

        return period * 24 * 60 * 60

    def wait_for_modules_to_finish(self) -> int:
        """returns period in mins"""
        wait_for_modules_to_finish = self.read_configuration(
            "parameters", "wait_for_modules_to_finish", "15 mins"
        )
        try:
            period = utils.sanitize(wait_for_modules_to_finish)
            period = (
                period.replace("mins", "").replace(" ", "").replace("s", "")
            )
            period = float(period)
        except ValueError:
            period = 15

        return period

    def mac_db_link(self):
        return utils.sanitize(
            self.read_configuration("threatintelligence", "mac_db", "")
        )

    def store_zeek_files_in_the_output_dir(self):
        return self.read_configuration(
            "parameters", "store_zeek_files_in_the_output_dir", False
        )

    def label(self):
        return self.read_configuration("parameters", "label", "unknown")

    def get_UID(self):
        return int(self.read_configuration("Docker", "UID", 0))

    def get_GID(self):
        return int(self.read_configuration("Docker", "GID", 0))

    def reading_flows_from_cyst(self):
        custom_flows = "-im" in sys.argv or "--input-module" in sys.argv
        if not custom_flows:
            return False

        # are we reading custom flows from cyst module?
        for param in ("--input-module", "-im"):
            try:
                if Modules.CYST in sys.argv[sys.argv.index(param) + 1]:
                    return True
            except ValueError:
                # param isn't used
                pass

    def get_disabled_modules(self, input_type: str) -> list:
        """
        Uses input type to enable leak detector only on pcaps
        """
        to_ignore: List[str] = self.read_configuration(
            "modules", "disable", ["template"]
        )
        to_ignore = [mod.strip() for mod in to_ignore]

        # Ignore exporting alerts module if export_to is empty
        export_to = self.export_to()
        if "stix" not in export_to and "slack" not in export_to:
            to_ignore.append(Modules.EXPORTING_ALERTS)

        use_p2p = self.use_local_p2p()
        if not (use_p2p and "-i" in sys.argv):
            to_ignore.append(Modules.P2P_TRUST)

        use_global_p2p = self.use_global_p2p()
        if not (use_global_p2p and ("-i" in sys.argv)):
            to_ignore.append(Modules.FIDES)
            to_ignore.append(Modules.IRIS)

        # ignore CESNET sharing module if send and receive are
        # disabled in slips.yaml
        send_to_warden = self.send_to_warden()
        receive_from_warden = self.receive_from_warden()

        if not send_to_warden and not receive_from_warden:
            to_ignore.append(Modules.CESNET)

        # don't run blocking module unless specified
        if not ("-cb" in sys.argv or "-p" in sys.argv):
            to_ignore.append(Modules.BLOCKING)
            to_ignore.append(Modules.ARP_POISONER)

        # leak detector only works on pcap files
        if input_type != InputType.PCAP:
            to_ignore.append(Modules.LEAK_DETECTOR)

        if not self.reading_flows_from_cyst():
            to_ignore.append(Modules.CYST)

        if not self.llm_enabled():
            to_ignore.append(Modules.LLM_PROXY)

        if not self.regex_generator_enabled():
            to_ignore.append(Modules.REGEX_GENERATOR)

        if not self.t_cell_enabled():
            to_ignore.append(Modules.T_CELL)

        return to_ignore

    def get_cpu_profiler_enable(self):
        return self.read_configuration(
            "Profiling", "cpu_profiler_enable", False
        )

    def get_cpu_profiler_mode(self):
        return self.read_configuration("Profiling", "cpu_profiler_mode", "dev")

    def get_cpu_profiler_multiprocess(self):
        return self.read_configuration(
            "Profiling", "cpu_profiler_multiprocess", True
        )

    def get_cpu_profiler_output_limit(self) -> int:
        return int(
            self.read_configuration(
                "Profiling", "cpu_profiler_output_limit", 20
            )
        )

    def get_cpu_profiler_sampling_interval(self) -> int:
        return int(
            self.read_configuration(
                "Profiling", "cpu_profiler_sampling_interval", 5
            )
        )

    def get_cpu_profiler_dev_mode_entries(self) -> int:
        return int(
            self.read_configuration(
                "Profiling", "cpu_profiler_dev_mode_entries", 1000000
            )
        )

    def get_memory_profiler_enable(self):
        return self.read_configuration(
            "Profiling", "memory_profiler_enable", False
        )

    def get_memory_profiler_mode(self):
        return self.read_configuration(
            "Profiling", "memory_profiler_mode", "dev"
        )

    def get_memory_profiler_multiprocess(self):
        return self.read_configuration(
            "Profiling", "memory_profiler_multiprocess", True
        )

    def get_iris_config_location(self) -> str:
        return self.read_configuration(
            "global_p2p", "iris_conf", "config/iris_config.yaml"
        )

    def get_bootstrapping_modules(self) -> list:
        return self.read_configuration(
            "global_p2p",
            "bootstrapping_modules",
            ["fides", "iris"],
        )
