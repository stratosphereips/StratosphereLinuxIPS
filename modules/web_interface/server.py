# SPDX-License-Identifier: GPL-2.0-only
"""Serve the run-scoped Slips web interface."""

import argparse
import copy
import base64
import csv
import fcntl
import hashlib
import io
import ipaddress
import json
import math
import os
import re
import socket
import sys
import sqlite3
from contextlib import contextmanager
import tempfile
import threading
import time
import traceback
import uuid
from datetime import datetime, timezone
from collections import Counter, defaultdict
from contextlib import AbstractContextManager, ExitStack, nullcontext
from http import HTTPStatus, cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence
from urllib.parse import parse_qs, unquote, urlparse

import psutil
import redis
import yaml
import validators

from slips_files.common.mac import classify_mac
from slips_files.common.log_rotation import RotatingTextLog
from slips_files.common.sqlite_flock import SQLiteFlock
from slips_files.common.slips_utils import utils

from managers.network_state_manager import collect_network_state
from slips_files.core.database.sqlite_db.llm_responses_db import (
    LLMResponsesDB,
)
from slips_files.core.database.sqlite_db.host_profiles import (
    HostProfileStore,
    run_read_only_host_profiles_query,
)
from slips_files.core.database.redis_db.constants import Constants
from slips_files.core.database.sqlite_db.detection_queries import (
    count_active_detection_records,
    build_hourly_evidence_source_sql,
)
from slips_files.core.database.sqlite_db.detection_history import (
    ARCHIVE_FILENAME_GLOB,
    ARCHIVE_FILENAME_PATTERN,
)
from slips_files.core.structures.evidence import (
    EvidenceType,
    normalize_icmp_evidence,
    is_icmp_protocol,
)
from modules.supported_module_names import Modules
from modules.smb_analyzer.detection_settings_reader import (
    DEFAULT_THREAT_LEVELS_AND_CONFIDENCES as SMB_EVIDENCE_DEFAULTS,
)
from modules.web_interface.explanation_prompt import (
    build_explanation_prompt,
    explain_https_anomaly_group,
    explain_localnet_group,
    explain_unknown_port_evidence,
    explain_unknown_port_group,
)
from modules.arp.scan_settings import ARP_SCAN_EXPLANATIONS
from modules.p2p_trust.trust.base_model import (
    compute_peer_trust_details,
)
from modules.p2p_trust.trust.report_validator import ReportValidator
from modules.p2p_trust.trust.observation_record_builder import (
    build_observation_record,
)
from modules.p2p_trust.trust.web_reviews_importer import queue_review_event
from modules.p2p_trust.trust.report_validation_settings import (
    LOCAL_REPUTATION_HALF_LIFE_SECONDS,
)
from slips_files.core.helpers.whitelist.whitelist_parser import WhitelistParser
from slips_files.core.helpers.whitelist.whitelist_backup import WhitelistBackup

from modules.web_interface.network_filter import (
    InterfaceNetworkFilter,
    filter_by_selected_network,
    SelectedNetworksFilter,
    get_network_changes,
    save_network_changes,
)
from modules.web_interface.history import (
    BACKEND_DISCONNECTED_KEY,
    BACKEND_HEARTBEAT_KEY,
    HistoryCollector,
    NETWORK_SCOPES_KEY,
    RUNTIME_RESOURCES_KEY,
    connect_history,
    initialize_history,
    find_current_connection_of_interface,
)
from slips_files.core.database.sqlite_db.detection_history import (
    EVIDENCE_INTERFACE_SQL,
    EVIDENCE_NETWORK_ID_SQL,
)
from modules.p2p_trust.catchup_exchanger import build_network_id_from_gateway
from modules.p2p_trust.catchup_incidents_keeper import CatchupIncidentsKeeper
from slips_files.core.database.redis_db.redis_auth import (
    ensure_web_password_matches_redis_password,
    try_connect_with_and_without_password,
    verify_web_password,
)


from slips_files.common.parsers.config_parser import ConfigParser
from slips_files.core.output import Output
from slips_files.common.p2p_reports import (
    get_first_evidence_in_peer_report,
    extract_all_evidence_from_peer_report,
)
from slips_files.core.database.sqlite_db.database import SQLiteDB
from slips_files.common.web_auth import (
    SESSION_TTL_SECONDS,
    is_locked_out,
    issue_token,
    login_page_html,
    record_failed_login,
    record_successful_login,
    get_session_cookie_name,
    is_session_cookie_valid,
)

LOOPBACK_ADDRESS = "127.0.0.1"
# the whitelist rules added from the web interface are kept between these
# 2 comment lines of the local whitelist file. the rest of the file belongs
# to the user and is never changed by the web interface.
WEB_RULES_START = "; Begin rules added from the Slips web interface"
WEB_RULES_END = "; End rules added from the Slips web interface"
EVIDENCE_THREAT_RANKS = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
PROFILE_PREFIX = "profile_"
DEFAULT_PAGE_SIZE = 100
MAX_PAGE_SIZE = 100
# marks a setting that config/slips.yaml does not have. None can't be used
# for that because None is a valid value of a setting.
MISSING_CONFIG_DEFAULT = object()
MAX_FLOW_LIMIT = 1000
MAX_ZEEK_FALLBACK_BYTES = 32 * 1024 * 1024
ZEEK_FALLBACK_LOGS = (
    "conn",
    "dns",
    "http",
    "ssl",
    "ssh",
    "dhcp",
    "files",
    "notice",
    "quic",
    "arp",
)
MAX_CHART_POINTS = 1200
CLIENT_REQUEST_TIMEOUT_SECONDS = 15
BACKEND_HEARTBEAT_TIMEOUT_SECONDS = 15
P2P_RECENT_ACTIVITY_SECONDS = 15 * 60
INTERNAL_PID_NAMES = {
    "web_interface_history",
    "web_interface_detection_backfill",
}
TIME_RANGES = {
    "5m": 5 * 60,
    "15m": 15 * 60,
    "live": 60 * 60,
    "1h": 60 * 60,
    "24h": 24 * 60 * 60,
    "7d": 7 * 24 * 60 * 60,
}
METRIC_RANGES = {
    "5m": 5 * 60,
    "15m": 15 * 60,
    "1h": 60 * 60,
    "24h": 24 * 60 * 60,
}
# pragma: allowlist secret
EVIDENCE_MODULE = {
    **{name: Modules.SMB_ANALYZER for name in SMB_EVIDENCE_DEFAULTS},
    "ARP_SCAN": Modules.ARP,
    "ARP_OUTSIDE_LOCALNET": Modules.ARP,
    "UNSOLICITED_ARP": Modules.ARP,
    "MITM_ARP_ATTACK": Modules.ARP,
    "PASSWORD_GUESSING": Modules.BRUTE_FORCE_DETECTOR,
    "ANOMALOUS_FLOW": Modules.HTTPS_ANOMALY_DETECTOR,
    "ANOMALOUS_FLOW_NEW_SERVICE": Modules.SERVICE_ANOMALY_DETECTOR,
    "ANOMALOUS_FLOW_UNKNOWN_CLIENT": Modules.SERVICE_ANOMALY_DETECTOR,
    "ANOMALOUS_FLOW_UNUSUAL_HOUR": Modules.SERVICE_ANOMALY_DETECTOR,
    "ANOMALOUS_FLOW_UNUSUAL_LENGTH": Modules.SERVICE_ANOMALY_DETECTOR,
    "SUSPICIOUS_USER_AGENT": Modules.HTTP_ANALYZER,
    "EMPTY_CONNECTIONS": Modules.HTTP_ANALYZER,
    "INCOMPATIBLE_USER_AGENT": Modules.HTTP_ANALYZER,
    "EXECUTABLE_MIME_TYPE": Modules.HTTP_ANALYZER,
    "MULTIPLE_USER_AGENT": Modules.HTTP_ANALYZER,
    "HTTP_TRAFFIC": Modules.HTTP_ANALYZER,
    "HTTP_IP_HOST": Modules.HTTP_ANALYZER,
    "HTTP_BINARY_POST_WITHOUT_CONTENT_TYPE": Modules.HTTP_ANALYZER,
    "HTTP_BINARY_RESPONSE_AS_HTML": Modules.HTTP_ANALYZER,
    "MALICIOUS_JARM": Modules.IP_INFO,
    "NETWORK_GPS_LOCATION_LEAKED": Modules.LEAK_DETECTOR,
    "IP_GEOLOCATION_RESPONSE": Modules.LEAK_DETECTOR,
    "HORIZONTAL_PORT_SCAN": Modules.NETWORK_DISCOVERY,
    "VERTICAL_PORT_SCAN": Modules.NETWORK_DISCOVERY,
    "ICMP_TIMESTAMP_SCAN": Modules.NETWORK_DISCOVERY,
    "ICMP_ADDRESS_SCAN": Modules.NETWORK_DISCOVERY,
    "ICMP_ADDRESS_MASK_SCAN": Modules.NETWORK_DISCOVERY,
    "DHCP_SCAN": Modules.NETWORK_DISCOVERY,
    "COMMAND_AND_CONTROL_CHANNEL": Modules.RNN_CC_DETECTION,
    "PERIODIC_CONNECTION": Modules.BEACON_DETECTOR,
    "SUSPECTED_C2_CHANNEL": Modules.BEACON_DETECTOR,
    "MALICIOUS_IP_FROM_P2P_NETWORK": Modules.P2P_TRUST,
    "P2P_REPORT": Modules.P2P_TRUST,
}  # pragma: allowlist secret
MODULE_BY_EVIDENCE_PREFIX = {
    "ARP_": Modules.ARP,
    "HTTP_": Modules.HTTP_ANALYZER,
    "ML_LINEAR_": Modules.ML_LINEAR_MODEL,
    "ML_ONLINE_": Modules.ML_ONLINE_MODEL,
    "PORT_SCAN": Modules.NETWORK_DISCOVERY,
    "VERTICAL_PORT_SCAN": Modules.NETWORK_DISCOVERY,
    "HORIZONTAL_PORT_SCAN": Modules.NETWORK_DISCOVERY,
    "RNN_": Modules.RNN_CC_DETECTION,
    "LEAK": Modules.LEAK_DETECTOR,
    "MALICIOUS_JARM": Modules.IP_INFO,
    "THREAT_INTELLIGENCE": Modules.THREAT_INTELLIGENCE,
}
TI_FIELDS = (
    "geocountry",
    "asn",
    "reverse_dns",
    "reverse_dns_lookup",
    "threat_level",
    "score",
    "confidence",
    "VirusTotal",
    "threatintelligence",
    "SNI",
)

CONFIG_SECTION_DESCRIPTIONS = {
    Modules.ARP.value: (
        "ARP neighbour discovery, scan decisions and source-specific "
        "contact history."
    ),
    "update": "How this Slips installation checks for and selects software updates.",
    "output": "Names and destinations of files produced by this analysis.",
    "parameters": "Core capture, profiling, time-window, and processing behaviour.",
    "Debug": "Diagnostic output controls used while troubleshooting Slips.",
    "detection": "Global scoring, alerting, and enforcement thresholds.",
    "modules": "Which detection and support modules are enabled for this run.",
    "whitelists": "Sources Slips trusts and the traffic or alerts they suppress.",
    "web_interface": "Run-scoped local web server settings.",
    "detection_history": (
        "Active detection limits, monthly archives, log rotation, and "
        "maintenance budgets."
    ),
    "global_p2p": "Global peer-to-peer threat-intelligence behaviour.",
    "local_p2p": (
        "Local peer-to-peer communication, trust and report-agreement "
        "learning."
    ),
}
SENSITIVE_CONFIG_TERMS = (
    "api_key",
    "apikey",
    "password",
    "private_key",
    "secret",
    "credential",
)
WHITELIST_TYPES = {
    "IPs": "IP address",
    "domains": "Domain",
    "organizations": "Organization",
    "macs": "MAC address",
    "uris": "Request URI",
}
# the IoCType of a rule in the whitelist file -> the name slips uses for
# that type in redis (the hash "whitelist_<name>" has the rules)
WHITELIST_RULE_TYPES = {
    "ip": "IPs",
    "domain": "domains",
    "organization": "organizations",
    "mac": "macs",
    "uri": "uris",
}
# what the analyst can decide about an alert or an evidence in a review
REVIEW_VERDICTS = {
    "true_positive",
    "false_positive",
    "expected_behavior",
    "inconclusive",
}
# the review of an alert has a status and, separately, a verdict.
# the status of an evidence review is the verdict itself.
ALERT_REVIEW_STATUSES = {"active", "in_review", "resolved"}
EVIDENCE_REVIEW_STATUSES = {"unreviewed", "in_review"} | REVIEW_VERDICTS
ARP_EVIDENCE_TYPES = (
    "ARP_SCAN",
    "ARP_OUTSIDE_LOCALNET",
    "UNSOLICITED_ARP",
    "MITM_ARP_ATTACK",
)


class RunMismatchError(RuntimeError):
    """Raised when Redis belongs to a different Slips output directory."""


class RunDataReader:
    """Read bounded live and historical data for exactly one Slips run."""

    # the run's parameters.permanent_dir, given to the server process with
    # --permanent-dir
    permanent_dir: Path = Path("permanent")

    def __init__(
        self,
        redis_port: int,
        output_dir: str,
        host_profiles_path: str = "permanent/host_profiles/hosts.sqlite",
        cache_redis_port: int = 6379,
        saved_view: bool = False,
        permanent_dir: str = "permanent",
    ) -> None:
        """
        Initialize run data sources.

        Parameters:
            redis_port: Redis port assigned to this run.
            output_dir: Output directory assigned to this run.
            host_profiles_path: path of the sqlite db with the host
                profiles that all runs share.
            cache_redis_port: port of the redis cache db. a viewer of a
                saved run gets its own port so it never touches the cache
                of a live run.
            saved_view: True when showing a saved run. "now" is then the
                time of the last saved event, not the current clock.
            permanent_dir: parameters.permanent_dir of this run.
        """
        self.redis_port = redis_port
        self.cache_redis_port = cache_redis_port
        self.output_dir = Path(output_dir)
        self.permanent_dir = Path(permanent_dir)
        self.sqlite_path = self.output_dir / "databases" / "flows.sqlite"
        self.history_path = (
            self.output_dir / "web_interface" / "history.sqlite"
        )
        self.host_profiles_path = Path(host_profiles_path)
        self.saved_view = saved_view
        self.redis = try_connect_with_and_without_password(
            redis.Redis,
            host=LOOPBACK_ADDRESS,
            port=redis_port,
            db=0,
            decode_responses=True,
            socket_timeout=2,
        )
        # sent with every response next to the output directory, so the
        # page knows which run the response is about
        self.analysis_start = (
            self.redis.hget("analysis", "analysis_start") or ""
        )
        self.cache = try_connect_with_and_without_password(
            redis.Redis,
            host=LOOPBACK_ADDRESS,
            port=cache_redis_port,
            db=1,
            decode_responses=True,
            socket_timeout=2,
        )
        self._processes: Dict[int, psutil.Process] = {}
        initialize_history(self.history_path)
        HistoryCollector.restore_hosts_from_detections(
            self.history_path, self.sqlite_path, complete=True
        )
        self.score_mode, self.alert_threshold = self._detector_score_settings()

    def _metadata_snapshot(self, suffix: str) -> Optional[Path]:
        """
        Find one immutable input snapshot captured for this run.

        Parameters:
            suffix: File suffix including its leading dot.

        Returns:
            Matching metadata path, or None when metadata was disabled.
        """
        metadata_dir = self.output_dir / "metadata"
        return next(iter(sorted(metadata_dir.glob(f"*{suffix}"))), None)

    def _run_config(self) -> tuple[Dict[str, Any], Optional[Path]]:
        """
        Load the YAML configuration snapshot supplied to this run.

        Returns:
            Parsed top-level configuration and its snapshot path.
        """
        path = self._metadata_snapshot(".yaml")
        if path is None:
            return {}, None
        try:
            # parsing the yaml on every request is slow, so reuse the
            # parsed config until the file changes on disk
            file_info = path.stat()
            file_version = (
                str(path),
                file_info.st_mtime_ns,
                file_info.st_size,
            )
            cached_config = getattr(self, "_run_config_cache", None)
            if cached_config is not None and cached_config[0] == file_version:
                return cached_config[1], path
            with path.open("r", encoding="utf-8") as handle:
                value = yaml.safe_load(handle) or {}
            config = value if isinstance(value, dict) else {}
            self._run_config_cache = (file_version, config)
            return config, path
        except (OSError, yaml.YAMLError):
            return {}, path

    def _immune_store_path(self, section: str, filename: str) -> Path:
        """Resolve one immune module store from this run's configuration.

        Parameters:
            section: Module configuration section.
            filename: SQLite filename inside the store.

        Returns:
            Path to the configured store file.
        """
        config, _ = self._run_config()
        settings = config.get(section, {})
        settings = settings if isinstance(settings, dict) else {}
        persistent = str(settings.get("persistent_store_dir") or "").strip()
        if persistent:
            path = Path(persistent).expanduser()
            if not path.is_absolute():
                permanent = Path(
                    str(
                        config.get("parameters", {}).get("permanent_dir")
                        or "permanent"
                    )
                )
                path = permanent / path
            return path / filename
        default = (
            "output/regex_generator"
            if section == "regex_generator"
            else "output/t_cell/data"
        )
        parts = Path(str(settings.get("store_dir") or default)).parts
        if parts and parts[0] == "output":
            parts = parts[1:]
        return self.output_dir.joinpath(*parts, filename)

    @staticmethod
    def _sqlite_store_bytes(path: Path) -> int:
        """Count an SQLite file together with its active journal files.

        Parameters:
            path: Main SQLite database file.

        Returns:
            Bytes used by the database, WAL, and shared-memory files.
        """
        total = 0
        for candidate in (path, Path(f"{path}-wal"), Path(f"{path}-shm")):
            try:
                total += candidate.stat().st_size
            except OSError:
                pass
        return total

    def regex_generator_status(self) -> Dict[str, Any]:
        """Read bounded regex store statistics and recent generated patterns.

        Returns:
            Store size, counts, type totals, and recent records.
        """
        config, _ = self._run_config()
        settings = config.get("regex_generator", {})
        settings = settings if isinstance(settings, dict) else {}
        try:
            limit_mb = max(0, int(settings.get("max_store_size_mb", 2048)))
        except (TypeError, ValueError):
            limit_mb = 2048
        limit_bytes = limit_mb * 1024 * 1024
        path = self._immune_store_path(
            "regex_generator", "generated_regexes.sqlite"
        )
        corpus = path.with_name("benign_corpus.sqlite")
        result = {
            "available": path.is_file(),
            "store_bytes": 0,
            "limit_bytes": limit_bytes,
            "at_capacity": False,
            "corpus_bytes": 0,
            "statuses": [],
            "types": [],
            "recent": [],
        }
        if not path.is_file():
            return result
        result["store_bytes"] = self._sqlite_store_bytes(path)
        reserve = min(8 * 1024 * 1024, limit_bytes // 20)
        result["at_capacity"] = bool(
            limit_bytes and result["store_bytes"] + reserve >= limit_bytes
        )
        if corpus.is_file():
            result["corpus_bytes"] = self._sqlite_store_bytes(corpus)
        with sqlite3.connect(
            f"file:{path}?mode=ro", uri=True, timeout=2
        ) as db:
            db.row_factory = sqlite3.Row
            result["statuses"] = [
                dict(row)
                for row in db.execute(
                    "SELECT status, COUNT(*) AS count FROM generated_regexes GROUP BY status"
                )
            ]
            result["types"] = [
                dict(row)
                for row in db.execute(
                    "SELECT regex_type, COUNT(*) AS count FROM generated_regexes "
                    "WHERE status='accepted' GROUP BY regex_type ORDER BY count DESC LIMIT 20"
                )
            ]
            result["recent"] = [
                dict(row)
                for row in db.execute(
                    "SELECT id,regex_type,regex,status,rejection_reason,backend_alias,"
                    "model,created_at FROM generated_regexes ORDER BY id DESC LIMIT 40"
                )
            ]
        return result

    def _t_cell_rules(self) -> Dict[str, Any]:
        """Read the effective T Cell gates from this run's configuration.

        Returns:
            Thresholds, counts, waits, and score weights by priming signal.
        """
        config, _ = self._run_config()
        settings = config.get("t_cell", {})
        settings = settings if isinstance(settings, dict) else {}
        parameters = config.get("parameters", {})
        parameters = parameters if isinstance(parameters, dict) else {}

        def number(source: dict, key: str, default: float) -> float:
            """Read one finite numeric setting with its fallback.

            Parameters:
                source: Configuration mapping.
                key: Setting name.
                default: Fallback value.

            Returns:
                A finite numeric value.
            """
            try:
                value = float(source.get(key, default))
            except (TypeError, ValueError):
                return default
            return value if math.isfinite(value) else default

        def integer(source: dict, key: str, default: int) -> int:
            """Read one integer setting with its fallback.

            Parameters:
                source: Configuration mapping.
                key: Setting name.
                default: Fallback value.

            Returns:
                An integer value.
            """
            try:
                return int(source.get(key, default))
            except (TypeError, ValueError):
                return default

        base = {
            "co_stimulation": min(
                1.0,
                max(0.0, number(settings, "co_stimulation_threshold", 0.65)),
            ),
            "effector": min(
                1.0, max(0.0, number(settings, "effector_threshold", 0.70))
            ),
            "memory": min(
                1.0, max(0.0, number(settings, "memory_threshold", 0.60))
            ),
            "effector_related": max(
                1, integer(settings, "effector_min_related_count", 4)
            ),
            "memory_related": max(
                1, integer(settings, "memory_min_related_count", 3)
            ),
        }
        raw_width = parameters.get("time_window_width", 3600)
        wait_seconds = (
            9999999999.0
            if isinstance(raw_width, str) and "only_one_tw" in raw_width
            else max(1.0, number(parameters, "time_window_width", 3600))
        )
        raw_profiles = settings.get("priming_profiles", {})
        raw_profiles = raw_profiles if isinstance(raw_profiles, dict) else {}
        profiles = {}
        defaults = {
            "PAMP": (0.0, 0.0, 0.0, 0, 0, 1.0),
            "DAMP": (0.15, 0.10, 0.05, 1, 1, 0.5),
        }
        for signal, offsets in defaults.items():
            profile = raw_profiles.get(signal, {})
            profile = profile if isinstance(profile, dict) else {}
            profiles[signal] = {
                "co_stimulation": min(
                    1.0,
                    max(
                        0.0,
                        base["co_stimulation"]
                        + number(
                            profile,
                            "co_stimulation_threshold_offset",
                            offsets[0],
                        ),
                    ),
                ),
                "effector": min(
                    1.0,
                    max(
                        0.0,
                        base["effector"]
                        + number(
                            profile, "effector_threshold_offset", offsets[1]
                        ),
                    ),
                ),
                "memory": min(
                    1.0,
                    max(
                        0.0,
                        base["memory"]
                        + number(
                            profile, "memory_threshold_offset", offsets[2]
                        ),
                    ),
                ),
                "effector_related": max(
                    1,
                    base["effector_related"]
                    + integer(
                        profile,
                        "effector_min_related_count_offset",
                        offsets[3],
                    ),
                ),
                "memory_related": max(
                    1,
                    base["memory_related"]
                    + integer(
                        profile, "memory_min_related_count_offset", offsets[4]
                    ),
                ),
                "wait_seconds": max(
                    1.0,
                    wait_seconds
                    * max(
                        0.01,
                        number(
                            profile, "state_wait_timeout_factor", offsets[5]
                        ),
                    ),
                ),
            }
        raw_weights = settings.get("co_stimulation_weights", {})
        raw_weights = raw_weights if isinstance(raw_weights, dict) else {}
        weights = {
            key: max(0.0, number(raw_weights, key, default))
            for key, default in (
                ("confidence", 0.35),
                ("related_pamps", 0.25),
                ("danger", 0.40),
            )
        }
        weight_total = sum(weights.values())
        if not weight_total:
            weights = {
                "confidence": 0.35,
                "related_pamps": 0.25,
                "danger": 0.40,
            }
            weight_total = 1.0
        return {
            "profiles": profiles,
            "weights": {
                key: value / weight_total for key, value in weights.items()
            },
            "memory_trend_ratio_max": max(
                0.0, number(settings, "memory_trend_ratio_max", 0.60)
            ),
            "anergy_ttl_seconds": max(
                0, integer(settings, "anergy_ttl_seconds", 21600)
            ),
            "novelty_window_seconds": max(
                1, integer(settings, "novelty_window_seconds", 86400)
            ),
            "related_lookback_seconds": max(
                1, integer(settings, "related_lookback_seconds", 3600)
            ),
            "context_recent_window_seconds": max(
                1, integer(settings, "context_recent_window_seconds", 1800)
            ),
            "effector_cooldown_seconds": max(
                0, integer(settings, "effector_cooldown_seconds", 1800)
            ),
            "related_pamps_saturation": max(
                0.01, number(settings, "related_pamps_saturation", 5.0)
            ),
            "danger_saturation": max(
                0.01, number(settings, "danger_saturation", 2.5)
            ),
            "damp_danger_weight": max(
                0.0, number(settings, "damp_danger_weight", 1.5)
            ),
        }

    def t_cell_status(self) -> Dict[str, Any]:
        """Read bounded T Cell lifecycle state and recent transitions.

        Returns:
            State totals, non-mature cells, transitions, and store size.
        """
        path = self._immune_store_path("t_cell", "t_cell.sqlite")
        if not path.is_file():
            for candidate in (
                self.output_dir / "t_cell" / "data" / "t_cell.sqlite",
                self.output_dir / "t_cell" / "t_cell.sqlite",
            ):
                if candidate.is_file():
                    path = candidate
                    break
        result = {
            "available": path.is_file(),
            "store_bytes": 0,
            "states": [],
            "waiting": [],
            "signals": [],
            "rules": self._t_cell_rules(),
            "cells": [],
            "transitions": [],
        }
        if not path.is_file():
            return result
        result["store_bytes"] = self._sqlite_store_bytes(path)
        with sqlite3.connect(
            f"file:{path}?mode=ro", uri=True, timeout=2
        ) as db:
            db.row_factory = sqlite3.Row
            result["states"] = [
                dict(row)
                for row in db.execute(
                    "SELECT state,state_name,COUNT(*) AS count FROM cells "
                    "GROUP BY state,state_name ORDER BY state"
                )
            ]
            cell_columns = {
                row[1] for row in db.execute("PRAGMA table_info(cells)")
            }
            if "context_json" in cell_columns:
                result["waiting"] = [
                    dict(row)
                    for row in db.execute(
                        "SELECT state,json_extract(context_json,'$.waiting_for') "
                        "AS waiting_for,COUNT(*) AS count FROM cells "
                        "WHERE state IN (1,3) AND json_valid(context_json) "
                        "GROUP BY state,waiting_for"
                    )
                ]
            optional_cell_columns = (
                "matched_regex",
                "matched_value",
                "last_co_stimulation",
                "last_effector_score",
                "last_memory_score",
                "anergic_until",
                "last_evidence_id",
            )
            cell_details = [
                name if name in cell_columns else f"NULL AS {name}"
                for name in optional_cell_columns
            ]
            if "context_json" in cell_columns:
                cell_details.extend(
                    [
                        "CASE WHEN json_valid(context_json) THEN "
                        "json_extract(context_json,'$.waiting_for') END "
                        "AS waiting_for",
                        "CASE WHEN json_valid(context_json) THEN "
                        "json_extract(context_json,'$.wait_deadline') END "
                        "AS wait_deadline",
                    ]
                )
            else:
                cell_details.extend(
                    ["NULL AS waiting_for", "NULL AS wait_deadline"]
                )
            result["cells"] = [
                dict(row)
                for row in db.execute(
                    "SELECT profile_ip,regex_type,antigen_value,state,state_name,"
                    "last_transition_at,updated_at,"
                    + ",".join(cell_details)
                    + " FROM cells WHERE state>0 ORDER BY "
                    "CASE WHEN state IN (1,3,4,5) THEN 0 ELSE 1 END,"
                    "updated_at DESC LIMIT 100"
                )
            ]
            transition_columns = {
                row[1] for row in db.execute("PRAGMA table_info(transitions)")
            }
            transition_details = [
                (
                    "evidence_id"
                    if "evidence_id" in transition_columns
                    else "NULL AS evidence_id"
                ),
                (
                    "matched_regex"
                    if "matched_regex" in transition_columns
                    else "NULL AS matched_regex"
                ),
                (
                    "matched_value"
                    if "matched_value" in transition_columns
                    else "NULL AS matched_value"
                ),
            ]
            if "scores_json" in transition_columns:
                transition_details.extend(
                    "CASE WHEN json_valid(scores_json) THEN "
                    f"json_extract(scores_json,'$.{name}') END AS {name}"
                    for name in (
                        "value",
                        "threshold",
                        "effector_score",
                        "memory_score",
                        "recent_related_count",
                        "priming_signal",
                        "confidence",
                        "related_pamp_count",
                        "profile_danger_score",
                        "effector_threshold",
                        "effector_min_related_count",
                        "memory_threshold",
                        "memory_min_related_count",
                        "novelty_score",
                        "recent_pressure",
                        "previous_pressure",
                        "trend_ratio",
                    )
                )
            else:
                transition_details.extend(
                    f"NULL AS {name}"
                    for name in (
                        "value",
                        "threshold",
                        "effector_score",
                        "memory_score",
                        "recent_related_count",
                        "priming_signal",
                        "confidence",
                        "related_pamp_count",
                        "profile_danger_score",
                        "effector_threshold",
                        "effector_min_related_count",
                        "memory_threshold",
                        "memory_min_related_count",
                        "novelty_score",
                        "recent_pressure",
                        "previous_pressure",
                        "trend_ratio",
                    )
                )
            result["transitions"] = [
                dict(row)
                for row in db.execute(
                    "SELECT id,profile_ip,regex_type,antigen_value,from_state,to_state,"
                    "reason,created_at,"
                    + ",".join(transition_details)
                    + " FROM transitions ORDER BY id DESC LIMIT 100"
                )
            ]
            if db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' "
                "AND name='observations'"
            ).fetchone():
                result["signals"] = [
                    dict(row)
                    for row in db.execute(
                        "SELECT evidence_signal,COUNT(*) AS count "
                        "FROM observations GROUP BY evidence_signal"
                    )
                ]
        return result

    def explanation_status(self) -> Dict[str, Any]:
        """Report configured explanation types and the ready LLM backend.

        Returns:
            Explanation feature flags and backend availability.
        """
        config, _ = self._run_config()
        settings = config.get("alert_summary", {})
        settings = settings if isinstance(settings, dict) else {}
        enabled = settings.get("enabled") is True
        registry = self._loads(
            self.redis.get(Constants.AVAILABLE_LLM_BACKENDS), {}
        )
        backends = (
            registry.get("backends", {}) if isinstance(registry, dict) else {}
        )
        allowed = settings.get("allowed_backends") or []
        preferred = str(settings.get("explanation_backend") or "").strip()
        backend = preferred if preferred in backends else ""
        if not backend:
            backend = next(
                (alias for alias in allowed if alias in backends), ""
            )
        if not backend:
            candidate = (
                registry.get("default_backend", "")
                if isinstance(registry, dict)
                else ""
            )
            backend = candidate if candidate in backends else ""
        return {
            "enabled": enabled,
            "explain_alerts": enabled
            and settings.get("explain_alerts", True) is True,
            "ready": bool(backend),
            "backend": backend,
            "model": (
                backends.get(backend, {}).get("model", "") if backend else ""
            ),
            "prompt_style": settings.get("prompt_style", "standard"),
        }

    def alert_explanation(self, alert_id: str) -> Dict[str, Any]:
        """Read a recent completed automatic alert summary from its run log.

        Parameters:
            alert_id: Alert UUID shown in the web interface.

        Returns:
            Saved text or an unavailable marker.
        """
        if not re.fullmatch(r"[\w-]{1,100}", alert_id):
            raise ValueError("Invalid alert ID")
        index = self.output_dir / "alerts" / "alert_summaries.sqlite"
        if index.is_file():
            try:
                with sqlite3.connect(
                    f"file:{index}?mode=ro", uri=True, timeout=2
                ) as db:
                    row = db.execute(
                        "SELECT text,available FROM summaries WHERE alert_id=?",
                        (alert_id,),
                    ).fetchone()
                if row:
                    return {
                        "available": bool(row[1]),
                        "text": row[0] if row[1] else "",
                        "error": row[0] if not row[1] else "",
                    }
            except sqlite3.Error:
                pass
        path = self.output_dir / "alerts" / "alerts_summary.log"
        if not path.is_file():
            return {"available": False, "text": ""}
        with path.open("rb") as handle:
            handle.seek(max(0, path.stat().st_size - 4 * 1024 * 1024))
            lines = handle.read().decode("utf-8", "replace").splitlines()
        marker = f"Alert {alert_id} on timewindow "
        for index in range(len(lines) - 2, -1, -1):
            if marker not in lines[index]:
                continue
            if lines[index + 1].startswith("LLM summary: "):
                return {"available": True, "text": lines[index + 1][13:]}
            if lines[index + 1].startswith("LLM summary unavailable: "):
                return {
                    "available": False,
                    "text": "",
                    "error": lines[index + 1][25:],
                }
        return {"available": False, "text": "", "error": ""}

    def explanation_result(self, digest: str) -> Dict[str, Any]:
        """Read a saved on-demand explanation result.

        Parameters:
            digest: SHA-256 cache identifier returned to the browser.

        Returns:
            Ready, pending, or expired status.
        """
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("Invalid explanation ID")
        result = self.redis.get(f"web:explain:result:{digest}")
        if result:
            payload = self._loads(result, {})
            return {
                "status": "ready" if payload.get("success") else "error",
                "text": payload.get("text", ""),
                "error": payload.get("error", ""),
                "backend": payload.get("backend", ""),
            }
        config, snapshot = self._run_config()
        if snapshot is not None:
            settings = config.get("parameters", {})
            settings = settings if isinstance(settings, dict) else {}
            permanent_dir = settings.get("permanent_dir") or "permanent"
            try:
                saved = LLMResponsesDB.read_web_explanation(
                    LLMResponsesDB.get_db_path(str(permanent_dir)), digest
                )
            except (OSError, sqlite3.Error, ValueError):
                saved = None
            if saved:
                return {
                    "status": "ready",
                    "text": saved.get("text", ""),
                    "error": "",
                    "backend": saved.get("backend", ""),
                }
        if self.redis.exists(f"web:explain:pending:{digest}"):
            return {"status": "pending"}
        return {"status": "expired"}

    def _save_direct_explanation(self, digest: str, text: str) -> None:
        """
        Saves an explanation that was written without the model, so it's
        still there after redis forgets it.

        Parameters:
            digest: the ID the page got for this explanation.
            text: the explanation.
        """
        config, snapshot = self._run_config()
        if snapshot is None:
            return

        settings = config.get("parameters", {})
        settings = settings if isinstance(settings, dict) else {}
        permanent_dir = settings.get("permanent_dir") or "permanent"
        main_pid = str(self.redis.hget("PIDs", "main"))
        response = {
            "text": text,
            "provider": "observed facts",
            "model": "observed-facts-v2",
            "backend": "observed facts",
        }
        try:
            responses_db = LLMResponsesDB(
                Output(create_logfiles=False),
                LLMResponsesDB.get_db_path(str(permanent_dir)),
                int(main_pid) if main_pid.isdecimal() else os.getpid(),
            )
            try:
                responses_db.save_response(digest, response, digest)
            finally:
                responses_db.conn.close()
        except (OSError, sqlite3.Error):
            # the explanation is still shown, it just won't be saved
            pass

    def request_explanation(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Queue a bounded evidence explanation through the shared LLM service.

        Parameters:
            payload: Evidence ID or selected evidence-group filter query.

        Returns:
            Cache identifier and current request status.
        """
        kind = payload.get("kind")
        if kind not in {"evidence", "group"}:
            raise ValueError("Expected evidence or group")
        status = self.explanation_status()
        if not status["enabled"]:
            raise ValueError("Alert summaries are disabled")
        if not status["ready"]:
            raise ValueError("The shared LLM backend is not ready")
        if kind == "evidence":
            evidence_id = str(payload.get("id") or "")
            if not evidence_id or len(evidence_id) > 200:
                raise ValueError("Invalid evidence ID")
            with self._connect_sqlite() as db:
                row = db.execute(
                    "SELECT data FROM evidence WHERE evidence_id=?",
                    (evidence_id,),
                ).fetchone()
            if row is None:
                raise ValueError("Evidence record was not found in this run")
            raw = self._loads(row["data"], {})
            if not isinstance(raw, dict):
                raise ValueError("Evidence record is malformed")
            records = [raw]
            matching_total = 1
        else:
            raw_query = payload.get("query")
            if not isinstance(raw_query, dict) or len(raw_query) > 24:
                raise ValueError("Invalid group query")
            allowed = {
                "profile",
                "device_id",
                "device",
                "type",
                "range",
                "from",
                "to",
                "network",
                "network_id",
                "interface",
                "threat",
                "review",
                "association",
                "search",
                "origin",
                "record_threat",
                "record_search",
                "record_type",
                "hide_excluded",
                "scored_only",
            }
            query = {
                key: [str(value)[:200]]
                for key, value in raw_query.items()
                if key in allowed and isinstance(value, (str, int, float))
            }
            if (
                not query.get("profile")
                and not query.get("device_id")
                and not query.get("type")
            ):
                raise ValueError("Select an evidence group first")
            query.update({"limit": ["20"], "include_full_total": ["0"]})
            page = self.evidence(query)
            records = [
                item
                for item in page.get("items", [])
                if isinstance(item, dict)
            ]
            matching_total = int(page.get("total", len(records)))
            if matching_total > len(records):
                if matching_total <= MAX_PAGE_SIZE:
                    complete_query = {**query, "limit": [str(matching_total)]}
                    complete_page = self.evidence(complete_query)
                    records = [
                        item
                        for item in complete_page.get("items", [])
                        if isinstance(item, dict)
                    ]
                else:
                    oldest_query = {**query, "order": ["asc"]}
                    oldest_page = self.evidence(oldest_query)
                    for item in oldest_page.get("items", []):
                        if isinstance(item, dict) and item not in records:
                            records.append(item)
        if not records:
            raise ValueError("No evidence records are available to explain")
        if kind == "group":
            direct = (
                explain_localnet_group(matching_total, records)
                or explain_https_anomaly_group(matching_total, records)
                or explain_unknown_port_group(matching_total, records)
            )
        else:
            direct = explain_unknown_port_evidence(records[0])
        prompt = build_explanation_prompt(kind, matching_total, records)
        digest_material = json.dumps(
            {
                "prompt": prompt,
                "direct": direct,
                "backend": status["backend"],
                "model": status.get("model", ""),
            },
            sort_keys=True,
            ensure_ascii=False,
        )
        digest = hashlib.sha256(digest_material.encode("utf-8")).hexdigest()
        current = self.explanation_result(digest)
        if current["status"] in {"ready", "pending"}:
            return {"id": digest, **current}
        if payload.get("cache_only") is True:
            return {"id": digest, **current}
        if direct:
            result = {
                "success": True,
                "text": direct,
                "error": "",
                "backend": "observed facts",
            }
            try:
                self.redis.setex(
                    f"web:explain:result:{digest}",
                    7 * 86400,
                    json.dumps(result),
                )
            except redis.RedisError:
                pass
            self._save_direct_explanation(digest, direct)
            return {"id": digest, "status": "ready", **result}
        if not self.redis.set(
            f"web:explain:pending:{digest}", "1", nx=True, ex=600
        ):
            return {"id": digest, "status": "pending"}
        request = {
            "request_id": str(uuid.uuid4()),
            "requester": "web_explain",
            "backend": status["backend"],
            "cache": True,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0,
            "max_tokens": 300,
            "metadata": {
                "cache_key": digest,
                "allowed_evidence_types": sorted(
                    {str(item.get("evidence_type") or "") for item in records}
                ),
            },
        }
        message = json.dumps(
            {**request, "version": utils.get_current_version()}
        )
        if not self.redis.publish("llm_request", message):
            self.redis.delete(f"web:explain:pending:{digest}")
            raise ValueError("The shared LLM service is not listening")
        return {"id": digest, "status": "pending"}

    @staticmethod
    def _setting_label(name: str) -> str:
        """
        Convert one YAML key into a readable setting name.

        Parameters:
            name: Raw YAML mapping key.

        Returns:
            Human-readable label.
        """
        return str(name).replace("_", " ").strip().capitalize()

    @staticmethod
    def _is_sensitive_config_path(path: str) -> bool:
        """
        Returns True if the given setting holds a secret (a password, an
        api key, a token...) that the browser must never see.

        "token" is only matched as the last word of the setting name, so
        that limits like max_tokens are still shown.

        Parameters:
            path: the yaml key path joined with dots, for example
                "exporting_alerts.slack_bot_token".

        Returns:
            True if the value of this setting must be hidden.
        """
        lowercase_path = path.lower()
        setting_name = lowercase_path.rsplit(".", 1)[-1]
        if any(term in lowercase_path for term in SENSITIVE_CONFIG_TERMS):
            return True
        return setting_name == "token" or setting_name.endswith("_token")

    @classmethod
    def _setting_explanation(cls, section: str, path: str) -> str:
        """
        Explain the operational role of one configuration setting.

        Parameters:
            section: Top-level configuration section.
            path: Dot-separated setting path below that section.

        Returns:
            Concise plain-language explanation.
        """
        name = path.rsplit(".", 1)[-1]
        label = cls._setting_label(name).lower()
        explicit = {
            "local_p2p.report_agreement.enabled": (
                "Learn a small trust increase when our own detection and "
                "reports from distinct peers match. Disabling removes this "
                "contribution without deleting its once-per-peer-and-target "
                "ledger."
            ),
            "parameters.time_window_width": (
                "How long evidence is accumulated together before Slips starts "
                "a new analysis time window, in seconds. For PCAP/log "
                "analysis, alert threshold = evidence_detection_threshold × "
                "this value / 60."
            ),
            "parameters.analysis_direction": (
                "Whether Slips analyses only outbound activity or traffic in "
                "both directions."
            ),
            "detection.evidence_detection_threshold": (
                "PCAP/log alert threshold per minute: alert when the sum of "
                "threat value × confidence reaches this value × "
                "time_window_width / 60. Lower means more sensitive. "
                "Not used as the live-capture threshold."
            ),
            "detection.risk_accumulated_threat_level": (
                "Live alert threshold: alert when the host's accumulated "
                "threat value × confidence, multiplied by the active risk "
                "weight, reaches this value. Lower means more sensitive."
            ),
            "detection.popup_alerts": (
                "Show a desktop notification when Slips raises an alert. "
                "Does not change detection scores or alert thresholds."
            ),
            "detection.low_risk_weight": (
                "Starting risk multiplier for the live host score: "
                "RATL = ATL × active risk weight. Applies to all eligible "
                "evidence, regardless of its threat level. Larger means "
                "more sensitive."
            ),
            "detection.medium_risk_weight": (
                "Risk multiplier used after alerts raise the shared risk "
                "level to medium. Multiplies the whole host total (ATL), "
                "not just medium-threat evidence. Larger means more sensitive."
            ),
            "detection.high_risk_weight": (
                "Risk multiplier used after further alerts raise the shared "
                "risk level to high. Multiplies the whole host total (ATL), "
                "not just high-threat evidence. Larger means more sensitive."
            ),
            "whitelists.local_whitelist_path": (
                "Whitelist file captured with this run and parsed into the "
                "active local rules."
            ),
            "whitelists.enable_local_whitelist": (
                "Controls whether locally configured IP, domain, organization, "
                "and MAC rules are applied."
            ),
            "whitelists.enable_online_whitelist": (
                "Controls whether the downloaded benign-domain list is used "
                "when evaluating domains."
            ),
            "web_interface.enabled": (
                "Controls whether this run starts its web interface."
            ),
            "web_interface.bind": (
                "Chooses localhost-only access or the monitored interface address."
            ),
            "web_interface.port": (
                "TCP port used by the web server. --web-port overrides the "
                "configuration for one run."
            ),
        }
        full_path = f"{section}.{path}"
        if section == Modules.ARP.value and path in ARP_SCAN_EXPLANATIONS:
            return ARP_SCAN_EXPLANATIONS[path]
        if full_path in explicit:
            return explicit[full_path]
        lowered = name.lower()
        if lowered.startswith(("enable_", "use_")):
            feature = label.removeprefix("enable ").removeprefix("use ")
            return f"Turns {feature} on or off."
        if "threshold" in lowered:
            return f"Decision boundary Slips uses for {label}."
        if any(
            term in lowered
            for term in ("timeout", "period", "interval", "width")
        ):
            return f"Time interval controlling {label}."
        if any(
            term in lowered for term in ("path", "file", "directory", "dir")
        ):
            return f"File or directory Slips uses for {label}."
        if lowered.endswith("port"):
            return f"Network port used for {label}."
        component = cls._setting_label(section).lower()
        return f"Value used by the {component} component for {label}."

    @classmethod
    def _flatten_settings(
        cls,
        section: str,
        value: Any,
        prefix: str = "",
        default_value: Any = MISSING_CONFIG_DEFAULT,
    ) -> List[Dict[str, Any]]:
        """
        Flatten a configuration section into displayable leaf settings.

        Parameters:
            section: Top-level configuration section.
            value: Current mapping or leaf value.
            prefix: Dot-separated path accumulated during recursion.
            default_value: what config/slips.yaml has for the same setting,
                or MISSING_CONFIG_DEFAULT when it does not have it.

        Returns:
            Ordered setting records for the web interface.
        """
        if isinstance(value, dict):
            settings: List[Dict[str, Any]] = []
            for key, nested in value.items():
                path = f"{prefix}.{key}" if prefix else str(key)
                default_of_nested = MISSING_CONFIG_DEFAULT
                if isinstance(default_value, dict):
                    default_of_nested = default_value.get(
                        key, MISSING_CONFIG_DEFAULT
                    )
                settings.extend(
                    cls._flatten_settings(
                        section, nested, path, default_of_nested
                    )
                )
            return settings
        sensitive = cls._is_sensitive_config_path(prefix)
        has_default = default_value is not MISSING_CONFIG_DEFAULT
        # risk_accumulated_threat_level is the alert threshold of a live
        # run, so the page shows it with that name
        setting_label = cls._setting_label(prefix.rsplit(".", 1)[-1])
        full_setting_path = f"{section}.{prefix}"
        if full_setting_path == "detection.risk_accumulated_threat_level":
            setting_label = "Alert threshold"
        # secrets are hidden in the default too
        shown_default = None
        if has_default:
            shown_default = cls._hide_config_secrets(
                default_value, full_setting_path
            )
        return [
            {
                "key": prefix,
                "label": setting_label,
                "value": (
                    "Configured — hidden" if sensitive and value else value
                ),
                "value_type": type(value).__name__,
                "sensitive": sensitive and bool(value),
                "changed": has_default and value != default_value,
                "has_default": has_default,
                "default": shown_default,
                "explanation": cls._setting_explanation(section, prefix),
            }
        ]

    def configuration(self) -> Dict[str, Any]:
        """
        Return the run's captured configuration as explained settings.

        Returns:
            Sectioned configuration snapshot without exposing secret values.
        """
        config, path = self._run_config()
        default_config = self._read_default_config()
        sections = []
        total = 0
        # how many settings differ from config/slips.yaml, and how many
        # have a hidden secret, in all sections together
        changed_total = 0
        secret_total = 0
        for name, value in config.items():
            settings = self._flatten_settings(
                str(name),
                value,
                default_value=default_config.get(name, MISSING_CONFIG_DEFAULT),
            )
            total += len(settings)
            changed_count = sum(
                bool(setting["changed"]) for setting in settings
            )
            secret_count = sum(
                bool(setting["sensitive"]) for setting in settings
            )
            changed_total += changed_count
            secret_total += secret_count
            sections.append(
                {
                    "key": str(name),
                    "title": self._setting_label(str(name)),
                    "description": CONFIG_SECTION_DESCRIPTIONS.get(
                        str(name),
                        f"Settings used by the {self._setting_label(str(name)).lower()} component.",
                    ),
                    "settings": settings,
                    "changed_count": changed_count,
                    "secret_count": secret_count,
                }
            )
        return {
            "source": path.name if path else None,
            "captured": path is not None,
            "total": total,
            "changed_total": changed_total,
            "secret_total": secret_total,
            "sections": sections,
            "redacted_yaml": yaml.safe_dump(
                self._hide_config_secrets(config),
                sort_keys=False,
                allow_unicode=True,
            ),
        }

    @staticmethod
    def _read_default_config() -> Dict[str, Any]:
        """
        Reads config/slips.yaml, the config that ships with slips. The
        configuration page compares the run's settings with it to show
        which ones the user changed.

        Returns:
            dict of the default config, or {} if the file is missing or
            is not valid yaml.
        """
        try:
            with Path("config/slips.yaml").open(encoding="utf-8") as handle:
                default_config = yaml.safe_load(handle) or {}
        except (OSError, yaml.YAMLError):
            return {}
        if not isinstance(default_config, dict):
            return {}
        return default_config

    @classmethod
    def _hide_config_secrets(cls, value: Any, path: str = "") -> Any:
        """
        Returns a copy of the given part of the run's config with every
        secret replaced by "Configured — hidden", so it is safe to send
        to the browser.

        Parameters:
            value: the parsed yaml under path. a dict, a list or a single
                setting value.
            path: the yaml keys above value joined with dots. empty for
                the whole config.

        Returns:
            the same structure as value with the secrets hidden. empty
            secrets stay as they are.
        """
        if cls._is_sensitive_config_path(path):
            return "Configured — hidden" if value else value
        if isinstance(value, dict):
            redacted_settings = {}
            for key, nested in value.items():
                nested_path = f"{path}.{key}" if path else str(key)
                redacted_settings[key] = cls._hide_config_secrets(
                    nested, nested_path
                )
            return redacted_settings
        if isinstance(value, list):
            return [
                cls._hide_config_secrets(list_entry, path)
                for list_entry in value
            ]
        return value

    @staticmethod
    def _whitelist_effect(
        direction: str, ignored: str, rule_type: str = "ip", dst_port: str = ""
    ) -> str:
        """
        Describe one parsed whitelist rule's suppression semantics.

        Parameters:
            direction: Source, destination, or both sides of activity.
            ignored: Alerts, flows, or both record classes.
            rule_type: type of the rule: ip, domain, organization, mac
                or uri.
            dst_port: set when a source ip rule only applies to flows
                going to this destination port. empty otherwise.

        Returns:
            Human-readable rule effect.
        """
        side = {
            "src": "source side",
            "dst": "destination side",
            "both": "source or destination side",
        }.get(direction, direction)
        target = {
            "alerts": "evidence and alerts",
            "flows": "flows",
            "both": "flows, evidence, and alerts",
        }.get(ignored, ignored)
        if rule_type == "uri":
            return "Suppresses matching request flows and their detections."
        if ignored == "blocking":
            return (
                "Prevents firewall blocking and ARP poisoning of this IP; "
                "keeps flows, evidence and alerts."
            )
        if dst_port:
            return (
                f"Suppresses {target} from this source IP only when the "
                f"destination port is {dst_port}."
            )
        return f"Suppresses {target} when this value appears on the {side}."

    @staticmethod
    def _index_web_whitelist_lines(
        web_rule_lines: List[str],
    ) -> Dict[tuple[str, str, str], str]:
        """
        Parses the whitelist lines that were added from the web interface,
        so a rule can be looked up without scanning the lines again.

        Parameters:
            web_rule_lines: lines like "ip,1.2.3.4,both,alerts" with an
                optional 5th evidence type column. lines with fewer than
                4 columns or an unknown rule type are skipped.

        Returns:
            dict of (rule type, value, evidence type) to the line as it is
            written in the file. the evidence type is "" when the line has
            no 5th column.
        """
        lines_by_rule: Dict[tuple[str, str, str], str] = {}
        for line in web_rule_lines:
            columns = line.split(",")
            if len(columns) < 4 or columns[0] not in WHITELIST_RULE_TYPES:
                continue
            evidence_type = columns[4] if len(columns) > 4 else ""
            lines_by_rule[(columns[0], columns[1], evidence_type)] = line
        return lines_by_rule

    def _mark_rules_added_from_web(self, rules: List[Dict[str, Any]]) -> None:
        """
        Sets "managed" on each of the given whitelist rules. It is True
        when the rule was added from the web interface, because only
        those rules can be removed from the web interface. They also get
        the source "Added from web".

        The rules added from the web are the lines between WEB_RULES_START
        and WEB_RULES_END in the local whitelist file, plus the lines of
        the old <whitelist>.web.conf file when it still exists.

        Parameters:
            rules: rule dicts built by _runtime_whitelist_rules(). they
                are changed in place.
        """
        config, _ = self._run_config()
        whitelist_settings = config.get("whitelists", {})
        if not isinstance(whitelist_settings, dict):
            whitelist_settings = {}
        whitelist_path = Path(
            str(
                whitelist_settings.get(
                    "local_whitelist_path", "config/whitelist.conf"
                )
            )
        )
        try:
            whitelist_text = whitelist_path.read_text(encoding="utf-8")
            web_rule_lines: List[str] = []
            if WEB_RULES_START in whitelist_text:
                web_rule_lines = (
                    whitelist_text.split(WEB_RULES_START, 1)[1]
                    .split(WEB_RULES_END, 1)[0]
                    .splitlines()
                )
            old_web_rules_path = WhitelistParser.get_web_whitelist_path(
                str(whitelist_path)
            )
            if old_web_rules_path.exists():
                web_rule_lines.extend(
                    old_web_rules_path.read_text(encoding="utf-8").splitlines()
                )
            rules_added_from_web = set(
                self._index_web_whitelist_lines(web_rule_lines)
            )
        except OSError:
            rules_added_from_web = set()
        for rule in rules:
            rule_key = (
                rule["rule_type"],
                rule["value"],
                rule["evidence_type"],
            )
            rule["managed"] = rule_key in rules_added_from_web
            if rule["managed"]:
                rule["source"] = "Added from web"

    def _runtime_whitelist_rules(self) -> List[Dict[str, Any]]:
        """
        Read the local whitelist rules parsed into this run's Redis database.

        Returns:
            Active parsed rule records, falling back to the captured file.
        """
        rules: List[Dict[str, Any]] = []
        try:
            for rule_type, redis_type in WHITELIST_RULE_TYPES.items():
                label = WHITELIST_TYPES[redis_type]
                values = self.redis.hgetall(f"whitelist_{redis_type}")
                for value, serialized in values.items():
                    details = self._loads(serialized, {})
                    if not isinstance(details, dict):
                        details = {}
                    direction = str(details.get("from", "both"))
                    ignored = str(details.get("what_to_ignore", "alerts"))
                    evidence_type = str(details.get("evidence_type") or "")
                    dst_port = str(details.get("dst_port") or "")
                    # a rule limited to one evidence type is stored as
                    # "<value>|<EvidenceType>". a uri can have a "|" of
                    # its own, so it is shown as it is.
                    visible_value = str(value)
                    if label != "Request URI":
                        visible_value = visible_value.split("|", 1)[0]
                    rules.append(
                        {
                            "type": label,
                            "rule_type": rule_type,
                            "value": visible_value,
                            "direction": direction,
                            "ignore": ignored,
                            "evidence_type": evidence_type,
                            "dst_port": dst_port,
                            "effect": self._whitelist_effect(
                                direction,
                                ignored,
                                rule_type,
                                dst_port,
                            ),
                            "source": "Parsed runtime rule",
                        }
                    )
        except (redis.RedisError, TypeError):
            rules = []
        if rules:
            self._mark_rules_added_from_web(rules)
            return sorted(
                rules, key=lambda item: (item["type"], item["value"])
            )
        if not hasattr(self, "output_dir"):
            return []
        path = self._metadata_snapshot(".conf")
        if path is None:
            return []
        try:
            for raw in path.read_text(encoding="utf-8").splitlines():
                line = raw.strip()
                if not line or line.startswith(("#", ";", '"IoCType"')):
                    continue
                parts = [part.strip() for part in line.split(",")]
                if len(parts) < 4:
                    continue
                type_name, value, direction, ignored = parts[:4]
                evidence_type = parts[4] if len(parts) > 4 else ""
                # only ip rules can have a destination port
                # (e.g. 192.168.1.5->*:902). skip the ones we can't parse.
                dst_port = ""
                try:
                    if type_name.lower() == "ip":
                        _, dst_port = (
                            WhitelistParser.split_ip_destination_port(value)
                        )
                except ValueError:
                    continue
                label = {
                    "ip": "IP address",
                    "domain": "Domain",
                    "organization": "Organization",
                    "mac": "MAC address",
                    "uri": "Request URI",
                }.get(type_name.lower(), self._setting_label(type_name))
                rules.append(
                    {
                        "type": label,
                        "rule_type": type_name.lower(),
                        "value": value,
                        "direction": direction,
                        "ignore": ignored,
                        "evidence_type": evidence_type,
                        "dst_port": dst_port,
                        "effect": self._whitelist_effect(
                            direction, ignored, type_name.lower(), dst_port
                        ),
                        "source": "Captured local file",
                    }
                )
        except OSError:
            return []
        return rules

    def whitelists(self) -> Dict[str, Any]:
        """
        Return whitelist sources and the exact local rules used by this run.

        Returns:
            Whitelist status, counts, sources, and parsed local rules.
        """
        config, _ = self._run_config()
        settings = config.get("whitelists", {})
        if not isinstance(settings, dict):
            settings = {}
        rules = self._runtime_whitelist_rules()
        counts = dict(Counter(str(rule["type"]) for rule in rules))
        try:
            tranco_count = int(self.cache.zcard("tranco_whitelisted_domains"))
        except (redis.RedisError, TypeError, ValueError):
            tranco_count = 0
        path = self._metadata_snapshot(".conf")
        return {
            "local_enabled": bool(
                settings.get("enable_local_whitelist", True)
            ),
            "online_enabled": bool(
                settings.get("enable_online_whitelist", True)
            ),
            "local_source": (
                path.name if path else settings.get("local_whitelist_path")
            ),
            "online_source": settings.get("online_whitelist"),
            "online_update_period": settings.get(
                "online_whitelist_update_period"
            ),
            "online_domain_limit": settings.get("tranco_top_benign_limit"),
            "online_domains_loaded": tranco_count,
            "counts": counts,
            "total": len(rules),
            "rules": rules,
            "evidence_types": [item.name for item in EvidenceType],
            "supports_dst_port_rules": True,
            "rule_types": list(WHITELIST_RULE_TYPES),
            "organizations": list(utils.supported_orgs),
        }

    @staticmethod
    def _normalize_whitelist_ip(value: Any) -> str:
        """
        Checks the value of an ip whitelist rule sent by the browser and
        returns it written the way the slips whitelist parser expects it.
        Raises a ValueError with a message for the user if it is invalid.

        The accepted forms are:
            1.2.3.4 or 2001:db8::1   one ip
            1.2.3.4:443              an ipv4 and one of its ports
            [2001:db8::1]:443        an ipv6 and one of its ports
            *:443                    a port of any ip
            1.2.3.4->*:443           this source ip to a destination port

        Parameters:
            value: what the user typed. it is not trusted and can be of
                any type. at most 128 characters.

        Returns:
            the rule value, e.g. "1.2.3.4:443".
        """
        if not isinstance(value, str) or not value or len(value) > 128:
            raise ValueError("Enter an IP address, IP:port, or *:port")
        typed_value = value.strip()
        # "%" is the interface zone of an ipv6 (fe80::1%eth0), a rule
        # can't have one
        if not typed_value or "%" in typed_value:
            raise ValueError("Invalid IP address or port")
        if "->" in typed_value:
            source_ip, dst_port = WhitelistParser.split_ip_destination_port(
                typed_value
            )
            return WhitelistParser.format_ip_destination_port(
                source_ip, dst_port
            )
        if typed_value.startswith("["):
            address, separator, port = typed_value[1:].partition("]:")
            if not separator:
                raise ValueError("Use [IPv6]:port for an IPv6 port rule")
            try:
                ipv6_address = str(ipaddress.IPv6Address(address))
            except ValueError as error:
                raise ValueError("Invalid IPv6 address") from error
            ip_part = f"[{ipv6_address}]"
        elif typed_value.startswith("*:"):
            ip_part, port = "*", typed_value[2:]
        elif typed_value.count(":") == 1:
            address, port = typed_value.rsplit(":", 1)
            try:
                ip_part = str(ipaddress.IPv4Address(address))
            except ValueError as error:
                raise ValueError("Invalid IPv4 address") from error
        else:
            # no port, the value is one ipv4 or ipv6
            try:
                return str(ipaddress.ip_address(typed_value))
            except ValueError as error:
                raise ValueError("Invalid IP address") from error
        if not port.isdecimal() or not 1 <= int(port) <= 65535:
            raise ValueError("Port must be between 1 and 65535")
        return f"{ip_part}:{int(port)}"

    @staticmethod
    def _is_valid_whitelist_uri(uri: Any) -> bool:
        """
        Returns True if the given request uri can be saved as a whitelist
        rule.

        The whitelist file has one rule per line with the columns
        separated by commas, so a uri with a comma or a line break would
        break the file.

        Parameters:
            uri: what the user typed. it is not trusted and can be of any
                type.

        Returns:
            True if uri is a string of at most 256 characters that starts
            with "/" and has no comma or line break.
        """
        if not isinstance(uri, str):
            return False
        if not uri.startswith("/") or len(uri) > 256:
            return False
        return not any(character in uri for character in ("\r", "\n", ","))

    @classmethod
    def _normalize_whitelist_uri(cls, value: Any) -> str:
        """
        Checks the request uri of a uri whitelist rule sent by the
        browser. The uri is matched as it is, so it is not changed.
        Raises a ValueError with a message for the user if it is invalid.

        Parameters:
            value: what the user typed, e.g. "/health". it is not trusted
                and can be of any type.

        Returns:
            the same uri.
        """
        if not cls._is_valid_whitelist_uri(value):
            raise ValueError(
                "Enter a request URI beginning with / (up to 256 characters)"
            )
        return value

    @staticmethod
    def _normalize_whitelist_domain_org_or_mac(
        value: Any, rule_type: str
    ) -> str:
        """
        Checks the value of a domain, organization or mac whitelist rule
        sent by the browser and returns it written the way the slips
        whitelist parser expects it.
        Raises a ValueError with a message for the user if it is invalid.

        Parameters:
            value: what the user typed. it is not trusted and can be of
                any type.
            rule_type: "domain", "organization" or "mac".

        Returns:
            the rule value in lower case. a mac uses ":" between its
            bytes.
        """
        if not isinstance(value, str):
            raise ValueError("Enter a whitelist value")
        if rule_type == "domain":
            return WhitelistParser.normalize_whitelist_domain(value)
        lowercase_value = value.strip().lower()
        if rule_type == "organization":
            if lowercase_value not in utils.supported_orgs:
                raise ValueError(
                    "Choose a supported organization: "
                    + ", ".join(utils.supported_orgs)
                )
            return lowercase_value
        if rule_type == "mac" and validators.mac_address(lowercase_value):
            return lowercase_value.replace("-", ":")
        raise ValueError("Enter a MAC address such as aa:bb:cc:dd:ee:ff")

    @staticmethod
    def _is_allowed_choice(choice: Any, allowed_choices: Any) -> bool:
        """
        Returns True if a value sent by the browser is one of the strings
        we accept for that field.

        Parameters:
            choice: the value the browser sent. it is not trusted and can
                be of any type.
            allowed_choices: set or dict of the accepted strings.

        Returns:
            True if choice is a string and is in allowed_choices.
        """
        return isinstance(choice, str) and choice in allowed_choices

    @staticmethod
    def _normalize_whitelist_evidence_type(evidence_type: Any) -> str:
        """
        Checks the evidence type the browser sent with a whitelist rule.
        Raises a ValueError with a message for the user if slips has no
        evidence type with that name.

        Parameters:
            evidence_type: name of an EvidenceType in any letter case, or
                None or "" when the rule ignores all evidence types.

        Returns:
            the name in upper case, or "" when none was given.
        """
        if evidence_type in (None, ""):
            return ""
        is_known_evidence_type = (
            isinstance(evidence_type, str)
            and evidence_type.upper() in EvidenceType.__members__
        )
        if not is_known_evidence_type:
            raise ValueError("Choose a valid evidence type")
        return evidence_type.upper()

    def _check_whitelist_rule_options(
        self,
        action: Any,
        direction: Any,
        ignored: Any,
        evidence_type: Any,
        rule_type: Any,
        dst_port: Any,
    ) -> str:
        """
        Checks every field of a whitelist rule sent by the browser except
        its value, and that the fields make sense together. For example a
        rule for one evidence type can only ignore alerts.
        Raises a ValueError with a message for the user on the first
        problem found.

        Parameters:
            action: "add" or "remove".
            direction: "src", "dst" or "both".
            ignored: "alerts", "flows", "both" or "blocking".
            evidence_type: name of an EvidenceType, None or "".
            rule_type: "ip", "domain", "organization", "mac" or "uri".
            dst_port: destination port of the rule, None or "".

        Returns:
            the evidence type name in upper case, or "" when none was
            given.
        """
        if not self._is_allowed_choice(action, {"add", "remove"}):
            raise ValueError("Invalid whitelist action")
        if not self._is_allowed_choice(direction, {"src", "dst", "both"}):
            raise ValueError("Choose source, destination, or both")
        ignore_choices = {"alerts", "flows", "both", "blocking"}
        if not self._is_allowed_choice(ignored, ignore_choices):
            raise ValueError("Choose what the rule suppresses")
        evidence_type = self._normalize_whitelist_evidence_type(evidence_type)
        if evidence_type and ignored != "alerts":
            raise ValueError("Evidence type rules must suppress alerts only")
        if not self._is_allowed_choice(rule_type, WHITELIST_RULE_TYPES):
            raise ValueError("Choose a supported whitelist rule type")
        if evidence_type and rule_type not in {"ip", "domain"}:
            raise ValueError(
                "Evidence type conditions require an IP or domain rule"
            )
        if dst_port not in (None, "") and rule_type != "ip":
            raise ValueError("Destination-port conditions require an IP rule")
        if rule_type == "uri":
            ignores_flows_on_both_sides = (
                direction == "both" and ignored == "flows"
            )
            if not ignores_flows_on_both_sides or evidence_type:
                raise ValueError(
                    "Request URI rules must suppress flows on both sides"
                )
        return evidence_type

    def _build_whitelist_rule_value(
        self, value: Any, rule_type: str, dst_port: Any
    ) -> tuple[str, str]:
        """
        Checks the value of a whitelist rule sent by the browser and
        builds the value that is written to the whitelist file.
        Raises a ValueError with a message for the user if the value or
        the port is invalid.

        The destination port of an ip rule can come inside the value
        ("1.2.3.4->*:443") or in dst_port. When both are given they have
        to be the same port.

        Parameters:
            value: what the user typed. it is not trusted.
            rule_type: "ip", "domain", "organization", "mac" or "uri".
            dst_port: destination port from 1 to 65535 as int or str, or
                None or "" when the browser sent none.

        Returns:
            tuple of the rule value as it is written to the whitelist
            file, and the destination port of the rule as a str ("" when
            the rule has none).
        """
        if rule_type == "uri":
            rule_value = self._normalize_whitelist_uri(value)
        elif rule_type == "ip":
            rule_value = self._normalize_whitelist_ip(value)
        else:
            rule_value = self._normalize_whitelist_domain_org_or_mac(
                value, rule_type
            )
        source_ip, port_in_value = rule_value, ""
        if rule_type == "ip":
            source_ip, port_in_value = (
                WhitelistParser.split_ip_destination_port(rule_value)
            )
        if dst_port in (None, ""):
            return rule_value, port_in_value
        # bool is an int in python, so True would pass as port 1
        if isinstance(dst_port, bool) or not isinstance(dst_port, (str, int)):
            raise ValueError(
                "Destination port must be a whole number from 1 to 65535"
            )
        rule_value = WhitelistParser.format_ip_destination_port(
            source_ip, dst_port
        )
        _, requested_port = WhitelistParser.split_ip_destination_port(
            rule_value
        )
        if port_in_value and port_in_value != requested_port:
            raise ValueError("Destination port conflicts with the rule value")
        return rule_value, requested_port

    @staticmethod
    def _check_port_and_blocking_rule(rule: Dict[str, Any]) -> None:
        """
        Checks the two kinds of whitelist rules that only work for some
        combinations of fields:
        - a rule with a destination port has to be a source ip rule that
          ignores alerts.
        - a rule that stops slips from blocking has to be one ip, on both
          sides, for all evidence types.
        Raises a ValueError with a message for the user otherwise.

        Parameters:
            rule: the rule dict built by add_or_remove_whitelist_rule().
        """
        if rule.get("dst_port"):
            is_source_ip_alert_rule = (
                rule["rule_type"] == "ip"
                and rule["direction"] == "src"
                and rule["ignore"] == "alerts"
            )
            if not is_source_ip_alert_rule:
                raise ValueError(
                    "Destination-port conditions require a source IP "
                    "and alert suppression"
                )
        if rule["ignore"] != "blocking":
            return
        try:
            ipaddress.ip_address(rule["value"])
        except ValueError:
            raise ValueError("Blocking rules require an individual IP")
        is_ip_on_both_sides = (
            rule["rule_type"] == "ip" and rule["direction"] == "both"
        )
        if not is_ip_on_both_sides or rule["evidence_type"]:
            raise ValueError("Blocking rules require an IP on both sides")

    def _build_whitelist_rule(
        self,
        action: Any,
        value: Any,
        direction: Any,
        ignored: Any,
        evidence_type: Any,
        rule_type: Any,
        dst_port: Any,
    ) -> Dict[str, Any]:
        """
        Checks everything the browser sent for a whitelist rule and
        builds the rule from it.
        Raises a ValueError with a message for the user if the rule is
        invalid.

        Parameters:
            action: "add" or "remove".
            value: the ip, domain, organization, mac or request uri.
            direction: "src", "dst" or "both".
            ignored: "alerts", "flows", "both" or "blocking".
            evidence_type: name of an EvidenceType, None or "".
            rule_type: "ip", "domain", "organization", "mac" or "uri".
            dst_port: destination port of the rule, None or "".

        Returns:
            dict with action, value (written the way the whitelist file
            has it), direction, ignore, evidence_type (upper case, ""
            for all types) and rule_type, plus dst_port (str) when the
            rule has a destination port.
        """
        evidence_type = self._check_whitelist_rule_options(
            action, direction, ignored, evidence_type, rule_type, dst_port
        )
        rule_value, rule_dst_port = self._build_whitelist_rule_value(
            value, rule_type, dst_port
        )
        rule = {
            "action": action,
            "value": rule_value,
            "direction": direction,
            "ignore": ignored,
            "evidence_type": evidence_type,
            "rule_type": rule_type,
        }
        if rule_dst_port:
            rule["dst_port"] = rule_dst_port
        self._check_port_and_blocking_rule(rule)
        return rule

    def _get_changeable_whitelist_file(self) -> str:
        """
        Returns the local whitelist file of this run after checking that
        the web interface is allowed to change it now.
        Raises a ValueError with a message for the user when the local
        whitelist is disabled in the config, when slips is not running
        (nothing would apply the rule) or when the directory of the file
        is missing.

        Returns:
            whitelists.local_whitelist_path of this run as it is written
            in the config.
        """
        config, _ = self._run_config()
        whitelist_settings = config.get("whitelists", {})
        is_local_whitelist_enabled = isinstance(
            whitelist_settings, dict
        ) and whitelist_settings.get("enable_local_whitelist", True)
        if not is_local_whitelist_enabled:
            raise ValueError("Local whitelisting is disabled for this run")
        if not self.response_metadata()["backend_status"]["connected"]:
            raise ValueError("Slips must be running to change whitelist rules")
        whitelist_file = str(
            whitelist_settings.get(
                "local_whitelist_path", "config/whitelist.conf"
            )
        )
        if not Path(whitelist_file).parent.is_dir():
            raise ValueError("The configured whitelist directory is missing")
        return whitelist_file

    @staticmethod
    def _read_whitelist_for_web_change(
        whitelist_file: str,
    ) -> tuple[List[str], List[str], Path]:
        """
        Reads the local whitelist file and separates the rules that were
        added from the web interface from the rest of the file. A backup
        copy of the file is made right after reading it.

        Rules from the old <whitelist>.web.conf file, where older slips
        versions kept the web rules, are added to the web rules so they
        move into the whitelist file on the next write.

        The caller has to hold the lock of the whitelist file.

        Parameters:
            whitelist_file: path of the local whitelist file.

        Returns:
            tuple of
            - the lines the web interface must not touch.
            - the lines between WEB_RULES_START and WEB_RULES_END plus the
              lines of the old web rules file.
            - path of the old web rules file.
        """
        whitelist_path = Path(whitelist_file)
        all_lines = whitelist_path.read_text(encoding="utf-8").splitlines()
        WhitelistBackup.backup_local_whitelist(whitelist_path)
        if WEB_RULES_START in all_lines and WEB_RULES_END in all_lines:
            start_index = all_lines.index(WEB_RULES_START)
            end_index = all_lines.index(WEB_RULES_END, start_index)
            other_lines = all_lines[:start_index] + all_lines[end_index + 1 :]
            web_rule_lines = all_lines[start_index + 1 : end_index]
        else:
            other_lines = all_lines
            web_rule_lines = []
        old_web_rules_path = WhitelistParser.get_web_whitelist_path(
            whitelist_file
        )
        if old_web_rules_path.exists():
            web_rule_lines.extend(
                old_web_rules_path.read_text(encoding="utf-8").splitlines()
            )
        return other_lines, web_rule_lines, old_web_rules_path

    def _add_or_remove_web_rule_line(
        self,
        rule: Dict[str, Any],
        web_rule_lines: List[str],
        redis_key: str,
        redis_field: str,
    ) -> List[str]:
        """
        Returns the web rule lines of the whitelist file after adding or
        removing the given rule.
        Raises a ValueError with a message for the user when adding a rule
        that already exists in the file or in redis, or when removing a
        rule that was not added from the web interface.

        Parameters:
            rule: the rule dict built by add_or_remove_whitelist_rule().
            web_rule_lines: the lines added from the web so far.
            redis_key: redis hash that has the rules of this rule type.
            redis_field: name of this rule inside that hash.

        Returns:
            the new list of web rule lines.
        """
        lines_by_rule = self._index_web_whitelist_lines(web_rule_lines)
        rule_key = (rule["rule_type"], rule["value"], rule["evidence_type"])
        if rule["action"] == "add":
            is_in_file = rule_key in lines_by_rule
            if is_in_file or self.redis.hexists(redis_key, redis_field):
                raise ValueError("This value already has a whitelist rule")
            new_line = (
                f"{rule['rule_type']},{rule['value']},"
                f"{rule['direction']},{rule['ignore']}"
            )
            if rule["evidence_type"]:
                new_line += f",{rule['evidence_type']}"
            return web_rule_lines + [new_line]
        if rule_key not in lines_by_rule:
            raise ValueError("Only web-managed rules can be removed here")
        line_to_remove = lines_by_rule[rule_key]
        return [line for line in web_rule_lines if line != line_to_remove]

    @staticmethod
    def _replace_whitelist_file(
        whitelist_path: Path, new_lines: List[str], old_web_rules_path: Path
    ) -> None:
        """
        Replaces the content of the local whitelist file. The new content
        is written to a temporary file in the same directory first and
        then moved over the whitelist, so slips never reads a half
        written whitelist.

        After that the backup copy of the whitelist is updated and the
        old web rules file is deleted, because its rules are now inside
        the whitelist file.

        The caller has to hold the lock of the whitelist file.

        Parameters:
            whitelist_path: the local whitelist file.
            new_lines: all the lines of the new file, without line breaks.
            old_web_rules_path: the old <whitelist>.web.conf file.
        """
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=whitelist_path.parent, delete=False
        ) as temporary_file:
            temporary_file.write("\n".join(new_lines) + "\n")
            temporary_file.flush()
            os.fsync(temporary_file.fileno())
            temporary_path = Path(temporary_file.name)
        try:
            # keep the permissions the whitelist had
            if whitelist_path.exists():
                os.chmod(temporary_path, whitelist_path.stat().st_mode & 0o777)
            os.replace(temporary_path, whitelist_path)
            WhitelistBackup.backup_local_whitelist(whitelist_path)
            old_web_rules_path.unlink(missing_ok=True)
        finally:
            temporary_path.unlink(missing_ok=True)

    def _update_whitelist_rule_in_redis(
        self, rule: Dict[str, Any], redis_key: str, redis_field: str
    ) -> None:
        """
        Adds the given rule to the whitelist of this run in redis, or
        removes it from there, so the running slips applies the change
        right away.

        Parameters:
            rule: the rule dict built by add_or_remove_whitelist_rule().
            redis_key: redis hash that has the rules of this rule type.
            redis_field: name of this rule inside that hash.
        """
        if rule["action"] != "add":
            self.redis.hdel(redis_key, redis_field)
            return
        rule_details = {
            "from": rule["direction"],
            "what_to_ignore": rule["ignore"],
        }
        if rule["evidence_type"]:
            rule_details["evidence_type"] = rule["evidence_type"]
        if rule.get("dst_port"):
            rule_details["dst_port"] = rule["dst_port"]
        self.redis.hset(redis_key, redis_field, json.dumps(rule_details))

    def add_or_remove_whitelist_rule(
        self,
        action: Any,
        value: Any,
        direction: Any,
        ignored: Any,
        evidence_type: Any = None,
        rule_type: Any = "ip",
        dst_port: Any = None,
    ) -> Dict[str, Any]:
        """
        Adds or removes one whitelist rule from the web interface.

        The rule is written to the local whitelist file of this run,
        between the WEB_RULES_START and WEB_RULES_END lines, and to the
        whitelist of this run in redis, so the running slips applies it
        without a restart. Only rules that were added from the web
        interface can be removed here.

        Nothing here is trusted, it all comes from the browser. Raises a
        ValueError with a message for the user when the rule is invalid
        or can't be changed now, and a FileNotFoundError when the
        whitelist file is missing.

        Parameters:
            action: "add" or "remove".
            value: the ip, domain, organization, mac or request uri to
                whitelist. an ip can also be IP:port, *:port or
                IP->*:port.
            direction: where the value has to be seen: "src", "dst" or
                "both".
            ignored: what slips ignores for it: "alerts" (evidence and
                alerts), "flows", "both" or "blocking".
            evidence_type: name of the only EvidenceType the rule
                ignores. None or "" for all of them.
            rule_type: "ip", "domain", "organization", "mac" or "uri".
            dst_port: makes a source ip rule that ignores alerts apply to
                this destination port only. None or "" for all ports.

        Returns:
            dict with the action, value, direction, ignore, evidence_type
            and rule_type of the saved rule, plus dst_port when the rule
            has one.
        """
        rule = self._build_whitelist_rule(
            action,
            value,
            direction,
            ignored,
            evidence_type,
            rule_type,
            dst_port,
        )
        # a rule for one evidence type is stored in redis as
        # "<value>|<EvidenceType>", next to the rule of the same value
        # that applies to all evidence types
        redis_key = f"whitelist_{WHITELIST_RULE_TYPES[rule_type]}"
        redis_field = rule["value"]
        if rule["evidence_type"]:
            redis_field = f"{rule['value']}|{rule['evidence_type']}"
        whitelist_file = self._get_changeable_whitelist_file()
        whitelist_path = Path(whitelist_file)
        WhitelistBackup.restore_whitelist_file_from_backup(whitelist_file)
        lock_path = whitelist_path.with_name(whitelist_path.name + ".lock")
        with lock_path.open("a", encoding="utf-8") as lock_file:
            # the file and redis are changed while holding the lock, so
            # two requests can't overwrite each other's rules
            fcntl.flock(lock_file, fcntl.LOCK_EX)
            if not whitelist_path.is_file():
                raise FileNotFoundError(
                    f"Configured whitelist {whitelist_path} is missing. "
                    "Restore it before changing web rules."
                )
            (
                other_lines,
                web_rule_lines,
                old_web_rules_path,
            ) = self._read_whitelist_for_web_change(whitelist_file)
            web_rule_lines = self._add_or_remove_web_rule_line(
                rule, web_rule_lines, redis_key, redis_field
            )
            self._replace_whitelist_file(
                whitelist_path,
                other_lines
                + [WEB_RULES_START]
                + web_rule_lines
                + [WEB_RULES_END],
                old_web_rules_path,
            )
            self._update_whitelist_rule_in_redis(rule, redis_key, redis_field)
        return rule

    @staticmethod
    def _direction_matches(entity_direction: Any, rule_direction: str) -> bool:
        """
        Check whether an evidence entity is covered by a whitelist side.

        Parameters:
            entity_direction: Slips SRC or DST entity direction.
            rule_direction: Parsed src, dst, or both rule direction.

        Returns:
            True when the rule applies to the entity's side.
        """
        if rule_direction == "both":
            return True
        normalized = str(entity_direction or "").lower()
        return rule_direction in normalized

    @staticmethod
    def _is_rule_for_another_evidence_type(
        rule: Dict[str, Any], record: Dict[str, Any]
    ) -> bool:
        """
        Returns True if the given whitelist rule only ignores one evidence
        type and the given evidence is of a different type, so the rule
        can't be the reason this evidence was whitelisted.

        Parameters:
            rule: whitelist rule dict from _runtime_whitelist_rules().
            record: evidence dict.

        Returns:
            False when the rule ignores all evidence types or the type of
            this evidence.
        """
        rule_evidence_type = rule.get("evidence_type")
        if not rule_evidence_type:
            return False
        evidence_type = record.get("record_type", record.get("evidence_type"))
        return rule_evidence_type != evidence_type

    def _is_source_ip_to_port_rule_match(
        self,
        record: Dict[str, Any],
        role: str,
        ip: str,
        direction: Any,
        rule_value: str,
    ) -> bool:
        """
        Returns True if a whitelist rule like 192.168.1.5->*:902 (this
        source ip connecting to port 902 of any destination) matches the
        given evidence.

        It matches when the ip is the attacker or victim of the evidence
        itself (not an ip taken from its dns answers), the ip is the
        source of the flow and the flow went to the port of the rule.
        icmp has no ports, so icmp evidence never matches.

        Parameters:
            record: evidence dict.
            role: "attacker" or "victim", the side of the evidence the ip
                was taken from.
            ip: the ip to check against the rule.
            direction: direction of that side of the evidence.
            rule_value: value of the rule, e.g. "192.168.1.5->*:902".

        Returns:
            False also when the rule or the port of the evidence can't
            be parsed.
        """
        try:
            rule_source_ip, rule_dst_port = (
                WhitelistParser.split_ip_destination_port(rule_value)
            )
            is_same_ip_and_port = WhitelistParser.format_ip_destination_port(
                ip, record.get("dst_port")
            ) == WhitelistParser.format_ip_destination_port(
                rule_source_ip, rule_dst_port
            )
        except ValueError:
            return False
        if is_icmp_protocol(record.get("proto")) or not is_same_ip_and_port:
            return False
        entity = record.get(role, {})
        if str(entity.get("ioc_type") or "").upper() != "IP":
            return False
        if str(entity.get("value")) != ip:
            return False
        return bool(self._direction_matches(direction, "src"))

    def _whitelist_matches_for_record(
        self,
        record: Dict[str, Any],
        rules: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """
        Reconstruct visible local-rule matches for a whitelisted evidence.

        Parameters:
            record: Parsed durable evidence object.
            rules: Parsed runtime whitelist rules.

        Returns:
            Matching entity and rule details that can be explained in the UI.
        """
        candidates: List[tuple[str, str, str, Any, Any]] = []
        for role in ("attacker", "victim"):
            entity = record.get(role)
            if not isinstance(entity, dict):
                continue
            direction = entity.get("direction")
            value = entity.get("value")
            indicator = str(entity.get("ioc_type") or "").upper()
            if value and indicator == "IP":
                # the port this ip used in the flow, for the IP:port
                # and *:port rules
                port = record.get("dst_port")
                if self._direction_matches(direction, "src"):
                    port = record.get("src_port")
                candidates.append(
                    (role, "IP address", str(value), direction, port)
                )
            if value and indicator == "DOMAIN":
                candidates.append(
                    (role, "Domain", str(value), direction, None)
                )
            for ip in entity.get("DNS_resolution") or []:
                candidates.append(
                    (role, "IP address", str(ip), direction, None)
                )
            domains = list(entity.get("queries") or [])
            domains.extend(entity.get("CNAME") or [])
            if entity.get("SNI"):
                domains.append(entity["SNI"])
            for domain in domains:
                candidates.append(
                    (role, "Domain", str(domain), direction, None)
                )
        matches = []
        seen = set()
        for role, type_name, value, direction, port in candidates:
            for rule in rules:
                if rule.get("type") != type_name:
                    continue
                if self._is_rule_for_another_evidence_type(rule, record):
                    continue
                rule_value = str(rule.get("value") or "")
                if type_name == "IP address" and "->" in rule_value:
                    value_matches = self._is_source_ip_to_port_rule_match(
                        record, role, value, direction, rule_value
                    )
                    if not value_matches:
                        continue
                else:
                    value_matches = value == rule_value
                if type_name == "IP address" and port is not None:
                    # IP:port and *:port rules. an ipv6 is written
                    # as [ip]:port in them.
                    address = f"[{value}]" if ":" in value else value
                    value_matches = value_matches or rule_value in {
                        f"{address}:{port}",
                        f"*:{port}",
                    }
                if type_name == "Domain":
                    value_matches = value == rule_value or value.endswith(
                        f".{rule_value}"
                    )
                if not value_matches:
                    continue
                if str(rule.get("ignore")) not in {"alerts", "both"}:
                    continue
                if not self._direction_matches(
                    direction, str(rule.get("direction"))
                ):
                    continue
                identifier = (role, type_name, value, rule_value)
                if identifier in seen:
                    continue
                seen.add(identifier)
                match = {
                    "entity": role,
                    "type": type_name,
                    "value": value,
                    "rule": rule_value,
                    "direction": rule.get("direction"),
                    "ignore": rule.get("ignore"),
                }
                if rule.get("evidence_type"):
                    match["evidence_type"] = rule["evidence_type"]
                match["effect"] = rule.get("effect")
                matches.append(match)
        return matches

    def _annotate_whitelisted_evidence(
        self, items: List[Dict[str, Any]]
    ) -> None:
        """
        Attach Slips' whitelist decision and matching entities to evidence.

        The whitelist decision is durably persisted in SQLite's
        `evidence.whitelisted` column by Evidence Handler as soon as it
        excludes an evidence, so there's no separate "live" source to
        reconcile here.

        Parameters:
            items: Individual or grouped evidence API records.
        """
        if not items:
            return
        # a grouped row only says if any of its evidence was whitelisted,
        # so the rules are read only when there is a single evidence
        rules = []
        if not all(item.get("_grouped_evidence") for item in items):
            rules = self._runtime_whitelist_rules()
        for item in items:
            grouped_ids = item.pop("_evidence_ids", None)
            is_grouped_row = item.pop("_grouped_evidence", False)
            if is_grouped_row or isinstance(grouped_ids, list):
                item["whitelisted"] = (
                    int(item.get("whitelisted_count") or 0) > 0
                )
                continue
            item["whitelisted"] = item.get("whitelisted") in (True, 1, "1")
            item["whitelist_matches"] = (
                self._whitelist_matches_for_record(item, rules)
                if item["whitelisted"]
                else []
            )

    def _add_reporting_peers_to_evidence(
        self, evidence_records: List[Dict[str, Any]]
    ) -> None:
        """
        Adds "reporting_peers" to every MALICIOUS_IP_FROM_P2P_NETWORK
        evidence: the names of the peers that answered when slips asked
        the p2p network about the ip. The names are read from the
        evidence description ("Replied to this lookup, peers: a (...),
        b (...).").

        The description also lists peers whose older reports slips had
        stored. That part is reworded so the user knows those peers may
        be offline now.

        Parameters:
            evidence_records: evidence dicts of an api response, single
                or grouped. they are changed in place.
        """
        for evidence in evidence_records:
            evidence_type = evidence.get("evidence_type")
            if evidence_type != "MALICIOUS_IP_FROM_P2P_NETWORK":
                continue
            description = str(evidence.get("description") or "")
            peers_that_replied = re.search(
                r"Replied to this lookup, peers?: (.*?)(?:\.(?:\s|$)|$)",
                description,
            )
            evidence["reporting_peers"] = []
            if peers_that_replied:
                # each peer is written as "name (details)", keep the name
                evidence["reporting_peers"] = [
                    peer_label.split(" (")[0]
                    for peer_label in peers_that_replied.group(1).split(", ")
                ]
            if "Reported by peer" in description:
                evidence["description"] = re.sub(
                    r"Reported by peers?:",
                    "Historical reports from peers (possibly offline):",
                    description,
                    count=1,
                )

    @staticmethod
    def _is_p2p_report(
        evidence: Dict[str, Any], peer_report: Dict[str, Any]
    ) -> bool:
        """
        Returns True if the given evidence is a report that a p2p peer
        sent us, and not something this slips detected itself.

        Parameters:
            evidence: evidence dict of an api response.
            peer_report: the "peer_report" of the evidence, {} if it has
                none.

        Returns:
            True if the evidence is of type P2P_REPORT or its peer report
            names the peer that sent it.
        """
        evidence_type = evidence.get(
            "record_type", evidence.get("evidence_type")
        )
        return evidence_type == "P2P_REPORT" or bool(
            peer_report.get("peer_id")
        )

    @classmethod
    def _show_what_peer_report_detected(cls, evidence: Dict[str, Any]) -> None:
        """
        Makes a report received from a p2p peer show what the peer
        detected. Evidence that did not come from a peer is left alone.

        The evidence_type becomes the type of the first evidence inside
        the report, so the page shows that instead of the generic
        P2P_REPORT. record_type stays P2P_REPORT so the page can still
        tell it came from a peer.

        Parameters:
            evidence: evidence dict of an api response. changed in place:
                sets record_type, origin ("p2p"), reported_detections
                (every evidence inside the report),
                reported_evidence_types (their types, without repeats),
                evidence_type and, when the peer is known,
                reporting_peers.
        """
        peer_report = evidence.get("peer_report")
        if not isinstance(peer_report, dict):
            peer_report = {}
        if not cls._is_p2p_report(evidence, peer_report):
            return
        evidence["record_type"] = "P2P_REPORT"
        evidence["origin"] = "p2p"
        evidence["reported_detections"] = (
            extract_all_evidence_from_peer_report(peer_report)
        )
        evidence["reported_evidence_types"] = list(
            dict.fromkeys(
                reported_evidence["evidence_type"]
                for reported_evidence in evidence["reported_detections"]
            )
        )
        evidence["evidence_type"] = get_first_evidence_in_peer_report(
            "P2P_REPORT", peer_report
        )
        if peer_report.get("peer_id"):
            evidence["reporting_peers"] = [str(peer_report["peer_id"])]

    @staticmethod
    def _rewrite_old_p2p_report_description(evidence: Dict[str, Any]) -> None:
        """
        Rewrites the description of p2p reports saved by older slips
        versions. They said "attacking another peer: <ip> (<peer id>)",
        which reads as if the peer was attacked. The peer only sent us
        its opinion about an ip, so the new text says that.

        Parameters:
            evidence: evidence dict of an api response. its description
                is changed in place, only when it is a P2P_REPORT with
                the old wording.
        """
        if evidence.get("evidence_type") != "P2P_REPORT":
            return
        description = str(evidence.get("description") or "")
        old_wording = re.match(
            r"^attacking another peer:\s*(?:(?P<address>\S+)\s+)?"
            r"\((?P<peer_id>[^)]+)\)\.\s*confidence:\s*"
            r"(?P<confidence>\S+)",
            description,
        )
        if not old_wording:
            return
        peer_id = old_wording.group("peer_id")
        peer_ip = old_wording.group("address")
        if peer_ip:
            reporter_label = f"{peer_ip} ({peer_id})"
        else:
            reporter_label = f"{peer_id} (IP unavailable)"
        evidence["description"] = (
            f"Received from P2P peer {reporter_label}: reputation report "
            f"about IP {evidence.get('profile_ip') or 'unknown'}; confidence "
            f"{old_wording.group('confidence')}. No victim or attack details "
            "were provided."
        )

    def _detector_score_settings(self) -> tuple[str, float]:
        """
        Read the run's real Slips alert-score mode and threshold.

        Returns:
            Score field name (ATL or RATL) and configured alert threshold.
        """
        try:
            input_type = str(
                self.redis.hget("analysis", "input_type") or ""
            ).lower()
        except redis.RedisError:
            input_type = ""
        non_stop = input_type in {"interface", "stdin", "cyst"}
        tw_width = 3600.0
        evidence_threshold = 0.25
        ratl_threshold = 5.0
        metadata_dir = self.output_dir / "metadata"
        try:
            config_path = next(iter(sorted(metadata_dir.glob("*.yaml"))))
            with config_path.open("r", encoding="utf-8") as handle:
                config = yaml.safe_load(handle) or {}
            parameters = config.get("parameters", {})
            detection = config.get("detection", {})
            tw_width = float(parameters.get("time_window_width", tw_width))
            evidence_threshold = float(
                detection.get(
                    "evidence_detection_threshold", evidence_threshold
                )
            )
            ratl_threshold = float(
                detection.get("risk_accumulated_threat_level", ratl_threshold)
            )
        except (OSError, StopIteration, TypeError, ValueError, yaml.YAMLError):
            pass
        if non_stop:
            return "ratl", ratl_threshold
        return "atl", evidence_threshold * tw_width / 60

    def _score_fields(
        self,
        accumulated_threat_level: Any,
        accumulated_ratl: Any,
        basis: str,
    ) -> Dict[str, Any]:
        """
        Select the detector value Slips compares with the alert threshold.

        Parameters:
            accumulated_threat_level: Raw Slips ATL value.
            accumulated_ratl: Risk-adjusted Slips RATL value.
            basis: Human-readable point at which the score was captured.

        Returns:
            API fields containing the real score and its threshold context.
        """
        selected = (
            accumulated_ratl
            if getattr(self, "score_mode", "ratl") == "ratl"
            else accumulated_threat_level
        )
        try:
            score = float(selected) if selected is not None else None
        except (TypeError, ValueError):
            score = None
        return {
            "alert_score": score,
            "alert_threshold": getattr(self, "alert_threshold", 5.0),
            "alert_score_mode": getattr(self, "score_mode", "ratl").upper(),
            "alert_score_basis": basis,
        }

    def _detector_score_expression(
        self, connection: sqlite3.Connection, table_name: str
    ) -> str:
        """
        Return a compatible SQL expression for the run's detector score.

        Parameters:
            connection: Read-only current-run SQLite connection.
            table_name: Detection table whose score columns should be checked.

        Returns:
            SQL expression selecting the real score, or NULL before migration.
        """
        columns = {
            str(row[1])
            for row in connection.execute(
                f"PRAGMA table_info({table_name})"
            ).fetchall()
        }
        column_name = (
            "accumulated_ratl"
            if getattr(self, "score_mode", "ratl") == "ratl"
            else "accumulated_threat_level"
        )
        return column_name if column_name in columns else "NULL"

    def _attach_current_host_scores(self, items: List[Dict[str, Any]]) -> None:
        """
        Attach current Slips accumulator values to host records in one batch.

        Parameters:
            items: Host records returned by the inventory endpoint.
        """
        if not items:
            return
        try:
            tw_pipeline = self.redis.pipeline(transaction=False)
            for item in items:
                tw_pipeline.zrange(f"twsprofile_{item['ip']}", -1, -1)
            tw_values = tw_pipeline.execute()
            score_pipeline = self.redis.pipeline(transaction=False)
            for item, tw_value in zip(items, tw_values):
                twid = (
                    str(tw_value[0])
                    if tw_value
                    else str(item.get("alert_score_twid") or "")
                )
                item["alert_score_twid"] = twid
                score_pipeline.zscore(
                    "accumulated_threat_levels",
                    f"profile_{item['ip']}_{twid}",
                )
            accumulated_values = score_pipeline.execute()
            risk_weight = float(
                self.redis.hget(
                    "max_risk_weight_of_all_profiles", "risk_weight"
                )
                or 0.32
            )
        except (redis.RedisError, TypeError, ValueError):
            accumulated_values = [None] * len(items)
            risk_weight = 0.32
        for item, accumulated in zip(items, accumulated_values):
            item_risk_weight = float(item.get("risk_weight") or risk_weight)
            raw_score = float(
                accumulated
                if accumulated is not None
                else item.get("accumulated_threat_level") or 0
            )
            item.update(
                self._score_fields(
                    raw_score,
                    raw_score * item_risk_weight,
                    "current host time window",
                )
            )
            item["accumulated_threat_level"] = raw_score
            item["accumulated_ratl"] = raw_score * item_risk_weight
            item["risk_weight"] = item_risk_weight

    @staticmethod
    def _loads(value: Any, default: Any) -> Any:
        """Decode JSON while tolerating missing and already-decoded values."""
        if value is None:
            return default
        if isinstance(value, (dict, list, int, float, bool)):
            return value
        try:
            return json.loads(value)
        except (TypeError, ValueError):
            return default

    @staticmethod
    def _id_list(value: Any) -> List[str]:
        """Normalize Redis identifier fields into strings."""
        decoded = value
        while isinstance(decoded, str):
            parsed = RunDataReader._loads(decoded, decoded)
            if parsed == decoded:
                break
            decoded = parsed
        if decoded is None:
            return []
        if isinstance(decoded, (list, tuple, set)):
            return [str(item) for item in decoded]
        return [str(decoded)]

    @staticmethod
    def _event_timestamp(value: Any) -> float:
        """
        Normalize numeric, ISO, and Slips timestamps.

        Parameters:
            value: Timestamp from a durable or live record.

        Returns:
            Unix timestamp, or zero for invalid input.
        """
        try:
            return float(value)
        except (TypeError, ValueError):
            pass
        try:
            return datetime.fromisoformat(
                str(value).replace("Z", "+00:00")
            ).timestamp()
        except ValueError:
            pass
        for date_format in (
            "%Y/%m/%d %H:%M:%S.%f%z",
            "%Y/%m/%d %H:%M:%S.%f",
        ):
            try:
                return datetime.strptime(str(value), date_format).timestamp()
            except ValueError:
                continue
        return 0.0

    @staticmethod
    def _backend_status(
        heartbeat_value: Any,
        disconnected_value: Any,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Determine whether the Slips backend heartbeat is still fresh.

        Parameters:
            heartbeat_value: Last collector heartbeat timestamp.
            disconnected_value: Explicit clean-shutdown timestamp.
            now: Current Unix timestamp, or system time when omitted.

        Returns:
            Backend connectivity, last-seen time, and heartbeat age.
        """
        current_time = time.time() if now is None else float(now)
        try:
            last_seen = float(heartbeat_value or 0)
        except (TypeError, ValueError):
            last_seen = 0.0
        try:
            disconnected_at = float(disconnected_value or 0)
        except (TypeError, ValueError):
            disconnected_at = 0.0
        age = max(0.0, current_time - last_seen) if last_seen else None
        explicitly_disconnected = bool(
            disconnected_at and disconnected_at >= last_seen
        )
        connected = bool(
            last_seen
            and not explicitly_disconnected
            and age is not None
            and age <= BACKEND_HEARTBEAT_TIMEOUT_SECONDS
        )
        return {
            "connected": connected,
            "last_seen": last_seen or None,
            "age_seconds": age,
            "timeout_seconds": BACKEND_HEARTBEAT_TIMEOUT_SECONDS,
        }

    @staticmethod
    def _run_uptime_seconds(
        analysis: Dict[str, Any], now: Optional[float] = None
    ) -> Optional[float]:
        """
        Calculate elapsed wall-clock time for the current Slips run.

        Parameters:
            analysis: Redis analysis metadata with start and optional end time.
            now: Current Unix timestamp used while analysis is still running.

        Returns:
            Elapsed seconds, or None when the start time is unavailable.
        """
        started_at = RunDataReader._event_timestamp(
            analysis.get("analysis_start")
        )
        if not started_at:
            return None
        finished_at = RunDataReader._event_timestamp(
            analysis.get("analysis_end")
        )
        if not finished_at:
            finished_at = time.time() if now is None else now
        return max(0.0, finished_at - started_at)

    @staticmethod
    def _module_for_evidence(evidence_type: str) -> str:
        """Infer the producing module from a canonical evidence type."""
        if evidence_type in EVIDENCE_MODULE:
            return EVIDENCE_MODULE[evidence_type]
        for prefix, module in MODULE_BY_EVIDENCE_PREFIX.items():
            if evidence_type.startswith(prefix):
                return module
        return "flow_alerts"

    @classmethod
    def _evidence_source_module(
        cls, source_module: Any, evidence_type: str
    ) -> str:
        """
        Resolve recorded evidence provenance with a legacy fallback.

        Parameters:
            source_module: Module name stored with the evidence.
            evidence_type: Canonical evidence type used for old records.

        Returns:
            Recorded module name, or the historical type-based inference.
        """
        recorded = str(source_module or "").strip()
        return recorded or cls._module_for_evidence(evidence_type)

    @classmethod
    def _evidence_module_expression(
        cls, connection: sqlite3.Connection, table_alias: str = ""
    ) -> str:
        """
        Build a SQLite expression for evidence module provenance.

        Parameters:
            connection: Active flows database connection.
            table_alias: Optional evidence table alias.

        Returns:
            SQL expression preferring stored provenance when available.
        """
        columns = {
            str(row[1])
            for row in connection.execute("PRAGMA table_info(evidence)")
        }
        prefix = f"{table_alias}." if table_alias else ""
        fallback = f"evidence_module(COALESCE({prefix}evidence_type, ''))"
        if "source_module" not in columns:
            return fallback
        return f"COALESCE(NULLIF(TRIM({prefix}source_module), ''), {fallback})"

    @staticmethod
    def _scope(ip: str) -> str:
        """Classify an IP as local, public, or special."""
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return "special"
        return "local" if address.is_private else "public"

    @staticmethod
    def _encode_cursor(sort_value: Any, stable_id: str) -> str:
        """Encode a stable descending pagination cursor."""
        raw = json.dumps([sort_value, stable_id], separators=(",", ":"))
        return base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")

    @staticmethod
    def _decode_cursor(value: str) -> Optional[tuple[Any, str]]:
        """Decode a stable pagination cursor."""
        if not value:
            return None
        try:
            padded = value + "=" * (-len(value) % 4)
            sort_value, stable_id = json.loads(
                base64.urlsafe_b64decode(padded).decode()
            )
            return sort_value, str(stable_id)
        except (ValueError, TypeError, json.JSONDecodeError):
            return None

    @staticmethod
    def _query_value(
        query: Dict[str, List[str]], key: str, default: str = ""
    ) -> str:
        """Return the first query-string value."""
        return str(query.get(key, [default])[0])

    @classmethod
    def _limit(
        cls,
        query: Dict[str, List[str]],
        default: int = DEFAULT_PAGE_SIZE,
        maximum: int = MAX_PAGE_SIZE,
    ) -> int:
        """Parse and bound a query page size."""
        try:
            return max(
                1,
                min(
                    int(cls._query_value(query, "limit", str(default))),
                    maximum,
                ),
            )
        except ValueError:
            return default

    def _is_using_live_clock(self) -> bool:
        """
        Returns True if "now" for this run is the current time of this
        machine. That is the case when slips is reading traffic as it
        happens (an interface, stdin or cyst).

        For a pcap or a log file, an archive or a saved run, "now" is
        the time of the last stored event instead, so that "last hour"
        means the last hour of the capture.

        Returns:
            False also when redis can't be read.
        """
        try:
            input_type = str(
                getattr(self, "redis", None).hget("analysis", "input_type")
                or ""
            ).lower()
        except (AttributeError, redis.RedisError):
            input_type = ""
        if input_type not in {"interface", "stdin", "cyst"}:
            return False
        is_showing_old_data = getattr(self, "archive_mode", False) or getattr(
            self, "saved_view", False
        )
        return not is_showing_old_data

    def _get_newest_detection_time(
        self, connection: sqlite3.Connection, table: str
    ) -> float:
        """
        Returns the time of the newest evidence or alert of a run that is
        not live. Time ranges like "last hour" are counted back from it.

        A live run uses the current time instead, so the table is not
        scanned for it.

        Parameters:
            connection: sqlite connection of this request to the db that
                has the evidence and alerts.
            table: "evidence" or "alerts". anything else raises a
                ValueError, because the name goes into the sql.

        Returns:
            unix timestamp in seconds. 0.0 for a live run or an empty
            table.
        """
        if table not in {"evidence", "alerts"}:
            raise ValueError("Unsupported detection table")
        if self._is_using_live_clock():
            return 0.0
        if table == "evidence":
            time_column = "evidence_time"
        else:
            time_column = "CAST(alert_time AS REAL)"
        newest_time_row = connection.execute(
            f"SELECT MAX({time_column}) FROM {table}"
        ).fetchone()
        return float(newest_time_row[0] or 0)

    def _time_bounds(
        self,
        query: Dict[str, List[str]],
        latest_event: Optional[float] = None,
    ) -> tuple[Optional[float], Optional[float], str]:
        """
        Returns the start and end time of the time range the page asked
        for. A live run counts back from the current time, any other run
        from its newest event.

        Parameters:
            query: Request query-string values.
            latest_event: Newest event timestamp for offline data.

        Returns:
            Start, end, and normalized range name.
        """
        range_name = self._query_value(query, "range", "live")
        now = float(latest_event or time.time())
        if self._is_using_live_clock():
            now = time.time()
        if range_name in TIME_RANGES:
            return now - TIME_RANGES[range_name], now, range_name
        if range_name == "connection":
            # everything since slips connected to the current network.
            # _get_start_time_for_network_filter() sets the start later.
            return None, now, "connection"
        if range_name in {"all", "full"}:
            return None, now, "all"
        if range_name == "custom":
            try:
                start = float(self._query_value(query, "from"))
            except ValueError:
                start = None
            try:
                end = float(self._query_value(query, "to"))
            except ValueError:
                end = now
            return start, end, "custom"
        return now - TIME_RANGES["live"], now, "live"

    @classmethod
    def _sort_spec(
        cls,
        query: Dict[str, List[str]],
        allowed: Dict[str, str],
        default: str,
    ) -> tuple[str, str, str]:
        """
        Resolve an allow-listed database sort expression.

        Parameters:
            query: Request query-string values.
            allowed: Public sort keys mapped to trusted SQL expressions.
            default: Sort key used when the request is absent or invalid.

        Returns:
            Public key, trusted SQL expression, and SQL direction.
        """
        key = cls._query_value(query, "sort", default)
        if key not in allowed:
            key = default
        direction = cls._query_value(query, "order", "desc").lower()
        return key, allowed[key], "ASC" if direction == "asc" else "DESC"

    @staticmethod
    def _cursor_clause(
        expression: str,
        stable_id: str,
        direction: str,
    ) -> str:
        """
        Build a stable keyset-pagination predicate.

        Parameters:
            expression: Trusted SQL sort expression.
            stable_id: Stable identifier column.
            direction: SQL ASC or DESC direction.

        Returns:
            Parameterized SQL predicate for the next page.
        """
        operator = ">" if direction == "ASC" else "<"
        return (
            f"({expression} {operator} ? OR "
            f"({expression} = ? AND {stable_id} {operator} ?))"
        )

    def _get_capture_interface_names(
        self, analysis: Optional[Dict[str, Any]] = None
    ) -> List[str]:
        """
        Returns the names of the interfaces slips is capturing from.

        Runs started by older slips versions in access point mode did
        not save the interface names with the run info. For those the
        names come from the interfaces slips saved a network state for.

        Parameters:
            analysis: the "analysis" hash of this run if the caller
                already read it from redis. None to read it here.

        Returns:
            interface names without repeats, in the order they were
            given to slips. [] when slips is not reading an interface.
        """
        if analysis is None:
            analysis = self.redis.hgetall("analysis")
        comma_separated_names = analysis.get("interface", "")
        interface_names: List[str] = []
        if isinstance(comma_separated_names, str):
            interface_names = [
                name.strip()
                for name in comma_separated_names.split(",")
                if name.strip()
            ]
        if not interface_names and analysis.get("input_type") == "interface":
            network_states = self.redis.hgetall("network_states")
            interface_names = []
            if isinstance(network_states, dict):
                interface_names = sorted(network_states)
        return list(dict.fromkeys(interface_names))

    def _read_interface_network_states(
        self,
    ) -> List[tuple[str, Dict[str, Any]]]:
        """
        Reads from redis the network state slips saved for each capture
        interface: if it is connected, the mac of its gateway, when that
        last changed and the last few changes before it.

        Returns:
            list of (interface name, network state dict), one per capture
            interface. the dict is {} when slips saved nothing usable for
            that interface.
        """
        analysis = self.redis.hgetall("analysis")
        interface_states = []
        for interface_name in self._get_capture_interface_names(analysis):
            network_state = self._loads(
                self.redis.hget("network_states", interface_name), {}
            )
            if not isinstance(network_state, dict):
                network_state = {}
            interface_states.append((interface_name, network_state))
        return interface_states

    @staticmethod
    def _build_network_states_version(
        interface_states: List[tuple[str, Dict[str, Any]]], run_name: str
    ) -> tuple[str, str]:
        """
        Builds a value that only changes when an interface connects to
        or leaves a network. _get_network_filter_of_each_interface() compares
        it to know if its cached answer is still correct.

        Parameters:
            interface_states: what _read_interface_network_states()
                returned.
            run_name: name of this slips run from _get_network_run_name().

        Returns:
            tuple of the json text of the network state fields that
            matter, and the run name.
        """
        compared_fields = ("connected", "changed_at", "gateway_mac", "history")
        compared_states = []
        for interface_name, network_state in interface_states:
            compared_state = {
                field: network_state.get(field) for field in compared_fields
            }
            compared_states.append((interface_name, compared_state))
        return json.dumps(compared_states, sort_keys=True), run_name

    def _read_saved_connections(
        self, history_path: Optional[Path]
    ) -> Dict[str, Any]:
        """
        Reads from the web history db when the current connection of
        each interface started. The history collector saves it there so
        a connection that continues after slips restarts keeps its
        first start time.

        Parameters:
            history_path: path of the web history sqlite db, or None when
                this reader has none.

        Returns:
            dict of interface name to its saved connection dict
            (connected, gateway_mac, changed_at, start). {} when nothing
            is saved or the db can't be read.
        """
        saved_connections = {}
        try:
            if history_path is not None and history_path.exists():
                with connect_history(
                    history_path, read_only=True
                ) as connection:
                    saved_row = connection.execute(
                        "SELECT value FROM metadata WHERE key=?",
                        (NETWORK_SCOPES_KEY,),
                    ).fetchone()
                if saved_row:
                    saved_connections = self._loads(saved_row[0], {})
        except (OSError, sqlite3.Error):
            pass
        if not isinstance(saved_connections, dict):
            return {}
        return saved_connections

    @staticmethod
    def _build_interface_network_scope(
        interface_name: str,
        network_state: Dict[str, Any],
        saved_connection: Optional[Dict[str, Any]],
        run_name: str,
        history_path: Optional[Path],
    ) -> InterfaceNetworkFilter:
        """
        Works out which network one interface is on, since when, and
        which networks it was on before. The networks the interface was
        on are also saved to the web history db so they are still known
        after redis forgets the older ones.

        Parameters:
            interface_name: the capture interface.
            network_state: its network state from redis.
            saved_connection: its saved connection from
                _read_saved_connections(), or None.
            run_name: name of this slips run. it identifies a network
                that has no gateway mac.
            history_path: path of the web history sqlite db, or None to
                not save anything.

        Returns:
            InterfaceNetworkFilter of the interface. its network_id is
            "unavailable" and its connection_start is None when the
            interface is not connected now.
        """
        current_connection = find_current_connection_of_interface(
            network_state, saved_connection
        )
        try:
            if history_path is not None:
                visits = save_network_changes(
                    history_path,
                    interface_name,
                    network_state,
                    run_name,
                    saved_connection,
                )
            else:
                visits = get_network_changes(
                    network_state, run_name, saved_connection
                )
        except (OSError, sqlite3.Error):
            # the db can't be written now, use what redis has
            visits = get_network_changes(
                network_state, run_name, saved_connection
            )
        connection_start = current_connection.get("start")
        network_id = "unavailable"
        if connection_start is not None:
            network_id = HostProfileStore.build_network_id(
                network_state, run_name
            )
        return InterfaceNetworkFilter(network_id, visits, connection_start)

    def _get_network_filter_of_each_interface(
        self,
    ) -> tuple[tuple[str, InterfaceNetworkFilter], ...]:
        """
        Returns, for every capture interface, the network it is on now
        and the networks it was on before. This is what the "current
        network" filter of the pages is built from.

        The answer is kept in memory and reused until the network state
        of an interface changes, because every request asks for it.

        Returns:
            tuple of (interface name, InterfaceNetworkFilter), one per capture
            interface. interfaces that are not connected are included
            too, so the page can show them.
        """
        interface_states = self._read_interface_network_states()
        run_name = self._get_network_run_name()
        states_version = self._build_network_states_version(
            interface_states, run_name
        )
        cache_lock = self.__dict__.setdefault(
            "_network_scope_lock", threading.Lock()
        )
        with cache_lock:
            cached_members = getattr(self, "_network_scope_cache", None)
            if cached_members and cached_members[0] == states_version:
                return cached_members[1]
            history_path = getattr(self, "history_path", None)
            saved_connections = self._read_saved_connections(history_path)
            members = tuple(
                (
                    interface_name,
                    self._build_interface_network_scope(
                        interface_name,
                        network_state,
                        saved_connections.get(interface_name),
                        run_name,
                        history_path,
                    ),
                )
                for interface_name, network_state in interface_states
            )
            self._network_scope_cache = (states_version, members)
            return members

    def _get_reader_for_requested_networks(
        self, query: Dict[str, List[str]]
    ) -> "RunDataReader":
        """
        Returns a copy of this reader that only shows the data of the
        networks and interfaces the page asked for. Each request gets
        its own copy, so two requests with different filters don't mix.

        The filters in the query are:
            network: "current" for the networks the interfaces are on
                now, including the earlier times slips was on them.
                "connection" for only what happened since the current
                connection started. anything else for all networks.
            network_id: only this network.
            interface: only this capture interface.
            range: "connection" does the same as network=connection.

        Saved runs, archives and runs that don't read an interface have
        no networks to filter by, so they get this same reader back.

        Parameters:
            query: query string values of the request.

        Returns:
            the reader to answer this request with.
        """
        is_showing_old_data = getattr(self, "saved_view", False) or getattr(
            self, "archive_mode", False
        )
        if is_showing_old_data:
            return self
        analysis = self.redis.hgetall("analysis")
        if analysis.get("input_type") != "interface":
            return self
        all_members = self._get_network_filter_of_each_interface()
        wanted_interface = self._query_value(query, "interface")
        wanted_network_id = self._query_value(query, "network_id")
        wanted_network = self._query_value(query, "network")
        connection_only = (
            wanted_network == "connection"
            or self._query_value(query, "range") == "connection"
        )
        all_networks = not (
            wanted_network in {"current", "connection"}
            or wanted_network_id
            or connection_only
        )
        members = tuple(
            (interface_name, interface_network_filter)
            for interface_name, interface_network_filter in all_members
            if self._is_selected_network_member(
                interface_name,
                interface_network_filter,
                wanted_interface,
                wanted_network_id,
                all_networks,
            )
        )
        connection_starts = [
            interface_network_filter.connection_start
            for _, interface_network_filter in members
            if interface_network_filter.connection_start is not None
        ]
        network_selection = SelectedNetworksFilter(
            network_id=self._get_selected_network_id(members, all_networks),
            visits=(),
            connection_start=min(connection_starts, default=None),
            members=members,
            # with one interface, data that was saved without an
            # interface name can only be from that interface
            allow_untagged=len(all_members) == 1,
            connection_only=connection_only,
            all_networks=all_networks,
            filter_interface=bool(wanted_interface),
        )
        return self._copy_reader_for_network(
            network_selection, connection_only
        )

    @staticmethod
    def _is_selected_network_member(
        interface_name: str,
        interface_network_filter: InterfaceNetworkFilter,
        wanted_interface: str,
        wanted_network_id: str,
        all_networks: bool,
    ) -> bool:
        """
        Returns True if the network of the given interface is part of
        what the page asked for.

        Parameters:
            interface_name: a capture interface.
            interface_network_filter: the network that interface is on.
            wanted_interface: the only interface the page wants, or "".
            wanted_network_id: the only network the page wants, or "".
            all_networks: True when the page is not limited to the
                current networks.

        Returns:
            False for an interface that is not connected now when the
            page wants the current networks, and for an interface or a
            network the page did not ask for.
        """
        if (
            not all_networks
            and interface_network_filter.connection_start is None
        ):
            return False
        if wanted_interface and interface_name != wanted_interface:
            return False
        if (
            wanted_network_id
            and interface_network_filter.network_id != wanted_network_id
        ):
            return False
        return True

    @staticmethod
    def _get_selected_network_id(
        members: tuple[tuple[str, InterfaceNetworkFilter], ...],
        all_networks: bool,
    ) -> str:
        """
        Returns one id that describes the networks a request selected.

        Parameters:
            members: the selected (interface name, InterfaceNetworkFilter)
            pairs.
            all_networks: True when the page is not limited to the
                current networks.

        Returns:
            "all" when all networks are shown, the id of the network when
            the selected interfaces are all on the same one, "multiple"
            when they are on different ones and "unavailable" when
            nothing is selected.
        """
        if all_networks and members:
            return "all"
        network_ids = {
            interface_network_filter.network_id
            for _, interface_network_filter in members
        }
        if len(network_ids) == 1:
            return next(iter(network_ids))
        if network_ids:
            return "multiple"
        return "unavailable"

    def _copy_reader_for_network(
        self, network_selection: SelectedNetworksFilter, connection_only: bool
    ) -> "RunDataReader":
        """
        Copies this reader for one request and sets the networks that
        request selected on the copy.

        Parameters:
            network_selection: the networks and interfaces the request
                selected.
            connection_only: True to only show what happened since the
                current connection started.

        Returns:
            the copy. the redis and sqlite settings are the same as in
            this reader.
        """
        reader = copy.copy(self)
        reader._active_network_filter = network_selection
        reader._connection_only = connection_only
        return reader

    def _attach_run_db_to_history(
        self, connection: sqlite3.Connection
    ) -> None:
        """
        Attaches the sqlite db of this run (flows.sqlite or the selected
        archive) read-only to a web history connection as "run_db", so a
        history query can also read the evidence and alerts.

        It also creates the temporary views scoped_evidence and
        scoped_alerts. They have the evidence and alerts of the networks
        this request selected, or all of them when the request selected
        no network. Queries read these views so they don't need to know
        if a network filter is on.

        Does nothing when the db is already attached.

        Parameters:
            connection: connection to the web history db.
        """
        attached_names = {
            database_info[1]
            for database_info in connection.execute("PRAGMA database_list")
        }
        if "run_db" in attached_names:
            return
        connection.execute(
            "ATTACH DATABASE ? AS run_db",
            (f"file:{self.sqlite_path}?mode=ro",),
        )
        network_selection = getattr(self, "_active_network_filter", None)
        if network_selection:
            network_selection.create_filtered_detection_views(
                connection, "run_db", "scoped_"
            )
            return
        for table in ("evidence", "alerts"):
            has_table = connection.execute(
                "SELECT 1 FROM run_db.sqlite_master WHERE name=?", (table,)
            ).fetchone()
            if has_table:
                connection.execute(
                    f"CREATE TEMP VIEW scoped_{table} AS "
                    f"SELECT * FROM run_db.{table}"
                )

    def _connect_to_history_db(self) -> sqlite3.Connection:
        """
        Opens the web history db read-only. When this request selected
        networks, the flows the queries see are limited to those
        networks.

        Returns:
            read-only connection to the web history db.
        """
        connection = connect_history(self.history_path, read_only=True)
        network_selection = getattr(self, "_active_network_filter", None)
        if network_selection:
            self._attach_run_db_to_history(connection)
            network_selection.create_filtered_flow_view(connection)
            connection.commit()
        return connection

    @staticmethod
    def _is_archive_file(archive_path: Path) -> bool:
        """
        Returns True if the given file can be opened as a detections
        archive of this run.

        Parameters:
            archive_path: a file in <output dir>/databases/archives.

        Returns:
            True if the file is named detections-YYYY-MM.sqlite or
            detections-YYYY-MM-NNNN.sqlite and is not a symlink. a
            symlink is refused because it can point outside the output
            directory.
        """
        if not ARCHIVE_FILENAME_PATTERN.fullmatch(archive_path.name):
            return False
        return not archive_path.is_symlink()

    @staticmethod
    def _count_months_between_archives(
        archive_path: Path, other_archive_path: Path
    ) -> int:
        """
        Returns how many months apart two detections archives are.

        Parameters:
            archive_path: an archive named detections-YYYY-MM.sqlite or
                detections-YYYY-MM-NNNN.sqlite.
            other_archive_path: another archive named the same way.

        Returns:
            number of months, 0 when both are of the same month.
        """
        months_per_archive = []
        for path in (archive_path, other_archive_path):
            # the stem is "detections-YYYY-MM..."
            year = int(path.stem[11:15])
            month = int(path.stem[16:18])
            months_per_archive.append(year * 12 + month)
        return abs(months_per_archive[0] - months_per_archive[1])

    @staticmethod
    def _has_flows_of_evidence(archive_path: Path, evidence_id: str) -> bool:
        """
        Returns True if the given archive has flows linked to the given
        evidence.

        Parameters:
            archive_path: a detections archive.
            evidence_id: id of the evidence.

        Returns:
            False also when the archive can't be read.
        """
        try:
            with sqlite3.connect(
                f"file:{archive_path}?mode=ro", uri=True, timeout=1
            ) as archive:
                linked_flow = archive.execute(
                    "SELECT 1 FROM evidence_flows WHERE evidence_id=? LIMIT 1",
                    (evidence_id,),
                ).fetchone()
        except sqlite3.OperationalError:
            return False
        return bool(linked_flow)

    def _list_archive_context_databases(self) -> List[Path]:
        """
        Lists the databases to look in when an evidence of the selected
        archive has its flows or related evidence in another database.
        That happens because slips moves old evidence and flows to a
        new archive every month.

        Returns:
            the live flows.sqlite first, then the archives of this run,
            the ones closest in time to the selected archive first.
            when this reader was opened for one evidence
            (archive_evidence_id), the archives that have flows of that
            evidence go before the other archives.
        """
        databases_dir = self.output_dir / "databases"
        archive_paths = [
            archive_path
            for archive_path in (databases_dir / "archives").glob(
                ARCHIVE_FILENAME_GLOB
            )
            if self._is_archive_file(archive_path)
        ]
        archive_paths.sort(
            key=lambda archive_path: self._count_months_between_archives(
                archive_path, self.sqlite_path
            )
        )
        evidence_id = getattr(self, "archive_evidence_id", "")
        if evidence_id:
            archives_with_flows = [
                archive_path
                for archive_path in archive_paths
                if self._has_flows_of_evidence(archive_path, evidence_id)
            ]
            archive_paths = archives_with_flows + [
                archive_path
                for archive_path in archive_paths
                if archive_path not in archives_with_flows
            ]
        return [databases_dir / "flows.sqlite"] + archive_paths

    def _attach_archive_context_databases(
        self, connection: sqlite3.Connection, database_paths: List[Path]
    ) -> List[str]:
        """
        Attaches the given databases read-only to the connection of the
        selected archive, so one query can read all of them.

        Parameters:
            connection: connection to the selected archive.
            database_paths: databases to attach, the most useful first.
                the selected archive itself and missing files are
                skipped.

        Returns:
            the names the databases have in sql: "main" for the selected
            archive, then "context1", "context2"... at most 10 names,
            which is how many databases sqlite attaches by default.
        """
        database_names = ["main"]
        for database_path in database_paths:
            if len(database_names) >= 10:
                break
            if database_path == self.sqlite_path:
                continue
            if not database_path.is_file():
                continue
            database_name = f"context{len(database_names)}"
            connection.execute(
                f"ATTACH DATABASE ? AS {database_name}",
                (f"file:{database_path}?mode=ro",),
            )
            database_names.append(database_name)
        return database_names

    @staticmethod
    def _create_archive_context_views(
        connection: sqlite3.Connection, database_names: List[str]
    ) -> None:
        """
        Creates temporary views named evidence, evidence_flows, flows
        and altflows that show the rows of all the attached databases
        together. The queries of the reader then find an evidence or a
        flow no matter which database has it.

        A row that is in more than one database is taken only from the
        first database that has it.

        Parameters:
            connection: connection to the selected archive with the
                other databases attached.
            database_names: sql names of the databases, "main" first.
        """
        for table, key_columns in (
            ("evidence", ("evidence_id",)),
            ("evidence_flows", ("evidence_id", "uid")),
            ("flows", ("uid",)),
            ("altflows", ("uid",)),
        ):
            columns = [
                str(column_info[1])
                for column_info in connection.execute(
                    f"PRAGMA main.table_info({table})"
                )
            ]
            if table in {"flows", "altflows"}:
                columns.insert(0, "rowid")
            selected_columns = ",".join(
                "current." + column for column in columns
            )
            selects = []
            for index, database_name in enumerate(database_names):
                has_table = connection.execute(
                    f"SELECT 1 FROM {database_name}.sqlite_master "
                    "WHERE name=?",
                    (table,),
                ).fetchone()
                if not has_table:
                    continue
                same_row = " AND ".join(
                    f"prior.{key_column}=current.{key_column}"
                    for key_column in key_columns
                )
                # skip the rows an earlier database already gave us
                not_in_earlier_databases = " AND ".join(
                    f"NOT EXISTS (SELECT 1 FROM {earlier_name}.{table} "
                    f"prior WHERE {same_row})"
                    for earlier_name in database_names[:index]
                )
                select = (
                    f"SELECT {selected_columns} "
                    f"FROM {database_name}.{table} current"
                )
                if not_in_earlier_databases:
                    select += f" WHERE {not_in_earlier_databases}"
                selects.append(select)
            connection.execute(
                f"CREATE TEMP VIEW {table} AS " + " UNION ALL ".join(selects)
            )

    def _connect_sqlite(self) -> sqlite3.Connection:
        """Open the current run flow database read-only."""
        connection = sqlite3.connect(
            f"file:{self.sqlite_path}?mode=ro", uri=True, timeout=5
        )
        connection.row_factory = sqlite3.Row
        if getattr(self, "archive_context", False):
            database_names = self._attach_archive_context_databases(
                connection, self._list_archive_context_databases()
            )
            self._create_archive_context_views(connection, database_names)
        network_selection = getattr(self, "_active_network_filter", None)
        if network_selection:
            # replaces evidence and alerts with views that only have
            # the rows of the networks this request selected
            network_selection.create_filtered_detection_views(connection)
            connection.commit()
        return connection

    def _read_archive_detection_times(
        self, archive: sqlite3.Connection
    ) -> List[float]:
        """
        Reads when the first and the last evidence and alert of a
        detections archive happened. Only those rows are read, never
        the whole tables.

        Parameters:
            archive: read-only connection to the archive.

        Returns:
            up to 4 unix timestamps in seconds: the oldest and newest
            evidence_time and the oldest and newest alert_time. a table
            that is missing or empty, or a time that is not a valid
            timestamp, adds nothing.
        """
        detection_times = []
        for table, time_column in (
            ("evidence", "evidence_time"),
            ("alerts", "alert_time"),
        ):
            if not self._table_exists(archive, table):
                continue
            for sort_order in ("ASC", "DESC"):
                time_row = archive.execute(
                    f"SELECT {time_column} FROM {table} "
                    f"WHERE {time_column} IS NOT NULL "
                    f"ORDER BY {time_column} {sort_order} LIMIT 1"
                ).fetchone()
                if not time_row:
                    continue
                try:
                    detection_time = float(time_row[0])
                    # raises if the time can't be shown as a date
                    datetime.fromtimestamp(detection_time, timezone.utc)
                except (TypeError, ValueError, OverflowError, OSError):
                    continue
                detection_times.append(detection_time)
        return detection_times

    def _describe_archive(
        self, archive_path: Path
    ) -> Optional[Dict[str, Any]]:
        """
        Builds the entry the archive picker shows for one detections
        archive.

        Parameters:
            archive_path: the archive file.

        Returns:
            dict with id (the file name), label (dates of its first and
            last detection in utc), start_time and end_time (unix
            seconds, None when the archive has no usable times),
            size_bytes and updated_at (when the file last changed, unix
            seconds).
            None when the archive can't be read or slips has not
            finished writing it yet.
        """
        try:
            with sqlite3.connect(
                f"file:{archive_path}?mode=ro", uri=True, timeout=0.1
            ) as archive:
                # slips sets ready to 1 when it finishes writing the
                # archive
                ready_row = archive.execute(
                    "SELECT value FROM archive_metadata WHERE key='ready'"
                ).fetchone()
                is_ready = bool(ready_row and ready_row[0] == "1")
                detection_times: List[float] = []
                if is_ready:
                    detection_times = self._read_archive_detection_times(
                        archive
                    )
                file_info = archive_path.stat()
        except (OSError, sqlite3.Error):
            return None
        if not is_ready:
            return None
        first_detection_time = None
        last_detection_time = None
        label = "Detection dates unavailable"
        if detection_times:
            first_detection_time = min(detection_times)
            last_detection_time = max(detection_times)
            first_day = datetime.fromtimestamp(
                first_detection_time, timezone.utc
            )
            last_day = datetime.fromtimestamp(
                last_detection_time, timezone.utc
            )
            label = f"{first_day:%Y-%m-%d} → {last_day:%Y-%m-%d} UTC"
        return {
            "id": archive_path.name,
            "label": label,
            "start_time": first_detection_time,
            "end_time": last_detection_time,
            "size_bytes": file_info.st_size,
            "updated_at": file_info.st_mtime,
        }

    def _read_archive_maintenance_status(self) -> Any:
        """
        Reads what slips saved about its last archiving pass (how long
        it took, how much is waiting to be archived...), so the page can
        show if archiving is keeping up.

        Returns:
            the saved status dict, or {} when slips saved none yet.
        """
        maintenance_status = {}
        with self._connect_sqlite() as connection:
            if self._table_exists(connection, "history_state"):
                status_row = connection.execute(
                    "SELECT value FROM history_state WHERE key='maintenance'"
                ).fetchone()
                if status_row:
                    maintenance_status = self._loads(status_row[0], {})
        return maintenance_status

    def list_archives(self) -> Dict[str, Any]:
        """
        Lists the monthly detection archives of this run for the archive
        picker of the web interface. Slips moves old evidence and alerts
        out of flows.sqlite into these files.

        Only a few rows of each archive are read, not its detections.

        Returns:
            dict with
            - items: one entry per finished archive, see
              _describe_archive(). the newest file name comes first.
            - maintenance: status of the last archiving pass of slips.
            - archive_size_bytes: size of all the listed archives
              together.
        """
        archives_dir = self.output_dir / "databases" / "archives"
        archive_entries = []
        for archive_path in sorted(
            archives_dir.glob(ARCHIVE_FILENAME_GLOB), reverse=True
        ):
            if not self._is_archive_file(archive_path):
                continue
            archive_entry = self._describe_archive(archive_path)
            if archive_entry is not None:
                archive_entries.append(archive_entry)
        return {
            "items": archive_entries,
            "maintenance": self._read_archive_maintenance_status(),
            "archive_size_bytes": sum(
                archive_entry["size_bytes"]
                for archive_entry in archive_entries
            ),
        }

    def get_reader_for_archive(
        self, filename: str, context: bool = False
    ) -> "RunDataReader":
        """
        Returns a copy of this reader that reads evidence and alerts
        from one detections archive instead of the live flows.sqlite.
        The copy is used for one request. Redis and everything else
        stay the ones of this run.

        Raises a KeyError when the name is not an archive name or the
        archive is not there anymore.

        Parameters:
            filename: file name of the archive, one of the ids that
                list_archives() returned. it comes from the browser, so it is
                checked before it is used as a path.
            context: True to also look in the live db and in the other
                archives for the flows and evidence related to what is
                in this archive.

        Returns:
            the copy of the reader.
        """
        if not ARCHIVE_FILENAME_PATTERN.fullmatch(filename):
            raise KeyError("Unknown archive")
        archive_path = self.output_dir / "databases" / "archives" / filename
        if not archive_path.is_file() or archive_path.is_symlink():
            raise KeyError("Archive expired or does not exist")
        reader = copy.copy(self)
        reader.sqlite_path = archive_path
        reader.archive_mode = True
        reader.archive_context = context
        return reader

    @staticmethod
    def _read_review_verdicts_of_flows(
        connection: sqlite3.Connection,
        flow_uids: List[str],
        has_evidence_reviews: bool,
        has_alert_verdicts: bool,
    ) -> Dict[str, set[str]]:
        """
        Reads what the analyst decided about the evidence and the alerts
        that the given flows are part of.

        Parameters:
            connection: connection to the sqlite db of this run.
            flow_uids: uids of the flows to look up.
            has_evidence_reviews: True if the db has the
                evidence_reviews table.
            has_alert_verdicts: True if the db has the alert_reviews
                table with its verdict column.

        Returns:
            dict of flow uid to the set of verdicts given to its evidence
            and alerts. a verdict is "true_positive", "false_positive"
            or "expected_behavior". asking for a flow with no verdict
            gives an empty set.
        """
        placeholders = ",".join("?" for _ in flow_uids)
        verdicts_of_flows: Dict[str, set[str]] = defaultdict(set)
        if has_evidence_reviews:
            for evidence_review in connection.execute(
                "SELECT ef.uid, er.status FROM evidence_flows ef "
                "JOIN evidence_reviews er ON er.evidence_id = ef.evidence_id "
                f"WHERE ef.uid IN ({placeholders}) AND er.status IN "
                "('true_positive', 'false_positive', 'expected_behavior')",
                flow_uids,
            ):
                verdicts_of_flows[evidence_review["uid"]].add(
                    evidence_review["status"]
                )
        if has_alert_verdicts:
            for alert_review in connection.execute(
                "SELECT ef.uid, ar.verdict FROM evidence_flows ef "
                "JOIN alert_evidence ae ON ae.evidence_id = ef.evidence_id "
                "JOIN alert_reviews ar ON ar.alert_id = ae.alert_id "
                f"WHERE ef.uid IN ({placeholders}) AND ar.verdict IN "
                "('true_positive', 'false_positive', 'expected_behavior')",
                flow_uids,
            ):
                verdicts_of_flows[alert_review["uid"]].add(
                    alert_review["verdict"]
                )
        return verdicts_of_flows

    @staticmethod
    def _label_flow_from_verdicts(verdicts: set[str]) -> str:
        """
        Turns the verdicts the analyst gave to the evidence and alerts
        of a flow into one label for the flow.

        Parameters:
            verdicts: set of "true_positive", "false_positive" and
                "expected_behavior".

        Returns:
            "malicious" for true positives, "benign" for false positives
            and expected behavior, "conflict" when the flow has both
            kinds, and "" when the flow was not reviewed.
        """
        is_malicious = "true_positive" in verdicts
        is_benign = bool(verdicts & {"false_positive", "expected_behavior"})
        if is_malicious and is_benign:
            return "conflict"
        if is_malicious:
            return "malicious"
        if is_benign:
            return "benign"
        return ""

    def _iter_reviewed_flows_of_table(
        self,
        connection: sqlite3.Connection,
        table: str,
        has_evidence_reviews: bool,
        has_alert_verdicts: bool,
    ) -> Iterator[Dict[str, Any]]:
        """
        Yields the flows of one flows table with the label the analyst
        gave them. The table is read 400 flows at a time so a big run
        is never loaded into memory at once.

        Flows stored after this started are not included.

        Parameters:
            connection: connection to the sqlite db of this run.
            table: "flows" or "altflows".
            has_evidence_reviews: True if the db has the
                evidence_reviews table.
            has_alert_verdicts: True if the db has the alert_reviews
                table with its verdict column.

        Returns:
            iterator of flow dicts, see iterate_flows_with_review_labels().
        """
        # altflows has no aid column
        aid_column = "aid" if table == "flows" else "NULL AS aid"
        last_rowid = 0
        newest_rowid = connection.execute(
            f"SELECT COALESCE(MAX(rowid), 0) FROM {table}"
        ).fetchone()[0]
        while last_rowid < newest_rowid:
            flow_rows = connection.execute(
                f"SELECT rowid, uid, flow, label, profileid, twid, "
                f"{aid_column}, "
                "event_time, retention_class "
                f"FROM {table} WHERE rowid > ? AND rowid <= ? "
                "ORDER BY rowid LIMIT 400",
                (last_rowid, newest_rowid),
            ).fetchall()
            if not flow_rows:
                break
            last_rowid = flow_rows[-1]["rowid"]
            verdicts_of_flows = self._read_review_verdicts_of_flows(
                connection,
                [flow_row["uid"] for flow_row in flow_rows],
                has_evidence_reviews,
                has_alert_verdicts,
            )
            for flow_row in flow_rows:
                flow = dict(flow_row)
                flow.pop("rowid")
                flow["human_review"] = self._label_flow_from_verdicts(
                    verdicts_of_flows[flow_row["uid"]]
                )
                yield flow

    def iterate_flows_with_review_labels(self) -> Iterator[Dict[str, Any]]:
        """
        Yields every flow stored for this run together with the label
        the analyst gave it in the web interface. This is what the
        "reviewed_flows.tsv" download is made of, to use the reviewed
        flows as a labeled dataset.

        A flow gets its label from the reviews of the evidence and the
        alerts it is part of.

        Returns:
            iterator of dicts with uid, flow (the flow as json text),
            label (the label slips gave it), profileid, twid, aid (None
            for altflows), event_time, retention_class and human_review:
            "malicious", "benign", "conflict" when its reviews disagree,
            or "" when it was not reviewed.
        """
        with self._connect_sqlite() as connection:
            has_evidence_reviews = self._table_exists(
                connection, "evidence_reviews"
            )
            has_alert_reviews = self._table_exists(connection, "alert_reviews")
            # dbs of older slips versions have alert_reviews without the
            # verdict column
            has_alert_verdicts = has_alert_reviews and self._has_column(
                connection, "alert_reviews", "verdict"
            )
            for table in ("flows", "altflows"):
                if not self._table_exists(connection, table):
                    continue
                yield from self._iter_reviewed_flows_of_table(
                    connection, table, has_evidence_reviews, has_alert_verdicts
                )

    @staticmethod
    def _build_review_filter_sql(
        connection: sqlite3.Connection, entity: str, status: str, alias: str
    ) -> str:
        """
        Builds the sql condition that keeps only the alerts or the
        evidence with the given review status. It goes in the WHERE of
        the query that lists them.

        An alert that was never reviewed counts as "active" and an
        evidence as "unreviewed". The dbs of older slips versions have
        no reviews table, so nothing in them was reviewed.

        Parameters:
            connection: connection to the sqlite db of this run.
            entity: "alert" or "evidence".
            status: the review status to keep. "all" keeps everything.
                for alerts, "open" keeps everything that is not
                "resolved". it is put in the sql as it is, so the caller
                has to check it against the known statuses first.
            alias: name the alerts or evidence table has in the query
                this condition goes into.

        Returns:
            the sql condition, without the WHERE.
        """
        reviews_table = f"{entity}_reviews"
        id_column = f"{entity}_id"
        if status == "all":
            return "1 = 1"
        if not RunDataReader._table_exists(connection, reviews_table):
            if status in {"open", "active", "unreviewed"}:
                return "1 = 1"
            return "0 = 1"
        if entity == "alert" and status == "open":
            return (
                f"NOT EXISTS (SELECT 1 FROM {reviews_table} review "
                f"WHERE review.{id_column} = {alias}.{id_column} "
                "AND review.status = 'resolved')"
            )
        status_without_review = "active" if entity == "alert" else "unreviewed"
        return (
            f"COALESCE((SELECT review.status FROM {reviews_table} review "
            f"WHERE review.{id_column} = {alias}.{id_column}), "
            f"'{status_without_review}') = '{status}'"
        )

    def _get_report_validation_db_path(self) -> Path:
        """
        Returns where the p2p module keeps the db it uses to compare
        peer reports with our own detections and with the reviews of
        the analyst. The db is in the permanent directory of this run,
        so all runs share it.

        Returns:
            path of report_validation.sqlite. a reader that has no
            output directory (only in tests) gets a path next to its
            sqlite db instead.
        """
        if not hasattr(self, "output_dir"):
            return self.sqlite_path.parent / "report_validation.sqlite"
        config, _ = self._run_config()
        permanent_dir = config.get("parameters", {}).get(
            "permanent_dir", self.permanent_dir
        )
        return (
            Path(permanent_dir)
            / "p2p_trust_runtime"
            / "report_validation.sqlite"
        )

    @classmethod
    def _has_ignored_evidence(cls, connection: sqlite3.Connection) -> bool:
        """
        Returns True if the analyst ignored at least one evidence of
        this run.

        Parameters:
            connection: connection to the sqlite db of this run.

        Returns:
            False also for the dbs of older slips versions, which have
            no "ignored" column in evidence_reviews.
        """
        if not cls._has_column(connection, "evidence_reviews", "ignored"):
            return False
        ignored_evidence = connection.execute(
            "SELECT 1 FROM evidence_reviews WHERE ignored = 1 LIMIT 1"
        ).fetchone()
        return bool(ignored_evidence)

    @classmethod
    def _build_ignored_evidence_filter_sql(
        cls, connection: sqlite3.Connection, ignored_only: bool = False
    ) -> str:
        """
        Builds the sql condition that hides the evidence the analyst
        ignored, or shows only that evidence. It goes in the WHERE of a
        query on the evidence table.

        Ignoring an evidence only hides it from the lists. Its review,
        its score and the evidence itself stay as they are.

        Parameters:
            connection: connection to the sqlite db of this run.
            ignored_only: True to keep only the ignored evidence, False
                to keep only the evidence that is not ignored.

        Returns:
            the sql condition, without the WHERE.
        """
        if not cls._has_ignored_evidence(connection):
            # nothing is ignored, so skip the subquery
            return "0 = 1" if ignored_only else "1 = 1"
        operator = "IN" if ignored_only else "NOT IN"
        return (
            f"evidence.evidence_id {operator} "
            "(SELECT evidence_id FROM evidence_reviews WHERE ignored = 1)"
        )

    def _get_report_agreement_settings(self) -> dict[str, Any]:
        """
        Reads local_p2p.report_agreement from the config of this run.
        These settings say how much slips trusts a peer more when its
        reports match what we detected ourselves.

        Returns:
            the settings dict, or {} to use the defaults when the config
            has none.
        """
        if not hasattr(self, "output_dir"):
            return {}
        config, _ = self._run_config()
        agreement_settings = (config.get("local_p2p") or {}).get(
            "report_agreement"
        )
        if not isinstance(agreement_settings, dict):
            return {}
        return agreement_settings

    def _build_p2p_feedback_records(
        self,
        connection: sqlite3.Connection,
        entity: str,
        record_id: str,
    ) -> List[Dict[str, Any]]:
        """
        Copies the evidence that is being reviewed into the small
        records the p2p module uses to compare what peers reported with
        what the analyst decided.

        They are copied now, inside the review transaction, because the
        evidence can be deleted by this same review or archived before
        the p2p module reads the review.

        Parameters:
            connection: connection that holds the review transaction.
            entity: "alert" or "evidence".
            record_id: id of the reviewed alert or evidence.

        Returns:
            one record from build_observation_record() for the reviewed
            evidence, or for each evidence of the reviewed alert.
            evidence that can't be used for p2p feedback is left out.
            [] for the dbs of older slips versions, which don't store
            the evidence data.
        """
        if not self._has_column(connection, "evidence", "data"):
            return []
        if entity == "evidence":
            evidence_filter = "evidence_id = ?"
        else:
            evidence_filter = (
                "evidence_id IN (SELECT evidence_id FROM alert_evidence "
                "WHERE alert_id = ?)"
            )
        # used when the evidence doesn't say which network it was seen in
        fallback_network_id = (
            f"run:{getattr(self, 'output_dir', self.sqlite_path)}"
        )
        feedback_records = []
        for evidence_row in connection.execute(
            f"SELECT evidence_id, data FROM evidence WHERE {evidence_filter}",
            (record_id,),
        ):
            evidence = self._loads(evidence_row["data"], {})
            if not isinstance(evidence, dict):
                continue
            evidence.setdefault("id", evidence_row["evidence_id"])
            feedback_record = build_observation_record(
                evidence, fallback_network_id
            )
            if not feedback_record:
                continue
            if self._is_local_evidence_without_network(evidence):
                self._set_network_of_feedback_record(feedback_record)
            feedback_records.append(feedback_record)
        return feedback_records

    def _is_local_evidence_without_network(
        self, evidence: Dict[str, Any]
    ) -> bool:
        """
        Returns True if the network of the given evidence has to be
        looked up, because the evidence does not have it.

        Parameters:
            evidence: evidence dict as it is stored in the evidence
                table.

        Returns:
            True for evidence of our own detectors (not from a peer
            report) that was stored without its detection info. always
            False for a reader that has no output directory (only in
            tests).
        """
        if evidence.get("detection_provenance") or evidence.get("peer_report"):
            return False
        return hasattr(self, "output_dir")

    def _set_network_of_feedback_record(
        self, feedback_record: Dict[str, Any]
    ) -> None:
        """
        Finds the network the ip of a reviewed evidence was in when the
        evidence happened, and sets it in the feedback record of that
        evidence. Without it the p2p module would not know that the same
        ip in two networks is two different hosts.

        Parameters:
            feedback_record: record from build_observation_record().
                network_id and target_key are changed in place when the
                network is known.
        """
        detection = {
            "profile_ip": feedback_record["target"],
            "evidence_time": feedback_record["observed_at"],
        }
        self._add_network_to_detections(
            [detection], "profile_ip", "evidence_time"
        )
        network_id = detection.get("network_id")
        if network_id:
            feedback_record["network_id"] = network_id
            feedback_record["target_key"] = (
                f"{network_id}|{feedback_record['target']}"
            )

    def _get_sqlite_writer_lock(self) -> AbstractContextManager:
        """
        Returns the lock slips takes before it writes to the sqlite db
        of this run. A review holds it while it writes, so it does not
        collide with slips storing flows and evidence.

        Returns:
            a context manager that holds the lock while it is open. it
            holds nothing when the main slips process is not known (the
            run finished or redis can't be read).
        """
        redis_client = getattr(self, "redis", None)
        if redis_client is None:
            return nullcontext()
        try:
            main_pid = redis_client.hget("PIDs", "main")
        except redis.RedisError:
            return nullcontext()
        if isinstance(main_pid, (str, int)) and str(main_pid).isdigit():
            return SQLiteFlock("sqlite_db", int(main_pid)).acquire()
        return nullcontext()

    @staticmethod
    def _has_column(
        connection: sqlite3.Connection, table: str, column: str
    ) -> bool:
        """
        Returns True if a table of the sqlite db has the given column.
        The dbs of older slips versions miss some columns, so the reader
        checks before it uses them.

        Parameters:
            connection: connection to the sqlite db.
            table: name of the table. it is put in the sql as it is, so
                never pass a name that comes from the user.
            column: name of the column.

        Returns:
            False also when the table does not exist.
        """
        return any(
            column_info[1] == column
            for column_info in connection.execute(
                f"PRAGMA table_info({table})"
            )
        )

    @staticmethod
    def _is_valid_review_note(note: Any) -> bool:
        """
        Returns True if the note the analyst wrote with a review can be
        saved.

        Parameters:
            note: the note the browser sent. it is not trusted and can be
                of any type.

        Returns:
            True if note is a string of at most 2000 characters that has
            no control characters other than line breaks and tabs.
        """
        if not isinstance(note, str) or len(note) > 2000:
            return False
        for character in note:
            if ord(character) < 32 and character not in "\n\t":
                return False
            # 127 is the DEL control character
            if ord(character) == 127:
                return False
        return True

    @staticmethod
    def _check_review_status(
        entity: str, payload: Dict[str, Any], note: str
    ) -> tuple[str, str]:
        """
        Checks the status and the verdict of a "review" request.
        Raises a ValueError with a message for the user if one of them
        is unknown or not a string, or if an alert is resolved without
        a note.

        Parameters:
            entity: "alert" or "evidence".
            payload: the json the browser sent.
            note: the note of the review, already checked.

        Returns:
            tuple of the review status and the verdict. the verdict is
            always "" for evidence, because the status of an evidence
            is its verdict.
        """
        status = payload.get("status")
        verdict = ""
        if entity == "alert":
            # an alert can be reviewed without a verdict yet
            verdict = payload.get("verdict", "")
            # the browser can send any json type here. a list or a dict
            # can't be looked up in a set, so check the type first
            if not isinstance(verdict, str):
                raise ValueError("Unknown alert verdict")
            if verdict != "" and verdict not in REVIEW_VERDICTS:
                raise ValueError("Unknown alert verdict")
            allowed_statuses = ALERT_REVIEW_STATUSES
        else:
            allowed_statuses = EVIDENCE_REVIEW_STATUSES
        if not isinstance(status, str) or status not in allowed_statuses:
            raise ValueError("Unknown review status")
        if entity == "alert" and status == "resolved" and not note:
            raise ValueError("Add a note before resolving an alert")
        return status, verdict

    @staticmethod
    def _check_deletion_depth(
        entity: str, payload: Dict[str, Any], note: str
    ) -> str:
        """
        Checks how much a "delete" request wants to delete.
        Raises a ValueError with a message for the user if the depth is
        unknown or not a string, or no reason was given for deleting.

        Parameters:
            entity: "alert" or "evidence".
            payload: the json the browser sent.
            note: the reason for deleting, already checked.

        Returns:
            the depth: "alert" (only for alerts) to delete just the
            alert, "evidence" to also delete the evidence, "flows" to
            also delete the flows of that evidence.
        """
        depth = payload.get("depth")
        if entity == "alert":
            allowed_depths = {"alert", "evidence", "flows"}
        else:
            allowed_depths = {"evidence", "flows"}
        if not isinstance(depth, str) or depth not in allowed_depths:
            raise ValueError("Unknown deletion depth")
        if not note:
            raise ValueError("Add a reason before deleting")
        return depth

    def _check_review_request(
        self, entity: str, payload: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Checks a review request of the browser before anything is
        written. See save_review_action() for what the payload can have.
        Raises a ValueError with a message for the user on the first
        problem found.

        Parameters:
            entity: "alert" or "evidence".
            payload: the json the browser sent. it is not trusted.

        Returns:
            dict with the checked values: id, action, note (without
            spaces around it), status and verdict (set for "review",
            "" otherwise) and depth (set for "delete", "" otherwise).
        """
        if getattr(self, "archive_mode", False):
            raise ValueError("Detection archives are read-only")
        if entity not in {"alert", "evidence"}:
            raise ValueError("Unknown review entity")
        record_id = payload.get("id")
        action = payload.get("action")
        note = payload.get("note", "")
        if not isinstance(record_id, str) or not 1 <= len(record_id) <= 160:
            raise ValueError("Select a valid record")
        if not self._is_valid_review_note(note):
            raise ValueError(
                "Review note must be at most 2000 printable characters"
            )
        review_request = {
            "id": record_id,
            "action": action,
            "note": note.strip(),
            "status": "",
            "verdict": "",
            "depth": "",
        }
        if action == "review":
            review_request["status"], review_request["verdict"] = (
                self._check_review_status(
                    entity, payload, review_request["note"]
                )
            )
        elif action == "ignore":
            is_ignored_flag_valid = isinstance(payload.get("ignored"), bool)
            if entity != "evidence" or not is_ignored_flag_valid:
                raise ValueError("Choose whether to ignore this evidence")
        elif action == "delete":
            review_request["depth"] = self._check_deletion_depth(
                entity, payload, review_request["note"]
            )
        else:
            raise ValueError("Unknown review action")
        return review_request

    def _attach_web_history(self, connection: sqlite3.Connection) -> bool:
        """
        Attaches the web history db to the connection of a review as
        "web_history". A flow that the review deletes is then removed
        from the flow index of the web interface in the same
        transaction.

        Parameters:
            connection: connection to the sqlite db of this run.

        Returns:
            True if the db was attached, False when this reader has no
            web history db.
        """
        history_path = getattr(self, "history_path", None)
        if not history_path or not Path(history_path).exists():
            return False
        connection.execute(
            "ATTACH DATABASE ? AS web_history", (str(history_path),)
        )
        return True

    @classmethod
    def _create_review_tables(cls, connection: sqlite3.Connection) -> None:
        """
        Creates the tables that keep the reviews in the sqlite db of
        this run when they are missing. Also adds the columns that the
        dbs of older slips versions don't have: alert_reviews.verdict
        and evidence_reviews.ignored.

        Parameters:
            connection: connection that holds the review transaction.
        """
        connection.execute(
            "CREATE TABLE IF NOT EXISTS alert_reviews ("
            "alert_id TEXT PRIMARY KEY, status TEXT NOT NULL, "
            "note TEXT NOT NULL DEFAULT '', updated_at REAL NOT NULL, "
            "verdict TEXT NOT NULL DEFAULT '')"
        )
        if not cls._has_column(connection, "alert_reviews", "verdict"):
            connection.execute(
                "ALTER TABLE alert_reviews "
                "ADD COLUMN verdict TEXT NOT NULL DEFAULT ''"
            )
        connection.execute(
            "CREATE TABLE IF NOT EXISTS evidence_reviews ("
            "evidence_id TEXT PRIMARY KEY, status TEXT NOT NULL, "
            "note TEXT NOT NULL DEFAULT '', updated_at REAL NOT NULL)"
        )
        if not cls._has_column(connection, "evidence_reviews", "ignored"):
            connection.execute(
                "ALTER TABLE evidence_reviews "
                "ADD COLUMN ignored INTEGER NOT NULL DEFAULT 0"
            )
        # only the ignored evidence is indexed, the lists look it up
        # on every query
        connection.execute(
            "CREATE INDEX IF NOT EXISTS evidence_ignored_idx "
            "ON evidence_reviews(evidence_id) WHERE ignored = 1"
        )

    @staticmethod
    def _save_review_status(
        connection: sqlite3.Connection,
        entity: str,
        review_request: Dict[str, Any],
        keep_saved_note: bool,
    ) -> Dict[str, Any]:
        """
        Saves the review status of one alert or evidence, replacing the
        review it had before.

        Parameters:
            connection: connection that holds the review transaction.
            entity: "alert" or "evidence".
            review_request: the checked request from
                _check_review_request().
            keep_saved_note: True when the browser sent no note at all.
                the note that is already saved is then kept, so changing
                only the status does not erase it.

        Returns:
            dict with the id, status and note that were saved, plus the
            verdict for an alert.
        """
        record_id = review_request["id"]
        status = review_request["status"]
        note = review_request["note"]
        if keep_saved_note:
            saved_review = connection.execute(
                f"SELECT note FROM {entity}_reviews WHERE {entity}_id = ?",
                (record_id,),
            ).fetchone()
            if saved_review:
                note = saved_review["note"]
        if entity != "alert":
            connection.execute(
                "INSERT INTO evidence_reviews "
                "(evidence_id, status, note, updated_at) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(evidence_id) DO UPDATE SET "
                "status = excluded.status, note = excluded.note, "
                "updated_at = excluded.updated_at",
                (record_id, status, note, time.time()),
            )
            return {"id": record_id, "status": status, "note": note}
        verdict = review_request["verdict"]
        connection.execute(
            "INSERT INTO alert_reviews "
            "(alert_id, status, note, updated_at, verdict) "
            "VALUES (?, ?, ?, ?, ?) ON CONFLICT(alert_id) DO UPDATE SET "
            "status = excluded.status, note = excluded.note, "
            "updated_at = excluded.updated_at, verdict = excluded.verdict",
            (record_id, status, note, time.time(), verdict),
        )
        return {
            "id": record_id,
            "status": status,
            "note": note,
            "verdict": verdict,
        }

    @staticmethod
    def _unlink_record_from_alerts(
        connection: sqlite3.Connection, entity: str, record_id: str
    ) -> List[str]:
        """
        Does the first step of deleting an alert or an evidence.

        For an alert it deletes the alert, its review and its links to
        its evidence. The evidence itself is not deleted here.
        For an evidence it removes the evidence from the alerts that
        have it.

        Parameters:
            connection: connection that holds the review transaction.
            entity: "alert" or "evidence".
            record_id: id of the alert or evidence.

        Returns:
            ids of the evidence that can be deleted next: the evidence
            the alert had, or the evidence itself.
        """
        if entity != "alert":
            connection.execute(
                "DELETE FROM alert_evidence WHERE evidence_id = ?",
                (record_id,),
            )
            return [record_id]
        evidence_ids = [
            str(evidence_row[0])
            for evidence_row in connection.execute(
                "SELECT evidence_id FROM alert_evidence WHERE alert_id = ?",
                (record_id,),
            ).fetchall()
        ]
        connection.execute(
            "DELETE FROM alert_evidence WHERE alert_id = ?", (record_id,)
        )
        connection.execute(
            "DELETE FROM alerts WHERE alert_id = ?", (record_id,)
        )
        connection.execute(
            "DELETE FROM alert_reviews WHERE alert_id = ?", (record_id,)
        )
        return evidence_ids

    @staticmethod
    def _delete_evidence(
        connection: sqlite3.Connection, evidence_id: str
    ) -> List[str]:
        """
        Deletes one evidence together with its review and its links to
        flows. The flows are not deleted here.

        Parameters:
            connection: connection that holds the review transaction.
            evidence_id: id of the evidence.

        Returns:
            uids of the flows the evidence was linked to.
        """
        flow_uids = [
            str(flow_row[0])
            for flow_row in connection.execute(
                "SELECT uid FROM evidence_flows WHERE evidence_id = ?",
                (evidence_id,),
            ).fetchall()
        ]
        connection.execute(
            "DELETE FROM evidence_flows WHERE evidence_id = ?",
            (evidence_id,),
        )
        connection.execute(
            "DELETE FROM evidence WHERE evidence_id = ?", (evidence_id,)
        )
        connection.execute(
            "DELETE FROM evidence_reviews WHERE evidence_id = ?",
            (evidence_id,),
        )
        return flow_uids

    @staticmethod
    def _delete_unused_flows(
        connection: sqlite3.Connection,
        flow_uids: List[str],
        is_history_attached: bool,
    ) -> int:
        """
        Deletes the given flows from the flows and altflows tables,
        except the flows that another evidence is still linked to. When
        the web history db is attached, the flows are removed from its
        flow index too.

        Parameters:
            connection: connection that holds the review transaction.
            flow_uids: uids of the flows of a deleted evidence.
            is_history_attached: True if _attach_web_history() attached
                the web history db.

        Returns:
            number of rows deleted from flows and altflows.
        """
        deleted_flows_count = 0
        for flow_uid in flow_uids:
            is_used_by_other_evidence = connection.execute(
                "SELECT 1 FROM evidence_flows WHERE uid = ? LIMIT 1",
                (flow_uid,),
            ).fetchone()
            if is_used_by_other_evidence:
                continue
            for flow_table in ("flows", "altflows"):
                deleted_flows_count += connection.execute(
                    f"DELETE FROM {flow_table} WHERE uid = ?", (flow_uid,)
                ).rowcount
            if is_history_attached:
                connection.execute(
                    "DELETE FROM web_history.flow_index WHERE uid = ?",
                    (flow_uid,),
                )
        return deleted_flows_count

    def _delete_reviewed_record(
        self,
        connection: sqlite3.Connection,
        entity: str,
        review_request: Dict[str, Any],
        is_history_attached: bool,
    ) -> tuple[Dict[str, Any], List[str]]:
        """
        Deletes an alert or an evidence from the sqlite db of this run,
        as deep as the analyst asked for.

        An evidence that another alert still has is kept, and so is a
        flow that another evidence is still linked to. Every deletion is
        written to the review_deletions table with the reason the
        analyst gave.

        Parameters:
            connection: connection that holds the review transaction.
            entity: "alert" or "evidence".
            review_request: the checked request from
                _check_review_request(). its depth says how much to
                delete and its note is the reason.
            is_history_attached: True if _attach_web_history() attached
                the web history db.

        Returns:
            tuple of
            - the answer for the browser: dict with id, deleted (True),
              depth, evidence_removed, flows_removed and
              shared_preserved (how many evidence were kept because
              another alert has them).
            - the ids of the evidence that were deleted.
        """
        record_id = review_request["id"]
        depth = review_request["depth"]
        evidence_ids = self._unlink_record_from_alerts(
            connection, entity, record_id
        )
        deleted_evidence_ids: List[str] = []
        deleted_flows_count = 0
        kept_evidence_count = 0
        if depth != "alert":
            for evidence_id in evidence_ids:
                is_used_by_other_alert = connection.execute(
                    "SELECT 1 FROM alert_evidence "
                    "WHERE evidence_id = ? LIMIT 1",
                    (evidence_id,),
                ).fetchone()
                if is_used_by_other_alert:
                    kept_evidence_count += 1
                    continue
                flow_uids = self._delete_evidence(connection, evidence_id)
                deleted_evidence_ids.append(evidence_id)
                if depth == "flows":
                    deleted_flows_count += self._delete_unused_flows(
                        connection, flow_uids, is_history_attached
                    )
        deletion_summary = {
            "id": record_id,
            "deleted": True,
            "depth": depth,
            "evidence_removed": len(deleted_evidence_ids),
            "flows_removed": deleted_flows_count,
            "shared_preserved": kept_evidence_count,
        }
        self._log_review_deletion(
            connection, entity, review_request["note"], deletion_summary
        )
        return deletion_summary, deleted_evidence_ids

    @staticmethod
    def _log_review_deletion(
        connection: sqlite3.Connection,
        entity: str,
        reason: str,
        deletion_summary: Dict[str, Any],
    ) -> None:
        """
        Adds a row to the review_deletions table of the sqlite db of
        this run, so there is a record of what the analyst deleted,
        when and why. The table is created when it is missing.

        Parameters:
            connection: connection that holds the review transaction.
            entity: "alert" or "evidence".
            reason: the note the analyst wrote for the deletion.
            deletion_summary: the answer for the browser that
                _delete_reviewed_record() built.
        """
        connection.execute(
            "CREATE TABLE IF NOT EXISTS review_deletions ("
            "entity TEXT NOT NULL, record_id TEXT NOT NULL, "
            "depth TEXT NOT NULL, note TEXT NOT NULL, "
            "deleted_at REAL NOT NULL, "
            "evidence_removed INTEGER NOT NULL, "
            "flows_removed INTEGER NOT NULL, "
            "shared_preserved INTEGER NOT NULL)"
        )
        connection.execute(
            "INSERT INTO review_deletions VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                entity,
                deletion_summary["id"],
                deletion_summary["depth"],
                reason,
                time.time(),
                deletion_summary["evidence_removed"],
                deletion_summary["flows_removed"],
                deletion_summary["shared_preserved"],
            ),
        )

    @staticmethod
    def _get_p2p_feedback_verdict(
        entity: str,
        review_request: Dict[str, Any],
        feedback_records: List[Dict[str, Any]],
    ) -> Any:
        """
        Returns the verdict the p2p module gets for a review. The p2p
        module uses it to learn which peers reported the same thing the
        analyst confirmed.

        Parameters:
            entity: "alert" or "evidence".
            review_request: the checked request from
                _check_review_request().
            feedback_records: records of the reviewed evidence from
                _build_p2p_feedback_records().

        Returns:
            the verdict of the alert or the status of the evidence.
            "" when the request is not a review, which takes back the
            verdict given before.
            "inconclusive" when an alert with evidence of more than one
            type is marked as a true positive, because that does not
            say which of its evidence was right.
        """
        if review_request["action"] != "review":
            return ""
        if entity != "alert":
            return review_request["status"]
        verdict = review_request["verdict"]
        if verdict == "true_positive":
            evidence_types = {
                feedback_record["evidence_type"]
                for feedback_record in feedback_records
            }
            if len(evidence_types) > 1:
                return "inconclusive"
        return verdict

    @staticmethod
    def _save_ignored_flag(
        connection: sqlite3.Connection, evidence_id: str, ignored: bool
    ) -> None:
        """
        Saves that the analyst ignored one evidence, or stopped ignoring
        it. The review status of the evidence is not changed. An
        evidence with no review yet gets the "unreviewed" status.

        Parameters:
            connection: connection that holds the review transaction.
            evidence_id: id of the evidence.
            ignored: True to hide the evidence from the lists, False to
                show it again.
        """
        connection.execute(
            "INSERT INTO evidence_reviews "
            "(evidence_id, status, updated_at, ignored) "
            "VALUES (?, 'unreviewed', ?, ?) ON CONFLICT(evidence_id) "
            "DO UPDATE SET ignored = excluded.ignored",
            (evidence_id, time.time(), int(ignored)),
        )

    def _write_review_or_deletion(
        self,
        connection: sqlite3.Connection,
        entity: str,
        review_request: Dict[str, Any],
        feedback_records: List[Dict[str, Any]],
        keep_saved_note: bool,
        is_history_attached: bool,
    ) -> tuple[Dict[str, Any], Any]:
        """
        Writes a "review" or a "delete" request to the sqlite db of this
        run, and queues it for the p2p module in the same transaction,
        so the p2p module can't miss a review that was saved.

        Parameters:
            connection: connection that holds the review transaction.
            entity: "alert" or "evidence".
            review_request: the checked request from
                _check_review_request().
            feedback_records: records of the reviewed evidence from
                _build_p2p_feedback_records().
            keep_saved_note: True when the browser sent no note, see
                _save_review_status().
            is_history_attached: True if _attach_web_history() attached
                the web history db.

        Returns:
            tuple of the answer for the browser, and the verdict that
            was queued for the p2p module.
        """
        deleted_evidence_ids: List[str] = []
        if review_request["action"] == "review":
            saved_review = self._save_review_status(
                connection, entity, review_request, keep_saved_note
            )
            reviewed_records = feedback_records
        else:
            saved_review, deleted_evidence_ids = self._delete_reviewed_record(
                connection, entity, review_request, is_history_attached
            )
            # a deletion takes back what was said about the evidence,
            # it does not say anything new about it
            reviewed_records = []
        feedback_verdict = self._get_p2p_feedback_verdict(
            entity, review_request, feedback_records
        )
        queue_review_event(
            connection,
            f"{entity}:{review_request['id']}",
            feedback_verdict,
            reviewed_records,
            deleted_evidence_ids,
        )
        return saved_review, feedback_verdict

    def _apply_p2p_feedback(
        self,
        saved_review: Dict[str, Any],
        entity: str,
        review_request: Dict[str, Any],
        feedback_verdict: Any,
    ) -> None:
        """
        Makes the p2p module use the review that was just saved, instead
        of waiting for the p2p module to pick it up later. The outcome
        is added to the answer for the browser.

        Parameters:
            saved_review: the answer for the browser. changed in place:
                p2p_feedback is set to "applied", or to "pending" when
                it could not be applied now (it stays queued for the
                p2p module). p2p_feedback_note is set when the user
                should know the review did not count as a true
                positive for p2p.
            entity: "alert" or "evidence".
            review_request: the checked request from
                _check_review_request().
            feedback_verdict: what _get_p2p_feedback_verdict() returned.
        """
        try:
            validator = ReportValidator(
                self._get_report_validation_db_path(),
                self._get_report_agreement_settings(),
            )
            validator.apply_queued_web_reviews(self.sqlite_path)
            saved_review["p2p_feedback"] = "applied"
            was_true_positive_not_counted = (
                feedback_verdict == "inconclusive"
                and entity == "alert"
                and review_request["verdict"] == "true_positive"
            )
            if was_true_positive_not_counted:
                saved_review["p2p_feedback_note"] = (
                    "Review saved. This alert contains several evidence "
                    "types; review individual evidence to confirm each "
                    "detector for P2P learning."
                )
        except (sqlite3.Error, OSError):
            saved_review["p2p_feedback"] = "pending"

    def save_review_action(
        self, entity: str, payload: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Saves what the analyst decided about one alert or one evidence
        in the web interface. There are three actions:
        - "review" sets its review status and a note (and the verdict
          of an alert).
        - "ignore" hides one evidence from the lists, or shows it again.
        - "delete" deletes the alert or the evidence from the db of this
          run and, when asked, its evidence and their flows too.

        Everything is written to the sqlite db of this run in one
        transaction, while holding the lock slips takes to write to
        that db, so a review is saved completely or not at all.

        A review or a deletion is also queued for the p2p module in the
        same transaction, and applied to it right after, so slips
        learns which peers reported what the analyst confirmed.

        Raises a ValueError with a message for the user when the request
        is invalid, the alert or evidence is gone, or this reader shows
        an archive (archives are read-only).

        Parameters:
            entity: "alert" or "evidence".
            payload: the json the browser sent. it is not trusted. it
                can have:
                id: id of the alert or evidence, at most 160 characters.
                action: "review", "ignore" or "delete".
                note: text of at most 2000 characters. needed to resolve
                    an alert and to delete.
                status: for "review". an alert can be active, in_review
                    or resolved. an evidence can be unreviewed,
                    in_review, true_positive, false_positive,
                    expected_behavior or inconclusive.
                verdict: for the "review" of an alert: "",
                    true_positive, false_positive, expected_behavior or
                    inconclusive.
                ignored: for "ignore", True or False.
                depth: for "delete", how much to delete: "alert" (only
                    the alert), "evidence" (the evidence too) or "flows"
                    (the flows of that evidence too).

        Returns:
            for "review": dict with id, status and note, plus verdict
            for an alert.
            for "ignore": dict with id and ignored.
            for "delete": dict with id, deleted, depth, evidence_removed,
            flows_removed and shared_preserved.
            "review" and "delete" also have p2p_feedback ("applied" or
            "pending") when the evidence can be used by the p2p module.
        """
        review_request = self._check_review_request(entity, payload)
        record_id = review_request["id"]
        action = review_request["action"]
        records_table = "alerts" if entity == "alert" else "evidence"
        connection = sqlite3.connect(str(self.sqlite_path), timeout=15)
        connection.row_factory = sqlite3.Row
        writer_lock = ExitStack()
        try:
            writer_lock.enter_context(self._get_sqlite_writer_lock())
            connection.execute("PRAGMA busy_timeout=100")
            is_history_attached = self._attach_web_history(connection)
            connection.execute("BEGIN IMMEDIATE")
            record_exists = connection.execute(
                f"SELECT 1 FROM {records_table} WHERE {entity}_id = ?",
                (record_id,),
            ).fetchone()
            if not record_exists:
                raise ValueError("Record no longer exists")
            # copied before anything is written, a deletion removes the
            # evidence they are made from
            feedback_records: List[Dict[str, Any]] = []
            if action != "ignore":
                feedback_records = self._build_p2p_feedback_records(
                    connection, entity, record_id
                )
            self._create_review_tables(connection)
            if action == "ignore":
                self._save_ignored_flag(
                    connection, record_id, payload["ignored"]
                )
                connection.commit()
                return {"id": record_id, "ignored": payload["ignored"]}
            saved_review, feedback_verdict = self._write_review_or_deletion(
                connection,
                entity,
                review_request,
                feedback_records,
                keep_saved_note="note" not in payload,
                is_history_attached=is_history_attached,
            )
            connection.commit()
            writer_lock.close()
            if feedback_records:
                self._apply_p2p_feedback(
                    saved_review, entity, review_request, feedback_verdict
                )
            if action == "delete" and review_request["depth"] == "flows":
                # give the space of the deleted flows back to the disk
                with self._get_sqlite_writer_lock():
                    connection.execute("PRAGMA incremental_vacuum(1000)")
            return saved_review
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()
            writer_lock.close()

    @staticmethod
    def _table_exists(connection: sqlite3.Connection, table: str) -> bool:
        """Check whether a SQLite table exists."""
        row = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            (table,),
        ).fetchone()
        return bool(row)

    @staticmethod
    def _normalized_path(value: str) -> str:
        """Normalize a relative run path for identity comparisons."""
        return Path(value).as_posix().rstrip("/")

    def validate_run_identity(self) -> Dict[str, Any]:
        """
        Ensure Redis and SQLite belong to this configured run.

        Returns:
            Current identity details.

        Raises:
            RunMismatchError: Redis advertises another output directory.
        """
        analysis = self.redis.hgetall("analysis")
        actual = str(analysis.get("output_dir", ""))
        expected = self._normalized_path(str(self.output_dir))
        if not actual:
            raise RunMismatchError(
                f"Web server expects {expected}, but Redis does not advertise "
                "an analysis output directory."
            )
        if self._normalized_path(actual) != expected:
            raise RunMismatchError(
                f"Web server expects {expected}, but Redis serves {actual}."
            )
        return {
            "output_dir": str(self.output_dir),
            "redis_output_dir": actual,
            "redis_port": self.redis_port,
            "name": analysis.get("name", self.output_dir.name),
            "input_type": analysis.get("input_type", ""),
            "analysis_start": analysis.get("analysis_start", ""),
            "analysis_end": analysis.get("analysis_end", ""),
        }

    @staticmethod
    def _is_running_interface_capture(analysis: Dict[str, Any]) -> bool:
        """
        Returns True if slips is capturing from an interface right now.
        Only then there is a current network to show.

        Parameters:
            analysis: the "analysis" hash of this run from redis.

        Returns:
            False for pcaps, files and stdin, and for an interface
            capture that already ended.
        """
        if analysis.get("input_type") != "interface":
            return False
        return not analysis.get("analysis_end")

    def _get_current_connection_start(self) -> Optional[float]:
        """
        Returns when the current network connection of slips started.
        The browser uses it to know from when "this connection" counts.

        When slips captures from several interfaces this is the oldest
        of their starts. The queries of a request still use the start of
        each interface for the data of that interface.

        Returns:
            unix timestamp in seconds. None for a saved run, when slips
            is not capturing from an interface now and when no interface
            is connected.
        """
        if getattr(self, "saved_view", False):
            return None
        analysis = self.redis.hgetall("analysis")
        if not self._is_running_interface_capture(analysis):
            return None
        return min(
            (
                interface_network_filter.connection_start
                for _, interface_network_filter in self._get_network_filter_of_each_interface()
                if interface_network_filter.connection_start is not None
            ),
            default=None,
        )

    def _has_network_filter(self, query: Dict[str, List[str]]) -> bool:
        """
        Returns True if the data of this request is limited to some
        networks.

        Parameters:
            query: query string values of the request.

        Returns:
            True if this reader was made for a network selection by
            _get_reader_for_requested_networks(), or the query asks for the
            current network or connection. always False for archives and saved
            runs, they are never filtered by network.
        """
        is_showing_old_data = getattr(self, "archive_mode", False) or getattr(
            self, "saved_view", False
        )
        if is_showing_old_data:
            return False
        if getattr(self, "_active_network_filter", None):
            return True
        return self._query_value(query, "network") in {"current", "connection"}

    def _get_start_time_for_network_filter(
        self, query: Dict[str, List[str]], start: Optional[float]
    ) -> Optional[float]:
        """
        Returns the time from which a query may show data, once the
        network filter of the request is applied to the start of its
        time range.

        - with no network filter the start is returned as it is.
        - "current network" keeps the time range. which rows are of
          that network is decided by the network views, not by time.
        - "current connection" shows nothing older than the start of
          the connection.
        - when no network is connected, nothing can be shown.

        Parameters:
            query: query string values of the request.
            start: start of the selected time range as a unix timestamp
                in seconds. None when the range has no start.

        Returns:
            unix timestamp in seconds to use as the start. None only
            when there is no network filter and start is None.
            float("inf") makes the query show nothing.
        """
        if not self._has_network_filter(query):
            return start
        network_selection = getattr(self, "_active_network_filter", None)
        if network_selection is None:
            input_type = self.redis.hget("analysis", "input_type")
            is_other_input_type = (
                isinstance(input_type, str)
                and input_type
                and input_type != "interface"
            )
            if is_other_input_type:
                # a pcap or a file has no networks to filter by
                return start
        if network_selection and not getattr(self, "_connection_only", False):
            if network_selection.network_id == "unavailable":
                return float("inf")
            return max(start or 0.0, 0.0)
        if network_selection:
            network_start = network_selection.connection_start
        else:
            network_start = self._get_current_connection_start()
        if network_start is None:
            return float("inf")
        return max(start or 0.0, network_start)

    def identity(
        self, query: Optional[Dict[str, List[str]]] = None
    ) -> Dict[str, Any]:
        """
        Returns what the browser has to know about this web server and
        the run it shows: which run it is, so a page that was left open
        notices when the server now shows another run, what this server
        version can do, and the networks slips is connected to.

        Parameters:
            query: query string values of the request. title_alerts=1
                also asks for the number of alerts to show in the title
                of the browser tab. the filters of the alerts page can
                come in the same query.

        Returns:
            dict with service, pid, the features this server supports,
            current_networks, current_network_start, current_network
            and what validate_run_identity() returns. alert_count is
            added when it was asked for.
        """
        header_network = self._get_header_networks(refresh=True)
        run_identity = {
            "service": "slips-web-interface",
            "pid": os.getpid(),
            "review_actions": True,
            "network_filter_supported": not getattr(self, "saved_view", False),
            "network_scope_version": 3,
            "current_networks": header_network.get("networks", []),
            "device_view_supported": True,
            "current_network_start": self._get_current_connection_start(),
            "current_network": header_network,
            **self.validate_run_identity(),
        }
        if self._query_value(query or {}, "title_alerts") == "1":
            run_identity["alert_count"] = self._count_alerts_for_title(
                query or {}
            )
        return run_identity

    def _count_alerts_for_title(
        self, query: Dict[str, List[str]]
    ) -> Optional[int]:
        """
        Counts the alerts for the number shown in the title of the
        browser tab.

        It counts the open alerts of the current connection, grouped by
        host like the alerts page groups them. The filters of the
        alerts page that come in the query replace the "open" and
        "current connection" defaults.

        When the alerts page is showing an archive, the alerts of that
        archive are counted without the network filters, because an
        archive is never filtered by network.

        Parameters:
            query: query string values of the request.

        Returns:
            the number of matching alerts, or None when the db can't be
            read.
        """
        try:
            count_query = {
                "range": ["connection"],
                "review": ["open"],
                **query,
                "group": ["host"],
                "count_only": ["1"],
            }
            count_reader = self
            archive_name = self._query_value(count_query, "alert_archive")
            if archive_name:
                count_reader = self.get_reader_for_archive(
                    archive_name, context=True
                )
                for network_filter in ("network", "network_id", "interface"):
                    count_query.pop(network_filter, None)
            return count_reader.alerts(count_query)["matching_total"]
        except (sqlite3.Error, OSError):
            return None

    def _read_header_network_states(
        self, interface_names: List[str]
    ) -> List[Dict[str, Any]]:
        """
        Reads from redis the network state slips saved for each of the
        given capture interfaces.

        Parameters:
            interface_names: names of the capture interfaces.

        Returns:
            one dict per interface: its saved network state plus
            "interface", the name of the interface. only "interface"
            when slips saved nothing usable for it.
        """
        network_states = []
        for interface_name in interface_names:
            saved_state = self._loads(
                self.redis.hget("network_states", interface_name), {}
            )
            if not isinstance(saved_state, dict):
                saved_state = {}
            network_states.append({**saved_state, "interface": interface_name})
        return network_states

    def _refresh_header_network_states(
        self,
        analysis: Dict[str, Any],
        interface_names: List[str],
        network_states: List[Dict[str, Any]],
        host_addresses: Dict[str, List[str]],
    ) -> List[Dict[str, Any]]:
        """
        Replaces the network states saved in redis with what the
        computer reports now, for the interfaces whose ips changed
        since slips saved them. See _refresh_outdated_network_states().

        Asking the computer is slow and the pages ask all the time, so
        the answer is reused for 5 seconds while the saved states and
        the ips stay the same.

        Parameters:
            analysis: the "analysis" hash of this run from redis.
            interface_names: names of the capture interfaces.
            network_states: what _read_header_network_states() returned.
            host_addresses: the ips this computer has now on those
                interfaces, from _interface_addresses().

        Returns:
            the network states to show, one dict per interface.
        """
        states_version = (
            json.dumps(network_states, sort_keys=True),
            json.dumps(host_addresses, sort_keys=True),
        )
        cache_lock = self.__dict__.setdefault(
            "_header_network_lock", threading.Lock()
        )
        with cache_lock:
            cached_states = getattr(self, "_header_network_snapshot", None)
            is_cache_usable = (
                cached_states
                and cached_states[0] == states_version
                and time.monotonic() - cached_states[1] < 5
            )
            if is_cache_usable:
                return cached_states[2]
            refreshed_states = self._refresh_outdated_network_states(
                {**analysis, "interface": ",".join(interface_names)},
                network_states,
                host_addresses,
            )
            self._header_network_snapshot = (
                states_version,
                time.monotonic(),
                refreshed_states,
            )
            return refreshed_states

    def _build_header_network_entries(
        self, network_states: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """
        Builds what the header shows for each capture interface from
        its network state.

        Parameters:
            network_states: one network state dict per interface, each
                with "interface".

        Returns:
            one dict per interface: its network state plus name (the
            name the user gave to the network, "" when the interface is
            not connected), connection_start (unix seconds, None when
            not connected) and host_addresses (the ips this computer
            has on the interface now).
        """
        try:
            network_states = self._add_names_to_network_states(network_states)
        except sqlite3.Error:
            # show the networks without the names the user gave them
            pass
        connection_starts = {
            interface_name: interface_network_filter.connection_start
            for interface_name, interface_network_filter in self._get_network_filter_of_each_interface()
        }
        networks = []
        for network_state in network_states:
            interface_name = network_state["interface"]
            network = dict(network_state)
            if not network_state.get("connected"):
                # the state can still have the name of the network the
                # interface was on before
                network["name"] = ""
            network["connection_start"] = connection_starts.get(interface_name)
            network["host_addresses"] = self._interface_addresses(
                interface_name
            )
            networks.append(network)
        return networks

    @staticmethod
    def _combine_header_networks(
        interface_names: List[str],
        networks: List[Dict[str, Any]],
        host_addresses: Dict[str, List[str]],
    ) -> Dict[str, Any]:
        """
        Builds the one dict the header reads from the entries of all
        the capture interfaces.

        Parameters:
            interface_names: names of the capture interfaces.
            networks: what _build_header_network_entries() returned.
            host_addresses: the ips this computer has now on all the
                capture interfaces.

        Returns:
            with one interface: its entry plus "networks", a list with
            that same entry.
            with several: dict with interface (their names joined by
            commas), connected (True if any of them is), name (the
            names of the connected networks joined by " · "),
            host_addresses and networks.
        """
        if len(networks) == 1:
            return {**networks[0], "networks": networks}
        # a network with no name is shown by its subnet, or by the name
        # of its interface
        connected_network_names = dict.fromkeys(
            network.get("name")
            or network.get("local_network")
            or network["interface"]
            for network in networks
            if network.get("connected")
        )
        return {
            "interface": ",".join(interface_names),
            "connected": any(network.get("connected") for network in networks),
            "name": " · ".join(connected_network_names),
            "host_addresses": host_addresses,
            "networks": networks,
        }

    def _get_header_networks(self, refresh: bool = False) -> Dict[str, Any]:
        """
        Returns the networks slips is capturing from right now. The
        header of every page and the network selectors show them.

        Parameters:
            refresh: True to check that the network settings saved in
                redis still match the ips this computer has now, and to
                read them again from the computer when they don't.
                slips can take a while to notice that the network
                changed.

        Returns:
            dict described in _combine_header_networks(). {} for a
            saved run, when slips is not capturing from an interface
            now and when no capture interface is known.
        """
        if getattr(self, "saved_view", False):
            return {}
        analysis = self.redis.hgetall("analysis")
        if not self._is_running_interface_capture(analysis):
            return {}
        interface_names = self._get_capture_interface_names(analysis)
        if not interface_names:
            return {}
        network_states = self._read_header_network_states(interface_names)
        host_addresses = self._interface_addresses(",".join(interface_names))
        if refresh:
            network_states = self._refresh_header_network_states(
                analysis, interface_names, network_states, host_addresses
            )
        networks = self._build_header_network_entries(network_states)
        return self._combine_header_networks(
            interface_names, networks, host_addresses
        )

    @filter_by_selected_network
    def count_live_alerts_and_hosts(
        self, query: Optional[Dict[str, List[str]]] = None
    ) -> Dict[str, int]:
        """
        Counts the open alerts and the hosts of the last hour, for the
        counters the pages keep updating. They are counted the same way
        the "live" time filter of the alerts page and of the hosts page
        counts them.

        Parameters:
            query: query string values of the request. it can have:
                network: "current" or "connection" to count only the
                    current network or connection.
                counts: "alerts" to count only the alerts. the hosts
                    are slower to count.
                device: "1" to count devices instead of ips, so the
                    ips of one machine count once.

        Returns:
            dict with alerts and hosts. only alerts when counts=alerts.
        """
        query = query or {}
        live_query = {"range": ["live"]}
        wanted_network = self._query_value(query, "network")
        if wanted_network in {"current", "connection"}:
            live_query["network"] = [wanted_network]
        # for traffic that is read as it happens, the last hour ends
        # now. for anything else it ends at the newest stored event.
        input_type = str(
            self.redis.hget("analysis", "input_type") or ""
        ).lower()
        is_showing_old_data = getattr(self, "saved_view", False) or getattr(
            self, "archive_mode", False
        )
        uses_current_time = (
            input_type in {"interface", "stdin", "cyst"}
            and not is_showing_old_data
        )
        alerts_count = self._count_live_alerts(live_query, uses_current_time)
        if self._query_value(query, "counts") == "alerts":
            return {"alerts": alerts_count}
        hosts_count = self._count_live_hosts(
            live_query,
            uses_current_time,
            count_devices=self._query_value(query, "device") == "1",
        )
        return {"alerts": alerts_count, "hosts": hosts_count}

    def _count_live_alerts(
        self, live_query: Dict[str, List[str]], uses_current_time: bool
    ) -> int:
        """
        Counts the alerts of the last hour that are still open (not
        resolved by the analyst).

        Parameters:
            live_query: query with range=live and the network filter of
                the request, if it has one.
            uses_current_time: True when the last hour ends now, False
                when it ends at the newest alert.

        Returns:
            number of open alerts.
        """
        with self._connect_sqlite() as connection:
            newest_alert_time = None
            if not uses_current_time:
                newest_alert_time = connection.execute(
                    "SELECT MAX(CAST(alert_time AS REAL)) FROM alerts"
                ).fetchone()[0]
            range_start, range_end, _ = self._time_bounds(
                live_query, newest_alert_time
            )
            range_start = self._get_start_time_for_network_filter(
                live_query, range_start
            )
            open_alerts_filter = self._build_review_filter_sql(
                connection, "alert", "open", "alerts"
            )
            alerts_count = connection.execute(
                "SELECT COUNT(*) FROM alerts "
                "WHERE alert_time BETWEEN ? AND ? AND " + open_alerts_filter,
                (range_start, range_end),
            ).fetchone()[0]
        return int(alerts_count)

    def _count_live_hosts(
        self,
        live_query: Dict[str, List[str]],
        uses_current_time: bool,
        count_devices: bool,
    ) -> int:
        """
        Counts the hosts that were seen in the last hour.

        Parameters:
            live_query: query with range=live and the network filter of
                the request, if it has one.
            uses_current_time: True when the last hour ends now, False
                when it ends at the newest thing slips stored about a
                host.
            count_devices: True to count the ips of one machine (same
                mac) as one host.

        Returns:
            number of hosts, or of devices.
        """
        with self._connect_to_history_db() as history:
            newest_host_time = None
            if not uses_current_time:
                newest_host_time = self._get_latest_host_event_time(history)
                if not newest_host_time:
                    newest_host_time = history.execute(
                        "SELECT MAX(observed_at) FROM host_snapshots"
                    ).fetchone()[0]
            range_start, range_end, _ = self._time_bounds(
                live_query, newest_host_time
            )
            range_start = self._get_start_time_for_network_filter(
                live_query, range_start
            )
            is_limited_to_network = self._query_value(
                live_query, "network"
            ) in {"current", "connection"}
            if is_limited_to_network:
                self._attach_run_db_to_history(history)
            last_seen_sql = self._build_host_last_seen_sql(
                history, is_limited_to_network
            )
            active_ips_sql = self._build_live_host_candidates_sql(
                history, is_limited_to_network
            )
            host_rows = history.execute(
                "SELECT hs.ip FROM host_snapshots hs "
                f"WHERE hs.ip IN ({active_ips_sql}) "
                f"AND {last_seen_sql} BETWEEN :live_start AND :live_end",
                {"live_start": range_start, "live_end": range_end},
            ).fetchall()
            if not count_devices:
                return len(host_rows)
            device_keys = self._map_ips_to_device_keys()
            devices = {
                device_keys.get(str(host_row["ip"]), str(host_row["ip"]))
                for host_row in host_rows
            }
            return len(devices)

    def _build_live_host_candidates_sql(
        self,
        connection: sqlite3.Connection,
        limited_to_network: bool,
    ) -> str:
        """
        Builds the SQL that lists the IPs that did something in the "live"
        time range: a flow, a host update, an evidence or an alert.
        Callers put it inside "hs.ip IN (...)" so the slower last-seen check
        only runs for these IPs and not for every host we know.

        Parameters:
            connection: the web history db, with the db of this run attached
                as run_db.
            limited_to_network: True when the page only shows the current
                network or connection. Then a host counts only if it was
                seen on that network in the live range (host_observed_at),
                an update of its saved record is not enough.

        Returns:
            a UNION of SELECTs that uses the time indexes. The query that
            runs it has to give the :live_start and :live_end parameters
            (unix seconds).
        """
        in_live_range = "BETWEEN :live_start AND :live_end"
        ip_selects = [
            f"SELECT src_ip FROM flow_index WHERE event_time {in_live_range}",
            f"SELECT dst_ip FROM flow_index WHERE event_time {in_live_range}",
        ]
        if not limited_to_network:
            ip_selects.append(
                "SELECT ip FROM host_snapshots "
                f"WHERE observed_at {in_live_range}"
            )
        else:
            ip_selects.append(
                "SELECT ip FROM host_snapshots "
                f"WHERE host_observed_at(ip) {in_live_range}"
            )
        for table, ip_column, time_column in (
            ("evidence", "profile_ip", "evidence_time"),
            ("alerts", "ip_alerted", "alert_time"),
        ):
            table_columns = {
                str(column_info[1])
                for column_info in connection.execute(
                    f"PRAGMA run_db.table_info({table})"
                )
            }
            # skip a table that is missing or does not have these columns
            if not {ip_column, time_column} <= table_columns:
                continue
            if table == "evidence":
                time_expression = time_column
            else:
                time_expression = f"CAST({time_column} AS REAL)"
            ip_selects.append(
                f"SELECT {ip_column} FROM scoped_{table} "
                f"WHERE {time_expression} {in_live_range}"
            )
        return " UNION ".join(ip_selects)

    def response_metadata(self) -> Dict[str, Any]:
        """Return bounded source freshness and indexing checkpoints."""
        with self._connect_to_history_db() as connection:
            values = {
                str(row["key"]): str(row["value"])
                for row in connection.execute(
                    "SELECT key, value FROM metadata WHERE key IN "
                    "('schema_version', 'flow_last_rowid', "
                    "'flow_index_updated_at', 'alerts_json_offset', "
                    "'error_log_name', 'backend_heartbeat_at', "
                    "'backend_disconnected_at')"
                ).fetchall()
            }
        backend_status = self._backend_status(
            values.get(BACKEND_HEARTBEAT_KEY),
            values.get(BACKEND_DISCONNECTED_KEY),
        )
        return {
            "run_identity": {
                "output_dir": str(self.output_dir),
                "analysis_start": getattr(self, "analysis_start", ""),
                "server_pid": os.getpid(),
                "saved_view": getattr(self, "saved_view", False),
            },
            "backend_status": backend_status,
            "source_freshness": {
                "flow_index_updated_at": float(
                    values.get("flow_index_updated_at", "0")
                ),
                "error_log": values.get("error_log_name", ""),
            },
            "indexing_status": {
                "schema_version": int(values.get("schema_version", "1")),
                "flow_last_rowid": int(values.get("flow_last_rowid", "0")),
                "alerts_json_offset": int(
                    values.get("alerts_json_offset", "0")
                ),
            },
        }

    def _redis_evidence(self) -> List[Dict[str, Any]]:
        """Read currently retained Redis evidence for compatibility."""
        alert_ids_by_evidence: Dict[str, List[str]] = defaultdict(list)
        for key in self.redis.scan_iter(match="profile_*_timewindow*"):
            if key.endswith("_evidence") or self.redis.type(key) != "hash":
                continue
            alerts = self._loads(self.redis.hget(key, "alerts"), {})
            if not isinstance(alerts, dict):
                continue
            for alert_id, evidence_ids in alerts.items():
                for evidence_id in self._id_list(evidence_ids):
                    alert_ids_by_evidence[evidence_id].append(str(alert_id))
        records: List[Dict[str, Any]] = []
        for key in self.redis.scan_iter(
            match="profile_*_timewindow*_evidence"
        ):
            profile_twid = key[: -len("_evidence")]
            profile_id, separator, twid = profile_twid.rpartition(
                "_timewindow"
            )
            if not separator:
                continue
            for evidence_id, raw in self.redis.hgetall(key).items():
                evidence = self._loads(raw, {})
                if not isinstance(evidence, dict):
                    continue
                canonical_id = str(evidence.get("id") or evidence_id)
                profile = evidence.get("profile", {})
                profile_ip = (
                    str(profile.get("ip", ""))
                    if isinstance(profile, dict)
                    else str(profile).removeprefix(PROFILE_PREFIX)
                )
                evidence_type = str(evidence.get("evidence_type", "unknown"))
                source_module = evidence.get("source_module", "")
                evidence.update(
                    {
                        "id": canonical_id,
                        "profile_ip": profile_ip
                        or profile_id.removeprefix(PROFILE_PREFIX),
                        "twid": f"timewindow{twid}",
                        "module": self._evidence_source_module(
                            source_module, evidence_type
                        ),
                        "alert_ids": alert_ids_by_evidence.get(
                            canonical_id, []
                        ),
                    }
                )
                evidence["flow_count"] = len(
                    self._id_list(evidence.get("uid", []))
                )
                evidence["timestamp"] = self._event_timestamp(
                    evidence.get("timestamp")
                )
                self._rewrite_old_p2p_report_description(evidence)
                self._show_what_peer_report_detected(evidence)
                normalize_icmp_evidence(evidence)
                records.append(evidence)
        records.sort(
            key=lambda evidence: self._event_timestamp(
                evidence.get("timestamp")
            ),
            reverse=True,
        )
        return records

    def _durable_evidence_row(
        self, connection: sqlite3.Connection, row: sqlite3.Row
    ) -> Dict[str, Any]:
        """Normalize one durable evidence row."""
        record = self._loads(row["data"], {})
        if not isinstance(record, dict):
            record = {}
        if record.get("evidence_type") == "P2P_REPORT":
            record["record_type"] = "P2P_REPORT"
        evidence_id = str(row["evidence_id"])
        alert_ids = [
            str(item["alert_id"])
            for item in connection.execute(
                "SELECT alert_id FROM alert_evidence "
                "WHERE evidence_id = ? ORDER BY alert_id",
                (evidence_id,),
            ).fetchall()
        ]
        flow_count = connection.execute(
            "SELECT COUNT(*) AS count FROM evidence_flows "
            "WHERE evidence_id = ? AND uid <> ''",
            (evidence_id,),
        ).fetchone()["count"]
        evidence_type = str(row["evidence_type"] or "unknown")
        source_module = (
            row["source_module"] if "source_module" in row.keys() else ""
        ) or record.get("source_module", "")
        record.update(
            {
                "id": evidence_id,
                "timestamp": float(row["evidence_time"] or 0),
                "profile_ip": str(row["profile_ip"] or ""),
                "twid": str(row["timewindow"] or ""),
                "threat_level": str(row["threat_level"] or "info"),
                "evidence_type": evidence_type,
                "description": str(row["description"] or ""),
                "confidence": float(row["confidence"] or 0),
                "module": self._evidence_source_module(
                    source_module, evidence_type
                ),
                "alert_ids": alert_ids,
                "flow_count": int(flow_count),
                "whitelisted": (
                    row["whitelisted"] in (True, 1, "1")
                    if "whitelisted" in row.keys()
                    else False
                ),
            }
        )
        record.update(
            self._score_fields(
                (
                    row["accumulated_threat_level"]
                    if "accumulated_threat_level" in row.keys()
                    else None
                ),
                (
                    row["accumulated_ratl"]
                    if "accumulated_ratl" in row.keys()
                    else None
                ),
                "when this evidence was processed",
            )
        )
        if self._table_exists(connection, "evidence_reviews"):
            review = connection.execute(
                "SELECT * FROM evidence_reviews WHERE evidence_id = ?",
                (evidence_id,),
            ).fetchone()
            if review:
                record.update(
                    {
                        "review_status": review["status"],
                        "review_note": review["note"],
                        "review_updated_at": review["updated_at"],
                        "ignored": (
                            bool(review["ignored"])
                            if "ignored" in review.keys()
                            else False
                        ),
                    }
                )
        record.setdefault("review_status", "unreviewed")
        record.setdefault("ignored", False)
        self._rewrite_old_p2p_report_description(record)
        self._show_what_peer_report_detected(record)
        normalize_icmp_evidence(record)
        return record

    @staticmethod
    def _threat_from_rank(rank: Any) -> str:
        """
        Convert a numeric threat rank to its canonical name.

        Parameters:
            rank: Numeric threat rank returned by SQLite.

        Returns:
            Canonical threat-level name.
        """
        levels = ("info", "low", "medium", "high", "critical")
        try:
            return levels[max(0, min(int(rank), len(levels) - 1))]
        except (TypeError, ValueError):
            return "info"

    @staticmethod
    def _count_alert_links_per_evidence_group(
        connection: sqlite3.Connection,
        page_ids: set[str],
        hide_excluded: bool,
        end: Optional[float],
        start: Optional[float] = None,
        group_expression: str = "evidence_type",
    ) -> Dict[str, int]:
        """
        Counts, for each evidence group shown on the page, how many alerts
        its evidence is linked to.

        We read evidence and alert_evidence sorted by evidence_id, each
        from its own index, and walk the two lists side by side here
        instead of joining them in SQL.

        Parameters:
            connection: connection to the db of this run.
            page_ids: ids of the groups on the requested page.
            hide_excluded: True to skip whitelisted evidence.
            end: skip evidence newer than this unix time. None = no limit.
            start: skip evidence older than this unix time. None = no limit.
            group_expression: SQL expression that gives the group id of an
                evidence row. It is put in the query as is, so it must
                never come from the user.

        Returns:
            dict of group id -> number of alert links. Groups without any
            link are not in it.
        """
        # the group id is selected under the name evidence_type
        evidence_rows = connection.execute(
            f"SELECT evidence_id, {group_expression} AS evidence_type, "
            "evidence_time, whitelisted "
            "FROM evidence INDEXED BY evidence_alert_group_idx "
            "ORDER BY evidence_id"
        )
        link_count_rows = iter(
            connection.execute(
                "SELECT evidence_id, COUNT(*) AS link_count "
                "FROM alert_evidence INDEXED BY alert_evidence_evidence_idx "
                "GROUP BY evidence_id"
            )
        )
        link_row = next(link_count_rows, None)
        alert_links_per_group: Counter[str] = Counter()
        for evidence_row in evidence_rows:
            evidence_id = str(evidence_row["evidence_id"])
            # move forward in the links until we reach this evidence
            while link_row and str(link_row["evidence_id"]) < evidence_id:
                link_row = next(link_count_rows, None)
            if not link_row or str(link_row["evidence_id"]) != evidence_id:
                # this evidence is not linked to any alert
                continue
            group_id = str(evidence_row["evidence_type"] or "")
            if group_id not in page_ids:
                continue
            is_whitelisted = evidence_row["whitelisted"] not in (None, 0, "0")
            if hide_excluded and is_whitelisted:
                continue
            if RunDataReader._is_outside_time_range(
                evidence_row["evidence_time"], start, end
            ):
                continue
            alert_links_per_group[group_id] += int(link_row["link_count"])
        return dict(alert_links_per_group)

    @staticmethod
    def _is_outside_time_range(
        timestamp: Any, start: Optional[float], end: Optional[float]
    ) -> bool:
        """
        Returns True if the timestamp is before start or after end.

        Parameters:
            timestamp: unix time as stored in the db. None or empty
                counts as 0.
            start: earliest allowed unix time. None = no limit.
            end: latest allowed unix time. None = no limit.

        Returns:
            True if the timestamp is not between start and end.
        """
        if start is not None and float(timestamp or 0) < start:
            return True
        return end is not None and float(timestamp or 0) > end

    def _grouped_evidence(self, query: Dict[str, List[str]]) -> Dict[str, Any]:
        """
        Returns the evidence grouped by host, by type, or by host and type.

        Parameters:
            query: Request filters, sort, range, and cursor values.

        Returns:
            Bounded aggregate page with raw durable total metadata.
        """
        limit = self._limit(query)
        group_mode = self._query_value(query, "group", "host_type")
        device_view = self._query_value(query, "device") == "1"
        host_group = "device_key(profile_ip)" if device_view else "profile_ip"
        if group_mode == "type":
            group_fields = ("'' AS profile_ip, evidence_type", "evidence_type")
            group_id = "evidence_type"
        elif group_mode == "host":
            group_fields = (
                "MIN(profile_ip) AS profile_ip, '' AS evidence_type",
                host_group,
            )
            group_id = host_group
        else:
            group_fields = (
                "MIN(profile_ip) AS profile_ip, evidence_type",
                f"{host_group}, evidence_type",
            )
            group_id = f"{host_group} || char(31) || evidence_type"
        search = self._query_value(query, "search").lower()
        threat = self._query_value(query, "threat").lower()
        association = self._query_value(query, "association")
        profile = self._query_value(query, "profile")
        evidence_type = self._query_value(query, "type")
        compact_groups = self._query_value(
            query, "compact"
        ) == "1" and self._query_value(query, "sort") not in {"flows", "alert"}
        cursor = self._decode_cursor(self._query_value(query, "cursor"))
        threat_expression = (
            "CASE LOWER(threat_level) WHEN 'critical' THEN 4 "
            "WHEN 'high' THEN 3 WHEN 'medium' THEN 2 "
            "WHEN 'low' THEN 1 ELSE 0 END"
        )
        flow_expression = (
            "(SELECT COUNT(*) FROM evidence_flows ef "
            "WHERE ef.evidence_id = evidence.evidence_id AND ef.uid <> '')"
        )
        alert_expression = (
            "(SELECT COUNT(*) FROM alert_evidence ae "
            "WHERE ae.evidence_id = evidence.evidence_id)"
        )
        with self._connect_sqlite() as connection:
            connection.execute("BEGIN")
            interface_network_filter = getattr(
                self, "_active_network_filter", None
            )
            if interface_network_filter:
                interface_network_filter.save_filtered_evidence_ids(connection)
            self._register_device_key_sql_function(connection, device_view)
            score_expression = self._detector_score_expression(
                connection, "evidence"
            )
            evidence_columns = {
                str(column[1])
                for column in connection.execute(
                    "PRAGMA table_info(evidence)"
                ).fetchall()
            }
            whitelist_expression = (
                "COALESCE(whitelisted, 0)"
                if "whitelisted" in evidence_columns
                else "0"
            )
            connection.create_function(
                "evidence_module", 1, self._module_for_evidence
            )
            module_expression = self._evidence_module_expression(connection)
            latest_row = {
                "latest": self._get_newest_detection_time(
                    connection, "evidence"
                )
            }
            latest = float(latest_row["latest"] or 0)
            start, end, range_name = self._time_bounds(query, latest)
            start = self._get_start_time_for_network_filter(query, start)
            full_total = (
                int(
                    connection.execute(
                        "SELECT COUNT(*) FROM scope_evidence_ids"
                    ).fetchone()[0]
                )
                if interface_network_filter
                else count_active_detection_records(connection, "evidence")
            )
            clauses = ["1 = 1"]
            params: List[Any] = []
            review_status = self._query_value(query, "review", "all")
            visibility_clause = self._build_ignored_evidence_filter_sql(
                connection, review_status == "ignored"
            )
            clauses.append(visibility_clause)
            if review_status in {
                "unreviewed",
                "in_review",
                "true_positive",
                "false_positive",
                "expected_behavior",
                "inconclusive",
            }:
                clauses.append(
                    self._build_review_filter_sql(
                        connection, "evidence", review_status, "evidence"
                    )
                )
            if self._query_value(query, "hide_excluded") == "1":
                clauses.append(f"{whitelist_expression} = 0")
            if start is not None:
                clauses.append("evidence_time >= ?")
                params.append(start)
            if end is not None:
                clauses.append("evidence_time <= ?")
                params.append(end)
            if search:
                term = f"%{search}%"
                clauses.append(
                    "(LOWER(evidence_type) LIKE ? OR "
                    "LOWER(profile_ip) LIKE ? OR "
                    "LOWER(description) LIKE ?)"
                )
                params.extend([term, term, term])
            if profile:
                clauses.append(
                    "device_key(profile_ip) = ?"
                    if device_view
                    else "profile_ip = ?"
                )
                params.append(profile)
            if evidence_type:
                clauses.append("evidence_type = ?")
                params.append(evidence_type)
            if threat:
                # "high_or_more" means high and everything above it
                minimum_threat = threat.removesuffix("_or_more")
                if (
                    threat.endswith("_or_more")
                    and minimum_threat in EVIDENCE_THREAT_RANKS
                ):
                    clauses.append(f"{threat_expression} >= ?")
                    params.append(EVIDENCE_THREAT_RANKS[minimum_threat])
                else:
                    clauses.append("LOWER(threat_level) = ?")
                    params.append(threat)
            if association == "linked":
                clauses.append(
                    "EXISTS (SELECT 1 FROM alert_evidence ae "
                    "WHERE ae.evidence_id = evidence.evidence_id)"
                )
            elif association == "unlinked":
                clauses.append(
                    "NOT EXISTS (SELECT 1 FROM alert_evidence ae "
                    "WHERE ae.evidence_id = evidence.evidence_id)"
                )
            if self._query_value(query, "scored_only") == "1":
                clauses.append(f"COALESCE({score_expression}, 0) > 0")
            type_cover_index_available = bool(
                group_mode == "type"
                and connection.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'index' "
                    "AND name = 'evidence_type_group_cover_idx'"
                ).fetchone()
            )
            cover_index_available = bool(
                connection.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'index' "
                    "AND name = 'evidence_group_cover_idx'"
                ).fetchone()
            )
            # the covering indexes can only be used for the short group
            # list, and not together with these filters
            can_use_cover_index = bool(
                compact_groups
                and not getattr(self, "_active_network_filter", None)
                and not search
                and not association
                and review_status == "all"
            )
            if can_use_cover_index and type_cover_index_available:
                group_source = (
                    "evidence INDEXED BY evidence_type_group_cover_idx"
                )
            elif can_use_cover_index and cover_index_available:
                group_source = "evidence INDEXED BY evidence_group_cover_idx"
            else:
                group_source = self._get_evidence_table_with_index_hint(
                    connection,
                    start is not None,
                    bool(profile or evidence_type),
                )
            has_time_cover_index = bool(
                not getattr(self, "_active_network_filter", None)
                and start is not None
                and connection.execute(
                    "SELECT 1 FROM sqlite_master "
                    "WHERE name='evidence_time_cover_idx'"
                ).fetchone()
            )
            if can_use_cover_index and has_time_cover_index:
                group_source = "evidence INDEXED BY evidence_time_cover_idx"
            # when possible, read the counts that were already added up
            # per hour instead of every evidence row
            summary_source = (
                build_hourly_evidence_source_sql(connection, start, end)
                if can_use_cover_index
                and visibility_clause == "1 = 1"
                and self._query_value(query, "scored_only") != "1"
                else None
            )
            if summary_source:
                group_source = summary_source
            record_count = "SUM(weight)" if summary_source else "COUNT(*)"
            first_time = "first_time" if summary_source else "evidence_time"
            matching_total = int(
                connection.execute(
                    f"SELECT COALESCE({record_count},0) FROM {group_source} "
                    f"WHERE {' AND '.join(clauses)}",
                    params,
                ).fetchone()[0]
            )
            device_ips_expression = (
                "GROUP_CONCAT(DISTINCT profile_ip)"
                if device_view and group_mode != "type"
                else "''"
            )
            # a row of the hourly summary stands for "weight" evidence
            weight_factor = " * weight" if summary_source else ""
            if compact_groups:
                flow_count_sql = "0"
            else:
                flow_count_sql = f"SUM({flow_expression})"
            if summary_source:
                alert_count_sql = "SUM(summarized_alerts)"
            elif compact_groups:
                # filled in below, only for the groups of this page
                alert_count_sql = "0"
            else:
                alert_count_sql = f"SUM({alert_expression})"
            grouped_sql = (
                f"SELECT {group_fields[0]}, "
                f"{group_id} AS group_id, "
                f"{device_ips_expression} AS device_ips, "
                "MAX(evidence_time) AS timestamp, "
                f"MIN({first_time}) AS first_timestamp, "
                f"MAX({threat_expression}) AS threat_rank, "
                f"GROUP_CONCAT(DISTINCT {module_expression}) AS module, "
                f"{record_count} AS evidence_count, "
                f"SUM({whitelist_expression}{weight_factor}) "
                "AS persisted_whitelisted_count, "
                f"{flow_count_sql} AS flow_count, "
                f"{alert_count_sql} AS alert_count, "
                f"MAX({score_expression}) AS alert_score "
                f"FROM {group_source} WHERE {' AND '.join(clauses)} "
                f"GROUP BY {group_fields[1]}"
            )
            grouped_params = params
            if device_view and group_mode != "type":
                # a device can have several IPs, show the IP of its newest
                # evidence
                type_clause = (
                    " AND evidence_type = members.evidence_type"
                    if group_mode != "host"
                    else ""
                )
                grouped_sql = (
                    "SELECT members.*, (SELECT profile_ip FROM evidence WHERE "
                    f"{' AND '.join(clauses)} "
                    "AND evidence_time = members.timestamp "
                    "AND device_key(profile_ip) = "
                    "device_key(members.profile_ip)"
                    f"{type_clause} ORDER BY profile_ip LIMIT 1) "
                    "AS latest_profile_ip "
                    f"FROM ({grouped_sql}) members"
                )
                # the filters are now in the query twice
                grouped_params = [*params, *params]
            sort_key, sort_expression, direction = self._sort_spec(
                query,
                {
                    "time": "timestamp",
                    "host": (
                        "LOWER(latest_profile_ip)"
                        if device_view and group_mode != "type"
                        else "LOWER(profile_ip)"
                    ),
                    "threat": "threat_rank",
                    "type": "LOWER(evidence_type)",
                    "module": "LOWER(module)",
                    "evidence": "evidence_count",
                    "flows": "flow_count",
                    "alert": "alert_count",
                    "score": "alert_score",
                },
                "time",
            )
            if sort_key == "score":
                # a group that shows "Excluded" goes after all the groups
                # that show a score, even if some of its evidence has one
                excluded_value = "1e308" if direction == "ASC" else "-1e308"
                sort_expression = (
                    "CASE WHEN persisted_whitelisted_count > 0 "
                    f"THEN {excluded_value} ELSE COALESCE(alert_score, 0) END"
                )
            total = None
            if cursor:
                total = int(
                    connection.execute(
                        "SELECT COUNT(*) AS count FROM (SELECT 1 FROM "
                        f"{group_source} WHERE {' AND '.join(clauses)} "
                        f"GROUP BY {group_fields[1]})",
                        params,
                    ).fetchone()["count"]
                )
            outer_clauses: List[str] = []
            outer_params: List[Any] = []
            if cursor:
                outer_clauses.append(
                    self._cursor_clause(sort_expression, "group_id", direction)
                )
                outer_params.extend([cursor[0], cursor[0], cursor[1]])
            outer_where = (
                f"WHERE {' AND '.join(outer_clauses)}" if outer_clauses else ""
            )
            rows = connection.execute(
                "SELECT grouped.*, COUNT(*) OVER () AS total_groups, "
                f"{sort_expression} AS sort_value "
                f"FROM ({grouped_sql}) grouped {outer_where} "
                f"ORDER BY {sort_expression} {direction}, "
                f"group_id {direction} LIMIT ?",
                (*grouped_params, *outer_params, limit + 1),
            ).fetchall()
            # the short list did not count the alerts of each group, count
            # them now for the groups of this page only
            alert_counts: Dict[str, int] = {}
            if (
                compact_groups
                and rows
                and association != "unlinked"
                and not summary_source
            ):
                page_ids = [str(row["group_id"]) for row in rows[:limit]]
                page_has_null = any(
                    row["group_id"] is None for row in rows[:limit]
                )
                page_placeholders = ",".join("?" for _ in page_ids)
                has_time_index = bool(
                    not getattr(self, "_active_network_filter", None)
                    and start is not None
                    and connection.execute(
                        "SELECT 1 FROM sqlite_master WHERE type = 'index' "
                        "AND name = 'evidence_time_idx'"
                    ).fetchone()
                )
                has_alert_group_index = bool(
                    not getattr(self, "_active_network_filter", None)
                    and connection.execute(
                        "SELECT 1 FROM sqlite_master WHERE type = 'index' "
                        "AND name = 'evidence_alert_group_idx'"
                    ).fetchone()
                )
                # without filters the links can be counted by reading the
                # two indexes in order, see
                # _count_alert_links_per_evidence_group
                can_count_from_indexes = bool(
                    has_alert_group_index
                    and not page_has_null
                    and not has_time_cover_index
                    and not search
                    and not threat
                    and not association
                    and review_status == "all"
                    and visibility_clause == "1 = 1"
                    and not profile
                    and self._query_value(query, "scored_only") != "1"
                    and connection.execute(
                        "SELECT 1 FROM sqlite_master WHERE type = 'index' "
                        "AND name = 'alert_evidence_evidence_idx'"
                    ).fetchone()
                )
                if can_count_from_indexes:
                    alert_counts = self._count_alert_links_per_evidence_group(
                        connection,
                        set(page_ids),
                        self._query_value(query, "hide_excluded") == "1",
                        end,
                        start,
                        group_id,
                    )
                else:
                    if has_time_cover_index:
                        alert_source = (
                            "evidence INDEXED BY evidence_time_cover_idx "
                            "CROSS JOIN alert_evidence ae"
                        )
                    elif has_alert_group_index:
                        alert_source = (
                            "alert_evidence ae CROSS JOIN evidence "
                            "INDEXED BY evidence_alert_group_idx"
                        )
                    else:
                        index_hint = (
                            " INDEXED BY evidence_time_idx"
                            if has_time_index
                            else ""
                        )
                        alert_source = (
                            f"evidence{index_hint} "
                            "CROSS JOIN alert_evidence ae"
                        )
                    alert_counts = {
                        str(row["group_id"]): int(row["alert_count"])
                        for row in connection.execute(
                            f"SELECT {group_id} AS group_id, "
                            "COUNT(*) AS alert_count "
                            f"FROM {alert_source} "
                            f"WHERE {' AND '.join(clauses)} "
                            "AND ae.evidence_id = evidence.evidence_id "
                            f"AND ({group_id} IN ({page_placeholders})"
                            + (
                                f" OR {group_id} IS NULL"
                                if page_has_null
                                else ""
                            )
                            + ") "
                            f"GROUP BY {group_id}",
                            (*params, *page_ids),
                        )
                    }
        if total is None:
            total = int(rows[0]["total_groups"] or 0) if rows else 0
        has_more = len(rows) > limit
        rows = rows[:limit]
        items = []
        for row in rows:
            item = dict(row)
            item.pop("sort_value", None)
            item.pop("total_groups", None)
            item["id"] = str(item.pop("group_id"))
            if "latest_profile_ip" in item:
                item["profile_ip"] = item.pop("latest_profile_ip")
            if device_view and group_mode != "type":
                item["device_id"] = item["id"].split("\x1f", 1)[0]
                item["device_ips"] = sorted(
                    str(item.get("device_ips") or "").split(",")
                )
            item["threat_level"] = self._threat_from_rank(
                item.pop("threat_rank")
            )
            item["timestamp"] = float(item["timestamp"] or 0)
            item["first_timestamp"] = float(item["first_timestamp"] or 0)
            item["evidence_count"] = int(item["evidence_count"] or 0)
            item["_grouped_evidence"] = True
            item["whitelisted_count"] = int(
                item.pop("persisted_whitelisted_count") or 0
            )
            item["flow_count"] = (
                None if compact_groups else int(item["flow_count"] or 0)
            )
            item["alert_count"] = (
                alert_counts.get(item["id"], 0)
                if compact_groups and not summary_source
                else int(item["alert_count"] or 0)
            )
            item.update(
                self._score_fields(
                    item["alert_score"],
                    item["alert_score"],
                    "highest score in this evidence group",
                )
            )
            items.append(item)
        if group_mode != "type":
            self._add_network_to_detections(
                items, "profile_ip", "timestamp", "first_timestamp"
            )
        self._annotate_whitelisted_evidence(items)
        self._add_reporting_peers_to_evidence(items)
        next_cursor = (
            self._encode_cursor(rows[-1]["sort_value"], str(items[-1]["id"]))
            if has_more and items
            else None
        )
        return {
            "items": items,
            "total": total,
            "matching_total": matching_total,
            "full_total": full_total,
            "page_size": len(items),
            "next_cursor": next_cursor,
            "range": range_name,
            "sort": sort_key,
            "order": direction.lower(),
            "group": group_mode,
        }

    @staticmethod
    def _get_evidence_table_with_index_hint(
        connection: sqlite3.Connection,
        has_start_time: bool,
        has_host_or_type_filter: bool,
    ) -> str:
        """
        Returns what to put after FROM to read the evidence table: the
        table name alone, or the table name with a hint that makes sqlite
        filter by time using the evidence_time_cover_idx index.

        Parameters:
            connection: connection to the db of this run.
            has_start_time: True if the query only wants evidence after a
                given time.
            has_host_or_type_filter: True if the query also filters by
                host or evidence type. Then we give no hint, because the
                index of that filter can be the better one.

        Returns:
            "evidence INDEXED BY evidence_time_cover_idx" when the hint
            helps, the index exists and "evidence" is the real table and
            not a temporary one. "evidence" otherwise.
        """
        if not has_start_time or has_host_or_type_filter:
            return "evidence"
        can_use_time_index = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='index' "
            "AND name='evidence_time_cover_idx' AND NOT EXISTS "
            "(SELECT 1 FROM sqlite_temp_master WHERE name='evidence')"
        ).fetchone()
        if can_use_time_index:
            return "evidence INDEXED BY evidence_time_cover_idx"
        return "evidence"

    def _get_evidence_type_counts_page(
        self,
        connection: sqlite3.Connection,
        source: str,
        where: str,
        params: List[Any],
        limit: int,
        cursor: Optional[tuple[Any, str]],
        exclude_ignored: bool = False,
    ) -> Dict[str, Any]:
        """
        Counts the evidence that matches the filters per evidence type and
        returns one page of these counts, sorted by type name.

        Parameters:
            connection: connection to the db of this run.
            source: what to put after FROM to read the evidence: the
                evidence table, with or without an index hint. It is put
                in the query as is, so it must never come from the user.
            where: the SQL conditions of the filters, with ? placeholders.
            params: the values for the placeholders in where.
            limit: the most types to return in one page.
            cursor: (lowercase type, type) of the last row of the previous
                page, or None for the first page.
            exclude_ignored: True to leave out the evidence that the user
                ignored. It is counted on its own and subtracted, so
                "where" must not filter it out already.

        Returns:
            dict with:
            items: list of {id, evidence_type, evidence_count}.
            total: how many types match.
            matching_total: how many evidence are in all of these types.
            page_size: how many items are in this page.
            next_cursor: cursor of the next page, None on the last page.
            group: always "type".
        """
        # evidence without a type is shown as "unknown"
        type_key = "COALESCE(NULLIF(evidence_type, ''), 'unknown')"
        query_params = list(params)
        counted_types = "types"
        ignored_counts_sql = ""
        if exclude_ignored:
            ignored_counts_sql = self._build_ignored_type_counts_sql(
                type_key, where
            )
            # "where" is in the query a second time
            query_params.extend(params)
            counted_types = "visible"
        page_where = ""
        if cursor:
            page_where = (
                " WHERE LOWER(evidence_type) > ? "
                "OR (LOWER(evidence_type) = ? AND evidence_type > ?)"
            )
            query_params.extend([cursor[0], cursor[0], cursor[1]])
        # one row more than the limit tells us if there is a next page
        type_rows = connection.execute(
            "WITH types AS ("
            f"SELECT {type_key} AS evidence_type, COUNT(*) AS evidence_count "
            f"FROM {source} WHERE {where} GROUP BY {type_key})"
            + ignored_counts_sql
            + ", "
            "totals AS (SELECT *, COUNT(*) OVER() AS type_total, "
            "SUM(evidence_count) OVER() AS record_total "
            f"FROM {counted_types}) "
            f"SELECT * FROM totals{page_where} "
            "ORDER BY LOWER(evidence_type), evidence_type LIMIT ?",
            (*query_params, limit + 1),
        ).fetchall()
        return self._build_type_groups_page(type_rows, limit)

    @staticmethod
    def _build_ignored_type_counts_sql(type_key: str, where: str) -> str:
        """
        Builds the part of the query of _get_evidence_type_counts_page that
        leaves out the evidence that the user ignored.

        It adds two named sub-queries after "types": "ignored" counts the
        ignored evidence per type, and "visible" subtracts these counts
        and drops the types that have nothing left.

        Parameters:
            type_key: SQL expression that gives the type of an evidence.
            where: the same filter conditions used to count the types.

        Returns:
            SQL that starts with ", ignored AS (" and ends with the
            "visible" sub-query.
        """
        return (
            f", ignored AS (SELECT {type_key} AS evidence_type, "
            "COUNT(*) AS ignored_count "
            "FROM evidence_reviews CROSS JOIN evidence "
            "ON evidence.evidence_id = evidence_reviews.evidence_id "
            f"WHERE evidence_reviews.ignored = 1 AND {where} "
            f"GROUP BY {type_key}), "
            "visible AS (SELECT types.evidence_type, "
            "evidence_count - COALESCE(ignored_count, 0) AS evidence_count "
            "FROM types LEFT JOIN ignored USING (evidence_type) "
            "WHERE evidence_count > COALESCE(ignored_count, 0))"
        )

    def _build_type_groups_page(
        self, type_rows: List[sqlite3.Row], limit: int
    ) -> Dict[str, Any]:
        """
        Turns the rows read by _get_evidence_type_counts_page into the page
        that is sent to the browser.

        Parameters:
            type_rows: at most limit + 1 rows, each with evidence_type,
                evidence_count, type_total and record_total.
            limit: the most types to return in one page.

        Returns:
            the dict described in _get_evidence_type_counts_page.
        """
        has_more = len(type_rows) > limit
        type_rows = type_rows[:limit]
        next_cursor = None
        if has_more:
            last_type = type_rows[-1]["evidence_type"]
            next_cursor = self._encode_cursor(
                str(last_type).lower(), last_type
            )
        return {
            "items": [
                {
                    "id": type_row["evidence_type"],
                    "evidence_type": type_row["evidence_type"],
                    "evidence_count": type_row["evidence_count"],
                }
                for type_row in type_rows
            ],
            # every row carries the two totals
            "total": int(type_rows[0]["type_total"]) if type_rows else 0,
            "matching_total": (
                int(type_rows[0]["record_total"]) if type_rows else 0
            ),
            "page_size": len(type_rows),
            "next_cursor": next_cursor,
            "group": "type",
        }

    @filter_by_selected_network
    def evidence(self, query: Dict[str, List[str]]) -> Dict[str, Any]:
        """Return one filtered, cursor-bounded evidence page."""
        if self._query_value(query, "group") in {"host_type", "type", "host"}:
            return self._grouped_evidence(query)
        include_full_total = (
            self._query_value(query, "include_full_total", "1") != "0"
        )
        limit = self._limit(query)
        search = self._query_value(query, "search").lower()
        searches = list(
            dict.fromkeys(
                term
                for term in (
                    search,
                    self._query_value(query, "record_search").lower(),
                )
                if term
            )
        )
        origin = self._query_value(query, "origin")
        threat = self._query_value(query, "threat").lower()
        threats = list(
            dict.fromkeys(
                level
                for level in (
                    threat,
                    self._query_value(query, "record_threat").lower(),
                )
                if level
            )
        )
        association = self._query_value(query, "association")
        profiles = [str(value) for value in query.get("profile", []) if value]
        device_id = self._query_value(query, "device_id")
        evidence_type = self._query_value(query, "type")
        cursor = self._decode_cursor(self._query_value(query, "cursor"))
        threat_expression = (
            "CASE LOWER(threat_level) WHEN 'critical' THEN 4 "
            "WHEN 'high' THEN 3 WHEN 'medium' THEN 2 "
            "WHEN 'low' THEN 1 ELSE 0 END"
        )
        flow_expression = (
            "(SELECT COUNT(*) FROM evidence_flows ef "
            "WHERE ef.evidence_id = evidence.evidence_id AND ef.uid <> '')"
        )
        alert_expression = (
            "(SELECT COUNT(*) FROM alert_evidence ae "
            "WHERE ae.evidence_id = evidence.evidence_id)"
        )
        sort_key = "time"
        direction = "DESC"
        try:
            with self._connect_sqlite() as connection:
                connection.execute("BEGIN")
                self._register_device_key_sql_function(
                    connection, bool(device_id)
                )
                if not self._table_exists(connection, "evidence"):
                    raise sqlite3.OperationalError("no durable evidence")
                score_expression = self._detector_score_expression(
                    connection, "evidence"
                )
                evidence_columns = {
                    str(column[1])
                    for column in connection.execute(
                        "PRAGMA table_info(evidence)"
                    ).fetchall()
                }
                whitelist_expression = (
                    "COALESCE(evidence.whitelisted, 0)"
                    if "whitelisted" in evidence_columns
                    else "0"
                )
                connection.create_function(
                    "evidence_module", 1, self._module_for_evidence
                )
                module_expression = self._evidence_module_expression(
                    connection
                )
                # the peers that reported are the text after "peers: " or
                # "peer: " in the description
                reporter_expression = (
                    "LOWER(CASE WHEN INSTR(description, 'peers: ') > 0 "
                    "THEN SUBSTR(description, "
                    "INSTR(description, 'peers: ') + 7) "
                    "WHEN INSTR(description, 'peer: ') > 0 "
                    "THEN SUBSTR(description, "
                    "INSTR(description, 'peer: ') + 6) "
                    "ELSE '' END)"
                )
                latest_row = {
                    "latest": self._get_newest_detection_time(
                        connection, "evidence"
                    )
                }
                full_total = (
                    count_active_detection_records(connection, "evidence")
                    if include_full_total
                    else None
                )
                latest = float(latest_row["latest"] or 0)
                start, end, range_name = self._time_bounds(query, latest)
                start = self._get_start_time_for_network_filter(query, start)
                source = self._get_evidence_table_with_index_hint(
                    connection,
                    start is not None,
                    bool(profiles or device_id or evidence_type),
                )
                sort_key, sort_expression, direction = self._sort_spec(
                    query,
                    {
                        "time": "evidence_time",
                        "host": "LOWER(COALESCE(profile_ip, ''))",
                        "threat": threat_expression,
                        "type": "LOWER(COALESCE(evidence_type, ''))",
                        "module": f"LOWER({module_expression})",
                        "reporters": reporter_expression,
                        "handling": whitelist_expression,
                        "description": "LOWER(COALESCE(description, ''))",
                        "confidence": "confidence",
                        "flows": flow_expression,
                        "alert": alert_expression,
                        "score": score_expression,
                    },
                    "time",
                )
                if sort_key == "score":
                    excluded_value = (
                        "1e308" if direction == "ASC" else "-1e308"
                    )
                    sort_expression = (
                        f"CASE WHEN {whitelist_expression} > 0 "
                        f"THEN {excluded_value} "
                        f"ELSE COALESCE({score_expression}, 0) END"
                    )
                clauses = ["1 = 1"]
                params: List[Any] = []
                review_status = self._query_value(query, "review", "all")
                visibility_clause = self._build_ignored_evidence_filter_sql(
                    connection, review_status == "ignored"
                )
                clauses.append(visibility_clause)
                if review_status in {
                    "unreviewed",
                    "in_review",
                    "true_positive",
                    "false_positive",
                    "expected_behavior",
                    "inconclusive",
                }:
                    clauses.append(
                        self._build_review_filter_sql(
                            connection, "evidence", review_status, "evidence"
                        )
                    )
                if self._query_value(query, "hide_excluded") == "1":
                    clauses.append(f"{whitelist_expression} = 0")
                if start is not None:
                    clauses.append("evidence_time >= ?")
                    params.append(start)
                if end is not None:
                    clauses.append("evidence_time <= ?")
                    params.append(end)
                if origin in {"local", "p2p"}:
                    peer_expression = (
                        f"({module_expression} = '{Modules.P2P_TRUST.value}' "
                        "OR evidence_type = 'P2P_REPORT')"
                    )
                    clauses.append(
                        peer_expression
                        if origin == "p2p"
                        else f"NOT {peer_expression}"
                    )
                for search in searches:
                    searchable = [
                        "LOWER(COALESCE(profile_ip, ''))",
                        "LOWER(COALESCE(evidence_type, ''))",
                        "LOWER(REPLACE(COALESCE(evidence_type, ''), "
                        "'_', ' '))",
                        "LOWER(COALESCE(threat_level, ''))",
                        f"LOWER(COALESCE({module_expression}, ''))",
                        f"CASE WHEN {whitelist_expression} > 0 "
                        "THEN 'excluded' ELSE 'scored' END",
                        "LOWER(COALESCE(evidence_id, ''))",
                        "LOWER(COALESCE(timewindow, ''))",
                        "LOWER(COALESCE(description, ''))",
                        "LOWER(COALESCE(CAST(evidence_time AS TEXT), ''))",
                        "LOWER(COALESCE(CAST(confidence AS TEXT), ''))",
                    ]
                    if re.fullmatch(r"[0-9/, :%_\-]+", search):
                        searchable.append(
                            "COALESCE(strftime('%d/%m/%Y, %H:%M:%S', "
                            "evidence_time, 'unixepoch'), '')"
                        )
                    if re.fullmatch(r"[0-9._%\-]+", search):
                        searchable.append(
                            f"COALESCE(CAST({score_expression} AS TEXT), '')"
                        )
                    if re.fullmatch(r"[0-9%_\-]+", search):
                        searchable.extend(
                            [
                                "printf('%d%%', "
                                "CAST(ROUND(confidence * 100) AS INTEGER))",
                                f"CAST({flow_expression} AS TEXT)",
                                f"CAST({alert_expression} AS TEXT)",
                            ]
                        )
                    if any(char in search for char in "%_") or any(
                        search in label for label in ("none", "linked")
                    ):
                        searchable.append(
                            f"CASE WHEN {alert_expression} = 0 "
                            "THEN 'none' ELSE 'linked' END"
                        )
                    searchable.append("LOWER(COALESCE(data, ''))")
                    search_sql = [
                        f"{expression} LIKE ?" for expression in searchable
                    ]
                    search_sql.extend(
                        [
                            "EXISTS (SELECT 1 FROM evidence_flows ef "
                            "WHERE ef.evidence_id = evidence.evidence_id "
                            "AND LOWER(ef.uid) LIKE ?)",
                            "EXISTS (SELECT 1 FROM alert_evidence ae "
                            "WHERE ae.evidence_id = evidence.evidence_id "
                            "AND LOWER(ae.alert_id) LIKE ?)",
                        ]
                    )
                    clauses.append("(" + " OR ".join(search_sql) + ")")
                    term = f"%{search}%"
                    params.extend([term] * len(search_sql))
                if profiles:
                    placeholders = ",".join("?" for _ in profiles)
                    clauses.append(f"profile_ip IN ({placeholders})")
                    params.extend(profiles)
                if device_id:
                    device_ips = self._get_ips_with_device_key(device_id)
                    if device_ips:
                        ip_placeholders = ",".join("?" for _ in device_ips)
                        clauses.append(f"profile_ip IN ({ip_placeholders})")
                        params.extend(device_ips)
                    else:
                        # no IP belongs to this device, so nothing matches
                        clauses.append("0 = 1")
                if evidence_type:
                    clauses.append("evidence_type = ?")
                    params.append(evidence_type)
                record_type = self._query_value(query, "record_type")
                if record_type:
                    clauses.append(
                        "COALESCE(NULLIF(evidence_type, ''), 'unknown') = ?"
                    )
                    params.append(record_type)
                for threat in threats:
                    # "high_or_more" means high and everything above it
                    minimum_threat = threat.removesuffix("_or_more")
                    if (
                        threat.endswith("_or_more")
                        and minimum_threat in EVIDENCE_THREAT_RANKS
                    ):
                        clauses.append(f"{threat_expression} >= ?")
                        params.append(EVIDENCE_THREAT_RANKS[minimum_threat])
                    else:
                        clauses.append("LOWER(threat_level) = ?")
                        params.append(threat)
                if association == "linked":
                    clauses.append(
                        "EXISTS (SELECT 1 FROM alert_evidence ae "
                        "WHERE ae.evidence_id = evidence.evidence_id)"
                    )
                elif association == "unlinked":
                    clauses.append(
                        "NOT EXISTS (SELECT 1 FROM alert_evidence ae "
                        "WHERE ae.evidence_id = evidence.evidence_id)"
                    )
                if self._query_value(query, "scored_only") == "1":
                    clauses.append(f"COALESCE({score_expression}, 0) > 0")
                count_where = " AND ".join(clauses)
                count_params = list(params)
                if self._query_value(query, "record_group") == "type":
                    # the user opened a group and wants its evidence types.
                    # without these filters we count every evidence first
                    # and subtract the ignored ones after, instead of
                    # checking each evidence for "ignored"
                    can_subtract_ignored = (
                        not searches
                        and not association
                        and review_status == "all"
                    )
                    exclude_ignored = (
                        can_subtract_ignored and visibility_clause != "1 = 1"
                    )
                    if can_subtract_ignored:
                        count_where = (
                            " AND ".join(
                                clause
                                for clause in clauses
                                if clause != visibility_clause
                            )
                            or "1 = 1"
                        )
                        if not connection.execute(
                            "SELECT 1 FROM sqlite_temp_master "
                            "WHERE name='evidence'"
                        ).fetchone():
                            source = (
                                "evidence"
                                + self._pick_evidence_index_hint(connection)
                            )
                    type_groups_page = self._get_evidence_type_counts_page(
                        connection,
                        source,
                        count_where,
                        count_params,
                        limit,
                        cursor,
                        exclude_ignored=exclude_ignored,
                    )
                    type_groups_page["range"] = range_name
                    if include_full_total:
                        type_groups_page["full_total"] = full_total
                    return type_groups_page
                if cursor:
                    clauses.append(
                        self._cursor_clause(
                            sort_expression,
                            "evidence_id",
                            direction,
                        )
                    )
                    params.extend([cursor[0], cursor[0], cursor[1]])
                where = " AND ".join(clauses)
                total = connection.execute(
                    f"SELECT COUNT(*) AS count FROM {source} "
                    f"WHERE {count_where}",
                    count_params,
                ).fetchone()["count"]
                rows = connection.execute(
                    f"SELECT evidence.*, {sort_expression} AS sort_value "
                    f"FROM {source} WHERE {where} ORDER BY "
                    f"{sort_expression} {direction}, "
                    f"evidence_id {direction} LIMIT ?",
                    (*params, limit + 1),
                ).fetchall()
                has_more = len(rows) > limit
                rows = rows[:limit]
                items = [
                    self._durable_evidence_row(connection, row) for row in rows
                ]
                sort_values = [row["sort_value"] for row in rows]
        except sqlite3.Error:
            records = self._redis_evidence()
            full_total = len(records) if include_full_total else None
            if self._query_value(query, "hide_excluded") == "1":
                records = [
                    item for item in records if not item.get("whitelisted")
                ]
            latest = max(
                (
                    self._event_timestamp(item.get("timestamp"))
                    for item in records
                ),
                default=0,
            )
            start, end, range_name = self._time_bounds(query, latest)
            if start is not None:
                records = [
                    item
                    for item in records
                    if self._event_timestamp(item.get("timestamp")) >= start
                ]
            if end is not None:
                records = [
                    item
                    for item in records
                    if self._event_timestamp(item.get("timestamp")) <= end
                ]
            if origin in {"local", "p2p"}:
                records = [
                    item
                    for item in records
                    if (
                        item.get("record_type", item.get("evidence_type"))
                        == "P2P_REPORT"
                        or bool((item.get("peer_report") or {}).get("peer_id"))
                        or item.get("module") == Modules.P2P_TRUST.value
                    )
                    == (origin == "p2p")
                ]
            for search in searches:
                records = [
                    item
                    for item in records
                    if search
                    in json.dumps(item, sort_keys=True, default=str).lower()
                ]
            profile_set = set(profiles)
            if profile_set:
                records = [
                    item
                    for item in records
                    if str(item.get("profile_ip", "")) in profile_set
                ]
            if evidence_type:
                records = [
                    item
                    for item in records
                    if str(item.get("evidence_type", "")) == evidence_type
                ]
            for threat in threats:
                minimum_threat = threat.removesuffix("_or_more")
                if (
                    threat.endswith("_or_more")
                    and minimum_threat in EVIDENCE_THREAT_RANKS
                ):
                    records = [
                        item
                        for item in records
                        if EVIDENCE_THREAT_RANKS.get(
                            str(item.get("threat_level", "")).lower(), 0
                        )
                        >= EVIDENCE_THREAT_RANKS[minimum_threat]
                    ]
                else:
                    records = [
                        item
                        for item in records
                        if str(item.get("threat_level", "")).lower() == threat
                    ]
            if association:
                records = [
                    item
                    for item in records
                    if bool(item.get("alert_ids")) == (association == "linked")
                ]
            if cursor:
                records = [
                    item
                    for item in records
                    if (
                        self._event_timestamp(item.get("timestamp")),
                        str(item.get("id", "")),
                    )
                    < cursor
                ]
            records.sort(
                key=lambda item: (
                    self._event_timestamp(item.get("timestamp")),
                    str(item.get("id", "")),
                ),
                reverse=direction == "DESC",
            )
            total = len(records)
            items = records[:limit]
            sort_values = [
                self._event_timestamp(item.get("timestamp")) for item in items
            ]
            has_more = len(records) > limit
        self._add_network_to_detections(items, "profile_ip", "timestamp")
        if self._query_value(query, "device") == "1":
            self._add_device_to_detections(items, "profile_ip")
        self._annotate_whitelisted_evidence(items)
        self._add_reporting_peers_to_evidence(items)
        next_cursor = (
            self._encode_cursor(
                sort_values[-1],
                str(items[-1]["id"]),
            )
            if has_more and items
            else None
        )
        return {
            "items": items,
            "total": int(total),
            **(
                {"full_total": int(full_total)}
                if full_total is not None
                else {}
            ),
            "page_size": len(items),
            "next_cursor": next_cursor,
            "range": range_name,
            "sort": sort_key,
            "order": direction.lower(),
        }

    def _get_ips_with_device_key(self, device_id: str) -> List[str]:
        """
        Returns the profile IPs that belong to the given device, so
        evidence() can find the evidence of a device with
        "profile_ip IN (...)". sqlite can use an index for that, and it
        can't when every row has to go through the device_key() SQL
        function.

        Parameters:
            device_id: the device key of the device ("mac:<mac>", see
                _map_ips_to_device_keys()). a host that is not grouped
                with other IPs has its own IP as its device key.

        Returns:
            the IPs that have that device key. device_id itself is added
            at the end unless it is an IP of a device with several IPs.
            so the list is empty only when device_id is such an IP,
            because that IP is not the key of any device.
        """
        device_keys = self._map_ips_to_device_keys()
        device_ips = [
            ip
            for ip, device_key in device_keys.items()
            if device_key == device_id
        ]
        if device_id not in device_keys:
            # an IP that is not in device_keys is its own device key
            device_ips.append(device_id)
        return device_ips

    def _alert_evidence(
        self,
        connection: sqlite3.Connection,
        alert: Dict[str, Any],
        maximum: int = 100,
    ) -> List[Dict[str, Any]]:
        """Load bounded durable or live evidence for one alert."""
        alert_id = str(alert["alert_id"])
        if getattr(self, "archive_mode", False):
            return self._get_evidence_of_archived_alert(alert_id, maximum)
        rows: List[sqlite3.Row] = []
        if self._table_exists(connection, "alert_evidence"):
            rows = connection.execute(
                "SELECT e.* FROM evidence e JOIN alert_evidence ae "
                "ON ae.evidence_id = e.evidence_id "
                "WHERE ae.alert_id = ? "
                "ORDER BY e.evidence_time DESC "
                "LIMIT ?",
                (alert_id, maximum),
            ).fetchall()
        if rows:
            items = [
                self._durable_evidence_row(connection, row) for row in rows
            ]
            self._add_network_to_detections(items, "profile_ip", "timestamp")
            self._annotate_whitelisted_evidence(items)
            return items
        profile_id = f"profile_{alert.get('ip_alerted', '')}"
        twid = str(alert.get("timewindow", ""))
        alert_map = self._loads(
            self.redis.hget(f"{profile_id}_{twid}", "alerts"), {}
        )
        ids = (
            self._id_list(alert_map.get(alert_id, []))
            if isinstance(alert_map, dict)
            else []
        )
        by_id = {item["id"]: item for item in self._redis_evidence()}
        items = [by_id[item] for item in ids if item in by_id][:maximum]
        self._add_network_to_detections(items, "profile_ip", "timestamp")
        self._annotate_whitelisted_evidence(items)
        return items

    def _get_evidence_of_archived_alert(
        self, alert_id: str, maximum: int
    ) -> List[Dict[str, Any]]:
        """
        Returns the evidence of an alert when the user is looking at an
        archived db.

        The archived db knows which evidence the alert is linked to, but
        the evidence itself can be in another file: the db of the run or
        another archive. So we look for it in all of these files.

        Parameters:
            alert_id: id of an alert of the archived db.
            maximum: the most evidence to return.

        Returns:
            the newest evidence of the alert that we can still find,
            newest first, at most "maximum" of them.
        """
        evidence_by_id: Dict[str, Dict[str, Any]] = {}
        for db_path in self._get_alert_evidence_db_paths():
            if not db_path.is_file():
                continue
            try:
                evidence_by_id = self._add_alert_evidence_from_db(
                    db_path, alert_id, maximum, evidence_by_id
                )
            except (FileNotFoundError, sqlite3.OperationalError):
                # this file is gone, locked or has no evidence table
                continue
        alert_evidence = list(evidence_by_id.values())
        self._add_network_to_detections(
            alert_evidence, "profile_ip", "timestamp"
        )
        self._annotate_whitelisted_evidence(alert_evidence)
        return alert_evidence

    def _get_alert_evidence_db_paths(self) -> List[Path]:
        """
        Returns the db files where the evidence of an archived alert can
        be: the archived db the user is looking at, the db of the run and
        every other archive of this output directory.

        Returns:
            paths of the SQLite files. Some of them may not exist.
        """
        db_paths = [
            self.sqlite_path,
            self.output_dir / "databases" / "flows.sqlite",
        ]
        archives_dir = self.output_dir / "databases" / "archives"
        db_paths.extend(
            archive_path
            for archive_path in archives_dir.glob(ARCHIVE_FILENAME_GLOB)
            if self._is_other_archive(archive_path)
        )
        return db_paths

    def _is_other_archive(self, archive_path: Path) -> bool:
        """
        Returns True if the path is a real archive db and not the one the
        user is looking at.

        Parameters:
            archive_path: a file found in the archives directory.

        Returns:
            True if the file has the name of an archive, is not a symlink
            and is not self.sqlite_path.
        """
        return bool(
            ARCHIVE_FILENAME_PATTERN.fullmatch(archive_path.name)
            and archive_path != self.sqlite_path
            and not archive_path.is_symlink()
        )

    def _add_alert_evidence_from_db(
        self,
        db_path: Path,
        alert_id: str,
        maximum: int,
        evidence_by_id: Dict[str, Dict[str, Any]],
    ) -> Dict[str, Dict[str, Any]]:
        """
        Reads the evidence of an alert from one db file and adds it to
        the evidence found in the other files.

        Parameters:
            db_path: the SQLite file to read the evidence from.
            alert_id: id of the alert.
            maximum: the most evidence to keep.
            evidence_by_id: evidence id -> evidence found so far. The new
                evidence is added to it.

        Returns:
            evidence id -> evidence, only the newest "maximum" of them,
            newest first.
        """
        with sqlite3.connect(
            f"file:{db_path}?mode=ro", uri=True, timeout=1
        ) as db_connection:
            db_connection.row_factory = sqlite3.Row
            # the links between the alert and its evidence are in the db
            # the user is looking at
            db_connection.execute(
                "ATTACH DATABASE ? AS selected",
                (f"file:{self.sqlite_path}?mode=ro",),
            )
            evidence_rows = db_connection.execute(
                "SELECT e.* FROM main.evidence e "
                "JOIN selected.alert_evidence ae "
                "ON ae.evidence_id=e.evidence_id WHERE ae.alert_id=? "
                "ORDER BY e.evidence_time DESC,e.evidence_id DESC LIMIT ?",
                (alert_id, maximum),
            ).fetchall()
            for evidence_row in evidence_rows:
                if evidence_row["evidence_id"] in evidence_by_id:
                    continue
                evidence = self._durable_evidence_row(
                    db_connection, evidence_row
                )
                evidence_by_id[evidence["id"]] = evidence
            newest_first = sorted(
                evidence_by_id.items(),
                key=lambda id_and_evidence: (
                    id_and_evidence[1]["timestamp"],
                    id_and_evidence[0],
                ),
                reverse=True,
            )
            return dict(newest_first[:maximum])

    @staticmethod
    def _highest_threat(levels: Sequence[str]) -> str:
        """Select the highest canonical threat level."""
        rank = {
            "info": 0,
            "low": 1,
            "medium": 2,
            "high": 3,
            "critical": 4,
        }
        return max(levels or ["info"], key=lambda item: rank.get(item, 0))

    def _count_resolved_alerts(self, connection: sqlite3.Connection) -> int:
        """
        Returns how many alerts the user marked as resolved.

        Parameters:
            connection: connection to the db of this run.

        Returns:
            the number of resolved alerts, 0 if this db has no
            alert_reviews table.
        """
        if not self._table_exists(connection, "alert_reviews"):
            return 0
        return int(
            connection.execute(
                "SELECT COUNT(*) FROM alert_reviews "
                "WHERE status = 'resolved'"
            ).fetchone()[0]
        )

    def _build_alert_host_filter(
        self,
        connection: sqlite3.Connection,
        query: Dict[str, List[str]],
        start: Optional[float],
        end: Optional[float],
    ) -> tuple[str, List[Any]]:
        """
        Builds the WHERE conditions that _get_alerts_grouped_by_host_fast uses
        to choose the alerts, from the filters of the request.

        Parameters:
            connection: connection to the db of this run.
            query: the request. review, search and profile are read here.
            start: only alerts at or after this unix time. None = no limit.
            end: only alerts at or before this unix time. None = no limit.

        Returns:
            (where, params). where has the conditions joined with AND,
            for a query that reads the alerts table as "a". params has the
            values for its ? placeholders.
        """
        clauses = ["1 = 1"]
        params: List[Any] = []
        known_review_statuses = {
            "open",
            "active",
            "in_review",
            "resolved",
            "all",
        }
        review_status = self._query_value(query, "review", "open")
        if review_status not in known_review_statuses:
            review_status = "open"
        if review_status != "all":
            clauses.append(
                self._build_review_filter_sql(
                    connection, "alert", review_status, "a"
                )
            )
        if start is not None:
            clauses.append("CAST(a.alert_time AS REAL) >= ?")
            params.append(start)
        if end is not None:
            clauses.append("CAST(a.alert_time AS REAL) <= ?")
            params.append(end)
        search = self._query_value(query, "search").lower()
        if search:
            # look for the text in the alert and in the evidence behind it
            clauses.append(
                "(LOWER(a.alert_id) LIKE ? OR LOWER(a.ip_alerted) "
                "LIKE ? OR LOWER(a.label) LIKE ? OR "
                "EXISTS (SELECT 1 FROM alert_evidence ae JOIN evidence e "
                "ON e.evidence_id = ae.evidence_id "
                "WHERE ae.alert_id = a.alert_id AND "
                "(LOWER(e.evidence_type) LIKE ? OR "
                "LOWER(REPLACE(e.evidence_type, '_', ' ')) LIKE ? OR "
                "LOWER(e.description) LIKE ?)))"
            )
            params.extend([f"%{search}%"] * 6)
        profile = self._query_value(query, "profile")
        if profile:
            clauses.append("a.ip_alerted = ?")
            params.append(profile)
        return " AND ".join(clauses), params

    @staticmethod
    def _read_alert_host_groups(
        connection: sqlite3.Connection,
        score_expression: str,
        where: str,
        params: List[Any],
    ) -> List[Dict[str, Any]]:
        """
        Reads the alerts that match the filters, grouped by the IP they
        are about.

        Parameters:
            connection: connection to the db of this run.
            score_expression: SQL expression that gives the score of an
                alert.
            where: the conditions built by _build_alert_host_filter.
            params: the values for the ? placeholders in where.

        Returns:
            one dict per IP with ip_alerted, group_id (the same IP),
            alert_time (unix time of its newest alert), first_alert_time
            (of its oldest alert), alert_count, evidence_count (evidence
            linked to these alerts), alert_score (the highest score) and
            labels (the different labels joined with commas).
        """
        return [
            dict(host_row)
            for host_row in connection.execute(
                "SELECT a.ip_alerted, a.ip_alerted AS group_id, "
                "MAX(CAST(a.alert_time AS REAL)) AS alert_time, "
                "MIN(CAST(a.alert_time AS REAL)) AS first_alert_time, "
                "COUNT(*) AS alert_count, "
                "SUM((SELECT COUNT(*) FROM alert_evidence ae "
                "WHERE ae.alert_id = a.alert_id)) AS evidence_count, "
                f"MAX({score_expression}) AS alert_score, "
                "GROUP_CONCAT(DISTINCT COALESCE(a.label, '')) AS labels "
                f"FROM alerts a WHERE {where} GROUP BY a.ip_alerted",
                params,
            ).fetchall()
        ]

    @staticmethod
    def _read_medium_or_higher_threat_ranks(
        connection: sqlite3.Connection, where: str, params: List[Any]
    ) -> Dict[str, int]:
        """
        Finds the hosts whose alerts have evidence with a medium, high or
        critical threat level, and the highest of these levels per host.

        Parameters:
            connection: connection to the db of this run.
            where: the conditions built by _build_alert_host_filter.
            params: the values for the ? placeholders in where.

        Returns:
            dict of host ip -> 2 (medium), 3 (high) or 4 (critical).
            Hosts that only have low or info evidence are not in it.
        """
        # get the threat levels exactly as they are written in the db, so
        # the next query can compare threat_level without LOWER()
        medium_or_higher_levels = [
            str(level_row[0])
            for level_row in connection.execute(
                "SELECT DISTINCT threat_level FROM evidence "
                "WHERE threat_level IS NOT NULL"
            ).fetchall()
            if str(level_row[0]).lower() in {"critical", "high", "medium"}
        ]
        if not medium_or_higher_levels:
            return {}
        placeholders = ",".join("?" for _ in medium_or_higher_levels)
        rank_rows = connection.execute(
            "SELECT a.ip_alerted, MAX(CASE LOWER(e.threat_level) "
            "WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
            "WHEN 'medium' THEN 2 ELSE 0 END) AS threat_rank "
            "FROM evidence e JOIN alert_evidence ae "
            "ON ae.evidence_id = e.evidence_id JOIN alerts a "
            "ON a.alert_id = ae.alert_id "
            f"WHERE e.threat_level IN ({placeholders}) "
            f"AND {where} GROUP BY a.ip_alerted",
            (*medium_or_higher_levels, *params),
        ).fetchall()
        return {
            str(rank_row["ip_alerted"]): int(rank_row["threat_rank"])
            for rank_row in rank_rows
        }

    @staticmethod
    def _read_threat_ranks_of_hosts(
        connection: sqlite3.Connection,
        host_ips: List[str],
        where: str,
        params: List[Any],
    ) -> Dict[str, int]:
        """
        Reads the highest threat level of the evidence linked to the
        alerts of the given hosts.

        Parameters:
            connection: connection to the db of this run.
            host_ips: the hosts to look up.
            where: the conditions built by _build_alert_host_filter.
            params: the values for the ? placeholders in where.

        Returns:
            dict of host ip -> rank from 0 (info) to 4 (critical). A host
            whose alerts have no linked evidence is not in it.
        """
        if not host_ips:
            return {}
        placeholders = ",".join("?" for _ in host_ips)
        rank_rows = connection.execute(
            "SELECT a.ip_alerted, MAX(CASE LOWER(e.threat_level) "
            "WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
            "WHEN 'medium' THEN 2 WHEN 'low' THEN 1 "
            "ELSE 0 END) AS threat_rank "
            "FROM alerts a JOIN alert_evidence ae "
            "ON ae.alert_id = a.alert_id JOIN evidence e "
            "ON e.evidence_id = ae.evidence_id "
            f"WHERE {where} AND a.ip_alerted IN "
            f"({placeholders}) GROUP BY a.ip_alerted",
            (*params, *host_ips),
        ).fetchall()
        return {
            str(rank_row["ip_alerted"]): int(rank_row["threat_rank"])
            for rank_row in rank_rows
        }

    def _add_alert_host_threat_ranks(
        self,
        connection: sqlite3.Connection,
        host_groups: List[Dict[str, Any]],
        where: str,
        params: List[Any],
    ) -> None:
        """
        Sets "threat_rank" on every host: the highest threat level of the
        evidence behind its alerts, from 0 (info) to 4 (critical). A host
        whose alerts have no linked evidence gets 0.

        It is done in two steps. First we only look at the evidence that
        is medium or higher. A host found there is done. Then only the
        hosts that are left get all of their evidence checked.

        Parameters:
            connection: connection to the db of this run.
            host_groups: the hosts read by _read_alert_host_groups. Each
                of them is changed.
            where: the conditions built by _build_alert_host_filter.
            params: the values for the ? placeholders in where.
        """
        threat_ranks: Dict[str, int] = {}
        if host_groups:
            threat_ranks = self._read_medium_or_higher_threat_ranks(
                connection, where, params
            )
            hosts_without_rank = [
                str(host_group["ip_alerted"])
                for host_group in host_groups
                if str(host_group["ip_alerted"]) not in threat_ranks
            ]
            threat_ranks.update(
                self._read_threat_ranks_of_hosts(
                    connection, hosts_without_rank, where, params
                )
            )
        for host_group in host_groups:
            host_group["threat_rank"] = threat_ranks.get(
                str(host_group["ip_alerted"]), 0
            )

    # what the grouped alerts can be sorted by -> the key of a host group
    # that has the value to sort on
    _ALERT_HOST_SORT_COLUMNS = {
        "time": "alert_time",
        "host": "ip_alerted",
        "threat": "threat_rank",
        "label": "labels",
        "alerts": "alert_count",
        "evidence": "evidence_count",
        "score": "alert_score",
    }

    @staticmethod
    def _get_alert_host_sort_position(
        host_group: Dict[str, Any], sort_key: str
    ) -> tuple[Any, str]:
        """
        Returns the pair that decides where a host goes in the sorted list
        of _get_alerts_grouped_by_host_fast.

        Parameters:
            host_group: a host read by _read_alert_host_groups, with its
                threat_rank added.
            sort_key: what the user sorts by, a key of
                _ALERT_HOST_SORT_COLUMNS.

        Returns:
            (sort value, host ip). The sort value is lowercase text for
            host and label, and a float for the rest. The ip decides the
            order of the hosts that have the same sort value.
        """
        sort_column = RunDataReader._ALERT_HOST_SORT_COLUMNS[sort_key]
        column_value = host_group[sort_column]
        if sort_key in {"host", "label"}:
            sort_value = str(column_value or "").lower()
        else:
            sort_value = float(column_value or 0)
        return sort_value, str(host_group["group_id"])

    @staticmethod
    def _is_after_cursor(
        sort_position: tuple[Any, str],
        cursor: tuple[Any, str],
        direction: str,
    ) -> bool:
        """
        Returns True if a row comes after the last row of the previous
        page.

        Parameters:
            sort_position: (sort value, id) of the row.
            cursor: (sort value, id) of the last row of the previous page.
            direction: "ASC" or "DESC", the order the rows are shown in.

        Returns:
            True if the row belongs to this page or to a later one.
        """
        previous_page_end = (cursor[0], cursor[1])
        if direction == "ASC":
            return sort_position > previous_page_end
        return sort_position < previous_page_end

    def _build_alert_host_item(
        self, host_group: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Builds what the browser gets for one host of the grouped alerts.

        Parameters:
            host_group: a host read by _read_alert_host_groups, with its
                threat_rank added. It is not changed.

        Returns:
            a copy of host_group with clean numbers and text, id instead
            of group_id, threat_level instead of threat_rank and label
            instead of labels. The score fields and what we know about
            the IP are added to it.
        """
        host_item = dict(host_group)
        host_item["id"] = str(host_item.pop("group_id"))
        host_item["threat_level"] = self._threat_from_rank(
            host_item.pop("threat_rank")
        )
        host_item["alert_time"] = float(host_item["alert_time"] or 0)
        host_item["first_alert_time"] = float(
            host_item["first_alert_time"] or 0
        )
        host_item["alert_count"] = int(host_item["alert_count"] or 0)
        host_item["evidence_count"] = int(host_item["evidence_count"] or 0)
        host_item["label"] = str(host_item.pop("labels") or "")
        host_item.update(
            self._score_fields(
                host_item["alert_score"],
                host_item["alert_score"],
                "highest threshold-crossing score for this host",
            )
        )
        host_item.update(self._ip_context_for_ip(str(host_item["ip_alerted"])))
        return host_item

    def _build_alert_host_page(
        self,
        host_groups: List[Dict[str, Any]],
        sort_key: str,
        direction: str,
        cursor: Optional[tuple[Any, str]],
        limit: int,
    ) -> tuple[List[Dict[str, Any]], Optional[str]]:
        """
        Sorts the hosts of the grouped alerts and builds the page that
        was asked for.

        Parameters:
            host_groups: all the hosts that match the filters, with their
                threat_rank. The list is sorted in place.
            sort_key: what the user sorts by, a key of
                _ALERT_HOST_SORT_COLUMNS.
            direction: "ASC" or "DESC".
            cursor: (sort value, host ip) of the last host of the
                previous page, or None for the first page.
            limit: the most hosts to put in the page.

        Returns:
            (items, next_cursor). items are the hosts of the page as
            built by _build_alert_host_item, with their network added.
            next_cursor is None on the last page.
        """
        host_groups.sort(
            key=lambda host_group: self._get_alert_host_sort_position(
                host_group, sort_key
            ),
            reverse=direction == "DESC",
        )
        if cursor:
            # drop the hosts that the previous pages already showed
            host_groups = [
                host_group
                for host_group in host_groups
                if self._is_after_cursor(
                    self._get_alert_host_sort_position(host_group, sort_key),
                    cursor,
                    direction,
                )
            ]
        page = host_groups[:limit]
        items = [
            self._build_alert_host_item(host_group) for host_group in page
        ]
        self._add_network_to_detections(
            items, "ip_alerted", "alert_time", "first_alert_time"
        )
        next_cursor = None
        if len(host_groups) > limit and page:
            last_sort_value, last_host_ip = self._get_alert_host_sort_position(
                page[-1], sort_key
            )
            next_cursor = self._encode_cursor(last_sort_value, last_host_ip)
        return items, next_cursor

    def _get_alerts_grouped_by_host_fast(
        self, query: Dict[str, List[str]]
    ) -> Dict[str, Any]:
        """
        Returns one page of the alerts grouped by host, like
        _grouped_alerts but faster.

        _grouped_alerts looks up the evidence of every alert to get its
        threat level. Here the alerts are grouped by host first, and the
        threat level of each host is read after with one or two queries.
        The hosts are sorted and cut into pages in python.

        It cannot show the IPs of one device as one host and cannot
        filter by threat level, _grouped_alerts does these.

        Parameters:
            query: the filters, sort and cursor sent by the browser.
                With count_only=1 only the matching alerts are counted.

        Returns:
            dict with:
            items: the hosts of this page, see _build_alert_host_item.
            total: how many hosts match the filters.
            matching_total: how many alerts these hosts have.
            full_total: how many alerts this run has.
            open_total: full_total without the resolved alerts.
            page_size: how many hosts are in this page.
            next_cursor: cursor of the next page, None on the last page.
            range, sort, order: the time range and sort that were used.
            group: always "host".
            latest_alert_time: unix time of the newest alert of the run.
            With count_only=1 it only has matching_total and range.
        """
        count_only = self._query_value(query, "count_only") == "1"
        limit = self._limit(query)
        cursor = self._decode_cursor(self._query_value(query, "cursor"))
        # the hosts are sorted in python, so only the name of the sort
        # and its direction are needed here
        sort_names = {name: name for name in self._ALERT_HOST_SORT_COLUMNS}
        sort_key, _, direction = self._sort_spec(query, sort_names, "time")
        with self._connect_sqlite() as connection:
            connection.execute("BEGIN")
            score_expression = self._detector_score_expression(
                connection, "alerts"
            )
            latest = self._get_newest_detection_time(connection, "alerts")
            start, end, range_name = self._time_bounds(query, latest)
            start = self._get_start_time_for_network_filter(query, start)
            where, params = self._build_alert_host_filter(
                connection, query, start, end
            )
            if count_only:
                matching_alerts = connection.execute(
                    f"SELECT COUNT(*) FROM alerts a WHERE {where}", params
                ).fetchone()[0]
                return {
                    "matching_total": int(matching_alerts),
                    "range": range_name,
                }
            full_total = count_active_detection_records(connection, "alerts")
            open_total = full_total - self._count_resolved_alerts(connection)
            host_groups = self._read_alert_host_groups(
                connection, score_expression, where, params
            )
            self._add_alert_host_threat_ranks(
                connection, host_groups, where, params
            )
        total = len(host_groups)
        matching_total = sum(
            int(host_group["alert_count"] or 0) for host_group in host_groups
        )
        items, next_cursor = self._build_alert_host_page(
            host_groups, sort_key, direction, cursor, limit
        )
        return {
            "items": items,
            "total": total,
            "matching_total": matching_total,
            "full_total": full_total,
            "open_total": open_total,
            "page_size": len(items),
            "next_cursor": next_cursor,
            "range": range_name,
            "sort": sort_key,
            "order": direction.lower(),
            "group": "host",
            "latest_alert_time": latest,
        }

    def _grouped_alerts(self, query: Dict[str, List[str]]) -> Dict[str, Any]:
        """
        Return alerts aggregated by affected host.

        Parameters:
            query: Request filters, sort, range, and cursor values.

        Returns:
            Bounded host aggregate page with raw durable alert total.
        """
        device_view = self._query_value(query, "device") == "1"
        # the faster version cannot show the IPs of one device as one host
        # and cannot filter by threat level
        if not device_view and self._query_value(query, "threat").lower() in {
            "",
            "info_or_more",
        }:
            return self._get_alerts_grouped_by_host_fast(query)
        count_only = self._query_value(query, "count_only") == "1"
        limit = self._limit(query)
        search = self._query_value(query, "search").lower()
        threat = self._query_value(query, "threat").lower()
        profile = self._query_value(query, "profile")
        cursor = self._decode_cursor(self._query_value(query, "cursor"))
        threat_expression = (
            "COALESCE((SELECT MAX(CASE LOWER(e.threat_level) "
            "WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
            "WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) "
            "FROM alert_evidence ae JOIN evidence e "
            "ON e.evidence_id = ae.evidence_id "
            "WHERE ae.alert_id = alerts.alert_id), 0)"
        )
        evidence_expression = (
            "(SELECT COUNT(*) FROM alert_evidence ae "
            "WHERE ae.alert_id = alerts.alert_id)"
        )
        with self._connect_sqlite() as connection:
            connection.execute("BEGIN")
            self._register_device_key_sql_function(
                connection, device_view and (not count_only or bool(profile))
            )
            score_expression = self._detector_score_expression(
                connection, "alerts"
            )
            latest_row = {
                "latest": self._get_newest_detection_time(connection, "alerts")
            }
            latest = float(latest_row["latest"] or 0)
            start, end, range_name = self._time_bounds(query, latest)
            start = self._get_start_time_for_network_filter(query, start)
            clauses = ["1 = 1"]
            params: List[Any] = []
            review_status = self._query_value(query, "review", "open")
            if review_status not in {
                "open",
                "active",
                "in_review",
                "resolved",
                "all",
            }:
                review_status = "open"
            if review_status != "all":
                clauses.append(
                    self._build_review_filter_sql(
                        connection, "alert", review_status, "alerts"
                    )
                )
            if start is not None:
                clauses.append("CAST(alert_time AS REAL) >= ?")
                params.append(start)
            if end is not None:
                clauses.append("CAST(alert_time AS REAL) <= ?")
                params.append(end)
            if search:
                clauses.append(
                    "(LOWER(alert_id) LIKE ? OR LOWER(ip_alerted) LIKE ? "
                    "OR LOWER(label) LIKE ? OR "
                    "EXISTS (SELECT 1 FROM alert_evidence ae JOIN evidence e "
                    "ON e.evidence_id = ae.evidence_id "
                    "WHERE ae.alert_id = alerts.alert_id AND "
                    "(LOWER(e.evidence_type) LIKE ? OR "
                    "LOWER(REPLACE(e.evidence_type, '_', ' ')) LIKE ? OR "
                    "LOWER(e.description) LIKE ?)))"
                )
                term = f"%{search}%"
                params.extend([term] * 6)
            if profile:
                clauses.append(
                    "device_key(ip_alerted) = ?"
                    if device_view
                    else "ip_alerted = ?"
                )
                params.append(profile)
            if threat:
                # "high_or_more" means high and everything above it
                minimum_threat = threat.removesuffix("_or_more")
                threat_rank = {
                    "info": 0,
                    "low": 1,
                    "medium": 2,
                    "high": 3,
                    "critical": 4,
                }.get(minimum_threat)
                if threat_rank is not None:
                    operator = ">=" if threat.endswith("_or_more") else "="
                    clauses.append(f"{threat_expression} {operator} ?")
                    params.append(threat_rank)
            if count_only:
                total = connection.execute(
                    "SELECT COUNT(*) FROM alerts "
                    f"WHERE {' AND '.join(clauses)}",
                    params,
                ).fetchone()[0]
                return {"matching_total": int(total), "range": range_name}
            full_total = count_active_detection_records(connection, "alerts")
            open_total = full_total - self._count_resolved_alerts(connection)
            host_group = (
                "device_key(ip_alerted)" if device_view else "ip_alerted"
            )
            grouped_sql = (
                "SELECT MIN(ip_alerted) AS ip_alerted, "
                f"{host_group} AS group_id, "
                "GROUP_CONCAT(DISTINCT ip_alerted) AS device_ips, "
                "MAX(CAST(alert_time AS REAL)) AS alert_time, "
                "MIN(CAST(alert_time AS REAL)) AS first_alert_time, "
                f"MAX({threat_expression}) AS threat_rank, "
                "COUNT(*) AS alert_count, "
                f"SUM({evidence_expression}) AS evidence_count, "
                f"MAX({score_expression}) AS alert_score, "
                "GROUP_CONCAT(DISTINCT COALESCE(label, '')) AS labels "
                f"FROM alerts WHERE {' AND '.join(clauses)} "
                f"GROUP BY {host_group}"
            )
            grouped_params = params
            if device_view:
                # a device can have several IPs, show the IP of its newest
                # alert
                grouped_sql = (
                    "SELECT members.*, (SELECT ip_alerted FROM alerts WHERE "
                    f"{' AND '.join(clauses)} "
                    "AND alert_time = members.alert_time "
                    "AND device_key(ip_alerted) = "
                    "device_key(members.ip_alerted) "
                    "ORDER BY ip_alerted LIMIT 1) AS latest_profile_ip "
                    f"FROM ({grouped_sql}) members"
                )
                # the filters are now in the query twice
                grouped_params = [*params, *params]
            sort_key, sort_expression, direction = self._sort_spec(
                query,
                {
                    "time": "alert_time",
                    "host": (
                        "LOWER(latest_profile_ip)"
                        if device_view
                        else "LOWER(ip_alerted)"
                    ),
                    "threat": "threat_rank",
                    "label": "LOWER(labels)",
                    "alerts": "alert_count",
                    "evidence": "evidence_count",
                    "score": "alert_score",
                },
                "time",
            )
            group_totals = connection.execute(
                "SELECT COUNT(*) AS count, "
                "COALESCE(SUM(alert_count), 0) AS matching_total "
                f"FROM ({grouped_sql})",
                grouped_params,
            ).fetchone()
            total = int(group_totals["count"])
            matching_total = int(group_totals["matching_total"])
            outer_clauses: List[str] = []
            outer_params: List[Any] = []
            if cursor:
                outer_clauses.append(
                    self._cursor_clause(sort_expression, "group_id", direction)
                )
                outer_params.extend([cursor[0], cursor[0], cursor[1]])
            outer_where = (
                f"WHERE {' AND '.join(outer_clauses)}" if outer_clauses else ""
            )
            rows = connection.execute(
                f"SELECT grouped.*, {sort_expression} AS sort_value "
                f"FROM ({grouped_sql}) grouped {outer_where} "
                f"ORDER BY {sort_expression} {direction}, "
                f"group_id {direction} LIMIT ?",
                (*grouped_params, *outer_params, limit + 1),
            ).fetchall()
        has_more = len(rows) > limit
        rows = rows[:limit]
        items = []
        for row in rows:
            item = dict(row)
            item.pop("sort_value", None)
            item["id"] = str(item.pop("group_id"))
            if "latest_profile_ip" in item:
                item["ip_alerted"] = item.pop("latest_profile_ip")
            if device_view:
                item["device_id"] = item["id"]
                item["device_ips"] = str(item.get("device_ips") or "").split(
                    ","
                )
            item["threat_level"] = self._threat_from_rank(
                item.pop("threat_rank")
            )
            item["alert_time"] = float(item["alert_time"] or 0)
            item["first_alert_time"] = float(item["first_alert_time"] or 0)
            item["alert_count"] = int(item["alert_count"] or 0)
            item["evidence_count"] = int(item["evidence_count"] or 0)
            item["label"] = str(item.pop("labels") or "")
            item.update(
                self._score_fields(
                    item["alert_score"],
                    item["alert_score"],
                    "highest threshold-crossing score for this host",
                )
            )
            item.update(self._ip_context_for_ip(str(item["ip_alerted"])))
            items.append(item)
        self._add_network_to_detections(
            items, "ip_alerted", "alert_time", "first_alert_time"
        )
        next_cursor = (
            self._encode_cursor(rows[-1]["sort_value"], str(items[-1]["id"]))
            if has_more and items
            else None
        )
        return {
            "items": items,
            "total": total,
            "matching_total": matching_total,
            "full_total": full_total,
            "open_total": open_total,
            "page_size": len(items),
            "next_cursor": next_cursor,
            "range": range_name,
            "sort": sort_key,
            "order": direction.lower(),
            "group": "host",
        }

    @classmethod
    def _is_single_alert_lookup(
        cls, query: Dict[str, List[str]], search: str
    ) -> bool:
        """
        Returns True if the request asks for one alert with its details
        and the search text is a full alert id.

        Parameters:
            query: the request sent by the browser.
            search: the lowercase search text of the request.

        Returns:
            True if the request has range=all, review=all, limit=1, does
            not turn the details off, and search looks like
            xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx in hex.
        """
        if cls._query_value(query, "range") != "all":
            return False
        if cls._query_value(query, "review") != "all":
            return False
        if cls._query_value(query, "limit") != "1":
            return False
        if cls._query_value(query, "details").lower() == "false":
            return False
        alert_id_format = (
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
        )
        return bool(re.fullmatch(alert_id_format, search))

    @filter_by_selected_network
    def alerts(self, query: Dict[str, List[str]]) -> Dict[str, Any]:
        """Return one filtered, cursor-bounded alert page."""
        if self._query_value(query, "group") == "host":
            return self._grouped_alerts(query)
        limit = self._limit(query)
        search = self._query_value(query, "search").lower()
        alert_id = self._query_value(query, "alert_id")
        if not alert_id and self._is_single_alert_lookup(query, search):
            # read that alert by its id, it is faster than a text search
            alert_id = search
            search = ""
        threat = self._query_value(query, "threat").lower()
        profile = self._query_value(query, "profile")
        device_id = self._query_value(query, "device_id")
        include_details = (
            self._query_value(query, "details").lower() != "false"
        )
        include_summary = self._query_value(query, "summary") == "1"
        cursor = self._decode_cursor(self._query_value(query, "cursor"))
        threat_expression = (
            "COALESCE((SELECT MAX(CASE LOWER(e.threat_level) "
            "WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
            "WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) "
            "FROM alert_evidence ae JOIN evidence e "
            "ON e.evidence_id = ae.evidence_id "
            "WHERE ae.alert_id = alerts.alert_id), 0)"
        )
        evidence_expression = (
            "(SELECT COUNT(*) FROM alert_evidence ae "
            "WHERE ae.alert_id = alerts.alert_id)"
        )
        with self._connect_sqlite() as connection:
            connection.execute("BEGIN")
            self._register_device_key_sql_function(connection, bool(device_id))
            score_expression = self._detector_score_expression(
                connection, "alerts"
            )
            latest_row = {
                "latest": self._get_newest_detection_time(connection, "alerts")
            }
            full_total = count_active_detection_records(connection, "alerts")
            open_total = full_total - self._count_resolved_alerts(connection)
            latest = float(latest_row["latest"] or 0)
            start, end, range_name = self._time_bounds(query, latest)
            start = self._get_start_time_for_network_filter(query, start)
            sort_key, sort_expression, direction = self._sort_spec(
                query,
                {
                    "time": "CAST(alert_time AS REAL)",
                    "host": "LOWER(COALESCE(ip_alerted, ''))",
                    "threat": threat_expression,
                    "tw": "LOWER(COALESCE(timewindow, ''))",
                    "tw_start": "COALESCE(tw_start, '')",
                    "tw_end": "COALESCE(tw_end, '')",
                    "label": "LOWER(COALESCE(label, ''))",
                    "evidence": evidence_expression,
                    "score": score_expression,
                    "id": "LOWER(alert_id)",
                },
                "time",
            )
            clauses = ["1 = 1"]
            params: List[Any] = []
            if alert_id:
                clauses.append("alert_id = ?")
                params.append(alert_id)
            review_status = self._query_value(query, "review", "open")
            if review_status not in {
                "open",
                "active",
                "in_review",
                "resolved",
                "all",
            }:
                review_status = "open"
            if review_status != "all":
                clauses.append(
                    self._build_review_filter_sql(
                        connection, "alert", review_status, "alerts"
                    )
                )
            if start is not None:
                clauses.append("CAST(alert_time AS REAL) >= ?")
                params.append(start)
            if end is not None:
                clauses.append("CAST(alert_time AS REAL) <= ?")
                params.append(end)
            if search:
                clauses.append(
                    "(LOWER(alert_id) LIKE ? OR LOWER(ip_alerted) LIKE ? "
                    "OR LOWER(label) LIKE ? OR "
                    "EXISTS (SELECT 1 FROM alert_evidence ae JOIN evidence e "
                    "ON e.evidence_id = ae.evidence_id "
                    "WHERE ae.alert_id = alerts.alert_id AND "
                    "(LOWER(e.evidence_type) LIKE ? OR "
                    "LOWER(REPLACE(e.evidence_type, '_', ' ')) LIKE ? OR "
                    "LOWER(e.description) LIKE ?)))"
                )
                term = f"%{search}%"
                params.extend([term] * 6)
            if profile:
                clauses.append("ip_alerted = ?")
                params.append(profile)
            if device_id:
                clauses.append("device_key(ip_alerted) = ?")
                params.append(device_id)
            if threat:
                # "high_or_more" means high and everything above it
                minimum_threat = threat.removesuffix("_or_more")
                threat_rank = {
                    "info": 0,
                    "low": 1,
                    "medium": 2,
                    "high": 3,
                    "critical": 4,
                }.get(minimum_threat)
                if threat_rank is not None:
                    operator = ">=" if threat.endswith("_or_more") else "="
                    clauses.append(f"{threat_expression} {operator} ?")
                    params.append(threat_rank)
            count_where = " AND ".join(clauses)
            count_params = list(params)
            if cursor:
                clauses.append(
                    self._cursor_clause(sort_expression, "alert_id", direction)
                )
                params.extend([cursor[0], cursor[0], cursor[1]])
            where = " AND ".join(clauses)
            total = connection.execute(
                f"SELECT COUNT(*) AS count FROM alerts WHERE {count_where}",
                count_params,
            ).fetchone()["count"]
            rows = connection.execute(
                f"SELECT alerts.*, {sort_expression} AS sort_value, "
                f"{threat_expression} AS threat_rank, "
                f"{evidence_expression} AS evidence_count "
                f"FROM alerts WHERE {where} ORDER BY "
                f"{sort_expression} {direction}, alert_id {direction} LIMIT ?",
                (*params, limit + 1),
            ).fetchall()
            has_more = len(rows) > limit
            items: List[Dict[str, Any]] = []
            sort_values: List[Any] = []
            for row in rows[:limit]:
                alert = dict(row)
                sort_values.append(alert.pop("sort_value"))
                threat_rank = alert.pop("threat_rank")
                evidence_count = int(alert.pop("evidence_count") or 0)
                alert["alert_time"] = float(alert["alert_time"] or 0)
                alert["evidence_count"] = evidence_count
                alert["threat_level"] = self._threat_from_rank(threat_rank)
                if self._table_exists(connection, "alert_reviews"):
                    review = connection.execute(
                        "SELECT * FROM alert_reviews WHERE alert_id = ?",
                        (alert["alert_id"],),
                    ).fetchone()
                    if review:
                        alert.update(
                            {
                                "review_status": review["status"],
                                "review_note": review["note"],
                                "review_updated_at": review["updated_at"],
                                "review_verdict": (
                                    review["verdict"]
                                    if "verdict" in review.keys()
                                    else ""
                                ),
                            }
                        )
                alert.setdefault("review_status", "active")
                alert.update(
                    self._score_fields(
                        alert.get("accumulated_threat_level"),
                        alert.get("accumulated_ratl"),
                        "when this alert crossed the threshold",
                    )
                )
                if include_details:
                    related = self._alert_evidence(connection, alert)
                    alert["evidence"] = related
                    alert["evidence_count"] = len(related)
                    alert["threat_level"] = self._highest_threat(
                        [
                            str(item.get("threat_level", "info")).lower()
                            for item in related
                        ]
                    )
                elif include_summary:
                    # the list shows the type and the start of the
                    # description of the newest evidence of the alert
                    newest_evidence = connection.execute(
                        "SELECT e.evidence_type, e.description "
                        "FROM alert_evidence ae JOIN evidence e "
                        "ON e.evidence_id = ae.evidence_id "
                        "WHERE ae.alert_id = ? "
                        "ORDER BY e.evidence_time DESC LIMIT 1",
                        (alert["alert_id"],),
                    ).fetchone()
                    alert["evidence_type"] = ""
                    alert["summary"] = ""
                    if newest_evidence:
                        alert["evidence_type"] = str(
                            newest_evidence["evidence_type"] or ""
                        )
                        alert["summary"] = str(
                            newest_evidence["description"] or ""
                        )[:240]
                alert.update(self._ip_context_for_ip(str(alert["ip_alerted"])))
                items.append(alert)
            if include_summary and items:
                alert_ids = [str(item["alert_id"]) for item in items]
                placeholders = ",".join("?" for _ in alert_ids)
                types_by_alert: Dict[str, List[Dict[str, Any]]] = defaultdict(
                    list
                )
                for type_row in connection.execute(
                    "SELECT ae.alert_id, COALESCE(e.evidence_type, '') "
                    "AS evidence_type, COUNT(*) AS type_count "
                    "FROM alert_evidence ae JOIN evidence e "
                    "ON e.evidence_id = ae.evidence_id "
                    f"WHERE ae.alert_id IN ({placeholders}) "
                    "GROUP BY ae.alert_id, e.evidence_type "
                    "ORDER BY type_count DESC, evidence_type",
                    alert_ids,
                ):
                    types_by_alert[str(type_row["alert_id"])].append(
                        {
                            "type": str(
                                type_row["evidence_type"] or "UNKNOWN"
                            ),
                            "count": int(type_row["type_count"]),
                        }
                    )
                for alert in items:
                    alert["evidence_types"] = types_by_alert[
                        str(alert["alert_id"])
                    ]
                if self._query_value(query, "modules") == "1":
                    evidence_columns = {
                        str(column[1])
                        for column in connection.execute(
                            "PRAGMA table_info(evidence)"
                        )
                    }
                    source_column = (
                        "e.source_module"
                        if "source_module" in evidence_columns
                        else "''"
                    )
                    modules_by_alert: Dict[str, set[str]] = defaultdict(set)
                    for module_row in connection.execute(
                        "SELECT DISTINCT ae.alert_id, e.evidence_type, "
                        f"{source_column} AS source_module "
                        "FROM alert_evidence ae JOIN evidence e "
                        "ON e.evidence_id = ae.evidence_id "
                        f"WHERE ae.alert_id IN ({placeholders})",
                        alert_ids,
                    ):
                        modules_by_alert[str(module_row["alert_id"])].add(
                            self._evidence_source_module(
                                module_row["source_module"],
                                str(module_row["evidence_type"] or ""),
                            )
                        )
                    for alert in items:
                        alert["evidence_modules"] = [
                            {"module": module}
                            for module in sorted(
                                modules_by_alert[str(alert["alert_id"])]
                            )
                        ]
            self._add_network_to_detections(items, "ip_alerted", "alert_time")
            if self._query_value(query, "device") == "1":
                self._add_device_to_detections(items, "ip_alerted")
        next_cursor = (
            self._encode_cursor(
                sort_values[-1],
                str(items[-1]["alert_id"]),
            )
            if has_more and items
            else None
        )
        return {
            "items": items,
            "total": int(total),
            "full_total": full_total,
            "open_total": open_total,
            "page_size": len(items),
            "next_cursor": next_cursor,
            "range": range_name,
            "sort": sort_key,
            "order": direction.lower(),
        }

    def _flow_uids_for_evidence(self, evidence_id: str) -> List[str]:
        """Read durable triggering flow IDs with a Redis fallback."""
        try:
            with self._connect_sqlite() as connection:
                if self._table_exists(connection, "evidence_flows"):
                    rows = connection.execute(
                        "SELECT uid FROM evidence_flows "
                        "WHERE evidence_id = ? ORDER BY uid LIMIT 1000",
                        (evidence_id,),
                    ).fetchall()
                    if rows:
                        return [
                            str(row["uid"]).strip()
                            for row in rows
                            if str(row["uid"]).strip()
                        ]
        except sqlite3.Error:
            pass
        return self._id_list(
            self.redis.hget("flows_causing_evidence", evidence_id)
        )

    @staticmethod
    def _is_connection_record_missing(group: Dict[str, Any]) -> bool:
        """
        Returns True if the connection of this uid is not in the db and
        it is worth looking for it in the zeek logs.

        ARP records never have a connection, so a group that only has ARP
        records is not missing anything.

        Parameters:
            group: the records that have the same uid. network_flow is the
                connection or None, protocol_flows is the list of the
                other records.

        Returns:
            True if network_flow is missing and the group is empty or has
            a record that is not ARP.
        """
        if group.get("network_flow"):
            return False
        protocol_records = group.get("protocol_flows") or []
        if not protocol_records:
            return True
        return any(
            RunDataReader._get_protocol_record_type(protocol_record) != "arp"
            for protocol_record in protocol_records
        )

    @staticmethod
    def _get_protocol_record_type(protocol_record: Dict[str, Any]) -> str:
        """
        Parameters:
            protocol_record: a record of the altflows table or of a zeek
                log, with the zeek line in its "flow" key.

        Returns:
            the type of the record in lowercase, for example "arp" or
            "dns". Empty if the record does not say its type.
        """
        return str(
            protocol_record.get("flow_type")
            or protocol_record.get("flow", {}).get("type_")
            or protocol_record.get("flow", {}).get("type")
            or ""
        ).lower()

    def _recover_flows_from_zeek_logs(
        self, grouped: Dict[str, Dict[str, Any]]
    ) -> int:
        """
        Looks in the zeek logs for the flows that are not in the db
        anymore, and adds what it finds to their groups.

        Only the newest lines of the logs are read, at most
        MAX_ZEEK_FALLBACK_BYTES bytes in all the logs together.

        Parameters:
            grouped: uid -> the records that have this uid. network_flow
                is the connection or None, protocol_flows is the list of
                the other records. The records found are added here.

        Returns:
            how many uids got at least one record from the zeek logs.
        """
        output_dir = getattr(self, "output_dir", None)
        if output_dir is None:
            return 0
        log_dirs = (
            Path(output_dir) / "web_interface" / "zeek_recovery",
            Path(output_dir) / "zeek_files",
        )
        bytes_left = MAX_ZEEK_FALLBACK_BYTES
        recovered_uids: set[str] = set()
        for log_type in ZEEK_FALLBACK_LOGS:
            for log_dir in log_dirs:
                bytes_left = self._recover_flows_from_zeek_log(
                    log_dir / f"{log_type}.log",
                    log_type,
                    grouped,
                    bytes_left,
                    recovered_uids,
                )
        return len(recovered_uids)

    def _recover_flows_from_zeek_log(
        self,
        log_path: Path,
        log_type: str,
        grouped: Dict[str, Dict[str, Any]],
        bytes_left: int,
        recovered_uids: set[str],
    ) -> int:
        """
        Reads the end of one zeek log and adds the lines of the wanted
        uids to their groups. A log that is missing or cannot be read is
        skipped.

        Parameters:
            log_path: the zeek log, with one JSON object per line.
            log_type: name of the log without ".log", for example "conn".
            grouped: uid -> its records, see _recover_flows_from_zeek_logs.
            bytes_left: how many bytes we are still allowed to read.
            recovered_uids: the uids that get a record are added to it.

        Returns:
            how many bytes are left for the next logs.
        """
        try:
            log_size = log_path.stat().st_size
            if not log_size or bytes_left <= 0:
                return bytes_left
            # read only the last bytes_left bytes of the log
            read_from = max(0, log_size - bytes_left)
            with log_path.open("rb") as log_file:
                log_file.seek(read_from)
                if read_from:
                    # we may be in the middle of a line, skip it
                    bytes_left -= len(log_file.readline())
                while bytes_left > 0:
                    line = log_file.readline()
                    if not line:
                        break
                    bytes_left -= len(line)
                    flow = self._parse_zeek_log_line(line)
                    if flow is None:
                        continue
                    uid = str(flow.get("uid") or "").strip()
                    if uid not in grouped:
                        continue
                    if self._add_zeek_record_to_group(
                        grouped[uid], uid, flow, log_type
                    ):
                        recovered_uids.add(uid)
        except OSError:
            pass
        return bytes_left

    @staticmethod
    def _parse_zeek_log_line(line: bytes) -> Optional[Dict[str, Any]]:
        """
        Parameters:
            line: one line of a zeek log in JSON format.

        Returns:
            the line as a dict, or None if it is not a JSON object.
        """
        try:
            flow = json.loads(line)
        except (TypeError, ValueError):
            return None
        if not isinstance(flow, dict):
            return None
        return flow

    @staticmethod
    def _add_zeek_record_to_group(
        group: Dict[str, Any], uid: str, flow: Dict[str, Any], log_type: str
    ) -> bool:
        """
        Adds a line of a zeek log to the records of its uid, if the group
        does not have this kind of record yet.

        A conn line becomes the network_flow of the group. A line of any
        other log is added to protocol_flows, one per log type.

        Parameters:
            group: the records of the uid, see _recover_flows_from_zeek_logs.
            uid: the uid of the line.
            flow: the line as a dict.
            log_type: the log the line comes from, for example "conn".

        Returns:
            True if the line was added to the group.
        """
        if log_type == "conn":
            table = "flows"
        else:
            table = "altflows"
        record = {
            "uid": uid,
            "flow": flow,
            "table": table,
            "flow_type": log_type,
            "source": "zeek_log",
            "event_time": flow.get("ts"),
        }
        if log_type == "conn":
            if group["network_flow"] is None:
                group["network_flow"] = record
                return True
            return False
        has_record_of_this_type = any(
            protocol_record.get("flow_type") == log_type
            for protocol_record in group["protocol_flows"]
        )
        if has_record_of_this_type:
            return False
        group["protocol_flows"].append(record)
        return True

    @filter_by_selected_network
    def get_flow_details(
        self, uid: str, query: Dict[str, List[str]]
    ) -> Dict[str, Any]:
        """
        Returns the connection that has this uid and one page of the
        other records saved for the same uid (dns, http, smb ...).

        If the connection is not in the db anymore, we try to get it from
        the zeek logs.

        Parameters:
            uid: the uid of the flow the user opened.
            query: "limit" is how many protocol records to return, 1 to
                100 and 20 by default. "cursor" is the next_cursor of the
                previous page.

        Returns:
            dict with:
            uid: the given uid.
            network_flow: the connection, or None if it was not found.
            protocol_flows: the protocol records of this page.
            protocol_flow_total: how many protocol records the uid has.
            next_cursor: cursor of the next page, None on the last page.
        """
        limit, after_rowid = self._get_protocol_page_request(query)
        details: Dict[str, Any] = {
            "uid": uid,
            "network_flow": None,
            "protocol_flows": [],
            "protocol_flow_total": 0,
            "next_cursor": None,
        }
        with self._connect_sqlite() as connection:
            if self._table_exists(connection, "flows"):
                details["network_flow"] = self._read_network_flow(
                    connection, uid
                )
            if self._table_exists(connection, "altflows"):
                details.update(
                    self._read_protocol_flows_page(
                        connection, uid, after_rowid, limit
                    )
                )
        if self._is_connection_record_missing(details):
            self._recover_flows_from_zeek_logs({uid: details})
            # the zeek logs may have added protocol records too
            details["protocol_flow_total"] = max(
                details["protocol_flow_total"], len(details["protocol_flows"])
            )
        return details

    def _get_protocol_page_request(
        self, query: Dict[str, List[str]]
    ) -> tuple[int, int]:
        """
        Reads which page of protocol records get_flow_details was asked for.

        Parameters:
            query: the request, with the optional "limit" and "cursor".

        Returns:
            (limit, after_rowid). limit is between 1 and 100, 20 when not
            given. after_rowid is the rowid of the last record of the
            previous page, 0 for the first page. (20, 0) if any of the
            two is not a number.
        """
        try:
            limit = max(
                1, min(int(self._query_value(query, "limit") or 20), 100)
            )
            after_rowid = max(0, int(self._query_value(query, "cursor") or 0))
        except ValueError:
            limit, after_rowid = 20, 0
        return limit, after_rowid

    def _read_network_flow(
        self, connection: sqlite3.Connection, uid: str
    ) -> Optional[Dict[str, Any]]:
        """
        Reads the connection that has this uid from the flows table.

        Parameters:
            connection: connection to the db of this run.
            uid: the uid of the flow.

        Returns:
            the row as a dict, with "flow" parsed from JSON and "table"
            set to "flows". None if the db does not have it.
        """
        flow_row = connection.execute(
            "SELECT * FROM flows WHERE uid=? LIMIT 1", (uid,)
        ).fetchone()
        if not flow_row:
            return None
        network_flow = dict(flow_row)
        network_flow["flow"] = self._loads(network_flow.get("flow"), {})
        network_flow["table"] = "flows"
        return network_flow

    def _read_protocol_flows_page(
        self,
        connection: sqlite3.Connection,
        uid: str,
        after_rowid: int,
        limit: int,
    ) -> Dict[str, Any]:
        """
        Reads one page of the protocol records of a uid from the altflows
        table, oldest first.

        The records of a uid are saved with the uid itself, or with the
        uid followed by ":smb:" or ":packet:" and more text.

        Parameters:
            connection: connection to the db of this run.
            uid: the uid of the flow.
            after_rowid: only rows after this rowid are returned.
            limit: the most records to return.

        Returns:
            dict with protocol_flow_total, protocol_flows and next_cursor,
            as described in get_flow_details.
        """
        # "uid>=X:smb: AND uid<X:smb;" matches every uid that starts with
        # "X:smb:", because ";" is the character after ":"
        same_flow = "uid=? OR (uid>=? AND uid<?) OR (uid>=? AND uid<?)"
        same_flow_params = (
            uid,
            uid + ":smb:",
            uid + ":smb;",
            uid + ":packet:",
            uid + ":packet;",
        )
        protocol_flow_total = connection.execute(
            f"SELECT COUNT(*) FROM altflows WHERE {same_flow}",
            same_flow_params,
        ).fetchone()[0]
        # one row more than the limit tells us if there is a next page
        protocol_rows = connection.execute(
            "SELECT rowid AS protocol_rowid, * FROM altflows "
            f"WHERE ({same_flow}) AND rowid>? ORDER BY rowid LIMIT ?",
            (*same_flow_params, after_rowid, limit + 1),
        ).fetchall()
        next_cursor = None
        if len(protocol_rows) > limit:
            next_cursor = str(protocol_rows[limit - 1]["protocol_rowid"])
        protocol_flows = []
        for protocol_row in protocol_rows[:limit]:
            protocol_record = dict(protocol_row)
            protocol_record.pop("protocol_rowid", None)
            protocol_record["flow"] = self._loads(
                protocol_record.get("flow"), {}
            )
            protocol_record["table"] = "altflows"
            protocol_flows.append(protocol_record)
        return {
            "protocol_flow_total": protocol_flow_total,
            "protocol_flows": protocol_flows,
            "next_cursor": next_cursor,
        }

    @filter_by_selected_network
    def flows_for_evidence(
        self, evidence_id: str, query: Optional[Dict[str, List[str]]] = None
    ) -> Dict[str, Any]:
        """
        Returns one page of the flows that caused an evidence. Each flow
        comes with the other records saved for the same uid (dns, http,
        smb ...). Flows that are not in the db anymore are looked for in
        the zeek logs.

        Parameters:
            evidence_id: id of the evidence.
            query: "limit" is how many flows to return, 1 to 100 and 20
                by default. "cursor" is the next_cursor of the previous
                page.

        Returns:
            dict with:
            items: list of {uid, network_flow, protocol_flows}.
            total: how many items are in this page.
            linked_uid_count: how many flow uids the evidence has.
            unavailable_flow_count: how many uids of this page were not
                found anywhere.
            network_flow_total: how many items have their connection.
            protocol_flow_total: how many protocol records the items have.
            recovered_flow_count: how many uids got a record from the
                zeek logs.
            page_size: same as total.
            next_cursor: cursor of the next page, None on the last page.
        """
        query = query or {}
        try:
            limit = max(
                1, min(int(self._query_value(query, "limit") or 20), 100)
            )
        except ValueError:
            limit = 20
        # the cursor is the last uid of the previous page
        after_uid = self._query_value(query, "cursor")[:256]
        total_uids = 0
        evidence_is_in_db = False
        uids = []
        with self._connect_sqlite() as connection:
            if self._table_exists(connection, "evidence_flows"):
                total_uids = int(
                    connection.execute(
                        "SELECT COUNT(*) FROM evidence_flows "
                        "WHERE evidence_id=? AND TRIM(uid) <> ''",
                        (evidence_id,),
                    ).fetchone()[0]
                )
                uids = [
                    str(row[0])
                    for row in connection.execute(
                        "SELECT uid FROM evidence_flows WHERE evidence_id=? "
                        "AND uid > ? AND TRIM(uid) <> '' ORDER BY uid LIMIT ?",
                        (evidence_id, after_uid, limit + 1),
                    )
                ]
            if not total_uids and self._table_exists(connection, "evidence"):
                # no saved links, use the uids written in the evidence
                evidence_row = connection.execute(
                    "SELECT data FROM evidence WHERE evidence_id=?",
                    (evidence_id,),
                ).fetchone()
                if evidence_row:
                    evidence_is_in_db = True
                    evidence = self._loads(evidence_row[0], {})
                    uids = self._id_list(evidence.get("uid", []))
                    if not uids and evidence.get("evidence_type") in {
                        "NETWORK_GPS_LOCATION_LEAKED",
                        "IP_GEOLOCATION_RESPONSE",
                    }:
                        # these evidence only know the packet, find the
                        # flow that the packet belongs to
                        packet = evidence.get("detection_details", {}).get(
                            "packet", {}
                        )
                        matching_flow = SQLiteDB.find_flow_containing_packet(
                            connection, packet
                        )
                        if matching_flow:
                            uids = [matching_flow["uid"]]
        if not total_uids:
            if not uids and not evidence_is_in_db:
                uids = self._flow_uids_for_evidence(evidence_id)
            if not uids and not evidence_is_in_db:
                for item in self._redis_evidence():
                    if item["id"] == evidence_id:
                        uids = self._id_list(item.get("uid", []))
                        break
            # these uids did not come sorted and cut from the db, so do
            # the paging here
            uids = sorted(
                {str(uid).strip() for uid in uids if str(uid).strip()}
            )
            total_uids = len(uids)
            uids = [uid for uid in uids if uid > after_uid][: limit + 1]
        has_more = len(uids) > limit
        page_uids = uids[:limit]
        next_cursor = page_uids[-1] if has_more else None
        bounded_uids = list(
            dict.fromkeys(uid.strip() for uid in page_uids if uid.strip())
        )
        if not bounded_uids:
            return {
                "items": [],
                "total": 0,
                "linked_uid_count": total_uids,
                "unavailable_flow_count": 0,
                "network_flow_total": 0,
                "protocol_flow_total": 0,
                "recovered_flow_count": 0,
                "page_size": 0,
                "next_cursor": None,
            }
        placeholders = ",".join("?" for _ in bounded_uids)
        grouped: Dict[str, Dict[str, Any]] = {
            uid: {"uid": uid, "network_flow": None, "protocol_flows": []}
            for uid in bounded_uids
        }
        with self._connect_sqlite() as connection:
            for table in ("flows", "altflows"):
                condition = f"uid IN ({placeholders})"
                parameters = list(bounded_uids)
                if table == "altflows":
                    # smb and packet records are saved with the uid of
                    # their connection followed by ":smb:" or ":packet:"
                    # and more text. "uid>=X:smb: AND uid<X:smb;" matches
                    # every uid that starts with "X:smb:"
                    for parent_uid in bounded_uids:
                        if not any(
                            marker in parent_uid
                            for marker in (":smb:", ":packet:")
                        ):
                            for marker in ("smb", "packet"):
                                condition += " OR (uid>=? AND uid<?)"
                                parameters.extend(
                                    [
                                        parent_uid + f":{marker}:",
                                        parent_uid + f":{marker};",
                                    ]
                                )
                rows = connection.execute(
                    f"SELECT * FROM {table} WHERE {condition} LIMIT 1000",
                    parameters,
                ).fetchall()
                for row in rows:
                    record = dict(row)
                    record["flow"] = self._loads(record.get("flow"), {})
                    record["table"] = table
                    uid = str(record.get("uid", ""))
                    if table == "altflows" and any(
                        marker in uid for marker in (":smb:", ":packet:")
                    ):
                        # show it under the connection it belongs to
                        uid = str(record["flow"].get("uid") or uid)
                    item = grouped.setdefault(
                        uid,
                        {
                            "uid": uid,
                            "network_flow": None,
                            "protocol_flows": [],
                        },
                    )
                    if table == "flows":
                        item["network_flow"] = record
                    else:
                        item["protocol_flows"].append(record)
            # a protocol record can bring a connection uid that the
            # evidence is not linked to, read these connections too
            uids_without_connection = [
                uid
                for uid, group in grouped.items()
                if group["protocol_flows"] and not group["network_flow"]
            ]
            if uids_without_connection:
                connection_placeholders = ",".join(
                    "?" for _ in uids_without_connection
                )
                for row in connection.execute(
                    "SELECT * FROM flows "
                    f"WHERE uid IN ({connection_placeholders})",
                    uids_without_connection,
                ):
                    record = dict(row)
                    record["flow"] = self._loads(record.get("flow"), {})
                    record["table"] = "flows"
                    grouped[record["uid"]]["network_flow"] = record
        recovered_flow_count = 0
        groups_to_recover = {
            uid: group
            for uid, group in grouped.items()
            if not any(marker in uid for marker in (":smb:", ":packet:"))
            and self._is_connection_record_missing(group)
        }
        if groups_to_recover:
            recovered_flow_count = self._recover_flows_from_zeek_logs(
                groups_to_recover
            )
        items = [
            group
            for group in grouped.values()
            if group["network_flow"] or group["protocol_flows"]
        ]
        for group in items:
            # keep one protocol record per uid, the last one read
            protocol_records_by_uid = {
                record["uid"]: record for record in group["protocol_flows"]
            }
            group["protocol_flows"] = list(protocol_records_by_uid.values())
        network_flow_total = sum(bool(item["network_flow"]) for item in items)
        protocol_flow_total = sum(
            len(item["protocol_flows"]) for item in items
        )
        available_uids = {item["uid"] for item in items}
        available_uids.update(
            record["uid"]
            for item in items
            for record in item["protocol_flows"]
        )
        return {
            "items": items,
            "total": len(items),
            "linked_uid_count": total_uids,
            "unavailable_flow_count": len(set(bounded_uids) - available_uids),
            "network_flow_total": network_flow_total,
            "protocol_flow_total": protocol_flow_total,
            "recovered_flow_count": recovered_flow_count,
            "page_size": len(items),
            "next_cursor": next_cursor,
        }

    def _snapshot(self, ip: str) -> Dict[str, Any]:
        """Read last-known host identity from the history database."""
        with self._connect_to_history_db() as connection:
            row = connection.execute(
                "SELECT observed_at, data FROM host_snapshots WHERE ip = ?",
                (ip,),
            ).fetchone()
        if not row:
            return {"ip": ip, "scope": self._scope(ip)}
        result = self._loads(row["data"], {})
        result["observed_at"] = float(row["observed_at"])
        return result

    def _live_host(self, ip: str) -> Dict[str, Any]:
        """Merge current Redis identity into a host snapshot."""
        result = self._snapshot(ip)
        profile_id = f"profile_{ip}"
        fields = self.redis.hgetall(profile_id)
        if not fields:
            result["live"] = False
            return result
        result.update(
            {
                "ip": ip,
                "scope": self._scope(ip),
                "hostname": fields.get("host_name")
                or result.get("hostname", ""),
                "mac": fields.get("MAC") or result.get("mac", ""),
                "mac_vendor": fields.get("MAC_vendor")
                or result.get("mac_vendor", ""),
                "threat_level": fields.get("threat_level", "info"),
                "max_threat_level": fields.get("max_threat_level", "info"),
                "dns": self._loads(self.redis.hget("DNSresolution", ip), {}),
                "live": True,
            }
        )
        return result

    def _restore_host_identities(
        self,
        hosts: List[Dict[str, Any]],
        query: Dict[str, List[str]],
        live_identity: Optional[Dict[str, Dict[str, Any]]] = None,
    ) -> None:
        """
        Fills the name and MAC of the given hosts with what the hosts db
        (hosts.sqlite) remembers about them. Redis forgets the host name
        and MAC of a profile after some time, the hosts db does not.

        If the IP now belongs to another device, the name, DNS name and
        MAC vendor that the host still shows from the old device are
        removed first.

        The same local IP can be a different device on every network
        slips captured from. So when a network is selected, the name, MAC
        and vendor that a local host shows are also removed first, unless
        its MAC is the one the hosts db has for that IP (it looks on the
        selected network first).

        Parameters:
            hosts: the hosts that are about to be shown or exported, each
                a dict with "ip". hostname, hostname_source, dns_name,
                dns_name_source, mac, mac_vendor and mac_address_type are
                changed in these dicts.
            query: the request. Its network filter decides which networks
                the saved names are taken from.
            live_identity: ip -> {"fields": the profile fields that were
                just read from redis}. Tells us the MAC and host name the
                IP has right now.
        """
        live_identity = live_identity or {}
        network_ids = self._get_networks_of_saved_host_names(query)
        # with a network selected, the MAC that redis has now for an IP may
        # have been learned on another network, so the hosts db is not told
        # about it
        live_macs: Dict[str, str] = {}
        if not network_ids:
            live_macs = {
                ip: (live_record.get("fields") or {}).get("MAC", "")
                for ip, live_record in live_identity.items()
            }
        saved_identities = run_read_only_host_profiles_query(
            HostProfileStore.get_identities_of_ips,
            getattr(
                self,
                "host_profiles_path",
                Path("permanent/host_profiles/hosts.sqlite"),
            ),
            [host["ip"] for host in hosts],
            network_ids,
            live_macs,
        )
        for host in hosts:
            saved_identity = saved_identities.get(host["ip"], {})
            if self._is_unsaved_private_reverse_dns_name(
                host["ip"], host, saved_identity
            ):
                host["hostname"] = ""
                host["hostname_source"] = ""
            live_fields = live_identity.get(host["ip"], {}).get("fields") or {}
            must_match_selected_network = (
                bool(network_ids) and host.get("scope") == "local"
            )
            matches_selected_network = self._is_mac_saved_for_ip(
                saved_identity, host.get("mac", "")
            )
            if must_match_selected_network and not matches_selected_network:
                self._clear_host_identity(host)
            if self._is_ip_of_another_device(saved_identity, host.get("mac")):
                host["hostname"] = self._get_live_host_name(
                    must_match_selected_network, live_fields, saved_identity
                )
                host["dns_name"] = ""
                host["mac_vendor"] = ""
                host["dns_name_source"] = ""
            if saved_identity.get("name"):
                host["hostname"] = saved_identity["name"]
                host["hostname_source"] = saved_identity["source"]
            if saved_identity.get("mac"):
                host["mac"] = saved_identity["mac"]
            host["mac_address_type"] = classify_mac(host.get("mac"))
            cached_vendor = str(host.get("mac_vendor") or "").strip()
            if not cached_vendor or cached_vendor.lower() in {
                "unknown",
                "vendor unknown",
            }:
                try:
                    offline_vendor = utils.get_mac_vendor_from_mac_addr(
                        host.get("mac", "")
                    )
                except OSError:
                    offline_vendor = None
                if offline_vendor:
                    host["mac_vendor"] = offline_vendor

    @staticmethod
    def _is_unsaved_private_reverse_dns_name(
        ip: str, host_record: Dict[str, Any], saved_identity: Dict[str, Any]
    ) -> bool:
        """
        The same private IP can be a different device on every network, so
        a reverse DNS name of a private IP is only shown when the hosts db
        saved it for this network and device.

        Parameters:
            ip: the IP of the host.
            host_record: the host from redis or the web history db, with
                its hostname_source.
            saved_identity: what the hosts db returned for the IP.

        Returns:
            True if the name of this private IP came from reverse DNS and
            the hosts db has no saved name for it.
        """
        return (
            not ipaddress.ip_address(ip).is_global
            and host_record.get("hostname_source") == "rDNS"
            and not saved_identity.get("name")
        )

    @staticmethod
    def _is_ip_of_another_device(
        saved_identity: Dict[str, Any], shown_mac: Any
    ) -> bool:
        """
        Returns True if the IP now belongs to a different device than the
        one whose name and MAC we are about to show.

        Parameters:
            saved_identity: what the hosts db returned for the IP. It can
                have identity_changed and mac.
            shown_mac: the MAC we have for this IP from redis or from the
                web history db. May be empty.

        Returns:
            True if the hosts db says the device changed, or if the saved
            MAC and the shown MAC are both known and are not the same.
        """
        if saved_identity.get("identity_changed"):
            return True
        saved_mac = saved_identity.get("mac")
        if not saved_mac or not shown_mac:
            return False
        return saved_mac != HostProfileStore._normalize_unicast_mac(shown_mac)

    @staticmethod
    def _is_mac_saved_for_ip(
        saved_identity: Dict[str, Any], shown_mac: Any
    ) -> bool:
        """
        Returns True if the hosts db saved a MAC for the IP and it is the
        same MAC we are about to show for it.

        When a network is selected, the hosts db looks for the IP on that
        network first. So the same MAC tells us that what we have for a
        local IP (name, MAC, vendor) is about the device the hosts db
        knows, and not about a device that has the same IP on another
        network.

        Parameters:
            saved_identity: what the hosts db returned for the IP. It can
                have mac.
            shown_mac: the MAC we have for this IP from redis or from the
                web history db. May be empty.
        """
        saved_mac = saved_identity.get("mac")
        return bool(
            saved_mac
            and saved_mac == HostProfileStore._normalize_unicast_mac(shown_mac)
        )

    @staticmethod
    def _clear_host_identity(host: Dict[str, Any]) -> None:
        """
        Empties the name, DNS name, MAC and MAC vendor of a host, because
        they may belong to the device that has the same IP on a network
        that is not selected.

        Parameters:
            host: the host that is about to be shown, changed in place.
        """
        host["hostname"] = ""
        host["hostname_source"] = ""
        host["dns_name"] = ""
        host["dns_name_source"] = ""
        host["mac"] = ""
        host["mac_vendor"] = ""

    @staticmethod
    def _get_live_host_name(
        must_match_selected_network: bool,
        live_fields: Dict[str, Any],
        saved_identity: Dict[str, Any],
    ) -> str:
        """
        Returns the host name that redis has now for an IP whose device
        changed, if we can show it.

        Parameters:
            must_match_selected_network: True if a network is selected and
                the IP is a local one, so the name has to be about the
                device the hosts db knows for this IP.
            live_fields: the profile fields of the IP that were just read
                from redis, with host_name and MAC.
            saved_identity: what the hosts db returned for the IP. It can
                have mac.

        Returns:
            the host name in redis. empty when redis has none, or when
            must_match_selected_network is True and the MAC in redis is not
            the one the hosts db saved for the IP.
        """
        live_name = live_fields.get("host_name", "")
        if not must_match_selected_network:
            return live_name
        live_mac = HostProfileStore._normalize_unicast_mac(
            live_fields.get("MAC", "")
        )
        if live_mac == saved_identity.get("mac"):
            return live_name
        return ""

    def _get_networks_of_saved_host_names(
        self, query: Dict[str, List[str]]
    ) -> List[str]:
        """
        Returns the ids of the networks whose saved host names should be
        used for this request.

        The same private IP can be a different device on every network
        slips captured from, so the names have to come from the networks
        the user is looking at.

        Parameters:
            query: the request. Its "network" value is only read when no
                network filter was set up for this request yet
                (self._active_network_filter).

        Returns:
            the network ids, sorted. An empty list means the names of all
            networks can be used.
        """
        interface_network_filter = getattr(
            self, "_active_network_filter", None
        )
        if interface_network_filter is not None:
            if getattr(interface_network_filter, "all_networks", False):
                return []
            return sorted(
                getattr(
                    interface_network_filter,
                    "selected_network_ids",
                    {interface_network_filter.network_id},
                )
            )
        network_filter = self._query_value(query, "network")
        if network_filter not in {"current", "connection"}:
            return []
        # the networks that the capture interfaces are connected to now
        return sorted(
            {
                interface_scope.network_id
                for _, interface_scope in self._get_network_filter_of_each_interface()
                if interface_scope.connection_start is not None
            }
        )

    def _get_organization_names_of_ips(
        self, ips: List[str]
    ) -> Dict[str, Dict[str, str]]:
        """
        Names public IPs after the organization that owns them (google,
        microsoft ...), using the IP ranges of these organizations that
        slips keeps in its cache db. get_host_names uses it for the IPs that
        have no other name.

        Parameters:
            ips: the IPs to name. Only the first MAX_PAGE_SIZE are
                checked, and only the public ones.

        Returns:
            ip -> {"name": the organization, "source": "Organization IP
            range"}. An IP that is in no range, or that two organizations
            claim with ranges of the same size, is not in it.
        """
        public_addresses = {}
        for ip in ips[:MAX_PAGE_SIZE]:
            try:
                address = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if address.is_global:
                public_addresses[ip] = address
        ranges_by_first_octet = self._read_organization_ranges(
            {utils.get_first_octet(ip) for ip in public_addresses}
        )
        names = {}
        for ip, address in public_addresses.items():
            organization = self._find_organization_of_address(
                address,
                ranges_by_first_octet.get(utils.get_first_octet(ip), []),
            )
            if organization is not None:
                names[ip] = {
                    "name": organization.title(),
                    "source": "Organization IP range",
                }
        return names

    def _read_organization_ranges(
        self, first_octets: set[str]
    ) -> Dict[str, List[tuple[str, Any]]]:
        """
        Reads from the cache db the IP ranges of every supported
        organization that start with one of the given first octets.

        The cache db has one hash per organization, "<org>_IPs", where
        the key is the first octet and the value is a JSON list of
        ranges.

        Parameters:
            first_octets: the first octet (the text before the first "."
                or ":") of the IPs we want to name.

        Returns:
            first octet -> list of (organization, range), where range is
            an ipaddress network object. Empty if the cache db cannot be
            read. At most 2048 ranges are used per organization and first
            octet.
        """
        range_keys = [
            (organization, first_octet)
            for organization in utils.supported_orgs
            for first_octet in sorted(first_octets)
        ]
        if not range_keys:
            return {}
        try:
            pipeline = self.cache.pipeline(transaction=False)
            for organization, first_octet in range_keys:
                pipeline.hget(f"{organization}_IPs", first_octet)
            cached_range_lists = pipeline.execute()
        except (AttributeError, redis.RedisError):
            return {}
        if not isinstance(cached_range_lists, (list, tuple)):
            return {}
        ranges_by_first_octet = {}
        for (organization, first_octet), cached_ranges in zip(
            range_keys, cached_range_lists
        ):
            range_texts = self._loads(cached_ranges, [])
            if not isinstance(range_texts, list):
                continue
            for range_text in range_texts[:2048]:
                try:
                    ip_range = ipaddress.ip_network(range_text)
                except (TypeError, ValueError):
                    continue
                ranges_by_first_octet.setdefault(first_octet, []).append(
                    (organization, ip_range)
                )
        return ranges_by_first_octet

    @staticmethod
    def _find_organization_of_address(
        address: ipaddress.IPv4Address | ipaddress.IPv6Address,
        organization_ranges: List[tuple[str, Any]],
    ) -> Optional[str]:
        """
        Finds the organization whose range has the address in it. If the
        address is in several ranges, the smallest range wins.

        Parameters:
            address: the public IP to look for.
            organization_ranges: (organization, range) pairs to check.

        Returns:
            the name of the organization. None if no range has the
            address, or if the smallest ranges around it belong to more
            than one organization.
        """
        matching_ranges = [
            (ip_range.prefixlen, organization)
            for organization, ip_range in organization_ranges
            if address.version == ip_range.version and address in ip_range
        ]
        if not matching_ranges:
            return None
        # the longest prefix is the smallest range
        longest_prefix = max(
            prefix_length for prefix_length, _ in matching_ranges
        )
        owners = {
            organization
            for prefix_length, organization in matching_ranges
            if prefix_length == longest_prefix
        }
        if len(owners) != 1:
            return None
        return owners.pop()

    @filter_by_selected_network
    def get_host_names(self, query: Dict[str, List[str]]) -> Dict[str, Any]:
        """
        Returns the name to show next to each of the given IPs, and where
        that name comes from. The pages ask for the IPs they show.

        Parameters:
            query: the request. Its "ip" values are the IPs to name. Only
                the first MAX_PAGE_SIZE are used, and values that are not
                IPs are skipped.

        Returns:
            {"names": {ip as it was sent: {"name": ..., "source": ...}}}.
            Both are empty when we know nothing about the IP. See
            _choose_host_name for the possible sources.
        """
        requested_ips = self._parse_requested_ips(query)
        ips = list(dict.fromkeys(requested_ips.values()))
        if not ips:
            return {"names": {}}
        host_profiles_path = getattr(
            self,
            "host_profiles_path",
            Path("permanent/host_profiles/hosts.sqlite"),
        )
        network_ids = self._get_networks_of_saved_host_names(query)
        user_annotations = run_read_only_host_profiles_query(
            HostProfileStore.get_annotations_of_ips,
            host_profiles_path,
            ips,
            network_ids,
        )
        snapshots = self._read_host_snapshots(ips)
        live_fields = self._read_live_host_fields(ips)
        # with a network selected, the MAC that redis has now for an IP may
        # have been learned on another network, so the hosts db is not told
        # about it
        live_macs: Dict[str, str] = {}
        if not network_ids:
            live_macs = {
                ip: fields_of_ip["mac"]
                for ip, fields_of_ip in live_fields.items()
                if "mac" in fields_of_ip
            }
        saved_identities = run_read_only_host_profiles_query(
            HostProfileStore.get_identities_of_ips,
            host_profiles_path,
            ips,
            network_ids,
            live_macs,
        )
        names: Dict[str, Dict[str, str]] = {}
        for ip in ips:
            names[ip] = self._choose_host_name(
                ip,
                user_annotations.get(ip, {}),
                saved_identities.get(ip, {}),
                snapshots.get(ip, {}),
                live_fields[ip],
                network_ids,
            )
        names.update(
            self._get_organization_names_of_ips(
                [ip for ip in ips if not names[ip]["name"]]
            )
        )
        return {
            "names": {
                requested_text: names[ip]
                for requested_text, ip in requested_ips.items()
            }
        }

    @staticmethod
    def _parse_requested_ips(query: Dict[str, List[str]]) -> Dict[str, str]:
        """
        Reads the IPs that get_host_names was asked to name.

        Parameters:
            query: the request, with its "ip" values.

        Returns:
            the IP as the page wrote it -> the same IP in its standard
            form. Only the first MAX_PAGE_SIZE values are read, and the
            ones that are not IPs are left out.
        """
        requested_ips: Dict[str, str] = {}
        for requested_text in query.get("ip", [])[:MAX_PAGE_SIZE]:
            try:
                ip = str(ipaddress.ip_address(requested_text))
            except ValueError:
                continue
            requested_ips[requested_text] = ip
        return requested_ips

    def _read_host_snapshots(self, ips: List[str]) -> Dict[str, Any]:
        """
        Reads what the web history db last saved about the given IPs.

        Parameters:
            ips: the IPs to read.

        Returns:
            ip -> the saved host record (hostname, mac, mac_vendor, dns
            ...). IPs that were never saved are not in it. Empty if the
            db cannot be read.
        """
        try:
            placeholders = ", ".join("?" for _ in ips)
            with connect_history(
                self.history_path, read_only=True
            ) as connection:
                snapshot_rows = connection.execute(
                    "SELECT ip, data FROM host_snapshots "
                    f"WHERE ip IN ({placeholders})",
                    ips,
                ).fetchall()
            return {
                str(snapshot_row["ip"]): self._loads(snapshot_row["data"], {})
                for snapshot_row in snapshot_rows
            }
        except (OSError, sqlite3.Error):
            return {}

    def _read_live_host_fields(
        self, ips: List[str]
    ) -> Dict[str, Dict[str, Any]]:
        """
        Reads what redis knows right now about the given IPs, with one
        round trip for all of them.

        Parameters:
            ips: the IPs to read.

        Returns:
            ip -> dict with host_name, dns (the DNSresolution entry of
            the IP, as JSON text), mac_vendor and mac. The dict of every
            IP is empty if redis cannot be read.
        """
        field_names = ("host_name", "dns", "mac_vendor", "mac")
        try:
            pipeline = self.redis.pipeline(transaction=False)
            for ip in ips:
                pipeline.hget(f"profile_{ip}", "host_name")
                pipeline.hget("DNSresolution", ip)
                pipeline.hget(f"profile_{ip}", "MAC_vendor")
                pipeline.hget(f"profile_{ip}", "MAC")
            redis_answers = pipeline.execute()
        except (AttributeError, redis.RedisError):
            redis_answers = []
        # the answers come back in one flat list, 4 per IP
        live_fields: Dict[str, Dict[str, Any]] = {}
        for ip_index, ip in enumerate(ips):
            first_answer = ip_index * len(field_names)
            live_fields[ip] = {
                field_name: redis_answers[first_answer + field_index]
                for field_index, field_name in enumerate(field_names)
                if first_answer + field_index < len(redis_answers)
            }
        return live_fields

    def _choose_host_name(
        self,
        ip: str,
        user_annotation: Dict[str, Any],
        saved_identity: Dict[str, Any],
        snapshot: Dict[str, Any],
        live_fields: Dict[str, Any],
        network_ids: List[str],
    ) -> Dict[str, str]:
        """
        Chooses the name to show for one IP. The first of these that
        exists is used:
            1. the name the user gave it (source "User name")
            2. the name saved in the hosts db (source as saved there)
            3. its host name from redis or the web history db ("Hostname")
            4. a name from DNS, reverse DNS or its ASN, see
               _find_name_in_ip_info
            5. the vendor of its MAC followed by " device" ("MAC vendor")

        If the IP now belongs to another device, everything the web
        history db saved and the host name in redis are about the old
        device, so they are not used, and steps 4 and 5 are skipped.

        The same is done for a local IP when a network is selected and the
        MAC in the web history db is not the one the hosts db has for the
        IP, because the same local IP can be a different device on every
        network.

        Parameters:
            ip: the IP to name.
            user_annotation: what the user saved for the IP in the hosts
                db, may have "name".
            saved_identity: what the hosts db learned about the IP, may
                have name, source, mac and identity_changed.
            snapshot: the host record of the web history db, or {}.
            live_fields: what redis knows now, see _read_live_host_fields.
            network_ids: the networks the saved names are taken from, see
                _get_networks_of_saved_host_names. empty when no network
                is selected.

        Returns:
            {"name": ..., "source": ...}. name is empty if nothing is
            known.
        """
        if self._is_unsaved_private_reverse_dns_name(
            ip, snapshot, saved_identity
        ):
            snapshot = {**snapshot, "hostname": ""}
        device_changed = self._is_ip_of_another_device(
            saved_identity, snapshot.get("mac")
        )
        must_match_selected_network = (
            bool(network_ids) and not ipaddress.ip_address(ip).is_global
        )
        matches_selected_network = self._is_mac_saved_for_ip(
            saved_identity, snapshot.get("mac", "")
        )
        if must_match_selected_network and not matches_selected_network:
            # what the web history db and redis have may be about a device
            # that has this IP on another network
            device_changed = True
        live_name = live_fields.get("host_name", "")
        if device_changed:
            snapshot = {}
            live_name = ""
        name = str(user_annotation.get("name") or "")
        source = "User name" if name else ""
        if not name and saved_identity.get("name"):
            name = saved_identity["name"]
            source = saved_identity["source"]
        if not name:
            name = str(live_name or snapshot.get("hostname") or "")
            source = "Hostname" if name else ""
        if not name and not device_changed:
            name, source = self._find_name_in_ip_info(
                ip, live_fields.get("dns"), snapshot
            )
        if not name and not device_changed:
            vendor = live_fields.get("mac_vendor", "") or snapshot.get(
                "mac_vendor"
            )
            if vendor:
                name = f"{str(vendor).strip()} device"
                source = "MAC vendor"
        return {"name": name, "source": source}

    def _find_name_in_ip_info(
        self, ip: str, live_dns: Any, snapshot: Dict[str, Any]
    ) -> tuple[str, str]:
        """
        Looks for a name of the IP in what slips learned about it from
        the network. The first of these that exists is used:
            1. the first domain that resolved to the IP (source "DNS")
            2. its reverse DNS name ("rDNS")
            3. the organization of its ASN, for public IPs only
               ("ASN organization")

        Parameters:
            ip: the IP to name.
            live_dns: the DNSresolution entry of the IP in redis, as JSON
                text, or None.
            snapshot: the host record of the web history db, or {}. Its
                "dns" is used when redis has no entry.

        Returns:
            (name, source). name is empty if none of them exists.
        """
        name = ""
        source = ""
        dns = self._loads(live_dns, {}) or snapshot.get("dns") or {}
        domains = dns.get("domains", []) if isinstance(dns, dict) else []
        if isinstance(domains, list) and domains:
            name = str(domains[0])
            source = "DNS"
        if not name:
            reverse_dns_name = self._read_reverse_dns_name(ip)
            if reverse_dns_name:
                name = reverse_dns_name
                source = "rDNS"
        if not name:
            organization = self._read_asn_organization(ip)
            if organization:
                name = organization
                source = "ASN organization"
        return name, source

    def _read_reverse_dns_name(self, ip: str) -> str:
        """
        Parameters:
            ip: the IP to look up.

        Returns:
            the reverse DNS name that the cache db has for the IP. Empty
            if there is none or the cache db cannot be read.
        """
        if getattr(self, "cache", None) is None:
            return ""
        # private IPs get their rDNS name from the hosts db, scoped to
        # their network
        if not ipaddress.ip_address(ip).is_global:
            return ""
        try:
            reverse_dns = self.cache.hget("IPsInfo:reverse_dns", ip)
        except (AttributeError, redis.RedisError):
            reverse_dns = None
        # the value can be plain text or JSON
        reverse_dns = self._loads(reverse_dns, reverse_dns)
        if isinstance(reverse_dns, (list, tuple)):
            reverse_dns = reverse_dns[0] if reverse_dns else ""
        if not reverse_dns:
            return ""
        return str(reverse_dns)

    def _read_asn_organization(self, ip: str) -> str:
        """
        Parameters:
            ip: the IP to look up.

        Returns:
            the organization of the ASN that the cache db has for the IP.
            Empty for an IP that is not public, when the organization is
            not known or when the cache db cannot be read.
        """
        if not ipaddress.ip_address(ip).is_global:
            return ""
        try:
            asn = self._loads(self.cache.hget("IPsInfo:asn", ip), {})
        except (AttributeError, redis.RedisError):
            return ""
        if not isinstance(asn, dict):
            return ""
        if asn.get("org") in {None, "", "Unknown"}:
            return ""
        return str(asn["org"])

    def _current_profile_threats(self) -> Dict[str, str]:
        """
        Read current maximum threat levels for live Redis profiles in one
        batch.

        Returns:
            Live profile IPs mapped to canonical lowercase threat levels.
        """
        try:
            profiles = self.redis.zrange("profiles", 0, -1)
            if not isinstance(profiles, (list, tuple)):
                return {}
            pipeline = self.redis.pipeline(transaction=False)
            for profile_id in profiles:
                pipeline.hget(str(profile_id), "max_threat_level")
            values = pipeline.execute()
        except (redis.RedisError, TypeError):
            return {}
        result: Dict[str, str] = {}
        for profile_id, value in zip(profiles, values):
            decoded = self._loads(value, value)
            result[str(profile_id).removeprefix(PROFILE_PREFIX)] = str(
                decoded or "info"
            ).lower()
        return result

    def _host_ips(
        self, ip: str, query: Optional[Dict[str, List[str]]] = None
    ) -> List[str]:
        """
        Returns the IPs of the host the user opened. this is only the given
        IP, unless the request groups hosts by device (device=1), then the
        other local IPs that have the same MAC are returned too.

        Parameters:
            ip: profile IP selected in the host page.
            query: query string values of the request. IPs are grouped by
                device only when it has device=1.

        Returns:
            list of IPs to use in SQL "IN (...)" filters, the given ip is
            always first. when a network is selected, the device IPs that
            were not seen on it are left out.
        """
        if self._query_value(query or {}, "device") == "1":
            device_keys = self._map_ips_to_device_keys()
            device_key = device_keys.get(ip)
            if device_key:
                device_ips = [
                    ip,
                    *sorted(
                        other_ip
                        for other_ip, other_device_key in device_keys.items()
                        if other_device_key == device_key and other_ip != ip
                    ),
                ]
                network_start = self._get_start_time_for_network_filter(
                    query or {}, None
                )
                if network_start is not None:
                    # keep only the IPs that were seen on the selected network
                    last_seen_times = self._get_last_seen_time_of_ips(
                        device_ips
                    )
                    device_ips = [
                        device_ip
                        for device_ip in device_ips
                        if last_seen_times.get(device_ip, 0) > 0
                        and last_seen_times[device_ip] >= network_start
                    ]
                return device_ips or [ip]
        return [ip]

    def _map_ips_to_device_keys(self) -> Dict[str, str]:
        """
        Maps each local IP to the device it belongs to, so the Hosts page
        can show the IPs of 1 machine (for example its IPv4 and IPv6) as 1
        device.

        IPs belong to the same device when their saved host snapshots have
        the same MAC. the IPs of the interfaces slips is capturing from are
        matched using the MAC that the OS reports.

        Returns:
            dict of IP -> device key ("mac:<mac>"). an IP that shares its
            MAC with no other IP is not in the dict. empty dict if the
            history db can't be read.
        """
        try:
            with connect_history(
                self.history_path, read_only=True
            ) as connection:
                snapshot_rows = connection.execute(
                    "SELECT ip, json_extract(data, '$.mac') AS mac, "
                    "json_extract(data, '$.scope') AS scope "
                    "FROM host_snapshots"
                ).fetchall()
        except (OSError, sqlite3.Error):
            return {}
        local_ips_of_mac = self._group_local_ips_by_mac(snapshot_rows)
        device_keys = {
            ip: f"mac:{mac}"
            for mac, ips in local_ips_of_mac.items()
            # a MAC with more than 16 IPs is not trusted to be 1 device
            if 1 < len(ips) <= 16
            for ip in ips
        }
        known_ips = {str(row["ip"]) for row in snapshot_rows}
        self._add_capture_interface_ips(device_keys, known_ips)
        return device_keys

    def _group_local_ips_by_mac(
        self, snapshot_rows: Sequence[sqlite3.Row]
    ) -> Dict[str, List[str]]:
        """
        Groups the local IPs of the saved host snapshots by their MAC.
        public IPs and broken or broadcast MACs are skipped, they can't tell
        us which IPs are the same device.

        Parameters:
            snapshot_rows: host_snapshots rows with ip, mac and scope.

        Returns:
            dict of MAC (lowercase, ":" separated) -> list of its local IPs.
        """
        local_ips_of_mac: Dict[str, List[str]] = defaultdict(list)
        for row in snapshot_rows:
            ip = str(row["ip"] or "")
            mac = str(row["mac"] or "").lower().replace("-", ":")
            if not self._is_single_device_mac(mac):
                continue
            if not self._is_local_unicast_ip(ip):
                continue
            if str(row["scope"] or "local") != "local":
                continue
            local_ips_of_mac[mac].append(ip)
        return local_ips_of_mac

    @staticmethod
    def _is_single_device_mac(mac: str) -> bool:
        """
        Returns True if the MAC is well formed and is not the all-zeros or
        the broadcast MAC.

        Parameters:
            mac: lowercase MAC separated by ":".
        """
        if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
            return False
        return mac not in {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}

    @staticmethod
    def _is_local_unicast_ip(ip: str) -> bool:
        """
        Returns True if the IP is a private or link-local address of 1 host,
        so not public, multicast, unspecified (0.0.0.0) or invalid.

        Parameters:
            ip: IPv4 or IPv6 address.
        """
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if not (address.is_private or address.is_link_local):
            return False
        return not (address.is_multicast or address.is_unspecified)

    @staticmethod
    def _is_capturing_from_interface(analysis: Dict[str, Any]) -> bool:
        """
        Returns True if slips is reading from an interface and the analysis
        did not end yet.

        Parameters:
            analysis: the "analysis" hash of redis.
        """
        return analysis.get("input_type") == "interface" and not analysis.get(
            "analysis_end"
        )

    def _add_capture_interface_ips(
        self, device_keys: Dict[str, str], known_ips: set[str]
    ) -> None:
        """
        Adds the IPs of the interfaces slips is capturing from to
        device_keys, using the MAC that the OS reports for each interface.
        does nothing when slips is not capturing from an interface now, or
        when redis or the OS can't be read.

        Parameters:
            device_keys: dict of IP -> device key, changed in place.
            known_ips: IPs that have a host snapshot. other IPs are not
                added.
        """
        try:
            analysis = self.redis.hgetall("analysis")
            if not self._is_capturing_from_interface(analysis):
                return
            os_interfaces = psutil.net_if_addrs()
            for interface_name in self._get_capture_interface_names(analysis):
                interface_addresses = os_interfaces.get(
                    interface_name.strip(), []
                )
                interface_mac = next(
                    (
                        HostProfileStore._normalize_unicast_mac(entry.address)
                        for entry in interface_addresses
                        if entry.family == psutil.AF_LINK
                    ),
                    "",
                )
                if not interface_mac:
                    continue
                for entry in interface_addresses:
                    if entry.family not in (socket.AF_INET, socket.AF_INET6):
                        continue
                    # link-local IPv6 addresses end with "%<interface>"
                    ip = str(
                        ipaddress.ip_address(entry.address.split("%", 1)[0])
                    )
                    if ip in known_ips:
                        device_keys[ip] = f"mac:{interface_mac}"
        except (AttributeError, OSError, ValueError, redis.RedisError):
            pass

    def _register_device_key_sql_function(
        self, connection: sqlite3.Connection, enabled: bool
    ) -> Dict[str, str]:
        """
        Adds a device_key(ip) SQL function to the given connection, so
        queries can group rows by device instead of by IP. device_key(ip)
        returns the IP itself when the IP is not part of a device or when
        grouping is off.

        Parameters:
            connection: sqlite connection used for this request.
            enabled: True if this request groups hosts by device.

        Returns:
            dict of IP -> device key (see _map_ips_to_device_keys()), empty
            when grouping is off.
        """
        device_keys = self._map_ips_to_device_keys() if enabled else {}
        connection.create_function(
            "device_key",
            1,
            lambda ip: device_keys.get(str(ip), str(ip)),
            deterministic=True,
        )
        return device_keys

    def _add_device_to_detections(
        self, items: List[Dict[str, Any]], ip_field: str
    ) -> None:
        """
        Adds "device_id" and "device_ips" to each alert or evidence of a
        page, so the web interface knows which device it belongs to. a
        record whose IP is not part of a device gets its own IP as the
        device.

        Parameters:
            items: the alerts or evidence of 1 page, changed in place.
            ip_field: name of the field that has the profile IP.
        """
        device_keys = self._map_ips_to_device_keys()
        ips_of_device: Dict[str, List[str]] = defaultdict(list)
        for ip, device_key in device_keys.items():
            ips_of_device[device_key].append(ip)
        for alert_or_evidence in items:
            ip = str(alert_or_evidence.get(ip_field) or "")
            device_key = device_keys.get(ip, ip)
            alert_or_evidence["device_id"] = device_key
            alert_or_evidence["device_ips"] = sorted(
                ips_of_device.get(device_key, [ip])
            )

    @staticmethod
    def _get_table_columns(
        connection: sqlite3.Connection, table: str, database: str = ""
    ) -> set[str]:
        """
        Returns the column names of a table. used to skip the columns that
        the db of an older slips version doesn't have.

        Parameters:
            connection: sqlite connection that can read the table.
            table: table name. it is put in the SQL as is, so never pass
                user input.
            database: name the db was attached with, like "run_db". empty
                for the main db of the connection.

        Returns:
            set of column names, empty if the table doesn't exist.
        """
        database_prefix = f"{database}." if database else ""
        return {
            str(column_info[1])
            for column_info in connection.execute(
                f"PRAGMA {database_prefix}table_info({table})"
            )
        }

    def _get_latest_host_event_time(
        self, connection: sqlite3.Connection
    ) -> float:
        """
        Returns the time the Hosts page uses as "now" when it filters hosts
        by a time range, like the last hour.

        Parameters:
            connection: connection to the web history db.

        Returns:
            unix timestamp in seconds. the current time while slips is
            reading live traffic. for a finished or saved run, the time of
            the newest flow, evidence or alert, or of the newest host
            snapshot when there are none. 0 when nothing is saved.
        """
        input_type = str(
            self.redis.hget("analysis", "input_type") or ""
        ).lower()
        is_live_input = input_type in {"interface", "stdin", "cyst"}
        is_viewing_old_data = getattr(self, "saved_view", False) or getattr(
            self, "archive_mode", False
        )
        if is_live_input and not is_viewing_old_data:
            return time.time()
        self._attach_run_db_to_history(connection)
        latest_event_time = float(
            connection.execute(
                "SELECT MAX(event_time) FROM flow_index"
            ).fetchone()[0]
            or 0
        )
        for table, time_column in (
            ("evidence", "evidence_time"),
            ("alerts", "alert_time"),
        ):
            table_columns = self._get_table_columns(
                connection, table, "run_db"
            )
            if time_column not in table_columns:
                continue
            if table == "evidence":
                time_expression = time_column
            else:
                time_expression = f"CAST({time_column} AS REAL)"
            newest_time = connection.execute(
                f"SELECT MAX({time_expression}) FROM scoped_{table}"
            ).fetchone()[0]
            latest_event_time = max(latest_event_time, float(newest_time or 0))
        if not latest_event_time:
            latest_event_time = float(
                connection.execute(
                    "SELECT MAX(observed_at) FROM host_snapshots"
                ).fetchone()[0]
                or 0
            )
        return latest_event_time

    # SQLite's MAX(a, b, ...) gives NULL when any of the values is NULL, so
    # "never seen" is this very old time inside MAX(), and it is turned back
    # into NULL after.
    NEVER_SEEN_SQL_TIME = "-1e300"

    def _build_host_last_seen_sql(
        self, connection: sqlite3.Connection, current_network: bool
    ) -> str:
        """
        Builds the SQL expression that gives the last time a host was
        really seen: the time of its newest flow, evidence or alert.

        hs.observed_at alone can't be used for that, because host
        snapshots are also saved when slips only updates what it knows
        about a host. so when the request is limited to the selected
        network, hs.observed_at is ignored and the times that the host
        profiles db saw the IP on that network are used instead.

        Parameters:
            connection: connection to the web history db. the db of the
                run is attached to it as run_db, and a host_observed_at(ip)
                SQL function is added when current_network is True.
            current_network: True if the request is limited to the selected
                network.

        Returns:
            SQL expression to use in a query on "host_snapshots hs". it
            gives a unix timestamp in seconds. for a host that was never
            seen it gives NULL when current_network is True, and
            hs.observed_at when it is False.
        """
        selected_networks = getattr(self, "_active_network_filter", None)
        if selected_networks:
            self._attach_run_db_to_history(connection)
        newest_flow_sql = self._build_newest_flow_time_sql(selected_networks)
        last_seen_sqls = [newest_flow_sql]
        if current_network:
            last_seen_sqls.append(self._register_host_observed_at(connection))
        elif getattr(self, "sqlite_path", None) is not None:
            self._attach_run_db_to_history(connection)
        last_seen_sqls.extend(
            self._build_newest_detection_time_sqls(connection)
        )
        if len(last_seen_sqls) > 1:
            newest_of_all = f"MAX({', '.join(last_seen_sqls)})"
        else:
            newest_of_all = newest_flow_sql
        last_seen_sql = f"NULLIF({newest_of_all}, {self.NEVER_SEEN_SQL_TIME})"
        if current_network:
            return last_seen_sql
        return f"COALESCE({last_seen_sql}, hs.observed_at)"

    @staticmethod
    def _is_limited_to_current_connection(
        selected_networks: Optional[Any],
    ) -> bool:
        """
        Returns True if the request only wants what happened since the
        interface last connected to its network, and we know when that was.

        Parameters:
            selected_networks: the SelectedNetworksFilter of this request, or
            None
                when no network is selected.
        """
        return bool(
            selected_networks
            and getattr(selected_networks, "connection_only", False)
            and selected_networks.connection_start is not None
        )

    def _build_newest_flow_time_sql(
        self, selected_networks: Optional[Any]
    ) -> str:
        """
        Builds the SQL for the time of the newest flow that the host of the
        "hs" row sent or received.

        Parameters:
            selected_networks: the SelectedNetworksFilter of this request, or
            None
                when no network is selected.

        Returns:
            SQL expression that gives a unix timestamp, or
            NEVER_SEEN_SQL_TIME for a host with no flows.
        """
        connection_start_filter = ""
        if self._is_limited_to_current_connection(selected_networks):
            connection_start = float(selected_networks.connection_start)
            connection_start_filter = (
                f" AND fi.event_time>={connection_start!r}"
            )
        never_seen = self.NEVER_SEEN_SQL_TIME
        return (
            "MAX(COALESCE((SELECT MAX(event_time) FROM flow_index fi "
            f"WHERE fi.src_ip=hs.ip{connection_start_filter}), {never_seen}), "
            "COALESCE((SELECT MAX(event_time) FROM flow_index fi "
            f"WHERE fi.dst_ip=hs.ip{connection_start_filter}), {never_seen}))"
        )

    def _register_host_observed_at(
        self, connection: sqlite3.Connection
    ) -> str:
        """
        Adds a host_observed_at(ip) SQL function to the connection. it
        gives the last time the host profiles db saw the IP on the network
        that slips is capturing from now, or NULL if it never did.

        Parameters:
            connection: connection to the web history db.

        Returns:
            SQL expression that calls the function for the "hs" row and
            gives NEVER_SEEN_SQL_TIME instead of NULL.
        """
        capture_network = self._get_header_networks()
        last_seen_on_network = run_read_only_host_profiles_query(
            HostProfileStore.get_last_observation_times,
            getattr(
                self,
                "host_profiles_path",
                Path("permanent/host_profiles/hosts.sqlite"),
            ),
            [capture_network.get("network_id", "")],
        )
        connection.create_function(
            "host_observed_at", 1, lambda ip: last_seen_on_network.get(ip)
        )
        return f"COALESCE(host_observed_at(hs.ip), {self.NEVER_SEEN_SQL_TIME})"

    def _build_newest_detection_time_sqls(
        self, connection: sqlite3.Connection
    ) -> List[str]:
        """
        Builds the SQL for the time of the newest evidence and the newest
        alert of the host of the "hs" row. a table is skipped when the db
        of the run doesn't have the columns we need (older slips versions).

        Parameters:
            connection: connection to the web history db that has the db of
                the run attached as run_db.

        Returns:
            list with 1 SQL expression per usable table, each gives a unix
            timestamp or NEVER_SEEN_SQL_TIME.
        """
        newest_detection_sqls = []
        for table, ip_column, time_column in (
            ("evidence", "profile_ip", "evidence_time"),
            ("alerts", "ip_alerted", "alert_time"),
        ):
            table_columns = self._get_table_columns(
                connection, table, "run_db"
            )
            if not {ip_column, time_column} <= table_columns:
                continue
            if table == "evidence":
                time_expression = time_column
            else:
                time_expression = f"CAST({time_column} AS REAL)"
            newest_detection_sqls.append(
                f"COALESCE((SELECT MAX({time_expression}) FROM scoped_{table} "
                f"WHERE {ip_column}=hs.ip), {self.NEVER_SEEN_SQL_TIME})"
            )
        return newest_detection_sqls

    def _get_last_seen_time_of_ips(
        self, ips: Sequence[str]
    ) -> Dict[str, float]:
        """
        Returns the last time each of the given IPs was really seen on the
        selected network (see _build_host_last_seen_sql()).

        Parameters:
            ips: IPs of 1 host or 1 device.

        Returns:
            dict of IP -> unix timestamp in seconds, 0 if the IP was never
            seen. IPs that have no host snapshot are not in the dict.
        """
        if not ips:
            return {}
        with self._connect_to_history_db() as connection:
            self._attach_run_db_to_history(connection)
            last_seen_sql = self._build_host_last_seen_sql(connection, True)
            placeholders = ",".join("?" for _ in ips)
            return {
                str(row["ip"]): float(row["seen"] or 0)
                for row in connection.execute(
                    f"SELECT hs.ip, {last_seen_sql} AS seen "
                    f"FROM host_snapshots hs WHERE hs.ip IN ({placeholders})",
                    ips,
                )
            }

    def _host_load(
        self, ip: str, query: Optional[Dict[str, List[str]]] = None
    ) -> Dict[str, Any]:
        """
        Returns the traffic totals of a host from the web history db.

        Parameters:
            ip: profile IP of the host.
            query: query string values of the request. with device=1 the
                totals include all the IPs of the device. when a network is
                selected, only flows seen since it was connected are
                counted.

        Returns:
            dict with flows, bytes, packets, inbound_flows, outbound_flows,
            inbound_bytes, outbound_bytes and last_seen (unix timestamp,
            0 when the host has no flows).
        """
        ips = self._host_ips(ip, query)
        predicate, params = self._ip_predicate(ips)
        network_start = self._get_start_time_for_network_filter(
            query or {}, None
        )
        if network_start is not None:
            # count only the flows seen since the selected network connected
            predicate += " AND event_time >= ?"
            params.append(network_start)
        placeholders = ",".join("?" for _ in ips)
        src_in = f"src_ip IN ({placeholders})"
        dst_in = f"dst_ip IN ({placeholders})"
        with self._connect_to_history_db() as connection:
            row = connection.execute(
                "SELECT COUNT(*) AS flows, COALESCE(SUM(bytes), 0) AS bytes, "
                "COALESCE(SUM(packets), 0) AS packets, "
                f"COALESCE(SUM(CASE WHEN {dst_in} AND NOT {src_in} "
                "THEN 1 ELSE 0 END), 0) AS inbound_flows, "
                f"COALESCE(SUM(CASE WHEN {src_in} AND NOT {dst_in} "
                "THEN 1 ELSE 0 END), 0) AS outbound_flows, "
                f"COALESCE(SUM(CASE WHEN {dst_in} AND NOT {src_in} "
                "THEN bytes ELSE 0 END), 0) AS inbound_bytes, "
                f"COALESCE(SUM(CASE WHEN {src_in} AND NOT {dst_in} "
                "THEN bytes ELSE 0 END), 0) AS outbound_bytes, "
                "COALESCE(MAX(event_time), 0) AS last_seen "
                f"FROM flow_index WHERE {predicate}",
                (
                    *ips,
                    *ips,
                    *ips,
                    *ips,
                    *ips,
                    *ips,
                    *ips,
                    *ips,
                    *params,
                ),
            ).fetchone()
        return (
            dict(row)
            if row
            else {
                "flows": 0,
                "bytes": 0,
                "packets": 0,
                "inbound_flows": 0,
                "outbound_flows": 0,
                "inbound_bytes": 0,
                "outbound_bytes": 0,
                "last_seen": 0,
            }
        )

    def _get_traffic_totals_of_ips(
        self, ips: List[str], network_start: Optional[float] = None
    ) -> Dict[str, Dict[str, Any]]:
        """
        Returns the traffic totals of all the hosts of 1 Hosts page, using
        1 query instead of 1 query per host.

        Parameters:
            ips: IPs of the hosts in the page.
            network_start: unix timestamp in seconds. flows older than it
                are not counted. None counts all the flows.

        Returns:
            dict of IP -> dict with flows, bytes, packets, inbound_flows,
            outbound_flows, inbound_bytes, outbound_bytes and last_seen.
            IPs that have no flows are not in the dict.
        """
        if not ips:
            return {}
        placeholders = ",".join("?" for _ in ips)
        network_start_filter = ""
        # the query filters source IPs and destination IPs separately, so
        # these arguments are passed twice
        filter_arguments: List[Any] = [*ips]
        if network_start is not None:
            network_start_filter = " AND event_time >= ?"
            filter_arguments.append(network_start)
        with self._connect_to_history_db() as connection:
            traffic_rows = connection.execute(
                "SELECT ip, COUNT(*) AS flows, SUM(bytes) AS bytes, "
                "SUM(packets) AS packets, "
                "SUM(inbound_flows) AS inbound_flows, "
                "SUM(outbound_flows) AS outbound_flows, "
                "SUM(inbound_bytes) AS inbound_bytes, "
                "SUM(outbound_bytes) AS outbound_bytes, "
                "MAX(event_time) AS last_seen FROM ("
                "SELECT src_ip AS ip, bytes, packets, event_time, "
                "0 AS inbound_flows, "
                "CASE WHEN src_ip != dst_ip THEN 1 ELSE 0 END "
                "AS outbound_flows, 0 AS inbound_bytes, "
                "CASE WHEN src_ip != dst_ip THEN bytes ELSE 0 END "
                "AS outbound_bytes FROM flow_index "
                f"WHERE src_ip IN ({placeholders}){network_start_filter} "
                "UNION ALL "
                "SELECT dst_ip AS ip, bytes, packets, event_time, "
                "1 AS inbound_flows, 0 AS outbound_flows, "
                "bytes AS inbound_bytes, 0 AS outbound_bytes "
                "FROM flow_index "
                f"WHERE dst_ip IN ({placeholders}){network_start_filter} "
                "AND src_ip != dst_ip) GROUP BY ip",
                (*filter_arguments, *filter_arguments),
            ).fetchall()
        return {str(row["ip"]): dict(row) for row in traffic_rows}

    def _count_evidence_and_alerts_of_ips(
        self,
        ips: List[str],
        network_start: Optional[float] = None,
        query: Optional[Dict[str, List[str]]] = None,
        include_evidence: bool = True,
    ) -> Dict[str, Dict[str, int]]:
        """
        Counts the evidence and the alerts of each of the given hosts.
        alerts that the user marked as resolved are not counted.

        Parameters:
            ips: IPs of the hosts in the Hosts page.
            network_start: unix timestamp in seconds, older evidence and
                alerts are not counted. it is replaced by the time range
                of query when query is given.
            query: query string values of the request. its time range and
                selected network limit what is counted, and
                hide_excluded=1 leaves out whitelisted evidence.
            include_evidence: False to count alerts only, for callers that
                take the evidence count from _get_evidence_stats_of_ips().

        Returns:
            dict of IP -> {"evidence": count, "alerts": count}. counts that
            the db of the run can't give stay 0.
        """
        counts = {ip: {"evidence": 0, "alerts": 0} for ip in ips}
        if not ips:
            return counts
        try:
            with self._connect_sqlite() as connection:
                for table in ("evidence", "alerts"):
                    if table == "evidence" and not include_evidence:
                        continue
                    count_of_ip = self._count_detections_per_ip(
                        connection, table, ips, network_start, query
                    )
                    for ip, detections_count in count_of_ip.items():
                        counts[ip][table] = detections_count
        except sqlite3.Error:
            pass
        return counts

    def _count_detections_per_ip(
        self,
        connection: sqlite3.Connection,
        table: str,
        ips: List[str],
        network_start: Optional[float],
        query: Optional[Dict[str, List[str]]],
    ) -> Dict[str, int]:
        """
        Counts the rows that each of the given IPs has in the evidence or
        the alerts table of the run.

        Parameters:
            connection: connection to the db of the run.
            table: "evidence" or "alerts".
            ips: profile IPs to count for.
            network_start: see _count_evidence_and_alerts_of_ips().
            query: see _count_evidence_and_alerts_of_ips().

        Returns:
            dict of IP -> number of rows. IPs with no rows are not in it.
        """
        if table == "evidence":
            ip_column = "profile_ip"
            time_column = "evidence_time"
            time_expression = "evidence_time"
        else:
            ip_column = "ip_alerted"
            time_column = "alert_time"
            time_expression = "CAST(alert_time AS REAL)"
        table_columns = self._get_table_columns(connection, table)
        start, end = network_start, None
        if query is not None and time_column in table_columns:
            start, end = self._get_detection_time_bounds(
                connection, table, time_expression, query
            )
        filters_sql = ""
        arguments: List[Any] = [*ips]
        if start is not None:
            filters_sql += f" AND {time_expression} >= ?"
            arguments.append(start)
        if end is not None:
            filters_sql += f" AND {time_expression} <= ?"
            arguments.append(end)
        index_hint = ""
        if table == "evidence":
            if self._should_hide_excluded_evidence(query, table_columns):
                filters_sql += " AND COALESCE(whitelisted, 0)=0"
            # with a network selected, "evidence" is a view of the evidence
            # of that network, and sqlite can't be told which index to use
            # for a view
            if not getattr(self, "_active_network_filter", None):
                index_hint = self._pick_evidence_index_hint(connection)
        elif self._table_exists(connection, "alert_reviews"):
            # alerts that the user resolved are not counted
            filters_sql += (
                " AND NOT EXISTS (SELECT 1 FROM alert_reviews ar "
                "WHERE ar.alert_id=alerts.alert_id AND ar.status='resolved')"
            )
        placeholders = ",".join("?" for _ in ips)
        count_rows = connection.execute(
            f"SELECT {ip_column} AS ip, COUNT(*) AS count "
            f"FROM {table}{index_hint} "
            f"WHERE {ip_column} IN ({placeholders})"
            f"{filters_sql} "
            f"GROUP BY {ip_column}",
            arguments,
        ).fetchall()
        return {str(row["ip"]): int(row["count"]) for row in count_rows}

    def _get_detection_time_bounds(
        self,
        connection: sqlite3.Connection,
        table: str,
        time_expression: str,
        query: Dict[str, List[str]],
    ) -> tuple[Optional[float], Optional[float]]:
        """
        Returns the time range that the request asks for, to filter the
        rows of the evidence or the alerts table.

        Parameters:
            connection: connection to the db of the run.
            table: "evidence" or "alerts".
            time_expression: SQL that gives the time of a row as a number.
            query: query string values of the request.

        Returns:
            (start, end) unix timestamps in seconds. None means no limit
            on that side.
        """
        if self._is_using_live_clock():
            # the range ends now, no need to look for the newest row
            newest_time = None
        else:
            newest_time = connection.execute(
                f"SELECT MAX({time_expression}) FROM {table}"
            ).fetchone()[0]
        start, end, _ = self._time_bounds(query, newest_time)
        return self._get_start_time_for_network_filter(query, start), end

    def _should_hide_excluded_evidence(
        self,
        query: Optional[Dict[str, List[str]]],
        evidence_columns: set[str],
    ) -> bool:
        """
        Returns True if the request asks to hide whitelisted evidence
        (hide_excluded=1) and the evidence table has the whitelisted
        column, older dbs don't.

        Parameters:
            query: query string values of the request, or None.
            evidence_columns: column names of the evidence table.
        """
        return (
            self._query_value(query or {}, "hide_excluded") == "1"
            and "whitelisted" in evidence_columns
        )

    @staticmethod
    def _pick_evidence_index_hint(connection: sqlite3.Connection) -> str:
        """
        Picks the index of the evidence table that makes counting the
        evidence of each host fast, because SQLite doesn't always pick the
        best one on its own.

        Parameters:
            connection: connection to the db of the run.

        Returns:
            " INDEXED BY <index>" to put right after the table name:
            evidence_group_cover_idx, or evidence_profile_time_idx when the
            db doesn't have it. an empty string when the db has none of
            the 2 indexes (older dbs).
        """
        evidence_indexes = {
            str(index_info[1])
            for index_info in connection.execute("PRAGMA index_list(evidence)")
        }
        if "evidence_group_cover_idx" in evidence_indexes:
            index_name = "evidence_group_cover_idx"
        else:
            index_name = "evidence_profile_time_idx"
        if index_name not in evidence_indexes:
            return ""
        return f" INDEXED BY {index_name}"

    def _get_evidence_stats_of_ips(
        self,
        ips: List[str],
        query: Dict[str, List[str]],
    ) -> Dict[str, Dict[str, Any]]:
        """
        Returns, for each of the given IPs, how many evidence it has, its
        highest score and its highest threat level. only the evidence in
        the time range and the network of the request is used, so the
        numbers match the evidence table of the host page.

        Parameters:
            ips: profile IPs of the hosts, or all the IPs of a device.
            query: query string values of the request: the time range (the
                whole run when not given), the selected network and
                hide_excluded=1 to leave out whitelisted evidence.

        Returns:
            dict of IP -> dict with:
                evidence: number of evidence.
                peak: highest accumulated score of the IP, or None.
                threat_rank: 0 (info) to 4 (critical), -1 when the IP has
                    no evidence with a known threat level.
            all IPs keep 0, None and -1 when the db of the run can't be
            read.
        """
        evidence_stats = {
            ip: {"evidence": 0, "peak": None, "threat_rank": -1} for ip in ips
        }
        if not ips:
            return evidence_stats
        try:
            with self._connect_sqlite() as connection:
                self._read_evidence_stats(
                    connection, ips, query, evidence_stats
                )
        except (OSError, sqlite3.Error):
            pass
        return evidence_stats

    def _read_evidence_stats(
        self,
        connection: sqlite3.Connection,
        ips: List[str],
        query: Dict[str, List[str]],
        evidence_stats: Dict[str, Dict[str, Any]],
    ) -> None:
        """
        Reads the evidence stats of the given IPs from the db of the run
        and puts them in evidence_stats. does the work of
        _get_evidence_stats_of_ips().

        Parameters:
            connection: connection to the db of the run.
            ips: profile IPs to read the stats of.
            query: query string values of the request.
            evidence_stats: dict of IP -> stats, changed in place. only
                the IPs that have evidence are changed.
        """
        selected_networks = getattr(self, "_active_network_filter", None)
        evidence_columns = self._get_table_columns(connection, "evidence")
        if "profile_ip" not in evidence_columns:
            return
        start, end = self._get_evidence_stats_time_bounds(
            connection, query, evidence_columns
        )
        # with a network selected, "evidence" is a view of the evidence of
        # that network, and sqlite can't be told which index to use for a
        # view
        index_hint = ""
        if not selected_networks:
            index_hint = self._pick_evidence_index_hint(connection)
        filters_sql, filter_arguments = self._build_evidence_stats_filters(
            query, evidence_columns, start, end
        )
        score_sql, threat_rank_sql = self._build_evidence_stats_columns(
            evidence_columns
        )
        # when the db has the network index, the evidence of the IPs is read
        # through it and the network of each evidence is checked here.
        # without it, the slower "evidence" view is read
        use_network_index = False
        if selected_networks:
            use_network_index = self._has_evidence_network_index(connection)
        # ask for 300 IPs at a time, sqlite limits the number of "?" in 1
        # query
        for offset in range(0, len(ips), 300):
            ips_batch = ips[offset : offset + 300]
            placeholders = ",".join("?" for _ in ips_batch)
            if use_network_index:
                self._read_evidence_stats_with_network_index(
                    connection,
                    selected_networks,
                    ips_batch,
                    score_sql,
                    threat_rank_sql,
                    filters_sql,
                    filter_arguments,
                    evidence_stats,
                )
                continue
            for stats_row in connection.execute(
                "SELECT profile_ip, COUNT(*) AS count, "
                f"MAX({score_sql}) AS peak, "
                f"MAX({threat_rank_sql}) AS rank "
                f"FROM evidence{index_hint} "
                f"WHERE profile_ip IN ({placeholders}){filters_sql} "
                "GROUP BY profile_ip",
                (*ips_batch, *filter_arguments),
            ):
                evidence_stats[str(stats_row[0])] = {
                    "evidence": int(stats_row[1]),
                    "peak": stats_row[2],
                    "threat_rank": int(stats_row[3]),
                }

    @staticmethod
    def _has_evidence_network_index(connection: sqlite3.Connection) -> bool:
        """
        Returns True if the evidence table of the run has the
        evidence_network_time_idx index. it has the network id and the
        interface of each evidence next to its IP, time, score and threat
        level. the dbs of older slips versions don't have it.

        Parameters:
            connection: connection to the db of the run.
        """
        evidence_indexes = {
            str(index_info[1])
            for index_info in connection.execute(
                "PRAGMA main.index_list(evidence)"
            )
        }
        return "evidence_network_time_idx" in evidence_indexes

    def _read_evidence_stats_with_network_index(
        self,
        connection: sqlite3.Connection,
        selected_networks: SelectedNetworksFilter,
        ips_batch: List[str],
        score_sql: str,
        threat_rank_sql: str,
        filters_sql: str,
        filter_arguments: List[Any],
        evidence_stats: Dict[str, Dict[str, Any]],
    ) -> None:
        """
        Reads the evidence stats of the given IPs when a network is
        selected, counting only the evidence that was seen on it. the
        evidence is read through the evidence_network_time_idx index, and
        the network of each evidence is checked here.

        Parameters:
            connection: connection to the db of the run. its "evidence"
                view has the evidence of the selected networks only.
            selected_networks: the SelectedNetworksFilter of this request.
            ips_batch: profile IPs to read the stats of, at most 300.
            score_sql: see _build_evidence_stats_columns().
            threat_rank_sql: see _build_evidence_stats_columns().
            filters_sql: see _build_evidence_stats_filters().
            filter_arguments: the values of the "?" in filters_sql.
            evidence_stats: dict of IP -> stats, changed in place. only
                the IPs that have evidence are changed.
        """
        network_id_sql = EVIDENCE_NETWORK_ID_SQL.format(alias="")
        interface_sql = EVIDENCE_INTERFACE_SQL.format(alias="")
        placeholders = ",".join("?" for _ in ips_batch)
        evidence_rows = connection.execute(
            "SELECT evidence_id,profile_ip,evidence_time,"
            f"{score_sql} AS score,{threat_rank_sql} AS rank,"
            f"{network_id_sql} AS network_id,{interface_sql} AS interface "
            "FROM main.evidence INDEXED BY evidence_network_time_idx "
            f"WHERE profile_ip IN ({placeholders}){filters_sql}",
            (*ips_batch, *filter_arguments),
        )
        # evidence id -> row of the evidence that don't store the interface
        # they were seen on. their network is looked up 300 at a time,
        # sqlite limits the number of "?" in 1 query
        evidence_without_interface: Dict[str, sqlite3.Row] = {}
        for evidence_row in evidence_rows:
            if evidence_row["evidence_time"] is None:
                continue
            if evidence_row["interface"]:
                self._add_evidence_with_interface_to_stats(
                    selected_networks, evidence_row, evidence_stats
                )
                continue
            evidence_id = str(evidence_row["evidence_id"])
            evidence_without_interface[evidence_id] = evidence_row
            if len(evidence_without_interface) < 300:
                continue
            self._add_evidence_without_interface_to_stats(
                connection, evidence_without_interface, evidence_stats
            )
            evidence_without_interface.clear()
        if evidence_without_interface:
            self._add_evidence_without_interface_to_stats(
                connection, evidence_without_interface, evidence_stats
            )

    def _add_evidence_with_interface_to_stats(
        self,
        selected_networks: SelectedNetworksFilter,
        evidence_row: sqlite3.Row,
        evidence_stats: Dict[str, Dict[str, Any]],
    ) -> None:
        """
        Counts the given evidence, which stores the interface it was seen
        on, if it was seen on one of the selected networks.

        Parameters:
            selected_networks: the SelectedNetworksFilter of this request.
            evidence_row: row with the evidence_time, network_id and
                interface of the evidence, and what
                _add_evidence_to_stats() needs.
            evidence_stats: dict of IP -> stats, changed in place.
        """
        is_on_selected_networks = selected_networks.is_seen_on_network(
            float(evidence_row["evidence_time"]),
            str(evidence_row["network_id"] or ""),
            str(evidence_row["interface"]),
        )
        if is_on_selected_networks:
            self._add_evidence_to_stats(evidence_stats, evidence_row)

    def _add_evidence_without_interface_to_stats(
        self,
        connection: sqlite3.Connection,
        evidence_without_interface: Dict[str, sqlite3.Row],
        evidence_stats: Dict[str, Dict[str, Any]],
    ) -> None:
        """
        Counts, from the given evidence that don't store the interface
        they were seen on, the ones that were seen on the selected
        networks.

        The network of such an evidence can only be known from the flows
        that caused it. the "evidence" view of the connection already
        does that, so it is asked which of the ids it has.

        Parameters:
            connection: connection to the db of the run. its "evidence"
                view has the evidence of the selected networks only.
            evidence_without_interface: evidence id -> row of the
                evidence, at most 300 so the ids fit in 1 query.
            evidence_stats: dict of IP -> stats, changed in place.
        """
        evidence_ids = list(evidence_without_interface)
        ids_on_selected_networks = connection.execute(
            "SELECT evidence_id FROM evidence WHERE evidence_id IN ("
            + ",".join("?" for _ in evidence_ids)
            + ")",
            evidence_ids,
        )
        for id_row in ids_on_selected_networks:
            self._add_evidence_to_stats(
                evidence_stats, evidence_without_interface[str(id_row[0])]
            )

    @staticmethod
    def _add_evidence_to_stats(
        evidence_stats: Dict[str, Dict[str, Any]], evidence_row: sqlite3.Row
    ) -> None:
        """
        Adds 1 evidence to the stats of the IP it belongs to.

        Parameters:
            evidence_stats: dict of IP -> stats, see
                _get_evidence_stats_of_ips(). changed in place.
            evidence_row: row with the profile_ip of the evidence, its
                score (None when it has none) and its rank (the threat
                rank, see _build_evidence_stats_columns()).
        """
        stats_of_ip = evidence_stats[str(evidence_row["profile_ip"])]
        stats_of_ip["evidence"] += 1
        if evidence_row["score"] is not None:
            score = float(evidence_row["score"])
            stats_of_ip["peak"] = max(stats_of_ip["peak"] or score, score)
        stats_of_ip["threat_rank"] = max(
            stats_of_ip["threat_rank"], int(evidence_row["rank"])
        )

    def _get_evidence_stats_time_bounds(
        self,
        connection: sqlite3.Connection,
        query: Dict[str, List[str]],
        evidence_columns: set[str],
    ) -> tuple[Optional[float], Optional[float]]:
        """
        Returns the time range that _get_evidence_stats_of_ips() should count
        evidence in. the whole run is used when the request has no range.

        Parameters:
            connection: connection to the db of the run.
            query: query string values of the request.
            evidence_columns: column names of the evidence table.

        Returns:
            (start, end) unix timestamps in seconds. None means no limit
            on that side.
        """
        newest_evidence_time = 0
        if (
            "evidence_time" in evidence_columns
            and not self._is_using_live_clock()
        ):
            newest_evidence_time = connection.execute(
                "SELECT MAX(evidence_time) FROM evidence"
            ).fetchone()[0]
        start, end, _ = self._time_bounds(
            {"range": ["all"], **query}, newest_evidence_time
        )
        return self._get_start_time_for_network_filter(query, start), end

    def _build_evidence_stats_filters(
        self,
        query: Dict[str, List[str]],
        evidence_columns: set[str],
        start: Optional[float],
        end: Optional[float],
    ) -> tuple[str, List[Any]]:
        """
        Builds the SQL filters that choose which evidence
        _get_evidence_stats_of_ips() counts.

        Parameters:
            query: query string values of the request.
            evidence_columns: column names of the evidence table.
            start: unix timestamp, older evidence is left out. None for
                no limit.
            end: unix timestamp, newer evidence is left out. None for no
                limit.

        Returns:
            (filters_sql, filter_arguments). filters_sql is empty or
            starts with " AND ", filter_arguments are the values of its
            "?".
        """
        filters_sql = ""
        filter_arguments: List[Any] = []
        if "evidence_time" in evidence_columns:
            if start is not None:
                filters_sql += " AND evidence_time >= ?"
                filter_arguments.append(start)
            if end is not None:
                filters_sql += " AND evidence_time <= ?"
                filter_arguments.append(end)
        if self._should_hide_excluded_evidence(query, evidence_columns):
            filters_sql += " AND COALESCE(whitelisted,0)=0"
        return filters_sql, filter_arguments

    def _build_evidence_stats_columns(
        self, evidence_columns: set[str]
    ) -> tuple[str, str]:
        """
        Builds the SQL that reads the score and the threat level of an
        evidence row for _get_evidence_stats_of_ips().

        Parameters:
            evidence_columns: column names of the evidence table.

        Returns:
            (score_sql, threat_rank_sql). score_sql is the accumulated
            score column of the score mode in use, or NULL when the db
            doesn't have it. threat_rank_sql turns threat_level into 0
            (info) to 4 (critical), and is -1 for unknown levels or when
            the db has no threat_level column.
        """
        if getattr(self, "score_mode", "ratl") == "ratl":
            score_sql = "accumulated_ratl"
        else:
            score_sql = "accumulated_threat_level"
        if score_sql not in evidence_columns:
            score_sql = "NULL"
        if "threat_level" in evidence_columns:
            threat_rank_sql = (
                "CASE LOWER(threat_level) WHEN 'critical' THEN 4 "
                "WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 "
                "WHEN 'info' THEN 0 ELSE -1 END"
            )
        else:
            threat_rank_sql = "-1"
        return score_sql, threat_rank_sql

    def _read_identities_of_ips(
        self, ips: List[str]
    ) -> Dict[str, Dict[str, Any]]:
        """
        Reads from redis what identifies each host of 1 Hosts page: its
        profile, its DNS names and the TI feeds that have it. uses 2 redis
        pipelines instead of several requests per host.

        Parameters:
            ips: IPs of the hosts in the page.

        Returns:
            dict of IP -> dict with:
                fields: the "profile_<ip>" hash of redis, empty when
                    redis doesn't have the profile.
                dns: the "DNSresolution" record of the IP.
                dns_name: reverse DNS name of the IP, else the first
                    domain that resolved to it, else "".
                dns_name_source: "rDNS", "DNS" or "".
                ti_feeds: names of the TI feeds that have the IP.
            empty dict when ips is empty or redis can't be read.
        """
        if not ips:
            return {}
        ip_info_fields = ("reverse_dns", "threatintelligence")
        profile_pipeline = self.redis.pipeline(transaction=False)
        cache_pipeline = self.cache.pipeline(transaction=False)
        for ip in ips:
            profile_pipeline.hgetall(f"profile_{ip}")
            profile_pipeline.hget("DNSresolution", ip)
            for ip_info_field in ip_info_fields:
                cache_pipeline.hget(f"IPsInfo:{ip_info_field}", ip)
        try:
            profile_replies = profile_pipeline.execute()
            cache_replies = cache_pipeline.execute()
        except redis.RedisError:
            return {}
        identities: Dict[str, Dict[str, Any]] = {}
        for ip_index, ip in enumerate(ips):
            # each IP has 2 replies in the profile pipeline, and 1 reply
            # per ip_info_fields in the cache pipeline
            profile_fields = profile_replies[ip_index * 2] or {}
            dns_resolution = self._loads(profile_replies[ip_index * 2 + 1], {})
            ip_info = {}
            for field_index, ip_info_field in enumerate(ip_info_fields):
                cache_reply = cache_replies[
                    ip_index * len(ip_info_fields) + field_index
                ]
                ip_info[ip_info_field] = self._loads(cache_reply, cache_reply)
            if not ipaddress.ip_address(ip).is_global:
                ip_info["reverse_dns"] = ""
            identities[ip] = self._build_host_identity(
                profile_fields, dns_resolution, ip_info
            )
        return identities

    @staticmethod
    def _build_host_identity(
        profile_fields: Dict[str, Any],
        dns_resolution: Any,
        ip_info: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Builds the identity record of 1 host from what redis has about it.

        Parameters:
            profile_fields: the "profile_<ip>" hash of the host.
            dns_resolution: the "DNSresolution" record of the IP, a dict
                with the "domains" that resolved to it.
            ip_info: the "reverse_dns" and "threatintelligence" values
                that the cache db has for the IP.

        Returns:
            dict with fields, dns, dns_name, dns_name_source and ti_feeds,
            see _read_identities_of_ips().
        """
        reverse_dns = ip_info.get("reverse_dns") or ""
        if isinstance(reverse_dns, (list, tuple)):
            reverse_dns = reverse_dns[0] if reverse_dns else ""
        domains = []
        if isinstance(dns_resolution, dict):
            domains = dns_resolution.get("domains", [])
        if not isinstance(domains, (list, tuple)):
            domains = [domains]
        ti_match = ip_info.get("threatintelligence") or {}
        ti_feed_names = []
        if isinstance(ti_match, dict):
            ti_feed_names = ti_match.get("source", [])
        if not isinstance(ti_feed_names, (list, tuple)):
            ti_feed_names = [ti_feed_names]
        if reverse_dns:
            dns_name_source = "rDNS"
        elif domains:
            dns_name_source = "DNS"
        else:
            dns_name_source = ""
        return {
            "fields": profile_fields,
            "dns": dns_resolution,
            "dns_name": str(reverse_dns or (domains[0] if domains else "")),
            "dns_name_source": dns_name_source,
            "ti_feeds": [
                str(feed_name) for feed_name in ti_feed_names if feed_name
            ],
        }

    def _build_host_alert_time_filter(
        self,
        connection: sqlite3.Connection,
        query: Dict[str, List[str]],
        evidence_columns: set[str],
    ) -> str:
        """
        Builds the SQL that limits the alerts that hosts() counts for each
        host to the time range and the network of the request.

        Parameters:
            connection: connection to the web history db that has the db
                of the run attached.
            query: query string values of the request.
            evidence_columns: column names of the evidence table of the
                run. no filter is built for older dbs that don't have
                evidence_time.

        Returns:
            SQL that starts with " AND " to add to a query on
            "scoped_alerts a", or an empty string for no filter.
        """
        if "evidence_time" not in evidence_columns:
            return ""
        newest_alert_time = connection.execute(
            "SELECT MAX(CAST(alert_time AS REAL)) FROM scoped_alerts"
        ).fetchone()[0]
        alerts_start, alerts_end, _ = self._time_bounds(
            query, newest_alert_time
        )
        alerts_start = self._get_start_time_for_network_filter(
            query, alerts_start
        )
        alert_time_filter = ""
        if alerts_start is not None:
            # _get_start_time_for_network_filter() gives infinity when no
            # network is connected, and infinity can't be written in SQL
            capped_alerts_start = min(alerts_start, 1e300)
            alert_time_filter += (
                f" AND CAST(a.alert_time AS REAL) >= {capped_alerts_start}"
            )
        if alerts_end is not None:
            alert_time_filter += (
                f" AND CAST(a.alert_time AS REAL) <= {alerts_end}"
            )
        return alert_time_filter

    @staticmethod
    def _register_host_evidence_functions(
        connection: sqlite3.Connection,
        evidence_stats: Dict[str, Dict[str, Any]],
    ) -> None:
        """
        Adds the SQL functions that let hosts() filter and sort the hosts
        by their evidence: host_evidence_count(ip), host_evidence_peak(ip)
        and host_evidence_threat(ip).

        Parameters:
            connection: connection to the web history db.
            evidence_stats: what _get_evidence_stats_of_ips() returned. an IP
                that is not in it has 0 evidence, no peak score and
                threat rank -1.
        """
        no_evidence_stats = {"evidence": 0, "peak": None, "threat_rank": -1}
        connection.create_function(
            "host_evidence_count",
            1,
            lambda ip: evidence_stats.get(ip, no_evidence_stats)["evidence"],
        )
        connection.create_function(
            "host_evidence_peak",
            1,
            lambda ip: evidence_stats.get(ip, no_evidence_stats)["peak"],
        )
        connection.create_function(
            "host_evidence_threat",
            1,
            lambda ip: evidence_stats.get(ip, no_evidence_stats)[
                "threat_rank"
            ],
        )

    def _register_host_triage_functions(
        self,
        connection: sqlite3.Connection,
        ips: List[str],
        search_text: str,
        annotation_networks: List[str],
    ) -> Dict[str, Dict[str, Any]]:
        """
        Adds the SQL functions that let hosts() filter, sort and search
        the hosts by what the user saved about them in the host profiles
        db:
            host_status(ip): the review status the user gave the host.
            host_labels(ip): the labels of the host joined by ", ".
            host_annotation_search(ip): lowercase json text of the status,
                labels, name, note and learned identity of the host, for
                the search box.

        Parameters:
            connection: connection to the web history db.
            ips: IPs of all the hosts that have a snapshot.
            search_text: text of the search box. the names, notes and
                identities are read only when it is not empty.
            annotation_networks: see _get_networks_of_saved_host_names().

        Returns:
            dict of IP -> {"status": ..., "labels": [...]} with the review
            status and labels of each host that has them.
        """
        host_profiles_path = getattr(
            self,
            "host_profiles_path",
            Path("permanent/host_profiles/hosts.sqlite"),
        )
        triage = run_read_only_host_profiles_query(
            HostProfileStore.get_triage_of_ips, host_profiles_path, ips
        )
        saved_annotations = {}
        saved_identities = {}
        if search_text:
            saved_annotations = run_read_only_host_profiles_query(
                HostProfileStore.get_annotations_of_ips,
                host_profiles_path,
                ips,
                annotation_networks,
            )
            saved_identities = run_read_only_host_profiles_query(
                HostProfileStore.get_identities_of_ips,
                host_profiles_path,
                ips,
                annotation_networks,
            )
        connection.create_function(
            "host_status",
            1,
            lambda ip: triage.get(ip, {}).get("status", ""),
        )
        connection.create_function(
            "host_labels",
            1,
            lambda ip: ", ".join(triage.get(ip, {}).get("labels", [])),
        )
        connection.create_function(
            "host_annotation_search",
            1,
            lambda ip: json.dumps(
                [
                    triage.get(ip, {}),
                    saved_annotations.get(ip, {}),
                    saved_identities.get(ip, {}),
                ],
                ensure_ascii=False,
            ).lower(),
        )
        return triage

    def _register_ti_feed_sort(
        self, connection: sqlite3.Connection, query: Dict[str, List[str]]
    ) -> None:
        """
        Adds the ti_feed_sort(ip) SQL function that hosts() uses to sort
        the hosts by the TI column. it gives the lowercase names of the TI
        feeds that have the IP, sorted and joined by ", ".

        The feed names are read from the cache db only when the request
        sorts by "ti". otherwise the function gives an empty string for
        all the IPs.

        Parameters:
            connection: connection to the web history db.
            query: query string values of the request.
        """
        feed_names_of_ip: Dict[str, str] = {}
        is_sorted_by_ti = self._query_value(query, "sort") == "ti"
        if is_sorted_by_ti and getattr(self, "cache", None) is not None:
            snapshot_ips = [
                str(row["ip"])
                for row in connection.execute(
                    "SELECT ip FROM host_snapshots"
                ).fetchall()
            ]
            cache_pipeline = self.cache.pipeline(transaction=False)
            for ip in snapshot_ips:
                cache_pipeline.hget("IPsInfo:threatintelligence", ip)
            try:
                cached_ti_matches = cache_pipeline.execute()
            except redis.RedisError:
                cached_ti_matches = []
            for ip, cached_ti_match in zip(snapshot_ips, cached_ti_matches):
                ti_match = self._loads(cached_ti_match, {})
                feed_names = []
                if isinstance(ti_match, dict):
                    feed_names = ti_match.get("source", [])
                if not isinstance(feed_names, (list, tuple)):
                    feed_names = [feed_names]
                feed_names_of_ip[ip] = ", ".join(
                    sorted(
                        str(feed_name).lower()
                        for feed_name in feed_names
                        if feed_name
                    )
                )
        connection.create_function(
            "ti_feed_sort", 1, lambda ip: feed_names_of_ip.get(str(ip), "")
        )

    @filter_by_selected_network
    def hosts(self, query: Dict[str, List[str]]) -> Dict[str, Any]:
        """Return one filtered, cursor-bounded historical host page."""
        if self._query_value(query, "device") == "1":
            return self._get_devices_page(query)
        limit = self._limit(query)
        search = self._query_value(query, "search").lower()
        scope = self._query_value(query, "scope")
        threat = self._query_value(query, "threat").lower()
        alerts_only = self._query_value(query, "alerts_only") == "1"
        hide_excluded = self._query_value(query, "hide_excluded") == "1"
        network_start = self._get_start_time_for_network_filter(query, None)
        annotation_networks = self._get_networks_of_saved_host_names(query)
        network_start_sql = (
            str(min(network_start, 1e300)) if network_start is not None else ""
        )
        current_threats = (
            self._current_profile_threats()
            if threat and threat != "info_or_more"
            else {}
        )
        # filtering or sorting by these columns needs the evidence stats of
        # all the hosts. otherwise they are read only for the hosts of the
        # page, after the page is chosen
        needs_stats_before_paging = bool(threat) or self._query_value(
            query, "sort"
        ) in {"threat", "evidence", "peak_score"}
        cursor = self._decode_cursor(self._query_value(query, "cursor"))
        with self._connect_to_history_db() as connection:
            connection.execute("BEGIN")
            self._attach_run_db_to_history(connection)
            latest = self._get_latest_host_event_time(connection)
            full_total = int(
                connection.execute(
                    "SELECT COUNT(*) AS count FROM host_snapshots WHERE ip != ''"
                ).fetchone()["count"]
            )
            evidence_columns = {
                str(row[1])
                for row in connection.execute(
                    "PRAGMA run_db.table_info(evidence)"
                ).fetchall()
            }
            start, end, range_name = self._time_bounds(query, latest)
            start = self._get_start_time_for_network_filter(query, start)
            alert_network_clause = self._build_host_alert_time_filter(
                connection, query, evidence_columns
            )
            flow_network_clause = (
                f" AND fi.event_time >= {network_start_sql}"
                if network_start is not None
                else ""
            )
            flow_expression = (
                "(SELECT COUNT(*) FROM flow_index fi "
                "WHERE (fi.src_ip = hs.ip OR fi.dst_ip = hs.ip)"
                + flow_network_clause
                + ")"
            )
            byte_expression = (
                "(SELECT COALESCE(SUM(bytes), 0) FROM flow_index fi "
                "WHERE (fi.src_ip = hs.ip OR fi.dst_ip = hs.ip)"
                + flow_network_clause
                + ")"
            )
            candidate_ips = [
                str(row[0])
                for row in connection.execute("SELECT ip FROM host_snapshots")
            ]
            evidence_stats_query = {
                "range": [self._query_value(query, "range", "live")],
                **query,
            }
            evidence_stats = (
                self._get_evidence_stats_of_ips(
                    candidate_ips, evidence_stats_query
                )
                if needs_stats_before_paging
                else {}
            )
            self._register_host_evidence_functions(connection, evidence_stats)
            evidence_expression = "host_evidence_count(hs.ip)"
            has_alert_reviews = bool(
                connection.execute(
                    "SELECT 1 FROM run_db.sqlite_master WHERE type = 'table' "
                    "AND name = 'alert_reviews'"
                ).fetchone()
            )
            alert_expression = (
                "(SELECT COUNT(*) FROM scoped_alerts a WHERE a.ip_alerted = hs.ip "
                + alert_network_clause
                + (
                    " AND NOT EXISTS (SELECT 1 FROM run_db.alert_reviews ar "
                    "WHERE ar.alert_id = a.alert_id AND ar.status = 'resolved')"
                    if has_alert_reviews
                    else ""
                )
                + ")"
            )
            last_seen_expression = self._build_host_last_seen_sql(
                connection, network_start is not None
            )
            threat_expression = (
                "host_evidence_threat(hs.ip)"
                if "threat_level" in evidence_columns
                else "CASE LOWER(COALESCE(json_extract(hs.data, '$.max_threat_level'), "
                "'info')) WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
                "WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END"
            )
            if "threat_level" in evidence_columns:
                current_threats = {}
            triage = self._register_host_triage_functions(
                connection, candidate_ips, search, annotation_networks
            )
            score_field = (
                "accumulated_ratl"
                if getattr(self, "score_mode", "ratl") == "ratl"
                else "accumulated_threat_level"
            )
            score_expression = (
                f"COALESCE(json_extract(hs.data, '$.{score_field}'), 0)"
            )
            peak_score_expression = (
                "host_evidence_peak(hs.ip)"
                if score_field in evidence_columns
                else "NULL"
            )
            peak_score_sort_expression = (
                f"COALESCE({peak_score_expression}, 0)"
            )
            self._register_ti_feed_sort(connection, query)
            sort_key, sort_expression, direction = self._sort_spec(
                query,
                {
                    "ip": "LOWER(hs.ip)",
                    "review": "host_status(hs.ip)",
                    "labels": "LOWER(host_labels(hs.ip))",
                    "scope": "LOWER(COALESCE(json_extract(hs.data, '$.scope'), ''))",
                    "hostname": (
                        "LOWER(COALESCE(json_extract(hs.data, '$.hostname'), ''))"
                    ),
                    "ti": "ti_feed_sort(hs.ip)",
                    "mac": "LOWER(COALESCE(json_extract(hs.data, '$.mac'), ''))",
                    "threat": threat_expression,
                    "flows": flow_expression,
                    "bytes": byte_expression,
                    "evidence": evidence_expression,
                    "alerts": alert_expression,
                    "score": score_expression,
                    "peak_score": peak_score_sort_expression,
                    "last_seen": last_seen_expression,
                },
                "last_seen",
            )
            clauses = ["hs.ip != ''"]
            params: List[Any] = []
            if start is not None:
                # look for the last seen time only of the hosts that were
                # active in the time range, it is slow to do for all hosts
                active_hosts_sql = (
                    self._build_live_host_candidates_sql(
                        connection, network_start is not None
                    )
                    .replace(":live_start", repr(min(start, 1e300)))
                    .replace(
                        ":live_end",
                        repr(min(end, 1e300) if end is not None else 1e300),
                    )
                )
                clauses.append(f"hs.ip IN ({active_hosts_sql})")
            if start is not None:
                clauses.append(f"{last_seen_expression} >= ?")
                params.append(start)
            if (
                range_name != "all" or network_start is not None
            ) and end is not None:
                clauses.append(f"{last_seen_expression} <= ?")
                params.append(end)
            if search:
                connection.create_function("mac_type", 1, classify_mac)
                clauses.append(
                    "(LOWER(hs.data) LIKE ? OR host_annotation_search(hs.ip) LIKE ? "
                    "OR REPLACE(mac_type(json_extract(hs.data, '$.mac')), '_', ' ') LIKE ?)"
                )
                params.extend([f"%{search}%"] * 3)
            review = self._query_value(query, "review")
            if review:
                clauses.append("host_status(hs.ip) = ?")
                params.append("" if review == "unmarked" else review)
            if scope:
                clauses.append("json_extract(hs.data, '$.scope') = ?")
                params.append(scope)
            if alerts_only:
                clauses.append(f"{alert_expression} > 0")
            if threat:
                # the filter is a level like "high", or "high_or_more"
                wanted_rank = EVIDENCE_THREAT_RANKS.get(
                    threat.removesuffix("_or_more")
                )
                comparison = ">=" if threat.endswith("_or_more") else "="
                snapshot_threat = f"{threat_expression} {comparison} ?"
                if current_threats:
                    live_ips = list(current_threats)
                    matching_ips = [
                        ip
                        for ip, level in current_threats.items()
                        if wanted_rank is not None
                        and (
                            EVIDENCE_THREAT_RANKS.get(level, 0) >= wanted_rank
                            if comparison == ">="
                            else EVIDENCE_THREAT_RANKS.get(level, 0)
                            == wanted_rank
                        )
                    ]
                    live_placeholders = ",".join("?" for _ in live_ips)
                    if matching_ips:
                        matching_placeholders = ",".join(
                            "?" for _ in matching_ips
                        )
                        clauses.append(
                            f"(hs.ip IN ({matching_placeholders}) OR "
                            f"(hs.ip NOT IN ({live_placeholders}) AND "
                            f"{snapshot_threat}))"
                        )
                        params.extend([*matching_ips, *live_ips, wanted_rank])
                    else:
                        clauses.append(
                            f"(hs.ip NOT IN ({live_placeholders}) AND "
                            f"{snapshot_threat})"
                        )
                        params.extend([*live_ips, wanted_rank])
                else:
                    clauses.append(snapshot_threat)
                    params.append(wanted_rank)
            count_where = " AND ".join(clauses)
            count_params = list(params)
            if cursor:
                clauses.append(
                    self._cursor_clause(sort_expression, "hs.ip", direction)
                )
                params.extend([cursor[0], cursor[0], cursor[1]])
            where = " AND ".join(clauses)
            total = connection.execute(
                f"SELECT COUNT(*) AS count FROM host_snapshots hs WHERE {count_where}",
                count_params,
            ).fetchone()["count"]
            rows = connection.execute(
                f"SELECT hs.ip, hs.observed_at, hs.data, "
                f"{peak_score_expression} AS peak_alert_score, "
                f"{last_seen_expression} AS activity_time, "
                f"{threat_expression} AS displayed_threat_rank, "
                f"{sort_expression} AS sort_value FROM host_snapshots hs "
                f"WHERE {where} ORDER BY {sort_expression} {direction}, "
                f"hs.ip {direction} LIMIT ?",
                (*params, limit + 1),
            ).fetchall()
        has_more = len(rows) > limit
        page_rows = rows[:limit]
        page_ips = [str(row["ip"]) for row in page_rows]
        if not needs_stats_before_paging:
            evidence_stats = self._get_evidence_stats_of_ips(
                page_ips, evidence_stats_query
            )
        # with the cache db, what the page needs is read for all its hosts
        # at once. without it, each host is read on its own
        has_cache_db = getattr(self, "cache", None) is not None
        if has_cache_db:
            loads = (
                self._get_traffic_totals_of_ips(page_ips, network_start)
                if network_start is not None
                else self._get_traffic_totals_of_ips(page_ips)
            )
            counts = self._count_evidence_and_alerts_of_ips(
                page_ips, query=query, include_evidence=False
            )
            identities = self._read_identities_of_ips(page_ips)
        items: List[Dict[str, Any]] = []
        annotations = run_read_only_host_profiles_query(
            HostProfileStore.get_annotations_of_ips,
            getattr(
                self,
                "host_profiles_path",
                Path("permanent/host_profiles/hosts.sqlite"),
            ),
            page_ips,
            annotation_networks,
        )
        for row in page_rows:
            ip = str(row["ip"])
            if has_cache_db:
                # start from the saved snapshot, and prefer what the
                # profile in redis has when the profile is still there
                host = self._loads(row["data"], {})
                identity = identities.get(ip, {})
                profile_fields = identity.get("fields") or {}
                host.update({"ip": ip, "live": bool(profile_fields)})
                if profile_fields:
                    host.update(
                        {
                            "scope": self._scope(ip),
                            "hostname": profile_fields.get("host_name")
                            or host.get("hostname", ""),
                            "mac": profile_fields.get("MAC")
                            or host.get("mac", ""),
                            "mac_vendor": profile_fields.get("MAC_vendor")
                            or host.get("mac_vendor", ""),
                            "threat_level": profile_fields.get(
                                "threat_level", "info"
                            ),
                            "max_threat_level": profile_fields.get(
                                "max_threat_level", "info"
                            ),
                            "dns": identity.get("dns", {}),
                        }
                    )
            else:
                host = self._live_host(ip)
            host["observed_at"] = float(row["observed_at"])
            host["last_seen"] = float(row["activity_time"] or 0)
            if "threat_level" in evidence_columns:
                threat_rank = evidence_stats[ip]["threat_rank"]
                host["has_evidence"] = threat_rank >= 0
                host["max_threat_level"] = (
                    self._threat_from_rank(threat_rank)
                    if host["has_evidence"]
                    else ""
                )
            host["user_status"] = triage.get(ip, {}).get("status", "")
            host["user_labels"] = triage.get(ip, {}).get("labels", [])
            host["peak_alert_score"] = (
                float(evidence_stats[ip]["peak"])
                if evidence_stats[ip]["peak"] is not None
                else None
            )
            if has_cache_db:
                host["load"] = loads.get(
                    ip,
                    {
                        "flows": 0,
                        "bytes": 0,
                        "packets": 0,
                        "inbound_flows": 0,
                        "outbound_flows": 0,
                        "inbound_bytes": 0,
                        "outbound_bytes": 0,
                        "last_seen": 0,
                    },
                )
                dns_name = identities.get(ip, {}).get("dns_name", "")
                dns_name_source = identities.get(ip, {}).get(
                    "dns_name_source", ""
                )
                if not dns_name:
                    # redis has no name, use the first domain of the
                    # saved snapshot
                    saved_dns = host.get("dns") or {}
                    domains = (
                        saved_dns.get("domains", [])
                        if isinstance(saved_dns, dict)
                        else []
                    )
                    if isinstance(domains, (list, tuple)) and domains:
                        dns_name = str(domains[0])
                        dns_name_source = "DNS"
                host.update(
                    {
                        "dns_name": dns_name,
                        "dns_name_source": dns_name_source,
                        "ti_feeds": identities.get(ip, {}).get("ti_feeds", []),
                    }
                )
                host["evidence_count"] = evidence_stats[ip]["evidence"]
                host["alert_count"] = counts[ip]["alerts"]
            else:
                host["load"] = (
                    self._host_load(ip, query)
                    if network_start is not None
                    else self._host_load(ip)
                )
                host.update(self._ip_context_for_ip(ip, host.get("dns")))
                if (
                    range_name == "all"
                    and network_start is None
                    and not hide_excluded
                ):
                    host["evidence_count"] = self._profile_evidence_count(ip)
                    host["alert_count"] = self._profile_alert_count(ip)
                else:
                    counts_in_range = self._count_evidence_and_alerts_of_ips(
                        [ip], query=query
                    )
                    host["evidence_count"] = counts_in_range[ip]["evidence"]
                    host["alert_count"] = counts_in_range[ip]["alerts"]
            annotation = annotations.get(ip, {})
            host["user_name"] = annotation.get("name", "")
            host["user_note"] = annotation.get("note", "")
            host["mac_address_type"] = classify_mac(host.get("mac"))
            items.append(host)
        self._restore_host_identities(
            items, query, identities if has_cache_db else {}
        )
        self._attach_current_host_scores(items)
        next_cursor = (
            self._encode_cursor(
                rows[min(limit, len(rows)) - 1]["sort_value"],
                str(items[-1]["ip"]),
            )
            if has_more and items
            else None
        )
        return {
            "items": items,
            "total": int(total),
            "full_total": full_total,
            "page_size": len(items),
            "next_cursor": next_cursor,
            "range": range_name,
            "sort": sort_key,
            "order": direction.lower(),
        }

    # columns of the Hosts table that the device view can be sorted by
    DEVICE_SORT_COLUMNS = (
        "ip",
        "scope",
        "hostname",
        "ti",
        "mac",
        "threat",
        "flows",
        "bytes",
        "evidence",
        "alerts",
        "score",
        "peak_score",
        "last_seen",
        "review",
        "labels",
    )

    def _get_devices_page(self, query: Dict[str, List[str]]) -> Dict[str, Any]:
        """
        Returns 1 page of the Hosts page when the hosts are grouped by
        device (device=1): the local IPs that have the same MAC are shown
        as 1 device, with their flows, evidence and alerts added up.

        The filters, the sorting and the paging are done here and not in
        SQL like hosts() does, because they apply to the whole device and
        not to each of its IPs.

        Parameters:
            query: query string values of the request: search, scope,
                review, threat, alerts_only, the time range, the selected
                network, sort, order, cursor and limit.

        Returns:
            dict with:
                items: 1 host dict per device of the page, see
                    _build_device_item().
                total: number of devices that match the filters.
                full_total: number of devices without any filter.
                page_size: number of items.
                next_cursor: cursor of the next page, None on the last
                    page.
                range, sort, order: the time range and the sorting that
                    were used.
                view: always "device".
        """
        device_keys = self._map_ips_to_device_keys()
        network_start = self._get_start_time_for_network_filter(query, None)
        annotation_networks = self._get_networks_of_saved_host_names(query)
        snapshot_rows, full_total, latest_event_time = (
            self._read_device_snapshots(query, device_keys, network_start)
        )
        triage = run_read_only_host_profiles_query(
            HostProfileStore.get_triage_of_ips,
            getattr(
                self,
                "host_profiles_path",
                Path("permanent/host_profiles/hosts.sqlite"),
            ),
            [str(row["ip"]) for row in snapshot_rows],
        )
        snapshot_rows, snapshot_of_ip = (
            self._filter_snapshots_by_search_and_scope(
                snapshot_rows,
                device_keys,
                query,
                annotation_networks,
                triage,
            )
        )
        ips = [str(row["ip"]) for row in snapshot_rows]
        stats_of_ip = self._read_stats_of_device_ips(
            ips, snapshot_of_ip, query, network_start
        )
        devices = self._group_hosts_by_device(
            snapshot_rows, snapshot_of_ip, device_keys, stats_of_ip, triage
        )
        self._subtract_traffic_inside_devices(devices, network_start)
        matching_devices, range_name = self._filter_devices(
            list(devices.values()), query, latest_event_time, network_start
        )
        sort_key, _, direction = self._sort_spec(
            query,
            {column: column for column in self.DEVICE_SORT_COLUMNS},
            "last_seen",
        )
        page_devices, next_cursor = self._sort_and_page_devices(
            matching_devices, query, sort_key, direction
        )
        items = self._build_device_page_items(
            page_devices, query, annotation_networks
        )
        return {
            "items": items,
            "total": len(matching_devices),
            "full_total": full_total,
            "page_size": len(items),
            "next_cursor": next_cursor,
            "range": range_name,
            "sort": sort_key,
            "order": direction.lower(),
            "view": "device",
        }

    def _read_device_snapshots(
        self,
        query: Dict[str, List[str]],
        device_keys: Dict[str, str],
        network_start: Optional[float],
    ) -> tuple[List[sqlite3.Row], int, float]:
        """
        Reads the saved host snapshots that the device view is built from.

        Parameters:
            query: query string values of the request.
            device_keys: dict of IP -> device key, see
            _map_ips_to_device_keys().
            network_start: unix timestamp of when the selected network was
                connected, None when no network is selected.

        Returns:
            (snapshot_rows, full_total, latest_event_time):
                snapshot_rows: 1 row per host with ip, data (the snapshot
                    as json) and observed_at, which here is the last time
                    the host was seen. when the request has a time range,
                    hosts that were not seen since it started are left
                    out.
                full_total: number of devices in the history db, before
                    any filter.
                latest_event_time: see _get_latest_host_event_time().
        """
        requested_scope = self._query_value(query, "scope")
        with self._connect_to_history_db() as connection:
            host_scope_rows = connection.execute(
                "SELECT ip,json_extract(data,'$.scope') AS scope "
                "FROM host_snapshots"
            ).fetchall()
            full_total = len(
                {
                    device_keys.get(str(row[0]), str(row[0]))
                    for row in host_scope_rows
                }
            )
            scope_filter_sql = ""
            if requested_scope:
                scope_filter_sql = self._save_ips_of_devices_in_scope(
                    connection, host_scope_rows, device_keys, requested_scope
                )
            latest_event_time = self._get_latest_host_event_time(connection)
            range_start, _, _ = self._time_bounds(query, latest_event_time)
            earliest_last_seen = self._get_start_time_for_network_filter(
                query, range_start
            )
            is_network_selected = network_start is not None
            if is_network_selected:
                self._attach_run_db_to_history(connection)
            last_seen_sql = self._build_host_last_seen_sql(
                connection, is_network_selected
            )
            if earliest_last_seen is not None:
                # look only at the hosts that were active since then, the
                # last seen time is slow to compute for all the hosts
                active_hosts_sql = self._build_live_host_candidates_sql(
                    connection, is_network_selected
                )
                snapshot_rows = connection.execute(
                    f"SELECT hs.ip, {last_seen_sql} AS observed_at, hs.data "
                    "FROM host_snapshots hs "
                    f"WHERE hs.ip IN ({active_hosts_sql}){scope_filter_sql} "
                    f"AND {last_seen_sql} >= :live_start",
                    {"live_start": earliest_last_seen, "live_end": 1e300},
                ).fetchall()
            else:
                snapshot_rows = connection.execute(
                    f"SELECT hs.ip, {last_seen_sql} AS observed_at, hs.data "
                    "FROM host_snapshots hs "
                    f"WHERE 1=1{scope_filter_sql}"
                ).fetchall()
        return snapshot_rows, full_total, latest_event_time

    @staticmethod
    def _save_ips_of_devices_in_scope(
        connection: sqlite3.Connection,
        host_scope_rows: List[sqlite3.Row],
        device_keys: Dict[str, str],
        requested_scope: str,
    ) -> str:
        """
        Saves the IPs of the devices that have at least 1 IP in the scope
        the request asks for in the scope_device_ips temp table, and
        builds the SQL filter that keeps only those IPs.

        The last seen time of a host is slow to compute, so the hosts of
        the devices that the scope filter drops later anyway are left out
        before it is computed. a temp table is used because there can be
        more IPs than the number of "?" sqlite allows in 1 query.

        Parameters:
            connection: connection to the web history db. the temp table
                is created in it.
            host_scope_rows: 1 row per saved host, with its ip and scope.
            device_keys: dict of IP -> device key, see
                _map_ips_to_device_keys().
            requested_scope: the "scope" value of the request, for example
                "local".

        Returns:
            SQL that starts with " AND ", to add to the WHERE of a query
            on "host_snapshots hs".
        """
        device_keys_in_scope = {
            device_keys.get(str(row["ip"]), str(row["ip"]))
            for row in host_scope_rows
            if row["scope"] == requested_scope
        }
        ips_of_devices_in_scope = [
            str(row["ip"])
            for row in host_scope_rows
            if device_keys.get(str(row["ip"]), str(row["ip"]))
            in device_keys_in_scope
        ]
        connection.execute(
            "CREATE TEMP TABLE scope_device_ips(ip TEXT PRIMARY KEY) "
            "WITHOUT ROWID"
        )
        connection.executemany(
            "INSERT INTO scope_device_ips VALUES (?)",
            ((ip,) for ip in ips_of_devices_in_scope),
        )
        return " AND hs.ip IN (SELECT ip FROM scope_device_ips)"

    def _filter_snapshots_by_search_and_scope(
        self,
        snapshot_rows: List[sqlite3.Row],
        device_keys: Dict[str, str],
        query: Dict[str, List[str]],
        annotation_networks: List[str],
        triage: Dict[str, Dict[str, Any]],
    ) -> tuple[List[sqlite3.Row], Dict[str, Dict[str, Any]]]:
        """
        Applies the search box and the scope filter of the Hosts page to
        the host snapshots. when 1 IP of a device matches, all the IPs of
        the device are kept.

        Parameters:
            snapshot_rows: rows returned by _read_device_snapshots().
            device_keys: dict of IP -> device key, see
            _map_ips_to_device_keys().
            query: query string values of the request, "search" and
                "scope" are used.
            annotation_networks: see _get_networks_of_saved_host_names().
            triage: dict of IP -> the review status and labels that the
                user gave the host.

        Returns:
            (kept_rows, snapshot_of_ip). snapshot_of_ip is a dict of IP ->
            the snapshot of the host as a dict, for all the given rows.
        """
        search_text = self._query_value(query, "search").lower()
        wanted_scope = self._query_value(query, "scope")
        snapshot_of_ip: Dict[str, Dict[str, Any]] = {}
        for snapshot_row in snapshot_rows:
            host_snapshot = self._loads(snapshot_row["data"], {})
            if not isinstance(host_snapshot, dict):
                host_snapshot = {}
            snapshot_of_ip[str(snapshot_row["ip"])] = host_snapshot
        devices_matching_search = self._find_devices_matching_search(
            snapshot_of_ip,
            device_keys,
            search_text,
            annotation_networks,
            triage,
        )
        devices_in_scope = {
            device_keys.get(ip, ip)
            for ip, host_snapshot in snapshot_of_ip.items()
            if wanted_scope and host_snapshot.get("scope") == wanted_scope
        }
        kept_rows = []
        for snapshot_row in snapshot_rows:
            device_key = device_keys.get(
                snapshot_row["ip"], snapshot_row["ip"]
            )
            if search_text and device_key not in devices_matching_search:
                continue
            if wanted_scope and device_key not in devices_in_scope:
                continue
            kept_rows.append(snapshot_row)
        return kept_rows, snapshot_of_ip

    def _find_devices_matching_search(
        self,
        snapshot_of_ip: Dict[str, Dict[str, Any]],
        device_keys: Dict[str, str],
        search_text: str,
        annotation_networks: List[str],
        triage: Dict[str, Dict[str, Any]],
    ) -> set[str]:
        """
        Finds the devices that have the search text in the snapshot of any
        of their IPs, or in the names, notes, labels or learned identity
        that are saved for it in the host profiles db.

        Parameters:
            snapshot_of_ip: dict of IP -> snapshot of the host as a dict.
            device_keys: dict of IP -> device key, see
            _map_ips_to_device_keys().
            search_text: lowercase text of the search box, may be empty.
            annotation_networks: see _get_networks_of_saved_host_names().
            triage: dict of IP -> the review status and labels that the
                user gave the host.

        Returns:
            set of device keys, empty when there is no search text.
        """
        ips = list(snapshot_of_ip)
        host_profiles_path = getattr(
            self,
            "host_profiles_path",
            Path("permanent/host_profiles/hosts.sqlite"),
        )
        saved_annotations = run_read_only_host_profiles_query(
            HostProfileStore.get_annotations_of_ips,
            host_profiles_path,
            ips,
            annotation_networks,
        )
        if not search_text:
            return set()
        saved_identities = run_read_only_host_profiles_query(
            HostProfileStore.get_identities_of_ips,
            host_profiles_path,
            ips,
            annotation_networks,
        )
        devices_matching_search = set()
        for ip, host_snapshot in snapshot_of_ip.items():
            host_search_text = self._build_host_search_text(
                ip,
                host_snapshot,
                triage.get(ip, {}),
                saved_annotations.get(ip, {}),
                saved_identities.get(ip, {}),
            )
            if search_text in host_search_text:
                devices_matching_search.add(device_keys.get(ip, ip))
        return devices_matching_search

    @staticmethod
    def _build_host_search_text(
        ip: str,
        host_snapshot: Dict[str, Any],
        host_triage: Dict[str, Any],
        saved_annotation: Dict[str, Any],
        saved_identity: Dict[str, Any],
    ) -> str:
        """
        Returns the text that the search box of the Hosts page looks in
        for 1 host: its IP, all that is saved about it and its MAC address
        type.

        Parameters:
            ip: IP of the host.
            host_snapshot: snapshot of the host as a dict.
            host_triage: review status and labels the user gave the host.
            saved_annotation: name and note the user gave the host.
            saved_identity: names and MAC that slips learned for the host.

        Returns:
            lowercase text.
        """
        mac_address_type = classify_mac(host_snapshot.get("mac"))
        return (
            ip
            + " "
            + json.dumps(
                [
                    host_snapshot,
                    host_triage,
                    saved_annotation,
                    saved_identity,
                    mac_address_type.replace("_", " "),
                ],
                ensure_ascii=False,
            )
        ).lower()

    def _read_stats_of_device_ips(
        self,
        ips: List[str],
        snapshot_of_ip: Dict[str, Dict[str, Any]],
        query: Dict[str, List[str]],
        network_start: Optional[float],
    ) -> Dict[str, Dict[str, Any]]:
        """
        Reads the numbers of each IP that are later added up for its
        device.

        Parameters:
            ips: IPs of the hosts that passed the search and scope filters.
            snapshot_of_ip: dict of IP -> snapshot of the host as a dict.
            query: query string values of the request.
            network_start: unix timestamp of when the selected network was
                connected, None when no network is selected.

        Returns:
            dict of IP -> dict with:
                last_seen: time of its newest flow, 0 when it has none.
                flows, bytes: its traffic.
                evidence, alerts: number of its evidence and alerts.
                peak_score: its highest accumulated score, or None.
                threat_rank: 0 (info) to 4 (critical), -1 when it has no
                    evidence.
        """
        # with a time range, the evidence count is taken from the evidence
        # stats, they use the same range as the evidence table of the host
        has_time_range = bool(query.get("range"))
        loads, counts = self._read_traffic_and_counts_in_batches(
            ips, query, network_start, not has_time_range
        )
        evidence_stats = self._get_evidence_stats_of_ips(ips, query)
        has_threat_level_column = self._has_evidence_threat_level_column()
        stats_of_ip: Dict[str, Dict[str, Any]] = {}
        for ip in ips:
            load = loads.get(ip, {})
            count = counts.get(ip, {})
            ip_evidence_stats = evidence_stats[ip]
            if has_time_range:
                evidence_count = ip_evidence_stats["evidence"]
            else:
                evidence_count = count.get("evidence")
            if has_threat_level_column:
                threat_rank = ip_evidence_stats["threat_rank"]
            else:
                # older dbs don't have the threat level of each evidence,
                # use the one saved in the host snapshot
                saved_threat_level = str(
                    snapshot_of_ip[ip].get("max_threat_level") or "info"
                ).lower()
                threat_rank = EVIDENCE_THREAT_RANKS.get(saved_threat_level, 0)
            stats_of_ip[ip] = {
                "last_seen": float(load.get("last_seen") or 0),
                "flows": int(load.get("flows") or 0),
                "bytes": int(load.get("bytes") or 0),
                "evidence": int(evidence_count or 0),
                "alerts": int(count.get("alerts") or 0),
                "peak_score": ip_evidence_stats["peak"],
                "threat_rank": threat_rank,
            }
        return stats_of_ip

    def _read_traffic_and_counts_in_batches(
        self,
        ips: List[str],
        query: Dict[str, List[str]],
        network_start: Optional[float],
        include_evidence: bool,
    ) -> tuple[Dict[str, Dict[str, Any]], Dict[str, Dict[str, int]]]:
        """
        Reads the traffic totals and the evidence and alert counts of many
        IPs, 300 IPs at a time because sqlite limits the number of "?" in
        1 query.

        Parameters:
            ips: IPs to read.
            query: query string values of the request.
            network_start: unix timestamp of when the selected network was
                connected, None when no network is selected.
            include_evidence: False to count alerts only.

        Returns:
            (loads, counts). loads is what _get_traffic_totals_of_ips() returns
            and counts is what _count_evidence_and_alerts_of_ips() returns, for
            all the IPs.
        """
        loads: Dict[str, Dict[str, Any]] = {}
        counts: Dict[str, Dict[str, int]] = {}
        for offset in range(0, len(ips), 300):
            ips_batch = ips[offset : offset + 300]
            if network_start is not None:
                loads.update(
                    self._get_traffic_totals_of_ips(ips_batch, network_start)
                )
            else:
                loads.update(self._get_traffic_totals_of_ips(ips_batch))
            counts.update(
                self._count_evidence_and_alerts_of_ips(
                    ips_batch,
                    query=query,
                    include_evidence=include_evidence,
                )
            )
        return loads, counts

    def _has_evidence_threat_level_column(self) -> bool:
        """
        Returns True if the evidence table of the run has the threat_level
        column. dbs of older slips versions don't have it. False also when
        the db can't be read.
        """
        try:
            with self._connect_sqlite() as connection:
                evidence_columns = self._get_table_columns(
                    connection, "evidence"
                )
                return "threat_level" in evidence_columns
        except (AttributeError, sqlite3.Error):
            return False

    @staticmethod
    def _group_hosts_by_device(
        snapshot_rows: List[sqlite3.Row],
        snapshot_of_ip: Dict[str, Dict[str, Any]],
        device_keys: Dict[str, str],
        stats_of_ip: Dict[str, Dict[str, Any]],
        triage: Dict[str, Dict[str, Any]],
    ) -> Dict[str, Dict[str, Any]]:
        """
        Merges the hosts that are the same device into 1 record, and adds
        up their numbers. a host that is not part of a device becomes a
        device with 1 member.

        Parameters:
            snapshot_rows: rows of the hosts to group, with ip and
                observed_at (the last time the host was seen).
            snapshot_of_ip: dict of IP -> snapshot of the host as a dict.
            device_keys: dict of IP -> device key, see
            _map_ips_to_device_keys().
            stats_of_ip: see _read_stats_of_device_ips().
            triage: dict of IP -> the review status and labels that the
                user gave the host.

        Returns:
            dict of device key -> device dict with:
                id: the device key.
                members: list of (ip, snapshot dict, last seen time).
                last_seen: newest last seen time of its members.
                flows, bytes, evidence, alerts: sums of its members.
                peak_score: highest score of its members, or None.
                threat_rank: highest threat rank of its members.
                user_status: review status the user gave 1 of its members.
                user_labels: labels the user gave its members.
        """
        devices: Dict[str, Dict[str, Any]] = {}
        for snapshot_row in snapshot_rows:
            ip = str(snapshot_row["ip"])
            device_key = device_keys.get(ip, ip)
            device = devices.setdefault(
                device_key,
                {
                    "id": device_key,
                    "members": [],
                    "last_seen": 0.0,
                    "flows": 0,
                    "bytes": 0,
                    "evidence": 0,
                    "alerts": 0,
                    "peak_score": None,
                    "threat_rank": -1,
                    "user_status": "",
                    "user_labels": [],
                },
            )
            ip_stats = stats_of_ip[ip]
            ip_last_seen = float(snapshot_row["observed_at"])
            device["members"].append((ip, snapshot_of_ip[ip], ip_last_seen))
            device["last_seen"] = max(
                device["last_seen"], ip_stats["last_seen"], ip_last_seen
            )
            for counter in ("flows", "bytes", "evidence", "alerts"):
                device[counter] += ip_stats[counter]
            if ip_stats["peak_score"] is not None:
                device["peak_score"] = max(
                    device["peak_score"] or 0, ip_stats["peak_score"]
                )
            device["threat_rank"] = max(
                device["threat_rank"], ip_stats["threat_rank"]
            )
            if ip in triage:
                device["user_status"] = triage[ip].get("status", "")
                device["user_labels"] = list(
                    dict.fromkeys(
                        [*device["user_labels"], *triage[ip].get("labels", [])]
                    )
                )
        return devices

    def _subtract_traffic_inside_devices(
        self,
        devices: Dict[str, Dict[str, Any]],
        network_start: Optional[float],
    ) -> None:
        """
        A flow between 2 IPs of the same device was counted for both IPs,
        so the device has it twice. this removes the extra flows and bytes
        from the totals of each device.

        Parameters:
            devices: device dicts made by _group_hosts_by_device(), changed
                in place.
            network_start: unix timestamp, flows older than it were not
                counted. None when all the flows were counted.
        """
        network_start_filter = ""
        network_start_arguments = []
        if network_start is not None:
            network_start_filter = " AND event_time >= ?"
            network_start_arguments = [network_start]
        with self._connect_to_history_db() as connection:
            for device in devices.values():
                device_ips = [member[0] for member in device["members"]]
                if len(device_ips) < 2:
                    continue
                placeholders = ",".join("?" for _ in device_ips)
                traffic_inside_device = connection.execute(
                    "SELECT COUNT(*) AS flows, "
                    "COALESCE(SUM(bytes), 0) AS bytes "
                    f"FROM flow_index WHERE src_ip IN ({placeholders}) "
                    f"AND dst_ip IN ({placeholders}) AND src_ip != dst_ip"
                    + network_start_filter,
                    (*device_ips, *device_ips, *network_start_arguments),
                ).fetchone()
                device["flows"] -= int(traffic_inside_device["flows"] or 0)
                device["bytes"] -= int(traffic_inside_device["bytes"] or 0)

    def _filter_devices(
        self,
        devices: List[Dict[str, Any]],
        query: Dict[str, List[str]],
        latest_event_time: float,
        network_start: Optional[float],
    ) -> tuple[List[Dict[str, Any]], str]:
        """
        Applies the time range, alerts_only, review and threat filters of
        the Hosts page to the devices.

        Parameters:
            devices: device dicts made by _group_hosts_by_device().
            query: query string values of the request.
            latest_event_time: see _get_latest_host_event_time().
            network_start: unix timestamp of when the selected network was
                connected, None when no network is selected.

        Returns:
            (matching_devices, range_name). range_name is the name of the
            time range that was used, like "live" or "all".
        """
        start, end, range_name = self._time_bounds(query, latest_event_time)
        start = self._get_start_time_for_network_filter(query, start)
        # the "all" range has no end, unless a network is selected
        has_end_time = range_name != "all" or network_start is not None
        threat_filter = self._query_value(query, "threat").lower()
        alerts_only = self._query_value(query, "alerts_only") == "1"
        review_filter = self._query_value(query, "review")
        matching_devices: List[Dict[str, Any]] = []
        for device in devices:
            if start is not None and device["last_seen"] < start:
                continue
            if has_end_time and end is not None and device["last_seen"] > end:
                continue
            if alerts_only and not device["alerts"]:
                continue
            if not self._does_device_match_review(device, review_filter):
                continue
            if not self._does_device_match_threat(device, threat_filter):
                continue
            matching_devices.append(device)
        return matching_devices, range_name

    @staticmethod
    def _does_device_match_review(
        device: Dict[str, Any], review_filter: str
    ) -> bool:
        """
        Returns True if the device has the review status that the user
        filters by.

        Parameters:
            device: device dict made by _group_hosts_by_device().
            review_filter: wanted status. "unmarked" matches devices that
                the user did not review, empty matches all devices.
        """
        if not review_filter:
            return True
        wanted_status = "" if review_filter == "unmarked" else review_filter
        return device["user_status"] == wanted_status

    @staticmethod
    def _does_device_match_threat(
        device: Dict[str, Any], threat_filter: str
    ) -> bool:
        """
        Returns True if the device has the threat level that the user
        filters by.

        Parameters:
            device: device dict made by _group_hosts_by_device().
            threat_filter: a level like "high" matches only that level,
                "high_or_more" matches it and the levels above it, empty
                matches all devices. an unknown level matches nothing.
        """
        if not threat_filter:
            return True
        wanted_rank = EVIDENCE_THREAT_RANKS.get(
            threat_filter.removesuffix("_or_more")
        )
        if wanted_rank is None:
            return False
        if threat_filter.endswith("_or_more"):
            return device["threat_rank"] >= wanted_rank
        return device["threat_rank"] == wanted_rank

    @staticmethod
    def _get_device_member_preference(
        member: tuple[str, Dict[str, Any], float],
    ) -> tuple[bool, float]:
        """
        Returns how much we prefer to show a device as the given member
        (1 of its IPs). the member with the highest value is the one the
        Hosts table shows the device as.

        An IPv4 address is preferred over an IPv6 one, the same as host()
        does when it opens a device. between 2 addresses of the same IP
        version, the one that was seen last is preferred.

        Parameters:
            member: (ip, snapshot dict, last seen time), as
                _group_hosts_by_device() saves it.

        Returns:
            (True if the ip is IPv4, last seen time), to be used as a sort
            key.
        """
        member_ip, _, member_last_seen = member
        return ":" not in member_ip, member_last_seen

    @staticmethod
    def _get_device_sort_value(device: Dict[str, Any], sort_key: str) -> Any:
        """
        Returns what a device is sorted by for the chosen column of the
        Hosts table. columns that describe 1 host (ip, scope, hostname,
        mac) use the member the device is shown as, see
        _get_device_member_preference().

        Parameters:
            device: device dict made by _group_hosts_by_device().
            sort_key: name of the column the table is sorted by.

        Returns:
            lowercase str for the text columns, float for the others.
        """
        shown_member = max(
            device["members"],
            key=RunDataReader._get_device_member_preference,
        )
        member_ip, member_snapshot, _ = shown_member
        sort_values = {
            "ip": member_ip,
            "review": device["user_status"],
            "labels": ", ".join(device["user_labels"]),
            "scope": member_snapshot.get("scope", ""),
            "hostname": member_snapshot.get("hostname", ""),
            "ti": "",
            "mac": member_snapshot.get("mac", ""),
            "threat": device["threat_rank"],
            "flows": device["flows"],
            "bytes": device["bytes"],
            "evidence": device["evidence"],
            "alerts": device["alerts"],
            "score": device["peak_score"],
            "peak_score": device["peak_score"],
            "last_seen": device["last_seen"],
        }
        sort_value = sort_values[sort_key]
        text_columns = {
            "ip",
            "scope",
            "hostname",
            "ti",
            "mac",
            "review",
            "labels",
        }
        if sort_key in text_columns:
            return str(sort_value or "").lower()
        return float(sort_value or 0)

    def _sort_and_page_devices(
        self,
        matching_devices: List[Dict[str, Any]],
        query: Dict[str, List[str]],
        sort_key: str,
        direction: str,
    ) -> tuple[List[Dict[str, Any]], Optional[str]]:
        """
        Sorts the devices and picks the ones of the page that the request
        asks for.

        Parameters:
            matching_devices: the devices that match the filters. the list
                is sorted in place.
            query: query string values of the request, "cursor" and
                "limit" are used.
            sort_key: name of the column to sort by.
            direction: "ASC" or "DESC".

        Returns:
            (page_devices, next_cursor). next_cursor is the cursor of the
            next page, None when this is the last page.
        """
        # the device id is added so devices with the same value always
        # come in the same order
        matching_devices.sort(
            key=lambda device: (
                self._get_device_sort_value(device, sort_key),
                device["id"],
            ),
            reverse=direction == "DESC",
        )
        remaining_devices = matching_devices
        cursor = self._decode_cursor(self._query_value(query, "cursor"))
        if cursor:
            remaining_devices = self._skip_devices_until_cursor(
                matching_devices, cursor, sort_key, direction
            )
        limit = self._limit(query)
        page_devices = remaining_devices[:limit]
        next_cursor = None
        if len(remaining_devices) > limit and page_devices:
            last_device = page_devices[-1]
            next_cursor = self._encode_cursor(
                self._get_device_sort_value(last_device, sort_key),
                last_device["id"],
            )
        return page_devices, next_cursor

    def _skip_devices_until_cursor(
        self,
        sorted_devices: List[Dict[str, Any]],
        cursor: Sequence[Any],
        sort_key: str,
        direction: str,
    ) -> List[Dict[str, Any]]:
        """
        Returns the devices that come after the last device of the
        previous page.

        Parameters:
            sorted_devices: all the devices that match the filters, sorted.
            cursor: (sort value, device id) of the last device of the
                previous page.
            sort_key: name of the column the table is sorted by.
            direction: "ASC" or "DESC".

        Returns:
            list of device dicts, in the same order.
        """
        cursor_position = (cursor[0], cursor[1])
        devices_after_cursor = []
        for device in sorted_devices:
            device_position = (
                self._get_device_sort_value(device, sort_key),
                device["id"],
            )
            if direction == "ASC":
                is_after_cursor = device_position > cursor_position
            else:
                is_after_cursor = device_position < cursor_position
            if is_after_cursor:
                devices_after_cursor.append(device)
        return devices_after_cursor

    def _build_device_page_items(
        self,
        page_devices: List[Dict[str, Any]],
        query: Dict[str, List[str]],
        annotation_networks: List[str],
    ) -> List[Dict[str, Any]]:
        """
        Builds the records that the Hosts page shows for the devices of 1
        page.

        Parameters:
            page_devices: device dicts of the page, see
                _group_hosts_by_device().
            query: query string values of the request.
            annotation_networks: see _get_networks_of_saved_host_names().

        Returns:
            list with 1 host dict per device, see _build_device_item().
            the names that slips learned for each host and its current
            scores are added too.
        """
        page_ips = [
            ip for device in page_devices for ip, _, _ in device["members"]
        ]
        annotations = run_read_only_host_profiles_query(
            HostProfileStore.get_annotations_of_ips,
            getattr(
                self,
                "host_profiles_path",
                Path("permanent/host_profiles/hosts.sqlite"),
            ),
            page_ips,
            annotation_networks,
        )
        identities = {}
        if getattr(self, "cache", None):
            identities = self._read_identities_of_ips(page_ips)
        items = [
            self._build_device_item(device, annotations, identities)
            for device in page_devices
        ]
        self._restore_host_identities(items, query, identities)
        self._attach_current_host_scores(items)
        return items

    def _build_device_item(
        self,
        device: Dict[str, Any],
        annotations: Dict[str, Dict[str, str]],
        identities: Dict[str, Dict[str, Any]],
    ) -> Dict[str, Any]:
        """
        Builds the record that the Hosts page shows for 1 device. the
        device is shown as its IPv4 address that was seen last (an IPv6
        one only when it has no IPv4), with the totals of all its IPs.

        Parameters:
            device: device dict made by _group_hosts_by_device().
            annotations: dict of IP -> name and note the user gave it.
            identities: see _read_identities_of_ips().

        Returns:
            the snapshot of that IP as a dict, plus device_id, device_ips
            (IPv4 before IPv6, and last seen first in each of them) and
            the same fields that hosts() gives each host.
        """
        members = sorted(
            device["members"],
            key=self._get_device_member_preference,
            reverse=True,
        )
        ip, host_snapshot, ip_last_seen = members[0]
        has_evidence = device["threat_rank"] >= 0
        max_threat_level = ""
        if has_evidence:
            max_threat_level = self._threat_from_rank(device["threat_rank"])
        annotation = annotations.get(ip, {})
        identity = identities.get(ip, {})
        host = dict(host_snapshot)
        host.update(
            {
                "ip": ip,
                "device_id": device["id"],
                "device_ips": [member[0] for member in members],
                "observed_at": ip_last_seen,
                "last_seen": device["last_seen"],
                "peak_alert_score": device["peak_score"],
                "alert_count": device["alerts"],
                "evidence_count": device["evidence"],
                "max_threat_level": max_threat_level,
                "has_evidence": has_evidence,
                "user_status": device["user_status"],
                "user_labels": device["user_labels"],
                "load": {
                    "flows": device["flows"],
                    "bytes": device["bytes"],
                    "last_seen": device["last_seen"],
                },
                "user_name": annotation.get("name", ""),
                "user_note": annotation.get("note", ""),
                "dns_name": identity.get("dns_name", ""),
                "dns_name_source": identity.get("dns_name_source", ""),
                "ti_feeds": identity.get("ti_feeds", []),
            }
        )
        host["mac_address_type"] = classify_mac(host.get("mac"))
        return host

    def _profile_evidence_count(self, ip: str) -> int:
        """Count durable evidence for the exact profile IP."""
        ips = self._host_ips(ip)
        placeholders = ",".join("?" for _ in ips)
        try:
            with self._connect_sqlite() as connection:
                if not self._table_exists(connection, "evidence"):
                    return sum(
                        item.get("profile_ip") in ips
                        for item in self._redis_evidence()
                    )
                return int(
                    connection.execute(
                        "SELECT COUNT(*) AS count FROM evidence "
                        f"WHERE profile_ip IN ({placeholders}) ",
                        ips,
                    ).fetchone()["count"]
                )
        except sqlite3.Error:
            return 0

    def _profile_alert_count(self, ip: str) -> int:
        """Count durable alerts for the exact profile IP."""
        ips = self._host_ips(ip)
        placeholders = ",".join("?" for _ in ips)
        try:
            with self._connect_sqlite() as connection:
                return int(
                    connection.execute(
                        "SELECT COUNT(*) AS count FROM alerts "
                        f"WHERE ip_alerted IN ({placeholders}) AND "
                        # alerts that the user resolved are not counted
                        + self._build_review_filter_sql(
                            connection, "alert", "open", "alerts"
                        ),
                        ips,
                    ).fetchone()["count"]
                )
        except sqlite3.Error:
            return 0

    def get_threat_intelligence_status(self) -> Dict[str, Any]:
        """
        Returns what the Threat Intelligence page shows: the state of each
        TI feed and local TI file, and how many IoCs of each type slips
        has loaded. only the sizes of the IoC hashes in the cache db are
        read, not the IoCs.

        Returns:
            dict with:
                available: False when the cache db can't be read.
                items: 1 dict per feed or file, sorted by its name in
                    the cache db, see _build_ti_feed_item().
                totals: number of loaded IoCs per type (ips, domains,
                    ip_ranges, asns, ja3, jarm, ssl_sha1).
                scope: text that says which cache db was read.
                checked_at: unix timestamp of this answer.
        """
        redis_hash_of_ioc_type = {
            "ips": Constants.IOC_IPS,
            "domains": Constants.IOC_DOMAINS,
            "ip_ranges": Constants.IOC_IP_RANGES,
            "asns": Constants.IOC_ASN,
            "ja3": Constants.IOC_JA3,
            "jarm": Constants.IOC_JARM,
            "ssl_sha1": Constants.IOC_SSL,
        }
        if getattr(self, "saved_view", False):
            cache_description = "Saved viewer's isolated TI cache"
        else:
            cache_description = "Shared TI cache"
        try:
            feeds = self.cache.hgetall(Constants.TI_FILES_INFO)
            pipeline = self.cache.pipeline(transaction=False)
            for redis_hash in redis_hash_of_ioc_type.values():
                pipeline.hlen(redis_hash)
            totals = dict(zip(redis_hash_of_ioc_type, pipeline.execute()))
        except redis.RedisError:
            return {
                "available": False,
                "items": [],
                "totals": {},
                "scope": cache_description,
                "checked_at": time.time(),
            }
        items = [
            self._build_ti_feed_item(source, feed_info_json)
            for source, feed_info_json in sorted(feeds.items())
        ]
        return {
            "available": True,
            "items": items,
            "totals": totals,
            "scope": cache_description,
            "checked_at": time.time(),
        }

    def _build_ti_feed_item(
        self, source: str, feed_info_json: Any
    ) -> Dict[str, Any]:
        """
        Builds what the Threat Intelligence page shows for 1 TI feed or
        local TI file.

        Parameters:
            source: name of the feed in the cache db, its URL or file
                name.
            feed_info_json: what slips saved about the feed, as json.

        Returns:
            dict with:
                source: URL of the feed without secrets, or its name.
                url: URL of the feed without secrets, "" for local files.
                kind: the saved kind, else "TI feed" or "Local data".
                status: see _get_ti_feed_status().
                checked_at, loaded_at, downloaded_at: unix timestamps, or
                    None when not saved.
                download_bytes: size of the last download, or None.
                update_period: seconds between updates, or None.
                counts: number of IoCs per type, or None when not saved.
                entries: sum of counts, or None.
                threat_level, tags: as saved for the feed.
                error: a fixed text when the last update failed, else "".
        """
        feed_info = self._loads(feed_info_json, {})
        if not isinstance(feed_info, dict):
            feed_info = {}
        ioc_counts = self._keep_valid_ioc_counts(feed_info.get("counts"))
        url = self._remove_secrets_from_feed_url(
            str(feed_info.get("url") or source)
        )
        default_kind = "TI feed" if url else "Local data"
        last_checked_at = self._read_ti_feed_number(
            feed_info, "checked_at"
        ) or self._read_ti_feed_number(feed_info, "time")
        update_period = self._read_ti_feed_number(feed_info, "update_period")
        entries = None
        if ioc_counts is not None:
            entries = sum(ioc_counts.values())
        return {
            "source": url or str(source),
            "url": url,
            "kind": feed_info.get("kind") or default_kind,
            "status": self._get_ti_feed_status(
                feed_info, last_checked_at, update_period
            ),
            "checked_at": last_checked_at,
            "loaded_at": self._read_ti_feed_number(feed_info, "loaded_at"),
            "downloaded_at": self._read_ti_feed_number(
                feed_info, "downloaded_at"
            ),
            "download_bytes": self._read_ti_feed_number(
                feed_info, "download_bytes"
            ),
            "update_period": update_period,
            "counts": ioc_counts,
            "entries": entries,
            "threat_level": feed_info.get("threat_level", ""),
            "tags": feed_info.get("tags", []),
            # the saved error text is not sent to the browser
            "error": (
                "Update failed; see Slips logs."
                if feed_info.get("error")
                else ""
            ),
        }

    @staticmethod
    def _keep_valid_ioc_counts(
        saved_counts: Any,
    ) -> Optional[Dict[str, int]]:
        """
        Returns the saved IoC counts of a TI feed without the values that
        are not a number of IoCs.

        Parameters:
            saved_counts: the "counts" that slips saved for the feed.

        Returns:
            dict of IoC type -> count, or None when no counts were saved.
        """
        if not isinstance(saved_counts, dict):
            return None
        valid_counts = {}
        for ioc_type, count in saved_counts.items():
            # bool is an int in python, but it is not a count
            if isinstance(count, bool) or not isinstance(count, int):
                continue
            if count >= 0:
                valid_counts[ioc_type] = count
        return valid_counts

    @staticmethod
    def _remove_secrets_from_feed_url(url: str) -> str:
        """
        Returns the URL of a TI feed without the parts that can have
        secrets, like an API key: the user and password, the query string
        and the fragment.

        Parameters:
            url: URL or file name of the feed.

        Returns:
            the cleaned URL, or "" when it is not a valid http or https
            URL, like the name of a local file.
        """
        try:
            parsed_url = urlparse(url)
            if parsed_url.scheme not in {"http", "https"}:
                return ""
            if not parsed_url.hostname:
                return ""
            return parsed_url._replace(
                netloc=parsed_url.netloc.rsplit("@", 1)[-1],
                query="",
                fragment="",
            ).geturl()
        except ValueError:
            return ""

    @staticmethod
    def _read_ti_feed_number(
        feed_info: Dict[str, Any], field: str
    ) -> Optional[float]:
        """
        Reads 1 of the numbers that slips saved about a TI feed.

        Parameters:
            feed_info: what slips saved about the feed.
            field: checked_at, loaded_at, downloaded_at or time (unix
                timestamps), download_bytes, or update_period (seconds).

        Returns:
            the number, or None when it is missing or makes no sense:
            not a number, a timestamp that is not above 0 or a negative
            download_bytes.
        """
        try:
            number = float(feed_info.get(field))
        except (TypeError, ValueError):
            return None
        if not math.isfinite(number):
            return None
        if field == "update_period":
            return number
        if field == "download_bytes":
            return number if number >= 0 else None
        return number if number > 0 else None

    @staticmethod
    def _get_ti_feed_status(
        feed_info: Dict[str, Any],
        last_checked_at: Optional[float],
        update_period: Optional[float],
    ) -> str:
        """
        Returns the status that the Threat Intelligence page shows for a
        TI feed.

        Parameters:
            feed_info: what slips saved about the feed.
            last_checked_at: unix timestamp of the last time slips checked
                the feed for updates, None when not saved.
            update_period: seconds between 2 updates of the feed, None
                when not saved.

        Returns:
            "ready" or "error" as slips saved it.
            "overdue" when a ready feed was not checked for longer than
            its update period.
            "unrecorded" when no status was saved but the feed was
            checked or loaded before.
            "pending" when nothing was saved about the feed yet.
        """
        status = feed_info.get("status")
        if status not in {"ready", "error"}:
            if last_checked_at or feed_info.get("hash"):
                return "unrecorded"
            return "pending"
        if status != "ready" or not last_checked_at:
            return status
        if not update_period or update_period <= 0:
            return status
        if last_checked_at + update_period < time.time():
            return "overdue"
        return status

    def _ti_for_ip(self, ip: str) -> Dict[str, Any]:
        """Read cached threat-intelligence fields for an IP."""
        result: Dict[str, Any] = {}
        try:
            for field in TI_FIELDS:
                value = self.cache.hget(f"IPsInfo:{field}", ip)
                if value is not None:
                    result[field] = self._loads(value, value)
        except (AttributeError, redis.RedisError):
            pass
        if not ipaddress.ip_address(ip).is_global:
            result.pop("reverse_dns", None)
        return result

    def _ip_context_for_ip(
        self, ip: str, dns: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Build compact DNS and threat-intelligence context for an IP.

        Parameters:
            ip: IP address whose cached context should be read.
            dns: Optional already-loaded DNS-resolution record for the IP.

        Returns:
            A display-ready name, its source, and matching TI feed names.
        """
        ti = self._ti_for_ip(ip)
        rdns_value = ti.get("reverse_dns", "")
        if isinstance(rdns_value, (list, tuple)):
            rdns_value = rdns_value[0] if rdns_value else ""
        rdns = str(rdns_value or "")
        if dns is None:
            try:
                dns = self._loads(self.redis.hget("DNSresolution", ip), {})
            except (AttributeError, redis.RedisError):
                dns = {}
        domains_value = dns.get("domains", []) if isinstance(dns, dict) else []
        if not isinstance(domains_value, (list, tuple)):
            domains_value = [domains_value]
        domains = [str(domain) for domain in domains_value if domain]
        ti_record = ti.get("threatintelligence", {})
        source_value = (
            ti_record.get("source", []) if isinstance(ti_record, dict) else []
        )
        if not isinstance(source_value, (list, tuple)):
            source_value = [source_value]
        ti_feeds = [str(source) for source in source_value if source]
        return {
            "dns_name": rdns or (domains[0] if domains else ""),
            "dns_name_source": "rDNS" if rdns else ("DNS" if domains else ""),
            "ti_feeds": ti_feeds,
        }

    def _find_network_of_ip_at(
        self,
        host_profiles_path: Path,
        ip: str,
        observed_at: Any,
        states_of_interface: Dict[str, List[Dict[str, Any]]],
        network_names: Dict[str, str],
        run_name: str,
    ) -> Dict[str, str]:
        """
        Finds the network that an IP was on at a given time, so the web
        interface can show on which network an alert or evidence happened.

        The network that the host profiles db saved for the IP at that
        time is used, unless the saved states of the monitored interfaces
        show that the IP was in the local network of exactly 1 network at
        that time, then that network is used.

        Parameters:
            host_profiles_path: path of the host profiles db.
            ip: IP of the alert or evidence.
            observed_at: unix timestamp of the alert or evidence.
            states_of_interface: dict of interface name -> its network
                states, the older ones and the current one. each state is
                a dict with changed_at, connected, local_network,
                addresses and gateway_mac.
            network_names: dict of network id -> name the user gave it.
            run_name: id of this run, it is part of the id of networks
                whose router is not known.

        Returns:
            dict with network_id, network_name (the name the user gave it,
            can be "") and network_label (the text to show).
        """
        network_in_profiles_db = run_read_only_host_profiles_query(
            HostProfileStore.get_network_of_observation,
            host_profiles_path,
            ip,
            observed_at,
        )
        try:
            address = ipaddress.ip_address(ip)
            timestamp = float(observed_at)
        except (TypeError, ValueError):
            return network_in_profiles_db
        if address.is_global:
            return network_in_profiles_db
        state_of_matching_network: Dict[str, Dict[str, Any]] = {}
        for interface_states in states_of_interface.values():
            network_state = self._get_network_state_at(
                interface_states, timestamp
            )
            if network_state is None or not network_state.get("connected"):
                continue
            if not self._is_ip_in_local_network(address, network_state):
                continue
            network_id = HostProfileStore.build_network_id(
                network_state, run_name
            )
            if network_id:
                state_of_matching_network[network_id] = network_state
        if len(state_of_matching_network) != 1:
            return network_in_profiles_db
        network_id, network_state = next(
            iter(state_of_matching_network.items())
        )
        gateway_mac = str(network_state.get("gateway_mac") or "").lower()
        if gateway_mac:
            local_network = network_state.get("local_network")
            default_label = (
                f"{local_network or 'Local network'} · router {gateway_mac}"
            )
        else:
            default_label = f"Unidentified network · {run_name}"
        network_name = network_names.get(network_id, "")
        return {
            "network_id": network_id,
            "network_name": network_name,
            "network_label": network_name or default_label,
        }

    @staticmethod
    def _get_network_state_at(
        interface_states: List[Dict[str, Any]], timestamp: float
    ) -> Optional[Dict[str, Any]]:
        """
        Returns the network state that an interface had at the given time.

        Parameters:
            interface_states: the saved network states of 1 interface.
                changed_at is the unix timestamp a state started at.
            timestamp: unix timestamp in seconds.

        Returns:
            the newest state that started at or before timestamp, or None
            when all the states started after it.
        """
        states_before_timestamp = [
            state
            for state in interface_states
            if state.get("changed_at")
            and float(state["changed_at"]) <= timestamp
        ]
        if not states_before_timestamp:
            return None
        return max(
            states_before_timestamp,
            key=lambda state: float(state["changed_at"]),
        )

    @staticmethod
    def _is_ip_in_local_network(
        address: ipaddress.IPv4Address | ipaddress.IPv6Address,
        network_state: Dict[str, Any],
    ) -> bool:
        """
        Returns True if the address belongs to the local network that an
        interface was connected to. IPv4 addresses are checked against
        local_network, IPv6 addresses against the networks of the
        addresses of the interface. link-local IPv6 addresses are always
        local.

        Parameters:
            address: the IP to check.
            network_state: 1 saved network state of an interface.
        """
        if address.version == 4:
            try:
                return address in ipaddress.ip_network(
                    network_state.get("local_network", ""), strict=False
                )
            except ValueError:
                return False
        if address.is_link_local:
            return True
        for interface_address in network_state.get("addresses", []):
            try:
                if address in ipaddress.ip_network(
                    interface_address.get("network", ""), strict=False
                ):
                    return True
            except ValueError:
                continue
        return False

    def _add_network_to_detections(
        self,
        items: List[Dict[str, Any]],
        ip_field: str,
        time_field: str,
        start_field: str = "",
    ) -> None:
        """
        Adds to each alert or evidence the network it happened on, as
        network_id, network_name and network_label.

        When the user selected 1 network, all the records get that
        network. otherwise the network is found from the IP and the time
        of each record, see _find_network_of_ip_at().

        Parameters:
            items: alerts or evidence that are sent to the web interface,
                changed in place.
            ip_field: name of the field that has the IP of the host.
            time_field: name of the field that has the unix timestamp of
                the record.
            start_field: only for grouped evidence, name of the field that
                has the timestamp of the first evidence of the group. a
                group that started on 1 network and ended on another is
                labeled "Multiple networks".
        """
        host_profiles_path = getattr(
            self,
            "host_profiles_path",
            Path("permanent") / "host_profiles" / "hosts.sqlite",
        )
        states_of_interface = self._read_network_states_of_interfaces()
        run_name = self._get_network_run_name() if states_of_interface else ""
        network_names = run_read_only_host_profiles_query(
            HostProfileStore.get_network_names,
            host_profiles_path,
            (
                HostProfileStore.build_network_id(network_state, run_name)
                for interface_states in states_of_interface.values()
                for network_state in interface_states
            ),
        )
        selected_network_id = self._get_single_selected_network_id()
        for detection in items:
            if selected_network_id is not None:
                detection.update(
                    network_id=selected_network_id,
                    network_name=network_names.get(selected_network_id, ""),
                    network_label=network_names.get(
                        selected_network_id, selected_network_id
                    ),
                )
                continue
            ip = str(detection.get(ip_field) or "")
            network = self._find_network_of_ip_at(
                host_profiles_path,
                ip,
                detection.get(time_field) or 0,
                states_of_interface,
                network_names,
                run_name,
            )
            if start_field and detection.get(start_field):
                first_network = self._find_network_of_ip_at(
                    host_profiles_path,
                    ip,
                    detection[start_field],
                    states_of_interface,
                    network_names,
                    run_name,
                )
                network = self._merge_first_and_last_network(
                    first_network, network
                )
            detection.update(network)

    def _read_network_states_of_interfaces(
        self,
    ) -> Dict[str, List[Dict[str, Any]]]:
        """
        Reads from redis the network states of each monitored interface:
        which network it is connected to now, and the ones it was
        connected to before in this run.

        Returns:
            dict of interface name -> list of network state dicts, older
            states first and the current state last. empty when redis has
            none or can't be read.
        """
        states_of_interface: Dict[str, List[Dict[str, Any]]] = {}
        if getattr(self, "redis", None) is None:
            return states_of_interface
        try:
            saved_states = self.redis.hgetall("network_states")
        except redis.RedisError:
            saved_states = {}
        if not isinstance(saved_states, dict):
            saved_states = {}
        for interface, current_state_json in saved_states.items():
            current_state = self._loads(current_state_json, {})
            if not isinstance(current_state, dict):
                continue
            older_states = current_state.get("history", [])
            if not isinstance(older_states, list):
                older_states = []
            older_states = [
                older_state
                for older_state in older_states
                if isinstance(older_state, dict)
            ]
            states_of_interface[interface] = [*older_states, current_state]
        return states_of_interface

    def _get_single_selected_network_id(self) -> Optional[str]:
        """
        Returns the id of the network that the user selected for this
        request, or None when no network, all the networks or several
        networks are selected.
        """
        selected_networks = getattr(self, "_active_network_filter", None)
        if not selected_networks:
            return None
        if selected_networks.network_id in {"all", "multiple", "unavailable"}:
            return None
        return selected_networks.network_id

    @staticmethod
    def _merge_first_and_last_network(
        first_network: Dict[str, str], last_network: Dict[str, str]
    ) -> Dict[str, str]:
        """
        Returns the network to show for a group of evidence, given the
        network of its first and of its last evidence.

        Parameters:
            first_network: dict with network_id, network_name and
                network_label of the first evidence.
            last_network: the same for the last evidence.

        Returns:
            last_network, unless both networks are known and different,
            then a dict labeled "Multiple networks" that has both ids
            separated by ",".
        """
        first_network_id = first_network["network_id"]
        last_network_id = last_network["network_id"]
        if not first_network_id or not last_network_id:
            return last_network
        if first_network_id == last_network_id:
            return last_network
        return {
            "network_id": ",".join(
                sorted({first_network_id, last_network_id})
            ),
            "network_name": "",
            "network_label": "Multiple networks",
        }

    def _sort_current_network_profile_first(
        self, ip: str, profiles: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """
        Moves the profile of the network that slips is connected to now to
        the front. the same IP can have 1 saved profile per network it
        was seen on, and the host page should show the current one first.

        Parameters:
            ip: IP of the host that the user opened.
            profiles: saved profiles of the IP in the host profiles db,
                the last seen first.

        Returns:
            the same profiles. the ones of a connected network that has
            the IP in its local network come first, the rest keep their
            order. unchanged when no connected network has the IP.
        """
        if len(profiles) < 2:
            return profiles
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return profiles
        current_network_ids = set()
        run_name = self._get_network_run_name()
        saved_network_states = self.redis.hgetall("network_states")
        for network_state_json in saved_network_states.values():
            network_state = self._loads(network_state_json, {})
            if not isinstance(network_state, dict):
                continue
            if not network_state.get("connected"):
                continue
            try:
                local_network = ipaddress.ip_network(
                    network_state.get("local_network", ""), strict=False
                )
            except ValueError:
                continue
            if address in local_network:
                current_network_ids.add(
                    HostProfileStore.build_network_id(network_state, run_name)
                )
        if not current_network_ids:
            return profiles
        # sorted() keeps the order of the profiles that have the same key
        return sorted(
            profiles,
            key=lambda profile: profile.get("network_id")
            not in current_network_ids,
        )

    def _build_placeholder_host_profile(
        self, ip: str, host: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Builds an empty profile for a host that has no profile in the host
        profiles db, so the user can still save a name or a note for it
        from the host page.

        We don't know which network such a host was on, so a public IP is
        put in the "public" network and a local IP in a network that only
        this run has ("run:<run name>").

        Parameters:
            ip: IP of a host that slips saw in this run.
            host: the host as _live_host() returns it. it is read here
                when not given.

        Returns:
            dict with the fields of a saved profile: ip, network_id,
            network_label, network_name, user_name, user_note, first_seen,
            last_seen and facts. empty dict when slips did not see the
            host, or when it is a local IP and the run name is not known.
        """
        if host is None:
            try:
                host = self._live_host(ip)
            except (AttributeError, OSError, sqlite3.Error):
                return {}
        if not host.get("observed_at") and not host.get("live"):
            return {}
        run_name = ""
        if getattr(self, "redis", None):
            run_name = self._get_network_run_name()
        run_name = run_name or str(getattr(self, "output_dir", ""))
        is_public_ip = ipaddress.ip_address(ip).is_global
        if not is_public_ip and not run_name:
            return {}
        if is_public_ip:
            network_id = "public"
            network_label = "Public internet"
        else:
            network_id = f"run:{run_name}"
            network_label = "Unidentified network"
        return {
            "ip": ip,
            "network_id": network_id,
            "network_label": network_label,
            "network_name": "",
            "user_name": "",
            "user_note": "",
            "first_seen": float(host.get("observed_at") or time.time()),
            "last_seen": float(host.get("observed_at") or time.time()),
            "facts": [],
        }

    def _use_mac_of_own_interface(self, host: Dict[str, Any], ip: str) -> None:
        """
        When the host is the machine that slips runs on, sets its MAC to
        the one that the OS reports for the monitored interface that has
        this IP, and says so in "mac_source". does nothing when slips is
        not capturing from an interface now, or no monitored interface
        has the IP.

        Parameters:
            host: the host record that host() returns, changed in place.
            ip: IP of the host.
        """
        analysis = {}
        if getattr(self, "redis", None):
            analysis = self.redis.hgetall("analysis")
        if not isinstance(analysis, dict):
            return
        if not self._is_capturing_from_interface(analysis):
            return
        for interface in self._get_capture_interface_names(analysis):
            interface = interface.strip()
            if not interface:
                continue
            interface_addresses = psutil.net_if_addrs().get(interface, [])
            own_ips = {
                # link-local IPv6 addresses end with "%<interface>"
                entry.address.split("%", 1)[0]
                for entry in interface_addresses
                if entry.family in (socket.AF_INET, socket.AF_INET6)
            }
            if ip not in own_ips:
                continue
            interface_mac = next(
                (
                    HostProfileStore._normalize_unicast_mac(entry.address)
                    for entry in interface_addresses
                    if entry.family == psutil.AF_LINK
                ),
                "",
            )
            if interface_mac:
                host["mac"] = interface_mac
                host["mac_source"] = f"Monitored interface {interface}"

    @staticmethod
    def _get_first_ipv4(ips: List[str], default_ip: str) -> str:
        """
        Returns the first IPv4 address in the given IPs.

        Parameters:
            ips: IPv4 and IPv6 addresses, for example the IPs of a device.
            default_ip: what to return when none of them is IPv4.
        """
        for ip in ips:
            if ":" not in ip:
                return ip
        return default_ip

    @staticmethod
    def _sort_ips_of_device(device_ips: List[str], first_ip: str) -> List[str]:
        """
        Sorts the IPs of a device in the order we prefer to use them:
        the IPv4 addresses, then the IPv6 ones. in each of the 2 groups
        first_ip comes first and the rest are sorted as text.

        Parameters:
            device_ips: the IPs of the device, see _host_ips().
            first_ip: the IP of the device that the user opened, or the
                one the device is shown as.

        Returns:
            a new list with the same IPs, sorted.
        """
        return sorted(
            device_ips,
            key=lambda device_ip: (
                ":" in device_ip,
                device_ip != first_ip,
                device_ip,
            ),
        )

    @filter_by_selected_network
    def host(
        self, ip: str, query: Optional[Dict[str, List[str]]] = None
    ) -> Dict[str, Any]:
        """Return complete bounded context for one current or historical host."""
        network_start = self._get_start_time_for_network_filter(
            query or {}, None
        )
        host_ips = self._host_ips(ip, query)
        if self._query_value(query or {}, "device") == "1":
            # a device with several IPs is opened as its IPv4 address when
            # it has one. the score, load and TI shown are the ones of
            # that IP
            ip = self._get_first_ipv4(host_ips, ip)
            host_ips = self._sort_ips_of_device(host_ips, ip)
        host = self._live_host(ip)
        if not host.get("observed_at") and not host.get("live"):
            raise KeyError(ip)
        self._attach_current_host_scores([host])
        host["all_ips"] = host_ips
        if self._query_value(query or {}, "device") == "1":
            host["device_id"] = self._map_ips_to_device_keys().get(ip, ip)
            host["device_ips"] = host_ips
        host["load"] = self._host_load(ip, query)
        host["ti"] = self._ti_for_ip(ip)
        host["permanent_profiles"] = run_read_only_host_profiles_query(
            HostProfileStore.get_host_profiles,
            getattr(
                self,
                "host_profiles_path",
                Path("permanent/host_profiles/hosts.sqlite"),
            ),
            ip,
        )
        host["permanent_profiles"] = self._sort_current_network_profile_first(
            ip, host["permanent_profiles"]
        )
        if network_start is not None:
            # a network is selected: keep only the profiles of that network
            # and say if the host was seen on it
            capture_network = self._get_header_networks()
            network_ids = set(
                self._get_networks_of_saved_host_names(query or {})
            )
            if ipaddress.ip_address(ip).is_global:
                network_ids.add("public")
            host["current_network_profiles"] = [
                profile
                for profile in host["permanent_profiles"]
                if profile.get("network_id") in network_ids
                and float(profile.get("last_seen") or 0) >= network_start
            ]
            last_seen_times = self._get_last_seen_time_of_ips(host_ips)
            host["last_seen"] = max(last_seen_times.values(), default=0)
            host["seen_on_current_network"] = (
                host["last_seen"] > 0 and host["last_seen"] >= network_start
            )
            host["capture_network"] = capture_network
        host["annotation_profile"] = (
            {}
            if host["permanent_profiles"]
            else self._build_placeholder_host_profile(ip, host)
        )
        identity_profiles = host.get(
            "current_network_profiles", host["permanent_profiles"]
        )
        if identity_profiles:
            host["user_name"] = identity_profiles[0]["user_name"]
            host["user_note"] = identity_profiles[0]["user_note"]
        else:
            host["user_name"] = ""
            host["user_note"] = ""
        # what redis doesn't have about the host is taken from the facts
        # saved in its profiles
        for field, fact_kind in (
            ("mac", "mac"),
            ("mac_vendor", "mac_vendor"),
            ("hostname", "hostname"),
        ):
            if not host.get(field):
                host[field] = next(
                    (
                        fact["value"]
                        for profile in identity_profiles
                        for fact in profile.get("facts", [])
                        if fact["kind"] == fact_kind
                    ),
                    "",
                )
        self._restore_host_identities([host], query or {})
        self._use_mac_of_own_interface(host, ip)
        triage = run_read_only_host_profiles_query(
            HostProfileStore.get_triage_of_profiles,
            getattr(
                self,
                "host_profiles_path",
                Path("permanent/host_profiles/hosts.sqlite"),
            ),
            host_ips,
        )
        for profile in host["permanent_profiles"]:
            profile_triage = triage.get((profile["network_id"], ip), {})
            profile["user_status"] = profile_triage.get("status", "")
            profile["user_labels"] = profile_triage.get("labels", [])
        current_profile = next(iter(identity_profiles), {})
        host["user_status"] = current_profile.get("user_status", "")
        host["user_labels"] = current_profile.get("user_labels", [])
        alerts_by_id: Dict[str, Dict[str, Any]] = {}
        alert_total = 0
        for address in host_ips:
            alert_query = {
                "range": [self._query_value(query or {}, "range", "all")],
                "profile": [address],
                "limit": ["100"],
                "details": ["false"],
            }
            # the alerts use the same time range and network as the request
            for time_filter in ("from", "to"):
                if time_filter in (query or {}):
                    alert_query[time_filter] = query[time_filter]
            if network_start is not None:
                alert_query["network"] = ["current"]
            alert_page = self.alerts(alert_query)
            alert_total += int(alert_page["total"])
            alerts_by_id.update(
                {str(item["alert_id"]): item for item in alert_page["items"]}
            )
        host["alerts"] = sorted(
            alerts_by_id.values(),
            key=lambda item: (
                float(item.get("alert_time") or 0),
                str(item.get("alert_id", "")),
            ),
            reverse=True,
        )[:MAX_PAGE_SIZE]
        host["alert_count"] = alert_total
        host["evidence"] = []
        # the evidence count, score and threat level are added up from all
        # the IPs of the host (several when it is shown as a device)
        evidence_stats_query = {"range": ["all"], **(query or {})}
        stats_of_host_ips = list(
            self._get_evidence_stats_of_ips(
                host_ips, evidence_stats_query
            ).values()
        )
        host["evidence_count"] = sum(
            ip_stats["evidence"] for ip_stats in stats_of_host_ips
        )
        peak_scores = [
            ip_stats["peak"]
            for ip_stats in stats_of_host_ips
            if ip_stats["peak"] is not None
        ]
        host["peak_alert_score"] = max(peak_scores, default=None)
        threat_rank = max(
            (ip_stats["threat_rank"] for ip_stats in stats_of_host_ips),
            default=-1,
        )
        host["has_evidence"] = threat_rank >= 0
        host["max_threat_level"] = (
            self._threat_from_rank(threat_rank) if threat_rank >= 0 else ""
        )
        host["evidence_range"] = self._query_value(
            evidence_stats_query, "range", "all"
        )
        host["mac_address_type"] = classify_mac(host.get("mac"))
        return host

    @filter_by_selected_network
    def evidence_for_host(
        self, ip: str, query: Dict[str, List[str]]
    ) -> Dict[str, Any]:
        """
        Return one bounded evidence page for the exact profile IP.

        Parameters:
            ip: Primary host address.
            query: Request filters, sorting, time range, and cursor values.

        Returns:
            One evidence page with durable totals and pagination metadata.
        """
        host_query = dict(query)
        host_query["profile"] = self._host_ips(ip, query)
        host_query.pop("group", None)
        return self.evidence(host_query)

    @staticmethod
    def _ip_predicate(ips: Sequence[str]) -> tuple[str, List[Any]]:
        """Build a parameterized bidirectional host predicate."""
        placeholders = ",".join("?" for _ in ips)
        return (
            f"(src_ip IN ({placeholders}) OR dst_ip IN ({placeholders}))",
            [*ips, *ips],
        )

    def _get_highest_threat_level_of_flows(
        self, uids: List[str], hide_excluded: bool
    ) -> Dict[str, str]:
        """
        Returns the highest threat level of the evidence linked to each of
        the given flows. The host page shows it next to each flow.

        Parameters:
            uids: uids of the flows to look up.
            hide_excluded: True to ignore whitelisted evidence.

        Returns:
            dict of flow uid -> threat level name, e.g. "high". Flows with
            no linked evidence are not in the dict. Empty when the run's
            database has no evidence tables or no threat_level column.
        """
        with self._connect_sqlite() as connection:
            for table_name in ("evidence_flows", "evidence"):
                if not self._table_exists(connection, table_name):
                    return {}
            evidence_columns = {
                str(column[1])
                for column in connection.execute("PRAGMA table_info(evidence)")
            }
            if "threat_level" not in evidence_columns:
                return {}
            skip_whitelisted_sql = ""
            if hide_excluded and "whitelisted" in evidence_columns:
                skip_whitelisted_sql = " AND COALESCE(e.whitelisted, 0) = 0"
            placeholders = ",".join("?" for _ in uids)
            threat_rows = connection.execute(
                "SELECT ef.uid, MAX(CASE LOWER(e.threat_level) "
                "WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
                "WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) "
                "AS threat_rank FROM evidence_flows ef JOIN evidence e "
                "ON e.evidence_id = ef.evidence_id "
                f"WHERE ef.uid IN ({placeholders}){skip_whitelisted_sql} "
                "GROUP BY ef.uid",
                uids,
            ).fetchall()
        return {
            str(threat_row["uid"]): self._threat_from_rank(
                threat_row["threat_rank"]
            )
            for threat_row in threat_rows
        }

    @filter_by_selected_network
    def flows_for_host(
        self, ip: str, query: Dict[str, List[str]]
    ) -> Dict[str, Any]:
        """Return a bounded bidirectional host flow page."""
        try:
            requested = int(self._query_value(query, "limit", "100"))
        except ValueError:
            requested = 100
        limit = max(1, min(requested, MAX_FLOW_LIMIT))
        cursor = self._decode_cursor(self._query_value(query, "cursor"))
        ips = self._host_ips(ip, query)
        host_ips = set(ips)

        def get_flow_direction(src: str, dst: str) -> str:
            """
            Called by sqlite for each flow so the flows table can be sorted
            by the direction column.

            Parameters:
                src: source ip of the flow.
                dst: destination ip of the flow.

            Returns:
                "internal" if both ips belong to this host, "outbound" if
                only the source does, "inbound" otherwise.
            """
            if src in host_ips and dst in host_ips:
                return "internal"
            return "outbound" if src in host_ips else "inbound"

        def get_flow_peer(src: str, dst: str) -> str:
            """
            Called by sqlite for each flow so the flows table can be sorted
            by the peer column.

            Parameters:
                src: source ip of the flow.
                dst: destination ip of the flow.

            Returns:
                the ip that this host talked to in the flow.
            """
            return dst if src in host_ips else src

        predicate, params = self._ip_predicate(ips)
        with self._connect_to_history_db() as history:
            latest_row = history.execute(
                "SELECT MAX(event_time) AS latest FROM flow_index"
            ).fetchone()
        latest = float(latest_row["latest"] or 0)
        start, end, range_name = self._time_bounds(query, latest)
        start = self._get_start_time_for_network_filter(query, start)
        clauses = [predicate]
        if start is not None:
            clauses.append("event_time >= ?")
            params.append(start)
        if end is not None:
            clauses.append("event_time <= ?")
            params.append(end)
        with self._connect_to_history_db() as history:
            history.create_function(
                "flow_direction_sort", 2, get_flow_direction
            )
            history.create_function("flow_peer_sort", 2, get_flow_peer)
            # these columns are not in flow_index, they are read from the
            # flow's json in the run's database
            raw_flow_sort_columns = {"ports", "state", "duration"}
            requested_sort = self._query_value(query, "sort", "event_time")
            threat_filter = self._query_value(query, "threat").lower()
            hide_excluded = self._query_value(query, "hide_excluded") == "1"
            sorts_by_raw_flow = requested_sort in raw_flow_sort_columns
            needs_threat = requested_sort == "threat" or bool(threat_filter)
            if hide_excluded or sorts_by_raw_flow or needs_threat:
                self._attach_run_db_to_history(history)
            evidence_has_threat_level = False
            skip_whitelisted_sql = ""
            if needs_threat:
                evidence_columns = {
                    str(column[1])
                    for column in history.execute(
                        "PRAGMA run_db.table_info(evidence)"
                    )
                }
                evidence_has_threat_level = "threat_level" in evidence_columns
                if hide_excluded and "whitelisted" in evidence_columns:
                    skip_whitelisted_sql = (
                        " AND COALESCE(e.whitelisted, 0) = 0"
                    )
            raw_flow_sql = (
                "(SELECT flow FROM run_db.flows f "
                "WHERE f.uid = flow_index.uid)"
            )
            raw_flow_json_sql = (
                f"CASE WHEN json_valid({raw_flow_sql}) "
                f"THEN {raw_flow_sql} ELSE '{{}}' END"
            )
            # the highest threat level, as a number, of the evidence linked
            # to a flow
            highest_threat_rank_sql = "NULL"
            if evidence_has_threat_level:
                highest_threat_rank_sql = (
                    "(SELECT MAX(CASE LOWER(e.threat_level) "
                    "WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
                    "WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) "
                    "FROM run_db.evidence_flows ef JOIN scoped_evidence e "
                    "ON e.evidence_id = ef.evidence_id "
                    f"WHERE ef.uid = flow_index.uid{skip_whitelisted_sql})"
                )
            sort_key, sort_expression, sort_direction = self._sort_spec(
                query,
                {
                    "event_time": "event_time",
                    "direction": "flow_direction_sort(src_ip, dst_ip)",
                    "peer": "LOWER(flow_peer_sort(src_ip, dst_ip))",
                    "protocol": (
                        "LOWER(COALESCE(proto, '') || '/' "
                        "|| COALESCE(app_proto, ''))"
                    ),
                    "ports": (
                        "printf('%05d:%05d', CAST(json_extract("
                        f"{raw_flow_json_sql}, '$.sport') AS INTEGER), "
                        f"CAST(json_extract({raw_flow_json_sql}, '$.dport') "
                        "AS INTEGER))"
                    ),
                    "state": (
                        "LOWER(COALESCE(json_extract("
                        f"{raw_flow_json_sql}, '$.state'), ''))"
                    ),
                    "packets": "packets",
                    "bytes": "bytes",
                    "duration": (
                        "COALESCE(CAST(json_extract("
                        f"{raw_flow_json_sql}, '$.dur') AS REAL), 0)"
                    ),
                    "label": "LOWER(COALESCE(label, ''))",
                    "threat": highest_threat_rank_sql,
                },
                "event_time",
            )
            if threat_filter:
                # the filter is a level like "high", or "high_or_more"
                threat_level = threat_filter.removesuffix("_or_more")
                threat_rank = EVIDENCE_THREAT_RANKS.get(threat_level)
                if threat_rank is not None:
                    comparison = "="
                    if threat_filter.endswith("_or_more"):
                        comparison = ">="
                    clauses.append(f"{highest_threat_rank_sql} {comparison} ?")
                    params.append(threat_rank)
            if hide_excluded:
                evidence_columns = {
                    str(column[1])
                    for column in history.execute(
                        "PRAGMA run_db.table_info(evidence)"
                    ).fetchall()
                }
                if "whitelisted" in evidence_columns:
                    # hide a flow only when all of its evidence is
                    # whitelisted
                    clauses.append(
                        "(NOT EXISTS (SELECT 1 FROM run_db.evidence_flows ef "
                        "JOIN scoped_evidence e "
                        "ON e.evidence_id = ef.evidence_id "
                        "WHERE ef.uid = flow_index.uid AND e.whitelisted = 1) "
                        "OR EXISTS (SELECT 1 FROM run_db.evidence_flows ef "
                        "JOIN scoped_evidence e "
                        "ON e.evidence_id = ef.evidence_id "
                        "WHERE ef.uid = flow_index.uid "
                        "AND COALESCE(e.whitelisted, 0) = 0))"
                    )
            count_clauses = list(clauses)
            count_params = list(params)
            if cursor:
                clauses.append(
                    self._cursor_clause(sort_expression, "uid", sort_direction)
                )
                params.extend([cursor[0], cursor[0], cursor[1]])
            where = " AND ".join(clauses)
            total = history.execute(
                f"SELECT COUNT(*) AS count FROM flow_index WHERE "
                f"{' AND '.join(count_clauses)}",
                count_params,
            ).fetchone()["count"]
            index_rows = history.execute(
                f"SELECT *, {sort_expression} AS sort_value "
                f"FROM flow_index WHERE {where} "
                f"ORDER BY {sort_expression} {sort_direction}, "
                f"uid {sort_direction} LIMIT ?",
                (*params, limit + 1),
            ).fetchall()
        has_more = len(index_rows) > limit
        index_rows = index_rows[:limit]
        raw_by_uid: Dict[str, Dict[str, Any]] = {}
        threat_level_by_uid: Dict[str, str] = {}
        if index_rows:
            uids = [str(row["uid"]) for row in index_rows]
            placeholders = ",".join("?" for _ in uids)
            with self._connect_sqlite() as connection:
                rows = connection.execute(
                    f"SELECT uid, flow, label FROM flows WHERE uid IN ({placeholders})",
                    uids,
                ).fetchall()
            raw_by_uid = {
                str(row["uid"]): self._loads(row["flow"], {}) for row in rows
            }
            threat_level_by_uid = self._get_highest_threat_level_of_flows(
                uids, hide_excluded
            )
        host_ips = set(ips)
        items: List[Dict[str, Any]] = []
        for row in index_rows:
            raw = raw_by_uid.get(str(row["uid"]), {})
            src = str(row["src_ip"])
            dst = str(row["dst_ip"])
            if src in host_ips and dst in host_ips:
                direction = "internal"
                peer = dst
            elif src in host_ips:
                direction = "outbound"
                peer = dst
            else:
                direction = "inbound"
                peer = src
            items.append(
                {
                    "uid": str(row["uid"]),
                    "event_time": float(row["event_time"]),
                    "direction": direction,
                    "peer": peer,
                    "src_ip": src,
                    "dst_ip": dst,
                    "src_port": raw.get("sport"),
                    "dst_port": raw.get("dport"),
                    "proto": str(row["proto"] or ""),
                    "app_proto": str(row["app_proto"] or ""),
                    "state": raw.get("state", ""),
                    "duration": raw.get("dur", 0),
                    "packets": int(row["packets"] or 0),
                    "bytes": int(row["bytes"] or 0),
                    "label": str(row["label"] or ""),
                    "linked_threat_level": threat_level_by_uid.get(
                        str(row["uid"])
                    ),
                    "threat": EVIDENCE_THREAT_RANKS.get(
                        threat_level_by_uid.get(str(row["uid"]), ""), -1
                    ),
                    "raw": raw,
                }
            )
        next_cursor = (
            self._encode_cursor(
                index_rows[-1]["sort_value"], str(items[-1]["uid"])
            )
            if has_more and items
            else None
        )
        return {
            "items": items,
            "total": int(total),
            "page_size": len(items),
            "next_cursor": next_cursor,
            "range": range_name,
            "host_ips": ips,
        }

    @filter_by_selected_network
    def traffic_summary(
        self, ip: str, query: Dict[str, List[str]]
    ) -> Dict[str, Any]:
        """Return bounded server-side host traffic plot aggregates."""
        try:
            max_points = int(self._query_value(query, "max_points", "300"))
        except ValueError:
            max_points = 300
        max_points = max(10, min(max_points, MAX_CHART_POINTS))
        ips = self._host_ips(ip, query)
        predicate, params = self._ip_predicate(ips)
        with self._connect_to_history_db() as connection:
            latest_row = connection.execute(
                "SELECT MAX(event_time) AS latest FROM flow_index"
            ).fetchone()
        latest = float(latest_row["latest"] or 0)
        start, end, range_name = self._time_bounds(query, latest)
        start = self._get_start_time_for_network_filter(query, start)
        clauses = [predicate]
        if start is not None:
            clauses.append("event_time >= ?")
            params.append(start)
        if end is not None:
            clauses.append("event_time <= ?")
            params.append(end)
        where = " AND ".join(clauses)
        with self._connect_to_history_db() as connection:
            bounds = connection.execute(
                f"SELECT MIN(event_time) AS first, MAX(event_time) AS last "
                f"FROM flow_index WHERE {where}",
                params,
            ).fetchone()
            first = float(bounds["first"] or 0)
            last = float(bounds["last"] or 0)
            bucket = max(math.ceil(max(last - first, 1) / max_points), 1)
            placeholders = ",".join("?" for _ in ips)
            timeline = connection.execute(
                f"SELECT CAST(event_time / ? AS INTEGER) * ? AS ts, "
                f"SUM(CASE WHEN src_ip IN ({placeholders}) THEN 1 ELSE 0 END) "
                "AS outbound_flows, "
                f"SUM(CASE WHEN src_ip NOT IN ({placeholders}) THEN 1 ELSE 0 END) "
                "AS inbound_flows, "
                f"SUM(CASE WHEN src_ip IN ({placeholders}) THEN bytes ELSE 0 END) "
                "AS outbound_bytes, "
                f"SUM(CASE WHEN src_ip NOT IN ({placeholders}) THEN bytes ELSE 0 END) "
                "AS inbound_bytes FROM flow_index "
                f"WHERE {where} GROUP BY ts ORDER BY ts",
                (
                    bucket,
                    bucket,
                    *ips,
                    *ips,
                    *ips,
                    *ips,
                    *params,
                ),
            ).fetchall()
            protocol = connection.execute(
                f"SELECT COALESCE(NULLIF(app_proto, ''), proto) AS name, "
                f"COUNT(*) AS value FROM flow_index WHERE {where} "
                "GROUP BY name ORDER BY value DESC LIMIT 12",
                params,
            ).fetchall()
            peer_expression = f"CASE WHEN src_ip IN ({placeholders}) THEN dst_ip ELSE src_ip END"
            peers = connection.execute(
                f"SELECT {peer_expression} AS name, COUNT(*) AS value "
                f"FROM flow_index WHERE {where} GROUP BY name "
                "ORDER BY value DESC LIMIT 12",
                (*ips, *params),
            ).fetchall()
        return {
            "timeline": [dict(row) for row in timeline],
            "protocols": [dict(row) for row in protocol],
            "peers": [dict(row) for row in peers],
            "range": range_name,
            "bucket_seconds": bucket if first else 0,
            "host_ips": ips,
        }

    def _find_scored_ip_of_device(
        self,
        connection: sqlite3.Connection,
        ip: str,
        device_ips: List[str],
        score_column: str,
        should_hide_excluded: bool,
        start: Optional[float],
        end: Optional[float],
    ) -> str:
        """
        Chooses the IP of a device whose score history is drawn. it is the
        first of its IPs that has an evidence with a score in the time
        range. the IPs are tried in the order of _sort_ips_of_device(), so
        an IPv4 address is preferred.

        Parameters:
            connection: connection to the db of the run.
            ip: the IP of the device that the user opened.
            device_ips: all the IPs of the device, see _host_ips().
            score_column: accumulated_ratl or accumulated_threat_level,
                the evidence column with the score of the score mode in
                use.
            should_hide_excluded: True to ignore whitelisted evidence.
            start: unix timestamp, older evidence is ignored. None for no
                limit.
            end: unix timestamp, newer evidence is ignored. None for no
                limit.

        Returns:
            the chosen IP, or the given ip when none of the IPs of the
            device has an evidence with a score.
        """
        evidence_filters = ["profile_ip = ?", f"{score_column} IS NOT NULL"]
        time_arguments: List[Any] = []
        if should_hide_excluded:
            evidence_filters.append("COALESCE(whitelisted,0)=0")
        if start is not None:
            evidence_filters.append("evidence_time >= ?")
            time_arguments.append(start)
        if end is not None:
            evidence_filters.append("evidence_time <= ?")
            time_arguments.append(end)
        has_scored_evidence_sql = (
            "SELECT 1 FROM evidence WHERE "
            + " AND ".join(evidence_filters)
            + " LIMIT 1"
        )
        for device_ip in self._sort_ips_of_device(device_ips, ip):
            scored_evidence = connection.execute(
                has_scored_evidence_sql, [device_ip, *time_arguments]
            ).fetchone()
            if scored_evidence:
                return device_ip
        return ip

    @filter_by_selected_network
    def score_history(
        self, ip: str, query: Dict[str, List[str]]
    ) -> Dict[str, Any]:
        """
        Return bounded real Slips score samples for one profile IP.

        Parameters:
            ip: Primary host address.
            query: Time range and maximum chart-point parameters.

        Returns:
            Score timeline, threshold, reset hints, and persistence coverage.
        """
        try:
            max_points = int(self._query_value(query, "max_points", "600"))
        except ValueError:
            max_points = 600
        max_points = max(10, min(max_points, MAX_CHART_POINTS))
        # slips keeps a separate score for each IP. for a device with
        # several IPs we draw the score of 1 of them, the scores of
        # different IPs are never added together
        device_ips = [ip]
        if self._query_value(query, "device") == "1":
            device_ips = self._host_ips(ip, query)
        score_column = (
            "accumulated_ratl"
            if getattr(self, "score_mode", "ratl") == "ratl"
            else "accumulated_threat_level"
        )
        with self._connect_sqlite() as connection:
            columns = {
                str(row[1])
                for row in connection.execute(
                    "PRAGMA table_info(evidence)"
                ).fetchall()
            }
            latest_row = {
                "latest": self._get_newest_detection_time(
                    connection, "evidence"
                )
            }
            latest = float(latest_row["latest"] or 0)
            start, end, range_name = self._time_bounds(query, latest)
            start = self._get_start_time_for_network_filter(query, start)
            if score_column in columns and len(device_ips) > 1:
                ip = self._find_scored_ip_of_device(
                    connection,
                    ip,
                    device_ips,
                    score_column,
                    self._should_hide_excluded_evidence(query, columns),
                    start,
                    end,
                )
            ips = [ip]
            placeholders = ",".join("?" for _ in ips)
            clauses = [f"profile_ip IN ({placeholders})"]
            params: List[Any] = list(ips)
            hide_excluded = self._query_value(query, "hide_excluded") == "1"
            if hide_excluded and "whitelisted" in columns:
                clauses.append("COALESCE(whitelisted,0)=0")
            if start is not None:
                clauses.append("evidence_time >= ?")
                params.append(start)
            if end is not None:
                clauses.append("evidence_time <= ?")
                params.append(end)
            where = " AND ".join(clauses)
            evidence_total = int(
                connection.execute(
                    f"SELECT COUNT(*) AS count FROM evidence WHERE {where}",
                    params,
                ).fetchone()["count"]
            )
            if score_column not in columns:
                scored_evidence = 0
                timeline: List[Dict[str, Any]] = []
                bucket = 0
            else:
                scored_evidence = int(
                    connection.execute(
                        f"SELECT COUNT({score_column}) AS count FROM evidence "
                        f"WHERE {where}",
                        params,
                    ).fetchone()["count"]
                )
                bounds = connection.execute(
                    f"SELECT MIN(evidence_time) AS first, "
                    f"MAX(evidence_time) AS last FROM evidence WHERE {where} "
                    f"AND {score_column} IS NOT NULL",
                    params,
                ).fetchone()
                first = float(bounds["first"] or 0)
                last = float(bounds["last"] or 0)
                bucket = max(math.ceil(max(last - first, 1) / max_points), 1)
                rows = connection.execute(
                    "WITH samples AS ("
                    "SELECT evidence_id, evidence_time, timewindow, "
                    f"{score_column} AS score, "
                    "CAST(evidence_time / ? AS INTEGER) AS bucket_id "
                    f"FROM evidence WHERE {where} AND {score_column} IS NOT NULL"
                    "), ranked AS ("
                    "SELECT evidence_time AS ts, timewindow, score, bucket_id, "
                    "ROW_NUMBER() OVER (PARTITION BY timewindow, bucket_id "
                    "ORDER BY evidence_time DESC, evidence_id DESC) AS latest_rank, "
                    "MAX(score) OVER (PARTITION BY timewindow, bucket_id) "
                    "AS peak_score, "
                    "MIN(score) OVER (PARTITION BY timewindow, bucket_id) "
                    "AS minimum_score, "
                    "COUNT(*) OVER (PARTITION BY timewindow, bucket_id) "
                    "AS sample_count FROM samples) "
                    "SELECT ts, timewindow, score, peak_score, minimum_score, "
                    "sample_count FROM ranked WHERE latest_rank = 1 ORDER BY ts",
                    (bucket, *params),
                ).fetchall()
                timeline = [dict(row) for row in rows]

        current_host = self._live_host(ip)
        current_wall_time = time.time()
        # in atl mode the current score is drawn at the time of the latest
        # evidence instead of now
        current_score_time = current_wall_time
        if getattr(self, "score_mode", "ratl") == "atl" and latest:
            current_score_time = latest
        current_in_range = (start is None or current_score_time >= start) and (
            range_name != "custom" or end is None or current_score_time <= end
        )
        network_filter = self._query_value(query, "network")
        if network_filter in {"current", "connection"} and current_in_range:
            # only draw the current score if the host was active since the
            # current network started
            last_activity_time = self._get_last_seen_time_of_ips(ips).get(
                ip, 0
            )
            current_in_range = last_activity_time >= (start or float("inf"))
        if current_host.get("live") and current_in_range:
            self._attach_current_host_scores([current_host])
            current_score = current_host.get("alert_score")
            if current_score is not None:
                current_ts = max(latest, current_score_time)
                if timeline and current_ts <= float(timeline[-1]["ts"]):
                    current_ts = float(timeline[-1]["ts"]) + 0.001
                timeline.append(
                    {
                        "ts": current_ts,
                        "timewindow": current_host.get("alert_score_twid", ""),
                        "score": float(current_score),
                        "peak_score": float(current_score),
                        "minimum_score": float(current_score),
                        "sample_count": 1,
                        "current": True,
                    }
                )

        resets = 0
        previous: Optional[Dict[str, Any]] = None
        peak_score = 0.0
        for point in timeline:
            point["threshold"] = self.alert_threshold
            peak_score = max(peak_score, float(point.get("peak_score") or 0))
            reset_reason = ""
            if previous:
                if point.get("timewindow") != previous.get("timewindow"):
                    reset_reason = "time window changed"
                elif float(point.get("score") or 0) < float(
                    previous.get("score") or 0
                ):
                    # slips probably reset the score here, but we can't
                    # tell why it went down (e.g. because of an alert).
                    reset_reason = "score decreased (possible reset)"
            point["reset_reason"] = reset_reason
            if reset_reason:
                resets += 1
            previous = point
        return {
            "timeline": timeline,
            "threshold": getattr(self, "alert_threshold", 5.0),
            "mode": getattr(self, "score_mode", "ratl").upper(),
            "peak_score": peak_score,
            "evidence_total": evidence_total,
            "scored_evidence": scored_evidence,
            "coverage": (
                scored_evidence / evidence_total if evidence_total else 1.0
            ),
            "reset_count": resets,
            "range": range_name,
            "bucket_seconds": bucket,
            "host_ips": ips,
            "score_profile_ip": ip,
        }

    def metrics(self, query: Dict[str, List[str]]) -> Dict[str, Any]:
        """Return bounded mixed-resolution runtime history."""
        range_name = self._query_value(query, "range", "15m")
        now = time.time()
        start = (
            now - METRIC_RANGES[range_name]
            if range_name in METRIC_RANGES
            else None
        )
        try:
            max_points = int(self._query_value(query, "max_points", "600"))
        except ValueError:
            max_points = 600
        max_points = max(10, min(max_points, MAX_CHART_POINTS))
        with self._connect_to_history_db() as connection:
            if start is None:
                first_rows = [
                    connection.execute(
                        "SELECT MIN(ts) AS first FROM runtime_metrics_1s"
                    ).fetchone()["first"],
                    connection.execute(
                        "SELECT MIN(bucket_ts) AS first FROM runtime_metrics_1m"
                    ).fetchone()["first"],
                ]
                available = [float(value) for value in first_rows if value]
                start = min(available) if available else now
            bucket = max(math.ceil(max(now - start, 1) / max_points), 1)
            recent = connection.execute(
                "SELECT CAST(ts / ? AS INTEGER) * ? AS ts, "
                "AVG(cpu_percent) AS cpu, MAX(cpu_percent) AS cpu_max, "
                "AVG(memory_mb) AS memory, MAX(memory_mb) AS memory_max, "
                "AVG(flows_per_second) AS fps, "
                "MAX(flows_per_second) AS fps_max "
                "FROM runtime_metrics_1s WHERE ts >= ? "
                "GROUP BY CAST(ts / ? AS INTEGER) ORDER BY ts",
                (bucket, bucket, start, bucket),
            ).fetchall()
            older_bucket = max(bucket, 60)
            older = connection.execute(
                "SELECT CAST(bucket_ts / ? AS INTEGER) * ? AS ts, "
                "AVG(cpu_avg) AS cpu, MAX(cpu_max) AS cpu_max, "
                "AVG(memory_avg) AS memory, MAX(memory_max) AS memory_max, "
                "AVG(fps_avg) AS fps, MAX(fps_max) AS fps_max "
                "FROM runtime_metrics_1m WHERE bucket_ts >= ? "
                "GROUP BY CAST(bucket_ts / ? AS INTEGER) ORDER BY ts",
                (older_bucket, older_bucket, start, older_bucket),
            ).fetchall()
            redis_metric_rows = self._read_redis_metrics(
                connection, bucket, older_bucket, start
            )
        merged = {float(row["ts"]): dict(row) for row in older}
        merged.update({float(row["ts"]): dict(row) for row in recent})
        # the redis numbers are added to the point of the same time. a
        # time that has no slips sample gets no point
        for redis_metric_row in redis_metric_rows:
            metrics_point = merged.get(float(redis_metric_row["ts"]))
            if metrics_point is not None:
                metrics_point.update(dict(redis_metric_row))
        points = [merged[key] for key in sorted(merged)][-max_points:]
        return {
            "items": points,
            "page_size": len(points),
            "range": range_name,
            "max_points": max_points,
            "raw_retention_seconds": 24 * 60 * 60,
            # the chart names each redis line by its port, and draws 1 line
            # when the run and the cache use the same redis server
            "redis_run_port": self.redis_port,
            "redis_cache_port": self.cache_redis_port,
            "redis_shared": self.redis_port == self.cache_redis_port,
        }

    @staticmethod
    def _read_redis_metrics(
        connection: sqlite3.Connection,
        bucket: int,
        older_bucket: int,
        start: float,
    ) -> List[sqlite3.Row]:
        """
        Reads the cpu and memory that the redis server of the run and the
        cache redis server used, so metrics() can add them to the points of
        the resources chart.

        Parameters:
            connection: connection to the web history db.
            bucket: number of seconds that 1 point of the chart covers.
                the per-second samples are averaged into it.
            older_bucket: the same for the per-minute samples, which is
                what is left of the samples older than 24 hours. 60 or
                more.
            start: unix timestamp, older samples are left out.

        Returns:
            rows with ts (unix timestamp of the start of the bucket),
            run_redis_cpu and cache_redis_cpu (percent, 100 is all the
            cores), run_redis_memory and cache_redis_memory (MB). a number
            is None when that redis process could not be sampled. the rows
            of the per-minute samples come first, then the ones of the
            per-second samples.
        """
        per_second_rows = connection.execute(
            "SELECT CAST(ts / ? AS INTEGER) * ? AS ts, "
            "AVG(run_cpu) AS run_redis_cpu, "
            "AVG(run_memory) AS run_redis_memory, "
            "AVG(cache_cpu) AS cache_redis_cpu, "
            "AVG(cache_memory) AS cache_redis_memory "
            "FROM redis_metrics_1s WHERE ts >= ? "
            "GROUP BY CAST(ts / ? AS INTEGER) ORDER BY ts",
            (bucket, bucket, start, bucket),
        ).fetchall()
        per_minute_rows = connection.execute(
            "SELECT CAST(bucket_ts / ? AS INTEGER) * ? AS ts, "
            "AVG(run_cpu) AS run_redis_cpu, "
            "AVG(run_memory) AS run_redis_memory, "
            "AVG(cache_cpu) AS cache_redis_cpu, "
            "AVG(cache_memory) AS cache_redis_memory "
            "FROM redis_metrics_1m WHERE bucket_ts >= ? "
            "GROUP BY CAST(bucket_ts / ? AS INTEGER) ORDER BY ts",
            (older_bucket, older_bucket, start, older_bucket),
        ).fetchall()
        return per_minute_rows + per_second_rows

    def _module_rows(
        self,
        evidence_counts: Optional[Counter[str]],
        error_counts: Dict[str, int],
        analysis_complete: bool,
    ) -> List[Dict[str, Any]]:
        """Build bounded process health rows for current module PIDs.

        Parameters:
            evidence_counts: Optional exact evidence totals by module. ``None``
                keeps expensive historical attribution out of the fast path.
            error_counts: Parsed runtime-error totals by module.
            analysis_complete: Whether the monitored analysis has finished.

        Returns:
            Bounded process-health rows for display.
        """
        modules: List[Dict[str, Any]] = []
        flow_modules = set(self.redis.smembers("flows_per_minute_modules"))
        now_bucket = int(time.time() // 60 * 60)
        total_memory = max(psutil.virtual_memory().total, 1)
        for name, raw_pid in self.redis.hgetall("PIDs").items():
            # utils.start_thread() stores native thread IDs in the same Redis
            # hash used for processes. They are implementation details of
            # their owning module, not standalone Slips modules.
            normalized_name = name.lower().replace(" ", "_")
            if (
                "thread" in normalized_name
                or normalized_name in INTERNAL_PID_NAMES
            ):
                continue
            try:
                pid = int(raw_pid)
                process = self._processes.get(pid)
                if process is None:
                    process = psutil.Process(pid)
                    self._processes[pid] = process
                running = process.is_running()
                status = process.status() if running else "stopped"
                memory_mb = (
                    round(process.memory_info().rss / 1024 / 1024, 1)
                    if running
                    else 0
                )
                memory_percent = (
                    process.memory_info().rss / total_memory * 100
                    if running
                    else 0
                )
                cpu = process.cpu_percent(interval=None) if running else 0
            except (ValueError, psutil.Error):
                pid = int(raw_pid) if str(raw_pid).isdigit() else 0
                running = False
                memory_percent = 0
                status = "completed" if analysis_complete else "stopped"
                memory_mb = 0
                cpu = 0
            flow_rate = 0
            if name in flow_modules:
                flow_rate = int(
                    self.redis.hget(f"flows_per_minute:{name}", now_bucket)
                    or 0
                )
            modules.append(
                {
                    "name": name,
                    "pid": pid,
                    "memory_percent": memory_percent,
                    "state": status,
                    "running": running,
                    "cpu_percent": cpu,
                    "memory_mb": memory_mb,
                    "flows_per_minute": flow_rate,
                    "evidence_count": (
                        evidence_counts.get(name, 0)
                        if evidence_counts is not None
                        else None
                    ),
                    "error_count": error_counts.get(name, 0),
                }
            )
        modules.sort(key=lambda item: item["name"].lower())
        return modules[:MAX_PAGE_SIZE]

    def _durable_evidence_counts(
        self,
        connection: sqlite3.Connection,
        network_start: Optional[float] = None,
    ) -> Counter[str]:
        """
        Count evidence by producing module from durable history.

        Parameters:
            connection: Short-lived read-only flows database connection.
            network_start: unix timestamp. when given, only evidence from
                this time on is counted.

        Returns:
            Evidence counts keyed by module name.
        """
        if not self._table_exists(connection, "evidence"):
            return Counter()
        connection.create_function(
            "evidence_module", 1, self._module_for_evidence
        )
        module_expression = self._evidence_module_expression(connection)
        time_filter_sql = ""
        time_filter_values: tuple = ()
        if network_start is not None:
            time_filter_sql = "WHERE evidence_time >= ?"
            time_filter_values = (network_start,)
        rows = connection.execute(
            f"SELECT {module_expression} AS module, COUNT(*) AS count "
            f"FROM evidence {time_filter_sql} GROUP BY {module_expression}",
            time_filter_values,
        ).fetchall()
        counts: Counter[str] = Counter()
        for row in rows:
            module = str(row["module"] or "flow_alerts")
            counts[module] += int(row["count"])
        return counts

    def _run_metadata(self) -> Dict[str, str]:
        """
        Parse bounded run facts written by Slips.

        Returns:
            Metadata labels and values from metadata/info.txt.
        """
        path = self.output_dir / "metadata" / "info.txt"
        try:
            content = path.read_text(encoding="utf-8", errors="replace")[
                :65536
            ]
        except OSError:
            return {}
        metadata: Dict[str, str] = {}
        for line in content.splitlines():
            label, separator, value = line.partition(":")
            if separator and label.strip():
                metadata[label.strip()] = value.strip()
        return metadata

    def _firewall_overview(self) -> Dict[str, Any]:
        """Summarize current and historical firewall enforcement.

        Returns:
            Active IP count, block and unblock totals, and impact estimates.
        """
        try:
            blocked_rows = self.redis.zrange(
                "blocked_ips", 0, -1, withscores=True
            )
            schedule_rows = self.redis.hgetall("firewall_blocks")
        except redis.RedisError:
            blocked_rows, schedule_rows = [], {}
        active_blocks: Dict[str, float] = {}
        if isinstance(blocked_rows, (list, tuple)):
            for row in blocked_rows:
                try:
                    ip, blocked_at = row
                    active_blocks[str(ip)] = float(blocked_at)
                except (TypeError, ValueError):
                    continue
        scheduled_ips = (
            {str(ip) for ip in schedule_rows}
            if isinstance(schedule_rows, dict)
            else set()
        )
        history = self._firewall_history()
        return {
            "current": len(set(active_blocks) | scheduled_ips),
            "added": sum(item.get("action") == "blocked" for item in history),
            "discarded": sum(
                item.get("action") == "unblocked" for item in history
            ),
            "impact": self._firewall_attack_estimate(history, active_blocks),
        }

    def metadata(self) -> Dict[str, Any]:
        """
        Returns the metadata of this run, which is what slips wrote in
        metadata/info.txt (e.g. the start date and the analyzed file).

        Returns:
            dict with "items" (the metadata, name -> value) and "updated_at"
            (unix timestamp of when it was read).
        """
        return {"items": self._run_metadata(), "updated_at": time.time()}

    def _build_log_time_filter_sql(
        self,
        requested_logs: str = "current",
        analysis: Optional[Dict[str, Any]] = None,
    ) -> tuple[str, tuple, float, float]:
        """
        Builds the sql filter that picks which stored log lines to show.
        The history database can also have log lines from before this run
        started, so by default we only show the ones written while this run
        was running.

        Parameters:
            requested_logs: "current" for the logs of this run only,
                "history" for all the stored logs.
            analysis: the "analysis" hash of redis when the caller already
                has it. It is read from redis when None.

        Returns:
            tuple of (sql WHERE text, the values of its "?"s, run start,
            run end). The 2 times are unix timestamps, and 0.0 when not
            known (the run end is 0.0 while slips is still running). For
            "history" the WHERE text is empty. When we don't know when the
            run started, the WHERE text matches no log lines.

        Raises ValueError if requested_logs is not one of the 2 values.
        """
        if requested_logs not in {"current", "history"}:
            raise ValueError("Unknown log history scope")
        if requested_logs == "history":
            return "", (), 0.0, 0.0
        if analysis is None:
            analysis = self.redis.hgetall("analysis")
        run_start = self._event_timestamp(analysis.get("analysis_start"))
        if not math.isfinite(run_start) or run_start <= 0:
            # redis doesn't have the start time, try the metadata file
            run_start = self._event_timestamp(
                self._run_metadata().get("Slips start date")
            )
        run_end = self._event_timestamp(analysis.get("analysis_end"))
        if not math.isfinite(run_start) or run_start <= 0:
            return " WHERE 0", (), 0.0, 0.0
        if math.isfinite(run_end) and run_end >= run_start:
            return (
                " WHERE event_time >= ? AND event_time <= ? "
                "AND time_source<>'unknown'",
                (run_start, run_end),
                run_start,
                run_end,
            )
        return (
            " WHERE event_time >= ? AND time_source<>'unknown'",
            (run_start,),
            run_start,
            0.0,
        )

    @staticmethod
    def _get_log_level(message: str, line: str, source: str) -> str:
        """
        Guesses the level of a stored log line from the words in it. The
        logs page shows this level and can sort by it.

        Parameters:
            message: short summary of the log line.
            line: the full log line as it was written to the log file.
            source: name of the log file the line came from.

        Returns:
            "critical", "warning", "error", "debug" or "info". A line with
            none of the known words is "info" when it comes from slips.log
            and "error" otherwise.
        """
        log_text = f"{message or ''} {line or ''}".lower()
        for level, pattern in (
            (
                "critical",
                r"\b(critical|fatal|panic|traceback|exception)\b",
            ),
            ("warning", r"\b(warning|warn)\b"),
            ("error", r"\b(error|failed|failure)\b"),
            ("debug", r"\bdebug\b"),
            ("info", r"\b(info|notice)\b"),
        ):
            if re.search(pattern, log_text):
                return level
        return "info" if source == "slips.log" else "error"

    @staticmethod
    def _find_exception_in_traceback(traceback_text: str) -> str:
        """
        Returns the line of a traceback that names the exception, for
        example "ValueError: invalid ip". Searches from the last line up
        because a traceback ends with its exception.

        Parameters:
            traceback_text: the full text of a logged traceback.

        Returns:
            the exception line without surrounding spaces, or "" if no line
            looks like an exception.
        """
        exception_pattern = (
            r"^(?:[A-Za-z_][\w.]*)(?:Error|Exception|Interrupt):"
        )
        for line in reversed(traceback_text.splitlines()):
            exception_line = line.strip()
            if re.match(exception_pattern, exception_line):
                return exception_line
        return ""

    def logs(
        self, query: Optional[Dict[str, List[str]]] = None
    ) -> Dict[str, Any]:
        """
        Returns the stored log lines of slips for the logs page.

        Parameters:
            query: the request's query string. "sort" and "order" choose
                the sorting, "scope" is "current" (default, this run only)
                or "history" (all the stored logs).

        Returns:
            dict with "items" (at most 100 log lines, each with its level),
            "total" (how many log lines match in total), "scope",
            "run_started_at" and "run_ended_at" (unix timestamps, 0.0 when
            not known) and "updated_at".
        """
        query = query or {}
        requested_logs = query.get("scope", ["current"])[0]
        where, parameters, run_start, run_end = (
            self._build_log_time_filter_sql(requested_logs)
        )
        with self._connect_to_history_db() as history:
            history.create_function("log_level", 3, self._get_log_level)
            _, sort_expression, direction = self._sort_spec(
                query,
                {
                    "event_time": "event_time",
                    "level": "log_level(message, line, source)",
                    "source": "LOWER(source)",
                    "module": "LOWER(module)",
                    "message": "LOWER(message)",
                },
                "event_time",
            )
            total = int(
                history.execute(
                    "SELECT COUNT(*) AS count FROM error_events" + where,
                    parameters,
                ).fetchone()["count"]
            )
            log_lines = [
                dict(row)
                for row in history.execute(
                    "SELECT event_time, module, message, line, source, "
                    "time_source "
                    f"FROM error_events{where} "
                    f"ORDER BY {sort_expression} {direction}, id {direction} "
                    "LIMIT 100",
                    parameters,
                ).fetchall()
            ]
        for log_line in log_lines:
            log_line["level"] = self._get_log_level(
                log_line["message"], log_line["line"], log_line["source"]
            )
            if not str(log_line["message"]).startswith("Traceback"):
                continue
            # show which exception the traceback ended with
            exception_line = self._find_exception_in_traceback(
                str(log_line["line"])
            )
            if exception_line:
                log_line["message"] = (
                    f"{log_line['message']} — {exception_line[:240]}"
                )
        return {
            "items": log_lines,
            "total": total,
            "scope": requested_logs,
            "run_started_at": run_start,
            "run_ended_at": run_end,
            "updated_at": time.time(),
        }

    @staticmethod
    def _interface_addresses(interface_names: str) -> Dict[str, List[str]]:
        """
        Returns the ips that this computer has right now on the given
        interfaces. Loopback and unspecified (0.0.0.0, ::) ips are skipped.

        Parameters:
            interface_names: interface names separated by commas or spaces,
                e.g. "eth0, wlan0".

        Returns:
            dict with 2 lists of ips without duplicates, "ipv4" and "ipv6".
            Both are empty if no interface is given or the interfaces can't
            be read.
        """
        ips_by_version: Dict[str, List[str]] = {"ipv4": [], "ipv6": []}
        wanted_interfaces = [
            name
            for name in re.split(r"[,\s]+", interface_names.strip())
            if name
        ]
        if not wanted_interfaces:
            return ips_by_version
        try:
            interface_addresses = psutil.net_if_addrs()
        except psutil.Error:
            return ips_by_version
        for interface_name in wanted_interfaces:
            for address in interface_addresses.get(interface_name, []):
                if address.family not in (socket.AF_INET, socket.AF_INET6):
                    continue
                # ipv6 link-local addresses come as "fe80::1%eth0"
                ip_without_interface = str(address.address).split("%", 1)[0]
                try:
                    interface_ip = ipaddress.ip_address(ip_without_interface)
                except ValueError:
                    continue
                if interface_ip.is_loopback or interface_ip.is_unspecified:
                    continue
                ip_version = "ipv4" if interface_ip.version == 4 else "ipv6"
                if str(interface_ip) not in ips_by_version[ip_version]:
                    ips_by_version[ip_version].append(str(interface_ip))
        return ips_by_version

    @staticmethod
    def _refresh_outdated_network_states(
        analysis: Dict[str, str],
        saved_states: List[Dict[str, Any]],
        host_addresses: Dict[str, List[str]],
    ) -> List[Dict[str, Any]]:
        """
        Returns the network settings (ips, gateway, dns ...) of the
        monitored interfaces for the overview page. The settings saved in
        redis can be older than what an interface has now, so when the ips
        of an interface are not the saved ones anymore, we read its
        settings again from the computer instead of showing the old ones.

        Parameters:
            analysis: the "analysis" hash of redis.
            saved_states: the network settings slips last saved in redis,
                one dict per interface.
            host_addresses: the ips this computer has now, as returned by
                _interface_addresses(). Only used when slips is monitoring
                one interface.

        Returns:
            saved_states, with each interface whose ips changed replaced by
            the settings we just read. The replaced ones have "live_reading"
            set to True, "observed_at" (now) and "saved_changed_at" (when
            the saved settings last changed). saved_states is returned as
            is when slips is not capturing from an interface.
        """
        if not RunDataReader._is_capturing_from_interface(analysis):
            return saved_states
        monitored_interfaces = {
            name.strip()
            for name in str(analysis.get("interface", "")).split(",")
            if name.strip()
        }
        network_states = []
        for saved_state in saved_states:
            if saved_state.get("interface") not in monitored_interfaces:
                network_states.append(saved_state)
                continue
            if len(monitored_interfaces) == 1:
                ips_of_interface = host_addresses
            else:
                ips_of_interface = RunDataReader._interface_addresses(
                    saved_state["interface"]
                )
            ips_now = set(ips_of_interface.get("ipv4", [])) | set(
                ips_of_interface.get("ipv6", [])
            )
            saved_ips = {
                address.get("ip")
                for address in saved_state.get("addresses", [])
            }
            if not saved_ips and saved_state.get("host_ip"):
                saved_ips.add(saved_state["host_ip"])
            if ips_now == saved_ips:
                network_states.append(saved_state)
                continue
            fresh_state = collect_network_state(
                saved_state["interface"], len(monitored_interfaces)
            )
            fresh_state["live_reading"] = True
            fresh_state["observed_at"] = time.time()
            fresh_state["saved_changed_at"] = saved_state.get("changed_at")
            network_states.append(fresh_state)
        return network_states

    def _get_network_run_name(self) -> str:
        """
        Returns the name that identifies this run of slips. It is built the
        same way the host profiles module builds it, so both give the same
        id to a network that has no known gateway.

        Returns:
            "<output dir>:<pid of the main slips process>", or "" if the
            pid is not in redis.
        """
        main_pid = self.redis.hget("PIDs", "main")
        if not isinstance(main_pid, (str, int)) or not str(main_pid).isdigit():
            return ""
        return f"{self.output_dir}:{main_pid}"

    def _add_names_to_network_states(
        self, states: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """
        Adds to each network the id slips knows it by and the name the user
        gave it, so the overview page can show the name and let the user
        change it.

        Parameters:
            states: the network settings of each monitored interface.

        Returns:
            a copy of each given dict with 3 more keys: "network_id",
            "name" ("" if the user did not name the network) and
            "name_scope" ("network" if the name is saved for the gateway
            of the network, "run" if it is saved for this run only because
            the gateway is not known).
        """
        if not states:
            return []
        run_name = self._get_network_run_name()
        named_states = [
            {
                **state,
                "network_id": HostProfileStore.build_network_id(
                    state, run_name
                ),
            }
            for state in states
        ]
        names_by_network_id = run_read_only_host_profiles_query(
            HostProfileStore.get_network_names,
            getattr(
                self,
                "host_profiles_path",
                Path("permanent/host_profiles/hosts.sqlite"),
            ),
            (state["network_id"] for state in named_states),
        )
        for state in named_states:
            state["name"] = names_by_network_id.get(state["network_id"], "")
            if state.get("gateway_mac"):
                state["name_scope"] = "network"
            else:
                state["name_scope"] = "run"
        return named_states

    def save_network_name(
        self, interface: str, network_id: str, name: str
    ) -> Dict[str, str]:
        """
        Saves the name the user gave to the network that a monitored
        interface is connected to now. The name goes to the host profiles
        database, so slips still knows it in later runs.

        Parameters:
            interface: the monitored interface whose network is named.
            network_id: id of the network the overview page was showing
                when the user typed the name. We compare it with the
                network the interface is on now, to not name the wrong one.
            name: the new name, or "" to remove the saved name.

        Returns:
            dict with the "network_id" and the "name" that were saved.

        Raises ValueError if a value is not text, the name is not valid,
        the interface is not monitored or is disconnected, or the interface
        is on another network than the one the page was showing.
        """
        if not isinstance(interface, str) or not isinstance(network_id, str):
            raise ValueError("Network name request must contain text values")
        name = self._validate_network_name(name)
        analysis = self.redis.hgetall("analysis")
        monitored_interfaces = self._get_capture_interface_names(analysis)
        is_capturing = self._is_capturing_from_interface(analysis)
        if not is_capturing or interface not in monitored_interfaces:
            raise ValueError("Select a currently monitored interface")
        current_state = collect_network_state(
            interface, len(monitored_interfaces)
        )
        if not current_state.get("connected"):
            raise ValueError("The selected interface is disconnected")
        run_name = self._get_network_run_name()
        current_network_id = HostProfileStore.build_network_id(
            current_state, run_name
        )
        if not current_network_id or current_network_id != network_id:
            raise ValueError(
                "The network changed; refresh the page and try again"
            )
        with self._open_host_profile_writer(run_name) as store:
            store.set_network_name(current_network_id, name)
        saved_state = self._loads(
            self.redis.hget("network_states", interface), {}
        )
        stayed_on_same_gateway = self._has_stayed_on_same_gateway(
            current_state, saved_state
        )
        if run_name and stayed_on_same_gateway:
            # hosts seen before slips learned the gateway were saved under
            # the id of this run. it is the same network, so give that id
            # the same name.
            with self._open_host_profile_writer(run_name) as store:
                store.set_network_name(
                    HostProfileStore.build_network_id({}, run_name), name
                )
        return {"network_id": current_network_id, "name": name}

    @staticmethod
    def _has_stayed_on_same_gateway(
        current_state: Dict[str, Any], saved_state: Dict[str, Any]
    ) -> bool:
        """
        Returns True if the interface has a known gateway and did not move
        to another network since slips started.

        Parameters:
            current_state: the network settings of the interface as read
                from the computer now.
            saved_state: the network settings of the interface that slips
                saved in redis. Its "history" is not empty when the
                interface changed networks during this run.
        """
        if not current_state.get("gateway_mac"):
            return False
        if saved_state.get("history"):
            return False
        current_gateway_mac = str(current_state["gateway_mac"]).lower()
        saved_gateway_mac = str(saved_state.get("gateway_mac") or "").lower()
        return saved_gateway_mac == current_gateway_mac

    @staticmethod
    def _validate_network_name(name: str) -> str:
        """
        Checks a network name typed by the user before we save it.

        Parameters:
            name: the name the user typed for a network.

        Returns:
            the name without leading and trailing spaces. "" means the user
            wants to remove the saved name.

        Raises ValueError if the name is not a string, is longer than 80
        characters, or has control characters (like a newline).
        """
        if not isinstance(name, str):
            raise ValueError("Network name must be text")
        name = name.strip()
        if len(name) > 80 or RunDataReader._has_control_characters(name):
            raise ValueError(
                "Network name must be at most 80 printable characters"
            )
        return name

    def save_profile_network_name(
        self, ip: str, network_id: str, name: str
    ) -> Dict[str, str]:
        """
        Saves the name the user gave to a network from the page of a host
        that was seen on that network. Unlike save_network_name(), the
        network can be one slips saw in an older run.

        Parameters:
            ip: the host whose page shows the network.
            network_id: id of the network, as saved in the host profiles
                database.
            name: the new name, or "" to remove the saved name.

        Returns:
            dict with the "network_id" and the "name" that were saved.

        Raises ValueError if a value is not text, the name is not valid, or
        the host was never seen on that network.
        """
        if not isinstance(ip, str) or not isinstance(network_id, str):
            raise ValueError("Select a visible host network profile")
        name = self._validate_network_name(name)
        host_was_seen_on_network = run_read_only_host_profiles_query(
            HostProfileStore.has_network_profile,
            self.host_profiles_path,
            ip,
            network_id,
        )
        if not host_was_seen_on_network:
            raise ValueError(
                "The selected host network profile is unavailable"
            )
        run_name = network_id.removeprefix("run:")
        with self._open_host_profile_writer(run_name) as store:
            store.set_network_name(network_id, name)
        return {"network_id": network_id, "name": name}

    @contextmanager
    def _open_host_profile_writer(
        self, run_name: str
    ) -> Iterator[HostProfileStore]:
        """
        Opens the host profiles database for writing something the user
        asked to save, and closes it when the with block ends. The store
        is given the pid of the main slips process so it uses the same
        lock as the slips modules that write to this database.

        Parameters:
            run_name: name of the run, the store uses it as the id of
                networks whose gateway is not known.

        Returns:
            the open HostProfileStore.
        """
        redis_client = getattr(self, "redis", None)
        main_pid = None
        if redis_client is not None:
            main_pid = redis_client.hget("PIDs", "main")
        if str(main_pid).isdecimal():
            lock_owner_pid = int(main_pid)
        else:
            # the pid of slips is not in redis, use our own
            lock_owner_pid = os.getpid()
        store = HostProfileStore(
            Output(create_logfiles=False),
            self.host_profiles_path,
            lock_owner_pid,
            run_name,
            lambda _: {},
            [],
        )
        try:
            yield store
        finally:
            store.conn.close()

    def save_host_annotation(
        self,
        ip: str,
        network_id: str,
        name: str,
        note: str,
        status: Optional[str] = None,
        labels: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """
        Saves the name, note, review mark and labels that the user gave to
        a host. They are saved in the host profiles database for this host
        on one network, so slips shows them again in later runs.

        Parameters:
            ip: ip of the host.
            network_id: id of the network the host was seen on, as shown in
                the host page.
            name: name of the host, at most 80 characters. "" removes the
                saved name.
            note: any text about the host, at most 1000 characters, can
                have newlines and tabs. "" removes the saved note.
            status: review mark of the host: "", "to_analyze", "in_review"
                or "reviewed". When status and labels are both None, the
                saved review mark and labels are not changed.
            labels: at most 10 labels of at most 40 characters each.

        Returns:
            dict with the saved "ip", "network_id", "name" and "note", and
            also "status" and "labels" when a status was given.

        Raises ValueError if one of the values is not valid, or if the host
        was not seen on that network.
        """
        text_fields = (ip, network_id, name, note)
        if not all(isinstance(field, str) for field in text_fields):
            raise ValueError("Host annotation must contain text values")
        name, note = self._validate_host_name_and_note(name, note)
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError as error:
            raise ValueError("Select a valid host IP") from error
        if status is not None or labels is not None:
            if status not in {"", "to_analyze", "in_review", "reviewed"}:
                raise ValueError("Choose a valid host review mark")
            labels = self._validate_host_labels(labels)
        run_name = network_id.removeprefix("run:")
        with self._open_host_profile_writer(run_name) as store:
            if not store.has_network_profile(ip, network_id):
                self._add_missing_host_profile(store, ip, network_id)
            store.set_host_annotation(
                ip, network_id, name, note, status, labels
            )
        saved_annotation = {
            "ip": ip,
            "network_id": network_id,
            "name": name,
            "note": note,
        }
        if status is not None:
            saved_annotation.update({"status": status, "labels": labels})
        return saved_annotation

    @staticmethod
    def _has_control_characters(text: str, allowed: str = "") -> bool:
        """
        Returns True if the text has characters that can't be shown, like
        a newline, a tab or a backspace.

        Parameters:
            text: the text to check.
            allowed: control characters that are accepted, e.g. "\\n\\t".
        """
        return any(
            (ord(char) < 32 and char not in allowed) or ord(char) == 127
            for char in text
        )

    @staticmethod
    def _validate_host_name_and_note(name: str, note: str) -> tuple[str, str]:
        """
        Checks the name and the note the user gave to a host.

        Parameters:
            name: the name the user typed for the host.
            note: the note the user typed about the host.

        Returns:
            tuple of (name, note) without leading and trailing spaces.

        Raises ValueError if the name is longer than 80 characters, the
        note is longer than 1000, or one of them has control characters
        (the note can have newlines and tabs).
        """
        name = name.strip()
        note = note.strip()
        if len(name) > 80 or RunDataReader._has_control_characters(name):
            raise ValueError(
                "Host name must be at most 80 printable characters"
            )
        note_has_control_characters = RunDataReader._has_control_characters(
            note, "\n\t"
        )
        if len(note) > 1000 or note_has_control_characters:
            raise ValueError(
                "Host note must be at most 1000 printable characters"
            )
        return name, note

    @staticmethod
    def _validate_host_labels(labels: Any) -> List[str]:
        """
        Checks the labels the user gave to a host.

        Parameters:
            labels: what the browser sent as the list of labels.

        Returns:
            the labels without leading and trailing spaces and without
            duplicates, in the order they were given.

        Raises ValueError if labels is not a list, has more than 10 labels,
        or one of them is not text, is empty, is longer than 40 characters
        or has control characters.
        """
        error_message = "Use at most 10 labels of 40 printable characters"
        if not isinstance(labels, list) or len(labels) > 10:
            raise ValueError(error_message)
        for label in labels:
            if not isinstance(label, str) or not label.strip():
                raise ValueError(error_message)
            if len(label) > 40:
                raise ValueError(error_message)
            if RunDataReader._has_control_characters(label):
                raise ValueError(error_message)
        return list(dict.fromkeys(label.strip() for label in labels))

    def _add_missing_host_profile(
        self, store: HostProfileStore, ip: str, network_id: str
    ) -> None:
        """
        Creates the profile of a host that this run saw but that is not in
        the host profiles database yet, so the name and note of the user
        have a profile to be saved on.

        Parameters:
            store: the open host profiles database.
            ip: ip of the host.
            network_id: id of the network the user picked for the host.

        Raises ValueError if this run did not see the host, or the host
        does not belong to the given network.
        """
        run_profile = self._build_placeholder_host_profile(ip)
        if not run_profile or run_profile["network_id"] != network_id:
            raise ValueError("The selected host profile is unavailable")
        store.run_name = network_id.removeprefix("run:")
        store._save_host_facts(ip, "", run_profile["last_seen"], [])

    def _get_current_run_resources(
        self, metadata: Dict[str, str], now: float, connected: bool
    ) -> Optional[Dict[str, Any]]:
        """
        Returns the cpu and memory that the slips processes are using now,
        for the overview page. The history collector measures them every
        few seconds and saves the last measurement in the history
        database. We only show it if it is recent and belongs to the slips
        that is running now.

        Parameters:
            metadata: the metadata table of the history database, as a dict.
            now: the current time as a unix timestamp.
            connected: True if the history collector is still running.

        Returns:
            dict with the last measurement ("cpu_percent", "memory_percent",
            "memory_bytes", "sampled_at", "root_pid" ...). None if this is
            a saved view, the collector stopped, the measurement is older
            than 15 seconds, was made by another run of slips, or has
            invalid numbers.
        """
        if not connected or getattr(self, "saved_view", False):
            return None
        try:
            resources = json.loads(metadata.get(RUNTIME_RESOURCES_KEY, "{}"))
            if not isinstance(resources, dict):
                return None
            main_pid = int(self.redis.hget("PIDs", "main"))
            seconds_since_measured = now - float(resources["sampled_at"])
            if main_pid != int(resources["root_pid"]):
                return None
            if not 0 <= seconds_since_measured <= 15:
                return None
            for field in ("cpu_percent", "memory_percent", "memory_bytes"):
                measurement = float(resources[field])
                if not math.isfinite(measurement) or measurement < 0:
                    return None
        except (redis.RedisError, TypeError, ValueError, KeyError):
            return None
        return resources

    @filter_by_selected_network
    def overview(
        self, query: Optional[Dict[str, List[str]]] = None
    ) -> Dict[str, Any]:
        """Build a bounded current-run operational overview."""
        analysis = self.redis.hgetall("analysis")
        run_metadata = self._run_metadata()
        complete = bool(analysis.get("analysis_end"))
        now = time.time()
        try:
            with self._connect_sqlite() as connection:
                alert_count = int(
                    connection.execute(
                        "SELECT COUNT(*) AS count "
                        "FROM main.alerts AS alerts WHERE "
                        + self._build_review_filter_sql(
                            connection, "alert", "open", "alerts"
                        ),
                    ).fetchone()["count"]
                )
                durable_evidence = count_active_detection_records(
                    connection, "evidence", "main"
                )
        except sqlite3.Error:
            alert_count = 0
            durable_evidence = 0
        try:
            redis_evidence_count = int(
                self.redis.get("number_of_evidence") or 0
            )
        except (TypeError, ValueError, redis.RedisError):
            redis_evidence_count = 0
        evidence_count = durable_evidence or redis_evidence_count
        with self._connect_to_history_db() as history:
            log_where, log_parameters, _, _ = self._build_log_time_filter_sql(
                analysis=analysis
            )
            error_rows = history.execute(
                "SELECT module, COUNT(*) AS count, "
                "SUM(CASE WHEN source='slips.log' THEN 0 ELSE 1 END) "
                "AS errors "
                f"FROM error_events INDEXED BY error_time_idx{log_where} "
                "GROUP BY module",
                log_parameters,
            ).fetchall()
            error_counts = {
                str(row["module"]): int(row["errors"])
                for row in error_rows
                if row["errors"]
            }
            log_count = sum(int(row["count"]) for row in error_rows)
            recent_errors = [
                dict(row)
                for row in history.execute(
                    "SELECT event_time, module, message, line "
                    f"FROM error_events{log_where} "
                    "AND source<>'slips.log' "
                    "ORDER BY event_time DESC, id DESC "
                    "LIMIT 20",
                    log_parameters,
                ).fetchall()
            ]
            host_count = int(
                history.execute(
                    "SELECT COUNT(*) AS count FROM host_snapshots"
                ).fetchone()["count"]
            )
            metadata = {
                str(row["key"]): str(row["value"])
                for row in history.execute(
                    "SELECT key, value FROM metadata"
                ).fetchall()
            }
        try:
            redis_alert_count = int(self.redis.get("number_of_alerts") or 0)
        except ValueError:
            redis_alert_count = 0
        try:
            processed_flows = int(
                self.redis.get("processed_flows_by_profiler_so_far") or 0
            )
        except ValueError:
            processed_flows = 0
        disk = psutil.disk_usage(self.output_dir)
        db_size = (
            self.sqlite_path.stat().st_size if self.sqlite_path.exists() else 0
        )
        growth = float(metadata.get("storage_growth_bps", "0"))
        if disk.percent >= 95 or disk.free < 5 * 1024**3:
            disk_warning = "critical"
        elif disk.percent >= 90 or disk.free < 10 * 1024**3:
            disk_warning = "warning"
        else:
            disk_warning = ""
        estimated_seconds_remaining = (
            disk.free / growth if growth > 0 else None
        )
        backend_status = self._backend_status(
            metadata.get(BACKEND_HEARTBEAT_KEY),
            metadata.get(BACKEND_DISCONNECTED_KEY),
            now,
        )
        try:
            computer_interfaces = ",".join(psutil.net_if_addrs())
        except psutil.Error:
            computer_interfaces = ""
        uptime_reference = (
            now
            if backend_status["connected"]
            else backend_status["last_seen"] or now
        )
        firewall = self._firewall_overview()
        host_addresses = self._interface_addresses(
            ",".join(self._get_capture_interface_names(analysis))
            or str(run_metadata.get("File", ""))
        )
        capture_interfaces = self._get_capture_interface_names(analysis)
        analysis = dict(analysis)
        if capture_interfaces:
            analysis["interface"] = ",".join(capture_interfaces)
        saved_network_states = []
        for interface_name in capture_interfaces:
            saved_state = self._loads(
                self.redis.hget("network_states", interface_name), {}
            )
            saved_network_states.append(
                {**saved_state, "interface": interface_name}
            )
        if not capture_interfaces:
            # we don't know which interfaces are monitored, show every
            # network that slips saved
            states_in_redis = self.redis.hgetall("network_states")
            if isinstance(states_in_redis, dict):
                saved_network_states = [
                    self._loads(state_json, {})
                    for state_json in states_in_redis.values()
                ]
        current_network_states = self._add_names_to_network_states(
            self._refresh_outdated_network_states(
                analysis, saved_network_states, host_addresses
            )
        )
        # when there are no alerts yet, the page shows the host with the
        # highest score instead
        highest_score = None
        if not alert_count:
            score_field = "accumulated_threat_level"
            if getattr(self, "score_mode", "ratl") == "ratl":
                score_field = "accumulated_ratl"
            with self._connect_to_history_db() as history:
                top_host = history.execute(
                    "SELECT ip, CAST(json_extract(data, ?) AS REAL) AS score "
                    "FROM host_snapshots ORDER BY score DESC LIMIT 1",
                    (f"$.{score_field}",),
                ).fetchone()
                if top_host:
                    highest_score = {
                        "ip": top_host["ip"],
                        "score": top_host["score"],
                    }
        return {
            "evidence_scope": "run",
            "run": {
                **analysis,
                "state": (
                    "complete"
                    if complete
                    else (
                        "running"
                        if backend_status["connected"]
                        else "disconnected"
                    )
                ),
                "redis_port": self.redis_port,
                "output_dir": str(self.output_dir),
                "uptime_seconds": self._run_uptime_seconds(
                    analysis, uptime_reference
                ),
            },
            "backend_status": backend_status,
            "run_metadata": run_metadata,
            "host_addresses": host_addresses,
            "computer_addresses": self._interface_addresses(
                computer_interfaces
            ),
            "computer_name": socket.gethostname(),
            "network_states": current_network_states,
            "highest_score": highest_score,
            "alert_threshold": getattr(self, "alert_threshold", 5.0),
            "sources": {
                "redis": True,
                "sqlite": self.sqlite_path.exists(),
                "history": self.history_path.exists(),
                "error_log": metadata.get("error_log_name", ""),
                "flow_index_updated_at": float(
                    metadata.get("flow_index_updated_at", "0")
                ),
            },
            "system": {
                "run_resources": self._get_current_run_resources(
                    metadata, now, backend_status["connected"]
                ),
                "cpu_percent": psutil.cpu_percent(interval=None),
                "memory_percent": psutil.virtual_memory().percent,
                "load_average": list(os.getloadavg()),
                "output_disk_percent": disk.percent,
                "output_disk_free": disk.free,
                "flows_db_size": db_size,
                "flows_db_growth_bps": growth,
                "disk_warning": disk_warning,
                "estimated_seconds_remaining": estimated_seconds_remaining,
            },
            "counts": {
                "alerts": alert_count,
                "evidence": evidence_count,
                "hosts": host_count,
                "processed_flows": processed_flows,
                "module_errors": sum(error_counts.values()),
                "logs": log_count,
            },
            "firewall": {
                "current": firewall["current"],
                "added": firewall["added"],
                "discarded": firewall["discarded"],
            },
            "firewall_impact": firewall["impact"],
            "diagnostics": {
                "redis_alert_count": redis_alert_count,
                "alert_count_mismatch": redis_alert_count != alert_count,
            },
            "modules": self._module_rows(None, error_counts, complete),
            "evidence_details_loaded": False,
            "recent_errors": recent_errors,
            "updated_at": now,
        }

    @filter_by_selected_network
    def overview_evidence_counts(
        self, query: Optional[Dict[str, List[str]]] = None
    ) -> Dict[str, Any]:
        """Load exact evidence totals omitted from the fast Overview response.

        Returns:
            Exact overall and per-module evidence counts from durable storage,
            or from the retained Redis compatibility data when necessary.
        """
        network_start = self._get_start_time_for_network_filter(
            query or {}, None
        )
        time_filter_sql = ""
        time_filter_values: tuple = ()
        if network_start is not None:
            time_filter_sql = " WHERE evidence_time >= ?"
            time_filter_values = (network_start,)
        durable_evidence = 0
        evidence_counts: Counter[str] = Counter()
        try:
            with self._connect_sqlite() as connection:
                if self._table_exists(connection, "evidence"):
                    durable_evidence = int(
                        connection.execute(
                            "SELECT COUNT(*) AS count FROM evidence"
                            + time_filter_sql,
                            time_filter_values,
                        ).fetchone()["count"]
                    )
                    if durable_evidence:
                        evidence_counts = self._durable_evidence_counts(
                            connection, network_start
                        )
        except sqlite3.Error:
            durable_evidence = 0
        if durable_evidence:
            evidence_count = durable_evidence
            source = "sqlite"
        elif network_start is None:
            redis_evidence = self._redis_evidence()
            evidence_count = len(redis_evidence)
            evidence_counts = Counter(
                str(item.get("module", "unknown")) for item in redis_evidence
            )
            source = "redis"
        else:
            # the evidence in redis can't be limited to the time the
            # network started, so we don't count them here
            evidence_count = 0
            source = "sqlite"
        return {
            "evidence": evidence_count,
            "modules": dict(evidence_counts),
            "source": source,
            "updated_at": time.time(),
        }

    def _firewall_intervals(
        self,
        history: Optional[List[Dict[str, Any]]] = None,
        active_blocks: Optional[Dict[str, float]] = None,
        now: Optional[float] = None,
    ) -> List[Dict[str, Any]]:
        """
        Build non-overlapping blocked intervals from durable transitions.

        Parameters:
            history: Parsed block and unblock transitions for this run.
            active_blocks: Current Redis block timestamps keyed by IP.
            now: Upper boundary for intervals that remain active.

        Returns:
            Chronological blocked intervals with their active state.
        """
        transitions = (
            history if history is not None else self._firewall_history()
        )
        if active_blocks is None:
            try:
                active_blocks = {
                    str(ip): float(blocked_at)
                    for ip, blocked_at in self.redis.zrange(
                        "blocked_ips", 0, -1, withscores=True
                    )
                }
            except (redis.RedisError, TypeError, ValueError):
                active_blocks = {}
        current_time = time.time() if now is None else now
        opened: Dict[str, float] = {}
        intervals: List[Dict[str, Any]] = []
        for event in sorted(
            transitions,
            key=lambda transition: (
                self._event_timestamp(transition.get("timestamp")),
                transition["ip"],
            ),
        ):
            ip = str(event.get("ip") or "")
            timestamp = float(event.get("timestamp") or 0)
            if not ip or not timestamp:
                continue
            if event.get("action") == "blocked":
                opened.setdefault(ip, timestamp)
            elif event.get("action") == "unblocked" and ip in opened:
                start = opened.pop(ip)
                if timestamp > start:
                    intervals.append(
                        {
                            "ip": ip,
                            "start": start,
                            "end": timestamp,
                            "active": False,
                        }
                    )
        for ip, blocked_at in active_blocks.items():
            opened.setdefault(ip, float(blocked_at))
        for ip, start in opened.items():
            if current_time > start:
                intervals.append(
                    {
                        "ip": ip,
                        "start": start,
                        "end": current_time,
                        "active": ip in active_blocks,
                    }
                )
        intervals.sort(key=lambda item: (item["start"], item["ip"]))
        return intervals

    def _arp_poisoning_events(self) -> Dict[str, List[Dict[str, Any]]]:
        """Parse ARP poison, schedule, extension, and release transitions.

        Returns:
            Host state and newest-first transition records for this run.
        """
        log_path = (
            self.output_dir / Modules.ARP_POISONER.value / "arp_poisoning.log"
        )
        try:
            lines = log_path.read_text(errors="replace").splitlines()
        except OSError:
            lines = []
        hosts: Dict[str, Dict[str, Any]] = {}
        events: List[Dict[str, Any]] = []
        schedule_pattern = re.compile(
            r"^Current TW: (?P<current_tw>[^.]+)\. Registered a request "
            r"to stop poisoning (?P<ip>\S+) at the end of: "
            r"(?P<release_tw>timewindow\d+)\. IP will be poisoned for "
            r"(?P<extra_tws>\d+) more timewindows\. Timestamp to stop "
            r"poisoning: (?P<unblock_at>.+?)\)\s*$"
        )
        release_pattern = re.compile(
            r"^Done poisoning (?P<ip>\S+)\. The poisoning lasted "
            r"(?P<duration_tws>\d+) timewindows\. "
            r"\((?P<duration_hours>[\d.]+)hrs - From "
            r"(?P<started_at>.+?) to (?P<released_at>.+?)\)\.\s*$"
        )
        poison_pattern = re.compile(
            r"^Poisoned (?P<ip>\S+) at (?P<mac>\S+)\.\s*$"
        )
        for line in lines:
            timestamp_text, separator, message = line.partition(" - ")
            if not separator:
                continue
            timestamp = self._event_timestamp(timestamp_text)
            if not timestamp:
                continue
            if match := poison_pattern.match(message):
                values = match.groupdict()
                ip = values["ip"]
                host = hosts.setdefault(ip, {"ip": ip})
                host.update(
                    {
                        "status": "poisoned",
                        "poisoned_at": timestamp,
                        "released_at": None,
                        "mac": values["mac"],
                    }
                )
                events.append(
                    {
                        "timestamp": timestamp,
                        "ip": ip,
                        "action": "poisoned",
                        "current_tw": None,
                        "release_tw": None,
                        "unblock_at": None,
                        "extra_timewindows": None,
                        "details": f"target MAC {values['mac']}",
                    }
                )
                continue
            if match := schedule_pattern.match(message):
                values = match.groupdict()
                ip = values["ip"]
                host = hosts.setdefault(ip, {"ip": ip})
                action = "extended" if host.get("unblock_at") else "scheduled"
                unblock_at = self._event_timestamp(values["unblock_at"])
                extra_tws = int(values["extra_tws"])
                host.update(
                    {
                        "status": "poisoned",
                        "poisoned_at": host.get("poisoned_at") or timestamp,
                        "released_at": None,
                        "current_tw": values["current_tw"],
                        "release_tw": values["release_tw"],
                        "unblock_at": unblock_at or None,
                        "extra_timewindows": extra_tws,
                    }
                )
                events.append(
                    {
                        "timestamp": timestamp,
                        "ip": ip,
                        "action": action,
                        "current_tw": values["current_tw"],
                        "release_tw": values["release_tw"],
                        "unblock_at": unblock_at or None,
                        "extra_timewindows": extra_tws,
                        "details": "release schedule updated",
                    }
                )
                continue
            if match := release_pattern.match(message):
                values = match.groupdict()
                ip = values["ip"]
                released_at = (
                    self._event_timestamp(values["released_at"]) or timestamp
                )
                started_at = self._event_timestamp(values["started_at"])
                host = hosts.setdefault(ip, {"ip": ip})
                host.update(
                    {
                        "status": "released",
                        "poisoned_at": started_at
                        or host.get("poisoned_at")
                        or timestamp,
                        "released_at": released_at,
                        "extra_timewindows": 0,
                    }
                )
                events.append(
                    {
                        "timestamp": released_at,
                        "ip": ip,
                        "action": "released",
                        "current_tw": host.get("current_tw"),
                        "release_tw": host.get("release_tw"),
                        "unblock_at": released_at,
                        "extra_timewindows": 0,
                        "details": (
                            f"{values['duration_tws']} timewindows · "
                            f"{values['duration_hours']} hours"
                        ),
                    }
                )
        now = time.time()
        for host in hosts.values():
            unblock_at = float(host.get("unblock_at") or 0)
            if host.get("status") == "poisoned" and unblock_at:
                host["remaining_seconds"] = max(0.0, unblock_at - now)
                if now >= unblock_at:
                    host["status"] = "release due"
            else:
                host["remaining_seconds"] = None
        return {
            "hosts": sorted(hosts.values(), key=lambda item: item["ip"]),
            "events": sorted(
                events,
                key=lambda item: (item["timestamp"], item["ip"]),
                reverse=True,
            ),
        }

    def _arp_evidence(self, hide_excluded: bool = False) -> Dict[str, Any]:
        """Return bounded durable evidence generated by the ARP detector.

        Parameters:
            hide_excluded: True to leave out whitelisted evidence.

        Returns:
            Latest ARP evidence, full total, and counts by evidence type.
        """
        placeholders = ",".join("?" for _ in ARP_EVIDENCE_TYPES)
        records: List[Dict[str, Any]] = []
        counts: Dict[str, int] = {}
        total = 0
        try:
            with self._connect_sqlite() as connection:
                if not self._table_exists(connection, "evidence"):
                    raise sqlite3.OperationalError("no durable evidence")
                evidence_columns = {
                    str(column[1])
                    for column in connection.execute(
                        "PRAGMA table_info(evidence)"
                    ).fetchall()
                }
                arp_filter_sql = f"evidence_type IN ({placeholders})"
                if hide_excluded and "whitelisted" in evidence_columns:
                    arp_filter_sql += " AND COALESCE(whitelisted, 0) = 0"
                rows = connection.execute(
                    f"SELECT evidence.*, "
                    f"(SELECT COUNT(*) FROM evidence_flows ef WHERE "
                    f"ef.evidence_id = evidence.evidence_id) AS flow_count, "
                    f"(SELECT COUNT(*) FROM alert_evidence ae WHERE "
                    f"ae.evidence_id = evidence.evidence_id) AS alert_count "
                    f"FROM evidence WHERE {arp_filter_sql} "
                    f"ORDER BY evidence_time DESC LIMIT ?",
                    (*ARP_EVIDENCE_TYPES, MAX_PAGE_SIZE),
                ).fetchall()
                records = [
                    {
                        "timestamp": float(row["evidence_time"] or 0),
                        "profile_ip": str(row["profile_ip"] or ""),
                        "threat_level": str(row["threat_level"] or "info"),
                        "evidence_type": str(
                            row["evidence_type"] or "unknown"
                        ),
                        "description": str(row["description"] or ""),
                        "confidence": float(row["confidence"] or 0),
                        "flow_count": int(row["flow_count"] or 0),
                        "alert_count": int(row["alert_count"] or 0),
                    }
                    for row in rows
                ]
                count_rows = connection.execute(
                    f"SELECT evidence_type, COUNT(*) AS count FROM evidence "
                    f"WHERE {arp_filter_sql} "
                    f"GROUP BY evidence_type",
                    ARP_EVIDENCE_TYPES,
                ).fetchall()
                counts = {
                    str(row["evidence_type"]): int(row["count"])
                    for row in count_rows
                }
                total = sum(counts.values())
        except sqlite3.Error:
            records = [
                item
                for item in self._redis_evidence()
                if str(item.get("evidence_type")) in ARP_EVIDENCE_TYPES
                and (
                    not hide_excluded
                    or item.get("whitelisted") not in (True, 1, "1")
                )
            ][:MAX_PAGE_SIZE]
            counts = dict(Counter(item["evidence_type"] for item in records))
            total = len(records)
        return {"items": records, "total": total, "counts": counts}

    def arp_poisoning(
        self, query: Optional[Dict[str, List[str]]] = None
    ) -> Dict[str, Any]:
        """Return ARP isolation state, transitions, and detector evidence.

        Parameters:
            query: the request's query string. hide_excluded=1 leaves out
                whitelisted evidence.

        Returns:
            Bounded run-scoped ARP poisoner and detector information.
        """
        parsed = self._arp_poisoning_events()
        hide_excluded = self._query_value(query or {}, "hide_excluded") == "1"
        evidence = self._arp_evidence(hide_excluded=hide_excluded)
        try:
            raw_pid = self.redis.hget("PIDs", Modules.ARP_POISONER)
            analysis_complete = bool(
                self.redis.hget("analysis", "analysis_end")
            )
        except redis.RedisError:
            raw_pid = None
            analysis_complete = False
        log_exists = (
            self.output_dir / Modules.ARP_POISONER.value / "arp_poisoning.log"
        ).exists()
        module_state = "not started"
        pid = int(raw_pid) if str(raw_pid or "").isdigit() else None
        if pid:
            try:
                process = self._processes.get(pid)
                if process is None:
                    process = psutil.Process(pid)
                    self._processes[pid] = process
                module_state = (
                    process.status() if process.is_running() else "stopped"
                )
            except psutil.Error:
                module_state = "completed" if analysis_complete else "stopped"
        elif log_exists:
            module_state = "completed" if analysis_complete else "stopped"
        hosts = parsed["hosts"]
        active = sum(
            item.get("status") in {"poisoned", "release due"} for item in hosts
        )
        return {
            "module": {
                "enabled": bool(raw_pid),
                "state": module_state,
                "pid": pid,
            },
            "counts": {
                "active": active,
                "released": sum(
                    item.get("status") == "released" for item in hosts
                ),
                "hosts": len(hosts),
                "transitions": len(parsed["events"]),
                "evidence": evidence["total"],
            },
            "hosts": hosts[:MAX_PAGE_SIZE],
            "events": parsed["events"][:MAX_PAGE_SIZE],
            "evidence": evidence["items"],
            "evidence_counts": evidence["counts"],
            "updated_at": time.time(),
        }

    def _firewall_attack_estimate(
        self,
        history: Optional[List[Dict[str, Any]]] = None,
        active_blocks: Optional[Dict[str, float]] = None,
    ) -> Dict[str, Any]:
        """
        Estimate traffic attempted by IPs while firewall rules were active.

        Parameters:
            history: Parsed block and unblock transitions for this run.
            active_blocks: Current Redis block timestamps keyed by IP.

        Returns:
            Run totals and per-IP packet, flow, and evidence estimates.
        """
        intervals = self._firewall_intervals(history, active_blocks)
        by_ip: Dict[str, Dict[str, int]] = {}
        for interval in intervals:
            by_ip.setdefault(
                interval["ip"],
                {"packets": 0, "flows": 0, "evidence": 0},
            )
        history_path = getattr(self, "history_path", None)
        if history_path and Path(history_path).exists():
            try:
                with connect_history(
                    Path(history_path), read_only=True
                ) as connection:
                    for interval in intervals:
                        row = connection.execute(
                            "SELECT COUNT(*) AS flows, "
                            "COALESCE(SUM(source_packets), 0) AS packets "
                            "FROM flow_index WHERE src_ip = ? "
                            "AND event_time >= ? AND event_time < ?",
                            (
                                interval["ip"],
                                interval["start"],
                                interval["end"],
                            ),
                        ).fetchone()
                        impact = by_ip[interval["ip"]]
                        impact["flows"] += int(row["flows"] or 0)
                        impact["packets"] += int(row["packets"] or 0)
            except sqlite3.Error:
                pass
        sqlite_path = getattr(self, "sqlite_path", None)
        if sqlite_path and Path(sqlite_path).exists():
            try:
                with self._connect_sqlite() as connection:
                    if self._table_exists(connection, "evidence"):
                        for interval in intervals:
                            row = connection.execute(
                                "SELECT COUNT(*) AS evidence FROM evidence "
                                "WHERE profile_ip = ? AND evidence_time >= ? "
                                "AND evidence_time < ?",
                                (
                                    interval["ip"],
                                    interval["start"],
                                    interval["end"],
                                ),
                            ).fetchone()
                            by_ip[interval["ip"]]["evidence"] += int(
                                row["evidence"] or 0
                            )
            except sqlite3.Error:
                pass
        totals = {
            name: sum(item[name] for item in by_ip.values())
            for name in ("packets", "flows", "evidence")
        }
        return {
            **totals,
            "estimated": True,
            "blocked_ips": len(by_ip),
            "blocked_intervals": len(intervals),
            "by_ip": by_ip,
        }

    def _sort_blocked_ips(
        self, blocked_ips: List[Dict[str, Any]], query: Dict[str, List[str]]
    ) -> None:
        """
        Sorts the blocked ips of the firewall page by the column the user
        clicked. The given list itself is sorted, nothing is returned.

        Parameters:
            blocked_ips: one dict per blocked ip, as built by firewall().
            query: the request's query string. "sort" is the column to sort
                by ("unblock_at" when missing or unknown) and "order" is
                "asc" (default) or "desc".
        """
        numeric_columns = {
            "blocked_at",
            "unblock_at",
            "remaining_seconds",
            "remaining_timewindows",
            "stopped_packets",
            "stopped_flows",
            "evidence_while_blocked",
            "evidence_count",
            "alert_count",
        }
        text_columns = {"ip", "status", "origin"}
        sort_column = self._query_value(query, "sort", "unblock_at")
        if sort_column not in numeric_columns | text_columns:
            sort_column = "unblock_at"

        def get_sort_key(blocked_ip: Dict[str, Any]) -> tuple:
            """
            Returns what a blocked ip is sorted by: the value of the chosen
            column, then the ip so that equal values always come in the
            same order.

            Parameters:
                blocked_ip: one of the dicts of blocked_ips.

            Returns:
                tuple of (number or lowercase text of the column, ip).
            """
            if sort_column in numeric_columns:
                column_number = float(blocked_ip.get(sort_column) or 0)
                return column_number, blocked_ip["ip"]
            if sort_column == "ip":
                column_text = blocked_ip["ip"]
            elif sort_column == "status":
                column_text = blocked_ip["status"]
            elif blocked_ip["recovered"]:
                # the origin column of a block that an older run made
                column_text = (
                    f"{blocked_ip.get('recovery_status') or 'Recovered'} · "
                    f"{blocked_ip.get('origin_run') or ''}"
                )
            else:
                column_text = "Current run"
            return str(column_text).lower(), blocked_ip["ip"]

        descending = self._query_value(query, "order", "asc") == "desc"
        blocked_ips.sort(key=get_sort_key, reverse=descending)

    def _sort_firewall_history(
        self, history: List[Dict[str, Any]], query: Dict[str, List[str]]
    ) -> None:
        """
        Sorts the history of blocks and unblocks of the firewall page by
        the column the user clicked. The given list itself is sorted,
        nothing is returned.

        Parameters:
            history: one dict per block or unblock, each with "timestamp",
                "ip", "action" and "details".
            query: the request's query string. "history_sort" is the column
                to sort by ("timestamp" when missing or unknown) and
                "history_order" is "desc" (default) or "asc".
        """
        sort_column = self._query_value(query, "history_sort", "timestamp")
        if sort_column not in {"timestamp", "ip", "action", "details"}:
            sort_column = "timestamp"

        def get_sort_key(history_entry: Dict[str, Any]) -> tuple:
            """
            Returns what a history entry is sorted by: the value of the
            chosen column, then the time and the ip so that equal values
            always come in the same order.

            Parameters:
                history_entry: one of the dicts of history.

            Returns:
                tuple of (number or lowercase text of the column,
                timestamp, ip).
            """
            if sort_column == "timestamp":
                column_value = float(history_entry["timestamp"])
            else:
                column_value = str(history_entry[sort_column]).lower()
            return (
                column_value,
                history_entry["timestamp"],
                history_entry["ip"],
            )

        descending = (
            self._query_value(query, "history_order", "desc") == "desc"
        )
        history.sort(key=get_sort_key, reverse=descending)

    def firewall(self, query: Dict[str, List[str]]) -> Dict[str, Any]:
        """Return active Slips firewall blocks and their probation schedules."""
        try:
            blocked = self.redis.zrange("blocked_ips", 0, -1, withscores=True)
            schedules = {
                ip: self._loads(raw, {})
                for ip, raw in self.redis.hgetall("firewall_blocks").items()
            }
        except redis.RedisError:
            blocked, schedules = [], {}
        blocked_at_by_ip = {
            str(ip): float(blocked_at) for ip, blocked_at in blocked
        }
        all_history = self._firewall_history()
        impact = self._firewall_attack_estimate(all_history, blocked_at_by_ip)
        records: List[Dict[str, Any]] = []
        now = time.time()
        for ip in set(blocked_at_by_ip) | set(schedules):
            schedule = schedules.get(ip, {})
            ip_impact = impact["by_ip"].get(
                ip, {"packets": 0, "flows": 0, "evidence": 0}
            )
            deadline = self._event_timestamp(schedule.get("unblock_at"))
            remaining_windows = schedule.get("remaining_timewindows")
            recovery_status = str(schedule.get("recovery_status") or "")
            recovered = schedule.get("recovered") is True
            if recovery_status in {"legacy metadata", "invalid metadata"}:
                status = "stale"
            elif deadline and now >= deadline:
                status = "overdue"
            elif remaining_windows == 0:
                status = "probation"
            else:
                status = "blocked"
            records.append(
                {
                    "ip": ip,
                    "status": status,
                    "blocked_at": blocked_at_by_ip.get(ip),
                    "unblock_at": deadline or None,
                    "remaining_seconds": (
                        max(0, deadline - now) if deadline else None
                    ),
                    "remaining_timewindows": remaining_windows,
                    "recovered": recovered,
                    "recovery_status": recovery_status or None,
                    "origin_run": schedule.get("origin_run"),
                    "rule_comment": schedule.get("rule_comment"),
                    "evidence_count": self._profile_evidence_count(ip),
                    "alert_count": self._profile_alert_count(ip),
                    "stopped_packets": ip_impact["packets"],
                    "stopped_flows": ip_impact["flows"],
                    "evidence_while_blocked": ip_impact["evidence"],
                },
            )
        search = self._query_value(query, "search").lower()
        if search:
            records = [
                item
                for item in records
                if search
                in " ".join(
                    (
                        item["ip"],
                        item["status"],
                        str(item.get("recovery_status") or ""),
                        str(item.get("origin_run") or ""),
                    )
                ).lower()
            ]
        self._sort_blocked_ips(records, query)
        history = all_history
        if search:
            history = [
                item
                for item in history
                if search
                in " ".join(
                    (item["ip"], item["action"], item["details"])
                ).lower()
            ]
        self._sort_firewall_history(history, query)
        try:
            history_offset = max(
                0, int(self._query_value(query, "history_offset") or 0)
            )
        except ValueError:
            history_offset = 0
        history_page = history[history_offset : history_offset + MAX_PAGE_SIZE]
        history_next = history_offset + len(history_page)
        return {
            "enabled": bool(self.redis.hget("PIDs", Modules.BLOCKING)),
            "items": records[:MAX_PAGE_SIZE],
            "total": len(records),
            "full_total": len(records),
            "page_size": min(len(records), MAX_PAGE_SIZE),
            "history": history_page,
            "history_total": len(history),
            "history_next_cursor": (
                str(history_next) if history_next < len(history) else None
            ),
            "impact": impact,
        }

    def _firewall_history(self, search: str = "") -> List[Dict[str, Any]]:
        """Parse durable block and unblock transitions from blocking.log.

        Parameters:
            search: Optional case-insensitive IP, action, or detail filter.

        Returns:
            Newest-first firewall transition records for this run.
        """
        log_path = self.output_dir / Modules.BLOCKING.value / "blocking.log"
        try:
            lines = log_path.read_text(errors="replace").splitlines()
        except OSError:
            return []
        events: Dict[tuple[str, str, int], Dict[str, Any]] = {}
        for line in lines:
            timestamp_text, separator, message = line.partition(" - ")
            if not separator:
                continue
            timestamp = self._event_timestamp(timestamp_text)
            if not timestamp:
                continue
            action = ""
            ip = ""
            details = ""
            block_match = re.match(
                r"^Blocked all traffic (from|to):\s+(\S+)$", message
            )
            unblock_match = re.match(
                r"^IP (\S+) is unblocked(?: in ([^.]+))?\.$", message
            )
            failure_match = re.match(
                r"^An err+or occured\. Unable to unblock (\S+)$", message
            )
            if block_match:
                action = "blocked"
                direction, ip = block_match.groups()
                key = (action, ip, int(timestamp))
                if key in events:
                    previous = events[key]["details"].removeprefix("traffic ")
                    directions = sorted(
                        set(previous.split(" + ") + [direction])
                    )
                    events[key][
                        "details"
                    ] = f"traffic {' + '.join(directions)}"
                    continue
                details = f"traffic {direction}"
            elif unblock_match:
                action = "unblocked"
                ip, timewindow = unblock_match.groups()
                details = (
                    f"rules removed in {timewindow}"
                    if timewindow
                    else "rules removed"
                )
            elif failure_match:
                action = "unblock failed"
                ip = failure_match.group(1)
                details = "firewall rules could not be removed"
            else:
                continue
            key = (action, ip, int(timestamp))
            events[key] = {
                "timestamp": timestamp,
                "ip": ip,
                "action": action,
                "details": details,
            }
        history = sorted(
            events.values(),
            key=lambda item: (item["timestamp"], item["ip"]),
            reverse=True,
        )
        if not search:
            return history
        return [
            item
            for item in history
            if search
            in " ".join((item["ip"], item["action"], item["details"])).lower()
        ]

    def _live_p2p_connections(self) -> List[Dict[str, Any]]:
        """
        Returns the p2p peers that slips is connected to right now. Each
        connection is saved in redis in its own key, which expires when
        the connection is not refreshed, and the "p2p:active_connections"
        set has the ids of all of them.

        Ids whose connection already expired are removed from the
        "p2p:active_connections" set here.

        Returns:
            list of the connection dicts that are connected and
            authenticated. Empty if redis can't be read.
        """
        live_connections = []
        connection_ids_key = "p2p:active_connections"
        connection_key_prefix = "p2p:active_connection:"
        try:
            connection_ids = self.redis.smembers(connection_ids_key)
            if not isinstance(connection_ids, (set, list, tuple)):
                return []
            for connection_id in connection_ids:
                connection_json = self.redis.get(
                    f"{connection_key_prefix}{connection_id}"
                )
                if connection_json is None:
                    # the connection expired
                    self.redis.srem(connection_ids_key, connection_id)
                    continue
                connection = self._loads(connection_json, {})
                if self._is_authenticated_p2p_connection(connection):
                    live_connections.append(connection)
        except redis.RedisError:
            return []
        return live_connections

    @staticmethod
    def _is_authenticated_p2p_connection(connection: Any) -> bool:
        """
        Returns True if the given p2p connection, as read from redis, says
        that the peer is connected and authenticated.

        Parameters:
            connection: the decoded value of a "p2p:active_connection:" key.
        """
        if not isinstance(connection, dict):
            return False
        if connection.get("authenticated") is not True:
            return False
        return connection.get("connected") is True

    def _get_connected_peers_of_old_pigeon(
        self, peer_info: Dict[str, Dict[str, Any]]
    ) -> set[str]:
        """
        Returns the peers that an old version of the p2p binary (pigeon)
        reports as connected. Old versions don't save the connections that
        _live_p2p_connections() reads, they only save the ids of the
        connected peers in "connected_peers" in redis.

        Parameters:
            peer_info: what slips knows about each peer, peer id -> dict.

        Returns:
            set of the peer ids that are in "connected_peers", are marked
            as connected in peer_info, and were active in the last
            P2P_RECENT_ACTIVITY_SECONDS. A peer with no known activity time
            is kept too.
        """
        connected_peers_in_redis = self._loads(
            self.redis.get("connected_peers"), []
        )
        if not isinstance(connected_peers_in_redis, (list, tuple, set)):
            return set()
        connected_peer_ids = {
            str(peer_id) for peer_id in connected_peers_in_redis
        }
        now = time.time()
        active_peers = set()
        for peer_id in connected_peer_ids:
            peer = peer_info.get(peer_id, {})
            last_activity_time = self._event_timestamp(
                peer.get("last_activity", peer.get("timestamp"))
            )
            if peer.get("connected") is not True:
                continue
            if last_activity_time == 0:
                # we don't know when the peer was last active, keep it
                active_peers.add(peer_id)
                continue
            if now - last_activity_time <= P2P_RECENT_ACTIVITY_SECONDS:
                active_peers.add(peer_id)
        return active_peers

    @staticmethod
    def _is_usable_peer_ip(value: Any) -> bool:
        """
        Returns True if the given value is an ip that a remote peer can
        really have. Loopback, unspecified (0.0.0.0) and multicast ips are
        not accepted.

        Parameters:
            value: the ip to check, as reported by pigeon or taken from a
                p2p connection.
        """
        try:
            peer_ip = ipaddress.ip_address(str(value))
        except ValueError:
            return False
        if peer_ip.is_loopback or peer_ip.is_unspecified:
            return False
        return not peer_ip.is_multicast

    @staticmethod
    def _get_peers_in_p2p_table(
        connection: sqlite3.Connection, table: str
    ) -> List[str]:
        """
        Returns the ids of all the peers that have rows in one of the
        tables of the p2p trust database. These tables have a lot of rows
        per peer, so instead of a SELECT DISTINCT that reads every row,
        the query uses the index to jump from one peer id to the next.

        Parameters:
            connection: read-only connection to the p2p trust database.
            table: "go_reliability", "peer_trust_history" or "peer_ips".

        Returns:
            list of peer ids in alphabetical order.

        Raises ValueError if the table is not one of the 3 above.
        """
        if table not in {"go_reliability", "peer_trust_history", "peer_ips"}:
            raise ValueError("Unsupported peer history table")
        peer_rows = connection.execute(
            "WITH RECURSIVE peers(peerid) AS ("
            f"SELECT MIN(peerid) FROM {table} UNION ALL "
            f"SELECT (SELECT MIN(peerid) FROM {table} "
            "WHERE peerid > peers.peerid) "
            "FROM peers WHERE peerid IS NOT NULL) "
            "SELECT peerid FROM peers WHERE peerid IS NOT NULL"
        )
        return [str(peer_row[0]) for peer_row in peer_rows if peer_row[0]]

    def _get_p2p_metric_history(
        self,
        connection: sqlite3.Connection,
        table: str,
        metric: str,
        query: Dict[str, List[str]],
    ) -> tuple[List[Dict[str, Any]], Dict[str, Dict[str, Any]], str]:
        """
        Reads how the reliability or the trust of each peer changed over
        time, for the charts of the p2p page. A peer can have a huge number
        of saved values, so we don't read all of them: at most 2000 values
        are returned in total, split equally between the peers.

        Parameters:
            connection: read-only connection to the p2p trust database.
            table: "go_reliability" or "peer_trust_history".
            metric: the column to read: "reliability" from go_reliability,
                or "trust" from peer_trust_history.
            query: the request's query string, with the time range to show.

        Returns:
            tuple of (history, latest, range_name).
            history is a list of {"peer_id", <metric>, "timestamp"} dicts
            inside the time range, oldest first.
            latest is peer id -> the newest {"peer_id", <metric>,
            "timestamp"} of that peer, even if it is outside the range.
            range_name is the name of the time range that was used.

        Raises ValueError for any other table and metric.
        """
        supported_metrics = {
            ("go_reliability", "reliability"),
            ("peer_trust_history", "trust"),
        }
        if (table, metric) not in supported_metrics:
            raise ValueError("Unsupported peer metric")
        peers = self._get_peers_in_p2p_table(connection, table)
        latest = self._get_latest_p2p_metric_of_peers(
            connection, table, metric, peers
        )
        newest_timestamp = max(
            (sample["timestamp"] for sample in latest.values()), default=0
        )
        start, end, range_name = self._time_bounds(query, newest_timestamp)
        clauses = ["peerid=?"]
        time_bounds: List[Any] = []
        if start is not None:
            clauses.append("update_time >= ?")
            time_bounds.append(start)
        if end is not None:
            clauses.append("update_time <= ?")
            time_bounds.append(end)
        where = " AND ".join(clauses)
        select_sql = (
            f"SELECT {metric}, update_time FROM {table} WHERE {where} "
        )
        # the 2000 values are split equally between the peers
        max_samples_per_peer = max(2, 2000 // max(1, len(peers)))
        history = []
        for peer in peers:
            sample_rows = self._get_p2p_metric_samples_of_peer(
                connection,
                select_sql,
                (peer, *time_bounds),
                max_samples_per_peer,
            )
            history.extend(
                {
                    "peer_id": peer,
                    metric: float(sample_row[0]),
                    "timestamp": self._event_timestamp(sample_row[1]),
                }
                for sample_row in sample_rows
            )
        history.sort(
            key=lambda sample: (sample["timestamp"], sample["peer_id"])
        )
        return history, latest, range_name

    def _get_latest_p2p_metric_of_peers(
        self,
        connection: sqlite3.Connection,
        table: str,
        metric: str,
        peers: List[str],
    ) -> Dict[str, Dict[str, Any]]:
        """
        Reads the newest saved reliability or trust of each given peer.

        Parameters:
            connection: read-only connection to the p2p trust database.
            table: "go_reliability" or "peer_trust_history". The caller
                already checked it.
            metric: the column to read, "reliability" or "trust".
            peers: ids of the peers to read.

        Returns:
            dict of peer id -> {"peer_id", <metric>, "timestamp"}. Peers
            with no saved value are not in the dict.
        """
        latest: Dict[str, Dict[str, Any]] = {}
        for peer in peers:
            newest_row = connection.execute(
                f"SELECT {metric}, update_time FROM {table} "
                "WHERE peerid=? ORDER BY update_time DESC, rowid DESC LIMIT 1",
                (peer,),
            ).fetchone()
            if newest_row is not None:
                latest[peer] = {
                    "peer_id": peer,
                    metric: float(newest_row[0]),
                    "timestamp": self._event_timestamp(newest_row[1]),
                }
        return latest

    def _get_p2p_metric_samples_of_peer(
        self,
        connection: sqlite3.Connection,
        select_sql: str,
        sql_values: tuple,
        max_samples: int,
    ) -> List[Any]:
        """
        Reads the saved reliability or trust values of one peer. When the
        peer has more than max_samples values, we don't return all of
        them: we return the first one, the last one, and values in between
        picked at evenly spaced times, so the chart keeps its shape.

        Parameters:
            connection: read-only connection to the p2p trust database.
            select_sql: the SELECT of the value and its update_time, with
                the WHERE that picks the peer and the time range. Ends with
                a space so more sql can be added after it.
            sql_values: the values of the "?"s of select_sql: the peer id,
                then the time bounds.
            max_samples: the most values to return for this peer, 2 or
                more.

        Returns:
            list of (value, update_time) rows, oldest first.
        """
        sample_rows = connection.execute(
            select_sql + "ORDER BY update_time, rowid LIMIT ?",
            (*sql_values, max_samples + 1),
        ).fetchall()
        if len(sample_rows) <= max_samples:
            return sample_rows
        last_row = connection.execute(
            select_sql + "ORDER BY update_time DESC, rowid DESC LIMIT 1",
            sql_values,
        ).fetchone()
        first_time = self._event_timestamp(sample_rows[0][1])
        last_time = self._event_timestamp(last_row[1])
        seconds_in_range = last_time - first_time
        last_sample_number = max_samples - 1
        picked_rows = [sample_rows[0]]
        for sample_number in range(1, last_sample_number):
            # the time this sample would have if the peer's values were
            # saved at evenly spaced times
            wanted_time = first_time + (
                seconds_in_range * sample_number / last_sample_number
            )
            # the first value saved at or after that time
            row_at_wanted_time = connection.execute(
                select_sql
                + "AND update_time >= ? ORDER BY update_time, rowid LIMIT 1",
                (*sql_values, wanted_time),
            ).fetchone()
            if row_at_wanted_time is None:
                continue
            # the same row can be the closest one to 2 wanted times
            if tuple(row_at_wanted_time) != tuple(picked_rows[-1]):
                picked_rows.append(row_at_wanted_time)
        if tuple(last_row) != tuple(picked_rows[-1]):
            picked_rows.append(last_row)
        return picked_rows

    def _get_p2p_calculated_trust_history(
        self, path: Path, query: Dict[str, List[str]]
    ) -> List[Dict[str, Any]]:
        """
        Returns how the trust that slips calculated for each peer changed
        over time, for the chart of the p2p page.

        Parameters:
            path: path of the p2p trust database.
            query: the request's query string, with the time range to show.

        Returns:
            list of {"peer_id", "trust", "timestamp"} dicts, oldest first,
            at most 2000. Empty if the database does not exist or can't be
            read.
        """
        if not path.exists():
            return []
        try:
            with sqlite3.connect(
                f"file:{path}?mode=ro", uri=True, timeout=5
            ) as connection:
                return self._get_p2p_metric_history(
                    connection, "peer_trust_history", "trust", query
                )[0]
        except sqlite3.Error:
            return []

    def _filter_p2p_records_by_selected_networks(
        self, items: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """
        Keeps only the p2p messages, reports or trust values that belong to
        the networks selected in this request.

        Parameters:
            items: p2p records. Each one has a "timestamp" and, when they
                are known, the "network_id" and the "interface" it was
                seen on.

        Returns:
            the records that belong to the selected networks, or all of
            them when the request is not limited to some networks.
        """
        selected_networks = getattr(self, "_active_network_filter", None)
        if selected_networks is None:
            return items
        matching_records = []
        for p2p_record in items:
            interface = str(p2p_record.get("interface") or "")
            if p2p_record.get("interface") == "default":
                # "default" doesn't tell us which interface it was
                interface = ""
            is_on_selected_network = selected_networks.is_seen_on_network(
                self._event_timestamp(p2p_record.get("timestamp")),
                str(p2p_record.get("network_id") or ""),
                interface,
            )
            if is_on_selected_network:
                matching_records.append(p2p_record)
        return matching_records

    @filter_by_selected_network
    def get_p2p_graph(
        self, query: Optional[Dict[str, List[str]]] = None
    ) -> Dict[str, Any]:
        """
        Returns what the graph of the p2p page draws: which peer sent or
        received which report, blame or catch-up message during this run,
        and the ip of each peer. It reads a lot less than p2p(), so the
        graph can be refreshed often.

        Parameters:
            query: the request's query string. Not read here, the
                filter_by_selected_network decorator uses it to know the
                selected networks.

        Returns:
            dict with:
            "enabled": True if the p2p module is running.
            "local_peer_id": the peer id of this slips, "" if not known.
            "peers": list of {"peer_id", "ip"}, ip is "" if not known.
            "activity": the p2p messages of this run, out of the last 1000
            messages that are in redis.
            "reports": the newest 200 reports that peers sent during this
            run, each with "peer_id", "target", "score", "confidence" and
            "timestamp".
            "message_limit" and "report_limit": the 2 limits above.
        """
        analysis = self.redis.hgetall("analysis")
        run_start = self._event_timestamp(analysis.get("analysis_start"))
        run_end = self._event_timestamp(analysis.get("analysis_end"))
        messages = [
            message
            for message in self._read_p2p_report_history()
            if self._is_p2p_message_of_run(message, run_start, run_end)
        ]
        peers = self._get_p2p_peers_from_redis()
        reports: List[Dict[str, Any]] = []
        trust_db_path = self._get_report_validation_db_path().with_name(
            "trustdb.db"
        )
        if trust_db_path.exists():
            try:
                with sqlite3.connect(
                    f"file:{trust_db_path}?mode=ro", uri=True, timeout=1
                ) as trust_db:
                    trust_db.row_factory = sqlite3.Row
                    self._add_p2p_reports_of_run(
                        trust_db, run_start, run_end, reports
                    )
                    self._add_saved_ips_of_p2p_peers(
                        trust_db, messages, reports, peers
                    )
            except sqlite3.Error:
                # show what we managed to read
                pass
        messages = self._filter_p2p_records_by_selected_networks(messages)
        reports = self._filter_p2p_records_by_selected_networks(reports)
        multiaddress = str(self.redis.get("multiAddress") or "")
        local_peer_id = ""
        peer_id_in_multiaddress = re.search(r"/p2p/([^/\s]+)", multiaddress)
        if peer_id_in_multiaddress:
            local_peer_id = peer_id_in_multiaddress[1]
        return {
            "enabled": bool(self.redis.hget("PIDs", Modules.P2P_TRUST)),
            "local_peer_id": local_peer_id,
            "peers": list(peers.values()),
            "activity": messages,
            "reports": reports,
            "message_limit": 1000,
            "report_limit": 200,
        }

    def _read_p2p_report_history(self) -> List[Dict[str, Any]]:
        """
        Reads the reports, blames and catch-up messages of the p2p history.
        The connection heartbeats can fill all the 1000 entries of
        "p2p_message_history", so reports are also kept in their own
        "p2p_report_history" list, and both lists are read here.

        Returns:
            at most 1000 distinct reports, newest first.
        """
        report_jsons = self.redis.lrange("p2p_report_history", 0, 999)
        message_jsons = self.redis.lrange("p2p_message_history", 0, 999)
        reports = []
        for report_json in dict.fromkeys([*report_jsons, *message_jsons]):
            report = self._loads(report_json, {})
            if isinstance(report, dict) and report.get("message_type") in {
                "report",
                "blame",
                "catchup",
            }:
                reports.append(report)
        reports.sort(
            key=lambda report: self._event_timestamp(report.get("timestamp")),
            reverse=True,
        )
        return reports[:1000]

    def _is_p2p_message_of_run(
        self, message: Any, run_start: float, run_end: float
    ) -> bool:
        """
        Returns True if the given p2p message is a report, blame or
        catch-up message that was sent or received while this run was
        running.

        Parameters:
            message: a decoded entry of "p2p_message_history" in redis.
            run_start: unix timestamp of when this run started, 0 if not
                known.
            run_end: unix timestamp of when this run ended, 0 if slips is
                still running.
        """
        if not isinstance(message, dict):
            return False
        if message.get("message_type") not in {"report", "blame", "catchup"}:
            return False
        if message.get("direction") not in {"sent", "received"}:
            return False
        message_time = self._event_timestamp(message.get("timestamp"))
        is_after_run_start = not run_start or message_time >= run_start
        is_before_run_end = not run_end or message_time <= run_end
        return is_after_run_start and is_before_run_end

    def _get_p2p_peers_from_redis(self) -> Dict[str, Dict[str, str]]:
        """
        Reads the peers that slips knows from "peer_info" in redis.

        Returns:
            dict of peer id -> {"peer_id", "ip"}. The ip is "" when redis
            has no ip for the peer, or has one that a remote peer can't
            have (see _is_usable_peer_ip()).
        """
        peers = {}
        peer_info_in_redis = self.redis.hgetall("peer_info")
        for peer_id, peer_info_json in peer_info_in_redis.items():
            peer_info = self._loads(peer_info_json, {})
            if not isinstance(peer_info, dict):
                continue
            peer_ip = peer_info.get("ip") or peer_info.get("ipaddress")
            if not self._is_usable_peer_ip(peer_ip):
                peer_ip = ""
            peers[str(peer_id)] = {
                "peer_id": str(peer_id),
                "ip": str(peer_ip),
            }
        return peers

    def _add_p2p_reports_of_run(
        self,
        trust_db: sqlite3.Connection,
        run_start: float,
        run_end: float,
        reports: List[Dict[str, Any]],
    ) -> None:
        """
        Reads the newest 200 reports that peers sent us during this run
        and adds them to the given list.

        Parameters:
            trust_db: read-only connection to the p2p trust database, with
                sqlite3.Row as its row_factory.
            run_start: unix timestamp of when this run started, 0 if not
                known.
            run_end: unix timestamp of when this run ended, 0 if slips is
                still running.
            reports: the list to add the reports to. Each added report is
                a dict with "peer_id" (who sent the report), "target" (what
                the report is about, e.g. an ip), "score", "confidence" and
                "timestamp".
        """
        report_rows = trust_db.execute(
            "SELECT reporter_peerid, reported_key, score, confidence, "
            "update_time "
            "FROM reports WHERE update_time BETWEEN ? AND ? "
            "ORDER BY update_time DESC LIMIT 200",
            (run_start or 0, run_end or time.time()),
        )
        for report_row in report_rows:
            reports.append(
                {
                    "peer_id": str(report_row["reporter_peerid"]),
                    "target": str(report_row["reported_key"]),
                    "score": float(report_row["score"]),
                    "confidence": float(report_row["confidence"]),
                    "timestamp": self._event_timestamp(
                        report_row["update_time"]
                    ),
                }
            )

    def _add_saved_ips_of_p2p_peers(
        self,
        trust_db: sqlite3.Connection,
        messages: List[Dict[str, Any]],
        reports: List[Dict[str, Any]],
        peers: Dict[str, Dict[str, str]],
    ) -> None:
        """
        Looks up, in the p2p trust database, the last known ip of the
        peers of the graph that redis has no ip for, and adds them to
        peers. At most 128 peers are looked up.

        Parameters:
            trust_db: read-only connection to the p2p trust database.
            messages: the p2p messages of this run.
            reports: the reports of this run.
            peers: peer id -> {"peer_id", "ip"} as read from redis. The
                peers we find an ip for are added to it or updated.
        """
        peer_ids_in_graph = (
            set(peers)
            | {str(message.get("peer") or "") for message in messages}
            | {report["peer_id"] for report in reports}
        )
        # "*" is used as the peer of messages sent to all the peers
        for peer_id in sorted(peer_ids_in_graph - {"", "*"})[:128]:
            if peers.get(peer_id, {}).get("ip"):
                continue
            ip_row = trust_db.execute(
                "SELECT ipaddress FROM peer_ips WHERE peerid=? "
                "ORDER BY update_time DESC LIMIT 1",
                (peer_id,),
            ).fetchone()
            if ip_row and self._is_usable_peer_ip(ip_row[0]):
                peers[peer_id] = {
                    "peer_id": peer_id,
                    "ip": str(ip_row[0]),
                }

    def resume_p2p_catchup(self, peer: str) -> dict[str, Any]:
        """
        Makes the p2p module continue the catch-up with one peer, meaning
        it asks that peer again for the incidents we missed while we were
        offline. Called when the user resumes a transfer that stopped
        before it finished. It only marks the transfer as "pending" in the
        catch-up database, the p2p module does the rest.

        Parameters:
            peer: id of the peer whose transfer should continue.

        Returns:
            {"status": "receiving"} if the transfer is already going on, in
            this case nothing is changed. {"status": "pending"} if it was
            marked to be continued.

        Raises ValueError if the p2p module is not running, or if there is
        no transfer with this peer on the network slips is on now.
        """
        if not self.redis.hget("PIDs", Modules.P2P_TRUST):
            raise ValueError("P2P is not running")
        catchup_db_path = self._get_report_validation_db_path().with_name(
            "catchup.sqlite"
        )
        network_id = self._get_current_catchup_network_id()
        if not isinstance(peer, str) or not catchup_db_path.exists():
            raise ValueError("Unknown peer transfer")
        with sqlite3.connect(catchup_db_path, timeout=0.2) as connection:
            transfer_row = connection.execute(
                "SELECT data FROM transfers WHERE network=? AND peer=?",
                (network_id, peer),
            ).fetchone()
            if transfer_row is None:
                raise ValueError(
                    "No catch-up transfer for this peer on this network"
                )
            transfer = json.loads(transfer_row[0])
            if transfer.get("state") == "receiving":
                return {"status": "receiving"}
            transfer.update(state="pending", waiting=False)
            connection.execute(
                "UPDATE transfers SET data=?,updated=? "
                "WHERE network=? AND peer=?",
                (json.dumps(transfer), time.time(), network_id, peer),
            )
        return {"status": "pending"}

    def _get_current_catchup_network_id(self) -> str:
        """
        Returns the id that catch-up uses for the network slips is
        monitoring now, "gateway:<mac of the router>|<subnet>".

        Returns:
            the network id, or "" if the interface is not connected or its
            gateway or subnet is not known.
        """
        interface = self.redis.hget("analysis", "interface")
        network_state = self._loads(
            self.redis.hget("network_states", interface or ""), {}
        )
        if not isinstance(network_state, dict):
            return ""
        return build_network_id_from_gateway(network_state)

    @staticmethod
    def _count_received_reports_by_peer(
        messages: List[Any], max_reports: int
    ) -> Dict[str, int]:
        """
        Counts how many reports and blames each peer sent us, using the
        saved p2p messages. Only needed for runs that were started by an
        older slips, which did not save this count of each peer in redis.

        Parameters:
            messages: the decoded entries of "p2p_message_history" in
                redis.
            max_reports: stop after counting this many messages. It is the
                total number of reports and blames redis says we received.

        Returns:
            dict of peer id -> number of reports and blames received from
            that peer.
        """
        reports_by_peer: Dict[str, int] = {}
        reports_left_to_count = max_reports
        for message in messages:
            if reports_left_to_count <= 0:
                break
            if not isinstance(message, dict):
                continue
            if message.get("direction") != "received":
                continue
            if message.get("message_type") not in ("report", "blame"):
                continue
            peer_id = str(message.get("peer") or "")
            if peer_id:
                reports_by_peer[peer_id] = reports_by_peer.get(peer_id, 0) + 1
                reports_left_to_count -= 1
        return reports_by_peer

    def _get_ip_of_p2p_peer(
        self,
        peer_id: str,
        peer_info: Dict[str, Any],
        last_ip_in_trust_db: Dict[str, Any],
        last_address_in_trust_db: Dict[str, Any],
        live_connections: List[Dict[str, Any]],
    ) -> str:
        """
        Picks the ip to show for a peer in the p2p page. If slips is
        connected to the peer now, the ip of that connection is used (the
        smallest one if there are several, so the page doesn't show a
        different one on every refresh). Otherwise, out of the ips that
        were saved for the peer, the one that was saved last is used.

        Parameters:
            peer_id: id of the peer.
            peer_info: the entry of the peer in "peer_info" in redis, {} if
                it has none.
            last_ip_in_trust_db: {"ip", "timestamp"} of the peer from the
                peer_ips table of the p2p trust database, {} if none.
            last_address_in_trust_db: {"ip", "timestamp"} of the peer from
                the peer_addresses table, {} if none.
            live_connections: what _live_p2p_connections() returned.

        Returns:
            the ip, or "" if we know no usable ip for the peer.
        """
        saved_ips = []
        for saved_ip, saved_at in (
            (
                peer_info.get("ip") or peer_info.get("ipaddress"),
                self._event_timestamp(peer_info.get("timestamp")),
            ),
            (
                last_ip_in_trust_db.get("ip"),
                float(last_ip_in_trust_db.get("timestamp") or 0),
            ),
            (
                last_address_in_trust_db.get("ip"),
                float(last_address_in_trust_db.get("timestamp") or 0),
            ),
        ):
            if self._is_usable_peer_ip(saved_ip):
                saved_ips.append((saved_at, str(saved_ip)))
        ips_of_live_connections = [
            str(connection["remote_ip"])
            for connection in live_connections
            if str(connection.get("peer_id")) == peer_id
            and self._is_usable_peer_ip(connection.get("remote_ip"))
        ]
        if ips_of_live_connections:
            return min(ips_of_live_connections)
        if saved_ips:
            return max(saved_ips)[1]
        return ""

    @filter_by_selected_network
    def p2p(
        self, query: Optional[Dict[str, List[str]]] = None
    ) -> Dict[str, Any]:
        """Return live P2P connectivity, report activity, and trust history."""
        query = query or {"range": ["all"]}
        live_connections = self._live_p2p_connections()
        connected = {
            str(connection.get("peer_id"))
            for connection in live_connections
            if connection.get("peer_id")
        }
        peer_info = {
            peer_id: self._loads(raw, {})
            for peer_id, raw in self.redis.hgetall("peer_info").items()
        }
        connected.update(self._get_connected_peers_of_old_pigeon(peer_info))
        peer_seen = dict(
            self.redis.zrange("peers_strust", 0, -1, withscores=True)
        )
        current_tw = self.redis.get("current_timewindow") or "1"
        counts = {
            key: int(value)
            for key, value in self.redis.hgetall(
                f"p2p_message_counts_{current_tw}"
            ).items()
        }
        peer_message_counts = {
            str(peer_id): int(value)
            for peer_id, value in self.redis.hgetall(
                f"p2p_reports_by_peer_{current_tw}"
            ).items()
        }
        activity = [
            self._loads(raw, {})
            for raw in self.redis.lrange("p2p_message_history", 0, 999)
        ]
        analysis = self.redis.hgetall("analysis")
        run_start = self._event_timestamp(analysis.get("analysis_start"))
        recent_activity_cutoff = max(
            time.time() - P2P_RECENT_ACTIVITY_SECONDS,
            run_start or 0,
        )
        # peers that pigeon marks as connected also count as connected when
        # they were active recently and during this run
        for peer_id, info in peer_info.items():
            last_activity = self._event_timestamp(info.get("last_activity"))
            if info.get("connected") is not True or not last_activity:
                continue
            if last_activity >= recent_activity_cutoff:
                connected.add(peer_id)
        validation_path = self._get_report_validation_db_path()
        trust_path = validation_path.with_name("trustdb.db")
        trust_range = "all"
        trust_history: List[Dict[str, Any]] = []
        latest_reliability: Dict[str, Dict[str, Any]] = {}
        reports: List[Dict[str, Any]] = []
        reports_received = 0
        report_counts: Counter[str] = Counter()
        peer_ips: Dict[str, Dict[str, Any]] = {}
        peer_addresses: Dict[str, Dict[str, Any]] = {}
        peer_first_seen: Dict[str, float] = {}
        if trust_path.exists():
            try:
                with sqlite3.connect(
                    f"file:{trust_path}?mode=ro", uri=True, timeout=5
                ) as connection:
                    connection.row_factory = sqlite3.Row
                    trust_history, latest_reliability, trust_range = (
                        self._get_p2p_metric_history(
                            connection, "go_reliability", "reliability", query
                        )
                    )
                    for peer in self._get_peers_in_p2p_table(
                        connection, "peer_ips"
                    ):
                        first_seen_row = connection.execute(
                            "SELECT update_time FROM peer_ips WHERE peerid=? "
                            "ORDER BY update_time LIMIT 1",
                            (peer,),
                        ).fetchone()
                        if first_seen_row is not None:
                            peer_first_seen[peer] = self._event_timestamp(
                                first_seen_row[0]
                            )
                        # the newest ip of the peer that is usable, out of
                        # its last 16
                        for row in connection.execute(
                            "SELECT ipaddress, update_time FROM peer_ips "
                            "WHERE peerid=? "
                            "ORDER BY update_time DESC LIMIT 16",
                            (peer,),
                        ):
                            if self._is_usable_peer_ip(row[0]):
                                peer_ips[peer] = {
                                    "ip": str(row[0]),
                                    "timestamp": self._event_timestamp(row[1]),
                                }
                                break
                    # not every trust database has this table
                    has_peer_addresses_table = connection.execute(
                        "SELECT 1 FROM sqlite_master WHERE type = 'table' "
                        "AND name = 'peer_addresses'"
                    ).fetchone()
                    if has_peer_addresses_table:
                        for row in connection.execute(
                            "SELECT peerid, ipaddress, update_time "
                            "FROM peer_addresses ORDER BY update_time DESC "
                            "LIMIT 1000"
                        ):
                            if not self._is_usable_peer_ip(row["ipaddress"]):
                                continue
                            peer_addresses.setdefault(
                                str(row["peerid"]),
                                {
                                    "ip": str(row["ipaddress"]),
                                    "timestamp": self._event_timestamp(
                                        row["update_time"]
                                    ),
                                },
                            )
                    for row in connection.execute(
                        "SELECT reporter_peerid, reported_key, score, confidence, "
                        "update_time FROM reports ORDER BY update_time DESC LIMIT 500"
                    ):
                        timestamp = self._event_timestamp(row["update_time"])
                        reports.append(
                            {
                                "peer_id": str(row["reporter_peerid"]),
                                "target": str(row["reported_key"]),
                                "score": float(row["score"]),
                                "confidence": float(row["confidence"]),
                                "timestamp": timestamp,
                                "this_run": not run_start
                                or timestamp >= run_start,
                            }
                        )
                    # count only the reports of this run when we know when
                    # it started
                    this_run_filter_sql = ""
                    this_run_filter_values: tuple = ()
                    if run_start:
                        this_run_filter_sql = "WHERE update_time >= ?"
                        this_run_filter_values = (run_start,)
                    for row in connection.execute(
                        "SELECT reporter_peerid, COUNT(*) AS total "
                        f"FROM reports {this_run_filter_sql} "
                        "GROUP BY reporter_peerid",
                        this_run_filter_values,
                    ):
                        reports_of_peer = int(row["total"])
                        report_counts[str(row["reporter_peerid"])] = (
                            reports_of_peer
                        )
                        reports_received += reports_of_peer
            except sqlite3.Error:
                pass
        if counts:
            # the counters of the current timewindow in redis are preferred
            # over what we counted in the trust database
            reports_received = counts.get("received:report", 0) + counts.get(
                "received:blame", 0
            )
            if not peer_message_counts and reports_received:
                # runs started by an older slips have the total count in
                # redis but not the count of each peer, so we count them
                # from the saved messages
                peer_message_counts = self._count_received_reports_by_peer(
                    activity, reports_received
                )
            report_counts = Counter(peer_message_counts)
        peer_ids = (
            set(peer_info)
            | set(peer_ips)
            | set(peer_addresses)
            | set(latest_reliability)
            | set(report_counts)
            | connected
        )
        peer_ip_values: Dict[str, str] = {}
        for peer_id in peer_ids:
            peer_ip_values[peer_id] = self._get_ip_of_p2p_peer(
                peer_id,
                peer_info.get(peer_id, {}),
                peer_ips.get(peer_id, {}),
                peer_addresses.get(peer_id, {}),
                live_connections,
            )
        reputations: Dict[str, tuple[float, float]] = {}
        peer_ip_set = {ip for ip in peer_ip_values.values() if ip}
        if peer_ip_set and trust_path.exists():
            try:
                with sqlite3.connect(
                    f"file:{trust_path}?mode=ro", uri=True, timeout=5
                ) as connection:
                    placeholders = ",".join("?" for _ in peer_ip_set)
                    reputations = {
                        str(row[0]): (float(row[1]), float(row[2]))
                        for row in connection.execute(
                            "SELECT ipaddress, score, confidence "
                            "FROM slips_reputation WHERE source = 'local' "
                            "AND ipaddress IN "
                            f"({placeholders})",
                            tuple(peer_ip_set),
                        )
                    }
            except sqlite3.Error:
                pass
        validator = None
        if validation_path.exists():
            try:
                validator = ReportValidator(
                    validation_path, self._get_report_agreement_settings()
                )
            except (sqlite3.Error, OSError):
                pass
        monitored_interfaces = str(analysis.get("interface") or "")
        current_interface = monitored_interfaces.split(",", 1)[0]
        current_state = {}
        if current_interface:
            current_state = self._loads(
                self.redis.hget("network_states", current_interface), {}
            )
        # what our detectors say about a host is saved under
        # "<network id>|<ip>", so we need the id of the network slips is on
        current_network_id = ""
        if isinstance(current_state, dict) and current_state:
            current_network_id = HostProfileStore.build_network_id(
                current_state, self._get_network_run_name()
            )
        peers = []
        for peer_id in peer_ids:
            info = peer_info.get(peer_id, {})
            pairing = peer_ips.get(peer_id, {})
            ip = peer_ip_values[peer_id]
            reliability = latest_reliability.get(peer_id, {})
            reliability_value = reliability.get("reliability")
            if reliability_value is None:
                try:
                    reliability_value = float(info["reliability"])
                except (KeyError, TypeError, ValueError):
                    reliability_value = None
            trust_value = None
            trust_details = None
            agreement = {"adjustment": 0.0, "targets": 0}
            if validator is not None:
                try:
                    agreement = (
                        validator.get_agreement_trust_adjustment_of_peer(
                            peer_id
                        )
                    )
                except sqlite3.Error:
                    pass
            if reliability_value is not None and ip:
                # a score with 0 confidence is not used, it means slips has
                # no opinion about the ip of the peer
                score, confidence = reputations.get(ip, (0.5, 0.0))
                if validator is not None and current_network_id:
                    try:
                        reviewed_score, reviewed_confidence, _ = (
                            validator.get_local_opinion_of_target(
                                f"{current_network_id}|{ip}",
                                max_age=None,
                                decay_half_life=(
                                    LOCAL_REPUTATION_HALF_LIFE_SECONDS
                                ),
                            )
                        )
                        score, confidence = 0.5, 0.0
                        if reviewed_score is not None:
                            score = reviewed_score
                            confidence = reviewed_confidence
                    except sqlite3.Error:
                        pass
                trust_details = compute_peer_trust_details(
                    reliability_value,
                    score,
                    confidence,
                    agreement_credit=agreement["adjustment"],
                )
                trust_value = trust_details["trust"]
            accuracy = []
            if validator is not None:
                try:
                    accuracy = validator.get_detector_adjustments_of_peer(
                        peer_id
                    )
                except sqlite3.Error:
                    pass
            peers.append(
                {
                    "peer_id": peer_id,
                    "ip": ip,
                    "connected": peer_id in connected,
                    "trust": trust_value,
                    "trust_details": trust_details,
                    "agreed_reports": agreement["targets"],
                    "report_accuracy": accuracy,
                    "confirmed_reports": sum(
                        item["confirmed"] for item in accuracy
                    ),
                    "false_reports": sum(
                        item["false_positive"] for item in accuracy
                    ),
                    "reliability": reliability_value,
                    "first_seen": peer_first_seen.get(peer_id)
                    or self._event_timestamp(info.get("timestamp"))
                    or float(reliability.get("timestamp") or 0),
                    "last_seen": max(
                        float(peer_seen.get(peer_id, 0)),
                        self._event_timestamp(info.get("timestamp")),
                        self._event_timestamp(info.get("last_activity")),
                        float(pairing.get("timestamp") or 0),
                        float(reliability.get("timestamp") or 0),
                    ),
                    "reports_received": report_counts[peer_id],
                    "connections": [
                        connection
                        for connection in live_connections
                        if str(connection.get("peer_id")) == peer_id
                    ],
                }
            )
        peers.sort(
            key=lambda item: (
                not item["connected"],
                -item["last_seen"],
                item["peer_id"],
            )
        )
        worker_pid = self.redis.hget("PIDs", Modules.P2P_TRUST)
        worker_running = False
        if worker_pid:
            try:
                worker = psutil.Process(int(worker_pid))
                worker_running = worker.status() not in {
                    psutil.STATUS_ZOMBIE,
                    psutil.STATUS_DEAD,
                } and worker.ppid() == int(self.redis.hget("PIDs", "main"))
            except (TypeError, ValueError, psutil.Error):
                pass

        listener = ""
        local_peer_id = ""
        if worker_running:
            multiaddress = str(self.redis.get("multiAddress") or "").strip()
            matches = re.findall(
                r"(/(?:ip4|ip6)/[^\s]+/p2p/([^\s/]+))", multiaddress
            )
            if matches:
                listener, local_peer_id = matches[-1]
            else:
                p2p_log = self.output_dir / Modules.P2P_TRUST.value / "p2p.log"
                try:
                    with p2p_log.open("rb") as log:
                        log.seek(max(0, p2p_log.stat().st_size - 65536))
                        log_tail = log.read(65536).decode("utf-8", "replace")
                    matches = re.findall(
                        r"(/(?:ip4|ip6)/[^\s]+/p2p/([^\s/]+))", log_tail
                    )
                    if matches:
                        listener, local_peer_id = matches[-1]
                except OSError:
                    pass
        current_reports = self._filter_p2p_records_by_selected_networks(
            [report for report in reports if report["this_run"]]
        )
        activity = self._filter_p2p_records_by_selected_networks(
            [message for message in activity if isinstance(message, dict)]
        )
        trust_history = self._filter_p2p_records_by_selected_networks(
            trust_history
        )
        try:
            catchup = CatchupIncidentsKeeper.read_incidents_for_web(
                validation_path.with_name("catchup.sqlite"),
                self._get_current_catchup_network_id(),
            )
        except (sqlite3.Error, OSError, ValueError):
            catchup = {"transfers": [], "incidents": [], "total": 0}
        catchup["network"] = self._get_current_catchup_network_id()
        # the last 100 catch-up messages of this run on this network
        catchup["activity"] = [
            message
            for message in activity
            if isinstance(message, dict)
            and message.get("message_type")
            in {"catchup_request", "catchup_page"}
            and message.get("network") == catchup["network"]
            and (
                not run_start
                or self._event_timestamp(message.get("timestamp")) >= run_start
            )
        ][:100]
        catchup["connected_peers"] = len(connected)
        return {
            "enabled": bool(worker_pid),
            "worker_running": worker_running,
            "listener": listener,
            "local_peer_id": local_peer_id,
            "peers": peers,
            "trust_history": trust_history,
            "calculated_trust_history": self._filter_p2p_records_by_selected_networks(
                self._get_p2p_calculated_trust_history(trust_path, query)
            ),
            "trust_range": trust_range,
            "reports": current_reports[:200],
            "catch_up": catchup,
            "report_activity": self._filter_p2p_records_by_selected_networks(
                [
                    report
                    for report in self._read_p2p_report_history()
                    if not run_start
                    or self._event_timestamp(report.get("timestamp"))
                    >= run_start
                ]
            ),
            "counter_scope": "current_timewindow",
            "activity": [
                message
                for message in activity
                if isinstance(message, dict)
                and (
                    not run_start
                    or self._event_timestamp(message.get("timestamp"))
                    >= run_start
                )
            ],
            "counts": {
                "connected": len(connected),
                "known": len(peers),
                "reports_sent": counts.get("sent:report", 0)
                + counts.get("sent:blame", 0),
                "reports_received": reports_received,
                "requests_sent": counts.get("sent:request", 0),
                "requests_received": counts.get("received:request", 0),
            },
        }


class SlipsHTTPServer(ThreadingHTTPServer):
    """Concurrent HTTP server carrying the fixed run data reader."""

    daemon_threads = True
    request_queue_size = 128

    def __init__(
        self,
        server_address: tuple[str, int],
        handler: type[BaseHTTPRequestHandler],
        reader: RunDataReader,
    ) -> None:
        """Attach the run reader to the HTTP server."""
        super().__init__(server_address, handler)
        self.reader = reader

    def get_request(self) -> tuple[socket.socket, Any]:
        """
        Accept a client without letting an idle connection occupy a worker
        forever.

        Returns:
            Connected client socket and its address.
        """
        connection, address = super().get_request()
        connection.settimeout(CLIENT_REQUEST_TIMEOUT_SECONDS)
        return connection, address


class RequestHandler(BaseHTTPRequestHandler):
    """Serve run data and bounded, local network-name edits."""

    server: SlipsHTTPServer

    def log_message(self, format_string: str, *args: object) -> None:
        """Write access records to the module server log."""
        # also log how many seconds the request took, when we know when it
        # started
        request_started_at = getattr(self, "_request_started_at", None)
        request_duration = ""
        if request_started_at is not None:
            seconds_taken = time.monotonic() - request_started_at
            request_duration = f" · {seconds_taken:.3f}s"
        print(
            f"{self.address_string()} [{self.log_date_time_string()}] "
            f"{format_string % args}{request_duration}",
            flush=True,
        )

    def _send_json(
        self, payload: Any, status: HTTPStatus = HTTPStatus.OK
    ) -> None:
        """Send a JSON response with local-interface security headers."""
        self.send_response(status)
        body = json.dumps(payload, default=str).encode("utf-8")
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        request_started_at = getattr(self, "_request_started_at", None)
        if request_started_at is not None:
            # shows in the browser's developer tools how long the server
            # took to answer
            milliseconds_taken = (time.monotonic() - request_started_at) * 1000
            self.send_header(
                "Server-Timing", f"app;dur={milliseconds_taken:.1f}"
            )
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self'; script-src 'self'",
        )
        try:
            self.end_headers()
            self.wfile.write(body)
        except ConnectionError:
            # Browsers may cancel an in-flight request when refreshing data.
            return

    def _send_reviewed_flow_export(self) -> None:
        """
        Sends the flows of this run with the labels the analyst gave them,
        as a tab separated file (reviewed_flows.tsv) that the browser
        downloads. The flows are sent 100 at a time, so they are never all
        in memory at once.
        """
        columns = (
            "uid",
            "flow",
            "label",
            "profileid",
            "twid",
            "aid",
            "event_time",
            "retention_class",
            "human_review",
        )
        self.send_response(HTTPStatus.OK)
        self.send_header(
            "Content-Type", "text/tab-separated-values; charset=utf-8"
        )
        self.send_header(
            "Content-Disposition", 'attachment; filename="reviewed_flows.tsv"'
        )
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        # we don't know the size of the file before sending it, so the
        # browser knows it is complete when we close the connection
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        unsent_lines = io.StringIO()
        tsv_writer = csv.writer(unsent_lines, delimiter="\t")
        tsv_writer.writerow(columns)
        try:
            for flow_number, flow in enumerate(
                self.server.reader.iterate_flows_with_review_labels(), 1
            ):
                tsv_writer.writerow(
                    [flow.get(column, "") for column in columns]
                )
                if flow_number % 100 == 0:
                    self.wfile.write(unsent_lines.getvalue().encode("utf-8"))
                    unsent_lines.seek(0)
                    unsent_lines.truncate(0)
            if unsent_lines.tell():
                self.wfile.write(unsent_lines.getvalue().encode("utf-8"))
        except ConnectionError:
            # the browser cancelled the download
            return

    def _send_html(
        self, body_str: str, status: HTTPStatus = HTTPStatus.OK, headers=None
    ) -> None:
        """Send a small HTML response (login form, redirects)."""
        body = body_str.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _session_ok(self) -> bool:
        """Checks the request's session cookie against the shared password."""
        header = self.headers.get("Cookie")
        if not header:
            return False
        jar = cookies.SimpleCookie()
        try:
            jar.load(header)
        except cookies.CookieError:
            return False
        return is_session_cookie_valid(
            {name: morsel.value for name, morsel in jar.items()}
        )

    def _send_asset(self, filename: str | Path, content_type: str) -> None:
        """Send one allow-listed interface asset.

        Parameters:
            filename: Sibling filename or explicit repository asset path.
            content_type: HTTP media type returned for the asset.
        """
        path = (
            filename
            if isinstance(filename, Path)
            else Path(__file__).with_name(filename)
        )
        try:
            body = path.read_bytes()
        except OSError:
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self'; script-src 'self'",
        )
        self.end_headers()
        self.wfile.write(body)

    def _api_response(self, path: str, query: Dict[str, List[str]]) -> Any:
        """Route one bounded API request and attach indexing metadata."""
        reader = self.server.reader
        reader.validate_run_identity()
        archive_name = query.get("archive", [""])[0]
        if archive_name:
            # the browser wants the evidence and alerts of a detections
            # archive instead of the ones of the live database
            paths_that_can_read_archives = (
                "/api/evidence",
                "/api/alerts",
                "/api/hosts",
                "/api/flows",
            )
            if not path.startswith(paths_that_can_read_archives):
                raise KeyError("This endpoint does not support archives")
            # these pages also show the flows related to what is archived
            needs_related_flows = path.startswith(
                ("/api/alerts", "/api/flows/")
            ) or path.endswith("/flows")
            reader = reader.get_reader_for_archive(
                archive_name, context=needs_related_flows
            )
            if path.startswith("/api/evidence/") and path.endswith("/flows"):
                reader.archive_evidence_id = unquote(
                    path[len("/api/evidence/") : -len("/flows")]
                )
        if path == "/api/identity":
            payload = reader.identity(query)
        elif path == "/api/archives":
            payload = reader.list_archives()
        elif path == "/api/live-counts":
            payload = reader.count_live_alerts_and_hosts(query)
        elif path == "/api/overview":
            payload = reader.overview(query)
        elif path == "/api/overview/evidence-counts":
            payload = reader.overview_evidence_counts(query)
        elif path == "/api/metadata":
            payload = reader.metadata()
        elif path == "/api/immune/regex-generator":
            payload = reader.regex_generator_status()
        elif path == "/api/immune/t-cell":
            payload = reader.t_cell_status()
        elif path == "/api/explanations/status":
            payload = reader.explanation_status()
        elif path.startswith("/api/explanations/"):
            digest = path[len("/api/explanations/") :]
            payload = reader.explanation_result(digest)
        elif path.startswith("/api/alert-summary/"):
            alert_id = unquote(path[len("/api/alert-summary/") :])
            payload = reader.alert_explanation(alert_id)
        elif path == "/api/threat-intelligence":
            payload = reader.get_threat_intelligence_status()
        elif path == "/api/logs":
            payload = reader.logs(query)
        elif path == "/api/metrics":
            payload = reader.metrics(query)
        elif path == "/api/alerts":
            payload = reader.alerts(query)
        elif path == "/api/evidence":
            payload = reader.evidence(query)
        elif path.startswith("/api/flows/"):
            uid = unquote(path[len("/api/flows/") :])
            payload = reader.get_flow_details(uid, query)
        elif path == "/api/hosts":
            payload = reader.hosts(query)
        elif path == "/api/host-names":
            payload = reader.get_host_names(query)
        elif path == "/api/firewall":
            payload = reader.firewall(query)
        elif path == "/api/arp-poisoning":
            payload = reader.arp_poisoning(query)
        elif path == "/api/p2p":
            payload = reader.p2p(query)
        elif path == "/api/p2p-graph":
            payload = reader.get_p2p_graph(query)
        elif path == "/api/configuration":
            payload = reader.configuration()
        elif path == "/api/whitelists":
            payload = reader.whitelists()
        elif path.startswith("/api/evidence/") and path.endswith("/flows"):
            evidence_id = unquote(path[len("/api/evidence/") : -len("/flows")])
            if query:
                payload = reader.flows_for_evidence(evidence_id, query)
            else:
                payload = reader.flows_for_evidence(evidence_id)
        elif path.startswith("/api/hosts/") and path.endswith(
            "/score-history"
        ):
            ip = unquote(path[len("/api/hosts/") : -len("/score-history")])
            payload = reader.score_history(ip, query)
        elif path.startswith("/api/hosts/") and path.endswith(
            "/traffic-summary"
        ):
            ip = unquote(path[len("/api/hosts/") : -len("/traffic-summary")])
            payload = reader.traffic_summary(ip, query)
        elif path.startswith("/api/hosts/") and path.endswith("/evidence"):
            ip = unquote(path[len("/api/hosts/") : -len("/evidence")])
            payload = reader.evidence_for_host(ip, query)
        elif path.startswith("/api/hosts/") and path.endswith("/flows"):
            ip = unquote(path[len("/api/hosts/") : -len("/flows")])
            payload = reader.flows_for_host(ip, query)
        elif path.startswith("/api/hosts/"):
            ip = unquote(path[len("/api/hosts/") :])
            payload = reader.host(ip, query)
        else:
            raise KeyError(path)
        if isinstance(payload, dict):
            payload.update(reader.response_metadata())
        return payload

    UNAUTHENTICATED_PATHS = {
        "/login",
        "/style.css",
        "/slips-logo.png",
    }

    def _require_password(self) -> bool:
        return ConfigParser().web_interface_require_password()

    def do_GET(self) -> None:
        """Serve an allow-listed static asset or API response."""
        self._request_started_at = time.monotonic()
        parsed = urlparse(self.path)

        if parsed.path == "/login":
            self._send_html(login_page_html(None))
            return

        if (
            self._require_password()
            and parsed.path not in self.UNAUTHENTICATED_PATHS
            and not self._session_ok()
        ):
            if parsed.path.startswith("/api/"):
                self._send_json(
                    {"error": "login required"}, HTTPStatus.UNAUTHORIZED
                )
            else:
                self._send_html(
                    "", HTTPStatus.FOUND, headers={"Location": "/login"}
                )
            return

        assets = {
            "/": ("index.html", "text/html; charset=utf-8"),
            "/app.js": ("app.js", "text/javascript; charset=utf-8"),
            "/style.css": ("style.css", "text/css; charset=utf-8"),
            "/slips-logo.png": (
                Path(__file__).with_name("slips-logo.png"),
                "image/png",
            ),
        }
        if parsed.path in assets:
            self._send_asset(*assets[parsed.path])
            return
        if not parsed.path.startswith("/api/"):
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        if parsed.path == "/api/flows/export":
            # this one is a file download, not a json response
            try:
                self.server.reader.validate_run_identity()
            except RunMismatchError as error:
                self._send_json(
                    {"error": "Run mismatch", "detail": str(error)},
                    HTTPStatus.CONFLICT,
                )
                return
            self._send_reviewed_flow_export()
            return
        try:
            payload = self._api_response(parsed.path, parse_qs(parsed.query))
            self._send_json(payload)
        except RunMismatchError as error:
            self._send_json(
                {"error": "Run mismatch", "detail": str(error)},
                HTTPStatus.CONFLICT,
            )
        except KeyError:
            self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)
        except ValueError as error:
            self._send_json(
                {"error": "Invalid value", "detail": str(error)},
                HTTPStatus.BAD_REQUEST,
            )
        except (
            redis.RedisError,
            sqlite3.Error,
            OSError,
            psutil.Error,
        ) as error:
            traceback.print_exc()
            self._send_json(
                {
                    "error": "The run data source is unavailable",
                    "detail": str(error),
                },
                HTTPStatus.SERVICE_UNAVAILABLE,
            )
        except Exception as error:
            traceback.print_exc()
            self._send_json(
                {
                    "error": "Unable to build the response",
                    "detail": str(error),
                },
                HTTPStatus.INTERNAL_SERVER_ERROR,
            )

    MAX_LOGIN_BODY_BYTES = 1024

    def do_POST(self) -> None:
        """
        Handles the login form, and the requests of the web interface that
        save something (a host name, a review, a whitelist rule ...).
        """
        parsed = urlparse(self.path)
        if parsed.path != "/login":
            if parse_qs(parsed.query).get("archive"):
                self._send_json(
                    {"error": "Detection archives are read-only"},
                    HTTPStatus.BAD_REQUEST,
                )
                return
            self._handle_save_request(parsed.path)
            return

        ensure_web_password_matches_redis_password()
        client_ip = self.client_address[0]

        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            length = -1
        if length < 0 or length > self.MAX_LOGIN_BODY_BYTES:
            self.send_error(HTTPStatus.BAD_REQUEST)
            return
        body = self.rfile.read(length).decode("utf-8", errors="replace")

        if is_locked_out(client_ip):
            self._send_html(
                login_page_html("Too many attempts, try again shortly."),
                HTTPStatus.TOO_MANY_REQUESTS,
            )
            return

        password = parse_qs(body).get("password", [""])[0]
        if not verify_web_password(password):
            record_failed_login(client_ip)
            self._send_html(
                login_page_html("Incorrect password."),
                HTTPStatus.UNAUTHORIZED,
            )
            return

        record_successful_login(client_ip)
        cookie_header = (
            f"{get_session_cookie_name()}={issue_token()}; HttpOnly; "
            f"SameSite=Strict; Max-Age={SESSION_TTL_SECONDS}; Path=/"
        )
        self._send_html(
            "",
            HTTPStatus.FOUND,
            headers={"Location": "/", "Set-Cookie": cookie_header},
        )

    def _handle_save_request(self, path: str) -> None:
        """
        Handles a POST request that saves something the user did in the
        web interface: the name of a network, the name and note of a host,
        a whitelist rule, the review of an alert or evidence, or resuming
        a p2p catch-up. Answers with what was saved, or with an error, as
        json.

        Parameters:
            path: the path of the request, e.g. "/api/host-annotation".
        """
        request_error = self._find_error_in_save_request(path)
        if request_error is not None:
            error_message, http_status = request_error
            self._send_json({"error": error_message}, http_status)
            return
        try:
            body_size = int(self.headers.get("Content-Length", ""))
        except ValueError:
            body_size = 0
        # what the web interface saves is small, 8192 bytes are plenty
        if body_size < 1 or body_size > 8192:
            self._send_json(
                {"error": "Invalid request size"},
                HTTPStatus.BAD_REQUEST,
            )
            return
        try:
            requested_change = json.loads(self.rfile.read(body_size))
            if not isinstance(requested_change, dict):
                raise ValueError("Expected an object")
            self.server.reader.validate_run_identity()
            saved = self._save_requested_change(path, requested_change)
            self._send_json(saved)
        except ValueError as error:
            self._send_json(
                {"error": "Invalid value", "detail": str(error)},
                HTTPStatus.BAD_REQUEST,
            )
        except RunMismatchError as error:
            self._send_json(
                {"error": "Run mismatch", "detail": str(error)},
                HTTPStatus.CONFLICT,
            )
        except (redis.RedisError, sqlite3.Error, OSError) as error:
            traceback.print_exc()
            self._send_json(
                {
                    "error": "Unable to save the requested change",
                    "detail": str(error),
                },
                HTTPStatus.SERVICE_UNAVAILABLE,
            )

    def _find_error_in_save_request(
        self, path: str
    ) -> Optional[tuple[str, HTTPStatus]]:
        """
        Checks if a POST request is allowed to save something, before its
        body is read. It checks, in this order: the login, the path, that
        whitelists and reviews are not changed from another computer
        without a password, that the request was sent by our own page,
        and that the body is json.

        Parameters:
            path: the path of the request.

        Returns:
            None if the request is fine. Otherwise a tuple of (error
            message, http status) to answer with.
        """
        if self._require_password() and not self._session_ok():
            return "login required", HTTPStatus.UNAUTHORIZED
        paths_that_save = {
            "/api/network-name",
            "/api/host-annotation",
            "/api/whitelists",
            "/api/alert-review",
            "/api/evidence-review",
            "/api/p2p-catchup/resume",
            "/api/explanations",
        }
        if path not in paths_that_save:
            return "Not found", HTTPStatus.NOT_FOUND
        if self._is_remote_change_without_login(path):
            return (
                "Remote whitelist changes require web login",
                HTTPStatus.FORBIDDEN,
            )
        # a page of another website must not be able to save things here
        origin = self.headers.get("Origin", "")
        if origin and urlparse(origin).netloc != self.headers.get("Host", ""):
            return "Invalid origin", HTTPStatus.FORBIDDEN
        if not self._has_json_content_type():
            return (
                "Expected a JSON request",
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
            )
        return None

    def _is_remote_change_without_login(self, path: str) -> bool:
        """
        Returns True if the request wants to change a whitelist or a
        review, comes from another computer, and the web interface has no
        password. With no password anyone in the network could make these
        changes, so they are only accepted from this computer.

        Parameters:
            path: the path of the request.
        """
        paths_that_need_login = {
            "/api/whitelists",
            "/api/alert-review",
            "/api/evidence-review",
            "/api/explanations",
        }
        if path not in paths_that_need_login:
            return False
        if ipaddress.ip_address(self.client_address[0]).is_loopback:
            return False
        return not self._require_password()

    def _has_json_content_type(self) -> bool:
        """
        Returns True if the Content-Type header of the request says that
        its body is json.
        """
        content_type = self.headers.get("Content-Type", "")
        # drop what comes after the ";", like "; charset=utf-8"
        media_type = content_type.split(";", 1)[0].strip().lower()
        return media_type == "application/json"

    def _save_requested_change(
        self, path: str, requested_change: Dict[str, Any]
    ) -> Any:
        """
        Saves what a POST request asked for, by calling the method of the
        reader that the path is for.

        Parameters:
            path: the path of the request. _find_error_in_save_request()
                already checked that it is a known one.
            requested_change: the json object that the browser sent.

        Returns:
            what was saved, as returned by the reader, to send back to the
            browser.

        Raises ValueError if a value sent by the browser is not valid.
        """
        reader = self.server.reader
        if path == "/api/p2p-catchup/resume":
            return reader.resume_p2p_catchup(requested_change.get("peer"))
        if path == "/api/explanations":
            return reader.request_explanation(requested_change)
        if path == "/api/whitelists":
            return self._save_requested_whitelist_rule(requested_change)
        if path == "/api/alert-review":
            return reader.save_review_action("alert", requested_change)
        if path == "/api/evidence-review":
            return reader.save_review_action("evidence", requested_change)
        if path == "/api/host-annotation":
            return self._save_requested_host_annotation(requested_change)
        # only /api/network-name is left
        if "ip" in requested_change:
            # the network was named from the page of a host
            return reader.save_profile_network_name(
                requested_change.get("ip"),
                requested_change.get("network_id"),
                requested_change.get("name"),
            )
        return reader.save_network_name(
            requested_change.get("interface"),
            requested_change.get("network_id"),
            requested_change.get("name"),
        )

    def _save_requested_whitelist_rule(
        self, requested_rule: Dict[str, Any]
    ) -> Any:
        """
        Adds or removes the whitelist rule that the browser sent. The
        evidence type, the rule type and the destination port are only
        given to add_or_remove_whitelist_rule() when the browser sent them, so
        it uses its defaults for the others.

        Parameters:
            requested_rule: the json object that the browser sent.

        Returns:
            what add_or_remove_whitelist_rule() returned.
        """
        arguments = (
            requested_rule.get("action"),
            requested_rule.get("value"),
            requested_rule.get("direction"),
            requested_rule.get("ignore"),
        )
        if requested_rule.get("evidence_type"):
            arguments += (requested_rule["evidence_type"],)
        if requested_rule.get("rule_type", "ip") != "ip":
            if len(arguments) == 4:
                # the rule type is the argument after the evidence type,
                # so the evidence type needs a value too
                arguments += (None,)
            arguments += (requested_rule["rule_type"],)
        options = {}
        if requested_rule.get("dst_port") not in (None, ""):
            options["dst_port"] = requested_rule["dst_port"]
        return self.server.reader.add_or_remove_whitelist_rule(
            *arguments, **options
        )

    def _save_requested_host_annotation(
        self, annotation: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Saves the name and note of a host that the browser sent. The
        review mark and the labels of the host are only changed when the
        browser sent at least one of them.

        Parameters:
            annotation: the json object that the browser sent.

        Returns:
            the saved annotation, as returned by save_host_annotation().
        """
        review_mark = {}
        if "status" in annotation or "labels" in annotation:
            review_mark = {
                "status": annotation.get("status"),
                "labels": annotation.get("labels"),
            }
        return self.server.reader.save_host_annotation(
            annotation.get("ip"),
            annotation.get("network_id"),
            annotation.get("name"),
            annotation.get("note"),
            **review_mark,
        )


def ipv4_address(value: str) -> str:
    """Validate one IPv4 bind address from the server command line.

    Parameters:
        value: Address supplied to ``--bind-address``.

    Returns:
        Normalized IPv4 address.

    Raises:
        argparse.ArgumentTypeError: When the value is not an IPv4 address.
    """
    try:
        address = ipaddress.ip_address(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from error
    if not isinstance(address, ipaddress.IPv4Address):
        raise argparse.ArgumentTypeError("bind address must be IPv4")
    if address.is_unspecified:
        raise argparse.ArgumentTypeError(
            "bind address must identify one exact interface"
        )
    return str(address)


def parse_arguments() -> argparse.Namespace:
    """Parse run-specific server arguments."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--bind-address",
        type=ipv4_address,
        default=LOOPBACK_ADDRESS,
    )
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--redis-port", type=int, required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--permanent-dir", default="permanent")
    # no default: the path depends on whether slips is running non stop,
    # only the web interface module knows it
    parser.add_argument("--host-profiles-path", required=True)
    # the slips.yaml of this run. it is only accepted here, ConfigParser()
    # is the one that reads it from the command line
    parser.add_argument("--config", default="config/slips.yaml")
    return parser.parse_args()


def main() -> None:
    """Start the single-run server on the configured IPv4 address."""
    args = parse_arguments()
    reader = RunDataReader(
        args.redis_port,
        args.output_dir,
        args.host_profiles_path,
        permanent_dir=args.permanent_dir,
    )
    reader.validate_run_identity()
    server = SlipsHTTPServer(
        (args.bind_address, args.port), RequestHandler, reader
    )
    # everything the server prints goes to web_interface/server.log. the
    # log is rotated using the limits of detection_history in the config
    # of this run
    log_rotation_policy = ConfigParser().detection_history_policy(
        reader._run_config()[0].get("detection_history", {})
    )
    server_log = RotatingTextLog(
        Path(args.output_dir) / "web_interface" / "server.log",
        log_rotation_policy,
    )
    sys.stdout = server_log
    sys.stderr = server_log
    display_host = (
        "localhost"
        if args.bind_address == LOOPBACK_ADDRESS
        else args.bind_address
    )
    print(
        f"Serving {args.output_dir} at http://{display_host}:{args.port}/",
        flush=True,
    )
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
