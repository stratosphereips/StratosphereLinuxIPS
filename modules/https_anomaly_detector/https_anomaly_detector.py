# SPDX-FileCopyrightText: 2026 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import json
import math
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional, Set, List, Any

from slips_files.common.abstracts.imodule import IModule
from modules.service_anomaly_detector.utils import (
    get_quantile,
    get_median_and_spread,
)
from slips_files.common.flow_classifier import FlowClassifier
from slips_files.common.log_rotation import RotatingTextLog
from slips_files.common.parsers.config_parser import ConfigParser
from slips_files.common.slips_utils import utils
from slips_files.core.flows.suricata import SuricataTLS
from slips_files.core.flows.zeek import SSL
from slips_files.core.helpers.whitelist.whitelist import Whitelist
from slips_files.core.structures.evidence import (
    Attacker,
    Direction,
    Evidence,
    EvidenceType,
    IoCType,
    Method,
    ProfileID,
    Proto,
    ThreatLevel,
    TimeWindow,
    Victim,
)


def _import_adwin():
    """
    Lazily import river's ADWIN. Importing river pulls in scipy.stats,
    which is expensive (hundreds of ms of import time), so this is
    deferred until a module instance actually needs drift detection
    instead of running for every module at Slips startup.
    """
    try:
        from river.drift import ADWIN

        return ADWIN
    except ImportError:
        return None


@dataclass
class UsualValueTracker:
    """
    Remembers what is usual for one number, like the connections a host does
    per hour or the bytes it exchanges with one server, and says how far a
    new value is from it.

    Why we need it:
        - there's no fixed limit that works for every host and server, so
          every measurement learns its own average, spread and warning limit.
        - the spread never goes to zero, otherwise a tiny change in a very
          stable measurement would look huge.

    How we use it:
        - during training the detector calls update_training(), or update()
          when training_fit_method is ewma.
        - calibrate_empirical_threshold() then picks the warning limit from
          the training values.
        - robust_zscore() scores a new value, and update() learns it. a
          bigger alpha means we follow the new value faster.
        - the detector passes the log of counts and bytes, so one huge value
          doesn't dominate.
        - everything is kept in memory only, it doesn't have a db.
    """

    mean: float = 0.0
    var: float = 0.0
    m2: float = 0.0
    count: int = 0
    min_std_floor: float = 0.1
    residuals: List[float] = field(default_factory=list)
    residual_window_size: int = 64
    floor_update_beta: float = 0.05
    floor_scale: float = 1.0
    floor_min: float = 0.01
    floor_max: float = 1000000.0
    value_window: List[float] = field(default_factory=list)
    value_window_size: int = 256
    empirical_threshold: Optional[float] = None
    training_values: List[float] = field(default_factory=list)

    def _update_floor_from_residual(self, residual: float):
        self.residuals.append(float(abs(residual)))
        if len(self.residuals) > self.residual_window_size:
            self.residuals.pop(0)
        self.update_min_std_floor()

    def update_training(self, value: float):
        value = float(value)
        self._append_value(value)
        self.training_values.append(value)
        if self.count > 0:
            self._update_floor_from_residual(value - self.mean)

        # Welford online moments: fit all benign samples uniformly.
        if self.count == 0:
            self.count = 1
            self.mean = value
            self.m2 = 0.0
            self.var = 0.0
            return

        self.count += 1
        delta = value - self.mean
        self.mean += delta / self.count
        delta2 = value - self.mean
        self.m2 += delta * delta2
        self.var = self.m2 / max(1, self.count - 1)

    def update(self, value: float, alpha: float):
        value = float(value)
        self._append_value(value)
        if self.count > 0:
            self._update_floor_from_residual(value - self.mean)

        if self.count == 0:
            self.mean = value
            self.var = 0.0
            self.m2 = 0.0
            self.count = 1
            return

        delta = value - self.mean
        self.mean += alpha * delta
        self.var = (1 - alpha) * (self.var + alpha * delta * delta)
        self.m2 = self.var * max(0, self.count - 1)
        self.count += 1

    @staticmethod
    def _quantile(values: List[float], q: float) -> float:
        """
        Parameters:
            values: the numbers to look at.
            q: a fraction between 0 and 1.

        Returns:
            the value below which that fraction of the numbers fall.
        """
        return get_quantile(values, q)

    def update_min_std_floor(self) -> None:
        """
        Updates the smallest spread assumed for this measurement, using how
        much it recently differed from its average.
        """
        if len(self.residuals) < 5:
            return
        q10 = self._quantile(self.residuals, 0.10)
        _, sigma_mad = get_median_and_spread(self.residuals, min_spread=0.0)
        candidate = self.floor_scale * max(q10, sigma_mad, self.floor_min)
        candidate = min(self.floor_max, max(self.floor_min, candidate))
        beta = min(1.0, max(0.0, self.floor_update_beta))
        self.min_std_floor = (
            1.0 - beta
        ) * self.min_std_floor + beta * candidate

    def zscore(self, value: float) -> float:
        std = math.sqrt(max(self.var, self.min_std_floor * self.min_std_floor))
        return abs(float(value) - self.mean) / std

    def _append_value(self, value: float):
        self.value_window.append(float(value))
        if len(self.value_window) > self.value_window_size:
            self.value_window.pop(0)

    def robust_zscore(self, value: float) -> float:
        """
        Parameters:
            value: a new measurement.

        Returns:
            how far it is from the typical value, measured in how much the
            values usually vary. uses the average while there are fewer
            than 7 recent values.
        """
        values = self.value_window
        if len(values) < 7:
            return self.zscore(value)
        med, robust_sigma = get_median_and_spread(values, self.min_std_floor)
        return abs(float(value) - med) / robust_sigma

    def calibrate_empirical_threshold(
        self, default_threshold: float, quantile: float = 0.995
    ) -> None:
        """
        Learns the warning limit of this measurement from how much it varied
        during training.

        Parameters:
            default_threshold: used when training saw fewer than 10 values.
            quantile: the share of training values that stay under the limit.
        """
        if len(self.training_values) < 10:
            self.empirical_threshold = float(default_threshold)
            return

        med, robust_sigma = get_median_and_spread(
            self.training_values, self.min_std_floor
        )
        if robust_sigma <= 0:
            self.empirical_threshold = float(default_threshold)
            return

        train_robust_z = [
            abs((x - med) / robust_sigma) for x in self.training_values
        ]
        q = self._quantile(train_robust_z, quantile)
        # Keep empirical thresholds within sane bounds.
        self.empirical_threshold = min(max(float(q), 1.5), 15.0)


@dataclass
class HourlyHTTPSActivity:
    """
    The counters of what one host did over HTTPS in one hour: ssl flows,
    servers, new servers, new JA3s, bytes to known servers, the flow uids and
    how many flows were unusual.

    Why we need it:
        - some changes only show up when we add up a whole hour, like a host
          suddenly talking to many more servers than usual.

    How we use it:
        - open_current_hour() creates one when a host's flow belongs to a new
          hour. hours are based on the time of the traffic, not on our clock,
          so old pcaps work too.
        - process_ssl_event() adds every ssl flow to it.
        - close_current_hour() checks and learns it when the next hour starts
          or when slips stops, then drops it.
        - the uids are attached to the hourly evidence.
    """

    start_ts: int
    ssl_flows: int = 0
    servers: Set[str] = field(default_factory=set)
    new_servers: Set[str] = field(default_factory=set)
    uids: Set[str] = field(default_factory=set)
    ja3_changes: int = 0
    known_servers_total_bytes: float = 0.0
    known_servers_flow_count: int = 0
    flow_anomaly_count: int = 0


@dataclass
class HostHTTPSHabits:
    """
    Everything we learned about the HTTPS behaviour of one host: the servers,
    JA3 and JA3S it was seen with, a UsualValueTracker for every hourly
    measurement and for the bytes of every server, the ADWIN drift detectors,
    and the times of its recent anomalies.

    Why we need it:
        - what's normal for one host is not normal for another, so nothing is
          shared between hosts.

    How we use it:
        - the detector keeps one per profileid in habits_per_host.
        - trained_hours counts the closed hours that had ssl flows. we set no
          evidence until it reaches training_hours.
        - anomaly_history_ts raises the confidence when a host keeps being
          unusual.
        - it only lives in memory, there's no db, so training starts over
          every time slips starts.
    """

    current_hour: Optional[HourlyHTTPSActivity] = None
    known_servers: Set[str] = field(default_factory=set)
    known_ja3: Set[str] = field(default_factory=set)
    server_ja3_seen: Dict[str, Set[str]] = field(default_factory=dict)
    known_ja3s: Set[str] = field(default_factory=set)
    trained_hours: int = 0
    hourly_trackers: Dict[str, UsualValueTracker] = field(default_factory=dict)
    server_bytes_trackers: Dict[str, UsualValueTracker] = field(
        default_factory=dict
    )
    anomaly_history_ts: List[float] = field(default_factory=list)
    last_twid: int = 0
    thresholds_calibrated: bool = False
    hourly_adwins: Dict[str, Any] = field(default_factory=dict)
    flow_adwins: Dict[str, Any] = field(default_factory=dict)


class HTTPSAnomalyDetector(IModule):
    """
    The slips module that learns how every host usually uses HTTPS, and sets
    an Anomalous Flow evidence when it behaves differently: a new server, a
    new JA3S, an unusual amount of bytes to a known server, or an unusual
    hour (too many flows, servers, new servers, new JA3s or bytes).

    Why we need it:
        - HTTPS is encrypted, we can't look inside it. comparing a host with
          its own past still shows that something changed.

    How we use it:
        - slips starts it like any module. its settings are under
          https_anomaly_detector in slips.yaml.
        - it reads the new_ssl channel and takes the bytes of each flow from
          its conn flow in the db.
        - the first training_hours of every host are only learned, after that
          it detects and keeps adapting. ADWIN (from the river library) helps
          it tell when the behaviour of a host really changed.
        - it learns slowly from suspicious traffic, so an attack doesn't
          quickly become the new normal.
        - it doesn't manage an sqlite db. what it learned is kept in memory,
          and what it does is written to
          <output_dir>/https_anomaly_detector/https_anomaly_detector.log
          which log_report_builder.py turns into an html report.
    """

    name = "https_anomaly_detector"
    description = (
        "HTTPS anomaly detector with hourly adaptive baselines and "
        "flow-level checks."
    )
    authors = ["Sebastian Garcia"]

    def init(self):
        self.classifier = FlowClassifier()
        self.whitelist = Whitelist(self.logger, self.db, self.bloom_filters)
        self.read_configuration()
        self.operational_log_path = self.get_module_specific_output_path(
            "https_anomaly_detector.log"
        )
        self.operational_log = RotatingTextLog(
            Path(self.operational_log_path), self.log_rotation_policy
        )
        self.habits_per_host: Dict[str, HostHTTPSHabits] = {}

    def subscribe_to_channels(self):
        self.c1 = self.db.subscribe("new_ssl")
        self.channels = {"new_ssl": self.c1}

    def read_configuration(self):
        conf = ConfigParser()
        self.training_hours = conf.https_anomaly_training_hours()
        self.training_fit_method = conf.https_anomaly_training_fit_method()
        self.training_alpha = conf.https_anomaly_training_alpha()
        self.hourly_zscore_threshold = conf.https_anomaly_hourly_zscore_thr()
        self.flow_zscore_threshold = conf.https_anomaly_flow_zscore_thr()
        self.adaptation_score_threshold = conf.https_anomaly_adapt_score_thr()
        self.baseline_alpha = conf.https_anomaly_baseline_alpha()
        self.drift_alpha = conf.https_anomaly_drift_alpha()
        self.suspicious_alpha = conf.https_anomaly_suspicious_alpha()
        self.min_baseline_points = conf.https_anomaly_min_baseline_points()
        self.max_small_flow_anomalies = (
            conf.https_anomaly_max_small_flow_anomalies()
        )
        self.ja3_min_variants_per_server = (
            conf.https_anomaly_ja3_min_variants_per_server()
        )
        self.requested_use_adwin_drift = conf.https_anomaly_use_adwin_drift()
        self.adwin_delta = conf.https_anomaly_adwin_delta()
        self.adwin_clock = conf.https_anomaly_adwin_clock()
        self.adwin_grace_period = conf.https_anomaly_adwin_grace_period()
        self.adwin_min_window_length = (
            conf.https_anomaly_adwin_min_window_length()
        )
        self.empirical_threshold_quantile = (
            conf.https_anomaly_empirical_threshold_quantile()
        )
        self.log_verbosity = conf.https_anomaly_log_verbosity()
        self.log_rotation_policy = conf.detection_history_policy()
        # Operational logs always use emojis and colors.
        self.log_emojis = True
        self.log_colors = True

    def pre_main(self):
        utils.drop_root_privs_permanently()
        # importing river pulls in scipy.stats, which is expensive
        # (hundreds of ms). we put it in pre_main() instead of init()
        # so it doesn't block Slips' main process from starting the rest of
        # the modules.
        self._adwin_class = (
            _import_adwin() if self.requested_use_adwin_drift else None
        )
        self.adwin_available = self._adwin_class is not None
        self.use_adwin_drift = (
            self.requested_use_adwin_drift and self.adwin_available
        )
        self.log_event(
            1,
            "module_start",
            "HTTPS anomaly module started.",
            metrics={
                "training_hours": self.training_hours,
                "training_fit_method": self.training_fit_method,
                "training_alpha": self.training_alpha,
                "hourly_zscore_threshold": self.hourly_zscore_threshold,
                "flow_zscore_threshold": self.flow_zscore_threshold,
                "adaptation_score_threshold": self.adaptation_score_threshold,
                "baseline_alpha": self.baseline_alpha,
                "drift_alpha": self.drift_alpha,
                "suspicious_alpha": self.suspicious_alpha,
                "min_baseline_points": self.min_baseline_points,
                "max_small_flow_anomalies": self.max_small_flow_anomalies,
                "ja3_min_variants_per_server": self.ja3_min_variants_per_server,
                "requested_use_adwin_drift": self.requested_use_adwin_drift,
                "use_adwin_drift": self.use_adwin_drift,
                "adwin_available": self.adwin_available,
                "adwin_delta": self.adwin_delta,
                "adwin_clock": self.adwin_clock,
                "adwin_grace_period": self.adwin_grace_period,
                "adwin_min_window_length": self.adwin_min_window_length,
                "empirical_threshold_quantile": self.empirical_threshold_quantile,
                "log_verbosity": self.log_verbosity,
                "log_emojis": self.log_emojis,
                "log_colors": self.log_colors,
            },
        )
        if self.requested_use_adwin_drift and not self.adwin_available:
            self.log_event(
                1,
                "module_start",
                "ADWIN requested but river is not installed; using pre-ADWIN drift logic.",
            )

    def shutdown_gracefully(self):
        # close the open hour of every host at shutdown.
        for profileid, host_habits in self.habits_per_host.items():
            self.close_current_hour(profileid, host_habits)
        self.log_event(
            1,
            "module_stop",
            "HTTPS anomaly module stopped.",
            metrics={"hosts_tracked": len(self.habits_per_host)},
        )

    @staticmethod
    def _ts_to_iso(ts: Optional[float] = None) -> str:
        if ts is None:
            ts = time.time()
        return (
            datetime.fromtimestamp(float(ts), tz=timezone.utc)
            .isoformat()
            .replace("+00:00", "Z")
        )

    def should_log(self, level: int) -> bool:
        return self.log_verbosity >= level

    def get_color(self, event_type: str) -> str:
        colors = {
            "flow_arrival": "\033[36m",
            "hour_close": "\033[36m",
            "training_fit": "\033[34m",
            "baseline_update": "\033[34m",
            "adwin_drift_signal": "\033[35m",
            "drift_update": "\033[35m",
            "suspicious_update": "\033[35m",
            "model_update": "\033[34m",
            "flow_detection": "\033[31m",
            "hourly_detection": "\033[31m",
            "evidence_emit": "\033[33m",
            "module_start": "\033[32m",
            "module_stop": "\033[32m",
        }
        return colors.get(event_type, "")

    def get_emoji(self, event_type: str) -> str:
        emojis = {
            "flow_arrival": "📥",
            "hour_close": "🕐",
            "training_fit": "🎓",
            "baseline_update": "📈",
            "adwin_drift_signal": "📉",
            "drift_update": "🌊",
            "suspicious_update": "🐢",
            "model_update": "🧠",
            "flow_detection": "🚨",
            "hourly_detection": "🚨",
            "evidence_emit": "🧾",
            "module_start": "✅",
            "module_stop": "🛑",
        }
        return emojis.get(event_type, "ℹ️")

    def log_event(
        self,
        level: int,
        event_type: str,
        message: str,
        traffic_ts: Optional[float] = None,
        metrics: Optional[dict] = None,
    ):
        if not self.should_log(level):
            return
        metrics = metrics or {}
        emoji = self.get_emoji(event_type)
        color = self.get_color(event_type)
        reset = "\033[0m" if self.log_colors else ""
        wall_clock = self._ts_to_iso()
        traffic_clock = (
            self._ts_to_iso(traffic_ts) if traffic_ts is not None else "n/a"
        )
        metrics_json = json.dumps(metrics, sort_keys=True)
        line = (
            f"{wall_clock} traffic_ts={traffic_clock} "
            f"{emoji} [{event_type}] {message} metrics={metrics_json}"
        )
        if color:
            line = f"{color}{line}{reset}"
        self.operational_log.write(f"{line}\n")

    @staticmethod
    def get_hour_start(ts: float) -> int:
        ts = int(float(ts))
        return ts - (ts % 3600)

    @staticmethod
    def to_float(value, default=0.0) -> float:
        try:
            return float(value)
        except (TypeError, ValueError):
            return float(default)

    def get_traffic_ts(
        self, flow, fallback_ts: Optional[float] = None
    ) -> float:
        """
        Returns traffic timestamp from flow.starttime.
        Detection windows must use traffic time, not host wall-clock time.
        """
        default = 0.0 if fallback_ts is None else fallback_ts
        return self.to_float(getattr(flow, "starttime", None), default=default)

    def get_or_create_hourly_tracker(
        self, host_habits: HostHTTPSHabits, feature: str
    ):
        if feature not in host_habits.hourly_trackers:
            host_habits.hourly_trackers[feature] = UsualValueTracker()
        return host_habits.hourly_trackers[feature]

    def get_or_create_server_bytes_tracker(
        self, host_habits: HostHTTPSHabits, server: str
    ):
        if server not in host_habits.server_bytes_trackers:
            host_habits.server_bytes_trackers[server] = UsualValueTracker()
        return host_habits.server_bytes_trackers[server]

    def get_or_create_hourly_adwin(
        self, host_habits: HostHTTPSHabits, signal_name: str
    ):
        if (
            signal_name not in host_habits.hourly_adwins
            and self.adwin_available
        ):
            host_habits.hourly_adwins[signal_name] = self._adwin_class(
                delta=self.adwin_delta,
                clock=self.adwin_clock,
                grace_period=self.adwin_grace_period,
                min_window_length=self.adwin_min_window_length,
            )
        return host_habits.hourly_adwins.get(signal_name)

    def get_or_create_flow_adwin(
        self, host_habits: HostHTTPSHabits, signal_name: str
    ):
        if signal_name not in host_habits.flow_adwins and self.adwin_available:
            host_habits.flow_adwins[signal_name] = self._adwin_class(
                delta=self.adwin_delta,
                clock=self.adwin_clock,
                grace_period=self.adwin_grace_period,
                min_window_length=self.adwin_min_window_length,
            )
        return host_habits.flow_adwins.get(signal_name)

    @staticmethod
    def compute_reason_score(reasons: List[dict]) -> float:
        score = 0.0
        for reason in reasons:
            z = reason.get("zscore")
            if z is None:
                score += 2.0
                continue
            try:
                score += float(z)
            except (TypeError, ValueError):
                score += 2.0
        return score

    def open_current_hour(self, profileid: str, ts: float) -> HostHTTPSHabits:
        host_habits = self.habits_per_host.setdefault(
            profileid, HostHTTPSHabits()
        )
        hour_start = self.get_hour_start(ts)
        if host_habits.current_hour is None:
            host_habits.current_hour = HourlyHTTPSActivity(start_ts=hour_start)
            return host_habits

        if host_habits.current_hour.start_ts != hour_start:
            self.close_current_hour(profileid, host_habits)
            host_habits.current_hour = HourlyHTTPSActivity(start_ts=hour_start)
        return host_habits

    def should_detect(self, host_habits: HostHTTPSHabits) -> bool:
        return host_habits.trained_hours >= self.training_hours

    def prune_anomaly_history(
        self, host_habits: HostHTTPSHabits, now_ts: float
    ):
        one_day = 24 * 3600
        host_habits.anomaly_history_ts = [
            ts
            for ts in host_habits.anomaly_history_ts
            if now_ts - ts <= one_day
        ]

    def get_persistence(
        self, host_habits: HostHTTPSHabits, now_ts: float
    ) -> float:
        self.prune_anomaly_history(host_habits, now_ts)
        window = 3 * 3600
        recent = [
            ts
            for ts in host_habits.anomaly_history_ts
            if now_ts - ts <= window
        ]
        return min(1.0, len(recent) / 3.0)

    def get_baseline_quality(self, baseline_count: int) -> float:
        stable_points = max(10, self.min_baseline_points * 3)
        return min(1.0, max(0, baseline_count) / float(stable_points))

    @staticmethod
    def transform_value(feature_name: str, value: float) -> float:
        """
        Heavy-tail stabilization.
        log1p is applied on non-negative count/volume signals.
        """
        heavy_tail_features = {
            "ssl_flows",
            "unique_servers",
            "new_servers",
            "ja3_changes",
            "known_server_avg_bytes",
            "bytes_to_known_server",
        }
        if feature_name in heavy_tail_features:
            return math.log1p(max(0.0, float(value)))
        return float(value)

    @staticmethod
    def inverse_transform_value(feature_name: str, value: float) -> float:
        heavy_tail_features = {
            "ssl_flows",
            "unique_servers",
            "new_servers",
            "ja3_changes",
            "known_server_avg_bytes",
            "bytes_to_known_server",
        }
        if feature_name in heavy_tail_features:
            return math.expm1(float(value))
        return float(value)

    @staticmethod
    def feature_model_type(feature_name: str) -> str:
        if feature_name in {
            "ssl_flows",
            "unique_servers",
            "new_servers",
            "ja3_changes",
        }:
            return "count"
        if feature_name in {"known_server_avg_bytes", "bytes_to_known_server"}:
            return "bytes"
        return "generic"

    def get_effective_threshold(
        self, tracker: UsualValueTracker, default_threshold: float
    ) -> float:
        if tracker.empirical_threshold is not None:
            return float(tracker.empirical_threshold)
        return float(default_threshold)

    def calibrate_host_thresholds(
        self, profileid: str, host_habits: HostHTTPSHabits
    ):
        for feature_name, tracker in host_habits.hourly_trackers.items():
            tracker.calibrate_empirical_threshold(
                self.hourly_zscore_threshold,
                quantile=self.empirical_threshold_quantile,
            )
            self.log_event(
                2,
                "model_update",
                "Calibrated hourly empirical threshold from benign training.",
                metrics={
                    "profileid": profileid,
                    "feature": feature_name,
                    "model_type": self.feature_model_type(feature_name),
                    "empirical_threshold": round(
                        self.to_float(tracker.empirical_threshold, 0.0), 4
                    ),
                    "training_points": len(tracker.training_values),
                },
            )

        for server, tracker in host_habits.server_bytes_trackers.items():
            tracker.calibrate_empirical_threshold(
                self.flow_zscore_threshold,
                quantile=self.empirical_threshold_quantile,
            )
            self.log_event(
                2,
                "model_update",
                "Calibrated per-server bytes empirical threshold from benign training.",
                metrics={
                    "profileid": profileid,
                    "server": server,
                    "model_type": "bytes",
                    "empirical_threshold": round(
                        self.to_float(tracker.empirical_threshold, 0.0), 4
                    ),
                    "training_points": len(tracker.training_values),
                },
            )
        host_habits.thresholds_calibrated = True

    @staticmethod
    def get_confidence_level(score: float) -> str:
        if score >= 0.80:
            return "high"
        if score >= 0.55:
            return "medium"
        return "low"

    @staticmethod
    def profile_ip(profileid: str) -> str:
        if profileid.startswith("profile_"):
            return profileid.split("profile_", 1)[1]
        return profileid

    @staticmethod
    def parse_twid_number(twid_raw) -> int:
        if twid_raw is None:
            return 0
        try:
            return int(twid_raw)
        except (TypeError, ValueError):
            pass
        twid_str = str(twid_raw)
        if twid_str.startswith("timewindow"):
            twid_str = twid_str.replace("timewindow", "", 1)
        try:
            return int(twid_str)
        except ValueError:
            return 0

    @staticmethod
    def evidence_ts_from_traffic_ts(ts: float) -> str:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime(
            utils.alerts_format
        )

    @staticmethod
    def threat_level_from_confidence_level(
        confidence_level: str,
    ) -> ThreatLevel:
        # Requested policy:
        # - confidence low/medium -> threat level low
        # - confidence high -> threat level medium
        if str(confidence_level).lower() == "high":
            return ThreatLevel.MEDIUM
        return ThreatLevel.LOW

    def build_victim(
        self, server: str, sni: str, daddr: str
    ) -> Optional[Victim]:
        if daddr and utils.is_valid_ip(daddr):
            return Victim(
                direction=Direction.DST,
                ioc_type=IoCType.IP,
                value=daddr,
                SNI=sni or None,
            )
        if sni:
            return Victim(
                direction=Direction.DST,
                ioc_type=IoCType.DOMAIN,
                value=sni,
                SNI=sni,
            )
        if server and server != "<unknown_server>":
            return Victim(
                direction=Direction.DST,
                ioc_type=IoCType.DOMAIN,
                value=server,
                SNI=sni or None,
            )
        return None

    @staticmethod
    def _format_amount(
        value: object,
        is_byte_count: bool = False,
        is_usual_value: bool = False,
    ) -> str:
        """
        Parameters:
            value: a measured or usual amount.
            is_byte_count: show it as B, KiB, MiB and so on.
            is_usual_value: show a usual count below one as "<1" instead of
                a fraction.

        Returns:
            the amount as short text, or "unavailable" if it isn't a number.
        """
        try:
            number = float(value)
        except (TypeError, ValueError):
            return "unavailable"
        if not math.isfinite(number):
            return "unavailable"
        if is_byte_count:
            return HTTPSAnomalyDetector._format_byte_count(number)
        if is_usual_value and 0 < number < 1:
            return "<1"
        return f"{number:,.1f}".rstrip("0").rstrip(".")

    @staticmethod
    def _format_byte_count(number: float) -> str:
        """
        Parameters:
            number: a number of bytes.

        Returns:
            it in the biggest unit that keeps it at least 1, like "1.5 MiB".
        """
        unit = "B"
        for bigger_unit in ("KiB", "MiB", "GiB", "TiB"):
            if abs(number) < 1024:
                break
            number /= 1024
            unit = bigger_unit
        amount = f"{number:,.1f}".rstrip("0").rstrip(".")
        return f"{amount} {unit}"

    def _describe_anomaly_reason(self, reason: dict) -> str:
        """
        Parameters:
            reason: the measurement name, its value and, if known, the
                usual value.

        Returns:
            one change in everyday words.
        """
        measurement = str(reason.get("feature", "HTTPS activity"))
        value = reason.get("value")
        if measurement == "new_server":
            return f"Server {value} was not previously seen for this host"
        if measurement == "new_ja3s":
            return (
                "The server used a previously unseen encryption handshake "
                "pattern"
            )
        is_byte_count = measurement in {
            "bytes_to_known_server",
            "known_server_avg_bytes",
        }
        text = self._describe_measured_value(measurement, value, is_byte_count)
        return text + self._describe_usual_value(
            reason.get("mean"), is_byte_count
        )

    def _describe_measured_value(
        self, measurement: str, value: object, is_byte_count: bool
    ) -> str:
        """
        Parameters:
            measurement: what was measured.
            value: how much was seen.
            is_byte_count: whether it is an amount of data.

        Returns:
            what was seen, with its unit.
        """
        amount = self._format_amount(value, is_byte_count)
        names_of_counts = {
            "ssl_flows": ("encrypted connection", "encrypted connections"),
            "unique_servers": ("different server", "different servers"),
            "new_servers": (
                "previously unseen server",
                "previously unseen servers",
            ),
            "ja3_changes": (
                "new client encryption pattern across servers",
                "new client encryption patterns across servers",
            ),
        }
        if measurement in names_of_counts:
            singular, plural = names_of_counts[measurement]
            return f"{amount} {singular if value == 1 else plural}"
        if measurement == "bytes_to_known_server":
            return f"{amount} transferred, counting sent and received data"
        if measurement == "known_server_avg_bytes":
            return f"Average data per connection to familiar servers: {amount}"
        return f"{measurement.replace('_', ' ')}: {amount}"

    def _describe_usual_value(
        self, usual_value: object, is_byte_count: bool
    ) -> str:
        """
        Parameters:
            usual_value: the learned usual amount, or None.
            is_byte_count: whether it is an amount of data.

        Returns:
            " (usual: ...)", or an empty string if there is nothing to show.
        """
        if usual_value is None:
            return ""
        usual = self._format_amount(
            usual_value, is_byte_count, is_usual_value=True
        )
        return "" if usual == "unavailable" else f" (usual: {usual})"

    def build_anomaly_description(
        self, srcip: str, kind: str, reasons: List[dict], server: str = ""
    ) -> str:
        """
        Parameters:
            srcip: the host that behaved differently.
            kind: "hourly" for a whole hour, otherwise one connection.
            reasons: what changed.
            server: the server of the connection, if known.

        Returns:
            the evidence description: a short headline, then the changes.
        """
        if kind == "hourly":
            headline = f"Unusual hourly HTTPS activity from {srcip}."
        else:
            destination = (
                f" to {server}"
                if server and server != "<unknown_server>"
                else ""
            )
            headline = f"Unusual HTTPS connection from {srcip}{destination}."
        changes = "; ".join(
            self._describe_anomaly_reason(reason) for reason in reasons
        )
        return f"{headline} {changes}." if changes else headline

    @staticmethod
    def _build_detection_details(
        kind: str, reasons: List[dict], confidence: dict, hour_start: float
    ) -> dict:
        """
        Parameters:
            kind: "hourly" or one connection.
            reasons: what changed, with the exact numbers.
            confidence: the confidence and what it was based on.
            hour_start: start of the hour, only used for hourly evidence.

        Returns:
            the exact numbers to keep in the evidence, which the
            description leaves out.
        """
        details = {
            "version": 1,
            "kind": kind,
            "reasons": [dict(reason) for reason in reasons],
            "confidence": dict(confidence),
        }
        if kind == "hourly":
            details["window_start"] = hour_start
            details["window_end"] = hour_start + 3600
        return {"https_anomaly": details}

    def emit_anomaly_evidence(
        self,
        profileid: str,
        twid_number: int,
        traffic_ts: float,
        uid: Optional[str],
        confidence: dict,
        reasons: List[dict],
        kind: str,
        ssl_flow=None,
        server: str = "",
        sni: str = "",
        daddr: str = "",
        extra: Optional[dict] = None,
    ):
        srcip = self.profile_ip(profileid)
        if not srcip or not utils.is_valid_ip(srcip):
            self.log_event(
                1,
                "evidence_emit",
                "Skipped evidence emission due to invalid profile source IP.",
                traffic_ts=traffic_ts,
                metrics={"profileid": profileid, "srcip": srcip},
            )
            return

        confidence_score = self.to_float(confidence.get("score"), 0.0)
        threat_level = self.threat_level_from_confidence_level(
            str(confidence.get("level", "low"))
        )
        description = self.build_anomaly_description(
            srcip, kind, reasons, sni or server or daddr
        )
        detection_details = self._build_detection_details(
            kind, reasons, confidence, traffic_ts
        )

        uid_list = [uid] if uid else []
        if kind == "hourly" and extra and "uids" in extra:
            uid_list = [u for u in extra["uids"] if isinstance(u, str)]
        if not uid_list:
            uid_list = [f"https_ad_{kind}_{int(traffic_ts)}"]

        dst_port = None
        src_port = None
        if ssl_flow is not None:
            try:
                dst_port = int(getattr(ssl_flow, "dport", 0))
            except (TypeError, ValueError):
                dst_port = None
            try:
                src_port = int(getattr(ssl_flow, "sport", 0))
            except (TypeError, ValueError):
                src_port = None

        evidence = Evidence(
            evidence_type=EvidenceType.ANOMALOUS_FLOW,
            description=description,
            attacker=Attacker(
                direction=Direction.SRC,
                ioc_type=IoCType.IP,
                value=srcip,
            ),
            victim=self.build_victim(server=server, sni=sni, daddr=daddr),
            threat_level=threat_level,
            profile=ProfileID(ip=srcip),
            timewindow=TimeWindow(number=twid_number),
            uid=uid_list,
            timestamp=self.evidence_ts_from_traffic_ts(traffic_ts),
            proto=Proto.TCP,
            dst_port=dst_port,
            src_port=src_port,
            method=Method.STATISTICAL,
            confidence=confidence_score,
            detection_details=detection_details,
        )
        self.db.set_evidence(evidence)
        self.log_event(
            1,
            "evidence_emit",
            "Anomaly emitted as Slips evidence.",
            traffic_ts=traffic_ts,
            metrics={
                "profileid": profileid,
                "kind": kind,
                "evidence_type": str(evidence.evidence_type),
                "threat_level": str(evidence.threat_level),
                "confidence_score": confidence_score,
                "confidence_level": confidence.get("level"),
                "uid_count": len(uid_list),
            },
        )

    def get_host_baseline_count(self, host_habits: HostHTTPSHabits) -> int:
        counts = [
            tracker.count for tracker in host_habits.hourly_trackers.values()
        ]
        if not counts:
            return 0
        return min(counts)

    def score_confidence(
        self,
        host_habits: HostHTTPSHabits,
        ts: float,
        reasons: List[dict],
        baseline_count: int,
    ) -> Dict[str, float | str]:
        zscores = []
        for reason in reasons:
            if "zscore" in reason:
                zscores.append(self.to_float(reason["zscore"], 0.0))
            else:
                # novelty-style anomalies still carry anomaly weight
                zscores.append(2.0)

        max_z = max(zscores) if zscores else 0.0
        severity = 1.0 - math.exp(-max_z / 3.0)
        persistence = self.get_persistence(host_habits, ts)
        baseline_quality = self.get_baseline_quality(baseline_count)
        multi_signal = min(1.0, len(reasons) / 3.0)

        score = (
            0.45 * severity
            + 0.25 * persistence
            + 0.20 * baseline_quality
            + 0.10 * multi_signal
        )
        score = min(1.0, max(0.0, score))
        return {
            "score": round(score, 4),
            "level": self.get_confidence_level(score),
            "severity": round(severity, 4),
            "persistence": round(persistence, 4),
            "baseline_quality": round(baseline_quality, 4),
            "multi_signal": round(multi_signal, 4),
            "max_z": round(max_z, 4),
        }

    def score_feature(
        self,
        tracker: UsualValueTracker,
        feature_name: str,
        value: float,
    ) -> float:
        if tracker.count < self.min_baseline_points:
            return 0.0
        transformed = self.transform_value(feature_name, value)
        return tracker.robust_zscore(transformed)

    def update_tracker(
        self,
        tracker: UsualValueTracker,
        feature_name: str,
        value: float,
        alpha: float,
    ):
        if alpha <= 0:
            return
        transformed = self.transform_value(feature_name, value)
        tracker.update(transformed, alpha)

    def fit_benign_tracker(
        self,
        tracker: UsualValueTracker,
        feature_name: str,
        value: float,
    ) -> str:
        transformed = self.transform_value(feature_name, value)
        if self.training_fit_method == "welford":
            tracker.update_training(transformed)
            return "welford_online_moments"
        # Keep training-value collection available for threshold calibration
        # even when training uses EWMA-style adaptation.
        tracker.training_values.append(transformed)
        tracker.update(transformed, self.training_alpha)
        return "ewma_training"

    def close_current_hour(self, profileid: str, host_habits: HostHTTPSHabits):
        hour_activity = host_habits.current_hour
        if not hour_activity:
            return

        unique_servers = float(len(hour_activity.servers))
        new_servers = float(len(hour_activity.new_servers))
        ssl_flows = float(hour_activity.ssl_flows)
        known_server_avg_bytes = 0.0
        if hour_activity.known_servers_flow_count > 0:
            known_server_avg_bytes = (
                hour_activity.known_servers_total_bytes
                / float(hour_activity.known_servers_flow_count)
            )

        features = {
            "ssl_flows": ssl_flows,
            "unique_servers": unique_servers,
            "new_servers": new_servers,
            "ja3_changes": float(hour_activity.ja3_changes),
            "known_server_avg_bytes": known_server_avg_bytes,
        }
        self.log_event(
            2,
            "hour_close",
            "Closing the hour and evaluating host metrics.",
            traffic_ts=hour_activity.start_ts,
            metrics={
                "profileid": profileid,
                "hour_start": hour_activity.start_ts,
                "features": features,
                "flow_anomaly_count": hour_activity.flow_anomaly_count,
            },
        )

        z_by_feature: Dict[str, float] = {}
        for feature_name, value in features.items():
            if (
                feature_name == "ja3_changes"
                and self.training_hours == 0
                and value < float(self.ja3_min_variants_per_server)
            ):
                # Keep ADWIN/detection signal aligned with the no-training JA3 gate.
                continue
            tracker = self.get_or_create_hourly_tracker(
                host_habits, feature_name
            )
            z = self.score_feature(tracker, feature_name, value)
            z_by_feature[feature_name] = z

        hourly_anomalies = []
        hourly_score = 0.0
        if self.should_detect(host_habits):
            for feature_name, value in features.items():
                z = z_by_feature.get(feature_name, 0.0)
                tracker = self.get_or_create_hourly_tracker(
                    host_habits, feature_name
                )
                hourly_threshold = self.get_effective_threshold(
                    tracker, self.hourly_zscore_threshold
                )
                if z >= hourly_threshold:
                    hourly_anomalies.append(
                        {
                            "feature": feature_name,
                            "value": value,
                            "mean": round(
                                self.inverse_transform_value(
                                    feature_name, tracker.mean
                                ),
                                6,
                            ),
                            "zscore": round(z, 3),
                            "threshold": round(hourly_threshold, 3),
                        }
                    )
                    hourly_score += z

            if hourly_anomalies:
                host_habits.anomaly_history_ts.append(hour_activity.start_ts)
                confidence = self.score_confidence(
                    host_habits=host_habits,
                    ts=hour_activity.start_ts,
                    reasons=hourly_anomalies,
                    baseline_count=min(
                        self.get_or_create_hourly_tracker(
                            host_habits, fname
                        ).count
                        for fname in features
                    ),
                )
                self.log_event(
                    1,
                    "hourly_detection",
                    "Hourly anomaly detected for host.",
                    traffic_ts=hour_activity.start_ts,
                    metrics={
                        "profileid": profileid,
                        "confidence": confidence["level"],
                        "confidence_score": confidence["score"],
                        "confidence_factors": {
                            "severity": confidence["severity"],
                            "persistence": confidence["persistence"],
                            "baseline_quality": confidence["baseline_quality"],
                            "multi_signal": confidence["multi_signal"],
                            "max_z": confidence["max_z"],
                        },
                        "hour_start": hour_activity.start_ts,
                        "anomaly_score": round(hourly_score, 3),
                        "flow_anomaly_count": hour_activity.flow_anomaly_count,
                        "anomalies": hourly_anomalies,
                    },
                )
                self.emit_anomaly_evidence(
                    profileid=profileid,
                    twid_number=host_habits.last_twid,
                    traffic_ts=hour_activity.start_ts,
                    uid=None,
                    confidence=confidence,
                    reasons=hourly_anomalies,
                    kind="hourly",
                    extra={
                        "hour_start": hour_activity.start_ts,
                        "anomaly_score": round(hourly_score, 3),
                        "flow_anomaly_count": hour_activity.flow_anomaly_count,
                        "uids": list(hour_activity.uids),
                    },
                )

        is_training_hour = not self.should_detect(host_habits)
        update_mode = "training_fit"
        if is_training_hour:
            if self.use_adwin_drift:
                adwin_metrics = {}
                for feature_name, value in features.items():
                    adwin = self.get_or_create_hourly_adwin(
                        host_habits, feature_name
                    )
                    if adwin is None:
                        continue
                    adwin.update(float(value))
                    adwin_metrics[feature_name] = {
                        "value": value,
                        "width": getattr(adwin, "width", None),
                        "estimation": getattr(adwin, "estimation", None),
                    }
                self.log_event(
                    3,
                    "model_update",
                    "ADWIN hourly raw-signal baseline updated during training.",
                    traffic_ts=hour_activity.start_ts,
                    metrics={
                        "profileid": profileid,
                        "signals": adwin_metrics,
                    },
                )
            host_habits.trained_hours += 1
            if (
                self.training_hours > 0
                and host_habits.trained_hours >= self.training_hours
                and not host_habits.thresholds_calibrated
            ):
                self.calibrate_host_thresholds(profileid, host_habits)
            self.log_event(
                1,
                "training_fit",
                "Baseline training hour fitted.",
                traffic_ts=hour_activity.start_ts,
                metrics={
                    "profileid": profileid,
                    "trained_hours": host_habits.trained_hours,
                    "target_training_hours": self.training_hours,
                    "fit_method": (
                        "welford_online_moments"
                        if self.training_fit_method == "welford"
                        else "ewma_training"
                    ),
                    "training_alpha": self.training_alpha,
                    "training_alpha_active": (
                        self.training_fit_method == "ewma"
                    ),
                },
            )
            update_alpha = None
        else:
            if self.use_adwin_drift:
                adwin_drift_detected = False
                drifted_hourly_features = []
                for feature_name, value in features.items():
                    adwin = self.get_or_create_hourly_adwin(
                        host_habits, feature_name
                    )
                    if adwin is None:
                        continue
                    adwin.update(float(value))
                    if bool(getattr(adwin, "drift_detected", False)):
                        adwin_drift_detected = True
                        drifted_hourly_features.append(feature_name)
                if adwin_drift_detected:
                    self.log_event(
                        1,
                        "adwin_drift_signal",
                        "ADWIN signaled drift on hourly raw signals.",
                        traffic_ts=hour_activity.start_ts,
                        metrics={
                            "profileid": profileid,
                            "hourly_score": round(hourly_score, 3),
                            "flow_anomaly_count": hour_activity.flow_anomaly_count,
                            "drifted_hourly_features": drifted_hourly_features,
                            "hourly_features": features,
                        },
                    )

                if not adwin_drift_detected:
                    update_alpha = self.baseline_alpha
                    update_mode = "baseline_update"
                    self.log_event(
                        1,
                        "baseline_update",
                        "No ADWIN drift signal; standard baseline adaptation.",
                        traffic_ts=hour_activity.start_ts,
                        metrics={
                            "profileid": profileid,
                            "hourly_score": round(hourly_score, 3),
                            "flow_anomaly_count": hour_activity.flow_anomaly_count,
                            "alpha": update_alpha,
                        },
                    )
                elif (
                    hourly_score <= self.adaptation_score_threshold
                    and hour_activity.flow_anomaly_count
                    <= self.max_small_flow_anomalies
                ):
                    update_alpha = self.drift_alpha
                    update_mode = "drift_update"
                    self.log_event(
                        1,
                        "drift_update",
                        "Drift update applied after ADWIN signal.",
                        traffic_ts=hour_activity.start_ts,
                        metrics={
                            "profileid": profileid,
                            "hourly_score": round(hourly_score, 3),
                            "flow_anomaly_count": hour_activity.flow_anomaly_count,
                            "alpha": update_alpha,
                        },
                    )
                else:
                    update_alpha = self.suspicious_alpha
                    update_mode = "suspicious_update"
                    self.log_event(
                        1,
                        "suspicious_update",
                        "Suspicious drift; model update reduced to avoid poisoning.",
                        traffic_ts=hour_activity.start_ts,
                        metrics={
                            "profileid": profileid,
                            "hourly_score": round(hourly_score, 3),
                            "flow_anomaly_count": hour_activity.flow_anomaly_count,
                            "alpha": update_alpha,
                        },
                    )
            elif (
                hourly_score <= self.adaptation_score_threshold
                and hour_activity.flow_anomaly_count
                <= self.max_small_flow_anomalies
            ):
                # Pre-ADWIN logic (kept for rollback / comparison).
                update_alpha = self.drift_alpha
                update_mode = "drift_update"
                self.log_event(
                    1,
                    "drift_update",
                    "Small anomalies treated as drift; model adapted.",
                    traffic_ts=hour_activity.start_ts,
                    metrics={
                        "profileid": profileid,
                        "hourly_score": round(hourly_score, 3),
                        "flow_anomaly_count": hour_activity.flow_anomaly_count,
                        "alpha": update_alpha,
                    },
                )
            else:
                update_alpha = self.suspicious_alpha
                update_mode = "suspicious_update"
                self.log_event(
                    1,
                    "suspicious_update",
                    "Suspicious hour; model update reduced to avoid poisoning.",
                    traffic_ts=hour_activity.start_ts,
                    metrics={
                        "profileid": profileid,
                        "hourly_score": round(hourly_score, 3),
                        "flow_anomaly_count": hour_activity.flow_anomaly_count,
                        "alpha": update_alpha,
                    },
                )

        training_fit_method = (
            "welford_online_moments"
            if self.training_fit_method == "welford"
            else "ewma_training"
        )
        for feature_name, value in features.items():
            tracker = self.get_or_create_hourly_tracker(
                host_habits, feature_name
            )
            if is_training_hour:
                training_fit_method = self.fit_benign_tracker(
                    tracker, feature_name, value
                )
            else:
                self.update_tracker(tracker, feature_name, value, update_alpha)
            self.log_event(
                3,
                "model_update",
                "Hourly feature model updated.",
                traffic_ts=hour_activity.start_ts,
                metrics={
                    "profileid": profileid,
                    "update_mode": update_mode,
                    "feature": feature_name,
                    "value": value,
                    "mean": round(tracker.mean, 6),
                    "var": round(tracker.var, 6),
                    "count": tracker.count,
                    "min_std_floor": round(tracker.min_std_floor, 6),
                    "alpha": update_alpha,
                    "fit_method": (
                        training_fit_method
                        if update_mode == "training_fit"
                        else "ewma"
                    ),
                },
            )

        host_habits.current_hour = None

    def is_ssl_detection_whitelisted(
        self, profileid: str, ssl_flow: SSL | SuricataTLS, destination_ip: str
    ) -> bool:
        """Check evidence rules before adding a connection to the HTTPS model.

        Parameters:
            profileid: Local host profile used by the detector.
            ssl_flow: Observed TLS record, including the server name and ports.
            destination_ip: Observed server IP from TLS or the connection record.

        Returns:
            Whether the connection matches an Anomalous Flow exception.
        """
        victim = self.build_victim("", ssl_flow.server_name, destination_ip)
        if victim and self.whitelist.is_whitelisted_evidence_endpoint(
            victim,
            EvidenceType.ANOMALOUS_FLOW,
            dst_port=ssl_flow.dport,
            use_refreshed_rules=True,
        ):
            return True

        source_ip = self.profile_ip(profileid)
        if not utils.is_valid_ip(source_ip):
            return False
        return self.whitelist.is_whitelisted_evidence_endpoint(
            Attacker(
                direction=Direction.SRC, ioc_type=IoCType.IP, value=source_ip
            ),
            EvidenceType.ANOMALOUS_FLOW,
            src_port=ssl_flow.sport,
            dst_port=ssl_flow.dport,
            use_refreshed_rules=True,
        )

    def process_ssl_event(
        self,
        profileid: str,
        ssl_flow: SSL | SuricataTLS,
        conn_info: dict,
        twid_number: int,
    ) -> None:
        ts = self.get_traffic_ts(
            ssl_flow,
            fallback_ts=self.to_float(conn_info.get("starttime"), 0.0),
        )
        destination_ip = ssl_flow.daddr or conn_info.get("daddr", "")
        if self.is_ssl_detection_whitelisted(
            profileid, ssl_flow, destination_ip
        ):
            host_habits = self.habits_per_host.get(profileid)
            if (
                host_habits
                and host_habits.current_hour
                and host_habits.current_hour.start_ts < self.get_hour_start(ts)
            ):
                self.close_current_hour(profileid, host_habits)
            return

        host_habits = self.open_current_hour(profileid, ts)
        host_habits.last_twid = twid_number
        hour_activity = host_habits.current_hour
        if hour_activity is None:
            return

        sni = getattr(ssl_flow, "server_name", "") or ""
        server = sni or destination_ip or "<unknown_server>"
        uid = getattr(ssl_flow, "uid", "")
        self.log_event(
            3,
            "flow_arrival",
            "SSL flow received for processing.",
            traffic_ts=ts,
            metrics={
                "profileid": profileid,
                "uid": uid,
                "sni": sni,
                "has_conn_bytes": bool(conn_info),
            },
        )

        ja3 = (getattr(ssl_flow, "ja3", "") or "").strip()
        ja3s = (getattr(ssl_flow, "ja3s", "") or "").strip()
        server_ja3_set = host_habits.server_ja3_seen.setdefault(server, set())
        is_new_ja3_for_server = bool(ja3) and ja3 not in server_ja3_set
        is_new_ja3s = bool(ja3s) and ja3s not in host_habits.known_ja3s

        is_new_server = server not in host_habits.known_servers
        if is_new_server:
            hour_activity.new_servers.add(server)

        hour_activity.ssl_flows += 1
        hour_activity.servers.add(server)
        if uid:
            hour_activity.uids.add(uid)
        if is_new_ja3_for_server:
            hour_activity.ja3_changes += 1

        bytes_total = conn_info.get("total_bytes")
        flow_anomalies = []
        if bytes_total is not None and not is_new_server:
            hour_activity.known_servers_total_bytes += bytes_total
            hour_activity.known_servers_flow_count += 1

            server_bytes_tracker = self.get_or_create_server_bytes_tracker(
                host_habits, server
            )
            if (
                self.should_detect(host_habits)
                and server_bytes_tracker.count >= self.min_baseline_points
            ):
                z = self.score_feature(
                    server_bytes_tracker, "bytes_to_known_server", bytes_total
                )
                flow_threshold = self.get_effective_threshold(
                    server_bytes_tracker, self.flow_zscore_threshold
                )
                if z >= flow_threshold:
                    flow_anomalies.append(
                        {
                            "feature": "bytes_to_known_server",
                            "value": bytes_total,
                            "mean": round(
                                self.inverse_transform_value(
                                    "bytes_to_known_server",
                                    server_bytes_tracker.mean,
                                ),
                                6,
                            ),
                            "zscore": round(z, 3),
                            "threshold": round(flow_threshold, 3),
                        }
                    )

        if self.should_detect(host_habits):
            if is_new_server:
                flow_anomalies.append(
                    {
                        "feature": "new_server",
                        "value": server,
                    }
                )
            if is_new_ja3s:
                flow_anomalies.append(
                    {
                        "feature": "new_ja3s",
                        "value": ja3s,
                    }
                )

        if flow_anomalies:
            hour_activity.flow_anomaly_count += 1
            host_habits.anomaly_history_ts.append(ts)
            baseline_count = self.get_host_baseline_count(host_habits)
            if bytes_total is not None:
                baseline_count = max(
                    baseline_count,
                    self.get_or_create_server_bytes_tracker(
                        host_habits, server
                    ).count,
                )
            confidence = self.score_confidence(
                host_habits=host_habits,
                ts=ts,
                reasons=flow_anomalies,
                baseline_count=baseline_count,
            )
            self.log_event(
                1,
                "flow_detection",
                "Flow-level anomaly detected.",
                traffic_ts=ts,
                metrics={
                    "profileid": profileid,
                    "confidence": confidence["level"],
                    "confidence_score": confidence["score"],
                    "confidence_factors": {
                        "severity": confidence["severity"],
                        "persistence": confidence["persistence"],
                        "baseline_quality": confidence["baseline_quality"],
                        "multi_signal": confidence["multi_signal"],
                        "max_z": confidence["max_z"],
                    },
                    "uid": uid,
                    "server": server,
                    "flow_anomalies": flow_anomalies,
                },
            )
            self.emit_anomaly_evidence(
                profileid=profileid,
                twid_number=twid_number,
                traffic_ts=ts,
                uid=uid,
                confidence=confidence,
                reasons=flow_anomalies,
                kind="flow",
                ssl_flow=ssl_flow,
                server=server,
                sni=sni,
                daddr=destination_ip,
                extra={"bytes_total": bytes_total},
            )

        if bytes_total is not None:
            server_bytes_tracker = self.get_or_create_server_bytes_tracker(
                host_habits, server
            )
            flow_score = self.compute_reason_score(flow_anomalies)
            flow_update_mode = "training_fit"
            flow_training_fit_method = (
                "welford_online_moments"
                if self.training_fit_method == "welford"
                else "ewma_training"
            )
            flow_adwin_drift_detected = False
            drifted_flow_signals: List[str] = []
            flow_raw_signals = {
                "new_server": 1.0 if is_new_server else 0.0,
                "new_ja3s": 1.0 if is_new_ja3s else 0.0,
            }
            if not is_new_server:
                flow_raw_signals["bytes_to_known_server"] = float(bytes_total)
            if not self.should_detect(host_habits):
                if self.use_adwin_drift:
                    flow_adwin_metrics = {}
                    for signal_name, signal_value in flow_raw_signals.items():
                        flow_adwin = self.get_or_create_flow_adwin(
                            host_habits, signal_name
                        )
                        if flow_adwin is None:
                            continue
                        flow_adwin.update(float(signal_value))
                        flow_adwin_metrics[signal_name] = {
                            "value": signal_value,
                            "width": getattr(flow_adwin, "width", None),
                            "estimation": getattr(
                                flow_adwin, "estimation", None
                            ),
                        }
                    self.log_event(
                        3,
                        "model_update",
                        "ADWIN flow raw-signal baseline updated during training.",
                        traffic_ts=ts,
                        metrics={
                            "profileid": profileid,
                            "uid": uid,
                            "server": server,
                            "signals": flow_adwin_metrics,
                        },
                    )
                alpha = None
                flow_training_fit_method = self.fit_benign_tracker(
                    server_bytes_tracker, "bytes_to_known_server", bytes_total
                )
            else:
                if self.use_adwin_drift:
                    for signal_name, signal_value in flow_raw_signals.items():
                        flow_adwin = self.get_or_create_flow_adwin(
                            host_habits, signal_name
                        )
                        if flow_adwin is None:
                            continue
                        flow_adwin.update(float(signal_value))
                        if bool(getattr(flow_adwin, "drift_detected", False)):
                            flow_adwin_drift_detected = True
                            drifted_flow_signals.append(signal_name)
                    if flow_adwin_drift_detected:
                        self.log_event(
                            3,
                            "adwin_drift_signal",
                            "ADWIN signaled drift on flow raw signals.",
                            traffic_ts=ts,
                            metrics={
                                "profileid": profileid,
                                "uid": uid,
                                "server": server,
                                "flow_score": round(flow_score, 3),
                                "flow_anomaly_count_in_flow": len(
                                    flow_anomalies
                                ),
                                "drifted_flow_signals": drifted_flow_signals,
                                "flow_raw_signals": flow_raw_signals,
                            },
                        )

                    if not flow_adwin_drift_detected:
                        alpha = self.baseline_alpha
                        flow_update_mode = "baseline_update"
                    elif (
                        flow_score <= self.adaptation_score_threshold
                        and len(flow_anomalies)
                        <= self.max_small_flow_anomalies
                    ):
                        alpha = self.drift_alpha
                        flow_update_mode = "drift_update"
                    else:
                        alpha = self.suspicious_alpha
                        flow_update_mode = "suspicious_update"
                elif not flow_anomalies:
                    alpha = self.baseline_alpha
                    flow_update_mode = "baseline_update"
                elif len(flow_anomalies) <= self.max_small_flow_anomalies:
                    alpha = self.drift_alpha
                    flow_update_mode = "drift_update"
                else:
                    alpha = self.suspicious_alpha
                    flow_update_mode = "suspicious_update"

                self.update_tracker(
                    server_bytes_tracker,
                    "bytes_to_known_server",
                    bytes_total,
                    alpha,
                )
            self.log_event(
                3,
                "model_update",
                "Per-server bytes model updated.",
                traffic_ts=ts,
                metrics={
                    "profileid": profileid,
                    "server": server,
                    "value": bytes_total,
                    "mean": round(server_bytes_tracker.mean, 6),
                    "var": round(server_bytes_tracker.var, 6),
                    "count": server_bytes_tracker.count,
                    "min_std_floor": round(
                        server_bytes_tracker.min_std_floor, 6
                    ),
                    "flow_score": round(flow_score, 3),
                    "flow_update_mode": flow_update_mode,
                    "flow_adwin_drift_detected": flow_adwin_drift_detected,
                    "drifted_flow_signals": drifted_flow_signals,
                    "flow_raw_signals": flow_raw_signals,
                    "alpha": alpha,
                    "fit_method": (
                        flow_training_fit_method if alpha is None else "ewma"
                    ),
                },
            )

        host_habits.known_servers.add(server)
        if ja3:
            host_habits.known_ja3.add(ja3)
            server_ja3_set.add(ja3)
        if ja3s:
            host_habits.known_ja3s.add(ja3s)

    def handle_new_ssl(self, msg: dict):
        payload = json.loads(msg["data"])
        profileid = payload.get("profileid", "")
        twid_number = self.parse_twid_number(payload.get("twid"))
        ssl_flow = self.classifier.convert_to_flow_obj(payload["flow"])

        conn_flow = None
        uid = getattr(ssl_flow, "uid", "")
        if uid:
            try:
                conn_flow = utils.get_original_conn_flow(ssl_flow, self.db)
            except (StopIteration, TypeError, KeyError, json.JSONDecodeError):
                conn_flow = None
            if conn_flow:
                self.log_event(
                    3,
                    "flow_arrival",
                    "SSL flow matched with conn flow from DB.",
                    traffic_ts=self.get_traffic_ts(ssl_flow),
                    metrics={"profileid": profileid, "uid": uid},
                )

        conn_info = {}
        if conn_flow:
            conn_info = {
                "uid": uid,
                "daddr": conn_flow.get("daddr", ""),
                "total_bytes": self.to_float(conn_flow.get("sbytes", 0))
                + self.to_float(conn_flow.get("dbytes", 0)),
                "starttime": self.to_float(conn_flow.get("starttime"), 0.0),
            }
        self.process_ssl_event(
            profileid=profileid,
            ssl_flow=ssl_flow,
            conn_info=conn_info,
            twid_number=twid_number,
        )

    def main(self):
        if msg := self.get_msg("new_ssl"):
            self.handle_new_ssl(msg)
