# SPDX-FileCopyrightText: 2026 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import json
from unittest.mock import Mock, patch
from pathlib import Path

import pytest

from tests.module_factory import ModuleFactory

from modules.https_anomaly_detector.https_anomaly_detector import (
    HTTPSAnomalyDetector,
)
from slips_files.core.flows.zeek import SSL
from slips_files.core.structures.evidence import EvidenceType, ThreatLevel


def make_https_anomaly_conf():
    conf = Mock()
    conf.https_anomaly_training_hours.return_value = 1
    conf.https_anomaly_training_fit_method.return_value = "welford"
    conf.https_anomaly_training_alpha.return_value = 0.1
    conf.https_anomaly_hourly_zscore_thr.return_value = 3.0
    conf.https_anomaly_flow_zscore_thr.return_value = 3.0
    conf.https_anomaly_adapt_score_thr.return_value = 2.0
    conf.https_anomaly_baseline_alpha.return_value = 0.05
    conf.https_anomaly_drift_alpha.return_value = 0.02
    conf.https_anomaly_suspicious_alpha.return_value = 0.001
    conf.https_anomaly_min_baseline_points.return_value = 5
    conf.https_anomaly_max_small_flow_anomalies.return_value = 1
    conf.https_anomaly_ja3_min_variants_per_server.return_value = 2
    conf.https_anomaly_use_adwin_drift.return_value = False
    conf.https_anomaly_adwin_delta.return_value = 0.002
    conf.https_anomaly_adwin_clock.return_value = 32
    conf.https_anomaly_adwin_grace_period.return_value = 10
    conf.https_anomaly_adwin_min_window_length.return_value = 5
    conf.https_anomaly_empirical_threshold_quantile.return_value = 0.995
    conf.https_anomaly_log_verbosity.return_value = 0
    return conf


def test_https_anomaly_module_is_instantiable_and_subscribes_to_new_ssl(
    tmp_path,
):
    db = Mock()
    db.subscribe.return_value = "ssl_channel"
    conf = make_https_anomaly_conf()

    with (
        patch(
            "slips_files.common.abstracts.imodule.DBManager", return_value=db
        ),
        patch(
            "modules.https_anomaly_detector.https_anomaly_detector.ConfigParser",
            return_value=conf,
        ),
    ):
        module = HTTPSAnomalyDetector(
            logger=Mock(),
            output_dir=str(tmp_path),
            redis_port=6379,
            termination_event=Mock(),
            slips_args=Mock(),
            conf=Mock(),
            ppid=12345,
            bloom_filters_manager=Mock(),
        )
        module._setup()

    assert isinstance(module, HTTPSAnomalyDetector)
    assert module.output_dir == str(tmp_path / "https_anomaly_detector")
    assert module.parent_output_dir == str(tmp_path)
    assert module.operational_log_path == str(
        tmp_path / "https_anomaly_detector" / "https_anomaly_detector.log"
    )

    module.subscribe_to_channels()

    db.subscribe.assert_called_once_with("new_ssl")
    assert module.channels == {"new_ssl": "ssl_channel"}


def test_https_log_is_rotated_when_full(tmp_path: Path) -> None:
    """Old lines move to the rotated folder and new lines go to a new file.

    Parameters:
        tmp_path: Temporary output directory.
    """
    _factory = ModuleFactory()
    module, _db = _create_https_anomaly_module(tmp_path)
    module.log_verbosity = 3
    module.operational_log.policy = {
        "enabled": True,
        "log_max_size_mb": 1,
        "archive_retention_days": 30,
        "log_backup_count": 2,
    }
    path = Path(module.operational_log_path)
    previous = "existing event\n" * 80000
    path.write_text(previous)
    module.log_event(1, "module_start", "new event")
    segments = list((path.parent / "rotated").glob(f"{path.name}.*"))
    assert len(segments) == 1
    assert segments[0].read_text() == previous
    assert "new event" in path.read_text()
    assert "existing event" not in path.read_text()


def _create_https_anomaly_module(tmp_path):
    conf = Mock()
    conf.https_anomaly_training_hours = Mock(return_value=24)
    conf.https_anomaly_hourly_zscore_thr = Mock(return_value=3.0)
    conf.https_anomaly_flow_zscore_thr = Mock(return_value=3.5)
    conf.https_anomaly_adapt_score_thr = Mock(return_value=2.0)
    conf.https_anomaly_baseline_alpha = Mock(return_value=0.1)
    conf.https_anomaly_drift_alpha = Mock(return_value=0.05)
    conf.https_anomaly_suspicious_alpha = Mock(return_value=0.005)
    conf.https_anomaly_min_baseline_points = Mock(return_value=6)
    conf.https_anomaly_max_small_flow_anomalies = Mock(return_value=1)
    conf.https_anomaly_ja3_min_variants_per_server = Mock(return_value=3)
    conf.https_anomaly_use_adwin_drift = Mock(return_value=False)
    conf.https_anomaly_adwin_delta = Mock(return_value=0.002)
    conf.https_anomaly_adwin_clock = Mock(return_value=32)
    conf.https_anomaly_adwin_grace_period = Mock(return_value=10)
    conf.https_anomaly_adwin_min_window_length = Mock(return_value=5)
    conf.https_anomaly_log_verbosity = Mock(return_value=0)

    db = Mock()
    db.subscribe.return_value = Mock()
    db.client_setname = Mock()
    db.set_evidence = Mock()
    db.close_sqlite = Mock()

    args = Mock()
    args.interface = None
    args.access_point = False

    with (
        patch(
            "slips_files.common.abstracts.imodule.DBManager",
            return_value=db,
        ),
        patch(
            "modules.https_anomaly_detector.https_anomaly_detector.ConfigParser",
            return_value=conf,
        ),
    ):
        module = HTTPSAnomalyDetector(
            logger=Mock(),
            output_dir=str(tmp_path),
            redis_port=6379,
            termination_event=Mock(),
            slips_args=args,
            conf=conf,
            ppid=12345,
            bloom_filters_manager=Mock(),
        )
        module._setup()
    module.print = Mock()
    return module, db


@pytest.mark.parametrize(
    "kind,reasons,expected",
    [
        (
            "hourly",
            [
                {"feature": "ssl_flows", "value": 734.0, "mean": 4.921244},
                {"feature": "unique_servers", "value": 67.0, "mean": 3.159633},
                {"feature": "new_servers", "value": 1.0, "mean": 0.000169},
                {"feature": "ja3_changes", "value": 390.0, "mean": 3.777653},
            ],
            "Unusual hourly HTTPS activity from 192.168.1.26. "
            "734 encrypted connections (usual: 4.9); "
            "67 different servers (usual: 3.2); "
            "1 previously unseen server (usual: <1); "
            "390 new client encryption patterns across servers (usual: 3.8).",
        ),
        (
            "hourly",
            [
                {
                    "feature": "known_server_avg_bytes",
                    "value": 5242880,
                    "mean": 2048,
                }
            ],
            "Unusual hourly HTTPS activity from 192.168.1.26. "
            "Average data per connection to familiar servers: 5 MiB "
            "(usual: 2 KiB).",
        ),
        (
            "flow",
            [
                {
                    "feature": "bytes_to_known_server",
                    "value": 1024,
                    "mean": 8192,
                }
            ],
            "Unusual HTTPS connection from 192.168.1.26 to example.com. "
            "1 KiB transferred, counting sent and received data "
            "(usual: 8 KiB).",
        ),
        (
            "flow",
            [{"feature": "new_ja3s", "value": "raw-fingerprint"}],
            "Unusual HTTPS connection from 192.168.1.26 to example.com. "
            "The server used a previously unseen encryption handshake pattern.",
        ),
        (
            "flow",
            [{"feature": "new_server", "value": "example.com"}],
            "Unusual HTTPS connection from 192.168.1.26 to example.com. "
            "Server example.com was not previously seen for this host.",
        ),
    ],
)
def test_https_evidence_explains_what_changed(
    tmp_path: Path, kind: str, reasons: list[dict], expected: str
) -> None:
    """The description is easy to read and the exact numbers are kept.

    Parameters:
        tmp_path: Temporary output directory.
        kind: "hourly" or "flow".
        reasons: What triggered the evidence.
        expected: Expected evidence description.
    """
    _factory = ModuleFactory()
    module, db = _create_https_anomaly_module(tmp_path)
    confidence = {"level": "high", "score": 0.998, "severity": 0.9}
    module.emit_anomaly_evidence(
        profileid="profile_192.168.1.26",
        twid_number=7,
        traffic_ts=1_700_000_000,
        uid="flow-1",
        confidence=confidence,
        reasons=reasons,
        kind=kind,
        server="example.com",
        extra={"uids": ["flow-1", "flow-2"]},
    )
    evidence = db.set_evidence.call_args.args[0]
    assert evidence.evidence_type == EvidenceType.ANOMALOUS_FLOW
    assert evidence.profile.ip == "192.168.1.26"
    assert evidence.description == expected
    assert evidence.confidence == 0.998
    assert evidence.threat_level == ThreatLevel.MEDIUM
    details = evidence.detection_details["https_anomaly"]
    assert details["reasons"] == reasons
    assert details["confidence"] == confidence
    if kind == "hourly":
        assert set(evidence.uid) == {"flow-1", "flow-2"}
        assert details["window_end"] - details["window_start"] == 3600
    else:
        assert evidence.uid == ["flow-1"]


@pytest.mark.parametrize(
    "reason,expected",
    [
        (
            {"feature": "ssl_flows", "value": 12000, "mean": 0},
            "12,000 encrypted connections (usual: 0)",
        ),
        (
            {
                "feature": "bytes_to_known_server",
                "value": 1536,
                "mean": float("nan"),
            },
            "1.5 KiB transferred, counting sent and received data",
        ),
        (
            {
                "feature": "unique_servers",
                "value": float("nan"),
                "mean": float("inf"),
            },
            "unavailable different servers",
        ),
        (
            {"feature": "unique_servers", "value": None},
            "unavailable different servers",
        ),
    ],
)
def test_https_description_handles_odd_numbers(
    tmp_path: Path, reason: dict, expected: str
) -> None:
    """Large, zero and missing numbers are shown in a readable way.

    Parameters:
        tmp_path: Temporary output directory.
        reason: One measurement that triggered the evidence.
        expected: Expected text for that measurement.
    """
    _factory = ModuleFactory()
    module, _db = _create_https_anomaly_module(tmp_path)
    description = module.build_anomaly_description(
        "192.168.1.26", "hourly", [reason]
    )
    assert description == (
        f"Unusual hourly HTTPS activity from 192.168.1.26. {expected}."
    )


@pytest.mark.parametrize(
    "destination_ip, server_name",
    [
        ("142.251.209.10", ""),
        ("203.0.113.8", "signaler-pa.clients6.google.com"),
    ],
)
def test_hourly_anomaly_excludes_whitelisted_tls_connections(
    tmp_path: Path, destination_ip: str, server_name: str
) -> None:
    """Keep Google TLS out of an otherwise detectable hour.

    Parameters:
        tmp_path: Isolated module output directory.
        destination_ip: TLS destination with or without a matching address rule.
        server_name: TLS server name with or without a matching Google domain.
    """
    _factory = ModuleFactory()
    module, db = _create_https_anomaly_module(tmp_path)
    module.whitelist.ip_analyzer.enable_local_whitelist = True
    module.whitelist.domain_analyzer.enable_local_whitelist = True
    module.whitelist.domain_analyzer.enable_online_whitelist = False
    module.whitelist.bloom_filters.ips = set()
    module.whitelist.bloom_filters.domains = set()
    module.whitelist.org_analyzer.bloom_filters = {
        "google": {"first_octets": {"142"}, "domains": {"google.com"}}
    }
    module.whitelist.org_analyzer.whitelisted_orgs = {
        "google": json.dumps({"from": "dst", "what_to_ignore": "alerts"})
    }
    db.is_whitelisted.return_value = None
    db.get_mac_addr_from_profile.return_value = None
    db.get_asn_info.return_value = None
    db.is_ip_in_org_ips.return_value = ["142.250.0.0/15"]
    db.is_domain_in_org_domains.return_value = False
    db.get_org_info.return_value = ["google.com"]
    module.use_adwin_drift = False
    module.training_hours = 0
    module.score_feature = Mock(return_value=6.0)
    profileid = "profile_192.168.1.20"
    ssl_flow = Mock(
        spec=SSL,
        uid="whitelisted-tls",
        starttime="1700000000",
        daddr=destination_ip,
        server_name=server_name,
        sport="63782",
        dport="443",
        ja3="whitelisted-client",
        ja3s="whitelisted-server",
    )

    module.process_ssl_event(profileid, ssl_flow, {}, 7)
    assert profileid not in module.habits_per_host
    db.set_evidence.assert_not_called()

    other_flow = Mock(
        spec=SSL,
        uid="other-tls",
        starttime=ssl_flow.starttime,
        daddr="93.184.216.34",
        server_name="other.example.com",
        sport="63783",
        dport="443",
        ja3="other-client",
        ja3s="other-server",
    )
    module.process_ssl_event(profileid, other_flow, {"total_bytes": 1000}, 7)
    module.process_ssl_event(profileid, ssl_flow, {"total_bytes": 2000}, 7)
    host_habits = module.habits_per_host[profileid]
    assert host_habits.known_servers == {"other.example.com"}
    assert host_habits.known_ja3 == {"other-client"}
    assert host_habits.current_hour.ssl_flows == 1

    ssl_flow.starttime = "1700003600"
    module.process_ssl_event(profileid, ssl_flow, {}, 8)
    hourly = db.set_evidence.call_args.args[0]
    assert hourly.detection_details["https_anomaly"]["kind"] == "hourly"
    assert hourly.uid == ["other-tls"]
    assert "1 encrypted connection" in hourly.description
    assert host_habits.current_hour is None
