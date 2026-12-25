# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
from unittest.mock import Mock, patch
import sys
from pathlib import Path

import pytest

from modules.supported_module_names import Modules
from slips_files.common.parsers.arg_parser import (
    ArgumentParser,
    get_web_port_override,
)
from slips_files.common.parsers.config_parser import ConfigParser
from slips_files.common.input_type import InputType
from slips_files.core.structures.evidence import EvidenceType
from tests.module_factory import ModuleFactory


@pytest.mark.parametrize(
    "cli_port",
    [
        # no --web-port, the port of slips.yaml is used
        None,
        # the smallest and the largest valid ports
        1,
        65535,
    ],
)
def test_web_port_flag_wins_over_slips_yaml_and_leaves_the_file_unchanged(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    cli_port: int | None,
) -> None:
    """
    --web-port is used instead of the port in slips.yaml, and slips.yaml is
    never edited, so several runs can share one config file.
    """
    _factory = ModuleFactory()
    config_file = tmp_path / "slips.yaml"
    config_text = "web_interface:\n  enabled: true\n  port: 55005\n"
    config_file.write_text(config_text)
    arguments = ["slips.py", "-c", str(config_file), "-m"]
    if cli_port is not None:
        arguments.extend(["--web-port", str(cli_port)])
    monkeypatch.setattr(sys, "argv", arguments)
    monkeypatch.setattr(ConfigParser, "_instance", None)

    parser = ConfigParser()

    assert parser.web_interface_port == (
        55005 if cli_port is None else cli_port
    )
    assert parser.get_args().web_port == cli_port
    assert parser.web_interface_enabled()
    assert config_file.read_text() == config_text


@pytest.mark.parametrize(
    "cli_port, expected",
    [
        # no --web-port: the free port the run picked wins over slips.yaml
        (None, 55007),
        # --web-port always wins
        (55020, 55020),
    ],
)
def test_free_port_picked_by_the_run_wins_over_slips_yaml(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    cli_port: int | None,
    expected: int,
) -> None:
    """
    When the configured web port was busy, every module of the run reads
    the free port that was picked, unless --web-port was given.
    """
    _factory = ModuleFactory()
    config_file = tmp_path / "slips.yaml"
    config_file.write_text("web_interface:\n  port: 55005\n")
    arguments = ["slips.py", "-c", str(config_file), "-m"]
    if cli_port is not None:
        arguments.extend(["--web-port", str(cli_port)])
    monkeypatch.setattr(sys, "argv", arguments)
    monkeypatch.setenv("SLIPS_AUTO_WEB_PORT", "55007")
    monkeypatch.setattr(ConfigParser, "_instance", None)

    assert ConfigParser().web_interface_port == expected


@pytest.mark.parametrize(
    "invalid_port",
    [
        # below and above the valid range
        "0",
        "65536",
        # not a number
        "abc",
    ],
)
def test_invalid_web_port_flag_stops_slips_with_a_usage_error(
    invalid_port: str,
) -> None:
    """
    A --web-port that is not a number from 1 to 65535 stops slips with a
    usage error, in the early lookup of the port and in the full argument
    parser.
    """
    _factory = ModuleFactory()
    with pytest.raises(SystemExit) as error:
        get_web_port_override(["--web-port", invalid_port])
    assert error.value.code == 2

    arguments = ["slips.py", "--web-port", invalid_port]
    with patch.object(sys, "argv", arguments):
        with pytest.raises(SystemExit) as error:
            ArgumentParser().parse_arguments()
    assert error.value.code == 2


@pytest.mark.parametrize(
    "value,expected", [(30, 30), (7, 7), ("60", 60), (0, 30), ("invalid", 30)]
)
def test_detection_archive_retention_is_configurable(
    value: object, expected: int
) -> None:
    """Validate the configured monthly archive age and invalid-value fallback.

    Parameters:
        value: Configured archive retention.
        expected: Validated number of days.
    """
    _factory = ModuleFactory()
    parser = ConfigParser.__new__(ConfigParser)
    parser.config = {"detection_history": {"archive_retention_days": value}}
    assert parser.detection_history_policy()["archive_retention_days"] == expected
    assert (
        parser.detection_history_policy({"archive_retention_days": value})[
            "archive_retention_days"
        ]
        == expected
    )


def test_evidence_signal_default_falls_back_to_pamp():
    parser = ConfigParser.__new__(ConfigParser)
    parser.config = {"EvidenceSignals": {"default_signal": "invalid"}}

    assert parser.evidence_signal_default() == "PAMP"


def test_evidence_signal_overrides_sanitizes_values():
    parser = object.__new__(ConfigParser)
    parser.config = {
        "EvidenceSignals": {
            "overrides": {
                "anomalous_flow": "DAMP",
                "malicious_flow": "damp",
                "ssh_successful": "PAMP",
                "bad_type": "invalid",
                123: "DAMP",
            }
        }
    }

    assert parser.evidence_signal_overrides() == {
        "ANOMALOUS_FLOW": "DAMP",
        "MALICIOUS_FLOW": "DAMP",
        "SSH_SUCCESSFUL": "PAMP",
    }


def test_t_cell_config_defaults():
    parser = ConfigParser.__new__(ConfigParser)
    parser.config = {}

    assert parser.t_cell_enabled() is True
    assert parser.t_cell_create_log_file() is True
    assert parser.t_cell_log_colors() is True
    assert parser.t_cell_log_verbosity() == 1
    assert parser.t_cell_decision_trace_mode() == 0
    assert parser.t_cell_decision_trace_file() == "t_cell_trace.jsonl"
    assert parser.t_cell_decision_trace_max_evidence() == 10
    assert parser.t_cell_store_dir() == "output/t_cell"
    assert parser.t_cell_persistent_store_dir() == ""
    assert parser.t_cell_observation_retention_seconds() == 604800
    assert parser.t_cell_anergy_ttl_seconds() == 21600
    assert parser.t_cell_related_lookback_seconds() == 3600
    assert parser.t_cell_related_pamps_saturation() == 5
    assert parser.t_cell_danger_saturation() == 2.5
    assert parser.t_cell_damp_danger_weight() == 1.5
    assert parser.t_cell_co_stimulation_threshold() == 0.65
    assert parser.t_cell_co_stimulation_weights() == {
        "confidence": 0.35,
        "related_pamps": 0.25,
        "danger": 0.40,
    }
    assert parser.t_cell_novelty_window_seconds() == 86400
    assert parser.t_cell_context_recent_window_seconds() == 1800
    assert parser.t_cell_effector_threshold() == 0.70
    assert parser.t_cell_effector_min_related_count() == 4
    assert parser.t_cell_effector_cooldown_seconds() == 1800
    assert parser.t_cell_memory_threshold() == 0.60
    assert parser.t_cell_memory_trend_ratio_max() == 0.60
    assert parser.t_cell_memory_min_related_count() == 3
    assert parser.t_cell_simulate_effector_without_blocking() is True


def test_t_cell_config_sanitization():
    parser = ConfigParser.__new__(ConfigParser)
    parser.config = {
        "t_cell": {
            "enabled": "true",
            "create_log_file": "false",
            "log_colors": "false",
            "log_verbosity": "debug",
            "decision_trace_mode": "all",
            "decision_trace_file": " ",
            "decision_trace_max_evidence": "bad",
            "store_dir": "",
            "persistent_store_dir": " /tmp/tcell ",
            "observation_retention_seconds": "bad",
            "anergy_ttl_seconds": -2,
            "related_lookback_seconds": "bad",
            "related_pamps_saturation": "bad",
            "danger_saturation": 0,
            "damp_danger_weight": -5,
            "co_stimulation_threshold": "bad",
            "co_stimulation_weights": {
                "confidence": 0,
                "related_pamps": 0,
                "danger": 0,
            },
            "novelty_window_seconds": "bad",
            "context_recent_window_seconds": 0,
            "effector_threshold": 2,
            "effector_min_related_count": "bad",
            "effector_cooldown_seconds": "bad",
            "memory_threshold": "bad",
            "memory_trend_ratio_max": "bad",
            "memory_min_related_count": "bad",
            "simulate_effector_without_blocking": "false",
        }
    }

    assert parser.t_cell_enabled() is True
    assert parser.t_cell_create_log_file() is False
    assert parser.t_cell_log_colors() is False
    assert parser.t_cell_log_verbosity() == 3
    assert parser.t_cell_decision_trace_mode() == 2
    assert parser.t_cell_decision_trace_file() == "t_cell_trace.jsonl"
    assert parser.t_cell_decision_trace_max_evidence() == 10
    assert parser.t_cell_store_dir() == "output/t_cell"
    assert parser.t_cell_persistent_store_dir() == "/tmp/tcell"
    assert parser.t_cell_observation_retention_seconds() == 604800
    assert parser.t_cell_anergy_ttl_seconds() == 0
    assert parser.t_cell_related_lookback_seconds() == 3600
    assert parser.t_cell_related_pamps_saturation() == 5
    assert parser.t_cell_danger_saturation() == 0.01
    assert parser.t_cell_damp_danger_weight() == 0.0
    assert parser.t_cell_co_stimulation_threshold() == 0.65
    assert parser.t_cell_co_stimulation_weights() == {
        "confidence": 0.35,
        "related_pamps": 0.25,
        "danger": 0.40,
    }
    assert parser.t_cell_novelty_window_seconds() == 86400
    assert parser.t_cell_context_recent_window_seconds() == 1
    assert parser.t_cell_effector_threshold() == 1.0
    assert parser.t_cell_effector_min_related_count() == 4
    assert parser.t_cell_effector_cooldown_seconds() == 1800
    assert parser.t_cell_memory_threshold() == 0.60
    assert parser.t_cell_memory_trend_ratio_max() == 0.60
    assert parser.t_cell_memory_min_related_count() == 3
    assert parser.t_cell_simulate_effector_without_blocking() is False


def test_get_disabled_modules_tracks_t_cell_enablement():
    parser = ConfigParser.__new__(ConfigParser)
    parser.config = {
        "modules": {"disable": ["template"]},
        "llm_proxy": {"enabled": True},
        "regex_generator": {"enabled": True},
        "t_cell": {"enabled": False},
    }

    disabled = parser.get_disabled_modules(InputType.PCAP)
    assert Modules.T_CELL in disabled

    parser.config["t_cell"]["enabled"] = True
    disabled = parser.get_disabled_modules(InputType.PCAP)
    assert Modules.T_CELL not in disabled


@pytest.mark.parametrize(
    "settings, expected",
    [
        (
            {
                "enabled": "yes",
                "window_seconds": 60,
                "wait_windows": 2,
                "lookback_windows": 0,
                "ignored_modules": ["http_analyzer", " "],
            },
            (True, 60.0, 2, 0, ["http_analyzer"]),
        ),
        (
            {
                "enabled": "maybe",
                "window_seconds": 0,
                "wait_windows": -1,
                "lookback_windows": "many",
                "ignored_modules": "http_analyzer",
            },
            (False, 300.0, 1, 1, []),
        ),
        ({}, (False, 300.0, 1, 1, [])),
    ],
)
def test_flow_labeler_settings_fall_back_to_defaults(
    settings: dict, expected: tuple
) -> None:
    """Missing or invalid flow_labeler settings fall back to the defaults."""
    _module_factory = ModuleFactory()
    parser = ConfigParser.__new__(ConfigParser)
    parser.config = {"flow_labeler": settings}

    assert (
        parser.flow_labeler_enabled(),
        parser.flow_labeler_window_seconds(),
        parser.flow_labeler_wait_windows(),
        parser.flow_labeler_lookback_windows(),
        parser.flow_labeler_ignored_modules(),
    ) == expected


@pytest.mark.parametrize(
    "settings, expected",
    [
        (
            {
                "merge_rule": " Trust_Weighted ",
                "learning_rate": "0.1",
                "local_training_epochs": 20,
                "finetune_epochs": 0,
            },
            ("trust_weighted", 0.1, 20, 0),
        ),
        (
            {
                "merge_rule": "mean_with_closest",
                "learning_rate": 0,
                "local_training_epochs": -1,
                "finetune_epochs": "many",
            },
            ("average", 0.015, 15, 5),
        ),
        ({}, ("average", 0.015, 15, 5)),
    ],
)
def test_federated_nn_detector_settings_fall_back_to_defaults(
    settings: dict, expected: tuple
) -> None:
    """Missing or invalid federated_nn_detector settings fall back to the
    defaults."""
    _module_factory = ModuleFactory()
    parser = ConfigParser.__new__(ConfigParser)
    parser.config = {"federated_nn_detector": settings}

    assert (
        parser.federated_nn_merge_rule(),
        parser.federated_nn_learning_rate(),
        parser.federated_nn_local_training_epochs(),
        parser.federated_nn_finetune_epochs(),
    ) == expected


@patch(
    "slips_files.common.parsers.config_parser.sys.argv",
    ["slips.py", "-im", "cyst"],
)
def test_reading_flows_from_cyst_matches_supported_module_name() -> None:
    """Test CYST input detection uses the shared supported module name."""
    parser = ConfigParser.__new__(ConfigParser)

    assert parser.reading_flows_from_cyst() is True


@pytest.mark.parametrize("section", ["ml_linear_model", "ml_online_model"])
def test_ml_module_enable_logs_uses_configured_or_default_value(
    section: str,
) -> None:
    """Test ML log configuration accepts both explicit and default values."""
    module_factory = ModuleFactory()
    assert module_factory is not None

    parser = ConfigParser.__new__(ConfigParser)
    parser.config = {section: {"create_performance_metrics_log_files": "true"}}
    assert parser.ml_module_enable_logs(section) is True

    parser.config = {}
    assert parser.ml_module_enable_logs(section) is False


@pytest.mark.parametrize(
    "configured, expected",
    [
        (True, True),
        (False, False),
        ("yes", True),
        ("off", False),
    ],
)
def test_web_interface_enabled(configured: object, expected: bool) -> None:
    parser = object.__new__(ConfigParser)
    parser.read_configuration = Mock(return_value=configured)

    assert parser.web_interface_enabled() is expected
    parser.read_configuration.assert_called_once_with("web_interface", "enabled", True)


@pytest.mark.parametrize(
    "configured, expected",
    [
        ("localhost", "localhost"),
        ("interface", "interface"),
        ("INTERFACE", "interface"),
        ("all", "localhost"),
        (None, "localhost"),
    ],
)
def test_web_interface_bind(configured: object, expected: str) -> None:
    """Accept only the two bounded web listen modes.

    Parameters:
        configured: Value read from the YAML file.
        expected: Normalized safe mode.
    """
    _module_factory = ModuleFactory()
    parser = object.__new__(ConfigParser)
    parser.read_configuration = Mock(return_value=configured)

    assert parser.web_interface_bind == expected
    parser.read_configuration.assert_called_once_with(
        "web_interface", "bind", "localhost"
    )


@pytest.mark.parametrize(
    "configured, expected",
    [
        (True, True),
        (False, False),
        ("yes", True),
        ("off", False),
        (None, False),
    ],
)
def test_web_interface_require_password(configured: object, expected: bool) -> None:
    parser = object.__new__(ConfigParser)
    parser.read_configuration = Mock(return_value=configured)

    assert parser.web_interface_require_password() is expected
    parser.read_configuration.assert_called_once_with(
        "web_interface", "require_password", True
    )


def test_web_interface_require_password_defaults_to_true_when_unset() -> None:
    """Unset config must stay secure-by-default: password required."""
    parser = object.__new__(ConfigParser)
    parser.config = {}

    assert parser.web_interface_require_password() is True


@pytest.mark.parametrize(
    "setting, value, expected",
    [
        ("listen_port", "7777", 7777),
        ("listen_port", "invalid", 6668),
    ],
)
def test_local_p2p_connection_settings(setting: str, value, expected) -> None:
    """Parse the dedicated P2P listener port setting."""
    _module_factory = ModuleFactory()
    parser = object.__new__(ConfigParser)
    parser.config = {"local_p2p": {setting: value}}
    readers = {
        "listen_port": parser.p2p_listen_port,
    }

    assert readers[setting]() == expected


@pytest.mark.parametrize(
    "settings,expected",
    [
        ({}, (True, 24, 30)),
        (
            {"enabled": False, "ordinary_hours": 72, "linked_days": 1},
            (False, 72, 3),
        ),
        (
            {"ordinary_hours": "bad", "linked_days": 9000},
            (True, 24, 30),
        ),
    ],
)
def test_flow_retention_policy_bounds_settings(
    settings: dict, expected: tuple[bool, int, int]
) -> None:
    """Reject unsafe settings and keep linked flows at least as long.

    Parameters:
        settings: User flow retention YAML values.
        expected: Sanitized enable and ages.
    """
    _module_factory = ModuleFactory()
    parser = object.__new__(ConfigParser)
    parser.config = {"flow_retention": settings}

    policy = parser.flow_retention_policy()

    assert policy["size_min_age_minutes"] == 60

    assert (
        tuple(
            policy[key]
            for key in (
                "enabled",
                "ordinary_hours",
                "linked_days",
            )
        )
        == expected
    )


@pytest.mark.parametrize(
    "configured_value,expected",
    [(True, True), (False, False), ("true", False), (None, False)],
)
def test_is_beacon_detector_enabled_accepts_only_a_real_boolean(
    configured_value: object, expected: bool
) -> None:
    """beacon_detector.enabled: "true" (a string) must not turn the module on."""
    parser = object.__new__(ConfigParser)
    with patch.object(parser, "read_configuration", return_value=configured_value):
        assert parser.is_beacon_detector_enabled() is expected


@pytest.mark.parametrize(
    "config,expected",
    [
        ({"beaconing": {"enabled": False}}, False),
        ({"beaconing": {"enabled": True}}, True),
        ({}, True),
        # the new section wins over the old one
        (
            {
                "beacon_detector": {"enabled": True},
                "beaconing": {"enabled": False},
            },
            True,
        ),
        (
            {
                "beacon_detector": {"enabled": False},
                "beaconing": {"enabled": True},
            },
            False,
        ),
    ],
)
def test_is_beacon_detector_enabled_reads_the_old_beaconing_section(
    config: dict, expected: bool
) -> None:
    """slips.yaml files written before the rename must keep working."""
    parser = object.__new__(ConfigParser)
    parser.config = config
    assert parser.is_beacon_detector_enabled() is expected


@pytest.mark.parametrize(
    "configured_names,expected_types",
    [
        (["HTTP_IP_HOST"], [EvidenceType.HTTP_IP_HOST]),
        # old spelling used in older configs
        (["ConnectionWithoutDNS"], [EvidenceType.CONNECTION_WITHOUT_DNS]),
        # old name of an evidence type
        (["INCOMPATIBLE_CN"], [EvidenceType.TLS_PROVIDER_IMPERSONATION]),
        (["NOT_AN_EVIDENCE_TYPE"], []),
        ("[]", []),
    ],
)
def test_disabled_detections_returns_evidence_types(
    configured_names: object, expected_types: list
) -> None:
    """slips compares evidence types, so names from the config must match."""
    _factory = ModuleFactory()
    parser = ConfigParser.__new__(ConfigParser)
    parser.config = {
        "DisabledAlerts": {"disabled_detections": configured_names}
    }

    assert parser.disabled_detections() == expected_types


@pytest.mark.parametrize(
    "capture_arguments,live,expected_enabled_module", [
        (["-f", __file__], False, Modules.LEAK_DETECTOR),
        (["-i", "en0"], True, Modules.P2P_TRUST),
        (["--interface=en0"], True, Modules.P2P_TRUST),
    ],
)
@pytest.mark.parametrize("profile_name", ["lite", "ml-lite"])
def test_profile_uses_lite_defaults_and_keeps_user_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capture_arguments: list[str], live: bool, expected_enabled_module: Modules,
    profile_name: str,
) -> None:
    """Check that the CLI selects the expected modules without saving changes."""
    _factory = ModuleFactory()
    configuration_path = tmp_path / "slips.yaml"
    original_yaml = """
parameters:
  permanent_dir: private-state
  analysis_direction: all
local_p2p:
  listen_port: 16668
  catch_up:
    enabled: true
modules:
  disable: [arp]
"""
    configuration_path.write_text(original_yaml)
    monkeypatch.setattr(
        sys, "argv",
        ["slips.py", "-c", str(configuration_path), "--profile", profile_name, *capture_arguments],
    )
    monkeypatch.setattr(ConfigParser, "_instance", None)
    configuration_parser = ConfigParser()

    disabled_modules = configuration_parser.read_configuration("modules", "disable", [])
    assert configuration_parser.is_lite_live_capture is live
    assert configuration_parser.permanent_dir() == "private-state"
    assert configuration_parser.read_configuration("parameters", "analysis_direction", "") == "all"
    assert configuration_parser.use_local_p2p() is live
    assert configuration_parser.read_configuration("local_p2p", "listen_port", 0) == 16668
    assert not configuration_parser.read_configuration("local_p2p", "catch_up", {})["enabled"]
    assert Modules.ARP.value in disabled_modules
    assert (Modules.ML_LINEAR_MODEL.value not in disabled_modules) is (profile_name == "ml-lite")
    assert (Modules.P2P_TRUST.value not in disabled_modules) is live
    assert expected_enabled_module.value not in disabled_modules
    assert configuration_path.read_text() == original_yaml


@pytest.mark.parametrize("arguments", [
    ["--profile", "lite"],
    ["--profile", "lite", "-f", __file__, "-i", "en0"],
    ["--profile", "lite", "-ap", "wlan0,eth0"],
    ["--profile", "lite", "-i", "en0", "-p"],
    ["--profile", "lite", "-i", "en0", "-g", "zeek"],
    ["--profile", "ml-lite"],
])
def test_profile_rejects_incompatible_flags(
    monkeypatch: pytest.MonkeyPatch, arguments: list[str]
) -> None:
    """Reject incompatible profiles before Slips prepares the run."""
    _factory = ModuleFactory()
    monkeypatch.setattr(sys, "argv", ["slips.py", *arguments])
    with pytest.raises(SystemExit) as error:
        ArgumentParser().parse_arguments()
    assert error.value.code == 2
