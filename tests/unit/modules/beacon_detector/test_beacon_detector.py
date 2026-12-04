"""Module integration, evidence direction and network identity tests."""

import sqlite3
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from modules.beacon_detector.c2_pattern_scorer import C2PatternScorer
from modules.beacon_detector.connection_history_saver import (
    ConnectionHistorySaver,
)
from modules.beacon_detector.repeating_connection_finder import (
    ConnectionMeasurements,
)
from slips_files.core.structures.evidence import EvidenceType, ThreatLevel
from tests.module_factory import ModuleFactory


def payload(index: int) -> dict:
    """Create an original-direction established flow event.

    Parameters:
        index: Unique flow number.

    Returns:
        Slips flow publication crossing time windows.
    """
    return {
        "profileid": "profile_192.168.1.2",
        "twid": f"timewindow{1 + index // 10}",
        "flow": {
            "type_": "conn",
            "uid": f"uid-{index}",
            "starttime": 1700000000 + index * 60,
            "dur": 0.2,
            "saddr": "192.168.1.2",
            "daddr": "8.8.8.8",
            "dport": 443,
            "proto": "tcp",
            "state": "SF",
            "sbytes": 386,
            "dbytes": 115,
            "spkts": 5,
            "dpkts": 5,
        },
    }


@pytest.mark.parametrize(
    "history,accepted",
    [
        ("AdDTafF", False),
        ("^AdDTafF", False),
        ("ShA^Dd", False),
        ("ShADadFf", True),
        ("^ShADadFf", True),
        ("H^SADadFf", True),
    ],
)
def test_tcp_direction_does_not_invent_beacon_clients(
    history: str, accepted: bool
) -> None:
    """Keep ongoing sessions out of endpoint learning without losing valid flips.

    Parameters:
        history: Zeek packet history in observation order.
        accepted: Whether the final source has supported client direction.
    """
    module = ModuleFactory().create_beacon_detector_obj()
    flow = {**payload(0)["flow"], "history": history}
    observation = ConnectionMeasurements.from_flow(flow)
    assert (observation is not None) is accepted
    if observation:
        assert (observation.src, observation.dst, observation.port) == (
            flow["saddr"],
            flow["daddr"],
            flow["dport"],
        )
    assert module.connection_finder.checked_histories == {}


@pytest.mark.parametrize("malicious", [False, True])
def test_evidence_direction_and_provenance(malicious: bool) -> None:
    """Evidence direction and provenance.

    Parameters:
        malicious: Whether the mock model identifies a C2 pattern.
    """
    module = ModuleFactory().create_beacon_detector_obj()
    module.is_running_non_stop = False
    if malicious:
        module.c2_scorer = Mock(
            minimum_threshold=0.5, version="test", protocols=["tcp"]
        )
        module.c2_scorer.score.return_value = 0.999
    for i in range(32):
        module.check_conn_flow(payload(i))
        mirror = payload(i)
        mirror["profileid"] = "profile_8.8.8.8"
        module.check_conn_flow(mirror)
    assert module.db.set_evidence.call_count == 1
    evidence = module.db.set_evidence.call_args.args[0]
    assert evidence.profile.ip == "192.168.1.2"
    assert evidence.evidence_type == (
        EvidenceType.SUSPECTED_C2_CHANNEL
        if malicious
        else EvidenceType.PERIODIC_CONNECTION
    )
    assert evidence.threat_level == (ThreatLevel.LOW if malicious else ThreatLevel.INFO)
    assert "60.000s" in evidence.description
    assert 12 <= len(evidence.uid) <= 32
    assert evidence.timewindow.number == 2
    assert len(module.connection_finder.checked_histories) == 1


def test_network_change_packet_time_and_broadcast() -> None:
    """Network change packet time and broadcast."""
    module = ModuleFactory().create_beacon_detector_obj()
    flow = payload(0)["flow"]
    observation = ConnectionMeasurements.from_flow(flow)
    first = module._get_network_id(observation, flow)
    module.network_state_cache.clear()
    module.db.get_network_state.return_value = {
        "gateway_mac": "aa:bb:cc:00:00:02",
        "local_network": "192.168.1.0/24",
        "changed_at": 1700001000,
        "history": [
            {
                "gateway_mac": "aa:bb:cc:dd:ee:ff",
                "local_network": "192.168.1.0/24",
                "changed_at": 0,
            }
        ],
    }
    assert module._get_network_id(observation, flow) == first
    later = ConnectionMeasurements.from_flow({**flow, "starttime": 1700002000})
    assert module._get_network_id(later, flow) != first
    broadcast = ConnectionMeasurements.from_flow({**flow, "daddr": "192.168.1.255"})
    assert module._get_network_id(broadcast, flow) is None


def test_pre_main_and_subscribe(tmp_path: Path) -> None:
    """Pre main and subscribe.

    Parameters:
        tmp_path: Isolated test directory.
    """
    module = ModuleFactory().create_beacon_detector_obj(output_dir=str(tmp_path))
    module.subscribe_to_channels()
    assert [call.args[0] for call in module.db.subscribe.call_args_list] == [
        "new_flow",
        "new_packet_timing",
    ]
    assert set(module.channels) == {"new_flow", "new_packet_timing"}
    module.channel_tracker = module.init_channel_tracker()
    module.db.get_message.return_value = None
    module.get_msg("new_flow")
    module.db.get_message.assert_called_once_with(module.channels["new_flow"])
    with patch(
        "modules.beacon_detector.beacon_detector.utils.drop_root_privs_permanently"
    ):
        module.pre_main()
    assert isinstance(module.c2_scorer, C2PatternScorer)
    module.shutdown_gracefully()


@pytest.mark.parametrize("is_running_non_stop", [True, False])
def test_store_location_depends_on_live_input(
    tmp_path: Path, is_running_non_stop: bool
) -> None:
    """Live runs save channels in the permanent dir, file runs in the output dir.

    Parameters:
        tmp_path: Isolated test directory.
        is_running_non_stop: Whether the module reads live traffic.
    """
    output_dir = tmp_path / "output"
    permanent_dir = tmp_path / "permanent"
    module = ModuleFactory().create_beacon_detector_obj(output_dir=str(output_dir))
    module.is_running_non_stop = is_running_non_stop
    with patch(
        "modules.beacon_detector.beacon_detector.utils.drop_root_privs_permanently"
    ), patch(
        "modules.beacon_detector.beacon_detector.get_this_filepath_inside_permanent_dir",
        side_effect=lambda name: str(permanent_dir / name),
    ):
        module.pre_main()
    expected_root = permanent_dir if is_running_non_stop else output_dir
    assert (expected_root / module.name / "channels.sqlite").exists()
    module.shutdown_gracefully()


def test_second_live_run_saves_histories_in_its_output_dir(
    tmp_path: Path,
) -> None:
    """A live run must still start while another slips holds the permanent file.

    Parameters:
        tmp_path: Isolated test directory.
    """
    output_dir = tmp_path / "output"
    permanent_dir = tmp_path / "permanent"
    module = ModuleFactory().create_beacon_detector_obj(output_dir=str(output_dir))
    other_run_saver = ConnectionHistorySaver(
        permanent_dir / module.name / "channels.sqlite"
    )
    with patch(
        "modules.beacon_detector.beacon_detector.utils.drop_root_privs_permanently"
    ), patch(
        "modules.beacon_detector.beacon_detector.get_this_filepath_inside_permanent_dir",
        side_effect=lambda name: str(permanent_dir / name),
    ):
        module.pre_main()
    assert (output_dir / module.name / "channels.sqlite").exists()
    module.shutdown_gracefully()
    other_run_saver.close()


def test_continuing_reports_grow_logarithmically_and_allow_c2_upgrade() -> None:
    """Reduce repeated findings and classifications without delaying a checked C2 upgrade."""
    module = ModuleFactory().create_beacon_detector_obj()
    module.is_running_non_stop = False
    module.c2_scorer = Mock(minimum_threshold=0.5, version="test", protocols=["tcp"])
    module.c2_scorer.score.return_value = 0.0
    for i in range(10032):
        module.check_conn_flow(payload(i))
    records = [call.args[0] for call in module.db.set_evidence.call_args_list]
    assert [
        record.detection_details["beaconing"]["connections"] for record in records
    ] == [12, 108, 1004, 10028]
    assert len(records) == 4
    assert module.c2_scorer.score.call_count < 320
    assert all(len(record.uid) <= 32 for record in records)
    assert records[-1].detection_details["beaconing"]["window_connections"] == 128
    assert "Continuing" in records[-1].description
    module.c2_scorer.score.return_value = 0.999
    for i in range(10032, 10064):
        module.check_conn_flow(payload(i))
    upgrade = module.db.set_evidence.call_args.args[0]
    assert upgrade.evidence_type == EvidenceType.SUSPECTED_C2_CHANNEL
    assert not upgrade.detection_details["beaconing"]["continuation"]


def test_capacity_notice_requires_new_evictions() -> None:
    """A historical eviction count cannot repeat warnings on quiet checkpoints."""
    module = ModuleFactory().create_beacon_detector_obj()
    module.history_saver = Mock()
    module.connection_finder.dropped_checked_histories = 410
    with patch(
        "modules.beacon_detector.beacon_detector.time.monotonic",
        return_value=100,
    ):
        module._save_histories(force=True)
    assert module.print.call_count == 1
    with patch(
        "modules.beacon_detector.beacon_detector.time.monotonic",
        return_value=200,
    ):
        module._save_histories(force=True)
    assert module.print.call_count == 1
    module.connection_finder.dropped_checked_histories += 1
    with patch(
        "modules.beacon_detector.beacon_detector.time.monotonic",
        return_value=300,
    ):
        module._save_histories(force=True)
    assert module.print.call_count == 2
    assert "1 checked histories dropped" in module.print.call_args.args[0]


@pytest.mark.parametrize("code", [None, 5, 517])
@pytest.mark.parametrize(
    "factory_name,saver_name,save_method",
    [
        ("create_beacon_detector_obj", "history_saver", "_save_histories"),
        ("create_service_anomaly_obj", "store", "_checkpoint"),
    ],
)
def test_busy_database_on_save_is_reported_and_shutdown_closes(
    code: int | None, factory_name: str, saver_name: str, save_method: str
) -> None:
    """A busy database must not stop the module or leave the file open.

    Parameters:
        code: SQLite busy code, absent on Python 3.10.
        factory_name: ModuleFactory method that creates the detector.
        saver_name: Attribute of the module that writes to disk.
        save_method: Method of the module that saves to disk.
    """
    module = getattr(ModuleFactory(), factory_name)()
    error = sqlite3.OperationalError("database is locked")
    if code is not None:
        error.sqlite_errorcode = code
    saver = Mock()
    saver.save.side_effect = error
    setattr(module, saver_name, saver)
    getattr(module, save_method)(force=True)
    assert module.print.called
    module.shutdown_gracefully()
    saver.close.assert_called_once()
