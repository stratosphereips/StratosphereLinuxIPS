"""Tests for saving and loading what the module learned."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import pytest

from modules.service_anomaly_detector.learned_habits_saver import (
    LearnedHabitsSaver,
)
from modules.service_anomaly_detector.service_connection_reader import (
    ServiceConnection,
)
from tests.module_factory import ModuleFactory
from tests.unit.modules.service_anomaly_detector.test_service_habit_tracker import (
    train,
)
from tests.unit.modules.service_anomaly_detector.test_service_connection_reader import (
    flow,
)


@pytest.mark.parametrize(
    "live,folder", [(True, "permanent"), (False, "")], ids=["live", "offline"]
)
def test_shutdown_saves_last_flows(
    tmp_path: Path, live: bool, folder: str
) -> None:
    """Save the last flows on shutdown, in separate live and offline files.

    Parameters:
        tmp_path: Temporary output directory.
        live: Whether Slips is reading live traffic.
        folder: Folder expected to hold the saved file.
    """
    module = ModuleFactory().create_service_anomaly_detector_obj(
        str(tmp_path), is_live_capture=live, mode="train"
    )
    messages = [
        {
            "data": json.dumps(
                {
                    "twid": "timewindow1",
                    "flow": flow(day, uid=f"saved-{day}-{index}"),
                }
            )
        }
        for day in range(2)
        for index in range(20)
    ]
    with patch(
        "modules.service_anomaly_detector.service_anomaly_detector.utils.drop_root_privs_permanently"
    ):
        module.pre_main()
    with patch.object(module, "get_msg", side_effect=[*messages, None]):
        module.main()
        module.main()
    module.shutdown_gracefully()

    assert module.saver is None
    path = tmp_path / folder / module.name / "baseline.sqlite"
    with closing(LearnedHabitsSaver(path, module.settings)) as saver:
        saved = saver.load_services()
    assert len(saved) == 1
    assert next(iter(saved.values())).all_clients_habits.connection_count == 40


def test_restart_keeps_learned_clients_and_alert_limits(
    tmp_path: Path,
) -> None:
    """Remember learned clients and past alerts after a restart.

    Parameters:
        tmp_path: Temporary directory for the saved file.
    """
    module = ModuleFactory().create_service_anomaly_detector_obj(
        training_hours=24
    )
    train(module)
    connection = ServiceConnection.build_from_zeek_flow(flow(4, uid="first-b"))
    assert module.habit_tracker.check_connection(connection, "service", "b")
    path = tmp_path / "baseline.sqlite"
    with closing(LearnedHabitsSaver(path, module.settings)) as saver:
        saver.save(module.habit_tracker)
    restored = ModuleFactory().create_service_anomaly_detector_obj(
        training_hours=24
    )
    with closing(LearnedHabitsSaver(path, restored.settings)) as saver:
        restored.habit_tracker.restore_saved_services(saver.load_services())
    assert (
        restored.habit_tracker.services[
            "service"
        ].all_clients_habits.connection_count
        == 60
    )
    assert (
        len(
            restored.habit_tracker.services[
                "service"
            ].all_clients_habits.log_durations
        )
        == 60
    )
    repeated = ServiceConnection.build_from_zeek_flow(flow(4, uid="restart-b"))
    assert not restored.habit_tracker.check_connection(
        repeated, "service", "b"
    )
    new = ServiceConnection.build_from_zeek_flow(flow(4, uid="restart-c"))
    assert restored.habit_tracker.check_connection(new, "service", "c")


def test_restart_learns_local_service_missing_clients_again(
    tmp_path: Path,
) -> None:
    """A local service that was saved with an incomplete client list is
    dropped on restart, also from disk. The ports its computer answers on
    are kept.

    Parameters:
        tmp_path: Temporary directory of the saved file.
    """
    module = ModuleFactory().create_service_anomaly_detector_obj(str(tmp_path))
    module.handle_flow(
        {"twid": "timewindow1", "flow": flow(uid="local-training")}
    )
    service_key = next(iter(module.habit_tracker.services))
    module.habit_tracker.services[service_key].is_client_list_complete = False
    path = tmp_path / "permanent" / module.name / "baseline.sqlite"
    with closing(LearnedHabitsSaver(path, module.settings)) as saver:
        saver.save(module.habit_tracker, module.new_service_finder)

    restored = ModuleFactory().create_service_anomaly_detector_obj(
        str(tmp_path)
    )
    with patch(
        "modules.service_anomaly_detector.service_anomaly_detector.utils.drop_root_privs_permanently"
    ):
        restored.pre_main()
    assert service_key not in restored.habit_tracker.services
    assert service_key in restored.habit_tracker.forgotten_keys
    assert any(
        host.ports for host in restored.new_service_finder.hosts.values()
    )
    restored._save_learned_habits(force=True)
    assert service_key not in restored.saver.load_services()
    restored.shutdown_gracefully()


def test_second_writer_is_rejected(tmp_path: Path) -> None:
    """Allow only one writer at a time for the saved file.

    Parameters:
        tmp_path: Temporary directory for the saved file.
    """
    module = ModuleFactory().create_service_anomaly_detector_obj()
    path = tmp_path / "baseline.sqlite"
    with closing(LearnedHabitsSaver(path, module.settings)) as saver:
        with pytest.raises(BlockingIOError):
            LearnedHabitsSaver(path, module.settings)
        train(module)
        saver.save(module.habit_tracker)
    with closing(LearnedHabitsSaver(path, module.settings)) as saver:
        assert "service" in saver.load_services()


def test_live_run_saves_in_its_output_dir_when_another_slips_has_the_file(
    tmp_path: Path,
) -> None:
    """
    A second live slips must not crash when the first one is using the
    file in the permanent dir. It saves in its own output dir instead.

    Parameters:
        tmp_path: output dir of the second slips.
    """
    module = ModuleFactory().create_service_anomaly_detector_obj(
        str(tmp_path), is_live_capture=True
    )
    permanent_file = module._get_database_path()
    with closing(LearnedHabitsSaver(permanent_file, module.settings)):
        with patch(
            "modules.service_anomaly_detector.service_anomaly_detector.utils.drop_root_privs_permanently"
        ):
            module.pre_main()
    with closing(module.saver):
        assert module.saver.path == (
            tmp_path / module.name / permanent_file.name
        )


def test_busy_database_is_saved_later(tmp_path: Path) -> None:
    """Warn once while the database is locked, then save everything later.

    Parameters:
        tmp_path: Temporary directory for the saved file.
    """
    module = ModuleFactory().create_service_anomaly_detector_obj()
    train(module)
    host = module.new_service_finder.record_host_activity(
        "network", "ip:192.0.2.20", "192.0.2.20", flow()["starttime"]
    )
    path = tmp_path / "baseline.sqlite"
    with closing(LearnedHabitsSaver(path, module.settings)) as saver:
        module.saver = saver
        with sqlite3.connect(path) as writer:
            writer.execute("BEGIN IMMEDIATE")
            module._save_learned_habits(force=True)
            module._save_learned_habits(force=True)
            module.print.assert_called_once()
            writer.rollback()
        module._save_learned_habits(force=True)
        assert "service" in saver.load_services()
        assert host in saver.load_hosts()


def test_new_timezone_only_forgets_activity_hours(tmp_path: Path) -> None:
    """Keep learned clients and flow lengths when the timezone changes.

    Parameters:
        tmp_path: Temporary directory for the saved file.
    """
    module = ModuleFactory().create_service_anomaly_detector_obj()
    train(module)
    path = tmp_path / "baseline.sqlite"
    with closing(LearnedHabitsSaver(path, module.settings)) as saver:
        saver.save(module.habit_tracker)
    changed = ModuleFactory().create_service_anomaly_detector_obj(
        timezone="Europe/Prague"
    )
    with closing(LearnedHabitsSaver(path, changed.settings)) as saver:
        service = saver.load_services()["service"]
    assert service.clients["client-a"].connection_count == 60
    assert len(service.clients["client-a"].log_durations) == 60
    assert not service.clients["client-a"].active_half_hours_per_day
    assert service.days_with_connections


def test_lower_client_limit_is_remembered(tmp_path: Path) -> None:
    """Mark the client list as incomplete after a lower limit drops clients.

    Parameters:
        tmp_path: Temporary directory for the saved file.
    """
    module = ModuleFactory().create_service_anomaly_detector_obj(mode="train")
    train(module)
    other = ServiceConnection.build_from_zeek_flow(flow(4, uid="client-b"))
    module.habit_tracker.check_connection(other, "service", "client-b")
    path = tmp_path / "baseline.sqlite"
    with closing(LearnedHabitsSaver(path, module.settings)) as saver:
        saver.save(module.habit_tracker)
    smaller = ModuleFactory().create_service_anomaly_detector_obj(
        max_clients_kept_in_memory=1
    )
    with closing(LearnedHabitsSaver(path, smaller.settings)) as saver:
        smaller.habit_tracker.restore_saved_services(saver.load_services())
        saver.save(smaller.habit_tracker)
        service = saver.load_services()["service"]
    assert len(service.clients) == 1
    assert not service.is_client_list_complete


@pytest.mark.parametrize(
    "table,loader",
    [("services", "load_services"), ("host_services", "load_hosts")],
)
def test_broken_saved_data_is_reported_and_kept(
    tmp_path: Path, table: str, loader: str
) -> None:
    """Raise an error on unreadable saved data without overwriting it.

    Parameters:
        tmp_path: Temporary directory for the saved file.
        table: Table holding the broken record.
        loader: Name of the method that reads the table.
    """
    module = ModuleFactory().create_service_anomaly_detector_obj()
    path = tmp_path / "baseline.sqlite"
    with closing(LearnedHabitsSaver(path, module.settings)) as saver:
        saver.connection.execute(
            f"INSERT INTO {table} VALUES ('bad', 1, '{{')"
        )
        saver.connection.commit()
        with pytest.raises(ValueError):
            getattr(saver, loader)()
        assert (
            saver.connection.execute(f"SELECT data FROM {table}").fetchone()[0]
            == "{"
        )
