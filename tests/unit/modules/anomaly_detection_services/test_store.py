"""Tests for saving and loading what the service detector learned."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import pytest

from modules.anomaly_detection_services.store import BaselineStore
from modules.anomaly_detection_services.models import Observation
from tests.module_factory import ModuleFactory
from tests.unit.modules.anomaly_detection_services.test_baseline import train
from tests.unit.modules.anomaly_detection_services.test_models import flow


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
    module = ModuleFactory().create_service_anomaly_obj(
        str(tmp_path), mode="train"
    )
    module.live = live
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
        "modules.anomaly_detection_services.anomaly_detection_services.utils.drop_root_privs_permanently"
    ):
        module.pre_main()
    with patch.object(module, "get_msg", side_effect=[*messages, None]):
        module.main()
        module.main()
    module.shutdown_gracefully()

    assert module.store is None
    path = tmp_path / folder / module.name / "baseline.sqlite"
    with closing(BaselineStore(path, module.settings)) as store:
        saved = store.load()
    assert len(saved) == 1
    assert next(iter(saved.values())).summary.count == 40


def test_restart_keeps_learned_clients_and_alert_limits(
    tmp_path: Path,
) -> None:
    """Remember learned clients and past alerts after a restart.

    Parameters:
        tmp_path: Temporary directory for the saved file.
    """
    module = ModuleFactory().create_service_anomaly_obj(training_hours=24)
    train(module)
    observation = Observation.from_zeek(flow(4, uid="first-b"))
    assert module.detector.process(observation, "service", "b")
    path = tmp_path / "baseline.sqlite"
    with closing(BaselineStore(path, module.settings)) as store:
        store.save(module.detector)
    restored = ModuleFactory().create_service_anomaly_obj(training_hours=24)
    with closing(BaselineStore(path, restored.settings)) as store:
        restored.detector.restore(store.load())
    assert restored.detector.services["service"].summary.count == 60
    assert len(restored.detector.services["service"].summary.durations) == 60
    repeated = Observation.from_zeek(flow(4, uid="restart-b"))
    assert not restored.detector.process(repeated, "service", "b")
    new = Observation.from_zeek(flow(4, uid="restart-c"))
    assert restored.detector.process(new, "service", "c")


def test_second_writer_is_rejected(tmp_path: Path) -> None:
    """Allow only one writer at a time for the saved file.

    Parameters:
        tmp_path: Temporary directory for the saved file.
    """
    module = ModuleFactory().create_service_anomaly_obj()
    path = tmp_path / "baseline.sqlite"
    with closing(BaselineStore(path, module.settings)) as store:
        with pytest.raises(BlockingIOError):
            BaselineStore(path, module.settings)
        train(module)
        store.save(module.detector)
    with closing(BaselineStore(path, module.settings)) as store:
        assert "service" in store.load()


def test_busy_database_is_saved_later(tmp_path: Path) -> None:
    """Warn once while the database is locked, then save everything later.

    Parameters:
        tmp_path: Temporary directory for the saved file.
    """
    module = ModuleFactory().create_service_anomaly_obj()
    train(module)
    host = module.host_inventory.observe_host(
        "network", "ip:192.0.2.20", "192.0.2.20", flow()["starttime"]
    )
    path = tmp_path / "baseline.sqlite"
    with closing(BaselineStore(path, module.settings)) as store:
        module.store = store
        with sqlite3.connect(path) as writer:
            writer.execute("BEGIN IMMEDIATE")
            module._checkpoint(force=True)
            module._checkpoint(force=True)
            module.print.assert_called_once()
            writer.rollback()
        module._checkpoint(force=True)
        assert "service" in store.load()
        assert host in store.load_hosts()


def test_new_timezone_only_forgets_activity_hours(tmp_path: Path) -> None:
    """Keep learned clients and flow lengths when the timezone changes.

    Parameters:
        tmp_path: Temporary directory for the saved file.
    """
    module = ModuleFactory().create_service_anomaly_obj()
    train(module)
    path = tmp_path / "baseline.sqlite"
    with closing(BaselineStore(path, module.settings)) as store:
        store.save(module.detector)
    changed = ModuleFactory().create_service_anomaly_obj(
        timezone="Europe/Prague"
    )
    with closing(BaselineStore(path, changed.settings)) as store:
        service = store.load()["service"]
    assert service.clients["client-a"].count == 60
    assert len(service.clients["client-a"].durations) == 60
    assert not service.clients["client-a"].activity
    assert service.training_days


def test_lower_client_limit_is_remembered(tmp_path: Path) -> None:
    """Mark the client list as incomplete after a lower limit drops clients.

    Parameters:
        tmp_path: Temporary directory for the saved file.
    """
    module = ModuleFactory().create_service_anomaly_obj(mode="train")
    train(module)
    other = Observation.from_zeek(flow(4, uid="client-b"))
    module.detector.process(other, "service", "client-b")
    path = tmp_path / "baseline.sqlite"
    with closing(BaselineStore(path, module.settings)) as store:
        store.save(module.detector)
    smaller = ModuleFactory().create_service_anomaly_obj(max_clients=1)
    with closing(BaselineStore(path, smaller.settings)) as store:
        smaller.detector.restore(store.load())
        store.save(smaller.detector)
        service = store.load()["service"]
    assert len(service.clients) == 1
    assert not service.clients_complete


@pytest.mark.parametrize(
    "table,loader",
    [("services", "load"), ("host_services", "load_hosts")],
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
    module = ModuleFactory().create_service_anomaly_obj()
    path = tmp_path / "baseline.sqlite"
    with closing(BaselineStore(path, module.settings)) as store:
        store.connection.execute(
            f"INSERT INTO {table} VALUES ('bad', 1, '{{')"
        )
        store.connection.commit()
        with pytest.raises(ValueError):
            getattr(store, loader)()
        assert (
            store.connection.execute(f"SELECT data FROM {table}").fetchone()[0]
            == "{"
        )
