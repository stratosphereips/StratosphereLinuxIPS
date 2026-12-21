from collections import Counter
import argparse
from http import HTTPStatus
from http.cookies import SimpleCookie
from io import BytesIO
import json
import shutil
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from urllib.request import Request, urlopen
from unittest.mock import Mock, patch

import pytest
import psutil
from pytest_mock import MockerFixture

from modules.web_interface.history import connect_history, initialize_history, RUNTIME_RESOURCES_KEY, HistoryCollector
from modules.web_interface.network_filter import InterfaceNetworkFilter
from modules.supported_module_names import Modules
from modules.web_interface.server import (
    RequestHandler,
    RunDataReader,
    RunMismatchError,
    SlipsHTTPServer,
    ipv4_address,
    parse_arguments,
)
from slips_files.common.web_auth import SESSION_COOKIE_NAME, issue_token
from slips_files.common import web_auth
from slips_files.common.parsers.config_parser import ConfigParser
from slips_files.common.slips_utils import utils
from slips_files.common.mac import classify_mac
from slips_files.common.sqlite_flock import SQLiteFlock
from slips_files.core.database.sqlite_db.host_profiles import HostProfileStore, run_read_only_host_profiles_query
from tests.module_factory import ModuleFactory
from redis.exceptions import ConnectionError as RedisConnectionError
from slips_files.core.database.sqlite_db.database import SQLiteDB
from slips_files.core.database.sqlite_db.detection_history import (
    DetectionHistory,
    EVIDENCE_NETWORK_INDEX_SQL,
)



@pytest.mark.parametrize("stored_reports", [1, 1001])
def test_p2p_reports_are_kept_when_pings_fill_the_message_history(
    stored_reports: int,
) -> None:
    """
    1000 pings fill all of "p2p_message_history". the reports must still
    be read from "p2p_report_history", newest first and at most 1000.
    """
    _factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.redis = Mock()
    reports = [
        {
            "message_type": "report",
            "direction": "received",
            "peer": "peer-A",
            "target": "192.0.2.1",
            "timestamp": index + 1,
        }
        for index in range(stored_reports)
    ]
    pings = [
        json.dumps({"message_type": "connection_update", "timestamp": 2000 + index})
        for index in range(1000)
    ]

    def read_redis_list(key: str, *_) -> list[str]:
        if key == "p2p_report_history":
            return [json.dumps(report) for report in reports]
        return pings

    reader.redis.lrange.side_effect = read_redis_list

    assert reader._read_p2p_report_history() == list(reversed(reports))[:1000]

def test_immune_views_read_bounded_stores(tmp_path: Path) -> None:
    """Read current immune state without loading all stored observations."""
    _factory = ModuleFactory()
    reader = object.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader._run_config = lambda: ({"regex_generator": {"store_dir": "output/regex_generator",
                                                       "max_store_size_mb": 1},
                                   "t_cell": {"store_dir": "output/t_cell/data"}}, None)
    regex_dir = tmp_path / "regex_generator"
    regex_dir.mkdir()
    with sqlite3.connect(regex_dir / "generated_regexes.sqlite") as db:
        db.execute("CREATE TABLE generated_regexes (id INTEGER PRIMARY KEY, regex_type TEXT,"
                   " regex TEXT, status TEXT, rejection_reason TEXT, backend_alias TEXT,"
                   " model TEXT, created_at REAL)")
        db.execute("INSERT INTO generated_regexes VALUES (1,'domain','^example','accepted',"
                   "NULL,'local','model',100)")
    cell_dir = tmp_path / "t_cell" / "data"
    cell_dir.mkdir(parents=True)
    with sqlite3.connect(cell_dir / "t_cell.sqlite") as db:
        db.executescript("CREATE TABLE cells (profile_ip TEXT,regex_type TEXT,"
                         "antigen_value TEXT,state INTEGER,state_name TEXT,"
                         "last_transition_at REAL,updated_at REAL);"
                         "CREATE TABLE transitions (id INTEGER PRIMARY KEY,profile_ip TEXT,"
                         "regex_type TEXT,antigen_value TEXT,from_state INTEGER,"
                         "to_state INTEGER,reason TEXT,created_at REAL);")
        db.execute("INSERT INTO cells VALUES ('192.0.2.1','domain','example',3,"
                   "'activated',100,100)")
        db.execute("INSERT INTO transitions VALUES (1,'192.0.2.1','domain',"
                   "'example',1,3,'matched',100)")
    regex = reader.regex_generator_status()
    cell = reader.t_cell_status()
    assert regex["statuses"] == [{"status": "accepted", "count": 1}]
    assert regex["limit_bytes"] == 1024 * 1024
    assert regex["at_capacity"] is False
    assert regex["recent"][0]["regex"] == "^example"
    assert cell["states"] == [{"state": 3, "state_name": "activated", "count": 1}]
    assert cell["transitions"][0]["reason"] == "matched"


@pytest.mark.parametrize("path,method", [
    ("/api/immune/regex-generator", "regex_generator_status"),
    ("/api/immune/t-cell", "t_cell_status"),
    ("/api/explanations/status", "explanation_status"),
])
def test_immune_status_routes(path: str, method: str) -> None:
    """Route monitoring requests to the matching read-only reader method.

    Parameters:
        path: Requested API endpoint.
        method: Reader method serving that endpoint.
    """
    _factory = ModuleFactory()
    handler = RequestHandler.__new__(RequestHandler)
    handler.server = Mock()
    getattr(handler.server.reader, method).return_value = {"available": True}
    handler.server.reader.response_metadata.return_value = {}
    assert handler._api_response(path, {})["available"] is True
    getattr(handler.server.reader, method).assert_called_once_with()


def test_on_click_explanation_publishes_once_with_expiring_pending_key(tmp_path: Path) -> None:
    """Loading the page doesn't call the model, and two clicks send one request."""
    _factory = ModuleFactory()
    reader = object.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader._run_config = lambda: ({"alert_summary": {"enabled": True},
                                   "llm_proxy": {"enabled": True}}, None)
    with sqlite3.connect(reader.sqlite_path) as db:
        db.execute("CREATE TABLE evidence (evidence_id TEXT PRIMARY KEY,data TEXT)")
        db.execute("INSERT INTO evidence VALUES (?,?)", ("e1", json.dumps({
            "evidence_type": "TEST", "threat_level": "low",
            "confidence": 0.8, "description": "Observed connection to port 1234"})))
    reader.redis = Mock()
    reader.redis.get.side_effect = lambda key: (
        json.dumps({"default_backend": "local", "backends": {"local": {}}})
        if key == "available_llm_backends" else None)
    reader.redis.exists.return_value = False
    reader.redis.set.side_effect = [True, False]
    reader.redis.publish.return_value = 1
    preview = reader.request_explanation({"kind": "evidence", "id": "e1", "cache_only": True})
    assert preview["status"] == "expired"
    reader.redis.publish.assert_not_called()
    first = reader.request_explanation({"kind": "evidence", "id": "e1"})
    second = reader.request_explanation({"kind": "evidence", "id": "e1"})
    assert first["status"] == second["status"] == "pending"
    assert first["id"] == second["id"]
    assert reader.redis.publish.call_count == 1
    assert reader.redis.set.call_args.kwargs == {"nx": True, "ex": 600}
    published = json.loads(reader.redis.publish.call_args.args[1])
    assert published["requester"] == "web_explain"
    assert published["cache"] is True
    assert published["metadata"]["cache_key"] == first["id"]
    assert published["version"] == utils.get_current_version()


def test_single_unknown_port_explanation_uses_selected_record(tmp_path: Path) -> None:
    """A single unknown port evidence is explained without the model.

    Parameters:
        tmp_path: Isolated run directory.
    """
    _factory = ModuleFactory()
    reader = object.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader._run_config = lambda: ({"alert_summary": {"enabled": True}}, None)
    with sqlite3.connect(reader.sqlite_path) as db:
        db.execute("CREATE TABLE evidence (evidence_id TEXT PRIMARY KEY,data TEXT)")
        db.execute("INSERT INTO evidence VALUES (?,?)", ("one", json.dumps({
            "evidence_type": "UNKNOWN_PORT", "profile": {"ip": "192.168.1.158"},
            "victim": {"value": "104.29.159.166"},
            "proto": "udp", "dst_port": 19333,
            "description": "Connection to unknown destination port 19333/UDP.",
        })))
    reader.redis = Mock()
    reader.redis.get.side_effect = lambda key: (
        json.dumps({"default_backend": "local_qwen", "backends": {
            "local_qwen": {"model": "qwen2.5-3b"},
        }}) if key == "available_llm_backends" else None
    )
    reader.redis.exists.return_value = False

    result = reader.request_explanation({"kind": "evidence", "id": "one"})

    assert result["status"] == "ready"
    assert "destination port 19333" in result["text"]
    reader.redis.publish.assert_not_called()


def test_explanation_is_read_from_the_db_when_redis_forgot_it(
    tmp_path: Path,
) -> None:
    """A saved explanation is shown after redis deleted its copy."""
    _factory = ModuleFactory()
    digest = "a" * 64
    responses_db = _factory.create_llm_responses_db_obj(tmp_path)
    responses_db.save_response("b" * 64, {
        "text": "One observed event.", "provider": "llama_cpp",
        "model": "summary", "backend": "local",
    }, digest)
    reader = object.__new__(RunDataReader)
    reader.redis = Mock()
    reader.redis.get.return_value = None
    reader._run_config = lambda: (
        {"parameters": {"permanent_dir": str(tmp_path)}}, tmp_path
    )

    result = reader.explanation_result(digest)

    assert result == {
        "status": "ready", "text": "One observed event.",
        "error": "", "backend": "local",
    }
    reader.redis.exists.assert_not_called()


def test_on_click_slips_incident_explanation_uses_model_format(tmp_path: Path) -> None:
    """A click sends the evidence to the allowed summary model."""
    _factory = ModuleFactory()
    reader = object.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader._run_config = lambda: ({"alert_summary": {
        "enabled": True, "prompt_style": "slips_incident",
        "allowed_backends": ["slips_summary_q4"],
    }}, None)
    with sqlite3.connect(reader.sqlite_path) as db:
        db.execute("CREATE TABLE evidence (evidence_id TEXT PRIMARY KEY,data TEXT)")
        db.execute("INSERT INTO evidence VALUES (?,?)", ("e1", json.dumps({
            "profile": {"ip": "192.168.1.25"},
            "timestamp": "2026-04-28 10:00:00",
            "evidence_type": "Horizontal Port Scan",
            "threat_level": "high",
            "description": "Scanned 30 local hosts on port 22/TCP",
        })))
    reader.redis = Mock()
    reader.redis.get.side_effect = lambda key: (
        json.dumps({"default_backend": "local", "backends": {
            "slips_summary_q4": {"provider": "llama_cpp"}}})
        if key == "available_llm_backends" else None
    )
    reader.redis.exists.return_value = False
    reader.redis.set.return_value = True
    reader.redis.publish.return_value = 1

    reader.request_explanation({"kind": "evidence", "id": "e1"})

    published = json.loads(reader.redis.publish.call_args.args[1])
    assert published["backend"] == "slips_summary_q4"
    assert published["temperature"] == 0
    assert published["messages"][0]["role"] == "user"
    assert "Scanned 30 local hosts" in published["messages"][0]["content"]


def test_group_explanation_keeps_time_and_interface_scope(tmp_path: Path) -> None:
    """A group is explained from a few of its evidence, with the same filters."""
    _factory = ModuleFactory()
    reader = object.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader._run_config = lambda: ({"alert_summary": {"enabled": True}}, None)
    reader.evidence = Mock(return_value={"total": 500, "items": [{
        "evidence_type": "TEST", "threat_level": "medium",
        "confidence": 0.8, "description": "Observed a network event",
    }]})
    reader.redis = Mock()
    reader.redis.get.side_effect = lambda key: (
        json.dumps({"default_backend": "local", "backends": {"local": {}}})
        if key == "available_llm_backends" else None)
    reader.redis.exists.return_value = False
    reader.redis.set.return_value = True
    reader.redis.publish.return_value = 1
    result = reader.request_explanation({"kind": "group", "query": {
        "type": "TEST", "range": "custom", "from": "100", "interface": "en0",
        "untrusted": "ignored",
    }})
    query = reader.evidence.call_args.args[0]
    assert query["limit"] == ["20"]
    assert query["from"] == ["100"]
    assert query["interface"] == ["en0"]
    assert "untrusted" not in query
    published = json.loads(reader.redis.publish.call_args.args[1])
    assert "1 sampled from the newest and oldest records" in published["messages"][0]["content"]
    assert result["status"] == "pending"


def test_repeated_localnet_group_returns_grounded_explanation(
    tmp_path: Path,
) -> None:
    """A repeated localnet group is explained without the model.

    Parameters:
        tmp_path: Isolated run directory.
    """
    _factory = ModuleFactory()
    reader = object.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader._run_config = lambda: ({"alert_summary": {
        "enabled": True, "allowed_backends": ["slips_summary_q4"],
        "explanation_backend": "local_qwen",
    }}, None)
    records = [
        {
            "id": f"e{index}", "evidence_type": "DIFFERENT_LOCALNET",
            "profile_ip": "192.168.1.247",
            "victim": {"value": f"172.20.1.{index + 1}"},
            "proto": "tcp", "dst_port": 23,
            "description": (
                "Private destination is outside the local network "
                "192.168.1.0/24."
            ),
        }
        for index in range(40)
    ]
    reader.evidence = Mock(side_effect=lambda query: {
        "total": 22537,
        "items": records[20:] if query.get("order") == ["asc"] else records[:20],
    })
    reader.redis = Mock()
    reader.redis.get.side_effect = lambda key: (
        json.dumps({"default_backend": "local_qwen", "backends": {
            "local_qwen": {"model": "qwen2.5-3b"},
            "slips_summary_q4": {"model": "slips-summary-q4"},
        }}) if key == "available_llm_backends" else None
    )
    reader.redis.exists.return_value = False

    result = reader.request_explanation({
        "kind": "group", "query": {
            "profile": "192.168.1.247", "type": "DIFFERENT_LOCALNET",
        },
    })

    assert reader.explanation_status()["backend"] == "local_qwen"
    assert result["status"] == "ready"
    assert "40 sampled records" in result["text"]
    reader.redis.publish.assert_not_called()
    reader.redis.setex.assert_called_once()


def test_small_unknown_port_group_counts_every_record(tmp_path: Path) -> None:
    """All evidence of a small Unknown Port group are counted, not a sample.

    Parameters:
        tmp_path: Isolated run directory.
    """
    _factory = ModuleFactory()
    reader = object.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader._run_config = lambda: ({"alert_summary": {"enabled": True}}, None)
    records = [
        {
            "id": f"e{index}",
            "evidence_type": "UNKNOWN_PORT",
            "profile_ip": "192.168.1.158",
            "proto": "udp",
            "dst_port": 19295 + (index % 37),
            "victim": {"value": f"104.29.159.{index % 44}"},
        }
        for index in range(50)
    ]
    reader.evidence = Mock(
        side_effect=lambda query: {
            "total": 50,
            "items": records[: int(query["limit"][0])],
        }
    )
    reader.redis = Mock()
    reader.redis.get.side_effect = lambda key: (
        json.dumps(
            {
                "default_backend": "local_qwen",
                "backends": {
                    "local_qwen": {"model": "qwen2.5-3b"},
                },
            }
        )
        if key == "available_llm_backends"
        else None
    )
    reader.redis.exists.return_value = False

    result = reader.request_explanation(
        {
            "kind": "group",
            "query": {
                "profile": "192.168.1.158",
                "type": "UNKNOWN_PORT",
            },
        }
    )

    assert result["status"] == "ready"
    assert "44 destination IPs and 37 distinct destination ports" in result["text"]


def test_alert_explanation_reads_only_matching_summary(tmp_path: Path) -> None:
    """Show the saved summary for the selected alert ID only."""
    _factory = ModuleFactory()
    reader = object.__new__(RunDataReader)
    reader.output_dir = tmp_path
    path = tmp_path / "alerts" / "alerts_summary.log"
    path.parent.mkdir()
    path.write_text("Now: Alert alert-one on timewindow 1.\n"
                    "LLM summary: First finding.\n"
                    "Now: Alert alert-two on timewindow 1.\n"
                    "LLM summary: Second finding.\n")
    assert reader.alert_explanation("alert-one")["text"] == "First finding."
    assert reader.alert_explanation("missing")["available"] is False
    with sqlite3.connect(path.with_name("alert_summaries.sqlite")) as db:
        db.execute("CREATE TABLE summaries (alert_id TEXT PRIMARY KEY,text TEXT,"
                   "available INTEGER,created_at REAL)")
        db.execute("INSERT INTO summaries VALUES ('alert-one','Indexed finding.',1,100)")
    assert reader.alert_explanation("alert-one")["text"] == "Indexed finding."


@pytest.mark.parametrize("failed", [False, True])
def test_threat_intelligence_lists_feeds_without_url_secrets(failed: bool) -> None:
    """The threat intelligence page lists every feed with its status and number of
    entries, and never shows the user, password or token of a feed URL. When the
    cache database is down it says that nothing is available.

    Parameters:
        failed: whether the cache database can't be reached.
    """
    _factory = ModuleFactory()
    reader = object.__new__(RunDataReader)
    reader.cache = Mock()
    now = time.time()
    reader.cache.hgetall.return_value = {
        "https://user:secret@example.com/feed?token=private": json.dumps({
            "counts": {"ips": 5, "domains": 3}, "downloaded_at": now - 30,
            "loaded_at": now - 20, "checked_at": now - 10, "time": now - 10,
            "status": "ready", "update_period": 86400,
        }),
        "old.csv": json.dumps({"time": now - 50}),
        "empty.csv": json.dumps({"counts": {"ja3": 0}, "status": "ready"}),
        "broken.csv": "not-json",
        "failed.csv": json.dumps({"status": "error", "counts": {"ips": 2},
                                   "error": "secret token from download"}),
        "overdue.csv": json.dumps({"status": "ready", "checked_at": now - 100, "update_period": 10}),
    }
    reader.cache.pipeline.return_value.execute.return_value = [10, 20, 30, 40, 50, 60, 70]
    if failed:
        reader.cache.hgetall.side_effect = RedisConnectionError("offline")
    result = reader.get_threat_intelligence_status()
    assert result["available"] is not failed
    if failed:
        assert result["items"] == []
        assert result["totals"] == {}
        return
    assert result["totals"]["ips"] == 10
    items = {item["source"]: item for item in result["items"]}
    feed = items["https://example.com/feed"]
    assert feed["entries"] == 8
    assert feed["checked_at"] > feed["loaded_at"] > feed["downloaded_at"]
    assert items["old.csv"]["entries"] is None
    assert items["old.csv"]["loaded_at"] is None
    assert items["old.csv"]["download_bytes"] is None
    assert items["empty.csv"]["entries"] == 0
    assert items["broken.csv"]["status"] == "pending"
    assert items["failed.csv"]["entries"] == 2
    assert items["overdue.csv"]["status"] == "overdue"
    assert "secret" not in json.dumps(result)
    assert "private" not in json.dumps(result)


@pytest.mark.parametrize("main_pid", ["12345", None])
def test_review_write_takes_the_db_lock_of_the_running_slips(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, main_pid: str | None
) -> None:
    """Saving a review takes the same sqlite lock as the running Slips, so the two
    never write to the database at once. When Slips has stopped no lock is taken.

    Parameters:
        main_pid: PID of the running Slips as redis returns it, None when it stopped.
    """
    _factory = ModuleFactory()
    monkeypatch.setattr("slips_files.common.sqlite_flock.SLIPS_LOCKS_DIR", str(tmp_path))
    reader = object.__new__(RunDataReader)
    reader.redis = Mock()
    reader.redis.hget.return_value = main_pid
    probe = SQLiteFlock("sqlite_db", 12345)
    with reader._get_sqlite_writer_lock():
        with probe.try_acquire() as acquired:
            assert acquired is (main_pid is None)
    with probe.try_acquire() as acquired:
        assert acquired is True


@pytest.mark.parametrize("group", ["type", "host", "host_type"])
@pytest.mark.parametrize("device", [False, True])
@pytest.mark.parametrize("hide_excluded", [False, True])
@pytest.mark.parametrize("threat", ["", "low_or_more", "info"])
def test_grouped_evidence_is_the_same_after_hourly_summaries_are_built(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    group: str,
    device: bool,
    hide_excluded: bool,
    threat: str,
) -> None:
    """The grouped evidence list shows the same groups and counts when it is read
    from the hourly summaries as when it is read from the evidence rows, also for
    old evidence with empty fields.

    Parameters:
        group: how the evidence is grouped.
        device: whether IPs of the same device are shown as one host.
        hide_excluded: whether whitelisted evidence is left out.
        threat: threat level filter, exact or "this level or more".
    """
    factory = ModuleFactory()
    db = SQLiteDB(factory.logger, str(tmp_path), 12345)
    monkeypatch.setattr(
        "modules.web_interface.server.time.time", lambda: 20000.0
    )
    records = [
        ("edge-first", 1200, "192.0.2.1", "SCAN", "low", 0.2, 0),
        ("inside", 3700, "fe80::1", "SCAN", "medium", 0.8, 0),
        ("excluded", 3800, "192.0.2.1", "SCAN", "critical", 5, 1),
        ("dns", 7400, "192.0.2.2", "DNS", "low", 1, 0),
        ("nullable", 7500, None, None, None, None, 0),
        ("edge-last", 18100, "192.0.2.1", "SCAN", "high", 4, 0),
        ("outside", 19100, "192.0.2.1", "SCAN", "critical", 9, 0),
    ]
    for record in records:
        db.execute(
            "INSERT INTO evidence(evidence_id,evidence_time,profile_ip,evidence_type,threat_level,"
            "accumulated_ratl,whitelisted) VALUES (?,?,?,?,?,?,?)",
            record,
        )
        db.execute(
            "INSERT INTO alert_evidence VALUES ('alert',?)", (record[0],)
        )
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader.sqlite_path = Path(db.get_db_path())
    reader.history_path = tmp_path / "history.sqlite"
    reader.host_profiles_path = tmp_path / "hosts.sqlite"
    initialize_history(reader.history_path)
    reader.redis = Mock()
    reader.redis.hget.return_value = "interface"
    reader.redis.hgetall.side_effect = lambda key: (
        {"input_type": "interface"} if key == "analysis" else {}
    )
    reader._map_ips_to_device_keys = Mock(
        return_value={"192.0.2.1": "device-1", "fe80::1": "device-1"}
    )
    query = {
        "range": ["custom"],
        "from": ["1000"],
        "to": ["19000"],
        "group": [group],
        "compact": ["1"],
        "device": ["1" if device else "0"],
        "hide_excluded": ["1" if hide_excluded else "0"],
        "threat": [threat],
    }
    expected = reader.evidence(query)
    maintenance = DetectionHistory(db.conn, str(tmp_path))
    for _ in range(100):
        if not maintenance.update_hourly_summaries_batch(2):
            break
    result = reader.evidence(query)
    assert result == expected
    db.close()


@pytest.mark.parametrize("extra_segments", [0, 12])
def test_archived_alert_shows_evidence_from_other_archives_and_the_live_db(
    tmp_path: Path,
    extra_segments: int,
) -> None:
    """An archived alert still shows all its evidence when part of it is in another
    archive file or still in the live database. An archive is read-only, and an
    archive name can't point to a file outside the archives.

    Parameters:
        extra_segments: number of unrelated archive files. 12 is more than sqlite
            can attach at once.
    """
    factory = ModuleFactory()
    db = SQLiteDB(factory.logger, str(tmp_path), 12345)
    db.execute(
        "INSERT INTO evidence(evidence_id,evidence_time) VALUES ('old',1),('recent',1000)"
    )
    db.execute("INSERT INTO alerts(alert_id,alert_time) VALUES ('alert',2)")
    db.execute(
        "INSERT INTO alert_evidence VALUES ('alert','old'),('alert','recent')"
    )
    maintenance = DetectionHistory(db.conn, str(tmp_path))
    for _ in range(5):
        maintenance.archive_next_batch("evidence", 100, 10, 1700000000)
    for _ in range(5):
        maintenance.archive_next_batch("alerts", 100, 10, 1703000000)
    for index in range(extra_segments):
        archive = maintenance._open_archive_db(
            f"detections-2023-12-{index+10:04d}.sqlite"
        )
        archive.close()
    db.execute("INSERT INTO altflows(uid,flow) VALUES ('retained-uid','{}')")
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader.sqlite_path = Path(db.get_db_path())
    reader.host_profiles_path = tmp_path / "hosts.sqlite"
    reader.redis = Mock()
    reader.redis.hgetall.return_value = {}
    files = reader.list_archives()["items"]
    assert len(files) == 2
    assert {(item["start_time"], item["end_time"]) for item in files} == {(1.0, 1.0), (2.0, 2.0)}
    assert all("1970-01-01" in item["label"] for item in files)
    archived = reader.get_reader_for_archive(files[0]["id"], context=True)
    with archived._connect_sqlite() as connection:
        items = archived._alert_evidence(connection, {"alert_id": "alert"})
    assert {item["id"] for item in items} == {"old", "recent"}
    assert reader.sqlite_path == Path(db.get_db_path())
    with pytest.raises(KeyError):
        reader.get_reader_for_archive("../flows.sqlite")
    with pytest.raises(ValueError, match="read-only"):
        archived.save_review_action("alert", {"id": "alert", "action": "review"})
    assert (
        len(archived.get_flow_details("retained-uid", {})["protocol_flows"]) == 1
    )
    db.close()


@pytest.mark.parametrize("proto", ["icmp", "icmp6"])
def test_old_icmp_evidence_is_shown_with_icmp_type_instead_of_ports(tmp_path: Path, proto: str) -> None:
    """Old DIFFERENT_LOCALNET evidence saved the ICMP type and code as ports. The
    web interface shows them as ICMP type and code, for evidence read from sqlite
    and from redis, and doesn't change what is saved.

    Parameters:
        proto: protocol name saved in the old evidence.
    """
    factory = ModuleFactory()
    db = SQLiteDB(factory.logger, str(tmp_path), 12345)
    description = f"A connection from a private IP (10.0.2.2) on port 0/{proto} outside of the used local network 192.168.0.0/16"
    saved = {"id": "legacy-icmp", "evidence_type": "DIFFERENT_LOCALNET", "proto": proto,
             "src_port": 11, "dst_port": 0, "description": description}
    db.execute("INSERT INTO evidence(evidence_id,evidence_time,description,data) VALUES (?,?,?,?)",
               ("legacy-icmp", 100, description, json.dumps(saved)))
    db.conn.row_factory = sqlite3.Row
    reader = object.__new__(RunDataReader)
    row = db.conn.execute("SELECT * FROM evidence").fetchone()
    evidence_from_sqlite = reader._durable_evidence_row(db.conn, row)
    reader.redis = Mock()
    reader.redis.scan_iter.side_effect = [[], ["profile_10.0.2.2_timewindow1_evidence"]]
    reader.redis.hgetall.return_value = {"legacy-icmp": json.dumps(saved)}
    evidence_from_redis = reader._redis_evidence()[0]
    for result in (evidence_from_sqlite, evidence_from_redis):
        assert "on port" not in result["description"]
        assert "using ICMP" in result["description"]
        assert result["icmp_type"] == 11 and result["icmp_code"] == 0
        assert result["src_port"] is None and result["dst_port"] is None
    assert db.conn.execute("SELECT description FROM evidence").fetchone()[0] == description
    assert saved["src_port"] == 11
    db.close()


@pytest.mark.parametrize("device", [False, True])
@pytest.mark.parametrize(
    "range_name,network,hide_excluded,recent,expected_peak,expected_threat,expected_count",
    [
        ("live", False, True, False, None, "", 0),
        ("live", False, True, True, 0.1, "low", 1),
        ("all", False, True, False, 0.49, "medium", 1),
        ("all", True, True, False, None, "", 0),
        ("24h", False, False, False, 8.0, "critical", 2),
    ],
)
def test_host_list_score_and_threat_match_the_evidence_of_the_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, device: bool,
    range_name: str, network: bool, hide_excluded: bool, recent: bool,
    expected_peak: float | None, expected_threat: str, expected_count: int,
) -> None:
    """The peak score, threat level and evidence count shown for a host in the
    hosts list come from the same evidence that the host page lists with the
    same filters.

    Parameters:
        device: whether IPs with the same MAC are shown as one host.
        range_name: time range selected in the hosts list.
        network: whether only evidence of the current network is used.
        hide_excluded: whether whitelisted evidence is left out.
        recent: whether the host also has a low evidence from the last hour.
        expected_peak: highest score shown, None when no evidence has a score.
        expected_threat: highest threat level shown, "" when there is no evidence.
        expected_count: number of evidence that match the filters.
    """
    _module_factory = ModuleFactory()
    now = 2_000_000_000.0
    monkeypatch.setattr("modules.web_interface.server.time.time", lambda: now)
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    ip = "192.168.1.249"
    alias = "fe80::249"
    with connect_history(reader.history_path) as connection:
        for address in (ip, alias):
            connection.execute("INSERT INTO host_snapshots VALUES (?, ?, ?)", (address, now,
                json.dumps({"ip": address, "scope": "local", "mac": "d8:3a:dd:bb:1d:6c"})))
            connection.execute("INSERT INTO flow_index(uid, flow_rowid, event_time, src_ip, dst_ip, bytes, packets) "
                "VALUES (?,1,?,?, '8.8.8.8',1,1)", (address, now-10, address))
    rows = [("old-medium", now-7200, ip, "medium", .49, 0),
            ("excluded-critical", now-20, ip, "critical", 8.0, 1)]
    if recent:
        rows.append(("recent-low", now-60, alias if device else ip, "low", .1, 0))
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.executemany("INSERT INTO evidence(evidence_id,evidence_time,profile_ip,threat_level,accumulated_ratl,whitelisted) "
            "VALUES (?,?,?,?,?,?)", rows)
    query = {"range": [range_name], "hide_excluded": ["1" if hide_excluded else "0"],
             **({"network": ["current"]} if network else {}), **({"device": ["1"]} if device else {})}
    inventory = reader.hosts(query)
    row = next(item for item in inventory["items"] if ip in item.get("device_ips", [item["ip"]]))
    if device:
        # a device is shown with its IPv4 address
        assert row["ip"] == ip
        assert reader.host(alias, query)["ip"] == ip
        if expected_count:
            # its score plot is the one of its IPv4 address, or of its IPv6
            # address when only that one has evidence with a score
            score_history = reader.score_history(ip, query)
            assert score_history["scored_evidence"] > 0
            assert score_history["score_profile_ip"] == (alias if recent else ip)
    assert row["peak_alert_score"] == expected_peak
    assert row["max_threat_level"] == expected_threat
    assert row["evidence_count"] == expected_count
    detail = reader.host(ip, query)
    evidence = reader.evidence_for_host(ip, query)
    assert detail["evidence_count"] == evidence["total"] == expected_count
    assert detail["alert_count"] == 0
    assert detail["peak_alert_score"] == expected_peak
    assert detail["max_threat_level"] == expected_threat
    if expected_count:
        assert max(item["alert_score"] for item in evidence["items"]) == expected_peak


@pytest.mark.parametrize("device", [False, True])
def test_host_list_counts_evidence_of_a_pcap_by_capture_time(
    tmp_path: Path, device: bool,
) -> None:
    """For a pcap, the "live" range of the hosts list is the last hour of the
    capture and not of today, so the evidence and alert of the host are still
    counted and match the host page.

    Parameters:
        device: whether IPs with the same MAC are shown as one host.
    """
    _module_factory = ModuleFactory()
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    previous_hget = reader.redis.hget.side_effect
    reader.redis.hget.side_effect = lambda key, field: (
        "pcap" if (key, field) == ("analysis", "input_type") else previous_hget(key, field)
    )
    ip = "192.168.1.20"
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute("DELETE FROM evidence")
        connection.execute("DELETE FROM alerts")
        connection.execute("INSERT INTO evidence(evidence_id,evidence_time,profile_ip,threat_level,accumulated_ratl) "
            "VALUES ('offline',1999992800,?,'medium',0.49)", (ip,))
        connection.execute("INSERT INTO alerts VALUES ('offline-alert',?,1999992800,'malicious',5)", (ip,))
    query = {"range": ["live"], "hide_excluded": ["1"], "device": ["1" if device else "0"]}
    row = next(item for item in reader.hosts(query)["items"] if ip in item.get("device_ips", [item["ip"]]))
    detail = reader.host(ip, query)
    assert row["evidence_count"] == detail["evidence_count"] == reader.evidence_for_host(ip, query)["total"] == 1
    assert row["alert_count"] == detail["alert_count"] == 1
    assert row["peak_alert_score"] == detail["peak_alert_score"] == 0.49
    assert row["max_threat_level"] == detail["max_threat_level"] == "medium"


@pytest.mark.parametrize("device", [False, True])
@pytest.mark.parametrize("mac,kind", [("A2:D7:7B:FA:6A:55", "locally_administered"),
    ("d8:58:d7:0:67:11", "universally_administered")])
def test_hosts_list_and_host_page_show_the_mac_address_type(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, device: bool, mac: str, kind: str) -> None:
    """The hosts list and the host page say whether the MAC of a host is locally
    or universally administered, and the list can be searched by that type.

    Parameters:
        device: whether IPs with the same MAC are shown as one host.
        mac: MAC as it was saved, also in the short form some systems print.
        kind: MAC address type expected for it.
    """
    _module_factory = ModuleFactory()
    monkeypatch.setattr("modules.web_interface.server.time.time", lambda: 2_000_000_000.0)
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    ip = "192.168.1.20"
    with connect_history(reader.history_path) as connection:
        connection.execute("UPDATE host_snapshots SET data=? WHERE ip=?",
            (json.dumps({"ip": ip, "mac": mac, "scope": "local"}), ip))
    query = {"range": ["all"], "search": [kind.replace("_", " ")], **({"device": ["1"]} if device else {})}
    page = reader.hosts(query)
    assert page["items"]
    assert all(item["mac_address_type"] == kind for item in page["items"])
    item = next(item for item in page["items"] if item["ip"] == ip)
    assert item["mac_address_type"] == classify_mac(mac)
    detail = reader.host(ip)
    assert detail["mac_address_type"] == kind
    assert detail["mac"] == mac


@pytest.mark.parametrize("device", [False, True])
def test_mdns_name_shared_by_two_hosts_is_not_shown_but_user_name_is(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, device: bool
) -> None:
    """When two hosts answered with the same mDNS name, that name is not shown for
    any of them, so the router doesn't get the name of the iPad. The name the user
    typed for a host is shown in the names api, the hosts list and the host page.

    Parameters:
        device: whether IPs with the same MAC are shown as one host.
    """
    _module_factory = ModuleFactory()
    now = 2_000_000_000.0
    monkeypatch.setattr("modules.web_interface.server.time.time", lambda: now)
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    reader.redis.pipeline.return_value.execute.return_value = [None] * 6
    network = {
        "gateway_mac": "aa:bb:cc:dd:ee:01",
        "local_network": "192.168.1.0/24",
    }
    store = ModuleFactory().create_host_profile_store_obj(
        reader.host_profiles_path, "current", lambda _: network, ["en0"]
    )
    with connect_history(reader.history_path) as connection:
        for ip in ("192.168.1.1", "192.168.1.112"):
            connection.execute(
                "INSERT INTO host_snapshots VALUES (?, ?, ?)",
                (ip, now, json.dumps({"ip": ip, "scope": "local"})),
            )
            store.save_host_identity_from_flow(
                SimpleNamespace(
                    type_="conn",
                    interface="en0",
                    starttime=now - 60,
                    saddr=ip,
                    daddr="8.8.8.8",
                )
            )
    with sqlite3.connect(reader.host_profiles_path) as connection:
        for ip in ("192.168.1.1", "192.168.1.112"):
            connection.execute(
                "INSERT INTO facts VALUES (?,?,'mdns_name','storm.local',100,100,1)",
                ("gateway:aa:bb:cc:dd:ee:01", ip),
            )
    ModuleFactory().create_host_profile_store_obj(reader.host_profiles_path).set_host_annotation("192.168.1.112",
        "gateway:aa:bb:cc:dd:ee:01",
        "iPad-Storm",
        "Tablet",
    )
    with sqlite3.connect(reader.host_profiles_path) as connection:
        connection.execute(
            "INSERT INTO hosts VALUES ('run:past-network','192.168.1.112','Unknown network',?,?)",
            (now, now + 1),
        )
    names = reader.get_host_names(
        {"ip": ["192.168.1.1", "192.168.1.112"], "network": ["current"]}
    )["names"]
    assert names["192.168.1.1"]["name"] == ""
    assert names["192.168.1.112"] == {
        "name": "iPad-Storm",
        "source": "User name",
    }
    query = {
        "network": ["current"],
        "range": ["all"],
        "device": ["1" if device else "0"],
    }
    rows = {row["ip"]: row for row in reader.hosts(query)["items"]}
    assert rows["192.168.1.1"]["user_name"] == ""
    assert rows["192.168.1.112"]["user_name"] == "iPad-Storm"
    assert reader.host("192.168.1.1", query)["user_name"] == ""
    assert reader.host("192.168.1.112", query)["user_name"] == "iPad-Storm"


def test_private_reverse_dns_name_of_another_network_is_not_shown(
    tmp_path: Path,
) -> None:
    """
    A reverse DNS name that the cache or an old snapshot has for a private
    IP can be about a device of another network, so it is not shown when
    the hosts db didn't save it for this network.
    """
    factory = ModuleFactory()
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    network_state = {
        "local_network": "192.168.1.0/24",
        "gateway_mac": "aa:bb:cc:dd:ee:01",
    }
    store = factory.create_host_profile_store_obj(
        reader.host_profiles_path, "run", lambda _: network_state, ["en0"]
    )
    device_mac = "02:00:00:00:00:02"
    store._save_host_facts(
        "192.168.1.128",
        "en0",
        100,
        [("mac", device_mac), ("reverse_dns", "elhuevito")],
        observed_traffic=True,
    )
    store._save_host_facts(
        "fe80::128", "en0", 100, [("mac", device_mac)], observed_traffic=True
    )
    ip = "fe80::128"
    snapshot = {
        "ip": ip,
        "scope": "local",
        "mac": device_mac,
        "hostname": "elhuevito",
        "hostname_source": "rDNS",
    }
    with connect_history(reader.history_path) as connection:
        connection.execute(
            "INSERT INTO host_snapshots VALUES (?,?,?)",
            (ip, 100, json.dumps(snapshot)),
        )
    reader.redis.pipeline.return_value.execute.return_value = [
        None,
        None,
        None,
        device_mac,
    ]
    reader.cache = Mock()
    reader.cache.hget.return_value = "elhuevito"
    reader._organization_range_names = Mock(return_value={})
    query = {"network": ["current"], "ip": [ip]}

    assert reader.get_host_names(query)["names"][ip] == {
        "name": "",
        "source": "",
    }
    reader._restore_host_identities([snapshot], query)
    assert snapshot["hostname"] == ""
    assert snapshot["mac"] == device_mac


def _create_reader_of_a_run_that_changed_network(tmp_path: Path) -> RunDataReader:
    """Builds a reader over test databases of a live run on interface en0, with
    hosts, flows, evidence and one alert. Some of them are from before the
    current network connection started, 10 minutes ago.

    Parameters:
        tmp_path: directory for the test databases.

    Returns:
        Reader that only reads the test data and a mocked redis.
    """
    now = 2_000_000_000.0
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = Path("output/network-test")
    reader.history_path = tmp_path / "history.sqlite"
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.host_profiles_path = tmp_path / "hosts.sqlite"
    reader.score_mode = "ratl"
    reader.alert_threshold = 5.0
    reader.redis = Mock()
    state = {
        "interface": "en0",
        "connected": True,
        "changed_at": now - 600,
        "gateway_mac": "aa:bb:cc:dd:ee:01",
        "local_network": "192.168.1.0/24",
    }
    reader.redis.hgetall.side_effect = lambda key: (
        {"input_type": "interface", "interface": "en0"}
        if key == "analysis"
        else {"en0": json.dumps(state)} if key == "network_states" else {}
    )
    reader.redis.hget.side_effect = lambda key, field: (
        json.dumps(state)
        if key == "network_states"
        else (
            "interface"
            if (key, field) == ("analysis", "input_type")
            else "123" if (key, field) == ("PIDs", "main") else None
        )
    )
    reader._attach_current_host_scores = Mock()
    reader._ip_context_for_ip = Mock(return_value={})
    reader._ti_for_ip = Mock(return_value={})
    initialize_history(reader.history_path)
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.executescript(
            "CREATE TABLE flows(uid TEXT PRIMARY KEY, flow TEXT, label TEXT);"
            "CREATE TABLE altflows(uid TEXT PRIMARY KEY, flow TEXT);"
            "CREATE TABLE alerts(alert_id TEXT PRIMARY KEY, ip_alerted TEXT, alert_time REAL, label TEXT, accumulated_ratl REAL);"
            "CREATE TABLE evidence(evidence_id TEXT PRIMARY KEY, evidence_time REAL, profile_ip TEXT, timewindow TEXT, "
            "threat_level TEXT, evidence_type TEXT, source_module TEXT, description TEXT, confidence REAL, "
            "data TEXT, accumulated_ratl REAL, whitelisted INTEGER DEFAULT 0);"
            "CREATE TABLE evidence_flows(evidence_id TEXT, uid TEXT);"
            "CREATE TABLE alert_evidence(alert_id TEXT, evidence_id TEXT);"
        )
        connection.executemany(
            "INSERT INTO evidence VALUES (?, ?, ?, 'timewindow1','low','ARP_SCAN','arp','scan',0.8,'{}',1,0)",
            [
                ("old", now - 1200, "192.168.12.1"),
                ("new", now - 100, "192.168.1.22"),
            ],
        )
        connection.execute(
            "INSERT INTO alerts VALUES ('new-alert','192.168.1.22',?,'malicious',5)",
            (now - 100,),
        )
        connection.execute(
            "INSERT INTO alert_evidence VALUES ('new-alert','new')"
        )
    addresses = [
        "192.168.12.1",
        "192.168.55.1",
        "192.168.1.20",
        "fe80::20",
        "192.168.1.21",
        "192.168.13.1",
        "192.168.1.22",
        "192.168.1.25",
    ]
    flows = [
        ("old-unknown", now - 1200, "192.168.12.1", "8.8.8.8", 100),
        ("old-internal", now - 1200, "192.168.1.20", "fe80::20", 100),
        ("current-v4", now - 60, "192.168.1.20", "8.8.8.8", 20),
        ("current-v6", now - 90, "fe80::20", "8.8.8.8", 40),
        ("current-outside", now - 50, "192.168.13.1", "8.8.8.8", 30),
    ]
    with connect_history(reader.history_path) as connection:
        connection.executemany(
            "INSERT INTO host_snapshots VALUES (?, ?, ?)",
            [
                (
                    ip,
                    now,
                    json.dumps(
                        {
                            "ip": ip,
                            "scope": "local",
                            "mac": (
                                "02:00:00:00:00:20"
                                if ip
                                in {"192.168.12.1", "192.168.1.20", "fe80::20"}
                                else ""
                            ),
                        }
                    ),
                )
                for ip in addresses
            ],
        )
        connection.executemany(
            "INSERT INTO flow_index(uid,flow_rowid,event_time,src_ip,dst_ip,proto,bytes,packets) "
            "VALUES (?,1,?,?,?,'udp',?,1)",
            flows,
        )
    store = ModuleFactory().create_host_profile_store_obj(
        reader.host_profiles_path,
        "output/network-test:123",
        lambda _: state,
        ["en0"],
    )
    ModuleFactory().create_host_profile_store_obj(reader.host_profiles_path).set_network_name("gateway:aa:bb:cc:dd:ee:01", "Home-Wifi6"
    )
    store.save_host_identity_from_flow(
        SimpleNamespace(
            interface="en0",
            starttime=now - 1200,
            type_="arp",
            saddr="192.168.1.25",
            daddr="192.168.1.1",
        )
    )
    store.save_hostname_of_profile("metadata-refresh", "profile_192.168.1.25")
    store.save_hostname_of_profile("metadata-only", "profile_192.168.55.1")
    store.save_host_identity_from_flow(
        SimpleNamespace(
            interface="en0",
            starttime=now - 120,
            type_="arp",
            saddr="192.168.1.21",
            daddr="192.168.1.1",
        )
    )
    return reader


@pytest.mark.parametrize("device", [False, True])
@pytest.mark.parametrize("range_name", ["all", "live", "7d", "custom"])
def test_current_network_hosts_list_excludes_hosts_of_older_networks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    device: bool,
    range_name: str,
) -> None:
    """With the current network filter, a host that was only active before this
    connection is not listed, even when its saved info was updated a moment ago.
    The live count of hosts is the same number the list shows.

    Parameters:
        device: whether IPs with the same MAC are shown as one host.
        range_name: time range that also covers the older network.
    """
    _module_factory = ModuleFactory()
    monkeypatch.setattr(
        "modules.web_interface.server.time.time", lambda: 2_000_000_000.0
    )
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    query = {
        "network": ["current"],
        "range": [range_name],
        "device": ["1" if device else "0"],
        "limit": ["2"],
        "from": ["1999998200"],
        "to": ["2000000000"],
    }
    rows = []
    while True:
        page = reader.hosts(query)
        rows.extend(page["items"])
        if not page["next_cursor"]:
            break
        query["cursor"] = [page["next_cursor"]]
    ips = {ip for row in rows for ip in row.get("device_ips", [row["ip"]])}
    assert ips == {
        "192.168.1.20",
        "fe80::20",
        "192.168.1.21",
        "192.168.13.1",
        "192.168.1.22",
    }
    assert page["total"] == (4 if device else 5)
    if device:
        combined = next(row for row in rows if row["ip"] == "192.168.1.20")
        assert combined["load"]["flows"] == 2
        assert combined["load"]["bytes"] == 60
    all_networks = reader.hosts({"range": ["all"]})
    assert "192.168.12.1" in {row["ip"] for row in all_networks["items"]}
    assert (
        reader.count_live_alerts_and_hosts(
            {"network": ["current"], "device": ["1" if device else "0"]}
        )["hosts"]
        == page["total"]
    )


@pytest.mark.parametrize("sort", ["flows", "bytes"])
@pytest.mark.parametrize("device", [False, True])
def test_current_network_hosts_sort_by_traffic_of_the_current_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sort: str, device: bool
) -> None:
    """Sorting the hosts of the current network by flows or bytes uses the numbers
    shown in the list, so traffic from older networks doesn't change the order.

    Parameters:
        sort: traffic column the list is sorted by.
        device: whether IPs with the same MAC are shown as one host.
    """
    _module_factory = ModuleFactory()
    monkeypatch.setattr(
        "modules.web_interface.server.time.time", lambda: 2_000_000_000.0
    )
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    page = reader.hosts(
        {
            "network": ["current"],
            "range": ["all"],
            "sort": [sort],
            "device": ["1" if device else "0"],
            "order": ["desc"],
            "limit": ["2"],
        }
    )

    assert [row["ip"] for row in page["items"]] == (
        ["192.168.1.20", "192.168.13.1"]
        if device
        else ["fe80::20", "192.168.13.1"]
    )
    assert [row["load"][sort] for row in page["items"]] == (
        [2, 1]
        if sort == "flows" and device
        else [1, 1] if sort == "flows" else [60, 30] if device else [40, 30]
    )


@pytest.mark.parametrize("device", [False, True])
def test_alerts_only_hosts_filter_hides_host_when_its_alert_is_resolved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, device: bool
) -> None:
    """The "alerts only" filter of the hosts list shows the hosts with open alerts.
    A host whose only alert was resolved is no longer listed.

    Parameters:
        device: whether IPs with the same MAC are shown as one host.
    """
    _module_factory = ModuleFactory()
    monkeypatch.setattr(
        "modules.web_interface.server.time.time", lambda: 2_000_000_000.0
    )
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    query = {
        "network": ["current"],
        "range": ["all"],
        "alerts_only": ["1"],
        "device": ["1" if device else "0"],
    }
    assert [row["ip"] for row in reader.hosts(query)["items"]] == [
        "192.168.1.22"
    ]
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.executescript(
            "CREATE TABLE alert_reviews(alert_id TEXT PRIMARY KEY, status TEXT);"
            "INSERT INTO alert_reviews VALUES ('new-alert', 'resolved');"
        )
    assert reader.hosts(query)["items"] == []


def test_host_page_of_current_network_excludes_traffic_from_before_the_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the current network filter, the flow counts, flows list, traffic
    summary and score history of a host only include what happened after this
    network connection started. A host that was only seen before it shows nothing.
    """
    _module_factory = ModuleFactory()
    monkeypatch.setattr(
        "modules.web_interface.server.time.time", lambda: 2_000_000_000.0
    )
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    query = {"network": ["current"], "range": ["all"]}
    load = reader._host_load("192.168.1.20", query)
    assert (load["flows"], load["bytes"]) == (1, 20)
    page_load = reader._get_traffic_totals_of_ips(["192.168.1.20"], 1_999_999_400)
    assert page_load["192.168.1.20"]["flows"] == 1
    assert [
        row["uid"]
        for row in reader.flows_for_host("192.168.1.20", query)["items"]
    ] == ["current-v4"]
    summary = reader.traffic_summary("192.168.1.20", query)
    assert sum(row["outbound_bytes"] for row in summary["timeline"]) == 20
    assert summary["peers"] == [{"name": "8.8.8.8", "value": 1}]
    assert reader._host_ips("192.168.1.20", {**query, "device": ["1"]}) == [
        "192.168.1.20",
        "fe80::20",
    ]
    stale = reader.host("192.168.12.1", query)
    assert (
        stale["load"]["flows"]
        == stale["alert_count"]
        == stale["evidence_count"]
        == 0
    )
    assert stale["seen_on_current_network"] is False
    assert stale["capture_network"]["name"] == "Home-Wifi6"
    assert reader.flows_for_host("192.168.12.1", query)["total"] == 0
    reader._live_host = Mock(
        return_value={
            "live": True,
            "ip": "192.168.12.1",
            "accumulated_ratl": 8,
        }
    )
    assert reader.score_history("192.168.12.1", query)["timeline"] == []


def test_host_page_of_current_network_counts_only_evidence_seen_on_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the current network filter, the host page counts the evidence
    that was seen on this network and says when the host was last seen on
    it. A host that only has evidence from before this connection shows no
    evidence. The evidence table has the network index that the db of every
    run has, because the count is read in another way when it is there.
    """
    _module_factory = ModuleFactory()
    now = 2_000_000_000.0
    monkeypatch.setattr("modules.web_interface.server.time.time", lambda: now)
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute(
            "ALTER TABLE evidence ADD COLUMN accumulated_threat_level REAL"
        )
        connection.execute(EVIDENCE_NETWORK_INDEX_SQL)
        connection.execute(
            "UPDATE evidence SET data=? WHERE evidence_id='new'",
            (json.dumps({"interface": "en0"}),),
        )
    query = {"network": ["current"], "range": ["7d"]}

    host_of_current_network = reader.host("192.168.1.22", query)
    host_of_older_network = reader.host("192.168.12.1", query)

    assert host_of_current_network["evidence_count"] == 1
    # its only evidence was seen 100 seconds ago
    assert host_of_current_network["last_seen"] == now - 100
    assert host_of_older_network["evidence_count"] == 0


def test_device_evidence_of_current_connection_includes_all_its_addresses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When only the current connection is shown, the evidence page of a
    device lists the evidence of its IPv4 and its IPv6 address. The evidence
    that an address of the device got before this connection is left out.
    """
    _module_factory = ModuleFactory()
    now = 2_000_000_000.0
    monkeypatch.setattr("modules.web_interface.server.time.time", lambda: now)
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.executemany(
            "INSERT INTO evidence VALUES (?, ?, ?, 'timewindow1','low','ARP_SCAN','arp','scan',0.8,'{}',1,0)",
            [
                ("current-v4-evidence", now - 30, "192.168.1.20"),
                ("current-v6-evidence", now - 30, "fe80::20"),
            ],
        )

    page = reader.evidence({
        "range": ["7d"], "network": ["connection"],
        "device_id": ["mac:02:00:00:00:00:20"],
        "include_full_total": ["0"],
    })

    # "old", the evidence of 192.168.12.1 of this device, is from before
    # the connection
    assert {item["id"] for item in page["items"]} == {
        "current-v4-evidence", "current-v6-evidence"
    }


@pytest.mark.parametrize("device", [False, True])
def test_current_network_views_are_empty_when_the_interface_is_disconnected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, device: bool
) -> None:
    """When the interface is not connected to any network, the current network
    filter shows no hosts, flows or plots instead of showing all the networks.

    Parameters:
        device: whether IPs with the same MAC are shown as one host.
    """
    _module_factory = ModuleFactory()
    monkeypatch.setattr(
        "modules.web_interface.server.time.time", lambda: 2_000_000_000.0
    )
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    reader._get_current_connection_start = Mock(return_value=None)
    original_hget = reader.redis.hget.side_effect
    reader.redis.hget.side_effect = lambda key, field: (
        json.dumps({"connected": False, "changed_at": 2_000_000_000})
        if key == "network_states" else original_hget(key, field)
    )
    query = {
        "network": ["current"],
        "range": ["all"],
        "device": ["1" if device else "0"],
    }
    assert reader.hosts(query)["total"] == 0
    assert reader.count_live_alerts_and_hosts(query)["hosts"] == 0
    assert reader.flows_for_host("192.168.1.20", query)["total"] == 0
    assert reader.traffic_summary("192.168.1.20", query)["timeline"] == []
    assert reader.score_history("192.168.1.20", query)["timeline"] == []


@pytest.mark.parametrize("device", [False, True])
@pytest.mark.parametrize(
    "threat, expected",
    [("low_or_more", {"10.0.0.3"}), ("info_or_more", {"10.0.0.2", "10.0.0.3"}),
     ("info", {"10.0.0.2"}), ("high", {"10.0.0.3"}),
     ("", {"10.0.0.1", "10.0.0.2", "10.0.0.3"})],
)
def test_host_threat_filter_uses_only_evidence_of_the_current_network(
    tmp_path: Path, device: bool, threat: str, expected: set[str],
) -> None:
    """The threat filter of the hosts list uses the evidence of the selected
    network. A host whose only critical evidence is from an older network is not
    shown as a threat.

    Parameters:
        device: whether IPs with the same MAC are shown as one host.
        threat: threat level filter, exact or "this level or more".
        expected: IPs of the hosts that are listed.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.history_path = tmp_path / "history.sqlite"
    reader.host_profiles_path = tmp_path / "hosts.sqlite"
    reader.redis = Mock()
    reader.redis.hgetall.return_value = {}
    reader._attach_current_host_scores = Mock()
    reader._current_profile_threats = Mock(return_value={"10.0.0.1": "critical"})
    reader._get_start_time_for_network_filter = Mock(return_value=100.0)
    reader._host_load = Mock(return_value={})
    reader._ip_context_for_ip = Mock(return_value={})
    initialize_history(reader.history_path)
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.executescript(
            "CREATE TABLE evidence(profile_ip TEXT, evidence_time REAL, threat_level TEXT);"
            "CREATE TABLE alerts(ip_alerted TEXT, alert_time REAL);"
            "INSERT INTO evidence VALUES ('10.0.0.1', 10, 'critical'),"
            "('10.0.0.2', 110, 'info'), ('10.0.0.3', 110, 'high');"
        )
    with connect_history(reader.history_path) as connection:
        connection.executemany("INSERT INTO host_snapshots VALUES (?, 120, ?)", [
            (ip, json.dumps({"ip": ip, "scope": "local", "max_threat_level": "critical"}))
            for ip in ("10.0.0.1", "10.0.0.2", "10.0.0.3")
        ])
    with connect_history(reader.history_path) as connection:
        connection.execute("INSERT INTO flow_index (uid, flow_rowid, event_time, src_ip, dst_ip, bytes, packets) "
                           "VALUES ('current-no-evidence',1,110,'10.0.0.1','8.8.8.8',10,1)")
    page = reader.hosts({"range": ["all"], "network": ["current"],
                         "threat": [threat], "device": ["1" if device else "0"]})
    assert {row["ip"] for row in page["items"]} == expected
    for row in page["items"]:
        assert row["has_evidence"] == (row["ip"] != "10.0.0.1")
        assert row["max_threat_level"] == {"10.0.0.1": "", "10.0.0.2": "info", "10.0.0.3": "high"}[row["ip"]]


def test_flows_of_evidence_with_over_1000_flows_can_be_paged_to_the_end(tmp_path: Path) -> None:
    """An evidence linked to more than 1,000 flows returns them in small pages, and
    following the cursor reaches every flow once and in order, each with its
    protocol record."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.redis = Mock()
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.executescript(
            "CREATE TABLE flows(uid TEXT PRIMARY KEY, flow TEXT);"
            "CREATE TABLE altflows(uid TEXT PRIMARY KEY, flow TEXT, flow_type TEXT);"
            "CREATE TABLE evidence_flows(evidence_id TEXT, uid TEXT, PRIMARY KEY(evidence_id,uid));"
        )
        for index in range(1051):
            uid = f"flow-{index:04}"
            connection.execute("INSERT INTO evidence_flows VALUES ('e', ?)", (uid,))
            if index % 3:
                connection.execute("INSERT INTO flows VALUES (?, '{}')", (uid,))
            if index % 3 != 1:
                connection.execute("INSERT INTO altflows VALUES (?, ?, 'dns')",
                                   (uid, json.dumps({"query": uid + ".example"})))
    query: dict[str, list[str]] = {}
    seen = []
    while True:
        page = reader.flows_for_evidence("e", query)
        assert page["linked_uid_count"] == 1051
        assert page["page_size"] <= 20
        seen.extend(item["uid"] for item in page["items"])
        for item in page["items"]:
            if item["protocol_flows"]:
                assert item["protocol_flows"][0]["flow"]["query"] == item["uid"] + ".example"
        if not page["next_cursor"]:
            break
        query["cursor"] = [page["next_cursor"]]
    assert seen == [f"flow-{index:04}" for index in range(1051)]


@pytest.mark.parametrize("is_evidence_in_sqlite", [True, False])
def test_evidence_with_blank_flow_ids_has_no_linked_flows(
    tmp_path: Path, is_evidence_in_sqlite: bool
) -> None:
    """Old zeek notices were linked to an empty flow ID. An empty ID must not be
    counted or shown as a flow of the evidence.

    Parameters:
        is_evidence_in_sqlite: whether the evidence itself is in the evidence
            table, or only its links to flows are.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.redis = Mock()
    reader.redis.hget.return_value = None
    reader._redis_evidence = Mock(return_value=[])
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.executescript(
            "CREATE TABLE evidence(evidence_id TEXT PRIMARY KEY, data TEXT);"
            "CREATE TABLE evidence_flows(evidence_id TEXT, uid TEXT);"
            "INSERT INTO evidence_flows VALUES ('notice', ''), ('notice', ' ');"
        )
        if is_evidence_in_sqlite:
            connection.execute("INSERT INTO evidence VALUES ('notice', '{\"uid\":[]}')")
    flows_of_evidence = reader.flows_for_evidence("notice")
    assert flows_of_evidence["linked_uid_count"] == 0
    assert flows_of_evidence["items"] == []


def test_host_keeps_saved_mac_and_hostname_when_redis_profile_lacks_them(tmp_path: Path) -> None:
    """When the redis profile of a host has no MAC or hostname, the host keeps the
    ones saved in its last snapshot instead of showing them empty."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.redis = Mock()
    reader.redis.hgetall.return_value = {"threat_level": "info"}
    reader.redis.hget.return_value = None
    reader._snapshot = Mock(return_value={"mac": "02:00:00:00:00:01", "mac_vendor": "Vendor", "hostname": "laptop"})
    host = reader._live_host("192.168.1.163")
    assert (host["mac"], host["mac_vendor"], host["hostname"]) == ("02:00:00:00:00:01", "Vendor", "laptop")


@pytest.mark.parametrize("device", [False, True])
def test_saved_host_review_is_found_by_review_filter_and_search(tmp_path: Path, device: bool) -> None:
    """The review mark, labels and note saved for a host are read back by a new
    reader, and the hosts list can be filtered by the mark and searched by label,
    note or name. Saving only the name and note later doesn't remove the mark.

    Parameters:
        device: whether IPs with the same MAC are shown as one host.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.host_profiles_path = tmp_path / "hosts.sqlite"
    state = {"local_network": "192.168.1.0/24", "gateway_mac": "aa:bb:cc:dd:ee:01"}
    store = ModuleFactory().create_host_profile_store_obj(reader.host_profiles_path, "run", lambda _: state, ["en0"])
    for ip in ("192.168.1.20", "192.168.1.21"):
        store.save_host_identity_from_flow(SimpleNamespace(interface="en0", starttime="100", type_="dhcp", saddr=ip,
            daddr="192.168.1.1", smac="02:00:00:00:00:20", host_name="laptop"))
    saved = reader.save_host_annotation("192.168.1.20", "gateway:aa:bb:cc:dd:ee:01", "Laptop", "Investigate tomorrow",
                                        "to_analyze", [" lab ", "dns", "lab"])
    assert saved["labels"] == ["lab", "dns"]
    # An older client editing only name/note does not discard the review mark.
    reader.save_host_annotation("192.168.1.20", "gateway:aa:bb:cc:dd:ee:01", "Laptop", "Investigate tomorrow")
    fresh = RunDataReader.__new__(RunDataReader)
    fresh.host_profiles_path = reader.host_profiles_path
    fresh.sqlite_path = tmp_path / "flows.sqlite"
    fresh.history_path = tmp_path / "history.sqlite"
    fresh.redis = Mock()
    fresh.redis.hgetall.return_value = {}
    fresh._attach_current_host_scores = Mock()
    fresh._host_load = Mock(return_value={})
    fresh._profile_evidence_count = Mock(return_value=0)
    fresh._profile_alert_count = Mock(return_value=0)
    fresh._ip_context_for_ip = Mock(return_value={})
    initialize_history(fresh.history_path)
    with sqlite3.connect(fresh.sqlite_path) as connection:
        connection.executescript("CREATE TABLE evidence(profile_ip TEXT); CREATE TABLE alerts(ip_alerted TEXT);")
    with connect_history(fresh.history_path) as connection:
        connection.executemany("INSERT INTO host_snapshots VALUES (?, 100, ?)", [
            (ip, json.dumps({"ip": ip, "scope": "local", "mac": "02:00:00:00:00:20"}))
            for ip in ("192.168.1.20", "192.168.1.21")])
    for search in ("dns", "Investigate tomorrow", "Laptop"):
        page = fresh.hosts({"range": ["all"], "search": [search], "review": ["to_analyze"],
                            "device": ["1" if device else "0"], "sort": ["review"], "limit": ["1"]})
        assert page["total"] == (1 if device else 2)
        assert page["items"][0]["user_status"] == "to_analyze"
        assert page["items"][0]["user_labels"] == ["lab", "dns"]
        assert page["items"][0]["user_note"] == "Investigate tomorrow"


def test_host_page_of_own_ip_shows_mac_of_the_monitored_interface(tmp_path: Path) -> None:
    """The host page of the computer running Slips shows the MAC of the monitored
    interface when redis and the saved profiles have no MAC for that IP."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.host_profiles_path = tmp_path / "hosts.sqlite"
    reader.redis = Mock()
    reader.redis.hgetall.return_value = {"input_type": "interface", "interface": "en0"}
    reader._live_host = Mock(return_value={"ip": "192.168.1.163", "live": True})
    reader._attach_current_host_scores = Mock()
    reader._host_ips = Mock(return_value=["192.168.1.163"])
    reader._host_load = Mock(return_value={})
    reader._ti_for_ip = Mock(return_value={})
    reader.alerts = Mock(return_value={"items": [], "total": 0})
    reader._get_evidence_stats_of_ips = Mock(return_value={
        "192.168.1.163": {"evidence": 0, "peak": None, "threat_rank": -1},
    })
    with patch("modules.web_interface.server.psutil.net_if_addrs", return_value={"en0": [
        SimpleNamespace(family=socket.AF_INET, address="192.168.1.163"),
        SimpleNamespace(family=psutil.AF_LINK, address="02:00:00:00:00:20"),
    ]}):
        host = reader.host("192.168.1.163")
    assert host["mac"] == "02:00:00:00:00:20"
    assert host["mac_source"] == "Monitored interface en0"


def test_review_can_be_saved_for_seen_host_without_saved_profile(tmp_path: Path) -> None:
    """A host that was seen in the run but has no saved profile yet can still get
    a name, note, review mark and labels. A host that was never seen is rejected."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.host_profiles_path = tmp_path / "hosts.sqlite"
    reader.output_dir = Path("fixture-run")
    reader.redis = Mock()
    reader._live_host = Mock(return_value={"observed_at": 100, "ip": "192.168.1.20"})
    fallback = reader._build_placeholder_host_profile("192.168.1.20")
    assert fallback["network_id"] == "run:fixture-run"
    reader.save_host_annotation("192.168.1.20", fallback["network_id"], "Printer", "Check tomorrow",
                                "to_analyze", ["office"])
    assert run_read_only_host_profiles_query(HostProfileStore.get_host_profiles, reader.host_profiles_path, "192.168.1.20")[0]["user_note"] == "Check tomorrow"
    assert run_read_only_host_profiles_query(HostProfileStore.get_triage_of_ips, reader.host_profiles_path, ["192.168.1.20"])["192.168.1.20"] == {
        "status": "to_analyze", "labels": ["office"]}
    reader._live_host.return_value = {"ip": "192.168.1.21"}
    with pytest.raises(ValueError, match="unavailable"):
        reader.save_host_annotation("192.168.1.21", fallback["network_id"], "Invented", "", "", [])


def test_flow_export_adds_human_review_and_keeps_slips_label(tmp_path: Path) -> None:
    """Each exported flow gets a human_review value from the reviews of its linked
    alerts and evidence: benign, malicious, or conflict when the reviews disagree.
    The label Slips gave the flow is not changed."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.executescript(
            "CREATE TABLE flows(uid TEXT PRIMARY KEY, flow TEXT, label TEXT, "
            "profileid TEXT, twid TEXT, aid TEXT, event_time REAL, "
            "retention_class TEXT);"
            "CREATE TABLE altflows(uid TEXT PRIMARY KEY, flow TEXT, label TEXT, "
            "profileid TEXT, twid TEXT, event_time REAL, retention_class TEXT);"
            "CREATE TABLE alerts(alert_id TEXT PRIMARY KEY);"
            "CREATE TABLE alert_reviews(alert_id TEXT PRIMARY KEY, "
            "status TEXT NOT NULL, note TEXT NOT NULL, updated_at REAL NOT NULL);"
            "CREATE TABLE evidence(evidence_id TEXT PRIMARY KEY);"
            "CREATE TABLE evidence_flows(evidence_id TEXT, uid TEXT);"
            "CREATE TABLE alert_evidence(alert_id TEXT, evidence_id TEXT);"
            "INSERT INTO alerts VALUES ('a-false');"
            "INSERT INTO evidence VALUES ('e-false'), ('e-true');"
            "INSERT INTO alert_evidence VALUES ('a-false', 'e-false');"
            "INSERT INTO evidence_flows VALUES "
            "('e-false','u-benign'), ('e-true','u-malicious'), "
            "('e-false','u-conflict'), ('e-true','u-conflict'), "
            "('e-false','u-alt');"
            "INSERT INTO flows VALUES "
            "('u-benign','{}','malicious','p','tw','a',1,'normal'),"
            "('u-malicious','{}','malicious','p','tw','a',1,'normal'),"
            "('u-conflict','{}','malicious','p','tw','a',1,'normal'),"
            "('u-unreviewed','{}','benign','p','tw','a',1,'normal');"
            "INSERT INTO altflows VALUES "
            "('u-alt','{}','malicious','p','tw',1,'normal');"
        )
    reader.save_review_action("alert", {
        "id": "a-false", "action": "review", "status": "resolved",
        "verdict": "false_positive", "note": "Checked this alert",
    })
    reader.save_review_action("evidence", {
        "id": "e-true", "action": "review", "status": "true_positive",
        "note": "Confirmed this evidence",
    })
    rows = {row["uid"]: row for row in reader.iterate_flows_with_review_labels()}
    assert {uid: row["human_review"] for uid, row in rows.items()} == {
        "u-benign": "benign", "u-malicious": "malicious",
        "u-conflict": "conflict", "u-unreviewed": "", "u-alt": "benign",
    }
    assert rows["u-benign"]["label"] == "malicious"
    assert rows["u-alt"]["aid"] is None


def test_flow_export_endpoint_downloads_tab_separated_flows() -> None:
    """/api/flows/export answers with a file download of tab separated flows that
    has both the Slips label and the human review of each flow."""
    _module_factory = ModuleFactory()
    reader = Mock()
    reader.iterate_flows_with_review_labels.return_value = iter([{
        "uid": "u-1", "flow": "{}", "label": "malicious",
        "profileid": "p", "twid": "tw", "aid": "a",
        "event_time": 1, "retention_class": "normal",
        "human_review": "benign",
    }])
    server = SlipsHTTPServer(("127.0.0.1", 0), RequestHandler, reader)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    try:
        with patch.object(RequestHandler, "_require_password", return_value=False):
            with urlopen(
                f"http://127.0.0.1:{server.server_address[1]}"
                "/api/flows/export", timeout=10
            ) as response:
                body = response.read().decode("utf-8")
                assert response.status == 200
                assert "attachment" in response.headers["Content-Disposition"]
        assert "label\tprofileid" in body
        assert "retention_class\thuman_review" in body
        assert "u-1\t{}\tmalicious" in body
        assert body.rstrip().endswith("normal\tbenign")
    finally:
        server.shutdown()
        server.server_close()
        server_thread.join(timeout=10)


@pytest.mark.parametrize(
    "entity, request_fields, expected_error",
    [
        ("alert", {"action": "review", "status": ["resolved"]}, "Unknown review status"),
        ("evidence", {"action": "review", "status": {"a": 1}}, "Unknown review status"),
        ("alert", {"action": "review", "status": "active", "verdict": ["false_positive"]}, "Unknown alert verdict"),
        ("alert", {"action": "review", "status": "active", "verdict": {}}, "Unknown alert verdict"),
        ("alert", {"action": "delete", "depth": ["flows"]}, "Unknown deletion depth"),
        ("evidence", {"action": "delete", "depth": {}}, "Unknown deletion depth"),
    ],
)
def test_review_request_with_list_or_dict_value_is_rejected(
    entity: str, request_fields: dict, expected_error: str
) -> None:
    """A list or a dict in the status, verdict or depth of a review request is
    answered with an error message. It used to raise a TypeError that the web
    server does not catch, so the browser got no answer at all."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    with pytest.raises(ValueError, match=expected_error):
        reader.save_review_action(entity, {"id": "record-1", "note": "checked", **request_fields})


def test_resolving_alert_requires_note_and_alert_can_be_reopened(tmp_path: Path) -> None:
    """An alert can't be resolved without a note. Once resolved it is no longer
    counted as open, and reopening it saves the new status and note."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute("CREATE TABLE alerts(alert_id TEXT PRIMARY KEY)")
        connection.execute("INSERT INTO alerts VALUES ('alert-1')")
    with pytest.raises(ValueError, match="note"):
        reader.save_review_action("alert", {
            "id": "alert-1", "action": "review", "status": "resolved", "note": ""
        })
    reader.save_review_action("alert", {
        "id": "alert-1", "action": "review", "status": "resolved",
        "note": "Checked the connection against the router log."
    })
    with sqlite3.connect(reader.sqlite_path) as connection:
        open_clause = reader._build_review_filter_sql(connection, "alert", "open", "alerts")
        resolved_clause = reader._build_review_filter_sql(
            connection, "alert", "resolved", "alerts"
        )
        assert connection.execute(
            f"SELECT COUNT(*) FROM alerts WHERE {open_clause}"
        ).fetchone()[0] == 0
        assert connection.execute(
            f"SELECT COUNT(*) FROM alerts WHERE {resolved_clause}"
        ).fetchone()[0] == 1
    reader.save_review_action("alert", {
        "id": "alert-1", "action": "review", "status": "active", "note": "Reopened"
    })
    with sqlite3.connect(reader.sqlite_path) as connection:
        assert connection.execute(
            "SELECT status, note FROM alert_reviews WHERE alert_id = 'alert-1'"
        ).fetchone() == ("active", "Reopened")


@pytest.mark.parametrize(
    ("review", "expected"),
    [("open", 1), ("active", 1), ("resolved", 1), ("all", 2)],
)
def test_alerts_grouped_by_host_count_only_alerts_matching_the_review_filter(
    tmp_path: Path, review: str, expected: int
) -> None:
    """The alerts grouped by host count only the alerts that match the selected
    review filter, so a resolved alert is left out unless it is asked for.

    Parameters:
        review: selected review filter.
        expected: number of alerts of the host that match it.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.redis = Mock()
    reader.redis.hget.return_value = "pcap"
    reader.score_mode = "ratl"
    reader._ip_context_for_ip = Mock(return_value={})
    reader._add_network_to_detections = Mock()
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.executescript(
            "CREATE TABLE alerts(alert_id TEXT PRIMARY KEY, ip_alerted TEXT, "
            "alert_time REAL, label TEXT, accumulated_ratl REAL);"
            "CREATE TABLE evidence(evidence_id TEXT, threat_level TEXT);"
            "CREATE TABLE alert_evidence(alert_id TEXT, evidence_id TEXT);"
            "INSERT INTO alerts VALUES "
            "('open','192.0.2.5',10,'malicious',5),"
            "('closed','192.0.2.5',11,'malicious',6);"
            "INSERT INTO evidence VALUES ('e1','high'),('e2','critical');"
            "INSERT INTO alert_evidence VALUES ('open','e1'),('closed','e2');"
        )
    reader.save_review_action("alert", {
        "id": "closed", "action": "review", "status": "resolved",
        "note": "Reviewed and closed"
    })
    result = reader.alerts({"range": ["all"], "review": [review], "group": ["host"]})
    assert result["items"][0]["alert_count"] == expected
    assert result["matching_total"] == expected
    assert result["open_total"] == 1


@pytest.mark.parametrize(
    ("depth", "expected_evidence", "expected_flows"),
    [
        ("alert", {"shared", "unique"}, {"shared-uid", "unique-uid"}),
        ("evidence", {"shared"}, {"shared-uid", "unique-uid"}),
        ("flows", {"shared"}, {"shared-uid"}),
    ],
)
def test_deleting_alert_keeps_evidence_and_flows_used_by_other_alerts(
    tmp_path: Path, depth: str, expected_evidence: set[str],
    expected_flows: set[str],
) -> None:
    """Deleting an alert together with its evidence or flows only removes the ones
    that no other alert or evidence uses, and the deletion is recorded.

    Parameters:
        depth: what to delete: only the alert, its evidence too, or its flows too.
        expected_evidence: IDs of the evidence that must be left.
        expected_flows: UIDs of the flows that must be left.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.history_path = tmp_path / "web_history.sqlite"
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.executescript(
            "CREATE TABLE alerts(alert_id TEXT PRIMARY KEY);"
            "CREATE TABLE evidence(evidence_id TEXT PRIMARY KEY);"
            "CREATE TABLE alert_evidence(alert_id TEXT, evidence_id TEXT);"
            "CREATE TABLE evidence_flows(evidence_id TEXT, uid TEXT);"
            "CREATE TABLE flows(uid TEXT PRIMARY KEY);"
            "CREATE TABLE altflows(uid TEXT PRIMARY KEY);"
            "INSERT INTO alerts VALUES ('first'), ('second');"
            "INSERT INTO evidence VALUES ('shared'), ('unique');"
            "INSERT INTO alert_evidence VALUES "
            "('first','shared'), ('first','unique'), ('second','shared');"
            "INSERT INTO evidence_flows VALUES "
            "('shared','shared-uid'), ('unique','shared-uid'), "
            "('unique','unique-uid');"
            "INSERT INTO flows VALUES ('shared-uid'), ('unique-uid');"
        )
    with sqlite3.connect(reader.history_path) as connection:
        connection.executescript(
            "CREATE TABLE flow_index(uid TEXT PRIMARY KEY);"
            "INSERT INTO flow_index VALUES ('shared-uid'), ('unique-uid');"
        )
    result = reader.save_review_action("alert", {
        "id": "first", "action": "delete", "depth": depth,
        "note": "Duplicate alert after investigation"
    })
    with sqlite3.connect(reader.sqlite_path) as connection:
        assert set(connection.execute(
            "SELECT alert_id FROM alerts"
        ).fetchall()) == {("second",)}
        assert {row[0] for row in connection.execute(
            "SELECT evidence_id FROM evidence"
        )} == expected_evidence
        assert {row[0] for row in connection.execute(
            "SELECT uid FROM flows"
        )} == expected_flows
        assert connection.execute(
            "SELECT COUNT(*) FROM review_deletions"
        ).fetchone()[0] == 1
    with sqlite3.connect(reader.history_path) as connection:
        assert {row[0] for row in connection.execute(
            "SELECT uid FROM flow_index"
        )} == expected_flows
    assert result["shared_preserved"] == (0 if depth == "alert" else 1)


def _authenticated_request(url: str) -> Request:
    """A request carrying a valid session cookie, for gated pages."""
    return Request(
        url, headers={"Cookie": f"{SESSION_COOKIE_NAME}={issue_token()}"}
    )


@pytest.mark.parametrize("case,expected", [
    ("scoped", True), ("legacy", True), ("both", True),
    ("invalid-scoped", False), ("none", False),
])
def test_request_is_logged_in_only_with_valid_session_cookie_of_this_slips(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str, expected: bool,
) -> None:
    """A request is logged in when it has a valid session cookie of this Slips
    installation, or a valid one with the old cookie name. A session cookie of
    another Slips web interface on localhost is ignored and doesn't break the login.

    Parameters:
        case: which session cookies the browser sends.
        expected: whether the request is logged in.
    """
    _factory = ModuleFactory()
    auth = tmp_path / "web-auth.json"
    auth.write_text(json.dumps({"hash": "ab" * 32}))
    monkeypatch.setattr(web_auth, "get_web_auth_path", lambda: str(auth))
    monkeypatch.setattr(web_auth, "ensure_web_password_matches_redis_password", Mock())
    name = web_auth.get_session_cookie_name()
    token = issue_token()
    values = {name: token}
    if case == "legacy":
        values = {SESSION_COOKIE_NAME: token}
    elif case == "both":
        values[SESSION_COOKIE_NAME] = "other-computer-session"
    elif case == "invalid-scoped":
        values = {name: "invalid", SESSION_COOKIE_NAME: token}
    elif case == "none":
        values = {}
    handler = RequestHandler.__new__(RequestHandler)
    handler.headers = {"Cookie": "; ".join(f"{key}={value}" for key, value in values.items())}
    assert handler._session_ok() is expected


def test_login_sets_http_only_same_site_session_cookie(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A correct password sets one session cookie named after this Slips
    installation. JavaScript and other websites can't read it, it lasts as long
    as a session does, and it is accepted as a valid session.
    """
    _factory = ModuleFactory()
    auth = tmp_path / "web-auth.json"
    auth.write_text(json.dumps({"hash": "ab" * 32}))
    monkeypatch.setattr(web_auth, "get_web_auth_path", lambda: str(auth))
    monkeypatch.setattr(web_auth, "ensure_web_password_matches_redis_password", Mock())
    monkeypatch.setattr("modules.web_interface.server.ensure_web_password_matches_redis_password", Mock())
    monkeypatch.setattr("modules.web_interface.server.is_locked_out", Mock(return_value=False))
    verifier = Mock(return_value=True)
    monkeypatch.setattr("modules.web_interface.server.verify_web_password", verifier)
    body = b"password=test-password"
    handler = RequestHandler.__new__(RequestHandler)
    handler.path = "/login"
    handler.client_address = ("127.0.0.1", 12345)
    handler.headers = {"Content-Length": str(len(body))}
    handler.rfile = BytesIO(body)
    handler._send_html = Mock()
    handler.do_POST()
    verifier.assert_called_once_with("test-password")
    headers = handler._send_html.call_args.kwargs["headers"]
    cookie = SimpleCookie(headers["Set-Cookie"])
    assert list(cookie) == [web_auth.get_session_cookie_name()]
    morsel = cookie[web_auth.get_session_cookie_name()]
    assert morsel["httponly"] and morsel["samesite"] == "Strict"
    assert morsel["path"] == "/"
    assert int(morsel["max-age"]) == web_auth.SESSION_TTL_SECONDS
    assert web_auth.is_session_cookie_valid({morsel.key: morsel.value})


def test_logs_sorted_by_module_include_logs_older_than_the_newest_100(tmp_path: Path) -> None:
    """Sorting the logs by something other than time sorts all the saved logs
    before cutting the page to 100 rows, so the oldest log can come first."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.history_path = tmp_path / "history.sqlite"
    initialize_history(reader.history_path)
    with connect_history(reader.history_path) as history:
        history.executemany(
            "INSERT INTO error_events(event_time, module, message, line) "
            "VALUES (?, ?, ?, ?)",
            [(float(index), "zzz", "newer", "newer") for index in range(101)]
            + [(0.0, "aaa", "oldest", "oldest")],
        )

    result = reader.logs({"sort": ["module"], "order": ["asc"], "scope": ["history"]})

    assert result["total"] == 102
    assert len(result["items"]) == 100
    assert result["items"][0]["module"] == "aaa"


@pytest.mark.parametrize("scope,start,end,metadata_start,expected", [
    ("current", "100", "", "", [140, 120, 100]),
    ("current", "100", "130", "", [120, 100]),
    ("current", "", "", "100", [140, 120, 100]),
    ("current", "", "", "", []),
    ("current", "nan", "", "", []),
    ("history", "100", "130", "", [140, 120, 100, 90]),
])
def test_logs_of_current_run_exclude_logs_from_before_the_run_started(
    tmp_path: Path, scope: str, start: str, end: str,
    metadata_start: str, expected: list[int],
) -> None:
    """The logs of the current run are the ones between the start and the end of
    this run, so errors of older runs in the same output directory are only shown
    in the history scope. An unknown scope is rejected.

    Parameters:
        scope: "current" for this run, "history" for all the saved logs.
        start: start time of the run in redis.
        end: end time of the run in redis, empty while it is running.
        metadata_start: start time in metadata/info.txt, used when redis has none.
        expected: times of the logs that are listed, newest first.
    """
    _factory = ModuleFactory()
    reader = object.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader.history_path = tmp_path / "history.sqlite"
    reader.redis = Mock()
    reader.redis.hgetall.return_value = {"analysis_start": start, "analysis_end": end,
                                       "input_type": "pcap", "file_start": "1"}
    if metadata_start:
        (tmp_path / "metadata").mkdir()
        (tmp_path / "metadata" / "info.txt").write_text(f"Slips start date: {metadata_start}\n")
    initialize_history(reader.history_path)
    with connect_history(reader.history_path) as history:
        history.executemany("INSERT INTO error_events(event_time,module,message,line) VALUES (?,'Profiler','error','raw')",
                            [(stamp,) for stamp in (90, 100, 120, 140)])
    result = reader.logs({"scope": [scope]})
    assert [item["event_time"] for item in result["items"]] == expected
    assert result["total"] == len(expected)
    assert result["scope"] == scope
    with pytest.raises(ValueError, match="Unknown log history scope"):
        reader.logs({"scope": ["invalid"]})


@pytest.mark.parametrize(
    ("sort_key", "order", "expected"),
    [
        ("bytes", "asc", ["flow-small", "flow-middle"]),
        ("ports", "asc", ["flow-small", "flow-middle"]),
        ("duration", "desc", ["flow-large", "flow-middle"]),
    ],
)
def test_host_flows_are_sorted_before_they_are_split_into_pages(
    tmp_path: Path, sort_key: str, order: str, expected: list[str]
) -> None:
    """The flows of a host are sorted over all the matching flows and then split
    into pages, also when sorting by a field that is only inside the saved flow,
    like the ports or the duration.

    Parameters:
        sort_key: column the flows are sorted by.
        order: "asc" or "desc".
        expected: UIDs of the first page of two flows.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.history_path = tmp_path / "history.sqlite"
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.redis = Mock()
    reader.redis.hget.return_value = "pcap"
    reader._host_ips = Mock(return_value=["10.0.0.1"])
    initialize_history(reader.history_path)
    records = [
        ("flow-large", 1.0, 30, 3000, 3.0),
        ("flow-middle", 2.0, 10, 2000, 2.0),
        ("flow-small", 3.0, 5, 1000, 1.0),
    ]
    with connect_history(reader.history_path) as history:
        history.executemany(
            "INSERT INTO flow_index(uid, flow_rowid, event_time, src_ip, "
            "dst_ip, proto, app_proto, bytes, packets, label) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (uid, index, timestamp, "10.0.0.1", "10.0.0.2", "tcp", "", size, 1, "")
                for index, (uid, timestamp, size, _, _) in enumerate(records, 1)
            ],
        )
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute("CREATE TABLE flows(uid TEXT, flow TEXT, label TEXT)")
        connection.executemany(
            "INSERT INTO flows VALUES (?, ?, ?)",
            [
                (uid, json.dumps({"sport": port, "dport": 443, "dur": duration}), "")
                for uid, _, _, port, duration in records
            ],
        )

    first = reader.flows_for_host(
        "10.0.0.1",
        {"range": ["all"], "sort": [sort_key], "order": [order], "limit": ["2"]},
    )

    assert [item["uid"] for item in first["items"]] == expected
    assert first["next_cursor"] is not None
    second = reader.flows_for_host(
        "10.0.0.1",
        {
            "range": ["all"], "sort": [sort_key], "order": [order],
            "limit": ["2"], "cursor": [first["next_cursor"]],
        },
    )
    assert len(second["items"]) == 1


def test_host_flows_filter_and_sort_by_threat_of_linked_evidence(tmp_path: Path) -> None:
    """The flows of a host can be filtered and sorted by the threat level of the
    evidence they caused. A flow with no evidence is still listed when no threat
    filter is set."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.history_path = tmp_path / "history.sqlite"
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.redis = Mock()
    reader.redis.hget.return_value = "pcap"
    reader._host_ips = Mock(return_value=["10.0.0.1"])
    initialize_history(reader.history_path)
    with connect_history(reader.history_path) as history:
        history.executemany(
            "INSERT INTO flow_index(uid, flow_rowid, event_time, src_ip, "
            "dst_ip, proto, app_proto, bytes, packets, label) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [(uid, index, float(index), "10.0.0.1", "10.0.0.2", "tcp", "", 1, 1, "")
             for index, uid in enumerate(["high", "info", "unlinked"], 1)],
        )
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.executescript(
            "CREATE TABLE flows(uid TEXT, flow TEXT, label TEXT);"
            "CREATE TABLE evidence(evidence_id TEXT, threat_level TEXT);"
            "CREATE TABLE evidence_flows(evidence_id TEXT, uid TEXT);"
            "INSERT INTO evidence VALUES ('e-high', 'high'), ('e-info', 'info');"
            "INSERT INTO evidence_flows VALUES ('e-high', 'high'), "
            "('e-info', 'info');"
        )
        connection.executemany(
            "INSERT INTO flows VALUES (?, '{}', '')",
            [(uid,) for uid in ["high", "info", "unlinked"]],
        )

    all_flows = reader.flows_for_host("10.0.0.1", {"range": ["all"]})
    high = reader.flows_for_host(
        "10.0.0.1", {"range": ["all"], "threat": ["high_or_more"]}
    )
    linked = reader.flows_for_host(
        "10.0.0.1", {"range": ["all"], "threat": ["info_or_more"]}
    )
    ordered = reader.flows_for_host(
        "10.0.0.1", {"range": ["all"], "sort": ["threat"], "order": ["desc"]}
    )

    assert all_flows["total"] == 3
    assert {item["uid"]: item["linked_threat_level"] for item in all_flows["items"]} == {
        "high": "high", "info": "info", "unlinked": None
    }
    assert [item["uid"] for item in high["items"]] == ["high"]
    assert {item["uid"] for item in linked["items"]} == {"high", "info"}
    assert [item["uid"] for item in ordered["items"]] == [
        "high", "info", "unlinked"
    ]


def test_host_profile_of_current_network_is_listed_first() -> None:
    """The saved profile of a host on the network that is connected now is listed
    before its profiles from other runs, so the name the user gave the host on
    this network is the one shown."""
    _module_factory = ModuleFactory()
    reader = object.__new__(RunDataReader)
    reader.output_dir = "output/test-run"
    reader.redis = Mock()
    reader.redis.hget.return_value = "100"
    reader.redis.hgetall.return_value = {
        "en0": json.dumps(
            {
                "connected": True,
                "local_network": "192.168.1.0/24",
                "gateway_mac": "d8:58:d7:1:ff:e1",
            }
        )
    }
    profiles = [
        {"network_id": "run:output/test-run:99", "user_name": ""},
        {
            "network_id": "gateway:d8:58:d7:1:ff:e1",
            "user_name": "homeassistant",
        },
    ]

    ordered = reader._sort_current_network_profile_first("192.168.1.185", profiles)

    assert ordered[0]["user_name"] == "homeassistant"
    assert profiles[0]["user_name"] == ""


def test_idle_connection_does_not_block_page_requests() -> None:
    """Verify a speculative idle browser connection cannot stall the server."""
    _module_factory = ModuleFactory()
    server = SlipsHTTPServer(("127.0.0.1", 0), RequestHandler, Mock())
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    port = int(server.server_address[1])
    idle_connection = socket.create_connection(("127.0.0.1", port), timeout=5)

    try:
        with patch.object(RequestHandler, "_require_password", return_value=False):
            with urlopen(f"http://127.0.0.1:{port}/", timeout=10) as response:
                assert response.status == 200
                page = response.read()
                assert b"Slips" in page
                assert b'class="brand-logo"' in page
                assert b'src="/slips-logo.png?v=4"' in page
                assert b'<span class="brand-name">Slips</span>' in page
            with urlopen(
                f"http://127.0.0.1:{port}/slips-logo.png?v=4", timeout=10
            ) as response:
                assert response.status == 200
                assert response.headers["Content-Type"] == "image/png"
                assert response.read().startswith(b"\x89PNG\r\n\x1a\n")
    finally:
        idle_connection.close()
        server.shutdown()
        server.server_close()
        server_thread.join(timeout=10)


@pytest.mark.parametrize("failure_point", ["headers", "body"])
@pytest.mark.parametrize(
    "disconnect_error", [BrokenPipeError, ConnectionResetError]
)
def test_json_response_ignores_client_disconnect(
    failure_point: str, disconnect_error: type[ConnectionError]
) -> None:
    """Stop sending JSON when the requesting client disconnects.

    Parameters:
        failure_point: Response operation interrupted by the client.
        disconnect_error: Socket exception raised for the disconnection.
    """
    _module_factory = ModuleFactory()
    handler = RequestHandler.__new__(RequestHandler)
    handler.send_response = Mock()
    handler.send_header = Mock()
    handler.end_headers = Mock()
    handler.wfile = Mock()
    if failure_point == "headers":
        handler.end_headers.side_effect = disconnect_error
    else:
        handler.wfile.write.side_effect = disconnect_error

    handler._send_json({"status": "ready"})

    handler.send_response.assert_called_once_with(200)


@pytest.mark.parametrize(
    "value, expected",
    [
        ("127.0.0.1", "127.0.0.1"),
        ("192.0.2.25", "192.0.2.25"),
    ],
)
def test_server_accepts_only_normalized_ipv4_bind_addresses(
    value: str, expected: str
) -> None:
    """Validate exact IPv4 server bind addresses.

    Parameters:
        value: Address supplied to the server.
        expected: Normalized address.
    """
    _module_factory = ModuleFactory()

    assert ipv4_address(value) == expected


@pytest.mark.parametrize("value", ["::1", "localhost", "0.0.0.0", "0.0.0.0/0"])
def test_server_rejects_non_ipv4_bind_addresses(value: str) -> None:
    """Reject hostnames, IPv6, and network ranges as listen addresses.

    Parameters:
        value: Invalid bind value supplied to the server.
    """
    _module_factory = ModuleFactory()

    with pytest.raises(argparse.ArgumentTypeError):
        ipv4_address(value)


def test_header_tracks_backend_heartbeat_and_freezes_uptime() -> None:
    """Keep retained pages honest after the Slips backend disconnects."""
    _module_factory = ModuleFactory()
    app_source = Path("modules/web_interface/app.js").read_text(
        encoding="utf-8"
    )
    style_source = Path("modules/web_interface/style.css").read_text(
        encoding="utf-8"
    )
    connection_renderer = app_source.split(
        "function renderConnectionState(", 1
    )[1].split("function toast", 1)[0]
    api_handler = app_source.split("async function api", 1)[1].split(
        "function renderTable", 1
    )[0]

    assert 'dot.className = "state-dot error"' in connection_renderer
    assert (
        'label.textContent = "Disconnected from backend"'
        in connection_renderer
    )
    assert 'const prefix = disconnected ? "Last uptime" : "Uptime"' in (
        connection_renderer
    )
    assert 'element.classList.toggle("error", disconnected)' in (
        connection_renderer
    )
    assert "state.runUptimeRunning && state.connected" in connection_renderer
    assert "payload.backend_status?.connected === true" in api_handler
    assert 'label.textContent = "Viewing saved results"' in connection_renderer
    assert "payload.run_identity?.saved_view === true" in api_handler
    assert "renderConnectionState(false);" in api_handler
    assert 'api("backendStatus", `/api/identity?${params}`, false, false, 10000)' in app_source
    assert "scheduleBackendStatusPoll();" in app_source
    assert ".run-state small.error { color: var(--danger); }" in style_source


@pytest.mark.parametrize("tab", ["alerts", "evidence", "hosts"])
def test_primary_tables_render_real_slips_score_column(tab: str) -> None:
    """Keep the real Slips score visible in the primary detection views.

    Parameters:
        tab: Web-interface view whose score display is verified.
    """
    _module_factory = ModuleFactory()
    app_source = Path("modules/web_interface/app.js").read_text(
        encoding="utf-8"
    )
    index_source = Path("modules/web_interface/index.html").read_text(
        encoding="utf-8"
    )

    if tab == "alerts":
        section = app_source.split(
            "function renderAlertDetailPane(record)", 1
        )[1].split("async function selectAlertDetailPane", 1)[0]
        assert '"Score", slipsScore(record)' in section
        assert '"Network", buildNetworkLabel(record)' in section
        assert 'id="alerts-detail-pane"' in index_source
    elif tab == "evidence":
        section = app_source.split("function renderEvidenceTable(payload)", 1)[
            1
        ].split("function formatEvidenceTime(timestamp)", 1)[0]
        assert '["Score", "score"]' in section
        assert "(row) => slipsScore(row)" in section
        assert 'id="evidence-right"' in index_source
        assert (
            '["Network", group.profile_ip ? buildNetworkLabel(group)'
            in app_source
        )
    else:
        section = app_source.split("async function loadHosts()", 1)[1].split(
            "function contextName", 1
        )[0]
        style_source = Path("modules/web_interface/style.css").read_text(
            encoding="utf-8"
        )
        summary_renderer = app_source.split("function setSummaryCards", 1)[
            1
        ].split("function renderOverview", 1)[0]
        assert 'data-host-column="score"' in index_source
        assert 'data-sort="score"' in index_source
        assert (
            'data-sort="peak_score">Threat · Peak score</th>' in index_source
        )
        assert "(row) => buildHostPeakScoreCell(row)" in section
        assert (
            'id="host-score-chart" class="line-chart" viewBox="0 0 1200 120"'
            in index_source
        )
        assert ".host-score-panel .line-chart { height: 120px" in style_source
        assert "height * renderedWidth / renderedHeight" in app_source
        assert "async function loadLegacyScoreHistory(params)" in app_source
        assert "compatibility_limited: total > records.length" in app_source
        assert 'params.set("profile", ip)' in app_source
        assert "if (!payload || state.host?.ip !== ip) return;" in app_source
        assert (
            "host.exact_aggregates = state.deviceView || staleAliases.length === 0"
            in app_source
        )
        assert "(row) => slipsScore(row)" in section
        assert "openHost(getPreferredHostIp(row), row)" in section
        host_workspace = app_source.split("async function openHost", 1)[
            1
        ].split("async function refreshHostWorkspace", 1)[0]
        assert 'range: "all", search: ip' in host_workspace
        assert ".find((row) => row.ip === ip)" in host_workspace
        assert "value instanceof Node" in summary_renderer
        assert "valueElement.append(value)" in summary_renderer
        assert "loadHostScoreHistory()" in app_source


@pytest.mark.parametrize(
    "renderer, expected",
    [
        ("const text =", "element.textContent = displayValue(value)"),
        ("const cell =", "td.textContent = displayValue(value)"),
        (
            "function setSummaryCards",
            "valueElement.textContent = displayValue(value)",
        ),
    ],
)
def test_shared_renderers_humanize_unix_timestamps(
    renderer: str, expected: str
) -> None:
    """Keep raw Unix epochs out of tables, cards, and detail fields.

    Parameters:
        renderer: Start of the shared renderer being checked.
        expected: Human-time conversion required inside that renderer.
    """
    _module_factory = ModuleFactory()
    app_source = Path("modules/web_interface/app.js").read_text(
        encoding="utf-8"
    )
    section = app_source.split(renderer, 1)[1].split("\n}", 1)[0]

    assert expected in section


@pytest.mark.parametrize(
    "expected",
    [
        "JSON.stringify(displayData(record), null, 2)",
        "JSON.stringify(displayData(host.ti), null, 2)",
        "JSON.stringify(displayData(value))",
        "String(displayValue(value))",
    ],
)
def test_nested_detail_fields_humanize_unix_timestamps(expected: str) -> None:
    """Keep raw Unix epochs out of nested and protocol detail fields.

    Parameters:
        expected: Required use of the recursive human-time formatter.
    """
    _module_factory = ModuleFactory()
    app_source = Path("modules/web_interface/app.js").read_text(
        encoding="utf-8"
    )

    assert expected in app_source


@pytest.mark.parametrize(
    "levels, expected",
    [
        (["info", "medium"], "medium"),
        (["high", "low", "critical"], "critical"),
        ([], "info"),
    ],
)
def test_highest_threat(levels: list[str], expected: str) -> None:
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)

    assert reader._highest_threat(levels) == expected


def test_configuration_explains_captured_run_snapshot(tmp_path) -> None:
    """Render every captured setting as explained data and redact secrets."""
    _module_factory = ModuleFactory()
    metadata = tmp_path / "metadata"
    metadata.mkdir()
    (metadata / "run.yaml").write_text(
        "parameters:\n  time_window_width: 3600\n"
        "detection:\n  evidence_detection_threshold: 0.43\n"
        "alert_summary:\n  llm_max_tokens: 1024\n"
        "web_interface:\n  enabled: true\n  api_key: keep-private\n",
        encoding="utf-8",
    )
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path

    result = reader.configuration()

    assert result["source"] == "run.yaml"
    assert result["total"] == 5
    parameters = result["sections"][0]
    assert (
        "evidence is accumulated" in parameters["settings"][0]["explanation"]
    )
    assert parameters["settings"][0]["changed"] is False
    detection = result["sections"][1]
    assert detection["settings"][0]["changed"] is True
    assert detection["settings"][0]["default"] == 0.25
    assert result["changed_total"] >= 1
    assert result["secret_total"] == 1
    assert result["sections"][2]["settings"][0]["value"] == 1024
    assert result["sections"][2]["settings"][0]["sensitive"] is False
    web_settings = result["sections"][3]["settings"]
    assert web_settings[1]["value"] == "Configured — hidden"
    assert web_settings[1]["sensitive"] is True
    assert web_settings[1]["default"] is None
    assert "keep-private" not in result["redacted_yaml"]
    assert "Configured — hidden" in result["redacted_yaml"]


def test_whitelists_returns_parsed_runtime_rules(tmp_path) -> None:
    """Show the active parsed rule rather than dumping whitelist text."""
    _module_factory = ModuleFactory()
    metadata = tmp_path / "metadata"
    metadata.mkdir()
    (metadata / "run.yaml").write_text(
        "whitelists:\n  enable_local_whitelist: true\n"
        "  enable_online_whitelist: false\n",
        encoding="utf-8",
    )
    (metadata / "run.conf").write_text(
        "ip,147.32.80.37,both,alerts\n", encoding="utf-8"
    )
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader.redis = Mock()
    reader.redis.hgetall.side_effect = lambda key: {
        "whitelist_IPs": {
            "147.32.80.37": json.dumps(
                {"from": "both", "what_to_ignore": "alerts"}
            )
        }
    }.get(key, {})
    reader.cache = Mock()
    reader.cache.zcard.return_value = 0

    result = reader.whitelists()

    assert result["total"] == 1
    assert result["rules"][0]["value"] == "147.32.80.37"
    assert result["rules"][0]["effect"] == (
        "Suppresses evidence and alerts when this value appears on the source or destination side."
    )


@pytest.mark.parametrize(
    "value, expected",
    [
        ("192.0.2.4", "192.0.2.4"),
        ("192.0.2.4:443", "192.0.2.4:443"),
        ("[2001:db8::1]:443", "[2001:db8::1]:443"),
        ("2001:db8::1", "2001:db8::1"),
        ("*:443", "*:443"),
    ],
)
def test_whitelist_ip_value_is_accepted_with_or_without_port(value: str, expected: str) -> None:
    """The value of an IP whitelist rule can be an IPv4 or IPv6, an IP with a
    port, or any IP with a port.

    Parameters:
        value: what the user typed.
        expected: value saved in the rule.
    """
    _module_factory = ModuleFactory()
    assert RunDataReader._normalize_whitelist_ip(value) == expected


@pytest.mark.parametrize(
    "value",
    ["*:0", "*:65536", "192.0.2.4:abc", "192.0.2.0/24", "bad,src,flows"],
)
def test_whitelist_ip_value_is_rejected_when_invalid(value: str) -> None:
    """A bad port, a network, or a value with commas is rejected, so it is never
    written to the whitelist file.

    Parameters:
        value: what the user typed.
    """
    _module_factory = ModuleFactory()
    with pytest.raises(ValueError):
        RunDataReader._normalize_whitelist_ip(value)


def test_ip_port_whitelist_rule_is_saved_to_file_and_redis_then_removed(tmp_path) -> None:
    """Adding an IP:port rule from the web interface writes it to the configured
    whitelist file and its backup, keeps the rules that were already there, and
    sends it to redis so the running Slips applies it. Slips can parse the saved
    rule, and removing it deletes it from the file and from redis."""
    factory = ModuleFactory()
    metadata = tmp_path / "metadata"
    metadata.mkdir()
    configured = tmp_path / "whitelist.conf"
    configured.write_text("ip,192.0.2.1,both,alerts\n", encoding="utf-8")
    (metadata / "run.yaml").write_text(
        "whitelists:\n  enable_local_whitelist: true\n"
        f"  local_whitelist_path: {configured}\n",
        encoding="utf-8",
    )
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader.redis = Mock()
    reader.redis.hexists.return_value = False
    reader.response_metadata = Mock(
        return_value={"backend_status": {"connected": True}}
    )

    saved = reader.add_or_remove_whitelist_rule("add", "192.0.2.4:443", "dst", "alerts")

    assert saved["value"] == "192.0.2.4:443"
    managed = configured
    assert "ip,192.0.2.4:443,dst,alerts" in managed.read_text(encoding="utf-8")
    assert (tmp_path / "whitelist.conf.bak").read_text(encoding="utf-8") == (
        managed.read_text(encoding="utf-8")
    )
    assert "ip,192.0.2.1,both,alerts" in configured.read_text(
        encoding="utf-8"
    )
    assert not (tmp_path / "whitelist.conf.web.conf").exists()
    reader.redis.hset.assert_called_once()
    whitelist = factory.create_whitelist_obj()
    whitelist.parser.local_whitelist_path = str(configured)
    whitelist.parser.parse()
    assert whitelist.parser.whitelisted_ips["192.0.2.4:443"] == {
        "from": "dst",
        "what_to_ignore": "alerts",
    }

    reader.add_or_remove_whitelist_rule("remove", "192.0.2.4:443", "dst", "alerts")
    assert "192.0.2.4:443" not in managed.read_text(encoding="utf-8")
    reader.redis.hdel.assert_called_once_with("whitelist_IPs", "192.0.2.4:443")


@pytest.mark.parametrize("value", ["192.0.2.10", "2001:db8::1"])
def test_blocking_whitelist_rule_is_saved_and_stops_blocking_of_the_ip(tmp_path: Path, value: str) -> None:
    """A rule that only stops Slips from blocking an IP is written to the
    configured whitelist file, where the blocking modules read it, and to redis.
    Removing the rule allows blocking that IP again.

    Parameters:
        value: IPv4 or IPv6 of one host.
    """
    factory = ModuleFactory()
    metadata = tmp_path / "metadata"
    metadata.mkdir()
    path = tmp_path / "whitelist.conf"
    path.write_text("")
    (metadata / "run.yaml").write_text(
        "whitelists:\n  enable_local_whitelist: true\n"
        f"  local_whitelist_path: {path}\n"
    )
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader.redis = Mock()
    reader.redis.hexists.return_value = False
    reader.response_metadata = Mock(return_value={"backend_status": {"connected": True}})

    reader.add_or_remove_whitelist_rule("add", value, "both", "blocking")

    assert f"ip,{value},both,blocking\n" in path.read_text()
    policy = factory.create_blocking_whitelist_obj(str(path))
    assert policy.is_whitelisted_from_blocking(value)
    reader.redis.hset.assert_called_once_with(
        "whitelist_IPs", value,
        json.dumps({"from": "both", "what_to_ignore": "blocking"}),
    )
    reader.add_or_remove_whitelist_rule("remove", value, "both", "blocking")
    assert f"ip,{value},both,blocking" not in path.read_text()
    policy._next_file_check = 0
    assert not policy.is_whitelisted_from_blocking(value)


@pytest.mark.parametrize(
    "value,direction,evidence_type,rule_type",
    [
        ("192.0.2.10:443", "both", None, "ip"),
        ("192.0.2.10", "src", None, "ip"),
        ("192.0.2.10", "both", "ARP_SCAN", "ip"),
        ("/example", "both", None, "uri"),
    ],
)
def test_blocking_whitelist_rule_is_rejected_unless_one_ip_on_both_sides(
    value: str, direction: str, evidence_type: str | None, rule_type: str
) -> None:
    """A rule that stops blocking has to be one IP, for both directions and for
    all evidence types. A port, one direction, one evidence type or a URI is
    rejected.

    Parameters:
        value: value of the rule.
        direction: "src", "dst" or "both".
        evidence_type: evidence type the rule is limited to, None for all.
        rule_type: "ip" or "uri".
    """
    _factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    with pytest.raises(ValueError):
        reader.add_or_remove_whitelist_rule(
            "add", value, direction, "blocking", evidence_type, rule_type
        )


def test_whitelist_rule_is_not_saved_when_the_whitelist_file_is_missing(tmp_path: Path) -> None:
    """When the configured whitelist file is gone and has no backup, adding a rule
    fails instead of creating a new file with only that rule, which would hide
    that all the user's own rules were lost.
    """
    _module_factory = ModuleFactory()
    metadata = tmp_path / "metadata"
    metadata.mkdir()
    configured = tmp_path / "personal-whitelist.conf"
    (metadata / "run.yaml").write_text(
        "whitelists:\n  enable_local_whitelist: true\n"
        f"  local_whitelist_path: {configured}\n",
        encoding="utf-8",
    )
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader.redis = Mock()
    reader.redis.hexists.return_value = False
    reader.response_metadata = Mock(
        return_value={"backend_status": {"connected": True}}
    )

    with pytest.raises(FileNotFoundError, match="will not start"):
        reader.add_or_remove_whitelist_rule(
            "add", "192.0.2.4", "src", "alerts", "ARP_SCAN"
        )
    assert not configured.exists()
    reader.redis.hset.assert_not_called()


def test_missing_whitelist_file_is_restored_from_backup_before_adding_rule(
    tmp_path: Path,
) -> None:
    """When the whitelist file is gone but its backup exists, the file is restored
    from the backup first, so the user's own rules are kept next to the new rule.
    """
    _module_factory = ModuleFactory()
    metadata = tmp_path / "metadata"
    metadata.mkdir()
    configured = tmp_path / "personal-whitelist.conf"
    backup = tmp_path / "personal-whitelist.conf.bak"
    backup.write_text("domain,example.com,both,alerts\n", encoding="utf-8")
    (metadata / "run.yaml").write_text(
        "whitelists:\n  enable_local_whitelist: true\n"
        f"  local_whitelist_path: {configured}\n",
        encoding="utf-8",
    )
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader.redis = Mock()
    reader.redis.hexists.return_value = False
    reader.response_metadata = Mock(
        return_value={"backend_status": {"connected": True}}
    )

    reader.add_or_remove_whitelist_rule(
        "add", "192.0.2.4", "src", "alerts", "ARP_SCAN"
    )

    content = configured.read_text(encoding="utf-8")
    assert "domain,example.com,both,alerts" in content
    assert "ip,192.0.2.4,src,alerts,ARP_SCAN" in content
    assert backup.read_text(encoding="utf-8") == content
    reader.redis.hset.assert_called_once()


def test_uri_whitelist_rule_is_saved_to_file_and_redis_then_removed(tmp_path) -> None:
    """A request URI rule, here with spaces and symbols, is written to the
    whitelist file as it was typed, parsed back by Slips, sent to redis, and can
    be removed.
    """
    factory = ModuleFactory()
    metadata = tmp_path / "metadata"
    metadata.mkdir()
    configured = tmp_path / "whitelist.conf"
    configured.write_text("", encoding="utf-8")
    (metadata / "run.yaml").write_text(
        "whitelists:\n  enable_local_whitelist: true\n"
        f"  local_whitelist_path: {configured}\n",
        encoding="utf-8",
    )
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader.redis = Mock()
    reader.redis.hexists.return_value = False
    reader.response_metadata = Mock(
        return_value={"backend_status": {"connected": True}}
    )
    uri = "/info?txtAirPlay&txtRAOP RTSP/1."

    saved = reader.add_or_remove_whitelist_rule("add", uri, "both", "flows", None, "uri")

    assert saved["rule_type"] == "uri"
    assert f"uri,{uri},both,flows" in configured.read_text(encoding="utf-8")
    whitelist = factory.create_whitelist_obj()
    whitelist.parser.local_whitelist_path = str(configured)
    whitelist.parser.parse()
    assert whitelist.parser.whitelisted_uris[uri] == {
        "from": "both",
        "what_to_ignore": "flows",
    }
    reader.redis.hset.assert_called_once()
    assert reader.redis.hset.call_args.args[0] == "whitelist_uris"

    reader.add_or_remove_whitelist_rule("remove", uri, "both", "flows", None, "uri")
    assert uri not in configured.read_text(encoding="utf-8")
    reader.redis.hdel.assert_called_once_with("whitelist_uris", uri)


def test_ip_whitelist_rule_for_one_evidence_type_is_saved_and_removed(tmp_path) -> None:
    """An IP rule can ignore the alerts of only one evidence type. It is saved
    with that type in the file and in redis, Slips parses it back, and it can be
    removed.
    """
    factory = ModuleFactory()
    metadata = tmp_path / "metadata"
    metadata.mkdir()
    configured = tmp_path / "whitelist.conf"
    configured.write_text("", encoding="utf-8")
    (metadata / "run.yaml").write_text(
        "whitelists:\n  enable_local_whitelist: true\n"
        f"  local_whitelist_path: {configured}\n",
        encoding="utf-8",
    )
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader.redis = Mock()
    reader.redis.hexists.return_value = False
    reader.response_metadata = Mock(
        return_value={"backend_status": {"connected": True}}
    )

    saved = reader.add_or_remove_whitelist_rule(
        "add", "192.0.2.4", "src", "alerts", "ARP_SCAN"
    )

    assert saved["evidence_type"] == "ARP_SCAN"
    managed = configured
    assert "ip,192.0.2.4,src,alerts,ARP_SCAN" in managed.read_text(
        encoding="utf-8"
    )
    whitelist = factory.create_whitelist_obj()
    whitelist.parser.local_whitelist_path = str(configured)
    whitelist.parser.parse()
    assert (
        whitelist.parser.whitelisted_ips["192.0.2.4|ARP_SCAN"]["evidence_type"]
        == "ARP_SCAN"
    )

    reader.add_or_remove_whitelist_rule(
        "remove", "192.0.2.4", "src", "alerts", "ARP_SCAN"
    )
    assert "ip,192.0.2.4,src,alerts,ARP_SCAN" not in managed.read_text(
        encoding="utf-8"
    )
    reader.redis.hdel.assert_called_once_with(
        "whitelist_IPs", "192.0.2.4|ARP_SCAN"
    )


def test_old_web_whitelist_file_is_merged_into_the_configured_file(tmp_path: Path) -> None:
    """Older versions saved the rules added from the web interface in a separate
    ".web.conf" file. The next save moves those rules into the configured
    whitelist file and deletes the old file."""
    _module_factory = ModuleFactory()
    metadata = tmp_path / "metadata"
    metadata.mkdir()
    configured = tmp_path / "whitelist.conf"
    configured.write_text("ip,192.0.2.1,both,alerts\n", encoding="utf-8")
    legacy = tmp_path / "whitelist.conf.web.conf"
    legacy.write_text("ip,192.0.2.5,src,alerts,ARP_SCAN\n", encoding="utf-8")
    (metadata / "run.yaml").write_text(
        "whitelists:\n  enable_local_whitelist: true\n"
        f"  local_whitelist_path: {configured}\n",
        encoding="utf-8",
    )
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader.redis = Mock()
    reader.redis.hexists.return_value = False
    reader.response_metadata = Mock(
        return_value={"backend_status": {"connected": True}}
    )

    reader.add_or_remove_whitelist_rule("add", "192.0.2.6", "src", "alerts")

    content = configured.read_text(encoding="utf-8")
    assert "ip,192.0.2.5,src,alerts,ARP_SCAN" in content
    assert "ip,192.0.2.6,src,alerts" in content
    assert not legacy.exists()


@pytest.mark.parametrize(
    "ignored, evidence_type",
    [("flows", "ARP_SCAN"), ("alerts", "NOT_A_DETECTION")],
)
def test_whitelist_rule_with_bad_evidence_type_is_rejected(
    ignored: str, evidence_type: str
) -> None:
    """A rule for one evidence type can only ignore alerts, and the type has to be
    a real Slips evidence type.

    Parameters:
        ignored: what the rule ignores.
        evidence_type: evidence type the rule is limited to.
    """
    _factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)

    with pytest.raises(ValueError):
        reader.add_or_remove_whitelist_rule(
            "add", "192.0.2.4", "src", ignored, evidence_type
        )


@pytest.mark.parametrize("dst_port", [None, 902])
@pytest.mark.parametrize("rule_type", [None, "domain"])
def test_whitelist_post_saves_rule_with_the_fields_of_the_request(
    dst_port: int | None, rule_type: str | None,
) -> None:
    """A logged in POST to /api/whitelists saves the rule with the fields of the
    request, including the rule type and destination port when it has them, and
    answers with the saved rule.

    Parameters:
        dst_port: destination port in the request, None when it has none.
        rule_type: rule type in the request, None when it has none.
    """
    _module_factory = ModuleFactory()
    reader = Mock()
    reader.add_or_remove_whitelist_rule.return_value = {
        "action": "add",
        "value": "192.0.2.4:443",
        "direction": "dst",
        "ignore": "alerts",
    }
    server = SlipsHTTPServer(("127.0.0.1", 0), RequestHandler, reader)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    utils.start_thread(worker, Mock())
    request = Request(
        f"http://127.0.0.1:{server.server_address[1]}/api/whitelists",
        data=json.dumps(
            {
                "action": "add",
                "value": "192.0.2.4:443",
                "direction": "dst",
                "ignore": "alerts",
                **({"rule_type": rule_type} if rule_type else {}),
                **({"dst_port": dst_port} if dst_port is not None else {}),
            }
        ).encode(),
        headers={
            "Content-Type": "application/json",
            "Cookie": f"{SESSION_COOKIE_NAME}={issue_token()}",
        },
        method="POST",
    )
    try:
        with urlopen(request, timeout=5) as response:
            assert response.status == 200
            assert json.load(response)["value"] == "192.0.2.4:443"
        reader.add_or_remove_whitelist_rule.assert_called_once_with(
            "add", "192.0.2.4:443", "dst", "alerts",
            *((None, rule_type) if rule_type else ()),
            **({"dst_port": dst_port} if dst_port is not None else {}),
        )
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)


@pytest.mark.parametrize("requires_password", [True, False])
def test_whitelist_post_from_another_computer_needs_password_protection(
    requires_password: bool,
) -> None:
    """A whitelist change that comes from another computer is only accepted when
    the web interface is protected by a password. Without one, anyone on the
    network could whitelist their own IP.

    Parameters:
        requires_password: whether the web interface asks for a password.
    """
    _module_factory = ModuleFactory()
    body = json.dumps(
        {
            "action": "add",
            "value": "192.0.2.4:443",
            "direction": "dst",
            "ignore": "alerts",
        }
    ).encode()
    reader = Mock()
    reader.add_or_remove_whitelist_rule.return_value = {"value": "192.0.2.4:443"}
    handler = RequestHandler.__new__(RequestHandler)
    handler.path = "/api/whitelists"
    handler.client_address = ("192.168.1.20", 54321)
    handler.headers = {
        "Host": "192.168.1.10:55000",
        "Origin": "http://192.168.1.10:55000",
        "Content-Type": "application/json",
        "Content-Length": str(len(body)),
    }
    handler.rfile = BytesIO(body)
    handler.server = SimpleNamespace(reader=reader)
    handler._send_json = Mock()
    handler._require_password = Mock(return_value=requires_password)
    handler._session_ok = Mock(return_value=True)

    handler.do_POST()

    if requires_password:
        reader.add_or_remove_whitelist_rule.assert_called_once_with(
            "add", "192.0.2.4:443", "dst", "alerts"
        )
        handler._send_json.assert_called_once_with(
            reader.add_or_remove_whitelist_rule.return_value
        )
    else:
        reader.add_or_remove_whitelist_rule.assert_not_called()
        handler._send_json.assert_called_once_with(
            {"error": "Remote whitelist changes require web login"},
            HTTPStatus.FORBIDDEN,
        )


def test_whitelisted_evidence_reports_matching_ip_port_rule() -> None:
    """Evidence whose victim IP and destination port match an "IP:port" whitelist
    rule, here an IPv6 in brackets, reports that rule as the reason it was
    excluded."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    record = {
        "dst_port": 443,
        "victim": {
            "value": "2001:db8::1",
            "ioc_type": "IP",
            "direction": "DST",
        },
    }
    rules = [
        {
            "type": "IP address",
            "value": "[2001:db8::1]:443",
            "direction": "dst",
            "ignore": "alerts",
            "effect": "Suppressed",
        }
    ]

    matches = reader._whitelist_matches_for_record(record, rules)

    assert len(matches) == 1
    assert matches[0]["rule"] == "[2001:db8::1]:443"


def test_whitelisted_evidence_reports_matching_victim_rule() -> None:
    """Explain why Slips retained evidence but did not add it to the score."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader._runtime_whitelist_rules = Mock(
        return_value=[
            {
                "type": "IP address",
                "value": "147.32.80.37",
                "direction": "both",
                "ignore": "alerts",
                "effect": "Suppresses evidence and alerts.",
            }
        ]
    )
    items = [
        {
            "id": "evidence-1",
            # persisted by Evidence Handler in SQLite's evidence.whitelisted
            "whitelisted": 1,
            "attacker": {
                "value": "91.231.89.211",
                "ioc_type": "IP",
                "direction": "SRC",
            },
            "victim": {
                "value": "147.32.80.37",
                "ioc_type": "IP",
                "direction": "DST",
            },
        }
    ]

    reader._annotate_whitelisted_evidence(items)

    assert items[0]["whitelisted"] is True
    assert items[0]["whitelist_matches"] == [
        {
            "entity": "victim",
            "type": "IP address",
            "value": "147.32.80.37",
            "rule": "147.32.80.37",
            "direction": "both",
            "ignore": "alerts",
            "effect": "Suppresses evidence and alerts.",
        }
    ]


def test_configuration_and_whitelist_tabs_are_wired() -> None:
    """Keep both run-inspection tabs and evidence exclusion UI reachable."""
    _module_factory = ModuleFactory()
    app_source = Path("modules/web_interface/app.js").read_text(
        encoding="utf-8"
    )
    index_source = Path("modules/web_interface/index.html").read_text(
        encoding="utf-8"
    )
    server_source = Path("modules/web_interface/server.py").read_text(
        encoding="utf-8"
    )

    assert 'data-tab="configuration"' in index_source
    assert 'data-tab="whitelists"' in index_source
    assert 'id="configuration-sections"' in index_source
    assert 'id="whitelists-table"' in index_source
    assert "function whitelistHandling" not in app_source
    assert "const whitelistHandling" in app_source
    assert 'path == "/api/configuration"' in server_source
    assert 'path == "/api/whitelists"' in server_source


def test_overview_prioritizes_operational_data() -> None:
    """Keep supporting metadata and logs out of the operational overview."""
    _module_factory = ModuleFactory()
    app_source = Path("modules/web_interface/app.js").read_text(
        encoding="utf-8"
    )
    server_source = Path("modules/web_interface/server.py").read_text(
        encoding="utf-8"
    )
    index_source = Path("modules/web_interface/index.html").read_text(
        encoding="utf-8"
    )
    overview = index_source.split('<section id="overview"', 1)[1].split(
        '<section id="logs"', 1
    )[0]
    metadata = index_source.split('<section id="metadata"', 1)[1].split(
        '<section id="alerts"', 1
    )[0]

    assert (
        'rel="icon" href="/slips-logo.png?v=4" type="image/png" sizes="512x512"'
        in index_source
    )
    assert 'data-tab="logs"' in index_source
    assert 'data-tab="metadata"' in index_source
    assert 'id="logs-table"' in index_source
    assert 'id="run-metadata"' in index_source
    assert 'id="metadata-device"' in metadata
    assert 'id="modules-table"' in metadata
    assert 'id="modules-table"' not in overview
    assert 'api("metadataOverview", `/api/overview${state.networkOnly' in app_source
    assert "Data sources" not in overview
    assert "Run metadata" not in overview
    assert "Recent log events" not in overview
    assert 'id="overview-status"' in overview
    assert 'id="overview-system"' in overview
    assert 'id="summary-cards"' in overview
    assert 'id="overview-details" hidden' in overview
    assert "function renderOverviewStatus(data)" in app_source
    assert "function renderOverviewSystem(data)" in app_source
    assert '["Firewall blocks", firewall.current' in app_source
    assert 'sort: "cpu_percent", order: "desc"' in app_source
    assert 'id="load-module-evidence" disabled' in index_source
    assert '`/api/overview/evidence-counts${scope}`' in app_source
    assert "async function loadOverviewEvidenceCounts" in app_source
    assert "const count = state.titleAlertCount" in app_source
    assert "/api/live-counts" not in app_source
    assert "titleTimer" not in app_source
    assert 'path == "/api/live-counts"' in server_source
    assert "updatePageTitle({ alerts: data.counts.alerts" not in app_source
    assert "updatePageTitle({ [name]: payload.full_total" not in app_source


@pytest.mark.parametrize(
    "input_type, offset",
    [("interface", 0), ("file", -5 * 24 * 60 * 60)],
)
def test_live_counts_include_only_alerts_and_hosts_of_the_last_hour(
    tmp_path: Path, input_type: str, offset: int
) -> None:
    """The live counts are the alerts and hosts of the last hour: the last hour of
    today for an interface, and the hour before the newest saved event for a
    file. Asking only for alerts returns only the number of alerts.

    Parameters:
        input_type: what Slips is analyzing, an interface or a file.
        offset: seconds between now and the newest event of the run.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.history_path = tmp_path / "history.sqlite"
    reader.redis = Mock()
    reader.redis.hget.return_value = input_type
    newest = time.time() + offset
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute("CREATE TABLE alerts (alert_time REAL)")
        connection.executemany(
            "INSERT INTO alerts VALUES (?)",
            [(newest - 60,), (newest - 7200,)],
        )
    with sqlite3.connect(reader.history_path) as connection:
        connection.execute(
            "CREATE TABLE host_snapshots (ip TEXT, observed_at REAL)"
        )
        connection.execute(
            "CREATE TABLE flow_index (event_time REAL, src_ip TEXT, dst_ip TEXT)"
        )
        connection.executemany(
            "INSERT INTO host_snapshots VALUES (?, ?)",
            [
                ("192.0.2.1", newest - 5000),
                ("192.0.2.2", newest - 7200),
                ("192.0.2.3", newest - 300),
            ],
        )
        connection.executemany(
            "INSERT INTO flow_index VALUES (?, ?, ?)",
            [
                (newest - 120, "192.0.2.1", "192.0.2.10"),
                (newest - 7200, "192.0.2.2", "192.0.2.10"),
            ],
        )

    assert reader.count_live_alerts_and_hosts() == {"alerts": 1, "hosts": 2}
    assert reader.count_live_alerts_and_hosts({"counts": ["alerts"]}) == {"alerts": 1}


@pytest.mark.parametrize("name,count,expected", [
    ("Current run", None, "Slips"), ("sebas-en0", None, "Slips · sebas-en0"),
    ("sebas-en0", 0, "Slips (0 alerts) · sebas-en0"),
    ("sebas-en0", 1, "Slips (1 alert) · sebas-en0"),
    ("sebas-en0", 7, "Slips (7 alerts) · sebas-en0"),
])
def test_browser_title_shows_alert_count_and_run_name(name: str, count: int | None, expected: str) -> None:
    """The title of the browser tab shows the number of alerts and the name of the
    run. The default run name and an unknown number of alerts are left out.

    Parameters:
        name: name of the run shown in the header.
        count: number of alerts the server last reported, None when unknown.
        expected: title of the browser tab.
    """
    _module_factory = ModuleFactory()
    if not shutil.which("node"):
        pytest.skip("Node.js is required for the browser title test")
    script = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync('modules/web_interface/app.js', 'utf8');
const definition = source.match(/function updatePageTitle\(\) \{[\s\S]*?\n\}/);
const context = { document: {}, state: {titleAlertCount: COUNT}, byId: () => ({textContent: NAME}) };
vm.createContext(context);
vm.runInContext(definition[0], context);
context.updatePageTitle();
assert.equal(context.document.title, EXPECTED);
"""
    result = subprocess.run(
        ["node", "-e", script.replace("NAME", json.dumps(name)).replace("COUNT", json.dumps(count)).replace("EXPECTED", json.dumps(expected))],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("device", [False, True])
@pytest.mark.parametrize("selection,expected", [
    ({"range": ["connection"]}, 1), ({"range": ["live"]}, 0),
    ({"range": ["all"]}, 1), ({"review": ["resolved"]}, 1), ({"review": ["all"]}, 2),
    ({"search": ["older-open"]}, 1), ({"search": ["missing"]}, 0),
    ({"search": ["unknown port"]}, 1),
    ({"threat": ["medium_or_more"]}, 1), ({"threat": ["high_or_more"]}, 0),
    ({"range": ["custom"], "from": ["1999994500"], "to": ["2000000000"]}, 1),
    ({"range": ["custom"], "from": ["1999999000"], "to": ["2000000000"]}, 0),
])
def test_title_alert_count_matches_alerts_list_for_every_filter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, device: bool,
    selection: dict[str, list[str]], expected: int,
) -> None:
    """The number of alerts in the browser title is the number the Alerts tab
    lists with the same time, review, search and threat filters. It includes open
    alerts older than one hour and leaves out the alerts of other networks.

    Parameters:
        device: whether IPs with the same MAC are shown as one host.
        selection: filters selected in the Alerts tab.
        expected: number of alerts of the current network that match them.
    """
    _factory = ModuleFactory()
    now = 2_000_000_000.0
    monkeypatch.setattr("modules.web_interface.server.time.time", lambda: now)
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    current = "gateway:aa:bb:cc:dd:ee:01"
    reader._active_network_filter = InterfaceNetworkFilter(current, ((now - 7200, current),), now - 7200)
    reader._connection_only = True
    reader._get_header_networks = Mock(return_value={})
    reader._get_current_connection_start = Mock(return_value=now - 7200)
    reader.validate_run_identity = Mock(return_value={})
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.executescript("DELETE FROM alerts; DELETE FROM evidence; DELETE FROM alert_evidence;"
            "CREATE TABLE alert_reviews(alert_id TEXT PRIMARY KEY, status TEXT);")
        for identifier, age, network, status in [
            ("older-open", 5400, current, "active"), ("resolved", 4000, current, "resolved"),
            ("other-network", 30, "gateway:other", "active"), ("before-session", 9000, current, "active"),
        ]:
            connection.execute("INSERT INTO alerts VALUES (?, '192.168.1.2', ?, 'malicious', 5)", (identifier, now - age))
            connection.execute("INSERT INTO evidence(evidence_id,evidence_time,profile_ip,threat_level,evidence_type,data) "
                "VALUES (?,?, '192.168.1.2','medium','UNKNOWN_PORT',?)",
                (identifier, now - age, json.dumps({"detection_provenance": {"network_id": network}})))
            connection.execute("INSERT INTO alert_evidence VALUES (?,?)", (identifier, identifier))
            connection.execute("INSERT INTO alert_reviews VALUES (?,?)", (identifier, status))
    query = {"range": ["connection"], "network": ["connection"], "review": ["open"], "group": ["host"],
             "device": ["1" if device else "0"], "hide_excluded": ["1"], "limit": ["1"], **selection}
    alerts_list = reader.alerts(query)
    assert alerts_list["matching_total"] == expected
    assert reader.identity({**query, "title_alerts": ["1"]})["alert_count"] == expected
    assert reader.alerts({**query, "count_only": ["1"], "cursor": [reader._encode_cursor(0, "ignored")]})["matching_total"] == expected



@pytest.mark.parametrize("mode", ["grouped", "type", "host"])
def test_evidence_records_list_stays_filled_after_selecting_and_refreshing(mode: str) -> None:
    """In a real browser, the list of evidence of a group stays filled and keeps
    its selected row after opening an evidence, moving to the next one,
    refreshing and sorting.

    Parameters:
        mode: evidence grouping selected in the Evidence tab.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    script = (assets / "app.js").read_text().split(
        "let viewPreferencesTimer = null;", 1
    )[0]
    records = [
        {"id": f"record-{index}", "profile_ip": "192.0.2.1",
         "evidence_type": "UNKNOWN_PORT", "module": "conn_analyzer",
         "timestamp": 1793000000 + index, "threat_level": "medium",
         "confidence": 0.8, "flow_count": 1, "alert_ids": [],
         "description": f"Unknown port connection {index}",
         "alert_score": index / 10, "alert_threshold": 1.2}
        for index in range(1, 4)
    ]
    errors = []
    queries = []

    def respond(route: object) -> None:
        """Answers the browser with the real page files and three evidence, with
        no Slips running.

        Parameters:
            route: HTTP request of the browser.
        """
        from urllib.parse import parse_qs, urlparse

        url = urlparse(route.request.url)
        query = parse_qs(url.query)
        if url.path == "/":
            route.fulfill(path=str(assets / "index.html"))
        elif url.path == "/app.js":
            route.fulfill(body="", content_type="text/javascript")
        elif url.path == "/style.css":
            route.fulfill(path=str(assets / "style.css"))
        elif url.path == "/api/evidence":
            queries.append(query)
            items = [{**records[0], "id": "group-1", "evidence_count": 3, "alert_count": 0}] if query.get("group") else list(records)
            if query.get("sort") == ["score"]:
                items.sort(key=lambda row: row["alert_score"], reverse=query.get("order") == ["desc"])
            route.fulfill(json={"items": items, "total": len(items), "page_size": len(items), "next_cursor": None})
        else:
            route.fulfill(json={"items": [], "total": 0, "names": {}})

    with playwright.sync_playwright() as engine:
        try:
            browser = engine.chromium.launch(channel="chrome", headless=True)
        except playwright.Error as error:
            pytest.skip(f"Chrome is required for browser evidence checks: {error}")
        try:
            page = browser.new_page(viewport={"width": 2000, "height": 1000})
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.add_script_tag(content=script)
            page.evaluate("""async mode => {
              state.activeTab = 'evidence';
              document.querySelectorAll('main > .panel').forEach(panel => panel.classList.remove('active'));
              byId('evidence').classList.add('active');
              byId('evidence-view').value = mode;
              await loadEvidence();
              if (mode !== 'individual') selectEvidenceGroup(state.pages.evidence.items[0]);
            }""", mode)
            rows = page.locator("#evidence-records-table tbody tr[data-clickable]")
            rows.first.wait_for()
            assert rows.count() == 3
            rows.first.click()
            page.wait_for_function("state.evidenceDetail.record?.id === 'record-1'")
            assert rows.count() == 3
            page.locator("#evidence-detail button", has_text="next ↓").click()
            page.wait_for_function("state.evidenceDetail.record?.id === 'record-2'")
            assert page.locator("#evidence-records-table tr.selected").get_attribute("data-evidence-id") == "record-2"
            rows.nth(1).focus()
            before = len(queries)
            page.evaluate("async () => { await loadEvidence(); await loadEvidence(); }")
            assert len(queries) == before + 2
            assert rows.count() == 3
            assert page.locator("#evidence-records-table tr.selected").get_attribute("data-evidence-id") == "record-2"
            assert page.evaluate("document.activeElement.dataset.evidenceId") == "record-2"
            page.locator("#evidence-record-sort-score").click()
            page.wait_for_function("document.querySelector('#evidence-records-table tbody tr')?.dataset.evidenceId === 'record-3'")
            assert rows.count() == 3
            assert not errors, errors
        finally:
            browser.close()


@pytest.mark.parametrize("timestamp,status,uncertain", [
    (254.819068, "certificate is not yet valid", True),
    (0, "certificate has expired", True),
    (None, "certificate is not yet valid", True),
    ("invalid timestamp", "certificate has expired", True),
    (1440000000, "certificate is not yet valid", False),
    ("2015-08-19T00:00:00Z", "certificate has expired", False),
    (1440000000, "ok", False),
    (254.819068, "self signed certificate", False),
])
def test_tls_date_errors_are_shown_as_unknown_when_capture_has_no_real_date(
    timestamp: float | str | None, status: str, uncertain: bool
) -> None:
    """An "expired" or "not yet valid" certificate can't be trusted when the
    capture has no real date, so the web interface shows the certificate dates as
    unknown and doesn't change the saved flow. Any other validation result is
    shown as zeek saved it.

    Parameters:
        timestamp: start time of the flow. it can be seconds since the capture
            started, missing or invalid.
        status: validation result saved by zeek.
        uncertain: whether the certificate dates are shown as unknown.
    """
    _factory = ModuleFactory()
    if not shutil.which("node"):
        pytest.skip("Node.js is required for TLS presentation checks")
    fixture = json.dumps({"starttime": timestamp, "validation_status": status})
    script = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync('modules/web_interface/app.js', 'utf8');
const context = {Date: class extends Date {
  static now() { throw new Error('Must not validate against today'); }
}};
vm.createContext(context);
for (const name of ['flowValue', 'getTlsValidationStatus', 'protocolOutcome']) {
  const definition = source.match(new RegExp('function ' + name + '\\([^]*?\\n\\}'));
  assert.ok(definition, name);
  vm.runInContext(definition[0], context);
}
const flow = FIXTURE;
const original = JSON.stringify(flow);
const result = context.getTlsValidationStatus(flow);
assert.equal(result.uncertain, UNCERTAIN);
assert.equal(result.text, UNCERTAIN ? 'Certificate dates unknown' : flow.validation_status);
assert.equal(context.protocolOutcome('ssl', flow), result.text);
assert.ok(result.note.includes('capture') || result.note.includes('captured'));
assert.equal(JSON.stringify(flow), original, 'The source result must remain intact');
""".replace("FIXTURE", fixture).replace("UNCERTAIN", json.dumps(uncertain))
    result = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=10, check=False)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("runtime_messages", [0, 3])
@pytest.mark.parametrize("scoped", [False, True])
def test_overview_uses_counter_without_scanning_retained_evidence(
    tmp_path: Path, runtime_messages: int, scoped: bool,
) -> None:
    """Keep the first Overview response independent of retained Redis size.

    Parameters:
        tmp_path: Isolated output directory for durable web data.
        runtime_messages: Informational runtime entries excluded from errors.
        scoped: Whether network views mask the underlying run tables.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.history_path = tmp_path / "history.sqlite"
    reader.redis_port = 6379
    reader.redis = Mock()
    reader.redis.hgetall.side_effect = lambda key: (
        {
            "wlan0": json.dumps(
                {
                    "interface": "wlan0",
                    "connected": True,
                    "host_ip": "10.0.0.25",
                    "local_network": "10.0.0.0/24",
                    "gateway_ip": "10.0.0.1",
                    "dns_servers": ["10.0.0.53"],
                    "changed_at": 100.0,
                }
            )
        }
        if key == "network_states"
        else {"analysis_start": "100"} if key == "analysis" else {}
    )
    redis_values = {
        "number_of_alerts": "0",
        "number_of_evidence": "123456",
        "processed_flows_by_profiler_so_far": "42",
    }
    reader.redis.get.side_effect = redis_values.get
    reader._redis_evidence = Mock(
        side_effect=AssertionError("Overview must not scan retained evidence")
    )
    reader._module_rows = Mock(return_value=[])
    reader._firewall_overview = Mock(
        return_value={
            "current": 0,
            "added": 0,
            "discarded": 0,
            "impact": {"packets": 0, "flows": 0, "evidence": 0},
        }
    )
    initialize_history(reader.history_path)
    with connect_history(reader.history_path) as history:
        history.executemany(
            "INSERT INTO error_events(event_time,module,message,line) VALUES (?,?,?,?)",
            [(90, "OldModule", "old", "old"), (110, "Profiler", "current", "current")],
        )
        history.executemany(
            "INSERT INTO error_events(event_time,module,message,line,source) "
            "VALUES (?,'main','network change','raw','slips.log')",
            [(120 + index,) for index in range(runtime_messages)],
        )
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute("CREATE TABLE alerts (alert_id TEXT)")
        connection.execute("CREATE TABLE evidence (evidence_id TEXT)")

    if scoped:
        reader._active_network_filter = InterfaceNetworkFilter("gateway:test", ((0, "gateway:test"),), 0)
    result = reader.overview()
    assert result["evidence_scope"] == "run"

    assert result["counts"]["evidence"] == 123456
    assert result["network_states"][0]["dns_servers"] == ["10.0.0.53"]
    assert "computer_addresses" in result
    assert "computer_name" in result
    assert result["evidence_details_loaded"] is False
    reader._redis_evidence.assert_not_called()
    assert result["counts"]["module_errors"] == 1
    assert result["counts"]["logs"] == 1 + runtime_messages
    assert [item["module"] for item in result["recent_errors"]] == ["Profiler"]
    reader._module_rows.assert_called_once_with(None, {"Profiler": 1}, False)


@pytest.mark.parametrize(
    "input_type, finished, live_ip, expected_refresh",
    [
        ("interface", False, "10.0.1.25", True),
        ("interface", False, "10.0.0.25", False),
        ("interface", True, "10.0.1.25", False),
        ("pcap", False, "10.0.1.25", False),
    ],
)
def test_network_card_shows_current_ip_when_saved_network_state_is_outdated(
    input_type: str,
    finished: bool,
    live_ip: str,
    expected_refresh: bool,
) -> None:
    """While Slips is capturing from an interface and the saved network state has
    an IP the computer no longer has, the network card shows what the interface
    has now, and the saved state is not changed. A finished run or a pcap shows
    the saved state.

    Parameters:
        input_type: what Slips is analyzing.
        finished: whether the run has ended.
        live_ip: IP the computer has now on the interface.
        expected_refresh: whether the card shows the current state of the interface.
    """
    _module_factory = ModuleFactory()
    analysis = {
        "input_type": input_type,
        "interface": "en0",
        "analysis_end": "done" if finished else "",
    }
    saved = {
        "interface": "en0",
        "addresses": [{"ip": "10.0.0.25"}],
        "host_ip": "10.0.0.25",
        "changed_at": 100.0,
    }
    current = {
        "interface": "en0",
        "addresses": [{"ip": live_ip}],
        "host_ip": live_ip,
        "gateway_ip": "10.0.1.1",
    }
    with patch(
        "modules.web_interface.server.collect_network_state",
        return_value=current,
    ):
        result = RunDataReader._refresh_outdated_network_states(
            analysis,
            [saved],
            {"ipv4": [live_ip], "ipv6": []},
        )

    if expected_refresh:
        assert result[0]["host_ip"] == live_ip
        assert result[0]["live_reading"] is True
        assert result[0]["saved_changed_at"] == 100.0
        assert "live_reading" not in saved
    else:
        assert result == [saved]


def test_saved_network_name_is_stored_for_the_router_and_the_current_run(
    tmp_path: Path,
) -> None:
    """Naming the current network saves the name for its router and for this run,
    so hosts seen before the router was known get the name too. A name sent for
    a router other than the connected one is rejected.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = Path("output/test-run")
    reader.host_profiles_path = tmp_path / "hosts.sqlite"
    reader.redis = Mock()
    reader.redis.hgetall.return_value = {
        "input_type": "interface",
        "interface": "en0",
    }
    saved_state = {
        "gateway_mac": "aa:bb:cc:dd:ee:01",
        "history": [],
    }
    reader.redis.hget.side_effect = lambda key, field: {
        ("PIDs", "main"): "123",
        ("network_states", "en0"): json.dumps(saved_state),
    }.get((key, field))
    current = {
        "connected": True,
        "gateway_mac": "aa:bb:cc:dd:ee:01",
    }
    with patch(
        "modules.web_interface.server.collect_network_state",
        return_value=current,
    ):
        result = reader.save_network_name(
            "en0", "gateway:aa:bb:cc:dd:ee:01", "Home Wi-Fi"
        )
        with pytest.raises(ValueError, match="network changed"):
            reader.save_network_name(
                "en0", "gateway:aa:bb:cc:dd:ee:02", "Wrong router"
            )

    assert result == {
        "network_id": "gateway:aa:bb:cc:dd:ee:01",
        "name": "Home Wi-Fi",
    }
    assert run_read_only_host_profiles_query(HostProfileStore.get_network_names,
        reader.host_profiles_path,
        ["gateway:aa:bb:cc:dd:ee:01", "run:output/test-run:123"],
    ) == {
        "gateway:aa:bb:cc:dd:ee:01": "Home Wi-Fi",
        "run:output/test-run:123": "Home Wi-Fi",
    }
    assert reader._add_names_to_network_states([current])[0]["name"] == ("Home Wi-Fi")


def test_network_name_without_router_mac_is_saved_for_this_run_only(
    tmp_path: Path,
) -> None:
    """When the MAC of the router is unknown, the network name is saved for the
    current run only, so another run on an unknown network doesn't get it.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = Path("output/test-run")
    reader.host_profiles_path = tmp_path / "hosts.sqlite"
    reader.redis = Mock()
    reader.redis.hgetall.return_value = {
        "input_type": "interface",
        "interface": "en0",
    }
    reader.redis.hget.side_effect = lambda key, field: (
        "123" if (key, field) == ("PIDs", "main") else None
    )
    current = {"connected": True, "gateway_mac": ""}
    with patch(
        "modules.web_interface.server.collect_network_state",
        return_value=current,
    ):
        result = reader.save_network_name(
            "en0", "run:output/test-run:123", "Hotel Ethernet"
        )

    assert result["name"] == "Hotel Ethernet"
    assert reader._add_names_to_network_states([current])[0]["name"] == (
        "Hotel Ethernet"
    )
    assert run_read_only_host_profiles_query(HostProfileStore.get_network_names,
        reader.host_profiles_path,
        ["run:output/test-run:123", "run:output/another-run:456"],
    ) == {"run:output/test-run:123": "Hotel Ethernet"}


def test_network_of_older_host_profile_can_be_named(
    tmp_path: Path,
) -> None:
    """The user can name the network of an older saved profile of a host. A
    network the host was never seen on, or a name longer than 80 characters, is
    rejected.
    """
    _module_factory = ModuleFactory()
    path = tmp_path / "hosts.sqlite"
    store = ModuleFactory().create_host_profile_store_obj(path, "old-run", lambda _: {}, [])
    store.save_hostname_of_profile("printer", "profile_192.168.1.20")
    reader = RunDataReader.__new__(RunDataReader)
    reader.host_profiles_path = path

    saved = reader.save_profile_network_name(
        "192.168.1.20", "run:old-run", "Previous home Wi-Fi"
    )

    assert saved["name"] == "Previous home Wi-Fi"
    assert (
        run_read_only_host_profiles_query(HostProfileStore.get_host_profiles, path, "192.168.1.20")[0]["network_label"]
        == "Previous home Wi-Fi"
    )
    with pytest.raises(ValueError, match="unavailable"):
        reader.save_profile_network_name(
            "192.168.1.20", "run:another-network", "Wrong network"
        )
    with pytest.raises(ValueError, match="at most 80"):
        reader.save_profile_network_name(
            "192.168.1.20", "run:old-run", "x" * 81
        )


def test_detection_network_is_the_one_the_host_was_on_at_that_time(tmp_path: Path) -> None:
    """An evidence or alert is shown with the network its host was on when it
    happened. A time between two networks is unknown, and a group of detections
    that covers two networks is shown as "Multiple networks".
    """
    _module_factory = ModuleFactory()
    path = tmp_path / "hosts.sqlite"
    ModuleFactory().create_host_profile_store_obj(path, "run-one", lambda _: {}, [])
    with sqlite3.connect(path) as connection:
        connection.executemany(
            "INSERT INTO hosts VALUES (?, ?, ?, ?, ?)",
            [
                (
                    "gateway:aa:aa:aa:aa:aa:aa",
                    "192.168.1.20",
                    "Old Wi-Fi",
                    100,
                    200,
                ),
                (
                    "gateway:bb:bb:bb:bb:bb:bb",
                    "192.168.1.20",
                    "New Wi-Fi",
                    300,
                    400,
                ),
            ],
        )
        connection.execute(
            "INSERT INTO network_names VALUES (?, ?)",
            ("gateway:bb:bb:bb:bb:bb:bb", "Current Wi-Fi"),
        )
        connection.execute(
            "INSERT INTO host_endpoint_observations "
            "SELECT network_id,ip,first_seen,last_seen FROM hosts"
        )

    assert run_read_only_host_profiles_query(HostProfileStore.get_network_of_observation,
        path, "192.168.1.20", 150
    ) == {
        "network_id": "gateway:aa:aa:aa:aa:aa:aa",
        "network_name": "",
        "network_label": "Old Wi-Fi",
    }
    assert run_read_only_host_profiles_query(HostProfileStore.get_network_of_observation,
        path, "192.168.1.20", 350
    ) == {
        "network_id": "gateway:bb:bb:bb:bb:bb:bb",
        "network_name": "Current Wi-Fi",
        "network_label": "Current Wi-Fi",
    }
    assert (
        run_read_only_host_profiles_query(HostProfileStore.get_network_of_observation, path, "192.168.1.20", 250)[
            "network_label"
        ]
        == "Unknown network (not recorded)"
    )
    reader = RunDataReader.__new__(RunDataReader)
    reader.host_profiles_path = path
    grouped_item = {
        "profile_ip": "192.168.1.20",
        "first_timestamp": 150,
        "timestamp": 350,
    }
    reader._add_network_to_detections(
        [grouped_item], "profile_ip", "timestamp", "first_timestamp"
    )
    assert grouped_item["network_label"] == "Multiple networks"


def test_detection_network_comes_from_interface_history_when_host_was_not_seen(
    tmp_path: Path,
) -> None:
    """When the host was not seen at the time of a detection, the network is the
    one the interface was connected to at that time. A detection from before the
    first known network, or from a host outside the local network, stays unknown.
    """
    _module_factory = ModuleFactory()
    path = tmp_path / "hosts.sqlite"
    ModuleFactory().create_host_profile_store_obj(path, "test-run", lambda _: {}, [])
    with sqlite3.connect(path) as connection:
        connection.execute(
            "INSERT INTO hosts VALUES (?, ?, ?, ?, ?)",
            ("gateway:aa:aa:aa:aa:aa:aa", "192.168.1.20", "Old", 100, 100),
        )
        connection.executemany(
            "INSERT INTO network_names VALUES (?, ?)",
            [
                ("gateway:aa:aa:aa:aa:aa:aa", "Home Wi-Fi"),
                ("gateway:bb:bb:bb:bb:bb:bb", "Guest Wi-Fi"),
            ],
        )
    old = {
        "connected": True,
        "changed_at": 50,
        "local_network": "192.168.1.0/24",
        "gateway_mac": "aa:aa:aa:aa:aa:aa",
    }
    current = {
        "connected": True,
        "changed_at": 150,
        "local_network": "192.168.1.0/24",
        "gateway_mac": "bb:bb:bb:bb:bb:bb",
        "history": [old],
    }
    reader = RunDataReader.__new__(RunDataReader)
    reader.host_profiles_path = path
    reader.output_dir = Path("output/test-run")
    reader.redis = Mock()
    reader.redis.hgetall.return_value = {"en0": json.dumps(current)}
    reader.redis.hget.return_value = "123"
    items = [
        {"profile_ip": "192.168.1.20", "timestamp": 140},
        {"profile_ip": "192.168.1.20", "timestamp": 175},
        {"profile_ip": "fe80::1234", "timestamp": 175},
        {
            "profile_ip": "192.168.1.20",
            "first_timestamp": 140,
            "timestamp": 175,
        },
        {"profile_ip": "192.168.1.20", "timestamp": 25},
        {"profile_ip": "10.0.0.20", "timestamp": 175},
    ]

    reader._add_network_to_detections(
        items, "profile_ip", "timestamp", "first_timestamp"
    )

    assert [item["network_label"] for item in items] == [
        "Home Wi-Fi",
        "Guest Wi-Fi",
        "Guest Wi-Fi",
        "Multiple networks",
        "Unknown network (not recorded)",
        "Unknown network (not recorded)",
    ]


@pytest.mark.parametrize(
    "origin,expected_status",
    [
        ("http://127.0.0.1:55000", 200),
        ("http://unrelated.example", 403),
    ],
)
def test_network_name_post_from_another_website_is_rejected(
    origin: str, expected_status: int
) -> None:
    """A network name is saved when the POST comes from the page of the web
    interface, and is rejected with 403 when another website sends it.

    Parameters:
        origin: Origin header sent by the browser.
        expected_status: HTTP status of the response.
    """
    _module_factory = ModuleFactory()
    body = json.dumps(
        {
            "interface": "en0",
            "network_id": "gateway:aa:bb:cc:dd:ee:01",
            "name": "Home Wi-Fi",
        }
    ).encode()
    reader = Mock()
    reader.save_network_name.return_value = {
        "network_id": "gateway:aa:bb:cc:dd:ee:01",
        "name": "Home Wi-Fi",
    }
    handler = RequestHandler.__new__(RequestHandler)
    handler.path = "/api/network-name"
    handler.headers = {
        "Host": "127.0.0.1:55000",
        "Origin": origin,
        "Cookie": f"{SESSION_COOKIE_NAME}={issue_token()}",
        "Content-Type": "application/json",
        "Content-Length": str(len(body)),
    }
    handler.rfile = BytesIO(body)
    handler.server = SimpleNamespace(reader=reader)
    handler._send_json = Mock()

    handler.do_POST()

    if expected_status == 200:
        assert handler._send_json.call_args.args == (
            reader.save_network_name.return_value,
        )
        reader.save_network_name.assert_called_once_with(
            "en0", "gateway:aa:bb:cc:dd:ee:01", "Home Wi-Fi"
        )
    else:
        assert handler._send_json.call_args.args[1] == expected_status
        reader.save_network_name.assert_not_called()


def test_network_name_post_with_host_ip_names_the_network_of_that_host_profile() -> None:
    """A network name POST that has a host IP names the network of that saved
    host profile, and not the network that is connected now."""
    _module_factory = ModuleFactory()
    body = json.dumps(
        {
            "ip": "192.168.1.20",
            "network_id": "run:old-run",
            "name": "Previous home Wi-Fi",
        }
    ).encode()
    reader = Mock()
    reader.save_profile_network_name.return_value = {
        "network_id": "run:old-run",
        "name": "Previous home Wi-Fi",
    }
    handler = RequestHandler.__new__(RequestHandler)
    handler.path = "/api/network-name"
    handler.headers = {
        "Host": "127.0.0.1:55000",
        "Origin": "http://127.0.0.1:55000",
        "Cookie": f"{SESSION_COOKIE_NAME}={issue_token()}",
        "Content-Type": "application/json",
        "Content-Length": str(len(body)),
    }
    handler.rfile = BytesIO(body)
    handler.server = SimpleNamespace(reader=reader)
    handler._send_json = Mock()

    handler.do_POST()

    reader.save_profile_network_name.assert_called_once_with(
        "192.168.1.20", "run:old-run", "Previous home Wi-Fi"
    )
    reader.save_network_name.assert_not_called()


@pytest.mark.parametrize("triage", [{}, {"status": "to_analyze", "labels": ["lab"]}])
def test_host_annotation_post_saves_name_note_and_review_fields(triage: dict) -> None:
    """A POST to /api/host-annotation saves the name and note of the host, plus
    the review status and labels when the request has them, and answers with
    what was saved.

    Parameters:
        triage: review status and labels in the request, empty when it has none.
    """
    _module_factory = ModuleFactory()
    body = json.dumps(
        {
            "ip": "192.168.1.20",
            "network_id": "gateway:aa:bb:cc:dd:ee:01",
            "name": "My iPad",
            "note": "Kitchen tablet",
            **triage,
        }
    ).encode()
    reader = Mock()
    reader.save_host_annotation.return_value = {
        "ip": "192.168.1.20",
        "name": "My iPad",
        "note": "Kitchen tablet",
    }
    handler = RequestHandler.__new__(RequestHandler)
    handler.path = "/api/host-annotation"
    handler.headers = {
        "Host": "127.0.0.1:55000",
        "Origin": "http://127.0.0.1:55000",
        "Cookie": f"{SESSION_COOKIE_NAME}={issue_token()}",
        "Content-Type": "application/json",
        "Content-Length": str(len(body)),
    }
    handler.rfile = BytesIO(body)
    handler.server = SimpleNamespace(reader=reader)
    handler._send_json = Mock()

    handler.do_POST()

    reader.save_host_annotation.assert_called_once_with(
        "192.168.1.20",
        "gateway:aa:bb:cc:dd:ee:01",
        "My iPad",
        "Kitchen tablet",
        **triage,
    )
    handler._send_json.assert_called_once_with(
        reader.save_host_annotation.return_value
    )


def test_host_page_includes_names_saved_in_older_runs(
    tmp_path: Path,
) -> None:
    """The host page includes the saved profiles of the host, so a name learned
    in an older run, like its reverse DNS name, is shown.
    """
    _module_factory = ModuleFactory()
    path = tmp_path / "host_profiles.sqlite"
    store = ModuleFactory().create_host_profile_store_obj(path, "old-run", lambda _: {}, [])
    store.save_host_identity_from_ip_info("8.8.8.8", {"reverse_dns": "dns.google"})
    reader = RunDataReader.__new__(RunDataReader)
    reader.host_profiles_path = path
    reader._live_host = Mock(
        return_value={
            "ip": "8.8.8.8",
            "observed_at": 100.0,
            "live": False,
        }
    )
    reader._attach_current_host_scores = Mock()
    reader._host_ips = Mock(return_value=["8.8.8.8"])
    reader._host_load = Mock(return_value={})
    reader._ti_for_ip = Mock(return_value={})
    reader.alerts = Mock(return_value={"total": 0, "items": []})
    reader._get_evidence_stats_of_ips = Mock(return_value={
        "8.8.8.8": {"evidence": 0, "peak": None, "threat_rank": -1},
    })

    host = reader.host("8.8.8.8")

    assert host["permanent_profiles"][0]["network_id"] == "public"
    assert host["permanent_profiles"][0]["facts"][0]["value"] == ("dns.google")


def test_overview_evidence_counts_scans_only_when_requested(
    tmp_path: Path,
) -> None:
    """Load retained evidence attribution through the explicit endpoint.

    Parameters:
        tmp_path: Isolated output directory for the empty durable database.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader._redis_evidence = Mock(
        return_value=[
            {"module": "arp"},
            {"module": "arp"},
            {"module": "flow_alerts"},
        ]
    )
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute("CREATE TABLE evidence (evidence_id TEXT)")

    result = reader.overview_evidence_counts()

    assert result["evidence"] == 3
    assert result["modules"] == {"arp": 2, "flow_alerts": 1}
    assert result["source"] == "redis"
    reader._redis_evidence.assert_called_once_with()


@pytest.mark.parametrize(
    "analysis, now, expected",
    [
        ({"analysis_start": "100"}, 160.0, 60.0),
        (
            {"analysis_start": "100", "analysis_end": "130"},
            160.0,
            30.0,
        ),
        ({}, 160.0, None),
        ({"analysis_start": "200"}, 160.0, 0.0),
    ],
)
def test_run_uptime_seconds(
    analysis: dict, now: float, expected: float | None
) -> None:
    """Calculate live uptime and freeze completed run duration."""
    _module_factory = ModuleFactory()

    assert RunDataReader._run_uptime_seconds(analysis, now) == expected


def test_firewall_overview_counts_rule_transitions() -> None:
    """Expose active, added, and discarded enforcement totals."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.redis = Mock()
    reader.redis.zrange.return_value = [("10.0.0.1", 100.0)]
    reader.redis.hgetall.return_value = {
        "10.0.0.1": "{}",
        "10.0.0.2": "{}",
    }
    history = [
        {"action": "blocked", "ip": "10.0.0.1"},
        {"action": "blocked", "ip": "10.0.0.2"},
        {"action": "unblocked", "ip": "10.0.0.3"},
        {"action": "unblock failed", "ip": "10.0.0.4"},
    ]
    reader._firewall_history = Mock(return_value=history)
    reader._firewall_attack_estimate = Mock(
        return_value={"packets": 8, "flows": 3, "evidence": 1}
    )

    result = reader._firewall_overview()

    assert result == {
        "current": 2,
        "added": 2,
        "discarded": 1,
        "impact": {"packets": 8, "flows": 3, "evidence": 1},
    }
    reader._firewall_attack_estimate.assert_called_once_with(
        history, {"10.0.0.1": 100.0}
    )


def test_metadata_and_logs_endpoints_are_bounded(tmp_path: Path) -> None:
    """Read supporting run facts without loading the full overview."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader.history_path = tmp_path / "history.sqlite"
    metadata_dir = tmp_path / "metadata"
    metadata_dir.mkdir()
    (metadata_dir / "info.txt").write_text(
        "Slips version: 1.2.3\nBranch: local-web-page\nSlips start date: 50\n",
        encoding="utf-8",
    )
    initialize_history(reader.history_path)
    with connect_history(reader.history_path) as history:
        history.execute(
            "INSERT INTO error_events(event_time, module, message, line) "
            "VALUES (?, ?, ?, ?)",
            (100.0, "Profiler", "failed once", "raw line"),
        )

    metadata = reader.metadata()
    reader.redis = Mock()
    reader.redis.hgetall.return_value = {}
    logs = reader.logs()

    assert metadata["items"]["Slips version"] == "1.2.3"
    assert metadata["items"]["Branch"] == "local-web-page"
    assert logs["total"] == 1
    assert logs["items"][0]["module"] == "Profiler"
    assert logs["items"][0]["message"] == "failed once"
    assert logs["items"][0]["line"] == "raw line"


def test_log_of_traceback_shows_the_final_exception_as_its_message(
    tmp_path: Path,
) -> None:
    """The first line of a traceback says nothing about the error, so the message
    of the log shows the last line with the exception. The full traceback stays
    in the raw line of the log."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.history_path = tmp_path / "history.sqlite"
    initialize_history(reader.history_path)
    with connect_history(reader.history_path) as history:
        history.execute(
            "INSERT INTO error_events(event_time, module, message, line) "
            "VALUES (?, ?, ?, ?)",
            (
                100.0,
                "brute_force_detector",
                "Traceback (most recent call last):",
                "Traceback (most recent call last):\n"
                '  File "detector.py", line 461\n'
                "RecursionError: maximum recursion depth exceeded",
            ),
        )

    item = reader.logs({"scope": ["history"]})["items"][0]
    assert (
        "RecursionError: maximum recursion depth exceeded" in item["message"]
    )
    assert '  File "detector.py", line 461' in item["line"]


@pytest.mark.parametrize("sort", ["event_time", "level", "source"])
def test_logs_get_level_from_their_text_and_undated_logs_stay_in_history(
    tmp_path: Path, sort: str,
) -> None:
    """Logs of slips.log and errors.log are listed together, each with a level
    taken from what it says, so a normal message is not shown as an error. Old
    logs whose date is unknown are only shown in the history scope.

    Parameters:
        sort: column the logs are sorted by.
    """
    _factory = ModuleFactory()
    reader = object.__new__(RunDataReader)
    reader.history_path = tmp_path / "history.sqlite"
    reader.redis = Mock()
    reader.redis.hgetall.return_value = {"analysis_start":"100"}
    initialize_history(reader.history_path)
    with connect_history(reader.history_path) as connection:
        connection.executemany(
            "INSERT INTO error_events(event_time,module,message,line,source,time_source) "
            "VALUES (?,'main',?,?,?,?)", [
                (150, "Historical network change", "old", "slips.log", "unknown"),
                (110, "Network settings changed", "network", "slips.log", "logged"),
                (120, "Warning: queue capacity reached", "warning", "slips.log", "observed"),
                (130, "Database unavailable", "error", "errors.log", "logged"),
                (140, "Failed to update feed", "failure", "slips.log", "logged"),
            ],
        )
    query = {"sort":[sort],"order":["asc"]}
    current = reader.logs(query)
    history = reader.logs({**query,"scope":["history"]})
    assert current["total"] == 4
    assert history["total"] == 5
    assert all(row["time_source"] != "unknown" for row in current["items"])
    rows = {row["message"]:row for row in history["items"]}
    assert rows["Network settings changed"]["level"] == "info"
    assert rows["Warning: queue capacity reached"]["level"] == "warning"
    assert rows["Database unavailable"]["level"] == "error"
    assert rows["Failed to update feed"]["level"] == "error"
    assert rows["Historical network change"]["time_source"] == "unknown"
    assert [row[sort] for row in history["items"]] == sorted(row[sort] for row in history["items"])


def test_log_rows_open_the_colored_raw_console() -> None:
    """Keep each log row clickable with its exact source line visible."""
    _module_factory = ModuleFactory()
    app_source = Path("modules/web_interface/app.js").read_text(
        encoding="utf-8"
    )
    index_source = Path("modules/web_interface/index.html").read_text(
        encoding="utf-8"
    )
    style_source = Path("modules/web_interface/style.css").read_text(
        encoding="utf-8"
    )

    assert "function openLog(record)" in app_source
    assert 'openDrawer("RUNTIME LOG", record.module || "Slips")' in app_source
    assert "record.line || record.message" in app_source
    assert "], openLog);" in app_source
    assert "function appendHighlightedLogText" in app_source
    assert '<th data-sort="event_time">Time</th>' in index_source
    assert '<th data-sort="level">Level</th>' in index_source
    assert '<th data-sort="module">Module</th>' in index_source
    assert ".log-console-titlebar" in style_source
    assert ".log-console-level.critical" in style_source
    assert ".log-token-reference" in style_source


@pytest.mark.parametrize(
    "mode, expected_score, expected_threshold",
    [
        ("ratl", 1.6, 5.0),
        ("atl", 5.0, 15.0),
    ],
)
def test_score_fields_use_real_slips_detector_value(
    mode: str, expected_score: float, expected_threshold: float
) -> None:
    """Select the same ATL or RATL value that Slips compares to its threshold."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.score_mode = mode
    reader.alert_threshold = expected_threshold

    result = reader._score_fields(5.0, 1.6, "test capture")

    assert result["alert_score"] == expected_score
    assert result["alert_threshold"] == expected_threshold
    assert result["alert_score_mode"] == mode.upper()


def test_flows_for_evidence_falls_back_to_evidence_uids(tmp_path) -> None:
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.redis = Mock()
    reader.redis.hget.return_value = None
    reader._redis_evidence = Mock(
        return_value=[{"id": "evidence-1", "uid": ["flow-1"]}]
    )
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute(
            "CREATE TABLE flows (uid TEXT, flow TEXT, label TEXT, "
            "profileid TEXT, twid TEXT, aid TEXT)"
        )
        connection.execute(
            "CREATE TABLE altflows (uid TEXT, flow TEXT, label TEXT, "
            "profileid TEXT, twid TEXT, flow_type TEXT)"
        )
        connection.execute(
            "INSERT INTO flows VALUES (?, ?, ?, ?, ?, ?)",
            (
                "flow-1",
                json.dumps({"saddr": "10.0.0.1"}),
                "benign",
                "",
                "",
                "",
            ),
        )

    result = reader.flows_for_evidence("evidence-1")

    assert result["total"] == 1
    assert result["items"][0]["uid"] == "flow-1"
    assert result["items"][0]["network_flow"]["table"] == "flows"
    assert result["items"][0]["protocol_flows"] == []
    assert result["network_flow_total"] == 1
    assert result["protocol_flow_total"] == 0


@pytest.mark.parametrize("primary", [True, False])
@pytest.mark.parametrize("protocol_count", [0, 23])
def test_flow_details_return_the_flow_and_pages_of_its_protocol_records(
    tmp_path: Path, primary: bool, protocol_count: int,
) -> None:
    """The details of a flow have its connection record, when it was kept, and
    the protocol records with the same UID in pages of 20. Records of other
    flows are not included, and an unknown UID returns nothing.

    Parameters:
        primary: whether the connection record of the flow was kept.
        protocol_count: number of protocol records with the UID of the flow.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    uid = "C'selected/flow+%"
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.executescript("CREATE TABLE flows(uid TEXT,flow TEXT,label TEXT);"
            "CREATE INDEX flow_uid ON flows(uid);"
            "CREATE TABLE altflows(uid TEXT,flow TEXT,flow_type TEXT);"
            "CREATE INDEX alt_uid ON altflows(uid);")
        if primary:
            connection.execute("INSERT INTO flows VALUES (?,?,'malicious')", (uid, json.dumps({"saddr":"fe80::1", "daddr":"ff02::fb", "dport":5353})))
        for index in range(protocol_count):
            connection.execute("INSERT INTO altflows VALUES (?,?,'dns')", (uid, json.dumps({"query":f"query-{index}.local"})))
        connection.execute("INSERT INTO altflows VALUES ('unrelated','{}','http')")

    page = reader.get_flow_details(uid, {})
    assert page["uid"] == uid
    assert bool(page["network_flow"]) is primary
    if primary:
        assert page["network_flow"]["label"] == "malicious"
        assert page["network_flow"]["flow"]["dport"] == 5353
    assert page["protocol_flow_total"] == protocol_count
    assert len(page["protocol_flows"]) == min(protocol_count, 20)
    assert all(record["uid"] == uid and record["table"] == "altflows" for record in page["protocol_flows"])
    if protocol_count:
        second = reader.get_flow_details(uid, {"cursor":[page["next_cursor"]]})
        assert [row["flow"]["query"] for row in second["protocol_flows"]] == [f"query-{index}.local" for index in range(20, protocol_count)]
        assert second["next_cursor"] is None
    else:
        assert page["next_cursor"] is None
    assert reader.get_flow_details("missing", {})["protocol_flows"] == []


@pytest.mark.parametrize("limit,expected", [("bad",20),("0",1),("999",100)])
def test_flow_details_page_size_stays_between_1_and_100(
    tmp_path: Path, limit: str, expected: int,
) -> None:
    """A bad, zero or huge limit sent by the browser is replaced by a page size
    between 1 and 100, so one request can't ask for all the records.

    Parameters:
        limit: page size in the request.
        expected: number of protocol records returned.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute("CREATE TABLE altflows(uid TEXT,flow TEXT,flow_type TEXT)")
        connection.executemany("INSERT INTO altflows VALUES ('u','{}','dns')", [()] * 105)
    result = reader.get_flow_details("u", {"limit":[limit]})
    assert result["network_flow"] is None
    assert len(result["protocol_flows"]) == expected
    assert result["next_cursor"] == str(expected)


def test_flow_details_route_decodes_uid_from_the_url() -> None:
    """A flow UID with characters that are escaped in the URL reaches the reader
    decoded, together with the paging parameters of the request."""
    _module_factory = ModuleFactory()
    handler = RequestHandler.__new__(RequestHandler)
    handler.server = Mock()
    handler.server.reader.get_flow_details.return_value = {"uid":"C/unsafe+%"}
    handler.server.reader.response_metadata.return_value = {}
    query = {"limit":["20"],"cursor":["40"]}
    assert handler._api_response("/api/flows/C%2Funsafe%2B%25", query)["uid"] == "C/unsafe+%"
    handler.server.reader.get_flow_details.assert_called_once_with("C/unsafe+%", query)


def test_flows_for_evidence_reads_durable_conn_and_altflows(tmp_path) -> None:
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.redis = Mock()
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute(
            "CREATE TABLE flows (uid TEXT, flow TEXT, label TEXT, "
            "profileid TEXT, twid TEXT, aid TEXT)"
        )
        connection.execute(
            "CREATE TABLE altflows (uid TEXT, flow TEXT, label TEXT, "
            "profileid TEXT, twid TEXT, flow_type TEXT)"
        )
        connection.execute(
            "CREATE TABLE evidence_flows (evidence_id TEXT, uid TEXT)"
        )
        connection.execute(
            "INSERT INTO flows VALUES (?, ?, ?, ?, ?, ?)",
            (
                "flow-1",
                json.dumps({"saddr": "10.0.0.1"}),
                "benign",
                "",
                "",
                "",
            ),
        )
        connection.execute(
            "INSERT INTO altflows VALUES (?, ?, ?, ?, ?, ?)",
            (
                "flow-1",
                json.dumps(
                    {
                        "query": "aaa.com",
                        "qtype_name": "A",
                        "rcode_name": "NXDOMAIN",
                        "answers": [],
                    }
                ),
                "benign",
                "",
                "",
                "dns",
            ),
        )
        connection.execute(
            "INSERT INTO evidence_flows VALUES (?, ?)",
            ("evidence-1", "flow-1"),
        )
        connection.execute(
            "INSERT INTO evidence_flows VALUES (?, ?)",
            ("evidence-1", "older-flow-without-raw-record"),
        )

    result = reader.flows_for_evidence("evidence-1")

    assert result["total"] == 1
    assert result["network_flow_total"] == 1
    assert result["protocol_flow_total"] == 1
    assert result["linked_uid_count"] == 2
    assert result["unavailable_flow_count"] == 1
    group = result["items"][0]
    assert group["network_flow"]["table"] == "flows"
    assert group["protocol_flows"][0]["table"] == "altflows"
    assert group["protocol_flows"][0]["flow"]["query"] == "aaa.com"
    assert group["protocol_flows"][0]["flow"]["rcode_name"] == "NXDOMAIN"


def test_flows_for_evidence_reads_zeek_logs_when_sqlite_rows_were_deleted(
    tmp_path: Path,
) -> None:
    """
    The flows of an evidence are read from the zeek logs when their SQLite
    rows were deleted, also after the logs are moved to the web archive.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.redis = Mock()
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute("CREATE TABLE flows (uid TEXT, flow TEXT)")
        connection.execute("CREATE TABLE altflows (uid TEXT, flow TEXT)")
        connection.execute(
            "CREATE TABLE evidence_flows (evidence_id TEXT, uid TEXT)"
        )
        connection.execute(
            "INSERT INTO evidence_flows VALUES (?, ?)",
            ("dga-evidence", "dns-flow "),
        )
    logs = tmp_path / "zeek_files"
    logs.mkdir()
    (logs / "conn.log").write_text(
        json.dumps(
            {
                "ts": 100,
                "uid": "dns-flow",
                "id.orig_h": "192.168.1.135",
                "id.resp_h": "192.168.1.1",
                "service": "dns",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (logs / "dns.log").write_text(
        json.dumps(
            {
                "ts": 100,
                "uid": "dns-flow",
                "query": "bad.example",
                "rcode_name": "NXDOMAIN",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    result = reader.flows_for_evidence("dga-evidence")

    assert result["total"] == 1
    assert result["recovered_flow_count"] == 1
    assert result["unavailable_flow_count"] == 0
    group = result["items"][0]
    assert group["network_flow"]["source"] == "zeek_log"
    assert group["protocol_flows"][0]["flow_type"] == "dns"
    assert group["protocol_flows"][0]["flow"]["query"] == "bad.example"

    archive = tmp_path / "web_interface" / "zeek_recovery"
    archive.mkdir(parents=True)
    for log_name in ("conn.log", "dns.log"):
        (logs / log_name).rename(archive / log_name)
    result_from_archive = reader.flows_for_evidence("dga-evidence")
    assert result_from_archive["total"] == 1
    assert result_from_archive["protocol_flow_total"] == 1


@pytest.mark.parametrize("protocol,needs_connection", [("arp", False), ("dns", True)])
def test_flow_details_read_missing_conn_row_from_zeek_log(
    tmp_path: Path, protocol: str, needs_connection: bool,
) -> None:
    """
    When SQLite has only the protocol row of a flow, its conn row is read
    from conn.log, but only for protocols that have a connection.

    Parameters:
        protocol: the zeek protocol log that the stored row came from.
        needs_connection: False for arp, which has no conn.log row.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.redis = Mock()
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.executescript("CREATE TABLE flows(uid TEXT, flow TEXT);"
            "CREATE TABLE altflows(uid TEXT, flow TEXT, flow_type TEXT);"
            "CREATE TABLE evidence_flows(evidence_id TEXT, uid TEXT);")
        connection.execute("INSERT INTO altflows VALUES ('uid', '{}', ?)", (protocol,))
        connection.execute("INSERT INTO evidence_flows VALUES ('evidence', 'uid')")
    logs = tmp_path / "zeek_files"
    logs.mkdir()
    (logs / "conn.log").write_text(json.dumps({"uid": "uid", "ts": 100, "service": protocol}) + "\n")
    group = reader.get_flow_details("uid", {})
    assert bool(group["network_flow"]) is needs_connection
    assert group["protocol_flow_total"] == 1
    evidence = reader.flows_for_evidence("evidence")
    assert bool(evidence["items"][0]["network_flow"]) is needs_connection
    assert evidence["recovered_flow_count"] == int(needs_connection)


def test_api_routes_evidence_flow_ids() -> None:
    _module_factory = ModuleFactory()
    handler = RequestHandler.__new__(RequestHandler)
    handler.server = Mock()
    handler.server.reader.response_metadata.return_value = {}
    handler.server.reader.flows_for_evidence.return_value = {
        "items": [],
        "count": 0,
    }

    result = handler._api_response("/api/evidence/evidence-1/flows", {})

    assert result["count"] == 0
    handler.server.reader.flows_for_evidence.assert_called_once_with(
        "evidence-1"
    )

    handler.server.reader.evidence_for_host.return_value = {
        "items": [],
        "total": 2,
    }
    host_result = handler._api_response("/api/hosts/10.0.0.1/evidence", {})

    assert host_result["total"] == 2
    handler.server.reader.evidence_for_host.assert_called_once_with(
        "10.0.0.1", {}
    )

    handler.server.reader.score_history.return_value = {
        "timeline": [],
        "threshold": 5.0,
    }
    score_result = handler._api_response(
        "/api/hosts/10.0.0.1/score-history", {"range": ["all"]}
    )

    assert score_result["threshold"] == 5.0
    handler.server.reader.score_history.assert_called_once_with(
        "10.0.0.1", {"range": ["all"]}
    )


@pytest.mark.parametrize(
    "evidence_type, expected",
    [
        ("ML_LINEAR_MALICIOUS_FLOW", "ml_linear_model"),
        ("FEDERATED_NN_MALICIOUS_FLOW", "federated_nn_module"),
        ("UNSOLICITED_ARP", "arp"),
        ("SUSPICIOUS_USER_AGENT", "http_analyzer"),
        ("HTTP_IP_HOST", "http_analyzer"),
        ("HTTP_BINARY_POST_WITHOUT_CONTENT_TYPE", "http_analyzer"),
        ("HTTP_BINARY_RESPONSE_AS_HTML", "http_analyzer"),
        ("HORIZONTAL_PORT_SCAN", "network_discovery"),
        ("CONNECTION_WITHOUT_DNS", "flow_alerts"),
    ],
)
def test_module_for_evidence(evidence_type: str, expected: str) -> None:
    _module_factory = ModuleFactory()

    assert RunDataReader._module_for_evidence(evidence_type) == expected


@pytest.mark.parametrize(
    "value, expected",
    [
        (["one", "two"], ["one", "two"]),
        ('["one", "two"]', ["one", "two"]),
        ("one", ["one"]),
        (None, []),
    ],
)
def test_id_list_normalizes_redis_alert_values(
    value: object, expected: list[str]
) -> None:
    _module_factory = ModuleFactory()

    assert RunDataReader._id_list(value) == expected


def test_web_returns_durable_connection_without_dns_and_linked_alert(
    tmp_path,
) -> None:
    """Return all durable records without interpreting detection configuration."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.history_path = tmp_path / "history.sqlite"
    reader.redis = Mock()
    reader.redis.hgetall.return_value = {}
    reader.redis.hget.return_value = None
    timewindow_pipeline = Mock()
    timewindow_pipeline.execute.return_value = [[]]
    score_pipeline = Mock()
    score_pipeline.execute.return_value = [1.26]
    reader.redis.pipeline.side_effect = [timewindow_pipeline, score_pipeline]
    reader._ti_for_ip = Mock(return_value={})
    initialize_history(reader.history_path)
    now = time.time()
    with sqlite3.connect(reader.history_path) as connection:
        connection.execute(
            "INSERT INTO host_snapshots VALUES (?, ?, ?)",
            (
                "10.0.0.1",
                now,
                json.dumps(
                    {
                        "ip": "10.0.0.1",
                        "scope": "local",
                        "all_ips": ["10.0.0.1"],
                        "hostname": "workstation",
                    }
                ),
            ),
        )
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute(
            "CREATE TABLE alerts (alert_id TEXT, alert_time REAL, "
            "ip_alerted TEXT, timewindow TEXT, tw_start TEXT, "
            "tw_end TEXT, label TEXT)"
        )
        connection.execute(
            "CREATE TABLE evidence (evidence_id TEXT, evidence_time REAL, "
            "profile_ip TEXT, timewindow TEXT, threat_level TEXT, "
            "evidence_type TEXT, source_module TEXT, description TEXT, "
            "confidence REAL, data TEXT)"
        )
        connection.execute(
            "CREATE TABLE evidence_flows (evidence_id TEXT, uid TEXT)"
        )
        connection.execute(
            "CREATE TABLE alert_evidence (alert_id TEXT, evidence_id TEXT)"
        )
        connection.execute(
            "INSERT INTO alerts VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                "alert-1",
                now - 1,
                "10.0.0.1",
                "timewindow1",
                "",
                "",
                "malicious",
            ),
        )
        connection.execute(
            "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "evidence-1",
                now - 2,
                "10.0.0.1",
                "timewindow1",
                "high",
                "CONNECTION_WITHOUT_DNS",
                "conn_analyzer",
                "Durable evidence",
                1.0,
                "{}",
            ),
        )
        connection.execute(
            "INSERT INTO alert_evidence VALUES (?, ?)",
            ("alert-1", "evidence-1"),
        )

    host = reader.host("10.0.0.1")
    evidence_page = reader.evidence(
        {"range": ["all"], "search": ["CONNECTION_WITHOUT_DNS"]}
    )
    grouped_evidence_page = reader.evidence(
        {"range": ["all"], "group": ["host_type"]}
    )
    alert_page = reader.alerts(
        {"range": ["all"], "search": ["alert-1"], "limit": ["1"]}
    )

    assert host["live"] is False
    assert host["hostname"] == "workstation"
    assert host["evidence_count"] == 1
    assert host["alert_count"] == 1
    assert host["alert_score"] == pytest.approx(0.4032)
    assert host["alert_threshold"] == 5.0
    assert host["alerts"][0]["alert_id"] == "alert-1"
    assert host["alerts"][0]["evidence_count"] == 1
    assert evidence_page["full_total"] == 1
    assert evidence_page["total"] == 1
    assert (
        evidence_page["items"][0]["evidence_type"] == "CONNECTION_WITHOUT_DNS"
    )
    assert evidence_page["items"][0]["alert_ids"] == ["alert-1"]
    assert evidence_page["items"][0]["module"] == "conn_analyzer"
    assert grouped_evidence_page["items"][0]["module"] == "conn_analyzer"
    assert alert_page["full_total"] == 1
    assert alert_page["total"] == 1
    assert alert_page["items"][0]["evidence"][0]["id"] == "evidence-1"
    assert host["alerts"][0]["threat_level"] == "high"


@pytest.mark.parametrize(
    "threat, expected",
    [
        ("high", {"high"}),
        ("high_or_more", {"high", "critical"}),
        ("info_or_more", {"info", "low", "medium", "high", "critical"}),
    ],
)
@pytest.mark.parametrize("grouped", [False, True])
def test_evidence_threat_filter_returns_exact_level_or_level_and_above(
    tmp_path: Path, threat: str, expected: set[str], grouped: bool
) -> None:
    """
    The evidence threat filter returns one level, or that level and all the
    levels above it when it ends with "_or_more".

    Parameters:
        threat: the value of the threat filter.
        expected: the threat levels that must be returned.
        grouped: True to ask for the evidence grouped by type.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader._add_network_to_detections = Mock()
    reader._annotate_whitelisted_evidence = Mock()
    reader._add_reporting_peers_to_evidence = Mock()
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute(
            "CREATE TABLE evidence (evidence_id TEXT, evidence_time REAL, "
            "profile_ip TEXT, timewindow TEXT, threat_level TEXT, "
            "evidence_type TEXT, source_module TEXT, description TEXT, "
            "confidence REAL, data TEXT)"
        )
        connection.execute(
            "CREATE TABLE evidence_flows (evidence_id TEXT, uid TEXT)"
        )
        connection.execute(
            "CREATE TABLE alert_evidence (alert_id TEXT, evidence_id TEXT)"
        )
        for rank, level in enumerate(("info", "low", "medium", "high", "critical")):
            connection.execute(
                "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (level, rank + 1, "10.0.0.1", "timewindow1", level,
                 level.upper(), "test", level, 1.0, "{}"),
            )

    query = {"range": ["all"], "threat": [threat]}
    if grouped:
        query["group"] = ["type"]
    page = reader.evidence(query)

    assert {item["threat_level"] for item in page["items"]} == expected
    assert page["total"] == len(expected)


@pytest.mark.parametrize("grouped", [False, True])
def test_evidence_review_filter_returns_only_evidence_with_that_verdict(
    tmp_path: Path, grouped: bool
) -> None:
    """
    Filtering by a review verdict returns only the evidence reviewed with
    that verdict, in the single list and in the grouped list.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader._add_network_to_detections = Mock()
    reader._annotate_whitelisted_evidence = Mock()
    reader._add_reporting_peers_to_evidence = Mock()
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.executescript(
            "CREATE TABLE evidence(evidence_id TEXT PRIMARY KEY, "
            "evidence_time REAL, profile_ip TEXT, timewindow TEXT, "
            "threat_level TEXT, evidence_type TEXT, source_module TEXT, "
            "description TEXT, confidence REAL, data TEXT);"
            "CREATE TABLE evidence_flows(evidence_id TEXT, uid TEXT);"
            "CREATE TABLE alert_evidence(alert_id TEXT, evidence_id TEXT);"
            "INSERT INTO evidence VALUES "
            "('reviewed',1,'10.0.0.1','timewindow1','low','ARP_SCAN','arp','scan',1,'{}'),"
            "('other',2,'10.0.0.1','timewindow1','low','ARP_SCAN','arp','scan',1,'{}');"
        )
    reader.save_review_action("evidence", {
        "id": "reviewed", "action": "review", "status": "false_positive",
        "note": "Router discovery"
    })
    query = {"range": ["all"], "review": ["false_positive"]}
    if grouped:
        query["group"] = ["host_type"]
    page = reader.evidence(query)
    assert page["total"] == 1
    assert page["items"][0]["evidence_count" if grouped else "id"] == (
        1 if grouped else "reviewed"
    )


@pytest.mark.parametrize("group", ["", "type", "host_type"])
def test_ignored_evidence_is_hidden_until_restored_and_keeps_its_review(
    tmp_path: Path, group: str,
) -> None:
    """
    Ignoring an evidence hides it from the evidence pages until it is
    restored. Its review, its row and its linked flows and alerts stay as
    they were, and no review feedback is sent for it.

    Parameters:
        group: the evidence grouping asked for, empty for the single list.
    """
    _factory = ModuleFactory()
    reader = _group_records_reader(tmp_path)
    identifier = "record-006"
    reader.save_review_action("evidence", {"id": identifier, "action": "review",
                                   "status": "false_positive", "note": "Checked router traffic"})
    with sqlite3.connect(reader.sqlite_path) as connection:
        original = connection.execute("SELECT * FROM evidence WHERE evidence_id=?", (identifier,)).fetchone()
        connection.execute("INSERT INTO evidence_flows VALUES (?, 'kept-flow')", (identifier,))
        connection.execute("INSERT INTO alert_evidence VALUES ('kept-alert', ?)", (identifier,))
    with patch("modules.web_interface.server.queue_review_event") as feedback:
        assert reader.save_review_action("evidence", {"id": identifier, "action": "ignore", "ignored": True}) == {
            "id": identifier, "ignored": True}
        feedback.assert_not_called()
    query = {"range": ["all"], "limit": ["200"], "compact": ["1"]}
    if group:
        query["group"] = [group]
    page = reader.evidence(query)
    assert page["matching_total" if group else "total"] == 122
    if not group:
        assert identifier not in {record["id"] for record in page["items"]}
    # a second reader must see the evidence as ignored too, because the
    # ignore is saved in the database and not in the browser
    second_reader = RunDataReader.__new__(RunDataReader)
    second_reader.__dict__.update(reader.__dict__)
    ignored_page = second_reader.evidence({**query, "review": ["ignored"]})
    assert ignored_page["matching_total" if group else "total"] == 1
    ignored_evidence = second_reader.evidence({"range": ["all"], "review": ["ignored"]})["items"][0]
    assert ignored_evidence["id"] == identifier and ignored_evidence["ignored"] is True
    assert ignored_evidence["review_status"] == "false_positive"
    assert ignored_evidence["review_note"] == "Checked router traffic"
    second_reader.save_review_action("evidence", {"id": identifier, "action": "review", "status": "true_positive"})
    second_reader.save_review_action("evidence", {"id": identifier, "action": "ignore", "ignored": False})
    restored = second_reader.evidence({"range": ["all"], "review": ["true_positive"]})["items"][0]
    assert restored["ignored"] is False and restored["review_note"] == "Checked router traffic"
    assert second_reader.evidence(query)["matching_total" if group else "total"] == 123
    with sqlite3.connect(reader.sqlite_path) as connection:
        assert connection.execute("SELECT * FROM evidence WHERE evidence_id=?", (identifier,)).fetchone() == original
        assert ("kept-flow",) in connection.execute("SELECT uid FROM evidence_flows WHERE evidence_id=?", (identifier,)).fetchall()
        assert ("kept-alert",) in connection.execute("SELECT alert_id FROM alert_evidence WHERE evidence_id=?", (identifier,)).fetchall()


@pytest.mark.parametrize("ignored", [None, "true", 1])
def test_ignore_request_is_rejected_when_ignored_is_not_true_or_false(tmp_path: Path, ignored: object) -> None:
    """
    An ignore request is rejected when "ignored" is missing or is not a
    real boolean, so an unclear request never hides an evidence.
    """
    _factory = ModuleFactory()
    reader = _group_records_reader(tmp_path)
    with pytest.raises(ValueError, match="whether to ignore"):
        reader.save_review_action("evidence", {"id": "record-006", "action": "ignore", "ignored": ignored})


@pytest.mark.parametrize("filters", [{}, {"origin": ["local"]}, {"origin": ["p2p"]},
    {"threat": ["low_or_more"], "record_threat": ["critical"]},
    {"search": ["connection"], "record_search": ["needle"]}, {"review": ["unreviewed"]},
    {"type": ["UNKNOWN_PORT"]}])
def test_evidence_type_counts_of_a_host_match_its_filtered_evidence(
    tmp_path: Path, filters: dict[str, list[str]],
) -> None:
    """
    The per-type counts shown inside a host's evidence group add up to the
    evidence that the same filters return, on every page of types.

    Parameters:
        filters: the filters of the Evidence page and of the opened group.
    """
    _factory = ModuleFactory()
    reader = _record_types_reader(tmp_path)
    query = {"range": ["all"], "profile": ["192.0.2.20"], "include_full_total": ["0"], **filters}
    individual = reader.evidence(query)
    groups = reader.evidence({**query, "record_group": ["type"], "limit": ["1"]})
    assert groups["matching_total"] == individual["total"]
    assert "full_total" not in groups
    seen = []
    while True:
        for group in groups["items"]:
            records = reader.evidence({**query, "record_type": [group["evidence_type"]]})
            assert group["evidence_count"] == records["total"]
            assert all(record["evidence_type"] == group["evidence_type"] for record in records["items"])
            seen.append(group)
        if not groups["next_cursor"]:
            break
        groups = reader.evidence({**query, "record_group": ["type"], "limit": ["1"], "cursor": [groups["next_cursor"]]})
        assert groups["matching_total"] == individual["total"]
    assert sum(group["evidence_count"] for group in seen) == individual["total"]
    assert len(seen) == groups["total"]
    if not filters:
        assert next(group["evidence_count"] for group in seen if group["evidence_type"] == "UNKNOWN_PORT") == 80
    if filters.get("type"):
        assert reader.evidence({**query, "record_type": ["ANOMALOUS_FLOW"]})["total"] == 0



@pytest.mark.parametrize("filters", [{}, {"origin": ["p2p"]}, {"origin": ["local"]},
    {"hide_excluded": ["1"], "scored_only": ["1"]}, {"threat": ["low_or_more"]},
    {"record_threat": ["high"]}, {"search": ["connection"]}, {"association": ["linked"]},
    {"review": ["unreviewed"]}, {"review": ["ignored"]}])
def test_evidence_type_counts_of_a_host_leave_out_ignored_evidence(
    tmp_path: Path, filters: dict[str, list[str]],
) -> None:
    """
    Ignored evidence is not counted in the per-type counts of a host, so
    the counts match the evidence list for every filter.

    Parameters:
        filters: the filters of the Evidence page and of the opened group.
    """
    _factory = ModuleFactory()
    reader = _record_types_reader(tmp_path)
    for index in [0, 80, *range(110, 122)]:
        reader.save_review_action("evidence", {"id": f"record-{index:03}", "action": "ignore", "ignored": True})
    with sqlite3.connect(reader.sqlite_path) as connection:
        # the flows database that slips creates has this index
        connection.execute("CREATE INDEX evidence_group_cover_idx ON evidence("
            "profile_ip,evidence_type,evidence_time,threat_level,source_module,whitelisted,accumulated_ratl)")
    query = {"range": ["all"], "profile": ["192.0.2.20"], "include_full_total": ["0"], **filters}
    records = reader.evidence(query)
    grouped = reader.evidence({**query, "record_group": ["type"]})
    assert grouped["matching_total"] == records["total"]
    assert sum(group["evidence_count"] for group in grouped["items"]) == records["total"]
    for group in grouped["items"]:
        assert group["evidence_count"] == reader.evidence({**query, "record_type": [group["evidence_type"]]})["total"]
    if not filters:
        assert {group["evidence_type"]: group["evidence_count"] for group in grouped["items"]} == {
            "UNKNOWN_PORT": 79, "ANOMALOUS_FLOW": 29,
        }


def test_evidence_without_a_type_is_counted_and_listed_as_unknown(tmp_path: Path) -> None:
    """
    Evidence saved with an empty or missing type is counted in one
    "unknown" type group, and asking for that group returns it.
    """
    _factory = ModuleFactory()
    reader = _group_records_reader(tmp_path)
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute("UPDATE evidence SET evidence_type=NULL WHERE evidence_id='record-001'")
        connection.execute("UPDATE evidence SET evidence_type='' WHERE evidence_id='record-002'")
    query = {"range": ["all"], "profile": ["192.0.2.20"]}
    groups = reader.evidence({**query, "record_group": ["type"]})
    unknown = next(group for group in groups["items"] if group["evidence_type"] == "unknown")
    assert unknown["evidence_count"] == 2
    assert reader.evidence({**query, "record_type": ["unknown"]})["total"] == 2


def test_host_names_come_from_redis_then_saved_history_then_rdns(
    tmp_path: Path,
) -> None:
    """
    The name shown next to an IP is the hostname or DNS name that Redis has
    now, then the one saved in the web history, then the cached reverse
    DNS name. Invalid IPs get no name.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.history_path = tmp_path / "history.sqlite"
    reader.host_profiles_path = tmp_path / "missing-host-profiles.sqlite"
    initialize_history(reader.history_path)
    with sqlite3.connect(reader.history_path) as connection:
        connection.executemany(
            "INSERT INTO host_snapshots VALUES (?, ?, ?)",
            [
                (
                    "10.0.0.1",
                    1,
                    json.dumps({"hostname": "saved-host"}),
                ),
                (
                    "10.0.0.2",
                    1,
                    json.dumps({"dns": {"domains": ["device.local"]}}),
                ),
            ],
        )
    reader.redis = Mock()
    reader.redis.pipeline.return_value.execute.return_value = [
        "current-host", None, None, None,
        None, None, None, None,
        None, json.dumps({"domains": ["new.local"]}), None, None,
        None, None, None, None,
    ]
    reader.cache = Mock()
    reader.cache.hget.return_value = "cached.example"

    result = reader.get_host_names(
        {
            "ip": [
                "10.0.0.1",
                "10.0.0.2",
                "10.0.0.3",
                "2001:0486:0:0::5",
                "invalid",
            ]
        }
    )

    assert result["names"] == {
        "10.0.0.1": {"name": "current-host", "source": "Hostname"},
        "10.0.0.2": {"name": "device.local", "source": "DNS"},
        "10.0.0.3": {"name": "new.local", "source": "DNS"},
        "2001:0486:0:0::5": {"name": "cached.example", "source": "rDNS"},
    }
    # the reverse DNS cache is keyed by the short form of the IPv6 address
    reader.cache.hget.assert_called_once_with(
        "IPsInfo:reverse_dns", "2001:486::5"
    )


def test_local_ip_of_current_network_does_not_get_name_and_mac_it_had_on_another_network(
    tmp_path: Path,
) -> None:
    """A local IP can belong to one device at home and to another device at
    the office. When the IP was only seen as an address on the current
    network, without a MAC, it must not be shown with the name, MAC and
    vendor that the same IP had on another network.
    """
    _module_factory = ModuleFactory()
    ip = "192.168.1.248"
    mac_on_other_network = "d8:3a:dd:bb:1d:6d"
    host_profiles_path = tmp_path / "hosts.sqlite"
    network_state = {"local_network": "192.168.1.0/24",
                     "gateway_mac": "aa:bb:cc:dd:ee:01"}
    store = ModuleFactory().create_host_profile_store_obj(
        host_profiles_path, "run", lambda _: network_state, ["en0"]
    )
    # on the first network the IP is seen with its MAC
    store.save_host_identity_from_flow(SimpleNamespace(type_="conn", interface="en0",
        starttime=100, saddr=ip, daddr="8.8.8.8", smac=mac_on_other_network))
    # the computer moves to another network, where another host only asks
    # who has this IP
    network_state["gateway_mac"] = "aa:bb:cc:dd:ee:02"
    store.save_host_identity_from_flow(SimpleNamespace(type_="arp", operation="request",
        interface="en0", starttime=200, saddr="192.168.1.20",
        daddr=ip, src_hw="02:00:00:00:00:20",
        dst_hw="00:00:00:00:00:00"))
    reader = RunDataReader.__new__(RunDataReader)
    reader.host_profiles_path = host_profiles_path
    reader.history_path = tmp_path / "history.sqlite"
    reader._get_networks_of_saved_host_names = Mock(
        return_value=["gateway:aa:bb:cc:dd:ee:02"]
    )
    initialize_history(reader.history_path)
    host_on_other_network = {
        "ip": ip, "scope": "local", "hostname": "rpi5-1.local",
        "hostname_source": "mDNS", "mac": mac_on_other_network,
        "mac_vendor": "Raspberry Pi",
    }
    with sqlite3.connect(reader.history_path) as connection:
        connection.execute("INSERT INTO host_snapshots VALUES (?, ?, ?)",
                           (ip, 100, json.dumps(host_on_other_network)))
    host = dict(host_on_other_network)

    reader._restore_host_identities([host], {"network": ["current"]})

    assert host["hostname"] == host["mac"] == host["mac_vendor"] == ""
    # redis still has the name, vendor and MAC of the other network
    reader.redis = Mock()
    reader.redis.pipeline.return_value.execute.return_value = [
        "rpi5-1.local", None, "Raspberry Pi", mac_on_other_network,
    ]
    reader.cache = Mock()
    assert reader.get_host_names({"network": ["current"], "ip": [ip]})[
        "names"
    ][ip] == {"name": "", "source": ""}


def test_host_names_use_the_name_the_user_saved_then_the_mac_vendor(tmp_path: Path) -> None:
    """
    A name that the user saved for a host is shown instead of the learned
    hostname, a host without any name is shown by its MAC vendor, and a
    name cannot be saved for a network that the host was not seen on.
    """
    _module_factory = ModuleFactory()
    profile_path = tmp_path / "permanent" / "hosts.sqlite"
    network = {
        "local_network": "192.168.1.0/24",
        "gateway_mac": "aa:bb:cc:dd:ee:01",
    }
    store = ModuleFactory().create_host_profile_store_obj(
        profile_path, "run-one", lambda _: network, ["en0"]
    )
    store.save_host_identity_from_flow(
        SimpleNamespace(
            interface="en0",
            starttime="100",
            type_="conn",
            saddr="192.168.1.20",
            daddr="8.8.8.8",
        )
    )
    reader = RunDataReader.__new__(RunDataReader)
    reader.host_profiles_path = profile_path
    reader.history_path = tmp_path / "history.sqlite"
    initialize_history(reader.history_path)
    with sqlite3.connect(reader.history_path) as connection:
        connection.execute(
            "INSERT INTO host_snapshots VALUES (?, ?, ?)",
            ("192.168.1.21", 1, json.dumps({"mac_vendor": "Samsung"})),
        )
    reader.redis = Mock()
    reader.redis.pipeline.return_value.execute.return_value = [
        "learned-name",
        None,
        "Apple",
        None,
        None,
        None,
    ]
    reader.cache = Mock()
    reader.cache.hget.return_value = None

    saved = reader.save_host_annotation(
        "192.168.1.20",
        "gateway:aa:bb:cc:dd:ee:01",
        "My tablet",
        "Kitchen iPad",
    )
    names = reader.get_host_names({"ip": ["192.168.1.20", "192.168.1.21"]})

    assert saved["note"] == "Kitchen iPad"
    assert names["names"]["192.168.1.20"] == {
        "name": "My tablet",
        "source": "User name",
    }
    assert names["names"]["192.168.1.21"] == {
        "name": "Samsung device",
        "source": "MAC vendor",
    }

    with pytest.raises(ValueError, match="profile is unavailable"):
        reader.save_host_annotation(
            "192.168.1.20",
            "gateway:aa:bb:cc:dd:ee:02",
            "Wrong network",
            "Do not save",
        )


@pytest.mark.parametrize("redis_output", [None, "output/different"])
def test_validate_run_identity_rejects_missing_or_stale_redis(
    redis_output: str | None,
) -> None:
    """Reject requests unless Redis identifies the exact configured run."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = Path("output/current")
    reader.redis_port = 32768
    reader.redis = Mock()
    reader.redis.hgetall.return_value = (
        {"output_dir": redis_output} if redis_output is not None else {}
    )

    with pytest.raises(RunMismatchError):
        reader.validate_run_identity()


def test_firewall_marks_overdue_and_returns_transition_history(
    tmp_path: Path,
) -> None:
    """Expose stale enforcement and deduplicated block/unblock events."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader.redis = Mock()
    reader.redis.zrange.return_value = [("101.36.97.74", 1787757891.0)]
    reader.redis.hgetall.return_value = {
        "101.36.97.74": json.dumps(
            {
                "unblock_at": "2026-08-26T18:38:10+02:00",
                "remaining_timewindows": 0,
            }
        )
    }
    reader._profile_evidence_count = Mock(return_value=27)
    reader._profile_alert_count = Mock(return_value=1)
    log_dir = tmp_path / "blocking"
    log_dir.mkdir()
    (log_dir / "blocking.log").write_text(
        "2026/08/26 17:24:51.100000 - Blocked all traffic from: 101.36.97.74\n"
        "2026/08/26 17:24:51.200000 - Blocked all traffic to: 101.36.97.74\n"
        "2026/08/26 18:38:11.000000 - IP 101.36.97.74 is unblocked in timewindow3.\n",
        encoding="utf-8",
    )

    with patch(
        "modules.web_interface.server.time.time", return_value=1787781085.0
    ):
        payload = reader.firewall({})

    assert payload["items"][0]["status"] == "overdue"
    assert payload["items"][0]["remaining_seconds"] == 0
    assert payload["history_total"] == 2
    assert payload["history_next_cursor"] is None
    assert [event["action"] for event in payload["history"]] == [
        "unblocked",
        "blocked",
    ]
    assert payload["history"][1]["details"] == "traffic from + to"


def test_firewall_estimates_attempts_inside_block_intervals(
    tmp_path: Path,
) -> None:
    """Count source packets, flows, and evidence only while rules were active."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader.history_path = tmp_path / "web_interface" / "history.sqlite"
    reader.sqlite_path = tmp_path / "databases" / "flows.sqlite"
    reader.redis = Mock()
    initialize_history(reader.history_path)
    reader.sqlite_path.parent.mkdir()
    with connect_history(reader.history_path) as connection:
        connection.executemany(
            "INSERT INTO flow_index "
            "(uid, flow_rowid, event_time, src_ip, dst_ip, proto, app_proto, "
            "bytes, packets, source_packets, label) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    "before",
                    1,
                    90,
                    "10.0.0.8",
                    "10.0.0.1",
                    "tcp",
                    "",
                    0,
                    5,
                    5,
                    "",
                ),
                (
                    "blocked-1",
                    2,
                    110,
                    "10.0.0.8",
                    "10.0.0.1",
                    "tcp",
                    "",
                    0,
                    7,
                    7,
                    "",
                ),
                (
                    "reverse",
                    3,
                    120,
                    "10.0.0.1",
                    "10.0.0.8",
                    "tcp",
                    "",
                    0,
                    9,
                    9,
                    "",
                ),
                (
                    "blocked-2",
                    4,
                    140,
                    "10.0.0.8",
                    "10.0.0.1",
                    "tcp",
                    "",
                    0,
                    3,
                    3,
                    "",
                ),
                (
                    "unblocked",
                    5,
                    170,
                    "10.0.0.8",
                    "10.0.0.1",
                    "tcp",
                    "",
                    0,
                    8,
                    8,
                    "",
                ),
                (
                    "reblocked",
                    6,
                    220,
                    "10.0.0.8",
                    "10.0.0.1",
                    "tcp",
                    "",
                    0,
                    4,
                    4,
                    "",
                ),
            ],
        )
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute(
            "CREATE TABLE evidence (evidence_id TEXT PRIMARY KEY, "
            "evidence_time REAL, profile_ip TEXT)"
        )
        connection.executemany(
            "INSERT INTO evidence VALUES (?, ?, ?)",
            [
                ("before", 95, "10.0.0.8"),
                ("blocked", 130, "10.0.0.8"),
                ("unblocked", 180, "10.0.0.8"),
                ("reblocked", 225, "10.0.0.8"),
            ],
        )
    history = [
        {"timestamp": 100, "ip": "10.0.0.8", "action": "blocked"},
        {"timestamp": 150, "ip": "10.0.0.8", "action": "unblocked"},
        {"timestamp": 200, "ip": "10.0.0.8", "action": "blocked"},
    ]

    with patch("modules.web_interface.server.time.time", return_value=250):
        result = reader._firewall_attack_estimate(history, {"10.0.0.8": 200})

    assert result["packets"] == 14
    assert result["flows"] == 3
    assert result["evidence"] == 2
    assert result["blocked_intervals"] == 2
    assert result["by_ip"]["10.0.0.8"] == {
        "packets": 14,
        "flows": 3,
        "evidence": 2,
    }


def test_firewall_includes_schedule_missing_from_blocked_set(
    tmp_path: Path,
) -> None:
    """Keep legacy scheduled rules visible even without a blocked timestamp."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader.redis = Mock()
    reader.redis.zrange.return_value = []
    reader.redis.hgetall.return_value = {
        "147.32.80.6": json.dumps(
            {
                "unblock_at": None,
                "remaining_timewindows": None,
                "recovered": True,
                "recovery_status": "legacy metadata",
                "origin_run": "unknown",
                "rule_comment": "Slips rule",
            }
        )
    }
    reader._profile_evidence_count = Mock(return_value=10)
    reader._profile_alert_count = Mock(return_value=1)

    with patch(
        "modules.web_interface.server.time.time", return_value=1787781085.0
    ):
        payload = reader.firewall({})

    assert payload["total"] == 1
    assert payload["items"][0]["ip"] == "147.32.80.6"
    assert payload["items"][0]["blocked_at"] is None
    assert payload["items"][0]["status"] == "stale"
    assert payload["items"][0]["recovered"] is True
    assert payload["items"][0]["recovery_status"] == "legacy metadata"
    assert payload["items"][0]["rule_comment"] == "Slips rule"


def test_firewall_tab_renders_transition_history() -> None:
    """Keep the durable firewall history visible in the browser tab."""
    _module_factory = ModuleFactory()
    app_source = Path("modules/web_interface/app.js").read_text(
        encoding="utf-8"
    )
    index_source = Path("modules/web_interface/index.html").read_text(
        encoding="utf-8"
    )

    assert 'id="firewall-history-table"' in index_source
    assert 'id="firewall-history-pager"' in index_source
    assert 'id="overview-firewall-impact"' in index_source
    assert 'id="firewall-impact-summary"' in index_source
    assert '<th data-sort="origin">Rule origin</th>' in index_source
    assert "row.stopped_packets" in app_source
    assert "row.stopped_flows" in app_source
    assert "row.evidence_while_blocked" in app_source
    assert "row.recovery_status" in app_source
    assert 'renderTable("firewall-history-table", history' in app_source


def test_arp_poisoning_parser_tracks_extensions_and_releases(
    tmp_path: Path,
) -> None:
    """Build host state from durable poison, extension, and release events."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path
    log_dir = tmp_path / "arp_poisoner"
    log_dir.mkdir()
    (log_dir / "arp_poisoning.log").write_text(
        "2026/08/28 10:00:00.000000+0200 - Poisoned 10.0.0.8 at aa:bb:cc:dd:ee:08.\n"
        "2026/08/28 10:00:01.000000+0200 - Current TW: 7. Registered a request to stop poisoning 10.0.0.8 at the end of: timewindow8. IP will be poisoned for 1 more timewindows. Timestamp to stop poisoning: 2026-08-28T12:00:00+02:00) \n"
        "2026/08/28 10:10:00.000000+0200 - Current TW: 7. Registered a request to stop poisoning 10.0.0.8 at the end of: timewindow9. IP will be poisoned for 2 more timewindows. Timestamp to stop poisoning: 2026-08-28T13:00:00+02:00) \n"
        "2026/08/28 10:20:00.000000+0200 - Poisoned 10.0.0.9 at aa:bb:cc:dd:ee:09.\n"
        "2026/08/28 10:20:01.000000+0200 - Current TW: 8. Registered a request to stop poisoning 10.0.0.9 at the end of: timewindow9. IP will be poisoned for 1 more timewindows. Timestamp to stop poisoning: 2026-08-28T11:00:00+02:00) \n"
        "2026/08/28 11:00:01.000000+0200 - Done poisoning 10.0.0.9. The poisoning lasted 1 timewindows. (1.0hrs - From 2026/08/28 10:20:00.000000+0200 to 2026/08/28 11:00:01.000000+0200).\n",
        encoding="utf-8",
    )

    now = reader._event_timestamp("2026-08-28T13:00:01+02:00")
    with patch("modules.web_interface.server.time.time", return_value=now):
        result = reader._arp_poisoning_events()

    hosts = {item["ip"]: item for item in result["hosts"]}
    assert hosts["10.0.0.8"]["status"] == "release due"
    assert hosts["10.0.0.8"]["release_tw"] == "timewindow9"
    assert hosts["10.0.0.8"]["extra_timewindows"] == 2
    assert hosts["10.0.0.8"]["remaining_seconds"] == 0
    assert hosts["10.0.0.9"]["status"] == "released"
    assert hosts["10.0.0.9"]["released_at"] == pytest.approx(
        reader._event_timestamp("2026/08/28 11:00:01.000000+0200")
    )
    actions = [item["action"] for item in result["events"]]
    assert actions.count("poisoned") == 2
    assert actions.count("scheduled") == 2
    assert actions.count("extended") == 1
    assert actions.count("released") == 1


def test_arp_evidence_uses_only_durable_arp_detections(
    tmp_path: Path,
) -> None:
    """Return ARP evidence with durable flow and alert relationships."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute(
            "CREATE TABLE evidence (evidence_id TEXT PRIMARY KEY, "
            "evidence_time REAL, profile_ip TEXT, timewindow TEXT, "
            "threat_level TEXT, evidence_type TEXT, description TEXT, "
            "confidence REAL, data TEXT)"
        )
        connection.execute(
            "CREATE TABLE evidence_flows (evidence_id TEXT, uid TEXT)"
        )
        connection.execute(
            "CREATE TABLE alert_evidence (alert_id TEXT, evidence_id TEXT)"
        )
        connection.executemany(
            "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    "arp-1",
                    20,
                    "10.0.0.8",
                    "7",
                    "high",
                    "MITM_ARP_ATTACK",
                    "ARP packets claim different MACs",
                    0.9,
                    "{}",
                ),
                (
                    "dns-1",
                    30,
                    "10.0.0.9",
                    "7",
                    "low",
                    "DGA_NXDOMAINS",
                    "Not ARP",
                    1.0,
                    "{}",
                ),
            ],
        )
        connection.executemany(
            "INSERT INTO evidence_flows VALUES (?, ?)",
            [("arp-1", "flow-1"), ("arp-1", "flow-2")],
        )
        connection.execute(
            "INSERT INTO alert_evidence VALUES (?, ?)",
            ("alert-1", "arp-1"),
        )

    result = reader._arp_evidence()

    assert result["total"] == 1
    assert result["counts"] == {"MITM_ARP_ATTACK": 1}
    assert [item["evidence_type"] for item in result["items"]] == [
        "MITM_ARP_ATTACK"
    ]
    assert result["items"][0]["flow_count"] == 2
    assert result["items"][0]["alert_count"] == 1


@pytest.mark.parametrize(
    "hide_excluded, expected_descriptions",
    [
        (False, ["Excluded ARP", "Scored ARP"]),
        (True, ["Scored ARP"]),
    ],
)
def test_arp_evidence_leaves_out_whitelisted_evidence_when_hide_excluded_is_set(
    tmp_path: Path, hide_excluded: bool, expected_descriptions: list[str]
) -> None:
    """
    Whitelisted ARP evidence is left out of the rows and of the counts
    when hide_excluded is set, and is listed otherwise.

    Parameters:
        expected_descriptions: the evidence returned, newest first.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute(
            "CREATE TABLE evidence (evidence_id TEXT PRIMARY KEY, "
            "evidence_time REAL, profile_ip TEXT, threat_level TEXT, "
            "evidence_type TEXT, description TEXT, confidence REAL, "
            "whitelisted INTEGER)"
        )
        connection.execute(
            "CREATE TABLE evidence_flows (evidence_id TEXT, uid TEXT)"
        )
        connection.execute(
            "CREATE TABLE alert_evidence (alert_id TEXT, evidence_id TEXT)"
        )
        connection.executemany(
            "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    "scored",
                    1,
                    "10.0.0.8",
                    "high",
                    "MITM_ARP_ATTACK",
                    "Scored ARP",
                    0.9,
                    0,
                ),
                (
                    "excluded",
                    2,
                    "10.0.0.8",
                    "high",
                    "MITM_ARP_ATTACK",
                    "Excluded ARP",
                    0.9,
                    1,
                ),
            ],
        )

    result = reader._arp_evidence(hide_excluded=hide_excluded)

    assert result["total"] == len(expected_descriptions)
    assert result["counts"] == {"MITM_ARP_ATTACK": len(expected_descriptions)}
    assert [
        item["description"] for item in result["items"]
    ] == expected_descriptions


def test_arp_poisoning_summarizes_current_module_state(tmp_path: Path) -> None:
    """Summarize active, overdue, and released ARP isolation records."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader.redis = Mock()
    reader.redis.hget.return_value = None
    reader._processes = {}
    log_dir = tmp_path / "arp_poisoner"
    log_dir.mkdir()
    (log_dir / "arp_poisoning.log").touch()
    reader._arp_poisoning_events = Mock(
        return_value={
            "hosts": [
                {"ip": "10.0.0.8", "status": "poisoned"},
                {"ip": "10.0.0.9", "status": "release due"},
                {"ip": "10.0.0.10", "status": "released"},
            ],
            "events": [
                {"ip": "10.0.0.8", "action": "poisoned"},
                {"ip": "10.0.0.10", "action": "released"},
            ],
        }
    )
    reader._arp_evidence = Mock(
        return_value={
            "items": [{"evidence_type": "ARP_SCAN"}],
            "total": 4,
            "counts": {"ARP_SCAN": 4},
        }
    )

    result = reader.arp_poisoning({"hide_excluded": ["1"]})

    assert result["module"] == {
        "enabled": False,
        "state": "stopped",
        "pid": None,
    }
    assert result["counts"] == {
        "active": 2,
        "released": 1,
        "hosts": 3,
        "transitions": 2,
        "evidence": 4,
    }
    assert result["evidence_counts"] == {"ARP_SCAN": 4}
    reader._arp_evidence.assert_called_once_with(hide_excluded=True)


def test_arp_poisoning_tab_is_wired_and_every_column_is_sortable() -> None:
    """Keep all ARP state, history, and evidence columns sortable."""
    _module_factory = ModuleFactory()
    app_source = Path("modules/web_interface/app.js").read_text(
        encoding="utf-8"
    )
    index_source = Path("modules/web_interface/index.html").read_text(
        encoding="utf-8"
    )
    server_source = Path("modules/web_interface/server.py").read_text(
        encoding="utf-8"
    )
    section = index_source.split('<section id="arp-poisoning"', 1)[1].split(
        '<section id="p2p"', 1
    )[0]

    assert 'data-tab="arp-poisoning"' in index_source
    assert 'id="arp-poisoning-hosts-table"' in section
    assert 'id="arp-poisoning-events-table"' in section
    assert 'id="arp-poisoning-evidence-table"' in section
    assert section.count("<th ") == section.count('data-sort="')
    assert 'api("arpPoisoning", path)' in app_source
    assert "bindLocalTableSort(id, renderArpPoisoning)" in app_source
    assert 'path == "/api/arp-poisoning"' in server_source


def test_evidence_cursor_is_stable_when_newer_rows_arrive(tmp_path) -> None:
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.redis = Mock()
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute(
            "CREATE TABLE evidence (evidence_id TEXT PRIMARY KEY, "
            "evidence_time REAL, profile_ip TEXT, timewindow TEXT, "
            "threat_level TEXT, evidence_type TEXT, description TEXT, "
            "confidence REAL, data TEXT)"
        )
        connection.execute(
            "CREATE TABLE evidence_flows (evidence_id TEXT, uid TEXT)"
        )
        connection.execute(
            "CREATE TABLE alert_evidence (alert_id TEXT, evidence_id TEXT)"
        )
        connection.executemany(
            "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    f"evidence-{number}",
                    float(number),
                    "10.0.0.1",
                    "tw",
                    "low",
                    "UNKNOWN_PORT",
                    "",
                    1.0,
                    "{}",
                )
                for number in range(1, 5)
            ],
        )

    first = reader.evidence({"range": ["all"], "limit": ["2"]})
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute(
            "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "newer",
                10.0,
                "10.0.0.1",
                "tw",
                "high",
                "UNKNOWN_PORT",
                "",
                1.0,
                "{}",
            ),
        )
    second = reader.evidence(
        {
            "range": ["all"],
            "limit": ["2"],
            "cursor": [first["next_cursor"]],
        }
    )

    assert [item["id"] for item in first["items"]] == [
        "evidence-4",
        "evidence-3",
    ]
    assert [item["id"] for item in second["items"]] == [
        "evidence-2",
        "evidence-1",
    ]


@pytest.mark.parametrize("search", ["UNKNOWN_PORT", "unknown port", "scored", "100%",
    "info", "none", "01/01/1970", "1.0", "0", "%"])
def test_host_evidence_search_matches_every_column_shown_in_the_table(
    tmp_path: Path, search: str
) -> None:
    """
    Searching a host's evidence matches the text of every column the table
    shows, like the readable type name, the date and the confidence.

    Parameters:
        search: a text that one column of the evidence row shows.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.redis = Mock()
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.executescript(
            "CREATE TABLE evidence(evidence_id TEXT PRIMARY KEY, "
            "evidence_time REAL, profile_ip TEXT, timewindow TEXT, "
            "threat_level TEXT, evidence_type TEXT, description TEXT, "
            "confidence REAL, data TEXT);"
            "CREATE TABLE evidence_flows(evidence_id TEXT, uid TEXT);"
            "CREATE TABLE alert_evidence(alert_id TEXT, evidence_id TEXT);"
            "INSERT INTO evidence VALUES "
            "('e1', 1, '10.0.0.1', 'tw', 'info', 'UNKNOWN_PORT', "
            "'A connection', 1, '{}');"
        )

    result = reader.evidence(
        {"range": ["all"], "profile": ["10.0.0.1"], "search": [search]}
    )

    assert result["total"] == 1
    assert result["items"][0]["evidence_type"] == "UNKNOWN_PORT"


@pytest.mark.parametrize("device", [False, True])
def test_host_flows_traffic_chart_and_totals_cover_the_same_addresses(tmp_path: Path, device: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    The flow list, the traffic chart and the flow and byte totals of a host
    are computed over the same addresses, so their numbers agree.

    Parameters:
        device: True to include the other addresses of the same device.
    """
    _factory = ModuleFactory()
    monkeypatch.setattr("modules.web_interface.server.time.time", lambda: 2_000_000_000.0)
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    ip = "192.168.12.1"
    query = {"range": ["all"], "network": ["current"], "limit": ["1"]}
    if device:
        query["device"] = ["1"]
    page = reader.flows_for_host(ip, query)
    traffic = reader.traffic_summary(ip, query)
    load = reader._host_load(ip, query)
    assert page["host_ips"] == traffic["host_ips"]
    assert page["total"] == load["flows"] == (2 if device else 0)
    assert sum(point["inbound_flows"] + point["outbound_flows"]
        for point in traffic["timeline"]) == page["total"]
    assert sum(point["inbound_bytes"] + point["outbound_bytes"]
        for point in traffic["timeline"]) == load["bytes"] == (60 if device else 0)
    if device:
        assert set(page["host_ips"]) == {"192.168.1.20", "fe80::20"}
        assert len(page["items"]) == 1
        second_page = reader.flows_for_host(ip, {**query, "cursor": [page["next_cursor"]]})
        assert {page["items"][0]["uid"], second_page["items"][0]["uid"]} == {
            "current-v4", "current-v6"
        }
        assert second_page["next_cursor"] is None


def test_host_flows_exclude_mac_alias_addresses(tmp_path) -> None:
    """Only the selected profile IP may contribute host-workspace flows."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.history_path = tmp_path / "history.sqlite"
    initialize_history(reader.history_path)
    raw_rows = [
        (
            "outbound",
            json.dumps(
                {
                    "saddr": "10.0.0.1",
                    "daddr": "8.8.8.8",
                    "sport": 1000,
                    "dport": 53,
                }
            ),
            "benign",
            "",
            "",
            "",
        ),
        (
            "inbound",
            json.dumps(
                {
                    "saddr": "1.1.1.1",
                    "daddr": "fe80::1",
                    "sport": 443,
                    "dport": 2000,
                }
            ),
            "malicious",
            "",
            "",
            "",
        ),
    ]
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute(
            "CREATE TABLE flows (uid TEXT, flow TEXT, label TEXT, "
            "profileid TEXT, twid TEXT, aid TEXT)"
        )
        connection.executemany(
            "INSERT INTO flows VALUES (?, ?, ?, ?, ?, ?)", raw_rows
        )
    with connect_history(reader.history_path) as connection:
        connection.executemany(
            "INSERT INTO flow_index "
            "(uid, flow_rowid, event_time, src_ip, dst_ip, proto, "
            "app_proto, bytes, packets, label) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    "outbound",
                    1,
                    20.0,
                    "10.0.0.1",
                    "8.8.8.8",
                    "udp",
                    "dns",
                    100,
                    2,
                    "benign",
                ),
                (
                    "inbound",
                    2,
                    10.0,
                    "1.1.1.1",
                    "fe80::1",
                    "tcp",
                    "ssl",
                    200,
                    3,
                    "malicious",
                ),
            ],
        )

    result = reader.flows_for_host("10.0.0.1", {"range": ["all"]})

    assert result["total"] == 1
    assert [item["direction"] for item in result["items"]] == ["outbound"]
    assert [item["peer"] for item in result["items"]] == ["8.8.8.8"]
    assert result["host_ips"] == ["10.0.0.1"]


def test_metrics_response_never_exceeds_requested_points(tmp_path) -> None:
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.redis_port = 6381
    reader.cache_redis_port = 6379
    reader.history_path = tmp_path / "history.sqlite"
    initialize_history(reader.history_path)
    now = time.time()
    with connect_history(reader.history_path) as connection:
        connection.executemany(
            "INSERT INTO runtime_metrics_1s VALUES (?, ?, ?, ?, ?)",
            [
                (
                    now - number,
                    number % 100,
                    100 + number,
                    number % 10,
                    number % 7,
                )
                for number in range(2000)
            ],
        )

    result = reader.metrics({"range": ["1h"], "max_points": ["100"]})

    assert result["page_size"] <= 100
    assert result["max_points"] == 100


@pytest.mark.parametrize("cache_port", [6379, 6381])
def test_metrics_response_has_cpu_and_memory_of_run_and_cache_redis_servers(
    tmp_path, cache_port: int,
) -> None:
    """The metrics of a run include the CPU and memory that the Redis server
    of the run and the cache Redis server used, with the port of each. The
    response also says when both databases are in the same Redis server, so
    the page shows its usage once.

    Parameters:
        cache_port: port of the cache Redis server. The Redis server of the
            run is on 6381, so 6381 here means one server has both.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.redis_port = 6381
    reader.cache_redis_port = cache_port
    reader.history_path = tmp_path / "history.sqlite"
    initialize_history(reader.history_path)
    sampled_at = time.time() - 5
    with connect_history(reader.history_path) as connection:
        connection.execute(
            "INSERT INTO runtime_metrics_1s VALUES (?, ?, ?, ?, ?)",
            (sampled_at, 15, 150, 1, 1),
        )
        connection.execute(
            "INSERT INTO redis_metrics_1s VALUES (?, ?, ?, ?, ?)",
            (sampled_at, 10, 100, 5, 50),
        )

    result = reader.metrics({"range": ["15m"]})

    assert result["redis_shared"] is (cache_port == 6381)
    assert result["redis_run_port"] == 6381
    assert result["redis_cache_port"] == cache_port
    sample = result["items"][0]
    assert (sample["run_redis_cpu"], sample["run_redis_memory"]) == (10, 100)
    assert (sample["cache_redis_cpu"], sample["cache_redis_memory"]) == (5, 50)


def test_durable_module_counts_survive_redis_window_expiry(tmp_path) -> None:
    """Test module health uses durable evidence after Redis cleanup."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    database_path = tmp_path / "flows.sqlite"
    with sqlite3.connect(database_path) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("CREATE TABLE evidence (evidence_type TEXT)")
        connection.executemany(
            "INSERT INTO evidence VALUES (?)",
            [
                ("ML_LINEAR_MALICIOUS_FLOW",),
                ("ML_LINEAR_MALICIOUS_FLOW",),
                ("ARP_SCAN",),
            ],
        )
        counts = reader._durable_evidence_counts(connection)

    assert counts["ml_linear_model"] == 2
    assert counts["arp"] == 1


def test_module_rows_exclude_internal_threads(mocker) -> None:
    """Verify PID bookkeeping threads are not presented as Slips modules."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.redis = Mock()
    reader.redis.hgetall.return_value = {
        "flow_alerts": "123",
        "dns_without_connection_timeout_checker_thread": "124",
        "web_interface_history": "125",
        "web_interface_detection_backfill": "126",
    }
    reader.redis.smembers.return_value = set()
    process = Mock()
    process.is_running.return_value = True
    process.status.return_value = "sleeping"
    process.memory_info.return_value = Mock(rss=1024 * 1024)
    process.cpu_percent.return_value = 0
    process_constructor = mocker.patch(
        "modules.web_interface.server.psutil.Process",
        side_effect=psutil.NoSuchProcess(123),
    )
    mocker.patch(
        "modules.web_interface.server.psutil.virtual_memory",
        return_value=Mock(total=100 * 1024 * 1024),
    )
    reader._processes = {123: process}

    rows = reader._module_rows(Counter(), {}, analysis_complete=False)

    assert rows[0]["memory_percent"] == 1.0
    assert [row["name"] for row in rows] == ["flow_alerts"]
    process_constructor.assert_not_called()


@pytest.mark.parametrize("saved_view", [False, True])
def test_live_evidence_range_uses_newest_capture_timestamp(
    tmp_path: Path, saved_view: bool
) -> None:
    """Test offline evidence ranges follow capture time instead of wall time.

    Parameters:
        tmp_path: Independent detection database.
        saved_view: Whether the capture has been reopened for viewing.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.redis = Mock()
    reader.saved_view = saved_view
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute(
            "CREATE TABLE evidence (evidence_id TEXT PRIMARY KEY, "
            "evidence_time REAL, profile_ip TEXT, timewindow TEXT, "
            "threat_level TEXT, evidence_type TEXT, description TEXT, "
            "confidence REAL, data TEXT)"
        )
        connection.execute(
            "CREATE TABLE evidence_flows (evidence_id TEXT, uid TEXT)"
        )
        connection.execute(
            "CREATE TABLE alert_evidence (alert_id TEXT, evidence_id TEXT)"
        )
        connection.executemany(
            "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                ("old", 100.0, "10.0.0.1", "tw", "low", "OLD", "", 1.0, "{}"),
                (
                    "current",
                    7300.0,
                    "10.0.0.1",
                    "tw",
                    "high",
                    "CURRENT",
                    "",
                    1.0,
                    "{}",
                ),
            ],
        )

    result = reader.evidence({"range": ["live"]})

    assert result["total"] == 1
    assert result["full_total"] == 2
    assert result["items"][0]["id"] == "current"


@pytest.mark.parametrize("saved_view", [False, True])
def test_all_range_returns_evidence_with_relative_and_calendar_timestamps(
    tmp_path: Path, saved_view: bool
) -> None:
    """
    Zeek logs can mix timestamps counted from zero with real dates. The
    "all" range returns both kinds of evidence, and a 24h range returns
    only the ones close to the newest timestamp.

    Parameters:
        saved_view: True when a saved output directory is opened.
    """
    _factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.redis = Mock()
    reader.redis.hget.return_value = "zeek_folder"
    reader.saved_view = saved_view
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute(
            "CREATE TABLE evidence (evidence_id TEXT PRIMARY KEY, "
            "evidence_time REAL, profile_ip TEXT, timewindow TEXT, "
            "threat_level TEXT, evidence_type TEXT, description TEXT, "
            "confidence REAL, data TEXT)"
        )
        connection.execute("CREATE TABLE evidence_flows (evidence_id TEXT, uid TEXT)")
        connection.execute("CREATE TABLE alert_evidence (alert_id TEXT, evidence_id TEXT)")
        connection.executemany(
            "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [(key, timestamp, "10.0.0.1", "tw", "low", "TEST", "", 1.0, "{}")
             for key, timestamp in [("relative", 254.819), ("calendar", 1632302615.44)]],
        )
    whole_run = reader.evidence({"range": ["all"]})
    last_day = reader.evidence({"range": ["24h"]})
    assert {row["id"] for row in whole_run["items"]} == {"relative", "calendar"}
    assert {row["id"] for row in last_day["items"]} == {"calendar"}


@pytest.mark.parametrize(
    ("network_state", "expected"),
    [
        ({"connected": True, "changed_at": 200, "gateway_mac": "AA",
          "history": [
              {"connected": True, "changed_at": 100, "gateway_mac": "BB"},
              {"connected": True, "changed_at": 150, "gateway_mac": "AA"},
          ]}, 150.0),
        ({"connected": True, "changed_at": 200, "gateway_mac": "",
          "history": [
              {"connected": True, "changed_at": 150, "gateway_mac": ""},
          ]}, 200.0),
        ({"connected": False, "changed_at": 200, "gateway_mac": "AA"}, None),
    ],
)
def test_current_network_starts_when_this_router_was_last_joined(
    network_state: dict, expected: float | None
) -> None:
    """
    The "current network" filter starts when the host last joined the
    router it is on now, so detections from an older network that used the
    same IPs are left out. A disconnected host has no current network.

    Parameters:
        network_state: the network state saved in Redis, with its history.
        expected: the time the current network started, None if there is
            no current network.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.redis = Mock()
    reader.redis.hgetall.return_value = {
        "input_type": "interface", "interface": "en0"
    }
    reader.redis.hget.side_effect = lambda key, field: (
        "interface" if (key, field) == ("analysis", "input_type")
        else json.dumps(network_state)
    )

    assert reader._get_current_connection_start() == expected
    assert reader._get_start_time_for_network_filter({"network": ["current"]}, 180) == (
        max(expected, 180) if expected is not None else float("inf")
    )


@pytest.mark.parametrize("group", ["none", "host_type", "type"])
def test_current_network_keeps_older_detections_after_reconnecting_to_the_same_router(
    tmp_path: Path,
    group: str,
) -> None:
    """
    When the host reconnects to the router it was already on, the evidence,
    alerts and hosts seen before the reconnect still belong to the current
    network.

    Parameters:
        group: the evidence grouping asked for.
    """
    _factory = ModuleFactory()
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    state = {
        "connected": True,
        "changed_at": 2_000_000_000 - 50,
        "gateway_mac": "aa:bb:cc:dd:ee:01",
        "history": [],
    }
    original_get = reader.redis.hget.side_effect
    reader.redis.hget.side_effect = lambda key, field: (
        json.dumps(state)
        if key == "network_states"
        else original_get(key, field)
    )
    with connect_history(reader.history_path) as connection:
        connection.execute(
            "INSERT INTO metadata VALUES ('current_network_scopes', ?)",
            (
                json.dumps(
                    {
                        "en0": {
                            "connected": True,
                            "gateway_mac": state["gateway_mac"],
                            "changed_at": 2_000_000_000 - 600,
                            "start": 2_000_000_000 - 600,
                        }
                    }
                ),
            ),
        )
    query = {"range": ["all"], "network": ["current"]}
    with patch(
        "modules.web_interface.server.time.time", return_value=2_000_000_000
    ):
        evidence = reader.evidence({**query, "group": [group]})
        assert evidence.get("matching_total", evidence.get("total")) == 1
        assert reader.alerts(query)["total"] == 1
        hosts = reader.hosts(query)
    assert "192.168.1.22" in {row["ip"] for row in hosts["items"]}
    assert "192.168.12.1" not in {row["ip"] for row in hosts["items"]}


def test_current_network_filter_leaves_out_detections_from_before_it_was_joined(
    tmp_path: Path,
) -> None:
    """
    With the current network filter, alerts and evidence of an IP from
    before the network was joined are left out of the single lists, the
    grouped lists and the host counts.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.redis = Mock()
    reader.redis.hgetall.return_value = {
        "input_type": "interface", "interface": "en0"
    }
    reader.redis.hget.side_effect = lambda key, field: (
        json.dumps({"connected": True, "changed_at": 20,
                    "gateway_mac": "aa"})
        if key == "network_states" else "interface"
    )
    reader.score_mode = "ratl"
    reader._ip_context_for_ip = Mock(return_value={})
    reader._add_network_to_detections = Mock()
    reader._annotate_whitelisted_evidence = Mock()
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.executescript(
            "CREATE TABLE alerts(alert_id TEXT PRIMARY KEY, ip_alerted TEXT, "
            "alert_time REAL, label TEXT, accumulated_ratl REAL);"
            "CREATE TABLE evidence(evidence_id TEXT PRIMARY KEY, "
            "evidence_time REAL, profile_ip TEXT, timewindow TEXT, "
            "threat_level TEXT, evidence_type TEXT, description TEXT, "
            "confidence REAL, data TEXT);"
            "CREATE TABLE alert_evidence(alert_id TEXT, evidence_id TEXT);"
            "CREATE TABLE evidence_flows(evidence_id TEXT, uid TEXT);"
            "INSERT INTO alerts VALUES "
            "('old','192.0.2.5',10,'malicious',5),"
            "('current','192.0.2.5',30,'malicious',6);"
            "INSERT INTO evidence VALUES "
            "('old',10,'192.0.2.5','tw','low','SCAN','old',0.8,'{}'),"
            "('current',30,'192.0.2.5','tw','low','SCAN','current',0.8,'{}');"
            "INSERT INTO alert_evidence VALUES ('old','old'),('current','current');"
        )

    query = {"range": ["all"], "network": ["current"]}
    grouped = reader.alerts({**query, "group": ["host"]})
    individual = reader.alerts({**query, "details": ["false"]})
    evidence = reader.evidence(query)
    grouped_evidence = reader.evidence({**query, "group": ["host_type"]})
    all_alerts = reader.alerts({"range": ["all"], "group": ["host"]})
    scoped_host_counts = reader._count_evidence_and_alerts_of_ips(["192.0.2.5"], 20)

    assert grouped["matching_total"] == 1
    assert grouped["items"][0]["alert_count"] == 1
    assert individual["total"] == 1
    assert individual["items"][0]["alert_id"] == "current"
    assert evidence["total"] == 1
    assert evidence["items"][0]["id"] == "current"
    assert grouped_evidence["matching_total"] == 1
    assert all_alerts["matching_total"] == 2
    assert scoped_host_counts["192.0.2.5"] == {"alerts": 1, "evidence": 1}


@pytest.mark.parametrize("active", [True, False])
def test_device_view_groups_only_the_addresses_the_monitored_interface_has_now(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, active: bool,
) -> None:
    """
    This computer's MAC shows up with many IPs: its own, old ones from
    other networks and remote IPs seen through it. The device view groups
    only the addresses the monitored interface has now, and only while the
    capture is running.

    Parameters:
        active: False when the interface capture has ended.
    """
    _module_factory = ModuleFactory()
    now = 2_000_000_000.0
    monkeypatch.setattr("modules.web_interface.server.time.time", lambda: now)
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    reader.cache = None
    mac = "50:ed:3c:39:bc:d9"
    own = ["192.168.1.247", "fe80::4d6:6ff0:6f58:42b7", "2001:4860:1::247"]
    old = [f"10.1.0.{index}" for index in range(1, 22)]
    with connect_history(reader.history_path) as connection:
        connection.execute("DELETE FROM host_snapshots")
        connection.executemany("INSERT INTO host_snapshots VALUES (?,?,?)", [
            (ip, now, json.dumps({"ip":ip,"mac":mac,
                "scope":"public" if ip in {own[-1],"8.8.8.8"} else "local"}))
            for ip in [*own,*old,"8.8.8.8","192.168.1.1"]])
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute("DELETE FROM evidence")
        connection.execute("DELETE FROM alerts")
        connection.executemany("INSERT INTO evidence(evidence_id,profile_ip,evidence_time,evidence_type,threat_level) "
            "VALUES (?,?,?,'UNKNOWN_PORT','high')", [(ip,ip,now-10) for ip in own])
        connection.executemany("INSERT INTO alerts VALUES (?,?,?,'malicious',5)",
            [(ip,ip,now-10) for ip in own])
        connection.executemany("INSERT INTO alert_evidence VALUES (?,?)", [(ip,ip) for ip in own])
    previous_hgetall = reader.redis.hgetall.side_effect
    reader.redis.hgetall.side_effect = lambda key: (
        {"input_type":"interface","interface":"en0", **({} if active else {"analysis_end":"1"})}
        if key == "analysis" else previous_hgetall(key))
    addresses = [SimpleNamespace(family=psutil.AF_LINK,address=mac),
        *[SimpleNamespace(family=socket.AF_INET if ":" not in ip else socket.AF_INET6,
                         address=ip+"%en0" if ip.startswith("fe80:") else ip) for ip in own]]
    monkeypatch.setattr("modules.web_interface.server.psutil.net_if_addrs",
        lambda: {"en0":addresses,"en1":[SimpleNamespace(family=socket.AF_INET,address="192.168.1.1")]})
    keys = reader._map_ips_to_device_keys()
    if not active:
        assert not any(ip in keys for ip in own)
        return
    assert {keys[ip] for ip in own} == {f"mac:{mac}"}
    assert not any(ip in keys for ip in [*old,"8.8.8.8","192.168.1.1"])
    query = {"device":["1"],"range":["all"],"network":["current"]}
    inventory = reader.hosts(query)
    own_groups = [item for item in inventory["items"] if set(item["device_ips"]) & set(own)]
    assert len(own_groups) == 1
    assert set(own_groups[0]["device_ips"]) == set(own)
    assert own_groups[0]["evidence_count"] == 3
    evidence = reader.evidence({**query,"group":["host"]})
    assert evidence["total"] == 1
    assert evidence["items"][0]["evidence_count"] == 3
    alerts = reader.alerts({**query,"group":["host"]})
    assert alerts["total"] == 1
    assert alerts["items"][0]["alert_count"] == 3
    assert set(reader._host_ips(own[0],query)) == set(own)


@pytest.mark.parametrize("scope", ["", "local"])
def test_device_search_on_one_address_returns_the_whole_device(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scope: str,
) -> None:
    """
    Searching the device view for one address returns its device with all
    of its addresses, and the flows and evidence of all of them.

    Parameters:
        scope: the host scope filter used together with the search.
    """
    _module_factory = ModuleFactory()
    monkeypatch.setattr("modules.web_interface.server.time.time", lambda: 2_000_000_000.0)
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    page = reader.hosts({"range": ["all"], "device": ["1"],
                         "search": ["fe80::20"], "scope": [scope]})

    device_addresses = {"192.168.12.1", "192.168.1.20", "fe80::20"}
    assert page["total"] == 1
    assert set(page["items"][0]["device_ips"]) == device_addresses
    assert page["items"][0]["load"]["flows"] == 4
    assert page["items"][0]["evidence_count"] == 1


def test_device_search_does_not_return_a_device_older_than_the_live_range(tmp_path: Path) -> None:
    """
    In a pcap the live range ends at the newest flow of the whole capture.
    A search must not move that range back, so a device that was last seen
    long before it is not returned.
    """
    _module_factory = ModuleFactory()
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    reader.redis.hget.side_effect = None
    reader.redis.hget.return_value = "pcap"
    with connect_history(reader.history_path) as connection:
        connection.execute("UPDATE host_snapshots SET observed_at=1")
        connection.execute("UPDATE flow_index SET event_time=20000 WHERE src_ip='192.168.13.1'")
        connection.execute("UPDATE flow_index SET event_time=100 WHERE src_ip!='192.168.13.1'")
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute("UPDATE evidence SET evidence_time=CASE WHEN profile_ip='192.168.12.1' THEN 100 ELSE 20000 END")
        connection.execute("UPDATE alerts SET alert_time=20000")

    page = reader.hosts({"range": ["live"], "device": ["1"], "search": ["fe80::20"]})

    assert page["total"] == 0


def test_device_view_groups_local_addresses_with_the_same_mac(
    tmp_path: Path,
) -> None:
    """
    The local IPv4 and IPv6 addresses seen with the same MAC are shown as
    one device in the hosts, alerts and evidence pages. A public IP seen
    with that MAC stays a separate host.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.history_path = tmp_path / "history.sqlite"
    reader.score_mode = "ratl"
    reader.cache = None
    reader.redis = Mock()
    reader._attach_current_host_scores = Mock()
    reader._ip_context_for_ip = Mock(return_value={})
    reader._add_network_to_detections = Mock()
    reader._annotate_whitelisted_evidence = Mock()
    initialize_history(reader.history_path)
    mac = "aa:bb:cc:dd:ee:ff"
    with connect_history(reader.history_path) as connection:
        connection.executemany(
            "INSERT INTO host_snapshots VALUES (?, ?, ?)",
            [(ip, time_seen, json.dumps({
                "ip": ip, "mac": mac, "scope": scope,
                "max_threat_level": "high",
            })) for ip, time_seen, scope in (
                ("10.0.0.1", 10, "local"),
                ("fe80::1", 11, "local"),
                ("8.8.8.8", 12, "public"),
            )],
        )
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.executescript(
            "CREATE TABLE alerts(alert_id TEXT PRIMARY KEY, ip_alerted TEXT, "
            "alert_time REAL, label TEXT, accumulated_ratl REAL);"
            "CREATE TABLE evidence(evidence_id TEXT PRIMARY KEY, "
            "evidence_time REAL, profile_ip TEXT, timewindow TEXT, "
            "threat_level TEXT, evidence_type TEXT, description TEXT, "
            "confidence REAL, data TEXT, accumulated_ratl REAL);"
            "CREATE TABLE alert_evidence(alert_id TEXT, evidence_id TEXT);"
            "CREATE TABLE evidence_flows(evidence_id TEXT, uid TEXT);"
            "INSERT INTO alerts VALUES "
            "('v4','10.0.0.1',10,'malicious',5),"
            "('v6','fe80::1',11,'malicious',6);"
            "INSERT INTO evidence VALUES "
            "('v4',10,'10.0.0.1','tw','high','SCAN','scan',0.8,'{}',5),"
            "('v6',11,'fe80::1','tw','high','SCAN','scan',0.8,'{}',6);"
            "INSERT INTO alert_evidence VALUES ('v4','v4'),('v6','v6');"
        )

    device_id = f"mac:{mac}"
    query = {"range": ["all"], "device": ["1"]}
    inventory = reader.hosts(query)
    alert_groups = reader.alerts({**query, "group": ["host"]})
    evidence_groups = reader.evidence({**query, "group": ["host_type"]})
    device_alerts = reader.alerts({**query, "device_id": [device_id],
                                   "details": ["false"]})
    device_evidence = reader.evidence({**query, "device_id": [device_id]})
    first_page = reader.hosts({**query, "limit": ["1"],
                               "sort": ["ip"], "order": ["asc"]})
    second_page = reader.hosts({**query, "limit": ["1"],
                                "sort": ["ip"], "order": ["asc"],
                                "cursor": [first_page["next_cursor"]]})

    assert reader._host_ips("10.0.0.1", query) == ["10.0.0.1", "fe80::1"]
    assert reader._host_ips("8.8.8.8", query) == ["8.8.8.8"]
    assert inventory["total"] == 2
    grouped = next(item for item in inventory["items"] if item["device_id"] == device_id)
    assert grouped["ip"] == "10.0.0.1"
    assert set(grouped["device_ips"]) == {"10.0.0.1", "fe80::1"}
    assert alert_groups["total"] == 1
    assert alert_groups["items"][0]["alert_count"] == 2
    assert alert_groups["items"][0]["ip_alerted"] == "fe80::1"
    assert evidence_groups["total"] == 1
    assert evidence_groups["items"][0]["evidence_count"] == 2
    assert evidence_groups["items"][0]["profile_ip"] == "fe80::1"
    assert device_alerts["total"] == 2
    assert device_evidence["total"] == 2
    assert first_page["next_cursor"]
    assert first_page["items"][0]["device_id"] != second_page["items"][0]["device_id"]


@pytest.mark.parametrize("group", ["host", "host_type"])
@pytest.mark.parametrize("compact", [False, True])
@pytest.mark.parametrize("search, threat, expected", [
    ("", "", "10.0.1.15"),
    ("IPv6", "", "fe80::1"),
    ("", "medium", "fe80::1"),
])
def test_device_evidence_group_shows_address_of_newest_matching_evidence(
    tmp_path: Path, group: str, compact: bool, search: str, threat: str,
    expected: str,
) -> None:
    """
    A device's evidence group is shown under the address of its newest
    evidence that passes the filters, and paging through the groups never
    repeats one.

    Parameters:
        group: group by device, or by device and evidence type.
        compact: True when the browser asks for the page without flow counts.
        search: text to search for in the evidence, empty for no search.
        threat: threat level to filter by, empty for no filter.
        expected: the address of the newest SCAN evidence that matches.
    """
    _factory = ModuleFactory()
    reader = _group_records_reader(tmp_path)
    reader.history_path = tmp_path / "history.sqlite"
    initialize_history(reader.history_path)
    mac = "12:92:7a:46:2f:7f"
    members = ["10.0.1.15", "192.168.1.158", "fe80::1"]
    with connect_history(reader.history_path) as connection:
        connection.executemany("INSERT INTO host_snapshots VALUES (?, ?, ?)", [
            (ip, 400, json.dumps({"ip": ip, "mac": mac, "scope": "local"}))
            for ip in members
        ])
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute("DELETE FROM evidence")
        connection.execute("DELETE FROM alert_evidence")
        connection.executescript(
            "CREATE INDEX evidence_time_idx ON evidence(evidence_time);"
            "INSERT INTO evidence VALUES "
            "('old',100,'10.0.1.15','tw','high','SCAN','scan old',1,'{}',99,0,'conn_analyzer'),"
            "('new',200,'192.168.1.158','tw','low','SCAN','scan new',1,'{}',1,0,'conn_analyzer'),"
            "('v6',300,'fe80::1','tw','medium','SCAN','scan IPv6',1,'{}',2,0,'conn_analyzer'),"
            "('tie',300,'10.0.1.15','tw','info','SCAN','other same time',1,'{}',3,0,'conn_analyzer'),"
            "('excluded',400,'192.168.1.158','tw','medium','SCAN','scan excluded',1,'{}',4,1,'conn_analyzer'),"
            "('other-type',300,'10.0.1.15','tw','critical','OTHER','other type',1,'{}',5,0,'conn_analyzer'),"
            "('other-host',250,'192.168.2.1','tw','medium','SCAN','scan other host',1,'{}',6,0,'conn_analyzer');"
        )
    query = {"range": ["all"], "device": ["1"], "group": [group],
             "compact": ["1" if compact else "0"], "hide_excluded": ["1"],
             "search": [search], "threat": [threat], "sort": ["host"],
             "order": ["asc"], "limit": ["1"]}
    rows = []
    while True:
        page = reader.evidence(query)
        rows.extend(page["items"])
        if not page["next_cursor"]:
            break
        query["cursor"] = [page["next_cursor"]]
    assert len(rows) == len({row["id"] for row in rows})
    assert [row["profile_ip"] for row in rows] == sorted(row["profile_ip"] for row in rows)
    row = next(item for item in rows if item.get("device_id") == f"mac:{mac}"
               and item["evidence_type"] in {"", "SCAN"})
    assert row["profile_ip"] == expected
    assert row["timestamp"] == 300
    assert row["id"] == f"mac:{mac}" + ("\x1fSCAN" if group == "host_type" else "")
    assert expected in row["device_ips"]
    if not search and not threat:
        assert row["alert_score"] == 99
        assert set(row["device_ips"]) == set(members)


@pytest.mark.parametrize(
    "range_name, duration",
    [("5m", 300), ("15m", 900), ("live", 3600)],
)
def test_time_range_of_an_interface_run_ends_at_the_current_time(
    mocker: MockerFixture, range_name: str, duration: int
) -> None:
    """
    When slips is capturing from an interface, a time range ends now and
    not at the newest detection, so old detections drop out of the range
    while the network is idle.

    Parameters:
        duration: the number of seconds that range_name covers.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.redis = Mock()
    reader.redis.hget.return_value = "interface"
    mocker.patch("modules.web_interface.server.time.time", return_value=10_000)

    start, end, range_name = reader._time_bounds(
        {"range": [range_name]}, latest_event=7_000
    )

    assert (start, end, range_name) == (
        10_000 - duration,
        10_000,
        range_name,
    )


def test_host_load_reports_directional_flows_and_bytes(tmp_path) -> None:
    """Test host totals separate inbound, outbound, and internal traffic."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.history_path = tmp_path / "history.sqlite"
    reader._host_ips = Mock(return_value=["10.0.0.1"])
    initialize_history(reader.history_path)
    with connect_history(reader.history_path) as connection:
        connection.executemany(
            "INSERT INTO flow_index "
            "(uid, flow_rowid, event_time, src_ip, dst_ip, proto, "
            "app_proto, bytes, packets, label) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                ("in", 1, 1.0, "8.8.8.8", "10.0.0.1", "tcp", "", 100, 2, ""),
                ("out", 2, 2.0, "10.0.0.1", "1.1.1.1", "udp", "", 200, 3, ""),
                ("self", 3, 3.0, "10.0.0.1", "10.0.0.1", "tcp", "", 50, 1, ""),
            ],
        )

    load = reader._host_load("10.0.0.1")

    assert load["flows"] == 3
    assert load["inbound_flows"] == 1
    assert load["outbound_flows"] == 1
    assert load["inbound_bytes"] == 100
    assert load["outbound_bytes"] == 200


def test_host_score_history_reports_peaks_resets_and_missing_coverage(
    tmp_path,
) -> None:
    """Return bounded real score samples and distinguish unscored evidence."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.score_mode = "ratl"
    reader.alert_threshold = 5.0
    reader._live_host = Mock(return_value={"live": False})
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute(
            "CREATE TABLE evidence (evidence_id TEXT PRIMARY KEY, "
            "evidence_time REAL, profile_ip TEXT, timewindow TEXT, "
            "accumulated_threat_level REAL, accumulated_ratl REAL)"
        )
        connection.executemany(
            "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?)",
            [
                ("unscored", 100.0, "10.0.0.1", "timewindow1", None, None),
                ("rise", 110.0, "10.0.0.1", "timewindow1", 3.0, 1.0),
                ("cross", 120.0, "10.0.0.1", "timewindow1", 18.0, 6.0),
                ("alert-reset", 130.0, "10.0.0.1", "timewindow1", 1.5, 0.5),
                ("tw-reset", 200.0, "10.0.0.1", "timewindow2", 0.6, 0.2),
            ],
        )

    result = reader.score_history(
        "10.0.0.1", {"range": ["all"], "max_points": ["100"]}
    )

    assert result["evidence_total"] == 5
    assert result["scored_evidence"] == 4
    assert result["coverage"] == pytest.approx(0.8)
    assert result["peak_score"] == 6.0
    assert result["threshold"] == 5.0
    assert result["reset_count"] == 2
    assert [point["reset_reason"] for point in result["timeline"]] == [
        "",
        "",
        "score decreased (possible reset)",
        "time window changed",
    ]

    custom = reader.score_history(
        "10.0.0.1",
        {
            "range": ["custom"],
            "from": ["115"],
            "to": ["135"],
            "max_points": ["100"],
        },
    )

    assert custom["range"] == "custom"
    assert custom["evidence_total"] == 2
    assert [point["ts"] for point in custom["timeline"]] == [120.0, 130.0]


def _group_records_reader(tmp_path: Path) -> RunDataReader:
    """
    Returns a reader over a database with 123 evidence of one host, a mix
    of local detections and reports received from P2P peers. That is
    enough evidence to fill several pages.
    """
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.redis = Mock()
    reader._add_network_to_detections = Mock()
    reader._annotate_whitelisted_evidence = Mock()
    reader._add_reporting_peers_to_evidence = Mock()
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.executescript(
            "CREATE TABLE evidence (evidence_id TEXT PRIMARY KEY, evidence_time REAL, "
            "profile_ip TEXT, timewindow TEXT, threat_level TEXT, evidence_type TEXT, "
            "description TEXT, confidence REAL, data TEXT, accumulated_ratl REAL, "
            "whitelisted INTEGER, source_module TEXT);"
            "CREATE TABLE evidence_flows (evidence_id TEXT, uid TEXT);"
            "CREATE TABLE alert_evidence (alert_id TEXT, evidence_id TEXT);"
        )
        for index in range(123):
            identifier = f"record-{index:03}"
            peer = index % 4 == 0
            description = f"{'alpha' if index % 2 else 'beta'} connection {index:03}"
            if index == 3:
                description += " needle"
            data = {"record_type": "P2P_REPORT", "peer_report": {
                "peer_id": f"reporter-{index % 8}", "peer_ip": "192.0.2.200",
                "provenance": [{"evidence_type": "UNKNOWN_PORT", "module": "conn_analyzer", "description": description}],
            }} if peer else {}
            connection.execute("INSERT INTO evidence VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", (
                identifier, 1700000000 + index, "192.0.2.20", "timewindow1",
                ["info", "low", "medium", "high", "critical"][index % 5],
                "UNKNOWN_PORT", description, (index % 11) / 10, json.dumps(data),
                None if index == 120 else index / 1000, int(index == 121),
                Modules.P2P_TRUST.value if peer else Modules.CONN_ANALYZER.value,
            ))
            for flow in range(index % 4):
                connection.execute("INSERT INTO evidence_flows VALUES (?,?)", (identifier, f"flow-{index}-{flow}"))
            if index % 6 == 0:
                connection.execute("INSERT INTO alert_evidence VALUES (?,?)", (f"alert-{index}", identifier))
    return reader


def _record_types_reader(tmp_path: Path) -> RunDataReader:
    """
    Returns the reader of _group_records_reader with its evidence split
    into three evidence types, and one evidence moved to another host.
    """
    reader = _group_records_reader(tmp_path)
    with sqlite3.connect(reader.sqlite_path) as connection:
        for index in range(123):
            identifier = f"record-{index:03}"
            evidence_type = "UNKNOWN_PORT" if index < 80 else "ANOMALOUS_FLOW" if index < 110 else "LONG_CONNECTION"
            data = json.loads(connection.execute("SELECT data FROM evidence WHERE evidence_id=?", (identifier,)).fetchone()[0])
            if "peer_report" in data:
                data["peer_report"]["provenance"][0]["evidence_type"] = evidence_type
            connection.execute("UPDATE evidence SET evidence_type=?, data=? WHERE evidence_id=?", (evidence_type, json.dumps(data), identifier))
        connection.execute("UPDATE evidence SET profile_ip='198.51.100.50' WHERE evidence_id='record-122'")
    return reader


@pytest.mark.parametrize("network", ["", "current", "connection"])
def test_evidence_page_leaves_out_full_total_only_when_asked_to(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network: str,
) -> None:
    """
    An evidence page asked for with include_full_total=0 is the same page
    without the "full_total" field, with and without a network filter.

    Parameters:
        network: the network filter, empty for no filter.
    """
    _factory = ModuleFactory()
    monkeypatch.setattr("modules.web_interface.server.time.time", lambda: 2_000_000_000.0)
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    query = {"range":["all"], "profile":["192.168.1.22"], "type":["ARP_SCAN"], "limit":["1"]}
    if network:
        query["network"] = [network]
    page_with_full_total = reader.evidence(query)
    assert "full_total" in page_with_full_total
    assert reader.evidence({**query, "include_full_total": ["1"]}) == page_with_full_total
    page_without_full_total = reader.evidence({**query, "include_full_total": ["0"]})
    page_with_full_total.pop("full_total")
    assert page_without_full_total == page_with_full_total
    assert page_without_full_total["total"] == 1
    assert page_without_full_total["items"][0]["id"] == "new"


@pytest.mark.parametrize("origin", ["", "local", "p2p"])
@pytest.mark.parametrize("order", ["asc", "desc"])
def test_evidence_pages_without_full_total_keep_filters_totals_and_cursors(
    tmp_path: Path, origin: str, order: str,
) -> None:
    """
    Leaving out "full_total" changes nothing else: the first and the second
    page of a filtered evidence list have the same rows, totals and cursor.

    Parameters:
        origin: empty for all evidence, "local" for local detections,
            "p2p" for reports received from peers.
        order: the direction of the sort by time.
    """
    _factory = ModuleFactory()
    reader = _group_records_reader(tmp_path)
    query = {"range":["all"], "profile":["192.0.2.20"], "type":["UNKNOWN_PORT"],
        "limit":["7"], "origin":[origin], "order":[order], "hide_excluded":["1"], "threat":["low_or_more"]}
    for _ in range(2):
        page_with_full_total = reader.evidence(query)
        page_with_full_total.pop("full_total")
        page_without_full_total = reader.evidence({**query, "include_full_total":["0"]})
        assert page_without_full_total == page_with_full_total
        assert page_without_full_total["next_cursor"]
        query["cursor"] = [page_without_full_total["next_cursor"]]


@pytest.mark.parametrize("origin, count", [("", 123), ("p2p", 31), ("local", 92)])
def test_evidence_origin_filter_applies_to_every_page(tmp_path: Path, origin: str, count: int) -> None:
    """
    Filtering a host's evidence by where it came from returns only local
    detections or only P2P reports on every page, each evidence once.

    Parameters:
        origin: empty for all evidence, "p2p" or "local".
        count: the number of evidence that match.
    """
    _factory = ModuleFactory()
    reader = _group_records_reader(tmp_path)
    query = {"range": ["all"], "profile": ["192.0.2.20"], "origin": [origin], "limit": ["7"]}
    identifiers = []
    while True:
        result = reader.evidence(query)
        assert result["total"] == count
        for item in result["items"]:
            if origin:
                assert (item["module"] == Modules.P2P_TRUST.value) == (origin == "p2p")
            identifiers.append(item["id"])
        if not result["next_cursor"]:
            break
        query["cursor"] = [result["next_cursor"]]
    assert len(identifiers) == len(set(identifiers)) == count


@pytest.mark.parametrize("search, record_search, expected", [
    ("alpha", "needle", ["record-003"]), ("beta", "needle", []),
    ("", "0.123-no-match", []), ("", "0.122", ["record-122"]),
])
def test_search_inside_an_evidence_group_also_applies_the_page_search(tmp_path: Path, search: str, record_search: str, expected: list[str]) -> None:
    """
    Searching inside an opened evidence group returns only the evidence
    that match both that search and the search of the Evidence page. The
    search covers all the evidence of the group, not only the first page.

    Parameters:
        search: the search of the Evidence page.
        record_search: the search typed inside the group. "0.122" is the
            score of one evidence.
        expected: the IDs of the evidence that match both.
    """
    _factory = ModuleFactory()
    reader = _group_records_reader(tmp_path)
    result = reader.evidence({"range": ["all"], "profile": ["192.0.2.20"],
        "search": [search], "record_search": [record_search], "limit": ["2"]})
    assert [item["id"] for item in result["items"]] == expected
    assert result["total"] == len(expected)


@pytest.mark.parametrize("parent, record, count", [
    ("", "high", 24), ("high_or_more", "high", 24),
    ("low", "high", 0), ("critical", "info", 0),
])
def test_threat_filter_inside_an_evidence_group_also_applies_the_page_filter(tmp_path: Path, parent: str, record: str, count: int) -> None:
    """
    The threat filter inside an opened evidence group returns only the
    evidence that pass it and the threat filter of the Evidence page.

    Parameters:
        parent: the threat filter of the Evidence page.
        record: the threat filter chosen inside the group.
        count: the number of evidence that pass both.
    """
    _factory = ModuleFactory()
    reader = _group_records_reader(tmp_path)
    result = reader.evidence({"range": ["all"], "profile": ["192.0.2.20"],
        "threat": [parent], "record_threat": [record], "limit": ["7"]})
    assert result["total"] == count
    assert all(item["threat_level"] == record for item in result["items"])


def test_evidence_sorting_is_server_side_and_stable(tmp_path) -> None:
    """Test evidence sort parameters order the complete result before paging."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.redis = Mock()
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute(
            "CREATE TABLE evidence (evidence_id TEXT PRIMARY KEY, "
            "evidence_time REAL, profile_ip TEXT, timewindow TEXT, "
            "threat_level TEXT, evidence_type TEXT, description TEXT, "
            "confidence REAL, data TEXT)"
        )
        connection.execute(
            "CREATE TABLE evidence_flows (evidence_id TEXT, uid TEXT)"
        )
        connection.execute(
            "CREATE TABLE alert_evidence (alert_id TEXT, evidence_id TEXT)"
        )
        connection.executemany(
            "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                ("z", 1.0, "192.0.2.20", "tw", "low", "B", "", 1.0, "{}"),
                ("a", 2.0, "192.0.2.10", "tw", "high", "A", "", 1.0, "{}"),
            ],
        )

    result = reader.evidence(
        {"range": ["all"], "sort": ["host"], "order": ["asc"]}
    )

    assert [item["id"] for item in result["items"]] == ["a", "z"]
    assert result["sort"] == "host"
    assert result["order"] == "asc"


@pytest.mark.parametrize("group", ["", "host_type"])
@pytest.mark.parametrize("order", ["asc", "desc"])
def test_evidence_sorted_by_score_lists_whitelisted_evidence_last(
    tmp_path, group: str, order: str
) -> None:
    """
    Sorting evidence by score lists the scored evidence first, in the asked
    direction, and the whitelisted evidence after them on every page.
    hide_excluded removes the whitelisted evidence from rows and groups.

    Parameters:
        group: empty for the single list, "host_type" for the grouped one.
    """
    factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.redis = factory.create_redis_publisher_obj().r
    reader._runtime_whitelist_rules = Mock(return_value=[])
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute(
            "CREATE TABLE evidence (evidence_id TEXT PRIMARY KEY, "
            "evidence_time REAL, profile_ip TEXT, timewindow TEXT, "
            "threat_level TEXT, evidence_type TEXT, description TEXT, "
            "confidence REAL, data TEXT, accumulated_ratl REAL, "
            "whitelisted INTEGER)"
        )
        connection.execute(
            "CREATE TABLE evidence_flows (evidence_id TEXT, uid TEXT)"
        )
        connection.execute(
            "CREATE TABLE alert_evidence (alert_id TEXT, evidence_id TEXT)"
        )
        connection.executemany(
            "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                ("low", 1, "10.0.0.1", "tw", "low", "A", "", 1, "{}", 1, 0),
                ("high", 2, "10.0.0.1", "tw", "low", "B", "", 1, "{}", 5, 0),
                (
                    "excluded-low",
                    3,
                    "10.0.0.1",
                    "tw",
                    "low",
                    "C",
                    "",
                    1,
                    "{}",
                    0,
                    1,
                ),
                (
                    "excluded-high",
                    4,
                    "10.0.0.1",
                    "tw",
                    "low",
                    "D",
                    "",
                    1,
                    "{}",
                    8,
                    1,
                ),
                (
                    "mixed-scored",
                    5,
                    "10.0.0.1",
                    "tw",
                    "low",
                    "E",
                    "",
                    1,
                    "{}",
                    9,
                    0,
                ),
                (
                    "mixed-excluded",
                    6,
                    "10.0.0.1",
                    "tw",
                    "low",
                    "E",
                    "",
                    1,
                    "{}",
                    0,
                    1,
                ),
            ],
        )

    query = {
        "range": ["all"],
        "sort": ["score"],
        "order": [order],
        "limit": ["2"],
    }
    if group:
        query["group"] = [group]
    items = []
    seen_cursors = set()
    while True:
        page = reader.evidence(query)
        assert page["sort"] == "score"
        assert page["order"] == order
        items.extend(page["items"])
        cursor = page["next_cursor"]
        if cursor is None:
            break
        assert cursor not in seen_cursors
        seen_cursors.add(cursor)
        query["cursor"] = [cursor]

    assert len(items) == (5 if group else 6)
    assert len({item["id"] for item in items}) == len(items)
    statuses = [item["whitelisted"] for item in items]
    assert statuses == sorted(statuses)
    numeric_scores = [
        item["alert_score"] for item in items if not item["whitelisted"]
    ]
    assert numeric_scores == sorted(numeric_scores, reverse=order == "desc")

    query.pop("cursor", None)
    query["hide_excluded"] = ["1"]
    visible = []
    while True:
        page = reader.evidence(query)
        visible.extend(page["items"])
        if not page["next_cursor"]:
            break
        query["cursor"] = [page["next_cursor"]]

    assert page["full_total"] == 6
    assert page["total"] == 3
    assert len(visible) == 3
    assert all(not item["whitelisted"] for item in visible)
    if group:
        mixed = next(item for item in visible if item["evidence_type"] == "E")
        assert mixed["evidence_count"] == 1
        assert mixed["alert_score"] == 9


def test_host_flows_hide_only_flows_whose_evidence_is_all_whitelisted(
    tmp_path,
) -> None:
    """
    With hide_excluded, a flow is hidden only when every evidence linked to
    it is whitelisted. Flows without evidence and flows with at least one
    scored evidence are still listed, also across pages.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.history_path = tmp_path / "history.sqlite"
    initialize_history(reader.history_path)
    uids = ["unlinked", "mixed", "scored", "excluded"]
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute(
            "CREATE TABLE flows (uid TEXT, flow TEXT, label TEXT)"
        )
        connection.executemany(
            "INSERT INTO flows VALUES (?, ?, ?)",
            [(uid, "{}", "") for uid in uids],
        )
        connection.execute(
            "CREATE TABLE evidence (evidence_id TEXT PRIMARY KEY, "
            "whitelisted INTEGER)"
        )
        connection.execute(
            "CREATE TABLE evidence_flows (evidence_id TEXT, uid TEXT)"
        )
        connection.execute(
            "CREATE INDEX evidence_flows_uid_idx ON evidence_flows(uid)"
        )
        connection.executemany(
            "INSERT INTO evidence VALUES (?, ?)",
            [("excluded", 1), ("scored", 0)],
        )
        connection.executemany(
            "INSERT INTO evidence_flows VALUES (?, ?)",
            [
                ("excluded", "excluded"),
                ("excluded", "mixed"),
                ("scored", "mixed"),
                ("scored", "scored"),
            ],
        )
    with connect_history(reader.history_path) as connection:
        connection.executemany(
            "INSERT INTO flow_index "
            "(uid, flow_rowid, event_time, src_ip, dst_ip, "
            "bytes, packets) VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                (uid, index, index, "10.0.0.1", "8.8.8.8", 1, 1)
                for index, uid in enumerate(uids, start=1)
            ],
        )

    assert reader.flows_for_host("10.0.0.1", {"range": ["all"]})["total"] == 4
    query = {"range": ["all"], "hide_excluded": ["1"], "limit": ["2"]}
    first_page = reader.flows_for_host("10.0.0.1", query)
    query["cursor"] = [first_page["next_cursor"]]
    second_page = reader.flows_for_host("10.0.0.1", query)

    assert first_page["total"] == second_page["total"] == 3
    assert [item["uid"] for item in first_page["items"] + second_page["items"]] == [
        "scored",
        "mixed",
        "unlinked",
    ]


def test_p2p_evidence_lists_the_peers_named_in_its_description(tmp_path) -> None:
    """
    Evidence from the P2P network gets the IDs of the peers that reported
    it, read from its description. Evidence saved in the old format gets
    no peers and a note, and other evidence is left as it is.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    items = [
        {
            "evidence_type": "MALICIOUS_IP_FROM_P2P_NETWORK",
            "profile_ip": "8.8.8.8",
            "description": "Replied to this lookup, peers: peer-a (192.0.2.1), peer-b (192.0.2.2).",
        },
        {
            "evidence_type": "MALICIOUS_IP_FROM_P2P_NETWORK",
            "profile_ip": "9.9.9.9",
            "description": "Reported by peers: old-peer (192.0.2.3).",
        },
        {"evidence_type": "DNS_WITHOUT_CONNECTION", "profile_ip": "8.8.8.8"},
    ]

    reader._add_reporting_peers_to_evidence(items)

    assert items[0]["reporting_peers"] == ["peer-a", "peer-b"]
    assert items[1]["reporting_peers"] == []
    assert "Historical reports from peers" in items[1]["description"]
    assert "reporting_peers" not in items[2]


@pytest.mark.parametrize(
    "description, evidence_type, expected",
    [
        (
            "attacking another peer: 192.168.1.147 (peer-1). "
            "confidence: 1.0",
            "P2P_REPORT",
            "Received from P2P peer 192.168.1.147 (peer-1): "
            "reputation report about IP 198.51.100.7; confidence 1.0. "
            "No victim or attack details were provided.",
        ),
        (
            "attacking another peer:  (peer-2). confidence: 0.05",
            "P2P_REPORT",
            "Received from P2P peer peer-2 (IP unavailable): "
            "reputation report about IP 198.51.100.7; confidence 0.05. "
            "No victim or attack details were provided.",
        ),
        (
            "Received from P2P peer peer-2: reputation report",
            "P2P_REPORT",
            "Received from P2P peer peer-2: reputation report",
        ),
        (
            "attacking another peer: 192.168.1.147 (peer-1). "
            "confidence: 1.0",
            "MALICIOUS_IP_FROM_P2P_NETWORK",
            "attacking another peer: 192.168.1.147 (peer-1). "
            "confidence: 1.0",
        ),
    ],
)
def test_old_p2p_report_description_is_reworded_to_name_the_sender_and_the_ip(
    description: str, evidence_type: str, expected: str
) -> None:
    """
    Old P2P reports were saved as "attacking another peer: ...", which
    does not say who sent the report or which IP it is about. The web
    rewords them, and leaves new reports and other evidence types as is.

    Parameters:
        description: the description saved with the evidence.
        expected: the description the web API returns.
    """
    _module_factory = ModuleFactory()
    item = {
        "description": description,
        "evidence_type": evidence_type,
        "profile_ip": "198.51.100.7",
    }

    RunDataReader._rewrite_old_p2p_report_description(item)

    assert item["description"] == expected


def test_host_evidence_excludes_mac_alias_profiles(
    tmp_path,
) -> None:
    """Test a host evidence page covers only the selected profile IP."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.redis = Mock()
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute(
            "CREATE TABLE evidence (evidence_id TEXT PRIMARY KEY, "
            "evidence_time REAL, profile_ip TEXT, timewindow TEXT, "
            "threat_level TEXT, evidence_type TEXT, description TEXT, "
            "confidence REAL, data TEXT)"
        )
        connection.execute(
            "CREATE TABLE evidence_flows (evidence_id TEXT, uid TEXT)"
        )
        connection.execute(
            "CREATE TABLE alert_evidence (alert_id TEXT, evidence_id TEXT)"
        )
        connection.executemany(
            "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    "low",
                    3.0,
                    "10.0.0.1",
                    "tw",
                    "low",
                    "DNS",
                    "first",
                    0.2,
                    "{}",
                ),
                (
                    "high",
                    2.0,
                    "2001:db8::1",
                    "tw",
                    "high",
                    "SCAN",
                    "second",
                    0.9,
                    "{}",
                ),
                (
                    "other",
                    4.0,
                    "203.0.113.4",
                    "tw",
                    "high",
                    "OTHER",
                    "excluded",
                    1.0,
                    "{}",
                ),
            ],
        )

    result = reader.evidence_for_host(
        "10.0.0.1",
        {"range": ["all"], "sort": ["confidence"], "order": ["desc"]},
    )

    assert result["total"] == 1
    assert [item["id"] for item in result["items"]] == ["low"]


def test_host_evidence_searches_all_durable_evidence_fields(tmp_path) -> None:
    """Test host evidence search includes raw fields and linked identifiers."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.redis = Mock()
    reader._host_ips = Mock(return_value=["10.0.0.1"])
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute(
            "CREATE TABLE evidence (evidence_id TEXT PRIMARY KEY, "
            "evidence_time REAL, profile_ip TEXT, timewindow TEXT, "
            "threat_level TEXT, evidence_type TEXT, description TEXT, "
            "confidence REAL, data TEXT)"
        )
        connection.execute(
            "CREATE TABLE evidence_flows (evidence_id TEXT, uid TEXT)"
        )
        connection.execute(
            "CREATE TABLE alert_evidence (alert_id TEXT, evidence_id TEXT)"
        )
        connection.execute(
            "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "evidence-id",
                1.0,
                "10.0.0.1",
                "tw",
                "low",
                "DNS",
                "",
                0.2,
                '{"attacker": "raw-field-token"}',
            ),
        )
        connection.execute(
            "INSERT INTO evidence_flows VALUES (?, ?)",
            ("evidence-id", "flow-identifier-token"),
        )
        connection.execute(
            "INSERT INTO alert_evidence VALUES (?, ?)",
            ("alert-identifier-token", "evidence-id"),
        )

    for search in (
        "raw-field-token",
        "flow-identifier-token",
        "alert-identifier-token",
    ):
        result = reader.evidence_for_host(
            "10.0.0.1", {"range": ["all"], "search": [search]}
        )

        assert [item["id"] for item in result["items"]] == ["evidence-id"]


def test_ip_context_prefers_rdns_and_reports_ti_feeds() -> None:
    """Test cached IP context returns rDNS, DNS fallback, and TI feed names."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader._ti_for_ip = Mock(
        return_value={
            "reverse_dns": "rdns.example.test",
            "threatintelligence": {"source": ["feed-a", "feed-b"]},
        }
    )

    context = reader._ip_context_for_ip(
        "192.0.2.1", {"domains": ["domain.example.test"]}
    )

    assert context == {
        "dns_name": "rdns.example.test",
        "dns_name_source": "rDNS",
        "ti_feeds": ["feed-a", "feed-b"],
    }

    reader._ti_for_ip.return_value = {}
    fallback = reader._ip_context_for_ip(
        "192.0.2.1", {"domains": ["domain.example.test"]}
    )

    assert fallback["dns_name"] == "domain.example.test"
    assert fallback["dns_name_source"] == "DNS"
    assert fallback["ti_feeds"] == []


def test_run_metadata_reads_info_file(tmp_path) -> None:
    """Test the overview metadata parser preserves technical run facts."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path
    metadata_dir = tmp_path / "metadata"
    metadata_dir.mkdir()
    (metadata_dir / "info.txt").write_text(
        "Slips version: 1.2.3\nBranch: develop\nCommand: ./slips.py -w\n",
        encoding="utf-8",
    )

    metadata = reader._run_metadata()

    assert metadata == {
        "Slips version": "1.2.3",
        "Branch": "develop",
        "Command": "./slips.py -w",
    }


def test_evidence_aggregation_groups_host_and_type(tmp_path) -> None:
    """Test repeated evidence becomes one bounded host/type aggregate."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.redis = Mock()
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute(
            "CREATE TABLE evidence (evidence_id TEXT PRIMARY KEY, "
            "evidence_time REAL, profile_ip TEXT, timewindow TEXT, "
            "threat_level TEXT, evidence_type TEXT, description TEXT, "
            "confidence REAL, data TEXT)"
        )
        connection.execute(
            "CREATE TABLE evidence_flows (evidence_id TEXT, uid TEXT)"
        )
        connection.execute(
            "CREATE TABLE alert_evidence (alert_id TEXT, evidence_id TEXT)"
        )
        connection.executemany(
            "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                ("one", 1.0, "10.0.0.1", "tw", "low", "SCAN", "", 1.0, "{}"),
                ("two", 2.0, "10.0.0.1", "tw", "high", "SCAN", "", 1.0, "{}"),
                ("three", 3.0, "10.0.0.1", "tw", "low", "DNS", "", 1.0, "{}"),
            ],
        )
        connection.executemany(
            "INSERT INTO evidence_flows VALUES (?, ?)",
            [("one", "flow-1"), ("two", "flow-2")],
        )

    result = reader.evidence(
        {
            "range": ["all"],
            "group": ["host_type"],
            "sort": ["evidence"],
            "order": ["desc"],
        }
    )

    assert result["total"] == 2
    assert result["matching_total"] == 3
    assert result["full_total"] == 3
    assert result["items"][0]["evidence_type"] == "SCAN"
    assert result["items"][0]["evidence_count"] == 2
    assert result["items"][0]["flow_count"] == 2
    assert result["items"][0]["threat_level"] == "high"
    assert "_grouped_evidence" not in result["items"][0]

    by_type = reader.evidence({"range": ["all"], "group": ["type"]})
    by_host = reader.evidence({"range": ["all"], "group": ["host"]})
    assert by_type["total"] == 2
    assert by_type["items"][0]["profile_ip"] == ""
    assert by_host["total"] == 1
    assert by_host["items"][0]["evidence_type"] == ""
    assert by_host["items"][0]["evidence_count"] == 3

    compact_page = reader.evidence(
        {
            "range": ["all"],
            "group": ["host_type"],
            "compact": ["1"],
            "limit": ["1"],
        }
    )
    assert compact_page["total"] == 2
    assert compact_page["items"][0]["flow_count"] is None
    assert compact_page["next_cursor"]
    next_page = reader.evidence(
        {
            "range": ["all"],
            "group": ["host_type"],
            "compact": ["1"],
            "limit": ["1"],
            "cursor": [compact_page["next_cursor"]],
        }
    )
    assert next_page["total"] == 2
    assert len(next_page["items"]) == 1


@pytest.mark.parametrize(
    "range_name,index_kind,expected_scan_alerts",
    [
        ("custom", "none", 1),
        ("custom", "time", 1),
        ("custom", "alert_cover", 1),
        ("all", "alert_cover", 2),
    ],
)
def test_evidence_type_groups_count_alerts_of_evidence_in_the_time_range(
    tmp_path: Path,
    range_name: str,
    index_kind: str,
    expected_scan_alerts: int,
) -> None:
    """
    Evidence grouped by type counts only the alerts linked to the evidence
    inside the chosen time range. The counts are the same for a database
    made by an older slips that does not have the newer indexes.

    Parameters:
        index_kind: which indexes the flows database has. Older databases
            have none or only the time index.
        expected_scan_alerts: the alert count of the SCAN group.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.redis = Mock()
    reader.redis.hget.return_value = ""
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute(
            "CREATE TABLE evidence (evidence_id TEXT PRIMARY KEY, "
            "evidence_time REAL, profile_ip TEXT, timewindow TEXT, "
            "threat_level TEXT, evidence_type TEXT, description TEXT, "
            "confidence REAL, data TEXT, whitelisted INTEGER DEFAULT 0)"
        )
        connection.execute(
            "CREATE TABLE alert_evidence (alert_id TEXT, evidence_id TEXT)"
        )
        connection.execute(
            "CREATE TABLE evidence_flows (evidence_id TEXT, uid TEXT)"
        )
        connection.executemany(
            "INSERT INTO evidence VALUES (?, ?, ?, 'tw', 'low', ?, '', 1, '{}', 0)",
            [
                ("old", 10, "10.0.0.1", "SCAN"),
                ("scan", 140, "10.0.0.2", "SCAN"),
                ("dns", 150, "10.0.0.3", "DNS"),
            ],
        )
        connection.executemany(
            "INSERT INTO alert_evidence VALUES (?, ?)",
            [("a-old", "old"), ("a-scan", "scan"), ("a-dns", "dns")],
        )
        if index_kind == "time":
            connection.execute(
                "CREATE INDEX evidence_time_idx ON evidence(evidence_time)"
            )
        elif index_kind == "alert_cover":
            connection.execute(
                "CREATE INDEX evidence_alert_group_idx ON evidence("
                "evidence_id, evidence_type, profile_ip, evidence_time, "
                "whitelisted)"
            )
            connection.execute(
                "CREATE INDEX alert_evidence_evidence_idx "
                "ON alert_evidence(evidence_id)"
            )
    query = {
        "range": [range_name],
        "from": ["100"],
        "to": ["200"],
        "group": ["type"],
        "compact": ["1"],
        "sort": ["type"],
        "order": ["asc"],
        "limit": ["1"],
    }

    first_page = reader.evidence(query)
    second_page = reader.evidence(
        {**query, "cursor": [first_page["next_cursor"]]}
    )

    assert first_page["total"] == second_page["total"] == 2
    assert first_page["items"][0]["evidence_type"] == "DNS"
    assert first_page["items"][0]["alert_count"] == 1
    assert second_page["items"][0]["evidence_type"] == "SCAN"
    assert second_page["items"][0]["alert_count"] == expected_scan_alerts
    if range_name == "all":
        sorted_by_alerts = reader.evidence(
            {**query, "sort": ["alert"], "order": ["desc"], "limit": ["2"]}
        )
        assert [item["evidence_type"] for item in sorted_by_alerts["items"]] == [
            "SCAN",
            "DNS",
        ]


@pytest.mark.parametrize("group", ["type", "host", "host_type"])
@pytest.mark.parametrize("device", [False, True])
@pytest.mark.parametrize("hide_excluded", [False, True])
def test_compact_evidence_groups_have_the_same_counts_as_full_groups(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    group: str,
    device: bool,
    hide_excluded: bool,
) -> None:
    """
    The compact evidence groups that the browser asks for page by page have
    the same groups, evidence counts and alert counts as the full request.
    Evidence outside the time range and whitelisted evidence that is
    hidden are not counted in either.

    Parameters:
        device: True to group the addresses of one device together.
        hide_excluded: True to leave out whitelisted evidence.
    """
    _module_factory = ModuleFactory()
    now = 2_000_000_000.0
    monkeypatch.setattr("modules.web_interface.server.time.time", lambda: now)
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    reader._map_ips_to_device_keys = Mock(
        return_value={
            "192.168.1.20": "mac:aa:bb:cc:dd:ee:ff",
            "fe80::20": "mac:aa:bb:cc:dd:ee:ff",
        }
    )
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.executescript(
            "DELETE FROM evidence; DELETE FROM alert_evidence;"
            "CREATE INDEX evidence_group_cover_idx ON evidence(profile_ip,"
            "evidence_type,evidence_time,threat_level,source_module,whitelisted,accumulated_ratl);"
            "CREATE INDEX evidence_alert_group_idx ON evidence(evidence_id,"
            "evidence_type,profile_ip,evidence_time,whitelisted);"
            "CREATE INDEX alert_evidence_evidence_idx ON alert_evidence(evidence_id);"
        )
        records = [
            ("old", now - 7200, "192.168.1.20", "SCAN", 0),
            ("scan", now - 30, "192.168.1.20", "SCAN", 0),
            ("alias", now - 20, "fe80::20", "SCAN", 0),
            ("dns", now - 10, "192.168.1.20", "DNS", 0),
            ("excluded", now - 5, "192.168.1.20", "SCAN", 1),
            ("future", now + 10, "192.168.1.20", "SCAN", 0),
        ]
        connection.executemany(
            "INSERT INTO evidence(evidence_id,evidence_time,profile_ip,"
            "evidence_type,whitelisted,threat_level,accumulated_ratl) "
            "VALUES (?,?,?,?,?,'low',0.1)",
            records,
        )
        connection.executemany(
            "INSERT INTO alert_evidence VALUES (?,?)",
            [(f"alert-{identifier}", identifier) for identifier, *_ in records]
            + [("second-alert", "scan")],
        )
    query = {
        "range": ["live"],
        "group": [group],
        "device": ["1" if device else "0"],
        "hide_excluded": ["1" if hide_excluded else "0"],
        "limit": ["1"],
    }
    expected = reader.evidence({**query, "limit": ["100"]})
    items = []
    while True:
        page = reader.evidence({**query, "compact": ["1"]})
        assert page["total"] == expected["total"]
        assert (
            page["matching_total"]
            == expected["matching_total"]
            == (3 if hide_excluded else 4)
        )
        items.extend(page["items"])
        if not page["next_cursor"]:
            break
        query["cursor"] = [page["next_cursor"]]
    assert [
        (item["id"], item["evidence_count"], item["alert_count"])
        for item in items
    ] == [
        (item["id"], item["evidence_count"], item["alert_count"])
        for item in expected["items"]
    ]
    assert sum(item["alert_count"] for item in items) == (
        4 if hide_excluded else 5
    )


def test_alert_aggregation_groups_each_host(tmp_path) -> None:
    """Test repeated alerts become one aggregate per affected host."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.redis = Mock()
    reader.redis.hgetall.return_value = {}
    reader.sqlite_path = tmp_path / "flows.sqlite"
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute(
            "CREATE TABLE alerts (alert_id TEXT PRIMARY KEY, alert_time REAL, "
            "ip_alerted TEXT, timewindow TEXT, tw_start TEXT, tw_end TEXT, "
            "label TEXT)"
        )
        connection.execute(
            "CREATE TABLE evidence (evidence_id TEXT PRIMARY KEY, "
            "evidence_time REAL, profile_ip TEXT, timewindow TEXT, "
            "threat_level TEXT, evidence_type TEXT, description TEXT, "
            "confidence REAL, data TEXT)"
        )
        connection.execute(
            "CREATE TABLE evidence_flows (evidence_id TEXT, uid TEXT)"
        )
        connection.execute(
            "CREATE TABLE alert_evidence (alert_id TEXT, evidence_id TEXT)"
        )
        connection.executemany(
            "INSERT INTO alerts VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                ("a1", 1.0, "10.0.0.1", "tw", "", "", "malicious"),
                ("a2", 2.0, "10.0.0.1", "tw", "", "", "malicious"),
                ("a3", 3.0, "10.0.0.2", "tw", "", "", "malicious"),
            ],
        )
        connection.execute(
            "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "e1",
                1.0,
                "10.0.0.1",
                "tw",
                "high",
                "SCAN",
                "Scan detected",
                1.0,
                "{}",
            ),
        )
        connection.executemany(
            "INSERT INTO alert_evidence VALUES (?, ?)",
            [("a1", "e1"), ("a2", "e1")],
        )

    result = reader.alerts(
        {
            "range": ["all"],
            "group": ["host"],
            "sort": ["alerts"],
            "order": ["desc"],
        }
    )
    compact_result = reader.alerts(
        {
            "range": ["all"],
            "search": ["a1"],
            "details": ["false"],
            "summary": ["1"],
            "modules": ["1"],
        }
    )

    assert result["total"] == 2
    assert result["full_total"] == 3
    assert result["items"][0]["ip_alerted"] == "10.0.0.1"
    assert result["items"][0]["alert_count"] == 2
    assert result["items"][0]["evidence_count"] == 2
    assert result["items"][0]["threat_level"] == "high"
    first_page = reader.alerts(
        {
            "range": ["all"],
            "group": ["host"],
            "sort": ["alerts"],
            "order": ["desc"],
            "limit": ["1"],
        }
    )
    second_page = reader.alerts(
        {
            "range": ["all"],
            "group": ["host"],
            "sort": ["alerts"],
            "order": ["desc"],
            "limit": ["1"],
            "cursor": [first_page["next_cursor"]],
        }
    )
    assert first_page["total"] == second_page["total"] == 2
    assert first_page["items"][0]["ip_alerted"] == "10.0.0.1"
    assert second_page["items"][0]["ip_alerted"] == "10.0.0.2"
    assert second_page["items"][0]["threat_level"] == "info"
    assert second_page["next_cursor"] is None
    assert compact_result["items"][0]["evidence_count"] == 1
    assert compact_result["items"][0]["threat_level"] == "high"
    assert compact_result["items"][0]["evidence_type"] == "SCAN"
    assert compact_result["items"][0]["summary"] == "Scan detected"
    assert compact_result["items"][0]["evidence_types"] == [
        {"type": "SCAN", "count": 1}
    ]
    assert len(compact_result["items"][0]["evidence_modules"]) == 1
    assert compact_result["items"][0]["evidence_modules"][0]["module"]
    assert "evidence" not in compact_result["items"][0]
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute(
            "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("e2", 2.0, "10.0.0.1", "tw", "low", "UNKNOWN_PORT",
             "Unknown port", 1.0, "{}"),
        )
        connection.execute("INSERT INTO alert_evidence VALUES (?, ?)",
                           ("a1", "e2"))
    mixed_result = reader.alerts(
        {"range": ["all"], "search": ["a1"], "details": ["false"],
         "summary": ["1"]}
    )
    assert mixed_result["items"][0]["evidence_types"] == [
        {"type": "SCAN", "count": 1}, {"type": "UNKNOWN_PORT", "count": 1}
    ]
    by_type = reader.alerts(
        {"range": ["all"], "search": ["unknown port"], "details": ["false"],
         "summary": ["1"]}
    )
    assert [item["alert_id"] for item in by_type["items"]] == ["a1"]
    exact_detail = reader.alerts(
        {"range": ["all"], "review": ["all"], "alert_id": ["a1"],
         "limit": ["1"]}
    )
    assert exact_detail["total"] == 1
    assert [item["id"] for item in exact_detail["items"][0]["evidence"]] == [
        "e2", "e1"
    ]
    assert reader.alerts(
        {"range": ["all"], "review": ["all"], "alert_id": ["a"]}
    )["total"] == 0
    detail_id = "f0ddef53-5ed7-4337-ad92-920ddaf26af7"
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute(
            "INSERT INTO alerts VALUES (?, ?, ?, ?, ?, ?, ?)",
            (detail_id, 4.0, "10.0.0.1", "tw", "", "", "malicious"),
        )
        connection.execute(
            "INSERT INTO alert_evidence VALUES (?, ?)", (detail_id, "e1")
        )
    old_browser_detail = reader.alerts(
        {"range": ["all"], "review": ["all"], "limit": ["1"],
         "search": [detail_id]}
    )
    assert old_browser_detail["total"] == 1
    assert old_browser_detail["items"][0]["alert_id"] == detail_id
    assert [item["id"] for item in old_browser_detail["items"][0][
        "evidence"
    ]] == ["e1"]


@pytest.mark.parametrize(
    "threat, expected",
    [
        ("high", {"high"}),
        ("high_or_more", {"high", "critical"}),
        ("info_or_more", {"info", "low", "medium", "high", "critical"}),
    ],
)
@pytest.mark.parametrize("grouped", [False, True])
def test_alert_threat_filter_returns_exact_level_or_level_and_above(
    tmp_path: Path, threat: str, expected: set[str], grouped: bool
) -> None:
    """
    The alert threat filter returns one level, or that level and all the
    levels above it when it ends with "_or_more".

    Parameters:
        threat: the value of the threat filter.
        expected: the threat levels that must be returned.
        grouped: True to ask for the alerts grouped by host.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.score_mode = "ratl"
    reader._ip_context_for_ip = Mock(return_value={})
    reader._add_network_to_detections = Mock()
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.executescript(
            "CREATE TABLE alerts(alert_id TEXT PRIMARY KEY, alert_time REAL, "
            "ip_alerted TEXT, label TEXT, accumulated_ratl REAL);"
            "CREATE TABLE evidence(evidence_id TEXT, threat_level TEXT);"
            "CREATE TABLE alert_evidence(alert_id TEXT, evidence_id TEXT);"
        )
        for rank, level in enumerate(("info", "low", "medium", "high", "critical")):
            connection.execute(
                "INSERT INTO alerts VALUES (?, ?, ?, ?, ?)",
                (level, rank + 1, f"10.0.0.{rank + 1}", "malicious", rank),
            )
            connection.execute(
                "INSERT INTO evidence VALUES (?, ?)", (level, level)
            )
            connection.execute(
                "INSERT INTO alert_evidence VALUES (?, ?)", (level, level)
            )

    query = {"range": ["all"], "threat": [threat], "details": ["false"]}
    if grouped:
        query["group"] = ["host"]
    page = reader.alerts(query)

    assert {item["threat_level"] for item in page["items"]} == expected
    assert page["total"] == len(expected)


@pytest.mark.parametrize(
    "threat, expected",
    [
        ("critical_or_more", {"10.0.0.5"}),
        ("high", {"10.0.0.4"}),
        ("high_or_more", {"10.0.0.4", "10.0.0.5"}),
        ("medium_or_more", {"10.0.0.3", "10.0.0.4", "10.0.0.5"}),
        ("low_or_more", {"10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"}),
        ("info_or_more", {"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"}),
    ],
)
def test_hosts_filter_by_maximum_threat_level(
    tmp_path: Path, threat: str, expected: set[str]
) -> None:
    """Test Host Inventory applies the threat filter before pagination."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.history_path = tmp_path / "history.sqlite"
    reader.redis = Mock()
    reader.redis.hgetall.return_value = {}
    reader._host_load = Mock(
        return_value={"flows": 0, "bytes": 0, "packets": 0, "last_seen": 0}
    )
    reader._profile_evidence_count = Mock(return_value=0)
    reader._profile_alert_count = Mock(return_value=0)
    initialize_history(reader.history_path)
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute("CREATE TABLE evidence (profile_ip TEXT)")
        connection.execute("CREATE TABLE alerts (ip_alerted TEXT)")
    with connect_history(reader.history_path) as connection:
        connection.executemany(
            "INSERT INTO host_snapshots VALUES (?, ?, ?)",
            [
                (f"10.0.0.{rank + 1}", rank + 1,
                 json.dumps({"ip": f"10.0.0.{rank + 1}", "scope": "local",
                             "max_threat_level": level}))
                for rank, level in enumerate(("info", "low", "medium", "high", "critical"))
            ],
        )

    result = reader.hosts({"range": ["all"], "threat": [threat]})

    assert result["total"] == len(expected)
    assert result["full_total"] == 5
    assert {item["ip"] for item in result["items"]} == expected
    if threat == "high_or_more":
        reader._current_profile_threats = Mock(
            return_value={"10.0.0.1": "critical", "10.0.0.4": "low"}
        )
        live_result = reader.hosts({"range": ["all"], "threat": [threat]})
        assert {item["ip"] for item in live_result["items"]} == {
            "10.0.0.1", "10.0.0.5"
        }


@pytest.mark.parametrize("has_host_without_ip", [False, True])
def test_hosts_page_shows_names_counts_and_traffic_of_each_host(
    tmp_path: Path, has_host_without_ip: bool
) -> None:
    """
    Each row of the hosts page has the hostname from Redis, the host's
    evidence and alert counts and its inbound and outbound bytes. Private
    IPs don't get the reverse DNS name of the cache database, and old saved
    hosts without an IP are not listed or counted.
    """
    factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.history_path = tmp_path / "history.sqlite"
    reader.redis = factory.logger
    reader.cache = Mock()
    reader.score_mode = "ratl"
    reader.alert_threshold = 5.0
    reader._attach_current_host_scores = Mock()
    initialize_history(reader.history_path)
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute("CREATE TABLE evidence (profile_ip TEXT)")
        connection.execute("CREATE TABLE alerts (ip_alerted TEXT)")
        connection.execute("INSERT INTO evidence VALUES ('10.0.0.1')")
        connection.execute("INSERT INTO alerts VALUES ('10.0.0.2')")
    with connect_history(reader.history_path) as connection:
        if has_host_without_ip:
            connection.execute(
                "INSERT INTO host_snapshots VALUES ('', 10.0, '{\"ip\":\"\"}')"
            )
        connection.executemany(
            "INSERT INTO host_snapshots VALUES (?, ?, ?)",
            [
                ("10.0.0.1", 1.0, json.dumps({"ip": "10.0.0.1"})),
                ("10.0.0.2", 2.0, json.dumps({"ip": "10.0.0.2"})),
            ],
        )
        connection.execute(
            "INSERT INTO flow_index "
            "(uid, flow_rowid, event_time, src_ip, dst_ip, bytes, packets) "
            "VALUES ('one', 1, 3, '10.0.0.1', '10.0.0.2', 100, 2)"
        )
    reader.redis.pipeline.return_value.execute.return_value = [
        {},
        None,
        {"host_name": "computer"},
        None,
    ]
    reader.cache.pipeline.return_value.execute.return_value = [
        "printer.local",
        None,
        None,
        None,
    ]

    page = reader.hosts({"range": ["all"]})

    by_ip = {item["ip"]: item for item in page["items"]}
    assert set(by_ip) == {"10.0.0.1", "10.0.0.2"}
    assert page["total"] == page["full_total"] == 2
    assert by_ip["10.0.0.1"]["hostname"] == "computer"
    assert by_ip["10.0.0.2"]["dns_name"] == ""
    assert by_ip["10.0.0.1"]["evidence_count"] == 1
    assert by_ip["10.0.0.2"]["alert_count"] == 1
    assert by_ip["10.0.0.1"]["load"]["outbound_bytes"] == 100
    assert by_ip["10.0.0.2"]["load"]["inbound_bytes"] == 100


def test_hosts_show_and_sort_real_past_peak_score(tmp_path) -> None:
    """Return full-run persisted score peaks and sort the complete inventory."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.history_path = tmp_path / "history.sqlite"
    reader.score_mode = "ratl"
    reader.alert_threshold = 5.0
    reader.redis = Mock()
    reader.redis.hgetall.return_value = {}
    reader._host_load = Mock(
        return_value={"flows": 0, "bytes": 0, "packets": 0, "last_seen": 0}
    )
    reader._profile_evidence_count = Mock(return_value=0)
    reader._profile_alert_count = Mock(return_value=0)
    initialize_history(reader.history_path)
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute(
            "CREATE TABLE evidence (profile_ip TEXT, "
            "accumulated_threat_level REAL, accumulated_ratl REAL)"
        )
        connection.execute("CREATE TABLE alerts (ip_alerted TEXT)")
        connection.executemany(
            "INSERT INTO evidence VALUES (?, ?, ?)",
            [
                ("10.0.0.1", 3.0, 1.0),
                ("10.0.0.1", 18.0, 6.0),
                ("10.0.0.2", 9.0, 3.0),
            ],
        )
        connection.execute("INSERT INTO alerts VALUES (?)", ("10.0.0.1",))
    with connect_history(reader.history_path) as connection:
        connection.executemany(
            "INSERT INTO host_snapshots VALUES (?, ?, ?)",
            [
                (
                    "10.0.0.1",
                    1.0,
                    json.dumps({"ip": "10.0.0.1", "scope": "local"}),
                ),
                (
                    "10.0.0.2",
                    2.0,
                    json.dumps({"ip": "10.0.0.2", "scope": "local"}),
                ),
            ],
        )

    result = reader.hosts(
        {"range": ["all"], "sort": ["peak_score"], "order": ["desc"]}
    )

    assert [item["ip"] for item in result["items"]] == [
        "10.0.0.1",
        "10.0.0.2",
    ]
    assert [item["peak_alert_score"] for item in result["items"]] == [
        6.0,
        3.0,
    ]
    assert result["sort"] == "peak_score"
    assert result["order"] == "desc"
    alerted = reader.hosts({"range": ["all"], "alerts_only": ["1"]})
    assert [item["ip"] for item in alerted["items"]] == ["10.0.0.1"]


def test_hosts_live_range_uses_indexed_flow_clock(tmp_path) -> None:
    """Test capture-relative traffic is not compared with wall-clock snapshots."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.history_path = tmp_path / "history.sqlite"
    reader.redis = Mock()
    reader.redis.hgetall.return_value = {}
    reader._host_load = Mock(
        return_value={
            "flows": 1,
            "bytes": 100,
            "packets": 2,
            "last_seen": 4000,
        }
    )
    reader._profile_evidence_count = Mock(return_value=0)
    reader._profile_alert_count = Mock(return_value=0)
    initialize_history(reader.history_path)
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute("CREATE TABLE evidence (profile_ip TEXT)")
        connection.execute("CREATE TABLE alerts (ip_alerted TEXT)")
    with connect_history(reader.history_path) as connection:
        connection.executemany(
            "INSERT INTO host_snapshots VALUES (?, ?, ?)",
            [
                (
                    "10.0.0.1",
                    2_000_000_000.0,
                    json.dumps({"ip": "10.0.0.1", "scope": "local"}),
                ),
                (
                    "10.0.0.2",
                    2_000_000_001.0,
                    json.dumps({"ip": "10.0.0.2", "scope": "local"}),
                ),
            ],
        )
        connection.executemany(
            "INSERT INTO flow_index "
            "(uid, flow_rowid, event_time, src_ip, dst_ip, proto, "
            "app_proto, bytes, packets, label) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    "recent",
                    1,
                    4000.0,
                    "10.0.0.1",
                    "8.8.8.8",
                    "udp",
                    "dns",
                    100,
                    2,
                    "benign",
                ),
                (
                    "old",
                    2,
                    100.0,
                    "10.0.0.2",
                    "1.1.1.1",
                    "tcp",
                    "ssl",
                    200,
                    3,
                    "benign",
                ),
            ],
        )

    result = reader.hosts({"range": ["live"]})
    full_run = reader.hosts({"range": ["all"]})

    assert result["total"] == 1
    assert result["full_total"] == 2
    assert result["items"][0]["ip"] == "10.0.0.1"
    assert full_run["total"] == 2


@pytest.mark.parametrize(
    "status,parent,running",
    [
        (psutil.STATUS_SLEEPING, 100, True),
        (psutil.STATUS_ZOMBIE, 100, False),
        (psutil.STATUS_SLEEPING, 101, False),
        (None, 100, False),
    ],
)
def test_p2p_only_exposes_listener_for_live_worker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    status: str | None, parent: int, running: bool,
) -> None:
    """Check the listener fallback for the currently owned worker.

    Parameters:
        tmp_path: Directory for a saved Pigeon log.
        monkeypatch: Fixture for replacing process inspection.
        status: Process status, or None when the worker exited.
        parent: PID of the current Slips daemon or unrelated parent.
        running: Whether the PID identifies a live P2P worker for this run.
    """
    _module_factory = ModuleFactory()
    monkeypatch.chdir(tmp_path)
    output_dir = tmp_path / "output" / "run"
    log_dir = output_dir / "p2p_trust"
    log_dir.mkdir(parents=True)
    log_dir.joinpath("p2p.log").write_text(
        "[*] Your Multiaddress Is:  "
        "/ip4/10.0.0.1/tcp/32768/p2p/QmLocalPeer\n",
        encoding="utf-8",
    )
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = output_dir
    reader.redis = Mock()
    reader.redis.get.return_value = None
    reader.redis.hget.side_effect = lambda key, field: {
        ("PIDs", "p2p_trust"): "123", ("PIDs", "main"): "100"
    }.get((key, field))
    worker = Mock()
    worker.status.return_value = status
    worker.ppid.return_value = parent
    process = Mock(return_value=worker)
    if status is None:
        process.side_effect = psutil.NoSuchProcess(123)
    monkeypatch.setattr("modules.web_interface.server.psutil.Process", process)
    reader.redis.hgetall.side_effect = lambda key: (
        {"analysis_start": "2026-08-25T23:07:20"} if key == "analysis" else {}
    )
    reader.redis.zrange.return_value = []
    reader.redis.lrange.return_value = []

    result = reader.p2p()

    assert result["enabled"] is True
    assert result["worker_running"] is running
    assert result["local_peer_id"] == ("QmLocalPeer" if running else "")
    assert bool(result["listener"]) is running
    assert result["counts"]["connected"] == 0
    assert result["peers"] == []


def test_p2p_activity_returns_the_content_of_each_saved_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    The P2P activity list returns the content of each saved message, so the
    user can open a report and see its score and confidence.
    """
    _module_factory = ModuleFactory()
    monkeypatch.chdir(tmp_path)
    output_dir = tmp_path / "output" / "run"
    output_dir.mkdir(parents=True)
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = output_dir
    reader.redis = Mock()
    reader.redis.get.return_value = None
    reader.redis.hget.return_value = None
    reader.redis.hgetall.return_value = {}
    reader.redis.zrange.return_value = []
    record = {
        "direction": "received",
        "message_type": "report",
        "peer": "QmRemotePeer",
        "target": "8.8.8.8",
        "report_time": 100.0,
        "timestamp": 101.0,
        "message": {
            "key": "8.8.8.8",
            "evaluation": {"score": 0.7, "confidence": 0.8},
        },
    }
    reader.redis.lrange.return_value = [json.dumps(record)]

    result = reader.p2p()

    assert (
        result["report_activity"][0]["message"]["evaluation"]
        == record["message"]["evaluation"]
    )
    assert result["activity"][0]["message"]["evaluation"] == {
        "score": 0.7,
        "confidence": 0.8,
    }


def test_p2p_uses_redis_identity_and_live_peer_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Prefer Redis identity and expose live peer updates without log data."""
    _module_factory = ModuleFactory()
    monkeypatch.chdir(tmp_path)
    output_dir = tmp_path / "output" / "run"
    output_dir.mkdir(parents=True)
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = output_dir
    reader.redis = Mock()
    reader.redis.get.side_effect = lambda key: {
        "multiAddress": ("/ip4/10.0.0.1/tcp/6668/p2p/QmRedisLocalPeer"),
        "p2p:active_connection:connection-a": json.dumps(
            {
                "peer_id": "QmRemotePeer",
                "protocol": "tcp",
                "local_ip": "10.0.0.1",
                "local_port": "6668",
                "remote_ip": "192.0.2.10",
                "remote_port": "51000",
                "authenticated": True,
                "connected": True,
            }
        ),
    }.get(key)
    reader.redis.smembers.return_value = {"connection-a"}
    reader.redis.hget.side_effect = lambda key, field: {
        ("PIDs", "p2p_trust"): "123", ("PIDs", "main"): "100"
    }.get((key, field))
    worker = Mock()
    worker.status.return_value = psutil.STATUS_SLEEPING
    worker.ppid.return_value = 100
    monkeypatch.setattr("modules.web_interface.server.psutil.Process", Mock(return_value=worker))
    reader.redis.hgetall.side_effect = lambda key: {
        "analysis": {"analysis_start": "2026-08-25T23:07:20"},
        "peer_info": {
            "QmRemotePeer": json.dumps(
                {
                    "ip": "192.0.2.10",
                    "reliability": 0.75,
                    "timestamp": 1649445643,
                }
            )
        },
    }.get(key, {})
    reader.redis.zrange.return_value = []
    reader.redis.lrange.return_value = []

    result = reader.p2p()

    assert result["listener"] == (
        "/ip4/10.0.0.1/tcp/6668/p2p/QmRedisLocalPeer"
    )
    assert result["local_peer_id"] == "QmRedisLocalPeer"
    assert result["counts"]["connected"] == 1
    assert result["peers"] == [
        {
            "peer_id": "QmRemotePeer",
            "ip": "192.0.2.10",
            "connected": True,
            "trust": (0.75 * 0.7) / 2,
            "trust_details": {
                "trust": (0.75 * 0.7) / 2,
                "base_trust": (0.75 * 0.7) / 2,
                "agreement": 0.0,
                "communication": (0.75 * 0.7) / 2,
                "local_behavior": 0.0,
                "local_assessed": False,
                "local_maliciousness": None,
                "local_confidence": 0.0,
                "communication_limit": 0.35,
            },
            "report_accuracy": [],
            "agreed_reports": 0,
            "confirmed_reports": 0,
            "false_reports": 0,
            "reliability": 0.75,
            "first_seen": 1649445643.0,
            "last_seen": 1649445643.0,
            "reports_received": 0,
            "connections": [
                {
                    "peer_id": "QmRemotePeer",
                    "protocol": "tcp",
                    "local_ip": "10.0.0.1",
                    "local_port": "6668",
                    "remote_ip": "192.0.2.10",
                    "remote_port": "51000",
                    "authenticated": True,
                    "connected": True,
                }
            ],
        }
    ]


@pytest.mark.parametrize(
    "cached_trust,expected_trust", [(None, 0.305), ("0.61", 0.305)]
)
@pytest.mark.parametrize("with_validation", [False, True])
def test_p2p_peer_shows_its_real_ip_and_trust_computed_from_the_trust_db(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    cached_trust: str | None,
    expected_trust: float,
    with_validation: bool,
) -> None:
    """
    A peer whose newest saved address is 127.0.0.1 is shown with its last
    real address. Its trust is computed from the reliability and the local
    opinion saved in the trust database, not taken from the value cached
    in Redis.

    Parameters:
        cached_trust: the trust value cached in Redis for the peer, if any.
        expected_trust: the trust shown when there is no report validation
            database.
        with_validation: True when the report validation database exists,
            then the local opinion is read with a 24 hour half-life.
    """
    _module_factory = ModuleFactory()
    monkeypatch.chdir(tmp_path)
    output_dir = tmp_path / "output" / "run"
    output_dir.mkdir(parents=True)
    trust_path = tmp_path / "permanent" / "p2p_trust_runtime" / "trustdb.db"
    trust_path.parent.mkdir(parents=True)
    with sqlite3.connect(trust_path) as connection:
        connection.executescript(
            "CREATE TABLE go_reliability (peerid TEXT, reliability REAL, update_time REAL);"
            "CREATE TABLE peer_ips (peerid TEXT, ipaddress TEXT, update_time REAL);"
            "CREATE TABLE peer_addresses (peerid TEXT, ipaddress TEXT, update_time REAL);"
            "CREATE TABLE slips_reputation (ipaddress TEXT, score REAL, confidence REAL, source TEXT);"
            "CREATE TABLE reports (reporter_peerid TEXT, reported_key TEXT, "
            "score REAL, confidence REAL, update_time REAL);"
            "INSERT INTO go_reliability VALUES ('QmLostPeer', 0.8, 300);"
            "INSERT INTO peer_ips VALUES ('QmLostPeer', '127.0.0.1', 300);"
            "INSERT INTO peer_addresses VALUES ('QmLostPeer', '192.168.1.249', 200);"
            "INSERT INTO slips_reputation VALUES ('192.168.1.249', 0, 0.05, 'local');"
        )
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = output_dir
    reader.redis = Mock()
    reader.redis.get.return_value = None
    reader.redis.hget.return_value = None
    reader.redis.hgetall.side_effect = lambda key: {
        "analysis": {"analysis_start": "0", "interface": "en0"},
        "peer_info": {
            "QmLostPeer": json.dumps(
                {"ip": "127.0.0.1", "timestamp": 300, "reliability": 0.8}
            )
        },
        "peer_trust": (
            {"192.168.1.249": cached_trust} if cached_trust else {}
        ),
    }.get(key, {})
    reader.redis.zrange.return_value = []
    reader.redis.lrange.return_value = []
    validator = Mock()
    validator.get_local_opinion_of_target.return_value = (0.8, 0.5, [])
    validator.get_detector_adjustments_of_peer.return_value = []
    validator.get_agreement_trust_adjustment_of_peer.return_value = {"adjustment": 0.025, "targets": 1}
    if with_validation:
        trust_path.with_name("report_validation.sqlite").touch()
        reader.redis.hget.side_effect = lambda key, field: (
            json.dumps({"connected": True, "local_network": "192.168.1.0/24",
                        "gateway_mac": "aa:bb:cc:dd:ee:ff"})
            if key == "network_states" else None
        )
    with patch("modules.web_interface.server.ReportValidator", return_value=validator):
        peer = reader.p2p()["peers"][0]
    if with_validation:
        assert validator.get_local_opinion_of_target.call_args.kwargs == {
            "max_age": None, "decay_half_life": 86400,
        }
        expected_trust = 0.155

    assert peer["ip"] == "192.168.1.249"
    assert peer["trust"] == pytest.approx(expected_trust)
    assert peer["trust_details"]["trust"] == pytest.approx(expected_trust)
    assert peer["trust_details"]["communication"] == pytest.approx(0.28)
    assert peer["trust_details"]["local_behavior"] == pytest.approx(-0.15 if with_validation else 0.025)
    assert peer["trust_details"]["local_assessed"] is True
    assert peer["trust_details"]["local_maliciousness"] == (0.8 if with_validation else 0)
    assert peer["trust_details"]["local_confidence"] == (0.5 if with_validation else 0.05)
    assert peer["agreed_reports"] == (1 if with_validation else 0)
    assert peer["trust_details"]["agreement"] == (0.025 if with_validation else 0)


@pytest.mark.parametrize("interfaces", ["en0", "en0,en1"])
@pytest.mark.parametrize("connected", [True, False])
def test_header_network_lists_each_monitored_interface_with_its_name_and_addresses(interfaces: str, connected: bool) -> None:
    """
    The network shown in the page header has one entry for each monitored
    interface, with the addresses the interface has right now. The saved
    network name is shown only while connected, and nothing is written to
    Redis.

    Parameters:
        interfaces: the monitored interfaces, separated by commas.
        connected: False when the interface has no network connection.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.redis = Mock()
    reader.redis.hgetall.return_value = {
        "input_type": "interface",
        "interface": interfaces,
    }
    reader.redis.hget.return_value = json.dumps(
        {"interface": "en0", "connected": connected, "host_ip": "192.0.2.4"}
    )
    reader._add_names_to_network_states = Mock(side_effect=lambda states: [
        {**state, "name": "Office", "network_id": "router-1"} for state in states
    ])
    reader._get_network_filter_of_each_interface = Mock(return_value=())


    current_addresses = {
        "en0": [SimpleNamespace(family=socket.AF_INET,address="192.0.2.4"),
            SimpleNamespace(family=socket.AF_INET6,address="fe80::4%en0"),
            SimpleNamespace(family=socket.AF_INET6,address="fd00::4"),
            SimpleNamespace(family=socket.AF_INET6,address="2001:db8::4"),
            SimpleNamespace(family=socket.AF_INET6,address="2001:db8::5")],
        "en1": [SimpleNamespace(family=socket.AF_INET,address="198.51.100.4")],
    }
    with (
        patch("modules.web_interface.server.psutil.net_if_addrs", return_value=current_addresses),
        patch("modules.web_interface.server.collect_network_state", side_effect=lambda interface, count: {
            "interface": interface, "connected": connected, "host_ip": "192.0.2.4" if interface == "en0" else "198.51.100.4",
        }),
    ):
        result = reader._get_header_networks(refresh=True)
        assert result["interface"] == interfaces
        assert result["connected"] is connected
        assert [item["interface"] for item in result["networks"]] == interfaces.split(",")
        assert result["host_addresses"]["ipv4"] == ["192.0.2.4"] + (["198.51.100.4"] if "," in interfaces else [])
        assert all(item["name"] == ("Office" if connected else "") for item in result["networks"])
        assert result["networks"][0]["host_addresses"]["ipv4"] == ["192.0.2.4"]
        current_addresses["en0"][4].address = "2001:db8::6"
        assert reader._get_header_networks(refresh=True)["host_addresses"]["ipv6"][-1] == "2001:db8::6"
    reader.redis.hset.assert_not_called()


@pytest.mark.parametrize("connected", [True, False])
def test_header_network_follows_the_network_the_computer_is_on_now(connected: bool) -> None:
    """
    When the network saved in Redis is the Wi-Fi the computer already left,
    the header shows the network it is on now, or no name when it is not
    connected to any.

    Parameters:
        connected: True when the computer joined another network.
    """
    _factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.redis = Mock()
    reader.redis.hgetall.return_value = {"input_type":"interface","interface":"en0"}
    reader.redis.hget.return_value = json.dumps({"interface":"en0","connected":True,
        "host_ip":"192.168.1.247","gateway_mac":"aa:bb:cc:dd:ee:01","changed_at":100,
        "addresses":[{"ip":"192.168.1.247"}]})
    current = {"interface":"en0","connected":connected,"host_ip":"10.0.0.20" if connected else "",
        "gateway_mac":"aa:bb:cc:dd:ee:02" if connected else ""}
    reader._interface_addresses = Mock(return_value={"ipv4":["10.0.0.20"] if connected else [],"ipv6":[]})
    reader._add_names_to_network_states = Mock(side_effect=lambda states: [
        {**state,"name":"Office" if state.get("gateway_mac")==current["gateway_mac"] else "Home"}
        for state in states])
    with patch("modules.web_interface.server.collect_network_state", return_value=current):
        result = reader._get_header_networks(refresh=True)
        assert reader._get_header_networks(refresh=True) == result
    assert result["connected"] is connected
    assert result.get("name", "") == ("Office" if connected else "")
    reader.redis.hset.assert_not_called()


def test_header_network_name_follows_the_router_and_its_saved_name(tmp_path: Path) -> None:
    """
    The network name in the header changes as soon as the computer moves
    to another router or the user renames the network, even when the
    computer keeps the same IP.
    """
    _factory = ModuleFactory()

    reader = RunDataReader.__new__(RunDataReader)
    reader.redis = Mock()
    reader.output_dir = tmp_path / "run"
    reader.host_profiles_path = tmp_path / "hosts.sqlite"
    reader.redis.hgetall.return_value = {"input_type":"interface","interface":"en0"}
    state = {"interface":"en0","connected":True,"host_ip":"192.168.1.100",
        "addresses":[{"ip":"192.168.1.100"}],"gateway_mac":"aa:bb:cc:dd:ee:01"}
    reader.redis.hget.side_effect = lambda key,field: json.dumps(state) if key=="network_states" else "123"
    reader._interface_addresses = Mock(return_value={"ipv4":["192.168.1.100"],"ipv6":[]})
    for suffix, name in [("01","Home"),("02","Guest")]:
        ModuleFactory().create_host_profile_store_obj(reader.host_profiles_path).set_network_name(f"gateway:aa:bb:cc:dd:ee:{suffix}",name)
    with patch("modules.web_interface.server.collect_network_state"):
        assert reader._get_header_networks(refresh=True)["name"] == "Home"
        state["gateway_mac"] = "aa:bb:cc:dd:ee:02"
        assert reader._get_header_networks(refresh=True)["name"] == "Guest"
        ModuleFactory().create_host_profile_store_obj(reader.host_profiles_path).set_network_name("gateway:aa:bb:cc:dd:ee:02","Guest renamed")
        assert reader._get_header_networks(refresh=True)["name"] == "Guest renamed"


def test_p2p_catchup_activity_lists_only_this_network_and_this_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    The catch-up activity lists at most 100 catch-up requests and pages of
    this run on the current network. Messages of another network, from
    before this run, and normal reports are left out.
    """
    _factory = ModuleFactory()
    monkeypatch.chdir(tmp_path)
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path / "run"
    reader.output_dir.mkdir()
    reader.redis = Mock()
    reader.redis.get.return_value = None
    reader.redis.hget.return_value = None
    now = time.time()
    reader.redis.hgetall.side_effect = lambda key: {"analysis_start": str(now - 60)} if key == "analysis" else {}
    reader.redis.zrange.return_value = []
    reader._get_current_catchup_network_id = Mock(return_value="gateway:current")
    base = {"timestamp": now, "network": "gateway:current", "message_type": "catchup_request", "direction": "sent", "peer": "remote"}
    excluded = [
        {**base, "network": "gateway:other"},
        {**base, "timestamp": now - 120},
        {**base, "message_type": "report"},
    ]
    reader.redis.lrange.return_value = [json.dumps(item) for item in [*excluded, base, *[{**base, "message_type": "catchup_page", "direction": "received", "records": 1} for _ in range(110)]]]
    result = reader.p2p()["catch_up"]
    assert result["network"] == "gateway:current"
    assert result["connected_peers"] == 0
    assert len(result["activity"]) == 100
    assert result["activity"][0]["message_type"] == "catchup_request"
    assert result["activity"][1]["message_type"] == "catchup_page"
    assert all(item["network"] == "gateway:current" and item["timestamp"] >= now - 60 for item in result["activity"])


@pytest.mark.parametrize(
    "connected, seconds_since_last_activity",
    [
        # a peer that sent a message half a minute ago is still online
        (True, 30),
        # a peer that we just failed to connect to is not online
        (False, 1),
    ],
)
def test_p2p_peer_is_online_only_when_connected_and_recently_active(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    connected: bool,
    seconds_since_last_activity: int,
) -> None:
    """
    A peer is shown as online when its saved state says it is connected
    and it was active a short time ago. A peer that we failed to connect
    to is offline, even when that attempt was one second ago.
    """
    _module_factory = ModuleFactory()
    monkeypatch.chdir(tmp_path)
    output_dir = tmp_path / "output" / "run"
    output_dir.mkdir(parents=True)
    now = time.time()
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = output_dir
    reader.redis = Mock()
    reader.redis.get.return_value = None
    reader.redis.hget.return_value = None
    reader.redis.hgetall.side_effect = lambda key: {
        "analysis": {"analysis_start": str(now - 60)},
        "peer_info": {
            "QmPeer": json.dumps(
                {
                    "ip": "192.0.2.40",
                    "connected": connected,
                    "last_activity": now - seconds_since_last_activity,
                }
            )
        },
    }.get(key, {})
    reader.redis.zrange.return_value = []
    reader.redis.lrange.return_value = []

    result = reader.p2p()

    assert result["counts"]["connected"] == int(connected)
    assert result["peers"][0]["peer_id"] == "QmPeer"
    assert result["peers"][0]["connected"] is connected


@pytest.mark.parametrize(
    "connected_peers,peer_state,expected",
    [
        (["QmPeer"], {"connected": True}, {"QmPeer"}),
        (["QmPeer"], {"connected": False}, set()),
        (["QmPeer"], {}, set()),
        ("invalid", {"connected": True}, set()),
    ],
)
def test_old_pigeon_peer_is_connected_only_when_both_redis_records_say_so(
    connected_peers: object,
    peer_state: dict,
    expected: set[str],
) -> None:
    """
    The old pigeon binary saves a list of connected peers and a state for
    each peer. A peer counts as connected only when it is in the list and
    its state says connected, and a broken list connects nobody.

    Parameters:
        connected_peers: the "connected_peers" value read from Redis.
        peer_state: the state saved for the peer in "peer_info".
        expected: the peer IDs that count as connected.
    """
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.redis = Mock()
    reader.redis.get.return_value = connected_peers

    result = reader._get_connected_peers_of_old_pigeon({"QmPeer": peer_state})

    assert result == expected


def test_p2p_shows_peer_of_old_pigeon_as_connected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    The old pigeon binary shipped for macOS does not send connection
    updates. Its connected peers are still shown as online, with an empty
    list of connections.
    """
    _module_factory = ModuleFactory()
    monkeypatch.chdir(tmp_path)
    output_dir = tmp_path / "output" / "run"
    output_dir.mkdir(parents=True)
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = output_dir
    reader.redis = Mock()
    reader.redis.get.side_effect = lambda key: {
        "connected_peers": json.dumps(["QmLegacyPeer"]),
    }.get(key)
    reader.redis.smembers.return_value = set()
    reader.redis.hget.return_value = None
    reader.redis.hgetall.side_effect = lambda key: {
        "analysis": {"analysis_start": "2026-08-25T23:07:20"},
        "peer_info": {
            "QmLegacyPeer": json.dumps(
                {
                    "connected": True,
                    "ip": "192.0.2.20",
                    "reliability": 1.0,
                    "timestamp": time.time(),
                }
            )
        },
    }.get(key, {})
    reader.redis.zrange.return_value = []
    reader.redis.lrange.return_value = []

    result = reader.p2p()

    assert result["counts"]["connected"] == 1
    assert result["peers"][0]["peer_id"] == "QmLegacyPeer"
    assert result["peers"][0]["connected"] is True
    assert result["peers"][0]["connections"] == []


def test_p2p_report_counter_is_not_limited_to_latest_500(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Count every report from this run while limiting returned report rows."""
    _module_factory = ModuleFactory()
    monkeypatch.chdir(tmp_path)
    output_dir = tmp_path / "output" / "run"
    output_dir.mkdir(parents=True)
    trust_path = tmp_path / "permanent" / "p2p_trust_runtime" / "trustdb.db"
    trust_path.parent.mkdir(parents=True)
    with sqlite3.connect(trust_path) as connection:
        connection.execute(
            "CREATE TABLE go_reliability "
            "(peerid TEXT, reliability REAL, update_time REAL)"
        )
        connection.execute(
            "CREATE TABLE peer_ips "
            "(peerid TEXT, ipaddress TEXT, update_time REAL)"
        )
        connection.execute(
            "INSERT INTO peer_ips VALUES (?, ?, ?)",
            ("QmOldPeer", "192.0.2.25", 900),
        )
        connection.execute(
            "CREATE TABLE reports "
            "(reporter_peerid TEXT, reported_key TEXT, score REAL, "
            "confidence REAL, update_time REAL)"
        )
        connection.executemany(
            "INSERT INTO reports VALUES (?, ?, ?, ?, ?)",
            [
                (
                    "QmRemotePeer",
                    f"192.0.2.{index}",
                    0.5,
                    0.8,
                    1000 + index,
                )
                for index in range(501)
            ]
            + [
                (
                    "QmOldPeer",
                    f"198.51.100.{index}",
                    0.5,
                    0.8,
                    index,
                )
                for index in range(20)
            ],
        )

    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = output_dir
    reader.redis = Mock()
    reader.redis.get.return_value = None
    reader.redis.hget.return_value = None
    reader.redis.hgetall.side_effect = lambda key: (
        {"analysis_start": "1000"} if key == "analysis" else {}
    )
    reader.redis.zrange.return_value = []
    reader.redis.lrange.return_value = []

    result = reader.p2p()

    assert len(result["reports"]) == 200
    assert result["counts"]["reports_received"] == 501
    peer_counts = {
        peer["peer_id"]: peer["reports_received"] for peer in result["peers"]
    }
    assert peer_counts == {"QmRemotePeer": 501, "QmOldPeer": 0}


def test_p2p_received_reports_are_counted_from_redis_counters(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    The number of reports received, in total and from each peer, comes
    from the message counters in Redis, so it stays right after the report
    rows are deleted from the trust database.
    """
    _module_factory = ModuleFactory()
    monkeypatch.chdir(tmp_path)
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path / "output" / "run"
    reader.output_dir.mkdir(parents=True)
    reader.redis = Mock()
    reader.redis.get.return_value = "2"
    reader.redis.hget.return_value = None
    reader.redis.hgetall.side_effect = lambda key: {
        "p2p_message_counts_2": {
            "received:report": "7",
            "received:blame": "2",
        },
        "p2p_reports_by_peer_2": {"QmRemotePeer": "9"},
    }.get(key, {})
    reader.redis.zrange.return_value = []
    reader.redis.lrange.return_value = []

    result = reader.p2p()

    assert result["counts"]["reports_received"] == 9
    assert result["peers"][0]["reports_received"] == 9


def test_host_workspace_live_range_uses_run_wide_flow_clock(tmp_path) -> None:
    """Exclude an inactive host from Live using the newest run-wide flow."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.history_path = tmp_path / "history.sqlite"
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader._host_ips = Mock(return_value=["10.0.0.1"])
    reader._live_host = Mock(return_value={})
    reader.score_mode = "ratl"
    reader.alert_threshold = 5.0
    initialize_history(reader.history_path)
    with connect_history(reader.history_path) as connection:
        connection.executemany(
            "INSERT INTO flow_index "
            "(uid, flow_rowid, event_time, src_ip, dst_ip, proto, "
            "app_proto, bytes, packets, label) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    "inactive-host-flow",
                    1,
                    100.0,
                    "10.0.0.1",
                    "8.8.8.8",
                    "udp",
                    "dns",
                    100,
                    2,
                    "benign",
                ),
                (
                    "run-clock-flow",
                    2,
                    4000.0,
                    "10.0.0.2",
                    "1.1.1.1",
                    "tcp",
                    "ssl",
                    200,
                    3,
                    "benign",
                ),
            ],
        )
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute(
            "CREATE TABLE flows (uid TEXT, flow TEXT, label TEXT)"
        )
        connection.execute(
            "INSERT INTO flows VALUES (?, ?, ?)",
            ("inactive-host-flow", "{}", "benign"),
        )
        connection.execute(
            "CREATE TABLE evidence (evidence_id TEXT, evidence_time REAL, "
            "profile_ip TEXT, timewindow TEXT, accumulated_ratl REAL)"
        )
        connection.executemany(
            "INSERT INTO evidence VALUES (?, ?, ?, ?, ?)",
            [
                ("inactive-evidence", 100, "10.0.0.1", "timewindow1", 1.0),
                ("run-clock-evidence", 4000, "10.0.0.2", "timewindow1", 2.0),
            ],
        )

    live_flows = reader.flows_for_host("10.0.0.1", {"range": ["live"]})
    full_flows = reader.flows_for_host("10.0.0.1", {"range": ["all"]})
    live_summary = reader.traffic_summary("10.0.0.1", {"range": ["live"]})
    live_score = reader.score_history("10.0.0.1", {"range": ["live"]})

    assert live_flows["total"] == 0
    assert live_flows["items"] == []
    assert full_flows["total"] == 1
    assert live_summary["timeline"] == []
    assert live_score["timeline"] == []
    assert live_score["evidence_total"] == 0


def test_host_workspace_range_is_used_for_evidence_and_reset() -> None:
    """Send the selected host range to evidence and reset its cursor."""
    _module_factory = ModuleFactory()
    app_source = Path("modules/web_interface/app.js").read_text(
        encoding="utf-8"
    )
    evidence_loader = app_source.split("async function loadHostEvidence()", 1)[
        1
    ].split("async function loadHostFlows()", 1)[0]
    host_binding = app_source.split('bindRange("host", "hostFlows"', 1)[
        1
    ].split("bindTableSort", 1)[0]
    evidence_query = app_source.split("function buildHostEvidenceQuery()", 1)[
        1
    ].split("\n}\n", 1)[0]

    assert "const params = buildHostRangeParams();" in evidence_query
    assert "const params = buildHostEvidenceQuery();" in evidence_loader
    assert 'range: "all"' not in evidence_loader
    assert 'resetPage("host-evidence");' in host_binding


def test_p2p_trust_history_honors_selected_range(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Filter plotted history while preserving each peer's latest reliability."""
    _module_factory = ModuleFactory()
    monkeypatch.chdir(tmp_path)
    output_dir = tmp_path / "output" / "run"
    output_dir.mkdir(parents=True)
    trust_path = tmp_path / "permanent" / "p2p_trust_runtime" / "trustdb.db"
    trust_path.parent.mkdir(parents=True)
    with sqlite3.connect(trust_path) as connection:
        connection.execute(
            "CREATE TABLE go_reliability "
            "(peerid TEXT, reliability REAL, update_time REAL)"
        )
        connection.execute(
            "CREATE TABLE peer_ips "
            "(peerid TEXT, ipaddress TEXT, update_time REAL)"
        )
        connection.execute(
            "CREATE TABLE reports "
            "(reporter_peerid TEXT, reported_key TEXT, score REAL, "
            "confidence REAL, update_time REAL)"
        )
        connection.executemany(
            "INSERT INTO go_reliability VALUES (?, ?, ?)",
            [("QmOldPeer", 0.25, 100), ("QmRecentPeer", 0.75, 4000)],
        )
        connection.executemany(
            "INSERT INTO peer_ips VALUES (?, ?, ?)",
            [
                ("QmOldPeer", "192.0.2.1", 100),
                ("QmRecentPeer", "192.0.2.2", 4000),
            ],
        )

    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = output_dir
    reader.redis = Mock()
    reader.redis.get.return_value = None
    reader.redis.hget.return_value = None
    reader.redis.hgetall.side_effect = lambda key: (
        {"analysis_start": "0"} if key == "analysis" else {}
    )
    reader.redis.zrange.return_value = []
    reader.redis.lrange.return_value = []

    result = reader.p2p({"range": ["live"]})

    assert result["trust_range"] == "live"
    assert [row["peer_id"] for row in result["trust_history"]] == [
        "QmRecentPeer"
    ]
    assert {peer["peer_id"] for peer in result["peers"]} == {
        "QmOldPeer",
        "QmRecentPeer",
    }
    recent_peer = next(
        peer for peer in result["peers"]
        if peer["peer_id"] == "QmRecentPeer"
    )
    assert recent_peer["reliability"] == result["trust_history"][0]["reliability"] == 0.75
    assert recent_peer["trust"] == pytest.approx(0.2625)


def test_p2p_long_reliability_history_keeps_its_first_and_last_points(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    A reliability history that is too long for the chart is thinned out,
    but its first and newest points are always kept, and the peer's first
    seen time is the time its address was first saved.
    """
    _module_factory = ModuleFactory()
    monkeypatch.chdir(tmp_path)
    output_dir = tmp_path / "output" / "run"
    output_dir.mkdir(parents=True)
    trust_path = tmp_path / "permanent" / "p2p_trust_runtime" / "trustdb.db"
    trust_path.parent.mkdir(parents=True)
    with sqlite3.connect(trust_path) as connection:
        connection.execute(
            "CREATE TABLE go_reliability "
            "(peerid TEXT, reliability REAL, update_time REAL)"
        )
        connection.execute(
            "CREATE TABLE peer_ips "
            "(peerid TEXT, ipaddress TEXT, update_time REAL)"
        )
        connection.execute(
            "CREATE TABLE reports "
            "(reporter_peerid TEXT, reported_key TEXT, score REAL, "
            "confidence REAL, update_time REAL)"
        )
        connection.execute(
            "INSERT INTO peer_ips VALUES ('QmPeer', '192.0.2.1', 50)"
        )
        connection.executemany(
            "INSERT INTO go_reliability VALUES (?, ?, ?)",
            (("QmPeer", 0.9, float(index)) for index in range(100, 2601)),
        )

    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = output_dir
    reader.redis = Mock()
    reader.redis.get.return_value = None
    reader.redis.hget.return_value = None
    reader.redis.hgetall.side_effect = lambda key: (
        {"analysis_start": "0"} if key == "analysis" else {}
    )
    reader.redis.zrange.return_value = []
    reader.redis.lrange.return_value = []

    result = reader.p2p({"range": ["all"]})

    assert result["trust_history"][0]["timestamp"] == 100
    assert result["trust_history"][-1]["timestamp"] == 2600
    assert len(result["trust_history"]) <= 2002
    assert result["peers"][0]["first_seen"] == 50


def test_p2p_reads_trust_db_from_configured_permanent_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Read the trust db from parameters.permanent_dir, not ./permanent."""
    _module_factory = ModuleFactory()
    monkeypatch.chdir(tmp_path)
    output_dir = tmp_path / "output" / "run"
    output_dir.mkdir(parents=True)
    trust_path = tmp_path / "custom_perm" / "p2p_trust_runtime" / "trustdb.db"
    trust_path.parent.mkdir(parents=True)
    with sqlite3.connect(trust_path) as connection:
        connection.execute(
            "CREATE TABLE go_reliability "
            "(peerid TEXT, reliability REAL, update_time REAL)"
        )
        connection.execute(
            "CREATE TABLE peer_ips "
            "(peerid TEXT, ipaddress TEXT, update_time REAL)"
        )
        connection.execute(
            "CREATE TABLE reports "
            "(reporter_peerid TEXT, reported_key TEXT, score REAL, "
            "confidence REAL, update_time REAL)"
        )
        connection.execute(
            "INSERT INTO reports VALUES (?, ?, ?, ?, ?)",
            ("QmRemotePeer", "192.0.2.1", 0.5, 0.8, 1000),
        )
    # a ./permanent trust db with no reports must not be the one read
    default_trust = tmp_path / "permanent" / "p2p_trust_runtime"
    default_trust.mkdir(parents=True)

    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = output_dir
    reader.permanent_dir = tmp_path / "custom_perm"
    reader.redis = Mock()
    reader.redis.get.return_value = None
    reader.redis.hget.return_value = None
    reader.redis.hgetall.side_effect = lambda key: (
        {"analysis_start": "0"} if key == "analysis" else {}
    )
    reader.redis.zrange.return_value = []
    reader.redis.lrange.return_value = []

    result = reader.p2p()

    assert result["counts"]["reports_received"] == 1


def test_p2p_api_forwards_selected_history_range() -> None:
    """Forward the P2P history selector through the HTTP API route."""
    _module_factory = ModuleFactory()
    handler = RequestHandler.__new__(RequestHandler)
    handler.server = Mock()
    handler.server.reader.response_metadata.return_value = {}
    handler.server.reader.p2p.return_value = {"trust_history": []}
    query = {"range": ["1h"]}

    result = handler._api_response("/api/p2p", query)

    assert result["trust_history"] == []
    handler.server.reader.p2p.assert_called_once_with(query)


def test_p2p_reliability_chart_uses_compact_range_control() -> None:
    """Wire the compact peer chart to the selected API history range."""
    _module_factory = ModuleFactory()
    app_source = Path("modules/web_interface/app.js").read_text(
        encoding="utf-8"
    )
    html_source = Path("modules/web_interface/index.html").read_text(
        encoding="utf-8"
    )
    css_source = Path("modules/web_interface/style.css").read_text(
        encoding="utf-8"
    )

    assert 'id="p2p-range"' in html_source
    assert 'id="p2p-trust-chart"' in html_source
    assert "function renderP2PMetricChart" in app_source
    assert "/api/p2p?${params}" in app_source
    assert 'byId("p2p-range").addEventListener("change"' in app_source
    assert (
        ".compact-line-chart { height: 130px; min-height: 130px; }"
        in css_source
    )


def test_alerts_default_to_grouped_by_host() -> None:
    """Show host groups and a resizable empty pane before selection."""
    _module_factory = ModuleFactory()
    html_source = Path("modules/web_interface/index.html").read_text(
        encoding="utf-8"
    )
    app_source = Path("modules/web_interface/app.js").read_text(
        encoding="utf-8"
    )

    assert (
        'id="alerts-workspace" class="alerts-workspace" data-panes="1"'
        in html_source
    )
    assert (
        'id="alerts-list-pane" class="alerts-pane alerts-list-pane" hidden'
        in html_source
    )
    assert (
        'id="alerts-detail-pane" class="alerts-pane alerts-detail-pane" hidden'
        in html_source
    )
    assert 'id="alerts-host-divider"' in html_source
    assert 'id="alerts-detail-divider"' in html_source
    assert 'params.set("group", "host")' in app_source
    assert "function initAlertPaneResize()" in app_source
    assert "Alerts grouped by host. Select a host" in html_source
    assert 'data-alert-group="individual"' in html_source
    assert 'id="alerts-empty-pane"' in html_source
    assert 'id="alerts-evidence-pane"' in html_source


def test_header_shows_monitored_interface_addresses() -> None:
    """Expose and render IPv4 and IPv6 addresses from monitored interfaces."""
    _module_factory = ModuleFactory()
    interface_addresses = {
        "eth0": [
            Mock(family=socket.AF_INET, address="192.0.2.10"),
            Mock(family=socket.AF_INET6, address="2001:db8::10%eth0"),
            Mock(family=socket.AF_INET6, address="::1"),
        ],
        "wlan0": [
            Mock(family=socket.AF_INET, address="198.51.100.20"),
        ],
    }

    with patch(
        "modules.web_interface.server.psutil.net_if_addrs",
        return_value=interface_addresses,
    ):
        addresses = RunDataReader._interface_addresses("eth0, wlan0")

    assert addresses == {
        "ipv4": ["192.0.2.10", "198.51.100.20"],
        "ipv6": ["2001:db8::10"],
    }
    app_source = Path("modules/web_interface/app.js").read_text(
        encoding="utf-8"
    )
    index_source = Path("modules/web_interface/index.html").read_text(
        encoding="utf-8"
    )
    assert 'id="run-addresses"' in index_source
    assert "data.host_addresses || {}" in app_source
    assert "function renderHeaderAddresses(data, network)" in app_source


def test_header_uptime_ticks_from_server_baseline() -> None:
    """Show run uptime below Updated and advance it only while running."""
    _module_factory = ModuleFactory()
    app_source = Path("modules/web_interface/app.js").read_text(
        encoding="utf-8"
    )
    index_source = Path("modules/web_interface/index.html").read_text(
        encoding="utf-8"
    )

    assert 'id="run-uptime">Uptime —</small>' in index_source
    assert "function renderHeaderUptime()" in app_source
    assert 'state.runUptimeRunning = run.state === "running"' in app_source
    assert "state.runUptimeSeconds + elapsed" in app_source
    assert "window.setInterval(renderHeaderUptime, 1000)" in app_source


def test_p2p_live_state_prunes_expired_connection_record() -> None:
    """Do not display an indexed peer as connected after its tuple TTL expires."""
    _module_factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.redis = Mock()
    reader.redis.smembers.return_value = {"expired-connection"}
    reader.redis.get.return_value = None

    assert reader._live_p2p_connections() == []
    reader.redis.srem.assert_called_once_with(
        "p2p:active_connections", "expired-connection"
    )


@pytest.mark.parametrize(
    "heartbeat, disconnected_at, now, expected_connected",
    [
        (100.0, 0.0, 110.0, True),
        (100.0, 0.0, 116.0, False),
        (100.0, 100.0, 101.0, False),
        (None, None, 101.0, False),
        ("invalid", "invalid", 101.0, False),
    ],
)
def test_backend_status_requires_a_fresh_attached_heartbeat(
    heartbeat: object,
    disconnected_at: object,
    now: float,
    expected_connected: bool,
) -> None:
    """
    Distinguish a retained HTTP page from its live Slips backend.

    Parameters:
        heartbeat: Last heartbeat value from history metadata.
        disconnected_at: Explicit backend shutdown value.
        now: Current time used for deterministic freshness checks.
        expected_connected: Expected backend connectivity result.
    """
    _module_factory = ModuleFactory()

    status = RunDataReader._backend_status(heartbeat, disconnected_at, now)

    assert status["connected"] is expected_connected
    assert status["timeout_seconds"] == 15


def test_response_metadata_exposes_stale_backend_status(
    tmp_path: Path,
) -> None:
    """Report a stale collector heartbeat even while HTTP remains available."""
    _module_factory = ModuleFactory()
    history_path = tmp_path / "history.sqlite"
    initialize_history(history_path)
    with connect_history(history_path) as connection:
        connection.execute(
            "INSERT OR REPLACE INTO metadata(key, value) VALUES (?, ?)",
            ("backend_heartbeat_at", "100"),
        )
    reader = RunDataReader.__new__(RunDataReader)
    reader.history_path = history_path
    reader.output_dir = tmp_path
    reader.analysis_start = "saved-analysis-start"

    with patch("modules.web_interface.server.time.time", return_value=116):
        metadata = reader.response_metadata()

    assert metadata["run_identity"]["analysis_start"] == "saved-analysis-start"
    assert metadata["backend_status"] == {
        "connected": False,
        "last_seen": 100.0,
        "age_seconds": 16.0,
        "timeout_seconds": 15,
    }


@pytest.mark.parametrize("selected_range,expected", [("all", [-0.5, 0.85]), ("live", [0.85])])
def test_p2p_trust_history_returns_the_saved_values_in_the_time_range(
    tmp_path: Path, selected_range: str, expected: list[float]
) -> None:
    """
    The trust chart of a peer shows the trust values as they were saved,
    negative ones too, limited to the chosen time range. A missing trust
    database gives an empty history and is not created.

    Parameters:
        expected: the saved trust values inside selected_range.
    """
    _factory = ModuleFactory()
    path = tmp_path / "trustdb.db"
    with sqlite3.connect(path) as connection:
        connection.execute("CREATE TABLE peer_trust_history(peerid TEXT, trust REAL, update_time REAL)")
        connection.executemany("INSERT INTO peer_trust_history VALUES (?, ?, ?)", [("peer", -0.5, 100), ("peer", 0.85, 4000)])
    reader = RunDataReader.__new__(RunDataReader)
    reader.redis = Mock()
    reader.redis.hget.return_value = "pcap"
    result = reader._get_p2p_calculated_trust_history(path, {"range": [selected_range]})
    assert [row["trust"] for row in result] == expected
    assert reader._get_p2p_calculated_trust_history(tmp_path / "missing.db", {}) == []
    assert not (tmp_path / "missing.db").exists()


@pytest.mark.parametrize("values", [(0.1, 0.9), (0.9, 0.1)])
def test_p2p_reliability_of_a_peer_is_the_last_one_saved_in_the_same_second(
    tmp_path: Path, values: tuple[float, float],
) -> None:
    """
    When two reliability values of a peer are saved with the same
    timestamp, the one saved last is the peer's current reliability, and
    the chart keeps both in the order they were saved.

    Parameters:
        values: the two reliability values, in the order they were saved.
    """
    _factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.redis = Mock()
    reader.redis.hget.return_value = "pcap"
    with sqlite3.connect(tmp_path / "ties.db") as connection:
        connection.execute("CREATE TABLE go_reliability(id INTEGER PRIMARY KEY, peerid TEXT, reliability REAL, update_time REAL)")
        connection.execute("CREATE INDEX peer_time ON go_reliability(peerid, update_time DESC, reliability)")
        connection.executemany("INSERT INTO go_reliability(peerid,reliability,update_time) VALUES ('peer',?,100)",
                               [(value,) for value in values])
        history, latest, _ = reader._get_p2p_metric_history(
            connection, "go_reliability", "reliability", {"range": ["all"]})

    assert latest["peer"]["reliability"] == values[-1]
    assert [row["reliability"] for row in history] == list(values)


def test_run_config_is_read_again_when_the_saved_slips_yaml_changes(tmp_path: Path) -> None:
    """
    The reader remembers the slips.yaml saved with the run, but must return
    the new values when that file is edited.
    """
    _factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path
    metadata = tmp_path / "metadata"
    metadata.mkdir()
    saved_config = metadata / "slips.yaml"
    saved_config.write_text("parameters: {permanent_dir: first}\n")
    assert reader._run_config()[0]["parameters"]["permanent_dir"] == "first"
    assert reader._run_config()[0]["parameters"]["permanent_dir"] == "first"
    saved_config.write_text("parameters: {permanent_dir: changed}\n")
    assert reader._run_config()[0]["parameters"]["permanent_dir"] == "changed"


@pytest.mark.parametrize('group', ['', 'host_type', 'type'])
def test_evidence_without_a_saved_score_has_no_score_instead_of_zero(tmp_path: Path, group: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Evidence saved without an accumulated score is returned with a null
    score, so the page does not show it as 0. A score saved as 0 is
    returned as 0.

    Parameters:
        group: the evidence grouping asked for, empty for the single list.
    """
    _factory = ModuleFactory()
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    reader.score_mode = 'atl'
    monkeypatch.setattr('modules.web_interface.server.time.time', lambda: 2_000_000_000.)
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute("ALTER TABLE evidence ADD COLUMN accumulated_threat_level REAL")
        connection.execute("UPDATE evidence SET accumulated_threat_level=NULL,accumulated_ratl=NULL")
    page = reader.evidence({'range':['all'], 'group':[group]})
    assert page['items']
    assert all(item['alert_score'] is None for item in page['items'])
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute("UPDATE evidence SET accumulated_threat_level=0,accumulated_ratl=0")
    page = reader.evidence({'range':['all'], 'group':[group]})
    assert all(item['alert_score'] == 0 for item in page['items'])


def test_score_history_of_a_pcap_ends_at_the_capture_time_not_today(tmp_path: Path) -> None:
    """
    The last point of a host's score chart is its current score. For an
    old pcap that point is placed right after the last evidence, not at
    today's date, so the chart is not stretched over years.
    """
    _factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / 'flows.sqlite'
    reader.score_mode = 'atl'
    reader.alert_threshold = 1.2
    reader._live_host = Mock(return_value={'live':True})
    reader._attach_current_host_scores = Mock(side_effect=lambda rows: rows[0].update(alert_score=.32, alert_score_twid='timewindow1'))
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute('CREATE TABLE evidence(evidence_id TEXT,evidence_time REAL,profile_ip TEXT,timewindow TEXT,accumulated_threat_level REAL)')
        connection.execute("INSERT INTO evidence VALUES ('trigger',1668887061,'1.2.3.4','timewindow1',1.28)")
    history = reader.score_history('1.2.3.4',{'range':['all']})
    assert history['peak_score'] == 1.28
    assert history['timeline'][-1]['score'] == .32
    assert history['timeline'][-1]['ts'] == pytest.approx(1668887061.001, rel=0, abs=.0001)
    assert history['timeline'][-1]['current'] is True


@pytest.mark.parametrize("source,value", [
    ("192.0.2.10", "192.0.2.10->*:902"),
    ("2001:db8::10", "[2001:db8::10]->*:902"),
])
def test_whitelist_rule_for_one_destination_port_is_saved_listed_and_removed(tmp_path: Path, source: str, value: str) -> None:
    """
    A whitelist rule limited to one destination port is written to the
    whitelist file in a form the whitelist parser reads back, is listed in
    the web, and removing it leaves the other rules of the same IP alone.

    Parameters:
        source: the source IP typed in the web.
        value: how the rule is written in the file and shown in the web.
    """
    factory = ModuleFactory()
    metadata = tmp_path / "metadata"
    metadata.mkdir()
    configured = tmp_path / "personal.conf"
    configured.write_text(f"ip,{source},src,alerts,ARP_SCAN\n")
    (metadata / "run.yaml").write_text(
        "whitelists:\n  enable_local_whitelist: true\n"
        f"  local_whitelist_path: {configured}\n"
    )
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader.redis = Mock()
    reader.cache = Mock()
    hashes: dict = {}
    reader.redis.hset.side_effect = lambda name, key, data: hashes.setdefault(name, {}).__setitem__(key, data)
    reader.redis.hgetall.side_effect = lambda name: hashes.get(name, {})
    reader.redis.hexists.side_effect = lambda name, key: key in hashes.get(name, {})
    reader.redis.hdel.side_effect = lambda name, key: hashes.get(name, {}).pop(key, None)
    reader.response_metadata = Mock(return_value={"backend_status": {"connected": True}})
    saved = reader.add_or_remove_whitelist_rule("add", source, "src", "alerts", "UNKNOWN_PORT", dst_port=902)
    assert saved["value"] == value
    assert saved["dst_port"] == "902"
    reader.add_or_remove_whitelist_rule("add", source, "src", "alerts", "UNKNOWN_PORT", dst_port=903)
    payload = reader.whitelists()
    assert payload["supports_dst_port_rules"]
    rule = next(row for row in payload["rules"] if row["value"] == value)
    assert rule["managed"]
    assert rule["dst_port"] == "902"
    assert "destination port is 902" in rule["effect"]
    whitelist = factory.create_whitelist_obj()
    whitelist.parser.local_whitelist_path = str(configured)
    assert whitelist.parser.parse()
    assert whitelist.parser.whitelisted_ips[f"{value}|UNKNOWN_PORT"]["dst_port"] == "902"
    reader.add_or_remove_whitelist_rule("remove", value, "src", "alerts", "UNKNOWN_PORT")
    assert f"ip,{value}," not in configured.read_text()
    assert f"ip,{source},src,alerts,ARP_SCAN" in configured.read_text()
    remaining = reader._runtime_whitelist_rules()
    assert len(remaining) == 1
    assert remaining[0]["dst_port"] == "903"


@pytest.mark.parametrize("value,port,direction,ignored,kind", [
    ("192.0.2.10", 0, "src", "alerts", "ip"),
    ("192.0.2.10", 65536, "src", "alerts", "ip"),
    ("192.0.2.10", True, "src", "alerts", "ip"),
    ("192.0.2.10", 902.5, "src", "alerts", "ip"),
    ("192.0.2.10", "abc", "src", "alerts", "ip"),
    ("192.0.2.10:50000", 902, "src", "alerts", "ip"),
    ("*:50000", 902, "src", "alerts", "ip"),
    ("192.0.2.0/24", 902, "src", "alerts", "ip"),
    ("192.0.2.10", 902, "dst", "alerts", "ip"),
    ("192.0.2.10", 902, "both", "alerts", "ip"),
    ("192.0.2.10", 902, "src", "flows", "ip"),
    ("192.0.2.10", 902, "src", "both", "ip"),
    ("192.0.2.10", 902, "both", "blocking", "ip"),
    ("/example", 902, "both", "flows", "uri"),
    ("192.0.2.10->*:903", 902, "src", "alerts", "ip"),
])
def test_whitelist_rule_with_an_invalid_destination_port_is_rejected(
    value: str, port: object, direction: str, ignored: str, kind: str,
) -> None:
    """
    A destination port rule is rejected when the port is not a valid port
    number, or when the rule is not a single source IP whitelisted for
    alerts, which is the only kind of rule that supports a port.

    Parameters:
        value: the IP or URI typed in the web.
        port: the destination port sent with the rule.
        direction: the direction of the rule: src, dst or both.
        ignored: what the rule ignores: alerts, flows, both or blocking.
        kind: the type of the rule.
    """
    _factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    with pytest.raises(ValueError):
        reader.add_or_remove_whitelist_rule("add", value, direction, ignored, rule_type=kind, dst_port=port)


@pytest.mark.parametrize("source,side,port,kind,proto,indicator,expected", [
    ("192.0.2.10", "SRC", 902, "UNKNOWN_PORT", "tcp", "IP", True),
    ("192.0.2.11", "SRC", 902, "UNKNOWN_PORT", "tcp", "IP", False),
    ("192.0.2.10", "DST", 902, "UNKNOWN_PORT", "tcp", "IP", False),
    ("192.0.2.10", "SRC", 903, "UNKNOWN_PORT", "tcp", "IP", False),
    ("192.0.2.10", "SRC", 902, "ARP_SCAN", "tcp", "IP", False),
    ("192.0.2.10", "SRC", 902, "UNKNOWN_PORT", "icmp", "IP", False),
    ("example.com", "SRC", 902, "UNKNOWN_PORT", "tcp", "DOMAIN", False),
])
def test_destination_port_rule_is_shown_only_for_evidence_it_whitelists(
    source: str, side: str, port: int, kind: str, proto: str, indicator: str, expected: bool,
) -> None:
    """
    The web shows a destination port rule as the reason an evidence was
    whitelisted only when the source IP, the direction, the port, the
    evidence type and the protocol all match the rule.

    Parameters:
        source: the attacker IP or domain of the evidence.
        side: the direction of the attacker in the evidence.
        port: the destination port of the evidence.
        kind: the evidence type.
        proto: the protocol of the evidence.
        indicator: IP, or DOMAIN for a domain that resolves to the rule's IP.
        expected: True when the rule must be shown for this evidence.
    """
    _factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    rule = {"type": "IP address", "value": "192.0.2.10->*:902", "direction": "src",
            "ignore": "alerts", "evidence_type": "UNKNOWN_PORT", "dst_port": "902"}
    record = {"attacker": {"value": source, "direction": side, "ioc_type": indicator,
                           "DNS_resolution": ["192.0.2.10"] if indicator == "DOMAIN" else []},
              "dst_port": port, "evidence_type": kind, "proto": proto}
    assert bool(reader._whitelist_matches_for_record(record, [rule])) is expected


def test_destination_port_rule_is_read_from_the_whitelist_saved_with_the_run(tmp_path: Path) -> None:
    """
    When Redis has no whitelist, like when a saved run is opened, the rules
    are read from the whitelist file saved with the run, with their
    destination port.
    """
    _factory = ModuleFactory()
    saved_whitelist = tmp_path / "whitelist.conf"
    saved_whitelist.write_text("ip,192.0.2.10->*:902,src,alerts,UNKNOWN_PORT\n")
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader.redis = Mock()
    reader.redis.hgetall.return_value = {}
    reader._metadata_snapshot = Mock(return_value=saved_whitelist)
    rules = reader._runtime_whitelist_rules()
    assert len(rules) == 1
    assert rules[0]["dst_port"] == "902"
    assert rules[0]["evidence_type"] == "UNKNOWN_PORT"
    assert "destination port is 902" in rules[0]["effect"]


@pytest.mark.parametrize("stored", [False, True])
@pytest.mark.parametrize("ended", [False, True])
def test_p2p_graph_returns_only_the_reports_and_messages_of_this_run(tmp_path: Path, stored: bool, ended: bool) -> None:
    """
    The P2P graph is built from the sent and received reports of this run.
    Broken messages, other message types and reports from before the run
    or after it ended are left out, and at most 200 saved reports are
    returned.

    Parameters:
        stored: True when the trust database has saved reports and peer IPs.
        ended: True when the run has ended, so newer reports in the shared
            trust database belong to a later run.
    """
    _factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader.redis = Mock()
    reader.redis.hgetall.side_effect = lambda key: {
        "analysis": {"analysis_start": "2026-10-28T10:00:00+00:00", **({"analysis_end": "1793185300"} if ended else {})},
        "peer_info": {"peer-A": json.dumps({"ip": "192.0.2.2"}), "malformed": "[]"},
    }.get(key, {})
    reader.redis.get.return_value = "/ip4/0.0.0.0/tcp/6668/p2p/local-id"
    reader.redis.hget.return_value = "123"
    now = 1793185200
    valid = {"direction": "received", "message_type": "report", "peer": "peer-A",
             "target": "192.0.2.99", "timestamp": now, "message": {
                 "evaluation": {"score": .8, "confidence": 1, "provenance": [{"evidence_type": "UNKNOWN_PORT"}]}}}
    sent = {**valid, "direction": "sent", "peer": "*"}
    reader.redis.lrange.return_value = [json.dumps(item) for item in [
        valid, sent, {**valid, "timestamp": 1}, {**valid, "message_type": "request"},
        {**valid, "direction": "unknown"}, {**valid, "timestamp": now+1000}, [],
    ]] + ["not-json"]
    validation_path = tmp_path / "report_validation.sqlite"
    reader._get_report_validation_db_path = Mock(return_value=validation_path)
    if stored:
        with sqlite3.connect(tmp_path / "trustdb.db") as connection:
            connection.executescript("""
                CREATE TABLE reports(reporter_peerid TEXT, reported_key TEXT, score REAL, confidence REAL, update_time REAL);
                CREATE INDEX reports_time_idx ON reports(update_time DESC);
                CREATE TABLE peer_ips(peerid TEXT, ipaddress TEXT, update_time REAL);
                INSERT INTO peer_ips VALUES ('peer-B', '192.0.2.3', 1793185200);
            """)
            connection.executemany("INSERT INTO reports VALUES (?, ?, .8, 1, ?)", [
                ("peer-B", f"198.51.100.{index % 250 + 1}", now + index) for index in range(250)
            ] + [("old-peer", "203.0.113.1", 1)])
    result = reader.get_p2p_graph()
    assert result["local_peer_id"] == "local-id"
    assert result["enabled"] is True
    expected_reports = [valid, sent] + ([] if ended else [{**valid, "timestamp": now+1000}])
    assert result["activity"] == sorted(
        expected_reports, key=lambda report: report["timestamp"], reverse=True
    )
    assert result["message_limit"] == 1000
    assert len(result["reports"]) == ((101 if ended else 200) if stored else 0)
    assert result["peers"][0] == {"peer_id": "peer-A", "ip": "192.0.2.2"}
    if stored:
        assert {"peer_id": "peer-B", "ip": "192.0.2.3"} in result["peers"]
        assert all(row["peer_id"] != "old-peer" for row in result["reports"])


@pytest.mark.parametrize("case", ["current", "partial", "stale", "future", "different_run", "disconnected", "saved_view", "missing", "invalid", "not_object", "nan"])
def test_overview_shows_cpu_and_memory_only_from_a_fresh_sample_of_this_run(case: str) -> None:
    """
    The CPU and memory usage in the overview come from the sample that
    slips saves. The sample is shown only when it is recent, belongs to
    this run's main process, holds valid numbers and the run is live.

    Parameters:
        case: what is wrong with the sample or the run. "current" and
            "partial" are the two cases where the sample is shown.
    """
    _factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.redis = Mock()
    reader.redis.hget.return_value = "100"
    reader.saved_view = case == "saved_view"
    sample = {"sampled_at": 995, "root_pid": 100, "cpu_percent": 12.5,
              "memory_percent": 5, "memory_bytes": 1024, "complete": case != "partial"}
    if case == "stale":
        sample["sampled_at"] = 980
    elif case == "future":
        sample["sampled_at"] = 1010
    elif case == "different_run":
        sample["root_pid"] = 200
    elif case == "nan":
        sample["cpu_percent"] = float("nan")
    metadata = {RUNTIME_RESOURCES_KEY: json.dumps(sample)}
    if case == "missing":
        metadata = {}
    elif case == "invalid":
        metadata[RUNTIME_RESOURCES_KEY] = "broken"
    elif case == "not_object":
        metadata[RUNTIME_RESOURCES_KEY] = "[]"
    with patch("modules.web_interface.server.psutil.Process"):
        result = reader._get_current_run_resources(metadata, 1000, case != "disconnected")
    assert result == (sample if case in {"current", "partial"} else None)


@pytest.mark.parametrize("device", [False, True])
@pytest.mark.parametrize("detection", ["evidence", "alert"])
def test_host_with_a_recent_detection_is_listed_after_its_flows_are_deleted(tmp_path: Path, device: bool, detection: str) -> None:
    """
    A host whose flows were deleted and whose saved details are old is
    still listed in the time range when it has an evidence or an alert
    inside it, and its last seen time is the time of that detection.

    Parameters:
        device: True to group the addresses of one device together.
        detection: which kind of detection the host has in the range.
    """
    _factory = ModuleFactory()
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    now = 2_000_000_000.0
    ip = "192.168.1.22"
    with connect_history(reader.history_path) as connection:
        connection.execute("DELETE FROM flow_index")
        connection.execute("UPDATE host_snapshots SET observed_at=?", (now-10*86400,))
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute("DELETE FROM evidence")
        connection.execute("DELETE FROM alerts")
        if detection == "evidence":
            connection.execute("INSERT INTO evidence(evidence_id,evidence_time,profile_ip,threat_level) VALUES ('recent',?,?,'medium')", (now-3600,ip))
        else:
            connection.execute("INSERT INTO alerts(alert_id,alert_time,ip_alerted) VALUES ('recent',?,?)", (now-3600,ip))
    query = {"range":["7d"], **({"device":["1"]} if device else {})}
    with patch("modules.web_interface.server.time.time", return_value=now):
        result = reader.hosts(query)
    assert [item["ip"] for item in result["items"]] == [ip]
    assert result["items"][0]["last_seen"] == now-3600


@pytest.mark.parametrize("device", [False, True])
@pytest.mark.parametrize("network", [False, True])
def test_hosts_restored_from_evidence_are_listed_with_their_counts(tmp_path: Path, device: bool, network: bool) -> None:
    """
    When the web history lost its hosts and flows, the hosts are restored
    from the evidence and alerts of the run and are listed again with
    their evidence and alert counts.

    Parameters:
        device: True to group the addresses of one device together.
        network: True to filter by the current network.
    """
    _factory = ModuleFactory()
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    with connect_history(reader.history_path) as connection:
        connection.execute("DELETE FROM host_snapshots")
        connection.execute("DELETE FROM flow_index")
    HistoryCollector.restore_hosts_from_detections(reader.history_path, reader.sqlite_path, complete=True)
    query = {"range":["7d"], **({"device":["1"]} if device else {}), **({"network":["current"]} if network else {})}
    with patch("modules.web_interface.server.time.time", return_value=2_000_000_000):
        result = reader.hosts(query)
    assert "192.168.1.22" in {item["ip"] for item in result["items"]}
    row = next(item for item in result["items"] if item["ip"] == "192.168.1.22")
    assert row["evidence_count"] == 1
    assert row["alert_count"] == 1


@pytest.mark.parametrize("device", [False, True])
def test_saved_run_live_range_ends_at_evidence_newer_than_the_flows(tmp_path: Path, device: bool) -> None:
    """
    In a saved run the live range ends at the newest thing that was saved.
    When the evidence is newer than the flows that are left, the range
    follows the evidence, so the hosts with that evidence are listed.

    Parameters:
        device: True to group the addresses of one device together.
    """
    _factory = ModuleFactory()
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    reader.saved_view = True
    with connect_history(reader.history_path) as connection:
        connection.execute("UPDATE host_snapshots SET observed_at=1")
        connection.execute("UPDATE flow_index SET event_time=100")
    query = {"range":["live"], **({"device":["1"]} if device else {})}
    result = reader.hosts(query)
    assert "192.168.1.22" in {row["ip"] for row in result["items"]}
    assert reader.count_live_alerts_and_hosts()["hosts"] >= 1


@pytest.mark.parametrize("saved_view", [False, True])
def test_reader_startup_restores_hosts_from_existing_evidence(tmp_path: Path, saved_view: bool) -> None:
    """
    When the reader starts on an output directory that has evidence but no
    web history, it saves a host for each profile that has evidence, so
    the hosts page is not empty.

    Parameters:
        saved_view: True when a saved output directory is opened.
    """
    _factory = ModuleFactory()
    source = tmp_path / "databases" / "flows.sqlite"
    source.parent.mkdir()
    with sqlite3.connect(source) as connection:
        connection.execute("CREATE TABLE evidence(evidence_id TEXT PRIMARY KEY,profile_ip TEXT,evidence_time REAL)")
        connection.execute("INSERT INTO evidence VALUES ('saved','10.0.0.1',100)")
    client = Mock()
    client.hget.return_value = None
    with (
        patch("modules.web_interface.server.try_connect_with_and_without_password", return_value=client),
        patch.object(RunDataReader,"_detector_score_settings",return_value=("ratl",5)),
    ):
        reader = RunDataReader(1234,str(tmp_path),str(tmp_path / "hosts.sqlite"),saved_view=saved_view)
    with connect_history(reader.history_path,read_only=True) as connection:
        assert connection.execute("SELECT ip,observed_at FROM host_snapshots").fetchone()[:] == ("10.0.0.1",100)


@pytest.mark.parametrize("hostname,organization,expected", [
    (None,"Google LLC",{"name":"Google LLC","source":"ASN organization"}),
    ("google.example","Google LLC",{"name":"google.example","source":"rDNS"}),
    (None,"Unknown",{"name":"","source":""}),
])
def test_public_ip_without_rdns_is_named_by_its_asn_organization(tmp_path: Path, hostname: str | None, organization: str, expected: dict[str,str]) -> None:
    """
    A public IP is named by its reverse DNS name when one is cached. If
    not, it is named by the organization of its ASN and the source says
    so. An "Unknown" organization gives no name.

    Parameters:
        hostname: the cached reverse DNS name, None when there is none.
        organization: the organization cached with the IP's ASN.
        expected: the name returned for the IP and where it came from.
    """
    _factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.history_path = tmp_path / "history.sqlite"
    reader.host_profiles_path = tmp_path / "missing-profiles.sqlite"
    initialize_history(reader.history_path)
    reader.redis = Mock()
    reader.redis.pipeline.return_value.execute.return_value = [None]*4
    reader.cache = Mock()
    reader.cache.hget.side_effect = lambda key, ip: hostname if key == "IPsInfo:reverse_dns" else json.dumps({"org":organization,"number":"AS15169"})
    assert reader.get_host_names({"ip":["142.250.82.212"]})["names"]["142.250.82.212"] == expected


@pytest.mark.parametrize("ip,ranges,owner", [
    ("142.250.82.212", {"google": ["142.250.0.0/15"]}, "Google"),
    ("2607:f8b0::1", {"google": ["2607:f8b0::/32"]}, "Google"),
    ("142.250.82.212", {"google": ["invalid", "2001:db8::/32"]}, ""),
    ("192.168.1.247", {"google": ["192.168.0.0/16"]}, ""),
    ("142.250.82.212", {}, ""),
    ("142.250.82.212", {"google": ["142.250.0.0/15"], "microsoft": ["142.250.82.0/24"]}, "Microsoft"),
    ("142.250.82.212", {"google": ["142.250.0.0/15"], "microsoft": ["142.250.0.0/15"]}, ""),
])
def test_public_ip_is_named_by_the_organization_whose_range_contains_it(
    tmp_path: Path, ip: str, ranges: dict[str, list[str]], owner: str,
) -> None:
    """
    A public IP without any other name is named by the organization whose
    cached IP ranges contain it. The most specific range wins, and the IP
    gets no name when two organizations have the same range, when no range
    contains it or when it is a private IP.

    Parameters:
        ranges: the IP ranges cached for each organization.
        owner: the organization name expected, empty when there is none.
    """
    _factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.history_path = tmp_path / "history.sqlite"
    reader.host_profiles_path = tmp_path / "missing.sqlite"
    initialize_history(reader.history_path)
    reader.redis = Mock()
    reader.redis.pipeline.return_value.execute.return_value = [None] * 4
    reader.cache = Mock()
    reader.cache.hget.return_value = None
    pipeline = reader.cache.pipeline.return_value
    pipeline.execute.side_effect = lambda: [
        json.dumps(ranges.get(call.args[0].removesuffix("_IPs"), []))
        for call in pipeline.hget.call_args_list
    ]
    expected = {"name": owner, "source": "Organization IP range" if owner else ""}
    assert reader.get_host_names({"ip": [ip]})["names"][ip] == expected


@pytest.mark.parametrize("kind", ["NETWORK_GPS_LOCATION_LEAKED", "IP_GEOLOCATION_RESPONSE"])
def test_packet_evidence_shows_its_flow_once_the_flow_is_saved(tmp_path: Path, kind: str) -> None:
    """
    Evidence made from a single packet is saved before its flow exists, so
    it has no flow uid. Once the flow is saved, the evidence's flows are
    found by matching the packet's addresses, ports and time.

    Parameters:
        kind: an evidence type that is detected from a single packet.
    """
    factory = ModuleFactory()
    db = SQLiteDB(factory.logger,str(tmp_path),12345)
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader.sqlite_path = Path(db.get_db_path())
    reader.redis = Mock()
    packet = {"saddr":"208.95.112.1","daddr":"147.32.80.44","sport":80,"dport":53400,"proto":"tcp","timestamp":100.5}
    data = {"evidence_type":kind,"uid":[],"detection_details":{"packet":packet}}
    db.execute("INSERT INTO evidence(evidence_id,evidence_time,profile_ip,evidence_type,data) VALUES (?,?,?,?,?)",
               ("coordinates",100.5,"147.32.80.44",kind,json.dumps(data)))
    assert reader.flows_for_evidence("coordinates")["items"] == []
    flow = {"saddr":"147.32.80.44","daddr":"208.95.112.1","sport":53400,"dport":80,"proto":"tcp","dur":1.0}
    db.execute("INSERT INTO flows(uid,flow,profileid,twid,event_time) VALUES (?,?,?,?,?)",
               ("real-uid",json.dumps(flow),"profile_147.32.80.44","timewindow1",100))
    db.execute("INSERT INTO altflows(uid,flow,profileid,twid,flow_type,event_time) VALUES (?,?,?,?,?,?)",
               ("real-uid",json.dumps({**flow,"type_":"http","host":"ip-api.com","uri":"/json"}),"profile_147.32.80.44","timewindow1","http",100.2))
    result = reader.flows_for_evidence("coordinates")
    assert result["linked_uid_count"] == 1
    assert result["unavailable_flow_count"] == 0
    assert result["items"][0]["uid"] == "real-uid"
    assert result["items"][0]["network_flow"]["flow"] == flow
    assert result["items"][0]["protocol_flows"][0]["flow"]["host"] == "ip-api.com"
    db.close()


@pytest.mark.parametrize("kind,value,normalized,category,attribute,scope", [
    ("domain", "ICANHAZIP.com.", "icanhazip.com", "domains", "whitelisted_domains", ""),
    ("domain", "api.example.com", "api.example.com", "domains", "whitelisted_domains", ""),
    ("domain", "ICANHAZIP.com.", "icanhazip.com", "domains", "whitelisted_domains", "HTTP_TRAFFIC"),
    ("domain", "api.example.com", "api.example.com", "domains", "whitelisted_domains", "ANOMALOUS_FLOW"),
    ("mac", "AA:BB:CC:DD:EE:FF", "aa:bb:cc:dd:ee:ff", "macs", "whitelisted_mac", ""),
    ("organization", "Google", "google", "organizations", "whitelisted_orgs", ""),
])
def test_domain_mac_and_organization_whitelist_rules_are_saved_listed_and_removed(
    tmp_path: Path, kind: str, value: str, normalized: str,
    category: str, attribute: str, scope: str,
) -> None:
    """
    A domain, MAC or organization rule added in the web is written to the
    whitelist file in a form the whitelist parser reads back, is listed
    as a rule the web manages, and removing it deletes it from the file
    and from Redis.

    Parameters:
        kind: the rule type sent by the web.
        value: the value as the user typed it.
        normalized: the value as it must be saved.
        category: the suffix of the Redis key that holds this rule type.
        attribute: the parser attribute that holds this rule type.
        scope: the evidence type the rule is limited to, empty for all.
    """
    factory = ModuleFactory()
    metadata = tmp_path / "metadata"
    metadata.mkdir()
    path = tmp_path / "whitelist.conf"
    path.write_text("")
    (metadata / "run.yaml").write_text(
        "whitelists:\n  enable_local_whitelist: true\n"
        f"  local_whitelist_path: {path}\n"
    )
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path
    reader.redis = Mock()
    reader.redis.hexists.return_value = False
    reader.response_metadata = Mock(return_value={"backend_status": {"connected": True}})
    saved = reader.add_or_remove_whitelist_rule("add", value, "dst", "alerts", scope, rule_type=kind)
    assert saved["value"] == normalized
    suffix = f",{scope}" if scope else ""
    key = f"{normalized}|{scope}" if scope else normalized
    details = {"from": "dst", "what_to_ignore": "alerts", **({"evidence_type": scope} if scope else {})}
    assert f"{kind},{normalized},dst,alerts{suffix}\n" in path.read_text()
    whitelist = factory.create_whitelist_obj()
    whitelist.parser.local_whitelist_path = str(path)
    whitelist.parser.parse()
    assert getattr(whitelist.parser, attribute) == {
        key: details
    }
    serialized = reader.redis.hset.call_args.args[2]
    reader.redis.hgetall.side_effect = lambda redis_key: (
        {key: serialized} if redis_key == f"whitelist_{category}" else {}
    )
    rules = reader._runtime_whitelist_rules()
    assert len(rules) == 1
    assert rules[0]["rule_type"] == kind
    assert rules[0]["managed"] is True
    reader.add_or_remove_whitelist_rule("remove", normalized, "dst", "alerts", scope, rule_type=kind)
    reader.redis.hdel.assert_called_once_with(f"whitelist_{category}", key)
    assert f"{kind},{normalized}," not in path.read_text()


@pytest.mark.parametrize("kind,value,options", [
    ("domain", "https://icanhazip.com/", {}),
    ("domain", "icanhazip.com/path", {}),
    ("domain", "icanhazip.com:80", {}),
    ("domain", "icanhazip.com,src,flows", {}),
    ("domain", "icanhazip.com\nip,192.0.2.1,both,flows", {}),
    ("domain", "icanhazip.com", {"evidence_type": "NOT_A_DETECTION"}),
    ("domain", "icanhazip.com", {"dst_port": 80}),
    ("organization", "cloudflare", {}),
    ("mac", "not-a-mac", {}),
    ([], "icanhazip.com", {}),
])
def test_invalid_domain_mac_and_organization_whitelist_rules_are_rejected(
    kind: object, value: str, options: dict,
) -> None:
    """
    A rule is rejected, and nothing is written to Redis, when its value is
    not a plain domain, MAC or known organization. This stops a value with
    commas or new lines from adding extra rules to the whitelist file.

    Parameters:
        kind: the rule type sent by the web.
        value: the value sent by the web.
        options: extra rule options that this rule type does not support.
    """
    _factory = ModuleFactory()
    reader = RunDataReader.__new__(RunDataReader)
    reader.redis = Mock()
    with pytest.raises(ValueError):
        reader.add_or_remove_whitelist_rule("add", value, "dst", "alerts", rule_type=kind, **options)
    reader.redis.hset.assert_not_called()


@pytest.mark.parametrize("require_password", [True, False])
def test_web_server_reads_require_password_from_the_config_of_its_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, require_password: bool
) -> None:
    """
    The web server is a separate process. It must use the slips.yaml given
    to the run with -c, which it gets as --config, and not the default
    config/slips.yaml.

    Parameters:
        require_password: web_interface.require_password in the config of
            the run.
    """
    run_config = tmp_path / "slips.yaml"
    run_config.write_text(
        f"web_interface:\n  require_password: {str(require_password).lower()}\n"
    )
    server_command = [
        "server.py",
        "--port",
        "55000",
        "--redis-port",
        "6379",
        "--output-dir",
        str(tmp_path),
        "--host-profiles-path",
        str(tmp_path / "hosts.sqlite"),
        "--config",
        str(run_config),
    ]
    monkeypatch.setattr(sys, "argv", server_command)
    # ConfigParser is created once per process, make it read the file again
    monkeypatch.setattr(ConfigParser, "_instance", None)

    assert parse_arguments().config == str(run_config)
    handler = object.__new__(RequestHandler)
    assert handler._require_password() is require_password
