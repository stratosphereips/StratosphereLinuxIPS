import json
import sqlite3
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch
from types import SimpleNamespace

import psutil

import pytest

from modules.web_interface.history import (
    HistoryCollector,
    connect_history,
    initialize_history,
    find_current_connection_of_interface,
    NETWORK_SCOPES_KEY,
    RUNTIME_RESOURCES_KEY,
)
from slips_files.core.database.sqlite_db.database import SQLiteDB
from tests.module_factory import ModuleFactory


@pytest.mark.parametrize("interface", ["en0", "default", None])
def test_flow_interfaces_are_rebuilt_after_upgrade_and_removed_with_their_flows(
    tmp_path: Path, interface: str | None,
) -> None:
    """
    A history db made before the interface of each flow was saved gets the
    interfaces of its old flows the next time flows are indexed. They are
    deleted again when the raw flows are deleted.

    Parameters:
        interface: interface stored in the flow. "default" and None are what
            runs without an interface name stored, both are saved as "".
    """
    _factory = ModuleFactory()
    output = tmp_path / "run"
    history = output / "web_interface" / "history.sqlite"
    source = output / "databases" / "flows.sqlite"
    create_flow_database(source)
    with sqlite3.connect(source) as connection:
        connection.execute("INSERT INTO flows VALUES ('saved',?,'benign')",
                           (json.dumps({"starttime": 100, "saddr": "10.0.0.1", "interface": interface}),))
    collector = HistoryCollector(str(output), history, Mock(), 999999)
    assert collector.index_new_flows() == 1
    with connect_history(history) as connection:
        connection.execute("DROP TABLE flow_interfaces")
    initialize_history(history)
    assert collector.index_new_flows() == 1
    initialize_history(history)
    assert collector.index_new_flows() == 0
    with connect_history(history, read_only=True) as connection:
        assert connection.execute("SELECT interface FROM flow_interfaces").fetchone()[0] == (
            "" if interface in {None, "default"} else interface
        )
    with sqlite3.connect(source) as connection:
        connection.execute("DELETE FROM flows")
    assert collector.delete_index_of_deleted_flows() == 1
    with connect_history(history, read_only=True) as connection:
        assert connection.execute("SELECT COUNT(*) FROM flow_interfaces").fetchone()[0] == 0


@pytest.mark.parametrize(
    "states,expected",
    [
        # same router after the restart
        (
            [
                {"gateway_mac": "aa", "changed_at": 100, "connected": True},
                {"gateway_mac": "aa", "changed_at": 200, "connected": True},
            ],
            100,
        ),
        # another router after the restart
        (
            [
                {"gateway_mac": "aa", "changed_at": 100, "connected": True},
                {"gateway_mac": "bb", "changed_at": 200, "connected": True},
            ],
            200,
        ),
        # same router, but it was disconnected in between
        (
            [
                {"gateway_mac": "aa", "changed_at": 100, "connected": True},
                {"gateway_mac": "aa", "changed_at": 150, "connected": False},
                {"gateway_mac": "aa", "changed_at": 200, "connected": True},
            ],
            200,
        ),
        # same router, but another router was used in between
        (
            [
                {"gateway_mac": "aa", "changed_at": 100, "connected": True},
                {
                    "gateway_mac": "aa",
                    "changed_at": 200,
                    "connected": True,
                    "history": [
                        {
                            "gateway_mac": "bb",
                            "changed_at": 150,
                            "connected": True,
                        }
                    ],
                },
            ],
            200,
        ),
        # the router is unknown both times
        (
            [
                {"gateway_mac": "", "changed_at": 100, "connected": True},
                {"gateway_mac": "", "changed_at": 200, "connected": True},
            ],
            200,
        ),
    ],
)
def test_connection_start_is_kept_across_restarts_only_on_the_same_router(
    tmp_path: Path,
    states: list[dict],
    expected: float,
) -> None:
    """
    The start of the current connection survives a restart of the collector
    when the interface is still on the same router. Any other network in
    between starts a new connection.

    Parameters:
        states: network state of eth0 seen by each new collector, in order.
        expected: start of the current connection saved at the end.
    """
    _factory = ModuleFactory()
    path = tmp_path / "history.sqlite"
    client = Mock()
    for state in states:
        client.hgetall.return_value = {"eth0": json.dumps(state)}
        collector = HistoryCollector(str(tmp_path), path, client, 999999)
        collector.record_backend_heartbeat()
    with connect_history(path, read_only=True) as connection:
        saved = json.loads(
            connection.execute(
                "SELECT value FROM metadata WHERE key=?", (NETWORK_SCOPES_KEY,)
            ).fetchone()[0]
        )
    assert saved["eth0"]["start"] == expected
    assert len(saved) == 1


@pytest.mark.parametrize("changed_at", [None, "bad", float("nan")])
def test_connection_start_is_not_computed_from_a_bad_timestamp(
    changed_at: object,
) -> None:
    """
    A network state with a missing, non numeric or nan time gives no
    connection start, instead of a start that hides or shows wrong evidence.
    """
    _factory = ModuleFactory()
    assert find_current_connection_of_interface({"changed_at": changed_at}) == {}


def test_connection_start_is_kept_after_many_changes_on_the_same_router(
    tmp_path: Path,
) -> None:
    """
    The state of an interface only lists its last ten network changes.
    After 25 changes on the same router the connection still starts at the
    first one, so older evidence of this connection is not hidden.
    """
    _factory = ModuleFactory()
    client = Mock()
    collector = HistoryCollector(
        str(tmp_path), tmp_path / "history.sqlite", client, 999999
    )
    history = []
    for changed_at in range(100, 125):
        state = {
            "gateway_mac": "aa",
            "changed_at": changed_at,
            "connected": True,
            "history": history[-10:],
        }
        client.hgetall.return_value = {"eth0": json.dumps(state)}
        collector.record_backend_heartbeat()
        history.append(
            {key: value for key, value in state.items() if key != "history"}
        )
    with connect_history(collector.history_path, read_only=True) as connection:
        saved = json.loads(
            connection.execute(
                "SELECT value FROM metadata WHERE key=?", (NETWORK_SCOPES_KEY,)
            ).fetchone()[0]
        )
    assert saved["eth0"]["start"] == 100
    assert "history" not in saved["eth0"]


def test_replaced_error_log_is_read_from_its_start_even_when_it_is_longer(
    tmp_path: Path,
) -> None:
    """
    When errors.log is rotated, the new file is read from its first line,
    also when it is already longer than the part read from the old file.
    """
    _factory = ModuleFactory()
    path = tmp_path / "errors.log"
    path.write_text("2026/10/09 13:54:02 [first] old\n")
    collector = HistoryCollector(
        str(tmp_path), tmp_path / "history.sqlite", Mock(), 999999
    )
    assert collector.tail_errors() == 1
    path.rename(tmp_path / "rotated.log")
    path.write_text(
        "2026/10/09 13:54:03 [second] replacement with a longer message\n"
    )
    assert collector.tail_errors() == 1
    with connect_history(collector.history_path) as connection:
        assert [
            row[0]
            for row in connection.execute(
                "SELECT module FROM error_events ORDER BY id"
            )
        ] == ["first", "second"]


@pytest.mark.parametrize(
    "input_type,expected", [("interface", 3), ("pcap", 0)]
)
def test_old_errors_metrics_and_hosts_are_deleted_only_in_interface_runs(
    tmp_path: Path, input_type: str, expected: int
) -> None:
    """
    Old errors, metrics and hosts are deleted when Slips runs on an
    interface, which can run forever. The history of a pcap is never deleted.

    Parameters:
        input_type: what Slips is analyzing.
        expected: number of deleted records.
    """
    _factory = ModuleFactory()
    client = Mock()
    client.hget.return_value = input_type
    collector = HistoryCollector(
        str(tmp_path), tmp_path / "history.sqlite", client, 999999
    )
    with connect_history(collector.history_path) as connection:
        connection.execute(
            "INSERT INTO error_events(event_time,module,message,line) VALUES (1,'module','message','line')"
        )
        connection.execute(
            "INSERT INTO host_snapshots VALUES ('192.0.2.1',1,'{}')"
        )
        connection.execute(
            "INSERT INTO runtime_metrics_1m VALUES (1,0,0,0,0,0,0,0,1)"
        )
    assert collector.delete_old_logs_metrics_and_hosts(2_000_000_000.0) == expected


def create_flow_database(path) -> None:
    """Create the minimal raw-flow schema used by collector tests."""
    path.parent.mkdir(parents=True)
    with sqlite3.connect(path) as connection:
        connection.execute(
            "CREATE TABLE flows (uid TEXT, flow TEXT, label TEXT)"
        )
        connection.execute(
            "CREATE TABLE alerts (alert_id TEXT PRIMARY KEY, alert_time REAL, "
            "ip_alerted TEXT, timewindow TEXT, tw_start TEXT, tw_end TEXT, label TEXT)"
        )


def test_alerts_json_backfill_continues_where_it_stopped_without_duplicates(
    tmp_path: Path,
) -> None:
    """
    The backfill of alerts.json stops after 50ms so it doesn't hold the
    flows db for long. The next call continues from the line it stopped at,
    so every evidence is stored once.
    """
    _factory = ModuleFactory()
    output_dir = tmp_path / "run"
    create_flow_database(output_dir / "databases" / "flows.sqlite")
    alerts_path = output_dir / "alerts" / "alerts.json"
    alerts_path.parent.mkdir()
    alerts_path.write_text("".join(json.dumps({
        "Status": "Event", "ID": f"evidence-{index}",
        "StartTime": "2026-10-23T10:00:00+00:00", "Confidence": 0.5,
    }) + "\n" for index in range(5)))
    client = Mock()
    client.hget.return_value = "another-run"
    collector = HistoryCollector(str(output_dir), output_dir / "history.sqlite", client, 999999)
    with patch("modules.web_interface.history.time.monotonic", side_effect=[0, 0, .01, .06]):
        assert collector.backfill_detections() == 2
    assert collector.backfill_detections() == 3
    assert collector.backfill_detections() == 0
    with sqlite3.connect(collector.flows_path) as connection:
        assert connection.execute("SELECT count(*) FROM evidence").fetchone()[0] == 5


def test_traceback_lines_written_later_are_added_to_their_error(
    tmp_path,
) -> None:
    """
    The lines of a traceback that are written after its first line was
    already read are still added to the same error, not lost.
    """
    _module_factory = ModuleFactory()
    output_dir = tmp_path / "run"
    output_dir.mkdir()
    history_path = output_dir / "web_interface" / "history.sqlite"
    error_path = output_dir / "errors.log"
    first = "2026/10/09 13:54:02.445783 [brute_force_detector] Traceback (most recent call last):"
    second = "2026/10/09 13:54:03.000000 [other_module] Another error"
    error_path.write_text(f"{first}\n  File \"detector.py\", line 461\n")
    collector = HistoryCollector(str(output_dir), history_path, Mock(), 999999)

    assert collector.tail_errors() == 1
    with error_path.open("a") as handle:
        handle.write(f"RecursionError: maximum recursion depth exceeded\n{second}\n")
    assert collector.tail_errors() == 1

    with connect_history(history_path, read_only=True) as connection:
        rows = connection.execute(
            "SELECT module, message, line FROM error_events ORDER BY id"
        ).fetchall()
    assert len(rows) == 2
    assert rows[0]["module"] == "brute_force_detector"
    assert rows[0]["message"] == "Traceback (most recent call last):"
    assert '  File "detector.py", line 461' in rows[0]["line"]
    assert "RecursionError: maximum recursion depth exceeded" in rows[0]["line"]
    assert rows[1]["line"] == second


def test_old_error_without_its_traceback_gets_it_without_a_duplicate(
    tmp_path,
) -> None:
    """
    Older versions stored only the first line of each error. That error
    gets the rest of its traceback from errors.log, and no second row.
    """
    _module_factory = ModuleFactory()
    output_dir = tmp_path / "run"
    output_dir.mkdir()
    history_path = output_dir / "web_interface" / "history.sqlite"
    error_path = output_dir / "errors.log"
    header = "2026/10/09 13:54:02.445783 [brute_force_detector] Traceback (most recent call last):"
    error_path.write_text(f"{header}\n  File \"detector.py\", line 461\nValueError: bad data\n")
    collector = HistoryCollector(str(output_dir), history_path, Mock(), 999999)
    with connect_history(history_path) as connection:
        connection.execute(
            "INSERT INTO error_events(event_time, module, message, line) "
            "VALUES (?, ?, ?, ?)",
            (1.0, "brute_force_detector", "Traceback (most recent call last):", header),
        )
        connection.execute(
            "INSERT INTO metadata(key, value) VALUES (?, ?)",
            ("error_offset:errors.log", str(error_path.stat().st_size)),
        )

    assert collector.tail_errors() == 0
    with connect_history(history_path, read_only=True) as connection:
        rows = connection.execute("SELECT line FROM error_events").fetchall()
    assert len(rows) == 1
    assert '  File "detector.py", line 461' in rows[0]["line"]
    assert rows[0]["line"].endswith("ValueError: bad data")


def test_repeated_error_gets_the_traceback_of_its_own_occurrence(
    tmp_path,
) -> None:
    """
    When the same error line is in errors.log twice, the stored error that
    has no traceback gets the traceback of the second one, not of the first.
    """
    _module_factory = ModuleFactory()
    output_dir = tmp_path / "run"
    output_dir.mkdir()
    history_path = output_dir / "web_interface" / "history.sqlite"
    error_path = output_dir / "errors.log"
    header = "2026/10/09 13:54:02.445783 [worker] Traceback (most recent call last):"
    first = f"{header}\nValueError: first"
    error_path.write_text(f"{first}\n{header}\nValueError: second\n")
    collector = HistoryCollector(str(output_dir), history_path, Mock(), 999999)
    with connect_history(history_path) as connection:
        connection.execute(
            "INSERT INTO error_events(event_time, module, message, line) "
            "VALUES (?, ?, ?, ?)",
            (1.0, "worker", "Traceback (most recent call last):", first),
        )
        connection.execute(
            "INSERT INTO error_events(event_time, module, message, line) "
            "VALUES (?, ?, ?, ?)",
            (1.0, "worker", "Traceback (most recent call last):", header),
        )
        connection.execute(
            "INSERT INTO metadata(key, value) VALUES (?, ?)",
            ("error_offset:errors.log", str(error_path.stat().st_size)),
        )

    assert collector.tail_errors() == 0
    with connect_history(history_path, read_only=True) as connection:
        rows = [row[0] for row in connection.execute(
            "SELECT line FROM error_events ORDER BY id"
        )]
    assert rows == [first, f"{header}\nValueError: second"]


TIMESTAMP_OF_FOREGROUND_LOG = "2026/11/04 14:05:04.123456 "


@pytest.mark.parametrize("prefix,message", [
    (TIMESTAMP_OF_FOREGROUND_LOG, "Total analyzed IPs: 100. IPs sending traffic: 10"),
    (TIMESTAMP_OF_FOREGROUND_LOG, "[ 4/32]   [PID 1234] Starts the HTTP analyzer"),
    (TIMESTAMP_OF_FOREGROUND_LOG, "Starting module http_analyzer [PID 1234]"),
    (TIMESTAMP_OF_FOREGROUND_LOG, "2026/11/04 14:05:04 IP 192.0.2.1 detected as malicious given the following evidence:"),
    (TIMESTAMP_OF_FOREGROUND_LOG, "- Detected an unknown port. Threat level: high."),
    (TIMESTAMP_OF_FOREGROUND_LOG, "Weighted Threat Level: 0.5"),
    (TIMESTAMP_OF_FOREGROUND_LOG, "[EvidenceHandler] Exporting evidence id type=UNKNOWN_PORT via export_evidence."),
    # the daemon writes slips.log without timestamps
    ("", "Total analyzed IPs: 100. IPs sending traffic: 10"),
])
def test_routine_slips_log_lines_are_skipped_and_useful_ones_are_stored(
    tmp_path: Path, prefix: str, message: str,
) -> None:
    """
    The Logs tab shows the useful lines of slips.log only. Statistics, module
    startup lines and the evidence already shown in other tabs are skipped,
    with the lines that continue them.

    Parameters:
        prefix: timestamp at the start of each line, or "" as the daemon
            writes them.
        message: a routine line that should not be stored.
    """
    _factory = ModuleFactory()
    path = tmp_path / "slips.log"
    path.write_text(f"{prefix}[main] Network settings changed on en0\n"
                    f"{prefix}[worker] {message}\n  ignored continuation\n")
    collector = HistoryCollector(str(tmp_path), tmp_path / "history.sqlite", Mock(), 999999)
    assert collector.save_new_slips_log_events() == 1
    with path.open("a") as handle:
        handle.write("  later ignored continuation\n[worker] Warning: evidence database unavailable\n")
    assert collector.save_new_slips_log_events() == 1
    assert collector.save_new_slips_log_events() == 0
    with connect_history(collector.history_path) as connection:
        rows = connection.execute("SELECT message,line,source FROM error_events ORDER BY id").fetchall()
    assert [row["message"] for row in rows] == ["Network settings changed on en0", "Warning: evidence database unavailable"]
    assert all(row["source"] == "slips.log" for row in rows)
    assert all("ignored continuation" not in row["line"] for row in rows)


def test_log_reading_continues_after_a_restart_and_a_truncated_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    slips.log and errors.log are read separately: each one continues from
    its last read line after the collector restarts, lines added to one are
    never attached to an event of the other, and a truncated slips.log is
    read from its start again.

    Lines without a timestamp that were in slips.log before the collector
    started have an "unknown" time, the ones written later get the time
    they were seen at.
    """
    _factory = ModuleFactory()
    monkeypatch.setattr("modules.web_interface.history.FLOW_INDEX_BATCH_SIZE", 2)
    monkeypatch.setattr("modules.web_interface.history.time.time", lambda: 2_000_000_000.0)
    path = tmp_path / "slips.log"
    path.write_text("[main] Historical network change\n[main] Historical second event\n[main] Historical third event\n")
    error = tmp_path / "errors.log"
    error.write_text("2026/11/04 14:05:04.123456 [main] Traceback (most recent call last):\n  File error.py\n")
    collector = HistoryCollector(str(tmp_path), tmp_path / "history.sqlite", Mock(), 999999)
    assert collector.tail_errors() == 1
    assert collector.save_new_slips_log_events() == 2
    collector = HistoryCollector(str(tmp_path), collector.history_path, Mock(), 999999)
    assert collector.save_new_slips_log_events() == 1
    with path.open("a") as handle:
        handle.write("[main] Current network change\n  live detail\n")
    assert collector.save_new_slips_log_events() == 1
    with error.open("a") as handle:
        handle.write("ValueError: error detail\n")
    assert collector.tail_errors() == 0
    path.write_text("[main] Rotated event\n")
    assert collector.save_new_slips_log_events() == 1
    assert collector.save_new_slips_log_events() == 0
    with connect_history(collector.history_path) as connection:
        rows = [dict(row) for row in connection.execute("SELECT * FROM error_events ORDER BY id")]
    errors = [row for row in rows if row["source"] == "errors.log"]
    assert len(errors) == 1
    assert errors[0]["line"].endswith("ValueError: error detail")
    slips = [row for row in rows if row["source"] == "slips.log"]
    assert [row["time_source"] for row in slips] == ["unknown"] * 3 + ["observed"] * 2
    assert [row["event_time"] for row in slips] == [2_000_000_000.0] * 5
    assert slips[3]["line"].endswith("  live detail")
    assert "error detail" not in slips[3]["line"]
    collector.redis.hget.return_value = "interface"
    assert collector.delete_old_logs_metrics_and_hosts(2_000_000_000.0) == 1
    with connect_history(collector.history_path) as connection:
        assert connection.execute("SELECT COUNT(*) FROM error_events WHERE source='slips.log'").fetchone()[0] == 5


@pytest.mark.parametrize("old_errors_log_name", ["errors.log", "error.log"])
def test_old_errors_are_kept_and_get_their_log_file_name_after_upgrade(
    tmp_path: Path, old_errors_log_name: str
) -> None:
    """
    A history db made before errors had a source column keeps its errors
    unchanged after the upgrade, and each one gets the name of the log file
    it was read from.

    Parameters:
        old_errors_log_name: name of the errors log of the old run.
    """
    _factory = ModuleFactory()
    path = tmp_path / "history.sqlite"
    with sqlite3.connect(path) as connection:
        connection.executescript("CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT);"
            "CREATE TABLE error_events(id INTEGER PRIMARY KEY AUTOINCREMENT,event_time REAL,module TEXT,message TEXT,line TEXT);"
            "INSERT INTO error_events VALUES(5,100,'main','error','raw');")
        connection.execute("INSERT INTO metadata VALUES ('error_log_name',?)", (old_errors_log_name,))
    initialize_history(path)
    initialize_history(path)
    with connect_history(path) as connection:
        row = dict(connection.execute("SELECT * FROM error_events").fetchone())
    assert row == {"id":5,"event_time":100,"module":"main","message":"error","line":"raw",
                   "source":old_errors_log_name,"time_source":"logged"}


def test_flow_index_is_restart_safe_and_deduplicates_uids(tmp_path) -> None:
    _module_factory = ModuleFactory()
    output_dir = tmp_path / "run"
    flows_path = output_dir / "databases" / "flows.sqlite"
    history_path = output_dir / "web_interface" / "history.sqlite"
    create_flow_database(flows_path)
    flow = {
        "starttime": 10,
        "saddr": "10.0.0.1",
        "daddr": "8.8.8.8",
        "proto": "udp",
        "appproto": "dns",
        "bytes": 100,
        "pkts": 2,
        "spkts": 1,
    }
    with sqlite3.connect(flows_path) as connection:
        connection.executemany(
            "INSERT INTO flows VALUES (?, ?, ?)",
            [
                ("duplicate", json.dumps(flow), "benign"),
                ("duplicate", json.dumps({**flow, "bytes": 200}), "malicious"),
            ],
        )
    collector = HistoryCollector(str(output_dir), history_path, Mock(), 999999)

    assert collector.index_new_flows() == 2
    restarted = HistoryCollector(str(output_dir), history_path, Mock(), 999999)
    assert restarted.index_new_flows() == 0
    with connect_history(history_path, read_only=True) as connection:
        rows = connection.execute("SELECT * FROM flow_index").fetchall()
        checkpoint = connection.execute(
            "SELECT value FROM metadata WHERE key = 'flow_last_rowid'"
        ).fetchone()["value"]

    assert len(rows) == 1
    assert rows[0]["bytes"] == 200
    assert rows[0]["source_packets"] == 1
    with connect_history(history_path, read_only=True) as connection:
        hosts = connection.execute("SELECT ip,observed_at,data FROM host_snapshots").fetchall()
    assert [(row["ip"], row["observed_at"]) for row in hosts] == [("10.0.0.1", 10)]
    assert json.loads(hosts[0]["data"])["scope"] == "local"
    assert checkpoint == "2"


def test_flows_deleted_from_the_flows_db_are_removed_from_the_flow_index(
    tmp_path,
) -> None:
    """
    When old flows are deleted from flows.sqlite, the web interface stops
    listing them.
    """
    _module_factory = ModuleFactory()
    output_dir = tmp_path / "run"
    flows_path = output_dir / "databases" / "flows.sqlite"
    history_path = output_dir / "web_interface" / "history.sqlite"
    create_flow_database(flows_path)
    flow = {
        "starttime": 10,
        "saddr": "10.0.0.1",
        "daddr": "8.8.8.8",
        "proto": "tcp",
        "bytes": 100,
        "pkts": 2,
    }
    with sqlite3.connect(flows_path) as connection:
        connection.executemany(
            "INSERT INTO flows VALUES (?, ?, ?)",
            [
                ("keep", json.dumps(flow), "benign"),
                ("expire", json.dumps(flow), "benign"),
            ],
        )
    collector = HistoryCollector(str(output_dir), history_path, Mock(), 999999)
    assert collector.index_new_flows() == 2
    with sqlite3.connect(flows_path) as connection:
        connection.execute("DELETE FROM flows WHERE uid = 'expire'")

    assert collector.delete_index_of_deleted_flows() == 1
    with connect_history(history_path, read_only=True) as connection:
        assert [
            row[0] for row in connection.execute("SELECT uid FROM flow_index")
        ] == ["keep"]


def test_new_flows_are_indexed_after_all_old_flows_were_deleted(
    tmp_path,
) -> None:
    """
    sqlite gives new flows the rowids of the deleted ones. The new flow is
    still indexed, even though its rowid is lower than the last indexed one.
    """
    _module_factory = ModuleFactory()
    output_dir = tmp_path / "run"
    flows_path = output_dir / "databases" / "flows.sqlite"
    history_path = output_dir / "web_interface" / "history.sqlite"
    create_flow_database(flows_path)
    flow = {
        "starttime": 10,
        "saddr": "10.0.0.1",
        "daddr": "8.8.8.8",
        "proto": "tcp",
        "bytes": 100,
        "pkts": 2,
    }
    with sqlite3.connect(flows_path) as connection:
        connection.executemany(
            "INSERT INTO flows VALUES (?, ?, ?)",
            [
                (f"old-{index}", json.dumps(flow), "benign")
                for index in range(3)
            ],
        )
    collector = HistoryCollector(str(output_dir), history_path, Mock(), 999999)
    assert collector.index_new_flows() == 3
    with sqlite3.connect(flows_path) as connection:
        connection.execute("DELETE FROM flows")
        connection.execute(
            "INSERT INTO flows VALUES (?, ?, ?)",
            ("new", json.dumps(flow), "benign"),
        )

    assert collector.index_new_flows() == 1
    assert collector.delete_index_of_deleted_flows() == 3
    with connect_history(history_path, read_only=True) as connection:
        assert [
            row[0] for row in connection.execute("SELECT uid FROM flow_index")
        ] == ["new"]


def test_new_flow_that_reuses_the_last_indexed_rowid_is_indexed(
    tmp_path,
) -> None:
    """
    When the last indexed flow is deleted and a new flow gets its rowid,
    the new flow is indexed and not mistaken for the old one.
    """
    _module_factory = ModuleFactory()
    output_dir = tmp_path / "run"
    flows_path = output_dir / "databases" / "flows.sqlite"
    history_path = output_dir / "web_interface" / "history.sqlite"
    create_flow_database(flows_path)
    flow = json.dumps(
        {
            "starttime": 10,
            "saddr": "10.0.0.1",
            "daddr": "8.8.8.8",
            "proto": "tcp",
            "bytes": 100,
            "pkts": 2,
        }
    )
    with sqlite3.connect(flows_path) as connection:
        connection.executemany(
            "INSERT INTO flows VALUES (?, ?, ?)",
            [("old-1", flow, "benign"), ("old-2", flow, "benign")],
        )
    collector = HistoryCollector(str(output_dir), history_path, Mock(), 999999)
    assert collector.index_new_flows() == 2
    with sqlite3.connect(flows_path) as connection:
        connection.execute("DELETE FROM flows WHERE uid = 'old-2'")
        connection.execute(
            "INSERT INTO flows VALUES (?, ?, ?)",
            ("new", flow, "benign"),
        )

    assert collector.index_new_flows() == 2
    assert collector.delete_index_of_deleted_flows() == 1
    with connect_history(history_path, read_only=True) as connection:
        assert {
            row[0] for row in connection.execute("SELECT uid FROM flow_index")
        } == {"old-1", "new"}


def test_alerts_json_backfill_persists_expired_relationships(tmp_path) -> None:
    _module_factory = ModuleFactory()
    output_dir = tmp_path / "run"
    flows_path = output_dir / "databases" / "flows.sqlite"
    history_path = output_dir / "web_interface" / "history.sqlite"
    alerts_path = output_dir / "alerts" / "alerts.json"
    create_flow_database(flows_path)
    alerts_path.parent.mkdir()
    event = {
        "Status": "Event",
        "ID": "evidence-1",
        "Priority": "High",
        "StartTime": "2026-08-22T10:00:00+00:00",
        "Confidence": 0.9,
        "Description": "Historical event",
        "Source": [{"IP": "10.0.0.1"}],
        "Note": json.dumps(
            {
                "timewindow": 7,
                "uids": ["flow-1"],
                "accumulated_threat_level": 4.0,
                "risk_accumulated_threat_level": 1.28,
                "source_module": "conn_analyzer",
            }
        ),
    }
    incident = {
        "Status": "Incident",
        "ID": "alert-1",
        "CreateTime": "2026-08-22T10:01:00+00:00",
        "StartTime": "2026-08-22T10:00:00+00:00",
        "Source": [{"IP": "10.0.0.1"}],
        "CorrelID": ["evidence-1"],
        "Note": json.dumps(
            {
                "timewindow": 7,
                "EndTime": "2026-08-22T11:00:00+00:00",
                "accumulated_threat_level": 16.0,
                "accumulated_ratl": 5.12,
            }
        ),
    }
    alerts_path.write_text(
        json.dumps(event) + "\n" + json.dumps(incident) + "\n",
        encoding="utf-8",
    )
    redis_client = Mock()
    redis_client.hget.return_value = str(output_dir)
    redis_client.scan_iter.return_value = []
    collector = HistoryCollector(
        str(output_dir), history_path, redis_client, 999999
    )

    assert collector.backfill_detections() == 2
    redis_scan_calls = redis_client.scan_iter.call_count
    with sqlite3.connect(flows_path) as connection:
        evidence = connection.execute(
            "SELECT accumulated_threat_level, accumulated_ratl, source_module "
            "FROM evidence WHERE evidence_id = 'evidence-1'"
        ).fetchone()
        alert = connection.execute(
            "SELECT accumulated_threat_level, accumulated_ratl, risk_weight "
            "FROM alerts WHERE alert_id = 'alert-1'"
        ).fetchone()
        relation = connection.execute(
            "SELECT * FROM alert_evidence WHERE alert_id = 'alert-1'"
        ).fetchone()
        flow = connection.execute(
            "SELECT * FROM evidence_flows WHERE evidence_id = 'evidence-1'"
        ).fetchone()

    assert evidence == (4.0, 1.28, "conn_analyzer")
    assert alert == (16.0, 5.12, 0.32)
    assert relation == ("alert-1", "evidence-1")
    assert flow == ("evidence-1", "flow-1")
    assert collector.backfill_detections() == 0
    assert redis_client.scan_iter.call_count == redis_scan_calls


def test_deleted_evidence_and_alerts_are_not_restored_from_alerts_json(
    tmp_path,
) -> None:
    """
    Evidence and alerts that the analyst deleted in the web interface stay
    deleted, even though they are still in alerts.json. A new alert doesn't
    get linked to the deleted evidence either.
    """
    _module_factory = ModuleFactory()
    output_dir = tmp_path / "run"
    flows_path = output_dir / "databases" / "flows.sqlite"
    history_path = output_dir / "web_interface" / "history.sqlite"
    create_flow_database(flows_path)
    collector = HistoryCollector(str(output_dir), history_path, Mock(), 999999)
    with sqlite3.connect(flows_path) as connection:
        collector._detection_schema(connection)
        connection.execute(
            "CREATE TABLE review_deletions(entity TEXT, record_id TEXT)"
        )
        connection.executemany(
            "INSERT INTO review_deletions VALUES (?, ?)",
            [("evidence", "evidence-1"), ("alert", "alert-1")],
        )
        collector._backfill_alert_record(connection, {
            "Status": "Event", "ID": "evidence-1"
        })
        collector._backfill_alert_record(connection, {
            "Status": "Incident", "ID": "alert-1"
        })
        collector._backfill_alert_record(connection, {
            "Status": "Incident", "ID": "alert-2",
            "CreateTime": "2026-10-11T00:00:00+00:00",
            "StartTime": "2026-10-11T00:00:00+00:00",
            "Source": [{"IP": "10.0.0.1"}],
            "CorrelID": ["evidence-1"], "Note": "{}",
        })
        assert connection.execute(
            "SELECT COUNT(*) FROM evidence"
        ).fetchone()[0] == 0
        assert connection.execute(
            "SELECT alert_id FROM alerts"
        ).fetchall() == [("alert-2",)]
        assert connection.execute(
            "SELECT COUNT(*) FROM alert_evidence"
        ).fetchone()[0] == 0


def test_backfill_skips_redis_scan_when_evidence_is_already_durable(
    tmp_path,
) -> None:
    """Never rescan retained Redis windows after durable evidence exists."""
    _module_factory = ModuleFactory()
    output_dir = tmp_path / "run"
    flows_path = output_dir / "databases" / "flows.sqlite"
    history_path = output_dir / "web_interface" / "history.sqlite"
    create_flow_database(flows_path)
    redis_client = Mock()
    redis_client.hget.return_value = str(output_dir)
    collector = HistoryCollector(
        str(output_dir), history_path, redis_client, 999999
    )
    with sqlite3.connect(flows_path) as connection:
        collector._detection_schema(connection)
        connection.execute(
            "INSERT INTO evidence "
            "(evidence_id, evidence_time, profile_ip) VALUES (?, ?, ?)",
            ("evidence-1", 1, "10.0.0.1"),
        )

    assert collector.backfill_detections() == 0
    redis_client.scan_iter.assert_not_called()


def test_backfill_rejects_redis_owned_by_another_run(tmp_path) -> None:
    """Do not copy Redis evidence when its output directory differs."""
    _module_factory = ModuleFactory()
    output_dir = tmp_path / "run"
    flows_path = output_dir / "databases" / "flows.sqlite"
    history_path = output_dir / "web_interface" / "history.sqlite"
    create_flow_database(flows_path)
    redis_client = Mock()
    redis_client.hget.return_value = str(tmp_path / "other-run")
    collector = HistoryCollector(
        str(output_dir), history_path, redis_client, 999999
    )

    assert collector.backfill_detections() == 0
    redis_client.scan_iter.assert_not_called()


def test_metric_rollup_waits_for_complete_minutes_and_is_idempotent(
    tmp_path,
) -> None:
    _module_factory = ModuleFactory()
    output_dir = tmp_path / "run"
    history_path = output_dir / "web_interface" / "history.sqlite"
    collector = HistoryCollector(str(output_dir), history_path, Mock(), 999999)
    now = 200000.0
    complete_cutoff = int((now - 24 * 60 * 60) // 60) * 60
    with connect_history(history_path) as connection:
        connection.executemany(
            "INSERT INTO runtime_metrics_1s VALUES (?, ?, ?, ?, ?)",
            [
                (complete_cutoff - 1, 10, 100, 2, 7),
                (complete_cutoff + 10, 20, 200, 3, 11),
            ],
        )
        connection.executemany(
            "INSERT INTO redis_metrics_1s VALUES (?, ?, ?, ?, ?)",
            [
                (complete_cutoff - 1, 2, 20, 3, 30),
                (complete_cutoff + 10, 4, 40, 5, 50),
            ],
        )

    with patch("modules.web_interface.history.time.time", return_value=now):
        assert collector.rollup_metrics() == 1
        assert collector.rollup_metrics() == 0

    with connect_history(history_path, read_only=True) as connection:
        raw = connection.execute(
            "SELECT ts FROM runtime_metrics_1s"
        ).fetchall()
        rolled = connection.execute(
            "SELECT flow_total, samples FROM runtime_metrics_1m"
        ).fetchone()
        redis_raw = connection.execute(
            "SELECT ts FROM redis_metrics_1s"
        ).fetchall()
        redis_rolled = connection.execute(
            "SELECT run_cpu, cache_memory FROM redis_metrics_1m"
        ).fetchone()

    assert [row["ts"] for row in raw] == [complete_cutoff + 10]
    assert rolled["flow_total"] == 7
    assert rolled["samples"] == 1
    assert [row["ts"] for row in redis_raw] == [complete_cutoff + 10]
    assert redis_rolled["run_cpu"] == 2
    assert redis_rolled["cache_memory"] == 30


def test_snapshot_hosts_keeps_profile_ip_exact(tmp_path) -> None:
    """Do not persist router-MAC aliases as addresses of a profile IP."""
    _module_factory = ModuleFactory()
    output_dir = tmp_path / "run"
    history_path = output_dir / "web_interface" / "history.sqlite"
    redis_client = Mock()
    redis_client.zrange.return_value = ["profile_10.0.0.1"]
    identity_pipeline = Mock()
    identity_pipeline.execute.return_value = [
        {
            "MAC": "00:11:22:33:44:55",
            "host_name": "sensor",
        },
        "{}",
        ["timewindow1"],
    ]
    score_pipeline = Mock()
    score_pipeline.execute.return_value = [2.5]
    redis_client.pipeline.side_effect = [
        identity_pipeline,
        score_pipeline,
    ]
    redis_client.hget.return_value = "0.32"
    collector = HistoryCollector(
        str(output_dir), history_path, redis_client, 999999
    )

    assert collector.snapshot_hosts() == 1
    with connect_history(history_path, read_only=True) as connection:
        stored = json.loads(
            connection.execute(
                "SELECT data FROM host_snapshots WHERE ip = '10.0.0.1'"
            ).fetchone()["data"]
        )

    assert stored["all_ips"] == ["10.0.0.1"]
    assert stored["accumulated_threat_level"] == 2.5
    assert stored["accumulated_ratl"] == 0.8


def test_collect_once_snapshots_hosts_before_detection_backfill(
    tmp_path,
) -> None:
    """Publish host inventory before potentially expensive historical work."""
    _module_factory = ModuleFactory()
    output_dir = tmp_path / "run"
    history_path = output_dir / "web_interface" / "history.sqlite"
    collector = HistoryCollector(str(output_dir), history_path, Mock(), 999999)
    calls = []
    collector.snapshot_hosts = Mock(side_effect=lambda: calls.append("hosts"))
    collector.sample_storage = Mock()
    collector.index_new_flows = Mock()
    collector.sample_metrics = Mock()
    collector.tail_errors = Mock()
    collector.save_new_slips_log_events = Mock()
    collector.backfill_detections = Mock()
    collector.rollup_metrics = Mock()

    with patch("modules.web_interface.history.time.time", return_value=100):
        collector.collect_once()

    assert calls == ["hosts"]
    collector.backfill_detections.assert_not_called()


def test_initialize_history_migrates_legacy_metric_schema(tmp_path) -> None:
    """Test existing run history gains exact flow deltas without data loss."""
    _module_factory = ModuleFactory()
    history_path = tmp_path / "history.sqlite"
    with sqlite3.connect(history_path) as connection:
        connection.execute(
            "CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
        connection.execute(
            "INSERT INTO metadata VALUES ('schema_version', '1')"
        )
        connection.execute(
            "CREATE TABLE runtime_metrics_1s ("
            "ts REAL PRIMARY KEY, cpu_percent REAL NOT NULL, "
            "memory_mb REAL NOT NULL, flows_per_second REAL NOT NULL)"
        )
        connection.execute(
            "INSERT INTO runtime_metrics_1s VALUES (1, 2, 3, 4)"
        )

    initialize_history(history_path)

    with connect_history(history_path, read_only=True) as connection:
        columns = {
            str(row["name"])
            for row in connection.execute(
                "PRAGMA table_info(runtime_metrics_1s)"
            ).fetchall()
        }
        row = connection.execute(
            "SELECT flow_delta FROM runtime_metrics_1s WHERE ts = 1"
        ).fetchone()
        version = connection.execute(
            "SELECT value FROM metadata WHERE key = 'schema_version'"
        ).fetchone()["value"]

    assert "flow_delta" in columns
    assert row["flow_delta"] == 0
    assert version == "3"


def test_initialize_history_migrates_source_packet_estimates(tmp_path) -> None:
    """Use total packets as the safe fallback for previously indexed flows."""
    _module_factory = ModuleFactory()
    history_path = tmp_path / "history.sqlite"
    with sqlite3.connect(history_path) as connection:
        connection.execute(
            "CREATE TABLE flow_index (uid TEXT PRIMARY KEY, "
            "flow_rowid INTEGER NOT NULL, event_time REAL NOT NULL, "
            "src_ip TEXT NOT NULL, dst_ip TEXT NOT NULL, proto TEXT, "
            "app_proto TEXT, bytes INTEGER NOT NULL, "
            "packets INTEGER NOT NULL, label TEXT)"
        )
        connection.execute(
            "INSERT INTO flow_index VALUES "
            "('flow-1', 1, 10, '10.0.0.8', '10.0.0.1', "
            "'tcp', '', 0, 7, '')"
        )

    initialize_history(history_path)

    with connect_history(history_path, read_only=True) as connection:
        row = connection.execute(
            "SELECT packets, source_packets FROM flow_index "
            "WHERE uid = 'flow-1'"
        ).fetchone()

    assert row["packets"] == 7
    assert row["source_packets"] == 7


def test_metric_sample_preserves_exact_profiler_delta(tmp_path) -> None:
    """Test flow totals retain counter deltas independently of sample timing."""
    _module_factory = ModuleFactory()
    output_dir = tmp_path / "run"
    history_path = output_dir / "web_interface" / "history.sqlite"
    redis_client = Mock()
    redis_client.get.return_value = 107
    collector = HistoryCollector(
        str(output_dir), history_path, redis_client, 999999
    )
    collector._last_flow_count = 100
    collector._last_flow_check = 10.0
    collector._live_processes = Mock(return_value=[])

    with (
        patch(
            "modules.web_interface.history.time.monotonic", return_value=12.0
        ),
        patch("modules.web_interface.history.time.time", return_value=20.0),
    ):
        collector.sample_metrics()

    with connect_history(history_path, read_only=True) as connection:
        sample = connection.execute(
            "SELECT flows_per_second, flow_delta FROM runtime_metrics_1s"
        ).fetchone()

    assert sample["flows_per_second"] == 3.5
    assert sample["flow_delta"] == 7


@pytest.mark.parametrize("one_redis_server", [False, True])
def test_metric_sample_stores_cpu_and_memory_of_run_and_cache_redis_servers(
    tmp_path, one_redis_server: bool,
) -> None:
    """Each metric sample must store the CPU and memory of the Redis server
    of the run and of the cache Redis server. When one Redis server holds
    both databases, its usage is added to the total of Slips only once.

    Parameters:
        one_redis_server: True when the run database and the cache database
            are in the same Redis server.
    """
    _module_factory = ModuleFactory()
    output_dir = tmp_path / "run"
    history_path = output_dir / "web_interface" / "history.sqlite"
    redis_client = Mock()
    redis_client.get.return_value = 0
    collector = HistoryCollector(
        str(output_dir), history_path, redis_client, 999999,
        get_cache_redis_pid=Mock(),
    )
    run_process = MagicMock()
    run_process.pid = 123
    run_process.cpu_percent.return_value = 40.0
    run_process.memory_info.return_value = SimpleNamespace(rss=100 * 1024 * 1024)
    cache_process = run_process if one_redis_server else MagicMock()
    if not one_redis_server:
        cache_process.pid = 456
        cache_process.cpu_percent.return_value = 20.0
        cache_process.memory_info.return_value = SimpleNamespace(rss=50 * 1024 * 1024)
    collector._redis_process = run_process
    collector._cache_redis_process = cache_process
    collector._live_processes = Mock(
        return_value=(
            [run_process] if one_redis_server else [run_process, cache_process]
        )
    )

    with patch("modules.web_interface.history.psutil.cpu_count", return_value=4):
        collector.sample_metrics()

    with connect_history(history_path, read_only=True) as connection:
        redis_sample = connection.execute("SELECT * FROM redis_metrics_1s").fetchone()
        slips_sample = connection.execute(
            "SELECT cpu_percent, memory_mb FROM runtime_metrics_1s"
        ).fetchone()

    # the 40% and 20% of one core are 10% and 5% of the 4 cores
    assert redis_sample["run_cpu"] == 10.0
    assert redis_sample["run_memory"] == 100.0
    assert redis_sample["cache_cpu"] == (10.0 if one_redis_server else 5.0)
    assert redis_sample["cache_memory"] == (100.0 if one_redis_server else 50.0)
    assert slips_sample["cpu_percent"] == (10.0 if one_redis_server else 15.0)
    assert slips_sample["memory_mb"] == (100.0 if one_redis_server else 150.0)


def test_collector_records_heartbeat_and_clean_disconnect(tmp_path) -> None:
    """Persist backend attachment independently from retained HTTP service."""
    _module_factory = ModuleFactory()
    output_dir = tmp_path / "run"
    history_path = output_dir / "web_interface" / "history.sqlite"
    collector = HistoryCollector(str(output_dir), history_path, Mock(), 999999)

    assert collector.record_backend_heartbeat(100.0) == 100.0
    assert collector.mark_backend_disconnected(101.0) == 101.0

    with connect_history(history_path, read_only=True) as connection:
        values = {
            row["key"]: row["value"]
            for row in connection.execute(
                "SELECT key, value FROM metadata WHERE key IN (?, ?)",
                ("backend_heartbeat_at", "backend_disconnected_at"),
            ).fetchall()
        }

    assert values == {
        "backend_heartbeat_at": "100.0",
        "backend_disconnected_at": "101.0",
    }


def test_backfill_fills_missing_scores_only_and_keeps_the_stored_evidence(
    tmp_path: Path,
) -> None:
    """
    Evidence stored by an older version without its accumulated scores gets
    them from alerts.json. The stored evidence itself is not replaced, and a
    score that really is 0 is not overwritten.
    """
    factory = ModuleFactory()
    database = SQLiteDB(factory.logger, str(tmp_path), 12345)
    database.execute("INSERT INTO evidence(evidence_id,data) VALUES ('missing','{\"canonical\":true}')")
    database.execute("INSERT INTO evidence(evidence_id,data,accumulated_threat_level,accumulated_ratl) VALUES ('zero','{}',0,0)")
    collector = HistoryCollector(str(tmp_path), tmp_path / 'history.sqlite', Mock(), 12345)
    for identifier in ('missing', 'zero'):
        record = {'ID': identifier, 'Status': 'Event', 'StartTime': '2026-10-25T10:00:00Z',
                  'Source': [{'IP': '1.2.3.4'}], 'Note': json.dumps({'accumulated_threat_level':1.28,
                  'risk_accumulated_threat_level':.4096, 'timewindow':1})}
        collector._backfill_alert_record(database.conn, record)
    database.conn.commit()
    assert database.conn.execute("SELECT accumulated_threat_level,accumulated_ratl,data FROM evidence WHERE evidence_id='missing'").fetchone() == (1.28,.4096,'{"canonical":true}')
    assert database.conn.execute("SELECT accumulated_threat_level,accumulated_ratl FROM evidence WHERE evidence_id='zero'").fetchone() == (0,0)
    database.close()


def test_cpu_and_memory_of_the_run_add_up_slips_redis_and_their_children(
    tmp_path: Path,
) -> None:
    """
    The CPU and memory shown for the run are the sum of the Slips process,
    its children, the redis server of the run and its children. The CPU is
    divided by the number of cores, so 100% means the whole machine.
    """
    _factory = ModuleFactory()
    cores = 8
    client = Mock()
    client.info.return_value = {"process_id": 400}
    client.get.return_value = 100
    processes = {}
    for pid, cpu, rss in [(100, 16, 100), (200, 16, 200), (300, 32, 300),
                          (400, 8, 50), (500, 8, 25)]:
        process = MagicMock()
        process.pid = pid
        process.is_running.return_value = True
        process.status.return_value = psutil.STATUS_RUNNING
        process.cpu_percent.return_value = cpu
        process.memory_info.return_value = SimpleNamespace(rss=rss * 1024**2)
        process.children.return_value = []
        processes[pid] = process
    processes[100].children.return_value = [processes[200], processes[300], processes[400]]
    processes[400].children.return_value = [processes[500]]
    path = tmp_path / "history.sqlite"
    with patch("modules.web_interface.history.psutil.Process", side_effect=processes.__getitem__):
        collector = HistoryCollector(str(tmp_path), path, client, 100)
        with (
            patch("modules.web_interface.history.psutil.cpu_count", return_value=cores),
            patch("modules.web_interface.history.psutil.virtual_memory", return_value=SimpleNamespace(total=4096 * 1024**2)),
        ):
            collector.sample_metrics()
            collector.sample_metrics()
    with connect_history(path, read_only=True) as connection:
        sample = connection.execute("SELECT * FROM runtime_metrics_1s ORDER BY ts DESC LIMIT 1").fetchone()
        resources = json.loads(connection.execute("SELECT value FROM metadata WHERE key=?", (RUNTIME_RESOURCES_KEY,)).fetchone()[0])
    assert sample["cpu_percent"] == 80 / cores
    assert sample["memory_mb"] == 675
    assert resources["cpu_percent"] == sample["cpu_percent"]
    assert resources["memory_percent"] == pytest.approx(675 / 4096 * 100)
    assert resources["memory_bytes"] == 675 * 1024**2
    assert resources["process_count"] == 5
    assert resources["root_pid"] == 100
    assert resources["complete"] is True


@pytest.mark.parametrize(
    "failure, measured_pids",
    [
        ("root_exited", []),
        ("root_denied", []),
        ("redis_unavailable", [100]),
        ("zombie", [100]),
        ("access_denied", [100, 400]),
    ],
)
def test_resource_sample_is_marked_incomplete_when_a_process_cannot_be_read(
    tmp_path: Path, failure: str, measured_pids: list[int]
) -> None:
    """
    When Slips or the redis of the run exited, or one of them can't be
    inspected, the sample has the usage of the processes that could be read
    only, and says that it is not complete.

    Parameters:
        failure: what goes wrong while looking for the processes of the run.
        measured_pids: the processes whose usage is still in the sample. 100
            is Slips, 400 is the redis server of the run.
    """
    _factory = ModuleFactory()
    client = Mock()
    client.info.return_value = {"process_id": 400}
    client.get.return_value = 0
    memory_mb_of_pid = {100: 100, 400: 50}
    root = MagicMock(pid=100)
    root.is_running.return_value = failure != "root_exited"
    root.status.return_value = psutil.STATUS_RUNNING
    root.children.return_value = []
    database = MagicMock(pid=400)
    database.is_running.return_value = True
    database.status.return_value = psutil.STATUS_ZOMBIE if failure == "zombie" else psutil.STATUS_RUNNING
    database.children.return_value = []
    for process in (root, database):
        process.cpu_percent.return_value = 1
        process.memory_info.return_value = SimpleNamespace(
            rss=memory_mb_of_pid[process.pid] * 1024**2
        )
    if failure == "redis_unavailable":
        client.info.return_value = {}
    if failure == "root_denied":
        root.is_running.side_effect = psutil.AccessDenied(100)
    if failure == "access_denied":
        root.children.side_effect = psutil.AccessDenied(100)
    with patch("modules.web_interface.history.psutil.Process", side_effect={100: root, 400: database}.__getitem__):
        collector = HistoryCollector(str(tmp_path), tmp_path / "history.sqlite", client, 100)
        collector.sample_metrics()
    with connect_history(collector.history_path, read_only=True) as connection:
        resources = json.loads(connection.execute("SELECT value FROM metadata WHERE key=?", (RUNTIME_RESOURCES_KEY,)).fetchone()[0])
    assert resources["process_count"] == len(measured_pids)
    assert resources["memory_bytes"] == sum(
        memory_mb_of_pid[pid] for pid in measured_pids
    ) * 1024**2
    assert resources["complete"] is False


def test_cpu_sample_uses_the_new_process_when_a_pid_is_reused(
    tmp_path: Path,
) -> None:
    """
    When a process exits and a new one gets its PID, the next sample has
    the CPU and memory of the new process, not of the one that is gone.
    """
    _factory = ModuleFactory()
    client = Mock()
    client.get.return_value = 0
    collector = HistoryCollector(str(tmp_path), tmp_path / "history.sqlite", client, 999999)
    old, current = MagicMock(pid=100), MagicMock(pid=100)
    old.cpu_percent.return_value = 80
    current.cpu_percent.return_value = 5
    old.memory_info.return_value = SimpleNamespace(rss=100 * 1024**2)
    current.memory_info.return_value = SimpleNamespace(rss=10 * 1024**2)
    collector._live_processes = Mock(side_effect=[[old], [current]])
    with patch("modules.web_interface.history.psutil.cpu_count", return_value=1):
        collector.sample_metrics()
        collector.sample_metrics()
    with connect_history(collector.history_path, read_only=True) as connection:
        sample = connection.execute("SELECT cpu_percent,memory_mb FROM runtime_metrics_1s ORDER BY ts DESC LIMIT 1").fetchone()
    assert sample["cpu_percent"] == 5
    assert sample["memory_mb"] == 10


@pytest.mark.parametrize("complete", [False, True])
def test_hosts_missing_from_the_inventory_are_restored_from_evidence_and_alerts(
    tmp_path: Path, complete: bool
) -> None:
    """
    Hosts that have evidence or alerts but are not in the hosts list are
    added to it. A host that is already there keeps its name, an invalid IP
    is skipped, and records that were read once are not read again.

    Parameters:
        complete: True reads all the records at once, as done at startup.
            False reads one batch of evidence and one of alerts per call (a
            batch is 2 records in this test).
    """
    _factory = ModuleFactory()
    history_path = tmp_path / "history.sqlite"
    source_path = tmp_path / "flows.sqlite"
    initialize_history(history_path)
    with connect_history(history_path) as connection:
        connection.execute("INSERT INTO host_snapshots VALUES ('192.0.2.1',1,?)", (json.dumps({"ip":"192.0.2.1","hostname":"Known host","mac":"00:11:22:33:44:55"}),))
    with sqlite3.connect(source_path) as connection:
        connection.executescript("CREATE TABLE evidence(evidence_id TEXT PRIMARY KEY,profile_ip TEXT,evidence_time REAL);CREATE TABLE alerts(alert_id TEXT PRIMARY KEY,ip_alerted TEXT,alert_time TEXT);")
        connection.executemany("INSERT INTO evidence VALUES (?,?,?)", [("known","192.0.2.1",100),("invalid","not-an-ip",101),("new","10.0.0.2",102)])
        connection.execute("INSERT INTO alerts VALUES ('alert','2001:db8::1','103')")
    with patch("modules.web_interface.history.FLOW_INDEX_BATCH_SIZE", 2):
        processed = HistoryCollector.restore_hosts_from_detections(history_path, source_path, complete=complete)
    assert processed == (4 if complete else 3)
    assert HistoryCollector.restore_hosts_from_detections(history_path, source_path) == (0 if complete else 1)
    assert HistoryCollector.restore_hosts_from_detections(history_path, source_path) == 0
    with connect_history(history_path, read_only=True) as connection:
        rows = {row["ip"]:row for row in connection.execute("SELECT * FROM host_snapshots")}
    assert set(rows) == {"192.0.2.1","10.0.0.2","2001:db8::1"}
    assert rows["192.0.2.1"]["observed_at"] == 100
    assert json.loads(rows["192.0.2.1"]["data"])["hostname"] == "Known host"
    assert rows["10.0.0.2"]["observed_at"] == 102
    with sqlite3.connect(source_path) as connection:
        connection.execute("INSERT INTO evidence VALUES ('later','10.0.0.3',104)")
    assert HistoryCollector.restore_hosts_from_detections(history_path, source_path) == 1
    assert HistoryCollector.restore_hosts_from_detections(history_path, source_path) == 0


@pytest.mark.parametrize("change", ["empty_inventory", "reused_rowid", "replaced_database"])
def test_hosts_are_restored_again_after_the_inventory_or_the_run_db_changed(
    tmp_path: Path, change: str
) -> None:
    """
    The hosts are read from the evidence again when the hosts list was
    emptied, when the evidence was replaced by other evidence that has the
    same rowids, and when the flows db file itself was replaced.

    Parameters:
        change: what happened after the first restore.
    """
    _factory = ModuleFactory()
    history_path = tmp_path / "history.sqlite"
    source_path = tmp_path / "flows.sqlite"
    initialize_history(history_path)
    with sqlite3.connect(source_path) as connection:
        connection.execute("CREATE TABLE evidence(evidence_id TEXT PRIMARY KEY,profile_ip TEXT,evidence_time REAL)")
        connection.execute("INSERT INTO evidence VALUES ('one','10.0.0.1',100)")
    assert HistoryCollector.restore_hosts_from_detections(history_path, source_path, complete=True) == 1
    if change == "empty_inventory":
        with connect_history(history_path) as connection:
            connection.execute("DELETE FROM host_snapshots")
    else:
        if change == "replaced_database":
            old_path = tmp_path / "old.sqlite"
            source_path.rename(old_path)
        with sqlite3.connect(source_path) as connection:
            if change == "replaced_database":
                connection.execute("CREATE TABLE evidence(evidence_id TEXT PRIMARY KEY,profile_ip TEXT,evidence_time REAL)")
            else:
                connection.execute("DELETE FROM evidence")
            connection.execute("INSERT INTO evidence VALUES ('two','10.0.0.2',200)")
    assert HistoryCollector.restore_hosts_from_detections(history_path, source_path, complete=True) == 1
    with connect_history(history_path, read_only=True) as connection:
        ips = {row[0] for row in connection.execute("SELECT ip FROM host_snapshots")}
    assert ("10.0.0.1" if change == "empty_inventory" else "10.0.0.2") in ips


def test_restored_host_keeps_its_ip_written_as_the_evidence_has_it(
    tmp_path: Path,
) -> None:
    """
    An IPv6 address can be written in several ways. The restored host keeps
    the exact text that its evidence has, or the evidence of the host could
    not be found by its IP anymore.
    """
    _factory = ModuleFactory()
    ip = "2001:0DB8:0:0:0:0:0:1"
    history = tmp_path / "history.sqlite"
    source = tmp_path / "flows.sqlite"
    initialize_history(history)
    with sqlite3.connect(source) as connection:
        connection.execute("CREATE TABLE evidence(evidence_id TEXT PRIMARY KEY,profile_ip TEXT,evidence_time REAL)")
        connection.execute("INSERT INTO evidence VALUES ('saved',?,100)", (ip,))
    assert HistoryCollector.restore_hosts_from_detections(history, source, complete=True) == 1
    with connect_history(history, read_only=True) as connection:
        row = connection.execute("SELECT ip,data FROM host_snapshots").fetchone()
    assert row["ip"] == ip
    assert json.loads(row["data"])["ip"] == ip
