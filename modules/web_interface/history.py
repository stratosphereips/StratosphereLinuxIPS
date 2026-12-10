# SPDX-License-Identifier: GPL-2.0-only
"""Collect bounded, indexed history for the local web interface."""

import ipaddress
import json
import math
import re
import sqlite3
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import psutil
import redis
from modules.supported_module_names import Modules
from slips_files.common.parsers.config_parser import ConfigParser
from slips_files.common.sqlite_flock import SQLiteFlock
from slips_files.core.database.sqlite_db.host_profiles import (
    HostProfileStore,
    run_read_only_host_profiles_query,
)

ERROR_LINE = re.compile(
    r"^(?P<date>\d{4}[/-]\d{2}[/-]\d{2})\s+"
    r"(?P<clock>\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)\s+"
    r"\[(?P<module>[^]]+)]\s+(?P<message>.*)$"
)
# a slips.log line that has no time, like "[Main] some text"
MODULE_LINE = re.compile(r"^\[(?P<module>[^]]+)]\s+(?P<message>.*)$")
# the colour codes slips prints in slips.log
ANSI_ESCAPE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
# slips.log lines the web interface doesn't need: progress and startup
# messages, and the text of evidence and alerts that are already in the db
SLIPS_LOG_NOISE = re.compile(
    r"^(?:Total\s+)?analyzed IPs\b|\[\s*\d+/\d+]\s*\[PID\s+\d+]"
    r"|^Starting (?:the\s+)?(?:modules?|process(?:es)?)\b"
    r"|detected as malicious.*following evidence"
    r"|^\s*- Detected\b|^\s*Weighted Threat Level:"
    r"|^\[EvidenceHandler] Export(?:ing evidence| streaming)\b",
    re.IGNORECASE,
)
# longest text kept for 1 log event (its first line plus the lines after
# it), in characters. the lines after that are not saved
MAX_ERROR_EVENT_CHARS = 256 * 1024
RAW_METRIC_RETENTION_SECONDS = 24 * 60 * 60
FLOW_INDEX_BATCH_SIZE = 5000
# how many flow_index rows are checked against flows.sqlite in 1 call
FLOW_RECONCILE_BATCH_SIZE = 500
HOST_SNAPSHOT_INTERVAL_SECONDS = 60
BACKEND_HEARTBEAT_KEY = "backend_heartbeat_at"
BACKEND_DISCONNECTED_KEY = "backend_disconnected_at"
# metadata key of the json with the current connection of each interface
NETWORK_SCOPES_KEY = "current_network_scopes"
# metadata key of the json with the last cpu and memory sample
RUNTIME_RESOURCES_KEY = "runtime_resources"
# how often we ask redis for the pid of its server
REDIS_PROCESS_CHECK_SECONDS = 30
# the tables of flows.sqlite that restore_hosts_from_detections() reads hosts
# from: (table, id column, column with the IP of the host, time column)
HOST_INVENTORY_SOURCES = (
    ("evidence", "evidence_id", "profile_ip", "evidence_time"),
    ("alerts", "alert_id", "ip_alerted", "alert_time"),
)


def _is_connected_to_router(interface_state: Any, gateway_mac: str) -> bool:
    """
    Returns True if the given state of an interface is a connection to the
    router with this MAC.

    Parameters:
        interface_state: one state of an interface, as slips keeps it in
            redis. anything that is not a dict gives False.
        gateway_mac: MAC of the router, in lowercase.
    """
    if not isinstance(interface_state, dict):
        return False
    if not interface_state.get("connected"):
        return False
    return str(interface_state.get("gateway_mac") or "").lower() == gateway_mac


def _find_connection_start_in_history(
    state: Dict[str, Any], gateway_mac: str, changed_at: float
) -> tuple[float, bool]:
    """
    Goes back through the previous states of an interface, newest first,
    for as long as they are connections to the same router, to find when
    the current connection really started.

    Parameters:
        state: current state of the interface with its previous states in
            "history". only the last 10 previous states are checked.
        gateway_mac: MAC of the router the interface is connected to now,
            in lowercase. "" if unknown.
        changed_at: unix time of the last change of the interface.

    Returns:
        (unix time the connection started, True if the interface was
        disconnected or on another router before that). the second value
        is False when all the states we have are of this same connection,
        so it may be even older than what we found.
    """
    connection_start = changed_at
    previous_states = state.get("history", [])
    if not isinstance(previous_states, list) or not gateway_mac:
        # without the MAC of the router we can't tell that an older
        # connection was to the same network
        return connection_start, False
    for previous_state in reversed(previous_states[-10:]):
        if not _is_connected_to_router(previous_state, gateway_mac):
            return connection_start, True
        try:
            previous_changed_at = float(previous_state["changed_at"])
        except (KeyError, TypeError, ValueError):
            return connection_start, True
        if not math.isfinite(previous_changed_at):
            return connection_start, True
        if previous_changed_at > connection_start:
            # the states are not in order, don't trust the older ones
            return connection_start, True
        connection_start = previous_changed_at
    return connection_start, False


def _get_start_of_saved_connection(
    saved: Optional[Dict[str, Any]],
    gateway_mac: str,
    changed_at: float,
    start_in_history: float,
    was_on_other_network: bool,
) -> Optional[float]:
    """
    Returns when the connection we saved last time started, if the current
    connection is that same one still going on.

    Parameters:
        saved: what find_current_connection_of_interface() returned for this
        interface
            last time, or None.
        gateway_mac: MAC of the router the interface is connected to now,
            in lowercase. "" if unknown.
        changed_at: unix time of the last change of the interface.
        start_in_history: start of the current connection as found by
            _find_connection_start_in_history().
        was_on_other_network: True if the interface was disconnected or on
            another router before start_in_history.

    Returns:
        unix time the saved connection started. None if nothing usable was
        saved, or the saved connection was to another router, or it ended
        before the current one started.
    """
    if not gateway_mac or not isinstance(saved, dict):
        return None
    if not saved.get("connected"):
        return None
    if saved.get("gateway_mac") != gateway_mac:
        return None
    try:
        saved_start = float(saved["start"])
        saved_changed_at = float(saved["changed_at"])
    except (KeyError, TypeError, ValueError):
        return None
    if not math.isfinite(saved_start) or not math.isfinite(saved_changed_at):
        return None
    if not saved_start <= saved_changed_at <= changed_at:
        return None
    if was_on_other_network and saved_changed_at < start_in_history:
        # the interface left that network after the saved connection
        return None
    return saved_start


def find_current_connection_of_interface(
    state: Dict[str, Any],
    saved: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Finds when the current connection of an interface to its network
    started. slips restarting, or the interface changing while it stays on
    the same router, doesn't start a new connection.

    Parameters:
        state: current state of the interface as slips keeps it in redis
            (connected, changed_at, gateway_mac) with its previous states
            in "history".
        saved: what this function returned for this interface the last
            time, read back from the web history db. None if nothing was
            saved yet.

    Returns:
        {} if the state has no valid changed_at. otherwise a dict with
        "connected" (bool), "gateway_mac" (lowercase, "" if unknown),
        "changed_at" (unix time of the last change) and "start" (unix time
        the current connection started, None when disconnected).
    """
    try:
        changed_at = float(state["changed_at"])
    except (KeyError, TypeError, ValueError):
        return {}
    if not math.isfinite(changed_at):
        return {}
    gateway_mac = str(state.get("gateway_mac") or "").lower()
    connection = {
        "connected": bool(state.get("connected")),
        "gateway_mac": gateway_mac,
        "changed_at": changed_at,
        "start": None,
    }
    if not connection["connected"]:
        return connection
    connection_start, was_on_other_network = _find_connection_start_in_history(
        state, gateway_mac, changed_at
    )
    saved_start = _get_start_of_saved_connection(
        saved,
        gateway_mac,
        changed_at,
        connection_start,
        was_on_other_network,
    )
    if saved_start is not None:
        connection_start = min(connection_start, saved_start)
    connection["start"] = connection_start
    return connection


def connect_history(path: Path, read_only: bool = False) -> sqlite3.Connection:
    """
    Open the web history database.

    Parameters:
        path: Module-specific SQLite path.
        read_only: Open without write access when true.

    Returns:
        Configured SQLite connection.
    """
    if read_only:
        connection = sqlite3.connect(
            f"file:{path}?mode=ro", uri=True, timeout=5
        )
    else:
        connection = sqlite3.connect(path, timeout=20)
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=NORMAL")
    connection.row_factory = sqlite3.Row
    return connection


def initialize_history(path: Path) -> None:
    """
    Create the web history schema and indexes.

    Parameters:
        path: Module-specific SQLite path.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    statements = (
        "CREATE TABLE IF NOT EXISTS metadata ("
        "key TEXT PRIMARY KEY, value TEXT NOT NULL)",
        "CREATE TABLE IF NOT EXISTS flow_index ("
        "uid TEXT PRIMARY KEY, flow_rowid INTEGER NOT NULL, "
        "event_time REAL NOT NULL, src_ip TEXT NOT NULL, "
        "dst_ip TEXT NOT NULL, proto TEXT, app_proto TEXT, "
        "bytes INTEGER NOT NULL, packets INTEGER NOT NULL, "
        "source_packets INTEGER NOT NULL DEFAULT 0, label TEXT)",
        "CREATE INDEX IF NOT EXISTS flow_src_time_idx "
        "ON flow_index(src_ip, event_time DESC, uid)",
        "CREATE INDEX IF NOT EXISTS flow_dst_time_idx "
        "ON flow_index(dst_ip, event_time DESC, uid)",
        "CREATE INDEX IF NOT EXISTS flow_time_idx ON flow_index(event_time DESC, uid)",
        "CREATE TABLE IF NOT EXISTS host_snapshots ("
        "ip TEXT PRIMARY KEY, observed_at REAL NOT NULL, data TEXT NOT NULL)",
        "CREATE INDEX IF NOT EXISTS host_seen_idx "
        "ON host_snapshots(observed_at DESC, ip)",
        "CREATE TABLE IF NOT EXISTS error_events ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, event_time REAL NOT NULL, "
        "module TEXT NOT NULL, message TEXT NOT NULL, line TEXT NOT NULL)",
        "CREATE INDEX IF NOT EXISTS error_time_idx "
        "ON error_events(event_time DESC, id)",
        "CREATE INDEX IF NOT EXISTS error_module_time_idx "
        "ON error_events(module, event_time DESC)",
        "CREATE TABLE IF NOT EXISTS runtime_metrics_1s ("
        "ts REAL PRIMARY KEY, cpu_percent REAL NOT NULL, "
        "memory_mb REAL NOT NULL, flows_per_second REAL NOT NULL, "
        "flow_delta REAL NOT NULL DEFAULT 0)",
        "CREATE INDEX IF NOT EXISTS metrics_1s_time_idx ON runtime_metrics_1s(ts)",
        "CREATE TABLE IF NOT EXISTS runtime_metrics_1m ("
        "bucket_ts REAL PRIMARY KEY, cpu_avg REAL NOT NULL, "
        "cpu_max REAL NOT NULL, memory_avg REAL NOT NULL, "
        "memory_max REAL NOT NULL, fps_avg REAL NOT NULL, "
        "fps_max REAL NOT NULL, flow_total REAL NOT NULL, "
        "samples INTEGER NOT NULL)",
        "CREATE INDEX IF NOT EXISTS metrics_1m_time_idx "
        "ON runtime_metrics_1m(bucket_ts)",
        # cpu (percent, 100 is all the cores) and memory (MB) of the redis
        # server of the run and of the cache redis server. a column is NULL
        # when that redis process could not be sampled
        "CREATE TABLE IF NOT EXISTS redis_metrics_1s ("
        "ts REAL PRIMARY KEY, run_cpu REAL, run_memory REAL, "
        "cache_cpu REAL, cache_memory REAL)",
        "CREATE TABLE IF NOT EXISTS redis_metrics_1m ("
        "bucket_ts REAL PRIMARY KEY, run_cpu REAL, run_memory REAL, "
        "cache_cpu REAL, cache_memory REAL)",
    )
    with connect_history(path) as connection:
        had_flow_interfaces_table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE name='flow_interfaces'"
        ).fetchone()
        for statement in statements:
            connection.execute(statement)
        # the interface each flow was seen on. the row of a flow is deleted
        # when the flow is deleted from flow_index
        connection.executescript(
            "CREATE TABLE IF NOT EXISTS flow_interfaces"
            "(uid TEXT PRIMARY KEY,interface TEXT NOT NULL);"
            "CREATE TRIGGER IF NOT EXISTS flow_interface_cleanup "
            "AFTER DELETE ON flow_index "
            "BEGIN DELETE FROM flow_interfaces WHERE uid=OLD.uid; END;"
        )
        if not had_flow_interfaces_table:
            # the table is new, so index all the flows again from the
            # first one to fill the interface of the old ones too
            connection.executemany(
                "INSERT OR REPLACE INTO metadata(key,value) VALUES (?,?)",
                [("flow_last_rowid", "0"), ("flow_last_uid", "")],
            )
        metric_columns = {
            str(row["name"])
            for row in connection.execute(
                "PRAGMA table_info(runtime_metrics_1s)"
            ).fetchall()
        }
        if "flow_delta" not in metric_columns:
            connection.execute(
                "ALTER TABLE runtime_metrics_1s "
                "ADD COLUMN flow_delta REAL NOT NULL DEFAULT 0"
            )
        flow_columns = {
            str(row["name"])
            for row in connection.execute(
                "PRAGMA table_info(flow_index)"
            ).fetchall()
        }
        if "source_packets" not in flow_columns:
            connection.execute(
                "ALTER TABLE flow_index ADD COLUMN source_packets "
                "INTEGER NOT NULL DEFAULT 0"
            )
            connection.execute(
                "UPDATE flow_index SET source_packets = packets"
            )
        error_event_columns = {
            str(row["name"])
            for row in connection.execute("PRAGMA table_info(error_events)")
        }
        if "source" not in error_event_columns:
            # name of the log file each event was read from. the events of
            # older dbs are all from errors.log, or from the old error.log
            connection.execute(
                "ALTER TABLE error_events "
                "ADD COLUMN source TEXT NOT NULL DEFAULT 'errors.log'"
            )
            connection.execute(
                "UPDATE error_events SET source='error.log' WHERE EXISTS "
                "(SELECT 1 FROM metadata "
                "WHERE key='error_log_name' AND value='error.log')"
            )
        if "time_source" not in error_event_columns:
            # where event_time came from: "logged" is the time written in
            # the log line, "observed" is when we read a line that has no
            # time, "unknown" is when we can't tell
            connection.execute(
                "ALTER TABLE error_events "
                "ADD COLUMN time_source TEXT NOT NULL DEFAULT 'logged'"
            )
        connection.execute(
            "INSERT OR REPLACE INTO metadata(key, value) VALUES (?, ?)",
            ("schema_version", "3"),
        )


@dataclass
class UnfinishedLogEvent:
    """
    A log event that HistoryCollector is still reading from a log file:
    the first line of the event and the lines after it that belong to it,
    like a traceback.

    It doesn't touch any db. HistoryCollector saves it in the error_events
    table of the web history db, <output_dir>/web_interface/history.sqlite.

    Why we need it:
        - an event can have many lines, and we only know it is complete
          when the next event starts.
        - the log is read in batches, so the rest of an event can arrive
          in a later read.

    How we use it:
        - HistoryCollector._save_new_log_events() creates one for each line
          that starts a new event, or loads the last saved event of the log to
          continue it.
        - _add_continuation_line() adds the next lines to it.
        - _save_unfinished_event() writes it to error_events when the
          next event starts and at the end of each read.
    """

    # unix time of the event
    event_time: float
    # the module that logged the event and the text after it, both from
    # the first line
    module: str
    message: str
    # the lines of the event as they are in the log, without newlines
    lines: list[str]
    # how many characters the lines have, to stop adding lines at
    # MAX_ERROR_EVENT_CHARS
    chars: int
    # where event_time came from: "logged", "observed" or "unknown", see
    # HistoryCollector._get_event_time()
    time_source: str = "logged"
    # id of the event in error_events, None until it is saved
    event_id: Optional[int] = None
    # True when there are lines that are not saved in error_events yet
    has_unsaved_lines: bool = False


class HistoryCollector:
    """Incrementally archive web indexes and operational measurements."""

    def __init__(
        self,
        output_dir: str,
        history_path: Path,
        redis_client: redis.Redis,
        root_pid: int,
        host_profiles_path: Optional[Path] = None,
        get_cache_redis_pid: Optional[Callable[[], int]] = None,
    ) -> None:
        """
        Initialize collector state.

        Parameters:
            output_dir: Current run output directory.
            history_path: Module-specific history database.
            redis_client: Current run Redis client.
            root_pid: Main Slips process identifier.
            host_profiles_path: the sqlite db with the saved names and MACs
                of hosts. the web interface module gives the path it got
                from db.get_host_profiles_db_path(). when not given it is
                <permanent_dir>/host_profiles/hosts.sqlite, which is only
                right when slips is running non stop.
            get_cache_redis_pid: returns the pid of the cache redis
                server, the one that all the slips runs on this machine
                share. the web interface module gives
                db.get_cache_redis_pid. when given, the cpu and memory of
                that redis server are sampled too.
        """
        self.output_dir = Path(output_dir)
        self.flows_path = self.output_dir / "databases" / "flows.sqlite"
        self.history_path = history_path
        self.redis = redis_client
        self.get_cache_redis_pid = get_cache_redis_pid
        self.root_pid = root_pid
        self.host_profiles_path = (
            host_profiles_path
            or Path(ConfigParser().permanent_dir())
            / "host_profiles"
            / "hosts.sqlite"
        )
        self._processes: Dict[int, psutil.Process] = {}
        # the main slips process, None if it is not running
        try:
            self._root_process = psutil.Process(root_pid)
        except psutil.Error:
            self._root_process = None
        # the redis server of this run, looked up again every
        # REDIS_PROCESS_CHECK_SECONDS
        self._redis_process: Optional[psutil.Process] = None
        # the cache redis server, looked up at the same time. stays None
        # when get_cache_redis_pid was not given
        self._cache_redis_process: Optional[psutil.Process] = None
        self._last_redis_process_check = -float("inf")
        # False when the last cpu and memory sample missed some process
        self._process_scope_complete = False
        self._last_flow_count: Optional[int] = None
        self._last_flow_check = time.monotonic()
        self._last_rollup = 0.0
        self._last_flow_reconcile = 0.0
        self._last_host_snapshot = 0.0
        self._detection_schema_ready = False
        self._redis_detection_backfill_complete = False
        initialize_history(self.history_path)

    @staticmethod
    def _metadata_get(
        connection: sqlite3.Connection, key: str, default: str = "0"
    ) -> str:
        """Read a collector checkpoint."""
        row = connection.execute(
            "SELECT value FROM metadata WHERE key = ?", (key,)
        ).fetchone()
        return str(row["value"]) if row else default

    @staticmethod
    def _metadata_set(
        connection: sqlite3.Connection, key: str, value: Any
    ) -> None:
        """Store a collector checkpoint."""
        connection.execute(
            "INSERT OR REPLACE INTO metadata(key, value) VALUES (?, ?)",
            (key, str(value)),
        )

    def record_backend_heartbeat(self, now: Optional[float] = None) -> float:
        """
        Record that the Slips-owned web collector is still alive.

        Parameters:
            now: Explicit Unix timestamp, or the current time when omitted.

        Returns:
            The heartbeat timestamp written to history.
        """
        heartbeat = time.time() if now is None else float(now)
        # the state of each interface slips captures from, as json
        try:
            network_states = self.redis.hgetall("network_states")
        except redis.RedisError:
            network_states = None
        has_network_states = (
            isinstance(network_states, dict) and network_states
        )
        # the network changes are always saved once after slips starts
        should_save_visits = not getattr(
            self, "_network_visits_initialized", False
        )
        with connect_history(self.history_path) as connection:
            self._metadata_set(connection, BACKEND_HEARTBEAT_KEY, heartbeat)
            self._metadata_set(connection, BACKEND_DISCONNECTED_KEY, 0)
            if has_network_states:
                saved_connections_json = self._metadata_get(
                    connection, NETWORK_SCOPES_KEY, "{}"
                )
                saved_connections = self._json_value(
                    saved_connections_json, {}
                )
                if not isinstance(saved_connections, dict):
                    saved_connections = {}
                connections = {}
                for interface, state_json in network_states.items():
                    interface_state = self._json_value(state_json, {})
                    if isinstance(interface_state, dict):
                        connections[interface] = (
                            find_current_connection_of_interface(
                                interface_state,
                                saved_connections.get(interface),
                            )
                        )
                connections_json = json.dumps(connections, sort_keys=True)
                if connections_json != saved_connections_json:
                    should_save_visits = True
                    self._metadata_set(
                        connection, NETWORK_SCOPES_KEY, connections_json
                    )
        if should_save_visits and has_network_states:
            # imported here because network_filter.py imports this file
            from modules.web_interface.network_filter import (
                save_network_changes,
            )

            for interface, state_json in network_states.items():
                interface_state = self._json_value(state_json, {})
                if isinstance(interface_state, dict):
                    save_network_changes(
                        self.history_path,
                        interface,
                        interface_state,
                        f"{self.output_dir}:{self.root_pid}",
                        saved_connections.get(interface),
                    )
            self._network_visits_initialized = True
        return heartbeat

    def mark_backend_disconnected(self, now: Optional[float] = None) -> float:
        """
        Mark a clean separation between the retained page and Slips backend.

        Parameters:
            now: Explicit Unix timestamp, or the current time when omitted.

        Returns:
            The disconnection timestamp written to history.
        """
        disconnected_at = time.time() if now is None else float(now)
        with connect_history(self.history_path) as connection:
            self._metadata_set(
                connection, BACKEND_DISCONNECTED_KEY, disconnected_at
            )
        return disconnected_at

    def index_new_flows(self) -> int:
        """
        Index one bounded batch of raw flows.

        Returns:
            Number of indexed rows.
        """
        if not self.flows_path.exists():
            return 0
        with connect_history(self.history_path) as history:
            last_rowid = int(
                self._metadata_get(history, "flow_last_rowid", "0")
            )
            last_uid = self._metadata_get(history, "flow_last_uid", "")
            try:
                source = sqlite3.connect(
                    f"file:{self.flows_path}?mode=ro",
                    uri=True,
                    timeout=5,
                )
                source.row_factory = sqlite3.Row
                if last_rowid:
                    last_indexed_flow = source.execute(
                        "SELECT uid FROM flows WHERE rowid = ?",
                        (last_rowid,),
                    ).fetchone()
                    if last_indexed_flow is None:
                        # the flow we stopped at was deleted. sqlite can
                        # give its rowid to a new flow, so start again
                        # from the first flow
                        last_rowid = 0
                    elif not last_uid:
                        # dbs of older versions didn't save the uid
                        self._metadata_set(
                            history, "flow_last_uid", last_indexed_flow["uid"]
                        )
                    elif last_indexed_flow["uid"] != last_uid:
                        # the rowid we stopped at now has another flow
                        last_rowid = 0
                rows = source.execute(
                    "SELECT rowid, uid, flow, label FROM flows "
                    "WHERE rowid > ? ORDER BY rowid LIMIT ?",
                    (last_rowid, FLOW_INDEX_BATCH_SIZE),
                ).fetchall()
                source.close()
            except sqlite3.Error:
                return 0
            indexed: List[tuple[Any, ...]] = []
            flow_interfaces: List[tuple[str, str]] = []
            for row in rows:
                try:
                    flow = json.loads(row["flow"])
                except (TypeError, ValueError):
                    continue
                indexed.append(
                    (
                        str(row["uid"]),
                        int(row["rowid"]),
                        float(flow.get("starttime") or 0),
                        str(flow.get("saddr") or ""),
                        str(flow.get("daddr") or ""),
                        str(flow.get("proto") or ""),
                        str(flow.get("appproto") or ""),
                        int(flow.get("bytes") or 0),
                        int(flow.get("pkts") or 0),
                        int(flow.get("spkts") or flow.get("pkts") or 0),
                        str(row["label"] or ""),
                    )
                )
                interface = str(flow.get("interface") or "")
                if flow.get("interface") == "default":
                    # "default" is what slips writes when the flow has no
                    # interface
                    interface = ""
                flow_interfaces.append((str(row["uid"]), interface))
            if indexed:
                history.executemany(
                    "INSERT OR REPLACE INTO flow_index "
                    "(uid, flow_rowid, event_time, src_ip, dst_ip, proto, "
                    "app_proto, bytes, packets, source_packets, label) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    indexed,
                )
                history.executemany(
                    "INSERT OR REPLACE INTO flow_interfaces(uid,interface) "
                    "VALUES (?,?)",
                    flow_interfaces,
                )
                self._save_source_hosts_of_flows(history, indexed)
            if rows:
                self._metadata_set(
                    history, "flow_last_rowid", rows[-1]["rowid"]
                )
                self._metadata_set(history, "flow_last_uid", rows[-1]["uid"])
            self._metadata_set(history, "flow_index_updated_at", time.time())
            return len(indexed)

    @staticmethod
    def _build_basic_host_snapshot(ip: str) -> str:
        """
        Returns the json saved in the host_snapshots table for a host we
        only know the IP of.

        Parameters:
            ip: a valid IP address.
        """
        if ipaddress.ip_address(ip).is_private:
            ip_scope = "local"
        else:
            ip_scope = "public"
        return json.dumps({"ip": ip, "scope": ip_scope})

    def _save_source_hosts_of_flows(
        self,
        history: sqlite3.Connection,
        indexed_flows: List[tuple[Any, ...]],
    ) -> None:
        """
        Adds the source IPs of the given flows to the host_snapshots table,
        so a host is listed in the web interface as soon as it has a flow.
        A host that is already in the table is not changed.

        Parameters:
            history: writable connection to the web history db.
            indexed_flows: the rows that were just added to flow_index. the
                3rd value of each row is the start time of the flow and the
                4th is its source IP.
        """
        newest_flow_time_of_ip: Dict[str, float] = {}
        for _, _, flow_start_time, source_ip, *_ in indexed_flows:
            try:
                source_address = ipaddress.ip_address(source_ip)
            except ValueError:
                continue
            if not math.isfinite(flow_start_time):
                continue
            # 0.0.0.0, :: and multicast addresses are not hosts
            if source_address.is_unspecified or source_address.is_multicast:
                continue
            newest_flow_time_of_ip[source_ip] = max(
                flow_start_time,
                newest_flow_time_of_ip.get(source_ip, flow_start_time),
            )
        history.executemany(
            "INSERT OR IGNORE INTO host_snapshots(ip,observed_at,data) "
            "VALUES (?,?,?)",
            [
                (ip, flow_time, self._build_basic_host_snapshot(ip))
                for ip, flow_time in newest_flow_time_of_ip.items()
            ],
        )

    def delete_index_of_deleted_flows(self) -> int:
        """
        Deletes from flow_index the flows that are no longer in the
        flows.sqlite of the run, because slips deleted them there. Checks
        FLOW_RECONCILE_BATCH_SIZE rows of flow_index in each call and
        continues from where the last call stopped. After the last row it
        starts again from the first one.

        Returns:
            number of rows deleted from flow_index in this call. 0 when
            flows.sqlite doesn't exist or can't be read.
        """
        if not self.flows_path.exists():
            return 0
        with connect_history(self.history_path) as history:
            last_checked_uid = self._metadata_get(
                history, "flow_reconcile_last_uid", ""
            )
            indexed_flow_rows = history.execute(
                "SELECT uid FROM flow_index WHERE uid > ? "
                "ORDER BY uid LIMIT ?",
                (last_checked_uid, FLOW_RECONCILE_BATCH_SIZE),
            ).fetchall()
            if not indexed_flow_rows:
                # all the rows were checked, start over in the next call
                self._metadata_set(history, "flow_reconcile_last_uid", "")
                return 0
            indexed_uids = [str(row["uid"]) for row in indexed_flow_rows]
            try:
                stored_uids = self._get_uids_stored_in_flows_db(indexed_uids)
            except sqlite3.Error:
                return 0
            deleted_uids = [
                uid for uid in indexed_uids if uid not in stored_uids
            ]
            if deleted_uids:
                placeholders = ",".join("?" for _ in deleted_uids)
                history.execute(
                    f"DELETE FROM flow_index WHERE uid IN ({placeholders})",
                    deleted_uids,
                )
            self._metadata_set(
                history, "flow_reconcile_last_uid", indexed_uids[-1]
            )
            return len(deleted_uids)

    def _get_uids_stored_in_flows_db(self, uids: List[str]) -> set[str]:
        """
        Returns which of the given flows are still in the flows.sqlite of
        the run. Raises sqlite3.Error when it can't be read.

        Parameters:
            uids: uids of the flows to look for.
        """
        placeholders = ",".join("?" for _ in uids)
        with sqlite3.connect(
            f"file:{self.flows_path}?mode=ro",
            uri=True,
            timeout=5,
        ) as flows_db:
            return {
                str(flow_row[0])
                for flow_row in flows_db.execute(
                    f"SELECT uid FROM flows WHERE uid IN ({placeholders})",
                    uids,
                ).fetchall()
            }

    def _find_cache_redis_server_process(self) -> Optional[psutil.Process]:
        """
        Finds the process of the cache redis server, so its cpu and memory
        can be sampled.

        Returns:
            the process of the cache redis server. None when redis doesn't
            answer, doesn't tell its pid, or no process with that pid can
            be read.
        """
        try:
            redis_pid = int(self.get_cache_redis_pid())
            if redis_pid > 0:
                return psutil.Process(redis_pid)
        except (
            redis.RedisError,
            psutil.Error,
            KeyError,
            TypeError,
            ValueError,
        ):
            pass
        return None

    def _live_processes(self) -> List[psutil.Process]:
        """
        Returns the processes of this run: the main slips process, the
        redis server of the run, the cache redis server (when the
        collector was given a client for it), and all their children (zeek
        is one of them).

        Returns:
            the processes that are running. self._process_scope_complete is
            set to False when some of them could not be read, so the cpu
            and memory numbers of this sample are lower than the real ones.
        """
        self._process_scope_complete = True
        slips_process = self._root_process
        try:
            is_slips_running = (
                slips_process is not None and slips_process.is_running()
            )
        except psutil.Error:
            is_slips_running = False
        if not is_slips_running:
            self._process_scope_complete = False
            return []
        now = time.monotonic()
        if now - self._last_redis_process_check >= REDIS_PROCESS_CHECK_SECONDS:
            self._last_redis_process_check = now
            try:
                redis_server_info = self.redis.info("server")
                redis_pid = int(redis_server_info["process_id"])
                if redis_pid > 0:
                    self._redis_process = psutil.Process(redis_pid)
                else:
                    self._redis_process = None
            except (
                redis.RedisError,
                psutil.Error,
                KeyError,
                TypeError,
                ValueError,
            ):
                self._redis_process = None
            if self.get_cache_redis_pid is not None:
                self._cache_redis_process = (
                    self._find_cache_redis_server_process()
                )
        parent_processes = [slips_process]
        if self._redis_process is not None:
            parent_processes.append(self._redis_process)
        else:
            self._process_scope_complete = False
        if self.get_cache_redis_pid is not None:
            if self._cache_redis_process is not None:
                parent_processes.append(self._cache_redis_process)
            else:
                self._process_scope_complete = False
        unique: Dict[int, psutil.Process] = {}
        for parent_process in parent_processes:
            try:
                if (
                    not parent_process.is_running()
                    or parent_process.status() == psutil.STATUS_ZOMBIE
                ):
                    self._process_scope_complete = False
                    continue
                unique[parent_process.pid] = parent_process
                child_processes = parent_process.children(recursive=True)
            except psutil.Error:
                self._process_scope_complete = False
                continue
            for process in child_processes:
                try:
                    if (
                        process.is_running()
                        and process.status() != psutil.STATUS_ZOMBIE
                    ):
                        unique[process.pid] = process
                except psutil.AccessDenied:
                    self._process_scope_complete = False
                except psutil.Error:
                    continue
        return list(unique.values())

    @staticmethod
    def _get_usage_of_process(
        process: Optional[psutil.Process],
        usage_of_pid: Dict[int, tuple[float, float]],
    ) -> tuple[Optional[float], Optional[float]]:
        """
        Returns the cpu and memory that were just sampled for the given
        process. used to save what each redis server uses on its own.

        Parameters:
            process: the process of a redis server, None if it was not
                found.
            usage_of_pid: pid -> (cpu percent, memory in MB) of the
                processes that were sampled this time.

        Returns:
            (cpu percent where 100 is all the cores, memory in MB).
            (None, None) when the process is None or was not sampled.
        """
        if not process:
            return None, None
        return usage_of_pid.get(process.pid, (None, None))

    def sample_metrics(self) -> None:
        """Persist one CPU, memory, and profiler throughput sample."""
        cpu_total = 0.0
        memory_bytes = 0
        live_pids = set()
        # pid -> (cpu percent, memory in MB) of each process of this sample
        usage_of_pid: Dict[int, tuple[float, float]] = {}
        # psutil counts 100% for each core, we want 100% to be all the cores
        cpu_count = max(psutil.cpu_count() or 1, 1)
        for process in self._live_processes():
            live_pids.add(process.pid)
            # cpu_percent() compares with the last call on the same object,
            # so reuse the one of the last sample. a pid that now belongs
            # to another process gets a new object
            cached = self._processes.get(process.pid)
            if cached is None or cached != process:
                cached = process
                self._processes[process.pid] = process
            try:
                with cached.oneshot():
                    process_cpu = cached.cpu_percent(interval=None)
                    process_memory_bytes = cached.memory_info().rss
                    cpu_total += process_cpu
                    memory_bytes += process_memory_bytes
                    usage_of_pid[process.pid] = (
                        process_cpu / cpu_count,
                        process_memory_bytes / 1024 / 1024,
                    )
            except psutil.AccessDenied:
                self._process_scope_complete = False
            except psutil.Error:
                continue
        self._processes = {
            pid: process
            for pid, process in self._processes.items()
            if pid in live_pids
        }
        cpu_percent = cpu_total / cpu_count
        run_redis_usage = self._get_usage_of_process(
            self._redis_process, usage_of_pid
        )
        cache_redis_usage = self._get_usage_of_process(
            self._cache_redis_process, usage_of_pid
        )
        total_memory = max(psutil.virtual_memory().total, 1)
        try:
            current_count = int(
                self.redis.get("processed_flows_by_profiler_so_far") or 0
            )
        except (redis.RedisError, TypeError, ValueError):
            current_count = self._last_flow_count or 0
        now_monotonic = time.monotonic()
        elapsed = max(now_monotonic - self._last_flow_check, 0.001)
        flow_delta = 0.0
        flows_per_second = 0.0
        if self._last_flow_count is not None:
            flow_delta = max(current_count - self._last_flow_count, 0)
            flows_per_second = flow_delta / elapsed
        self._last_flow_count = current_count
        self._last_flow_check = now_monotonic
        sampled_at = time.time()
        with connect_history(self.history_path) as connection:
            # the last sample, read by the web interface to show what
            # slips is using now. "complete" is False when some process
            # could not be read
            self._metadata_set(
                connection,
                RUNTIME_RESOURCES_KEY,
                json.dumps(
                    {
                        "sampled_at": sampled_at,
                        "root_pid": self.root_pid,
                        "cpu_percent": cpu_percent,
                        "memory_percent": memory_bytes / total_memory * 100,
                        "memory_bytes": memory_bytes,
                        "total_memory_bytes": total_memory,
                        "cpu_count": cpu_count,
                        "process_count": len(live_pids),
                        "complete": self._process_scope_complete,
                    }
                ),
            )
            connection.execute(
                "INSERT OR REPLACE INTO runtime_metrics_1s "
                "(ts, cpu_percent, memory_mb, flows_per_second, flow_delta) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    sampled_at,
                    cpu_percent,
                    memory_bytes / 1024 / 1024,
                    flows_per_second,
                    flow_delta,
                ),
            )
            connection.execute(
                "INSERT OR REPLACE INTO redis_metrics_1s "
                "(ts,run_cpu,run_memory,cache_cpu,cache_memory) "
                "VALUES (?,?,?,?,?)",
                (sampled_at, *run_redis_usage, *cache_redis_usage),
            )

    @staticmethod
    def _error_timestamp(date: str, clock: str) -> float:
        """Convert a Slips log timestamp to Unix time."""
        try:
            return datetime.fromisoformat(
                f"{date.replace('/', '-')} {clock}"
            ).timestamp()
        except ValueError:
            return 0.0

    @staticmethod
    def _save_log_event(
        connection: sqlite3.Connection,
        event_id: Optional[int],
        event_time: float,
        module: str,
        message: str,
        event_text: str,
        log_name: str = "errors.log",
        time_source: str = "logged",
    ) -> int:
        """
        Saves a log event in the error_events table. An event that is
        already saved only gets its text replaced. That is how lines are
        added to an event that continues in a later read of the log.

        Parameters:
            connection: writable connection to the web history db.
            event_id: id of the event if it was saved before, None for a
                new event.
            event_time: unix time of the event.
            module: the module that logged it, from its first line.
            message: the text of its first line, after the module.
            event_text: all the lines of the event as they are in the log,
                joined with newlines.
            log_name: name of the log file the event was read from.
            time_source: "logged" when event_time is the time written in
                the log line, "observed" when it is the time we read a line
                that has no time, "unknown" when we can't tell.

        Returns:
            id of the event in error_events.
        """
        if event_id is not None:
            connection.execute(
                "UPDATE error_events SET line = ? WHERE id = ?",
                (event_text, event_id),
            )
            return event_id
        cursor = connection.execute(
            "INSERT INTO error_events "
            "(event_time, module, message, line, source, time_source) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (event_time, module, message, event_text, log_name, time_source),
        )
        return int(cursor.lastrowid)

    @staticmethod
    def _get_event_ids_by_first_line(
        connection: sqlite3.Connection, log_name: str
    ) -> dict[str, deque[Optional[int]]]:
        """
        Returns the events already saved from a log file, grouped by their
        first line.

        Parameters:
            connection: connection to the web history db.
            log_name: name of the log file the events were read from.

        Returns:
            first line of an event -> the ids of the saved events that
            start with that line, oldest first. an event that already has
            more than 1 line has None in place of its id, it needs no more
            lines.
        """
        event_ids_by_first_line: dict[str, deque[Optional[int]]] = defaultdict(
            deque
        )
        for event_row in connection.execute(
            "SELECT id, line FROM error_events WHERE source=? ORDER BY id",
            (log_name,),
        ):
            event_text = str(event_row["line"])
            first_line = event_text.split("\n", 1)[0]
            if "\n" in event_text:
                event_id = None
            else:
                event_id = int(event_row["id"])
            event_ids_by_first_line[first_line].append(event_id)
        return event_ids_by_first_line

    @staticmethod
    def _save_lines_of_old_event(
        connection: sqlite3.Connection,
        event_id: Optional[int],
        event_lines: list[str],
    ) -> int:
        """
        Saves the lines that were found after the first line of an event
        that was saved with its first line only.

        Parameters:
            connection: writable connection to the web history db.
            event_id: id of the saved event, None when the lines are not of
                an event that needs them.
            event_lines: the first line of the event and the lines after
                it.

        Returns:
            1 if the event was updated, 0 if there was nothing to add.
        """
        if event_id is None or len(event_lines) < 2:
            return 0
        connection.execute(
            "UPDATE error_events SET line = ? WHERE id = ?",
            ("\n".join(event_lines), event_id),
        )
        return 1

    @staticmethod
    def _add_missing_lines_to_old_error_events(
        connection: sqlite3.Connection, error_path: Path
    ) -> int:
        """
        Older versions saved only the first line of each error. This reads
        the whole error log once and adds the lines that follow each error
        (like its traceback) to the event that was saved for it.

        Parameters:
            connection: writable connection to the web history db.
            error_path: errors.log (or the old error.log) of this run.

        Returns:
            number of saved events that got their missing lines.
        """
        event_ids_by_first_line = (
            HistoryCollector._get_event_ids_by_first_line(
                connection, error_path.name
            )
        )
        if not event_ids_by_first_line:
            return 0

        fixed_events = 0
        event_id: Optional[int] = None
        event_lines: list[str] = []
        event_chars = 0
        try:
            with error_path.open(
                "r", encoding="utf-8", errors="replace"
            ) as error_log:
                for line in error_log:
                    stripped_line = line.rstrip()
                    if ERROR_LINE.match(stripped_line):
                        # a new event starts, so the one before it is done
                        fixed_events += (
                            HistoryCollector._save_lines_of_old_event(
                                connection, event_id, event_lines
                            )
                        )
                        saved_event_ids = event_ids_by_first_line.get(
                            stripped_line
                        )
                        event_id = None
                        if saved_event_ids:
                            event_id = saved_event_ids.popleft()
                        event_lines = []
                        if event_id is not None:
                            event_lines = [stripped_line]
                        event_chars = len(stripped_line)
                    elif event_id is not None:
                        if event_chars < MAX_ERROR_EVENT_CHARS:
                            continuation = line.rstrip("\r\n")
                            event_lines.append(continuation)
                            event_chars += len(continuation) + 1
        except OSError:
            return fixed_events
        fixed_events += HistoryCollector._save_lines_of_old_event(
            connection, event_id, event_lines
        )
        return fixed_events

    def tail_errors(self) -> int:
        """
        Archive newly appended module log events.

        Returns:
            Number of archived events.
        """
        canonical = self.output_dir / "errors.log"
        legacy = self.output_dir / "error.log"
        error_path = canonical if canonical.exists() else legacy
        return self._save_new_log_events(error_path)

    def save_new_slips_log_events(self) -> int:
        """
        Saves the new lines of slips.log as events in the web history db.
        The lines the web interface doesn't need are skipped, see
        SLIPS_LOG_NOISE.

        Returns:
            number of new events found in this call.
        """
        return self._save_new_log_events(self.output_dir / "slips.log")

    def _save_new_log_events(self, log_path: Path) -> int:
        """
        Reads the new lines of a log file and saves them as events in the
        error_events table of the web history db. A line that starts with
        a time and a module starts a new event, and the lines after it
        (like a traceback) are added to that event.

        Reads at most FLOW_INDEX_BATCH_SIZE lines in each call and saves
        where it stopped, so the next call continues from there. Starts
        again from the beginning of the file when the log was rotated.

        Parameters:
            log_path: the log to read: errors.log (or the old error.log)
                or slips.log of this run.

        Returns:
            number of new events found in this call. 0 when the log
            doesn't exist or can't be read.
        """
        if not log_path.exists():
            return 0
        log_name = log_path.name
        is_slips_log = log_name == "slips.log"
        with connect_history(self.history_path) as connection:
            if not is_slips_log:
                self._add_missing_lines_to_old_error_events_once(
                    connection, log_path
                )
            try:
                offset, initial_size = self._get_log_read_position(
                    connection, log_path
                )
            except OSError:
                return 0
            unfinished_event = None
            if offset:
                unfinished_event = self._load_last_saved_event(
                    connection, log_name
                )
            try:
                new_offset, unfinished_event, new_event_count = (
                    self._read_new_log_lines(
                        connection,
                        log_path,
                        offset,
                        initial_size,
                        unfinished_event,
                    )
                )
            except OSError:
                return 0
            self._save_unfinished_event(connection, unfinished_event, log_name)
            last_event_id = 0
            if unfinished_event is not None:
                last_event_id = unfinished_event.event_id or 0
            self._metadata_set(
                connection, f"error_last_event_id:{log_name}", last_event_id
            )
            self._metadata_set(
                connection, f"error_offset:{log_name}", new_offset
            )
            if not is_slips_log:
                self._metadata_set(connection, "error_log_name", log_name)
            return new_event_count

    def _add_missing_lines_to_old_error_events_once(
        self, connection: sqlite3.Connection, error_path: Path
    ) -> None:
        """
        Calls _add_missing_lines_to_old_error_events() the first time an error
        log is read, and marks it as done in the metadata table so it never
        runs again for that log.

        Parameters:
            connection: writable connection to the web history db.
            error_path: errors.log (or the old error.log) of this run.
        """
        done_key = f"error_multiline_backfilled:{error_path.name}"
        if self._metadata_get(connection, done_key, "0") == "1":
            return
        self._add_missing_lines_to_old_error_events(connection, error_path)
        self._metadata_set(connection, done_key, 1)

    def _get_log_read_position(
        self, connection: sqlite3.Connection, log_path: Path
    ) -> tuple[int, int]:
        """
        Returns where to continue reading a log file from. Goes back to the
        beginning when the log was rotated, which means the file is now
        smaller than where we stopped, or it is a new file with the same
        name. Raises OSError when the file can't be checked.

        Parameters:
            connection: writable connection to the web history db, where
                the position is saved in the metadata table.
            log_path: the log file.

        Returns:
            (position in the file to continue reading from, size of the
            file in bytes the first time we read it). the lines before
            that size were written before we started watching the log.
        """
        log_name = log_path.name
        offset = int(
            self._metadata_get(connection, f"error_offset:{log_name}", "0")
        )
        log_stat = log_path.stat()
        inode_key = f"error_inode:{log_name}"
        inode = f"{log_stat.st_dev}:{log_stat.st_ino}"
        initial_size_key = f"log_initial_size:{log_name}"
        was_log_rotated = (
            log_stat.st_size < offset
            or self._metadata_get(connection, inode_key, inode) != inode
        )
        if was_log_rotated:
            offset = 0
            # we saw this file from its first line
            self._metadata_set(connection, initial_size_key, 0)
        self._metadata_set(connection, inode_key, inode)
        initial_size = int(
            self._metadata_get(
                connection, initial_size_key, str(log_stat.st_size)
            )
        )
        self._metadata_set(connection, initial_size_key, initial_size)
        return offset, initial_size

    def _load_last_saved_event(
        self, connection: sqlite3.Connection, log_name: str
    ) -> Optional[UnfinishedLogEvent]:
        """
        Returns the last event that was saved from a log file, so the lines
        read next can be added to it if they are still part of it.

        Parameters:
            connection: connection to the web history db.
            log_name: name of the log file.

        Returns:
            the event, or None when the last read didn't end inside an
            event we keep.
        """
        saved_event_id = self._metadata_get(
            connection, f"error_last_event_id:{log_name}", ""
        )
        last_event_id = int(saved_event_id or 0)
        if not saved_event_id:
            # dbs of older versions didn't save the id, so take the newest
            # event of this log
            newest_event_row = connection.execute(
                "SELECT id FROM error_events "
                "WHERE source=? ORDER BY id DESC LIMIT 1",
                (log_name,),
            ).fetchone()
            if newest_event_row:
                last_event_id = int(newest_event_row["id"])
            else:
                last_event_id = 0
        event_row = connection.execute(
            "SELECT id, event_time, module, message, line, time_source "
            "FROM error_events WHERE id = ? AND source = ?",
            (last_event_id, log_name),
        ).fetchone()
        if event_row is None:
            return None
        event_text = str(event_row["line"])
        return UnfinishedLogEvent(
            event_time=float(event_row["event_time"]),
            module=str(event_row["module"]),
            message=str(event_row["message"]),
            lines=event_text.split("\n"),
            chars=len(event_text),
            time_source=str(event_row["time_source"]),
            event_id=int(event_row["id"]),
            has_unsaved_lines=False,
        )

    def _read_new_log_lines(
        self,
        connection: sqlite3.Connection,
        log_path: Path,
        offset: int,
        initial_size: int,
        unfinished_event: Optional[UnfinishedLogEvent],
    ) -> tuple[int, Optional[UnfinishedLogEvent], int]:
        """
        Reads up to FLOW_INDEX_BATCH_SIZE complete lines of a log file and
        saves the events that end in them. Raises OSError when the file
        can't be read.

        Parameters:
            connection: writable connection to the web history db.
            log_path: the log file.
            offset: position in the file to start reading from.
            initial_size: size of the file in bytes the first time we read
                it.
            unfinished_event: the event the first lines may belong to, or
                None.

        Returns:
            (position to continue from next time, the event the next lines
            may belong to or None, number of new events found).
        """
        new_offset = offset
        new_event_count = 0
        with log_path.open(
            "r", encoding="utf-8", errors="replace"
        ) as log_file:
            log_file.seek(offset)
            for _ in range(FLOW_INDEX_BATCH_SIZE):
                line_start = log_file.tell()
                line = log_file.readline()
                if not line:
                    break
                if not line.endswith("\n"):
                    # slips is still writing this line, read it next time
                    new_offset = line_start
                    break
                new_offset = log_file.tell()
                # lines that were in the log before we first read it
                is_old_line = line_start < initial_size
                unfinished_event, is_new_event = self._add_log_line_to_events(
                    connection,
                    log_path.name,
                    line,
                    is_old_line,
                    unfinished_event,
                )
                if is_new_event:
                    new_event_count += 1
        return new_offset, unfinished_event, new_event_count

    def _add_log_line_to_events(
        self,
        connection: sqlite3.Connection,
        log_name: str,
        line: str,
        is_old_line: bool,
        unfinished_event: Optional[UnfinishedLogEvent],
    ) -> tuple[Optional[UnfinishedLogEvent], bool]:
        """
        Handles 1 complete line of a log. A line that starts a new event
        saves the event before it and becomes the new unfinished event.
        Any other line is added to the unfinished event.

        Parameters:
            connection: writable connection to the web history db.
            log_name: name of the log file being read.
            line: the line, with its newline.
            is_old_line: True if the line was already in the log the first
                time we read it, so we can't know when it was written.
            unfinished_event: the event the lines before this one belong
                to, or None.

        Returns:
            (the event the next line may belong to or None, True if this
            line started a new event that we keep).
        """
        is_slips_log = log_name == "slips.log"
        stripped_line = line.rstrip()
        if is_slips_log:
            stripped_line = ANSI_ESCAPE.sub("", stripped_line)
        header_match = self._find_event_header(stripped_line, is_slips_log)
        if header_match is None:
            self._add_continuation_line(
                unfinished_event, line, stripped_line, is_slips_log
            )
            return unfinished_event, False
        # a new event starts here, so the one before it is complete
        self._save_unfinished_event(connection, unfinished_event, log_name)
        message = header_match.group("message")
        if is_slips_log and SLIPS_LOG_NOISE.search(message):
            # the lines after an event we skip are skipped with it
            return None, False
        event_time, time_source = self._get_event_time(
            header_match, is_old_line
        )
        new_event = UnfinishedLogEvent(
            event_time=event_time,
            module=header_match.group("module"),
            message=message,
            lines=[line.rstrip()],
            chars=len(stripped_line),
            time_source=time_source,
            event_id=None,
            has_unsaved_lines=True,
        )
        return new_event, True

    @staticmethod
    def _find_event_header(
        stripped_line: str, is_slips_log: bool
    ) -> Optional[re.Match[str]]:
        """
        Checks if a log line is the first line of a new event.

        Parameters:
            stripped_line: the line without the newline, and without the
                colour codes for slips.log.
            is_slips_log: True for slips.log, where some lines have no
                time or no module.

        Returns:
            the match of the line, with the groups "module" and "message".
            a match of ERROR_LINE also has "date" and "clock". None if the
            line is not the start of an event.
        """
        header_match = ERROR_LINE.match(stripped_line)
        if header_match or not is_slips_log:
            return header_match
        # "[Module] text" with no time
        header_match = MODULE_LINE.match(stripped_line)
        if header_match:
            return header_match
        # text printed with no module, it is from the main process
        if re.match(r"^(?:Warning|Error|Traceback)\b", stripped_line):
            return MODULE_LINE.match(f"[{Modules.MAIN.value}] {stripped_line}")
        return None

    def _get_event_time(
        self, header_match: re.Match[str], is_old_line: bool
    ) -> tuple[float, str]:
        """
        Returns the time of the event that starts at a log line.

        Parameters:
            header_match: the match of the line, from _find_event_header().
            is_old_line: True if the line was already in the log the first
                time we read it.

        Returns:
            (unix time, where that time came from). "logged" is the time
            written in the line. a line with no time gets the current
            time: "observed" if we read it right after it was written,
            "unknown" if it is an old line or its time can't be read.
        """
        if header_match.re is ERROR_LINE:
            logged_time = self._error_timestamp(
                header_match.group("date"), header_match.group("clock")
            )
            if logged_time:
                return logged_time, "logged"
            return time.time(), "unknown"
        if is_old_line:
            return time.time(), "unknown"
        return time.time(), "observed"

    @staticmethod
    def _add_continuation_line(
        unfinished_event: Optional[UnfinishedLogEvent],
        line: str,
        stripped_line: str,
        is_slips_log: bool,
    ) -> None:
        """
        Adds a line that doesn't start an event to the event before it.
        The line is dropped when there is no event to add it to, when the
        event already has MAX_ERROR_EVENT_CHARS, or when it is one of the
        slips.log lines we skip.

        Parameters:
            unfinished_event: the event the line belongs to, or None.
            line: the line as it is in the log, with its newline.
            stripped_line: the line without the newline, and without the
                colour codes for slips.log.
            is_slips_log: True when the line is from slips.log.
        """
        if unfinished_event is None:
            return
        if unfinished_event.chars >= MAX_ERROR_EVENT_CHARS:
            return
        if is_slips_log and SLIPS_LOG_NOISE.search(stripped_line):
            return
        continuation = line.rstrip("\r\n")
        unfinished_event.lines.append(continuation)
        unfinished_event.chars += len(continuation) + 1
        unfinished_event.has_unsaved_lines = True

    def _save_unfinished_event(
        self,
        connection: sqlite3.Connection,
        unfinished_event: Optional[UnfinishedLogEvent],
        log_name: str,
    ) -> None:
        """
        Saves an event in the error_events table if it has lines that were
        not saved yet, and keeps the id it got in the event.

        Parameters:
            connection: writable connection to the web history db.
            unfinished_event: the event to save, or None.
            log_name: name of the log file the event was read from.
        """
        if unfinished_event is None:
            return
        if not unfinished_event.has_unsaved_lines:
            return
        unfinished_event.event_id = self._save_log_event(
            connection,
            unfinished_event.event_id,
            unfinished_event.event_time,
            unfinished_event.module,
            unfinished_event.message,
            "\n".join(unfinished_event.lines),
            log_name,
            unfinished_event.time_source,
        )
        unfinished_event.has_unsaved_lines = False

    def snapshot_hosts(self) -> int:
        """
        Persist last-known Redis identity data for active profiles.

        Returns:
            Number of host snapshots written.
        """
        try:
            profiles = self.redis.zrange("profiles", 0, -1)
            identity_pipeline = self.redis.pipeline(transaction=False)
            for profile_id in profiles:
                ip = str(profile_id).removeprefix("profile_")
                identity_pipeline.hgetall(profile_id)
                identity_pipeline.hget("DNSresolution", ip)
                identity_pipeline.zrange(f"tws{profile_id}", -1, -1)
            identity_values = identity_pipeline.execute() if profiles else []
        except redis.RedisError:
            return 0

        profile_data: List[tuple[str, Dict[str, Any], Any, str]] = []
        for index, profile_id in enumerate(profiles):
            ip = str(profile_id).removeprefix("profile_")
            fields = identity_values[index * 3] or {}
            if not isinstance(fields, dict):
                fields = {}
            dns = identity_values[index * 3 + 1]
            tw_values = identity_values[index * 3 + 2] or []
            twid = str(tw_values[0]) if tw_values else ""
            profile_data.append((ip, fields, dns, twid))

        accumulated_scores: Dict[str, float] = {}
        risk_weight = 0.32
        try:
            score_pipeline = self.redis.pipeline(transaction=False)
            for ip, _, _, twid in profile_data:
                score_pipeline.zscore(
                    "accumulated_threat_levels", f"profile_{ip}_{twid}"
                )
            score_values = score_pipeline.execute()
            accumulated_scores = {
                ip: float(value or 0)
                for (ip, _, _, _), value in zip(profile_data, score_values)
            }
            risk_weight = float(
                self.redis.hget(
                    "max_risk_weight_of_all_profiles", "risk_weight"
                )
                or risk_weight
            )
        except (redis.RedisError, TypeError, ValueError):
            pass

        saved_identities = self._read_saved_host_identities(profile_data)

        rows: List[tuple[Any, ...]] = []
        observed_at = time.time()
        for ip, fields, dns, twid in profile_data:
            try:
                scope = (
                    "local"
                    if ipaddress.ip_address(ip).is_private
                    else "public"
                )
            except ValueError:
                scope = "special"
            # the name and MAC saved in the hosts db are used before the
            # ones redis has
            saved_identity = saved_identities.get(ip, {})
            hostname = saved_identity.get("name")
            if not hostname:
                if saved_identity.get("identity_changed"):
                    # more than 1 device used this IP, so the name redis
                    # has can be of another device
                    hostname = ""
                else:
                    hostname = fields.get("host_name", "")
            data = {
                "ip": ip,
                "scope": scope,
                "hostname": hostname,
                "hostname_source": saved_identity.get("source", ""),
                "mac": saved_identity.get("mac") or fields.get("MAC", ""),
                "mac_vendor": fields.get("MAC_vendor", ""),
                "threat_level": fields.get("threat_level", "info"),
                "max_threat_level": fields.get("max_threat_level", "info"),
                # An observed L2 MAC can be a router/next-hop MAC for many
                # unrelated remote addresses. Host workspaces are therefore
                # deliberately profile-IP-specific.
                "all_ips": [ip],
                "dns": self._json_value(dns, {}),
                "alert_score_twid": twid,
                "accumulated_threat_level": accumulated_scores.get(ip, 0),
                "accumulated_ratl": accumulated_scores.get(ip, 0)
                * risk_weight,
                "risk_weight": risk_weight,
            }
            rows.append((ip, observed_at, json.dumps(data)))
        if rows:
            with connect_history(self.history_path) as connection:
                connection.executemany(
                    "INSERT OR REPLACE INTO host_snapshots "
                    "(ip, observed_at, data) VALUES (?, ?, ?)",
                    rows,
                )
        self.restore_hosts_from_detections(self.history_path, self.flows_path)
        self._last_host_snapshot = observed_at
        return len(rows)

    def _read_saved_host_identities(
        self, profile_data: List[tuple[str, Dict[str, Any], Any, str]]
    ) -> Dict[str, Dict[str, Any]]:
        """
        Reads the name and MAC that slips saved for each host in the hosts
        db (self.host_profiles_path), for the networks slips is connected
        to now. They are kept between runs, what redis has is not.

        Parameters:
            profile_data: (ip, redis fields of the profile, dns, time
                window) of each host.

        Returns:
            ip -> dict with "name", "source" (where the name came from),
            "mac", and "identity_changed" when more than 1 device used the
            IP. {} when the hosts db can't be read.
        """
        try:
            network_states = self.redis.hgetall("network_states")
        except redis.RedisError:
            network_states = {}
        if not isinstance(network_states, dict):
            network_states = {}
        interface_states = []
        for state_json in network_states.values():
            interface_state = self._json_value(state_json, {})
            if isinstance(interface_state, dict):
                interface_states.append(interface_state)
        run_name = f"{self.output_dir}:{self.root_pid}"
        network_ids = [
            HostProfileStore.build_network_id(interface_state, run_name)
            for interface_state in interface_states
        ]
        # hosts seen when the router was unknown are saved under the run
        network_ids.append(f"run:{run_name}")
        try:
            return run_read_only_host_profiles_query(
                HostProfileStore.get_identities_of_ips,
                self.host_profiles_path,
                [ip for ip, _, _, _ in profile_data],
                network_ids,
                {
                    ip: fields.get("MAC", "")
                    for ip, fields, _, _ in profile_data
                },
            )
        except (OSError, sqlite3.Error):
            return {}

    @classmethod
    def restore_hosts_from_detections(
        cls, history_path: Path, sqlite_path: Path, complete: bool = False
    ) -> int:
        """
        Adds the hosts that have evidence or alerts in the flows.sqlite of
        the run to the host_snapshots table of the web history db. This
        way the web interface still lists them when redis no longer has
        their profiles, for example after slips was restarted. The last
        evidence and alert read are saved in the metadata table, so each
        one is read once.

        Parameters:
            history_path: the web history db.
            sqlite_path: flows.sqlite of the run. it is only read.
            complete: True to read all the evidence and alerts now, which
                is what the web interface does when it starts. False to
                read 1 batch of FLOW_INDEX_BATCH_SIZE rows of each table.

        Returns:
            number of evidence and alert rows read in this call, also
            counting the rows of hosts that were already saved.
        """
        if not sqlite_path.exists():
            return 0
        flows_db_stat = sqlite_path.stat()
        flows_db_id = f"{flows_db_stat.st_dev}:{flows_db_stat.st_ino}"
        rows_read = 0
        with (
            sqlite3.connect(
                f"file:{sqlite_path}?mode=ro", uri=True, timeout=5
            ) as flows_db,
            connect_history(history_path) as history,
        ):
            flows_db.row_factory = sqlite3.Row
            has_no_hosts = not history.execute(
                "SELECT 1 FROM host_snapshots LIMIT 1"
            ).fetchone()
            # with no host saved at all, read every evidence and alert again
            must_start_over = has_no_hosts and complete
            for inventory_source in HOST_INVENTORY_SOURCES:
                rows_read += cls._restore_hosts_of_table(
                    flows_db,
                    history,
                    flows_db_id,
                    inventory_source,
                    must_start_over,
                    complete,
                )
        return rows_read

    @classmethod
    def _restore_hosts_of_table(
        cls,
        flows_db: sqlite3.Connection,
        history: sqlite3.Connection,
        flows_db_id: str,
        inventory_source: tuple[str, str, str, str],
        must_start_over: bool,
        complete: bool,
    ) -> int:
        """
        Adds the hosts of the rows of 1 table (evidence or alerts) that
        were not read yet to host_snapshots, and saves the last row read.

        Parameters:
            flows_db: read-only connection to the flows.sqlite of the run.
            history: writable connection to the web history db.
            flows_db_id: device and inode of flows.sqlite, to notice when
                it is replaced by another file.
            inventory_source: (table, id column, column with the IP of the
                host, time column), one of HOST_INVENTORY_SOURCES.
            must_start_over: True to read the table from its first row.
            complete: True to read all the rows, False to read 1 batch of
                FLOW_INDEX_BATCH_SIZE rows.

        Returns:
            number of rows read. 0 when the table doesn't exist or doesn't
            have the columns we need.
        """
        table, id_column, ip_column, time_column = inventory_source
        table_columns = {
            str(column_row[1])
            for column_row in flows_db.execute(f"PRAGMA table_info({table})")
        }
        if not {id_column, ip_column, time_column} <= table_columns:
            return 0
        last_read_rowid, newest_rowid = cls._get_rowids_left_to_read(
            flows_db, history, flows_db_id, table, id_column, must_start_over
        )
        rows_read = 0
        while last_read_rowid < newest_rowid:
            record_rows = flows_db.execute(
                f"SELECT rowid AS source_rowid,{id_column} AS record_id,"
                f"{ip_column} AS ip,{time_column} AS observed_at "
                f"FROM {table} "
                "WHERE rowid>? AND rowid<=? ORDER BY rowid LIMIT ?",
                (last_read_rowid, newest_rowid, FLOW_INDEX_BATCH_SIZE),
            ).fetchall()
            if not record_rows:
                break
            cls._save_hosts_of_records(history, record_rows)
            last_read_rowid = int(record_rows[-1]["source_rowid"])
            cls._metadata_set(
                history,
                f"host_inventory_checkpoint:{table}",
                json.dumps(
                    {
                        "source": flows_db_id,
                        "rowid": last_read_rowid,
                        "id": str(record_rows[-1]["record_id"]),
                    }
                ),
            )
            history.commit()
            rows_read += len(record_rows)
            if not complete:
                break
        return rows_read

    @classmethod
    def _get_rowids_left_to_read(
        cls,
        flows_db: sqlite3.Connection,
        history: sqlite3.Connection,
        flows_db_id: str,
        table: str,
        id_column: str,
        must_start_over: bool,
    ) -> tuple[int, int]:
        """
        Finds which rows of the evidence or alerts table still have to be
        read by restore_hosts_from_detections().

        Parameters:
            flows_db: read-only connection to the flows.sqlite of the run.
            history: connection to the web history db, where the last row
                read is saved.
            flows_db_id: device and inode of flows.sqlite.
            table: "evidence" or "alerts".
            id_column: the column with the id of the evidence or alert.
            must_start_over: True to read the table from its first row.

        Returns:
            (rowid of the last row we read, biggest rowid the table has
            now). the first one is 0 when the table has to be read from
            its first row: nothing was read yet, flows.sqlite is another
            file now, or the row we stopped at was deleted.
        """
        saved_position = cls._json_value(
            cls._metadata_get(
                history, f"host_inventory_checkpoint:{table}", "{}"
            ),
            {},
        )
        if not isinstance(saved_position, dict):
            saved_position = {}
        last_read_rowid = int(saved_position.get("rowid", 0))
        newest_rowid = int(
            flows_db.execute(f"SELECT MAX(rowid) FROM {table}").fetchone()[0]
            or 0
        )
        is_other_flows_db = saved_position.get("source") != flows_db_id
        if must_start_over or is_other_flows_db:
            return 0, newest_rowid
        if newest_rowid < last_read_rowid:
            # the rows we stopped at were deleted
            return 0, newest_rowid
        if last_read_rowid:
            last_read_row = flows_db.execute(
                f"SELECT {id_column} FROM {table} WHERE rowid=?",
                (last_read_rowid,),
            ).fetchone()
            if last_read_row:
                if str(last_read_row[0]) != saved_position.get("id"):
                    # sqlite gave the rowid we stopped at to a new record
                    return 0, newest_rowid
        return last_read_rowid, newest_rowid

    @classmethod
    def _save_hosts_of_records(
        cls, history: sqlite3.Connection, record_rows: List[sqlite3.Row]
    ) -> None:
        """
        Adds the host of each evidence or alert row to host_snapshots. A
        host that is already there only gets its last seen time updated,
        when the evidence or alert is newer.

        Parameters:
            history: writable connection to the web history db.
            record_rows: rows with "ip" (the host) and "observed_at" (the
                time of the evidence or alert).
        """
        newest_record_time_of_ip: Dict[str, float] = {}
        for record_row in record_rows:
            ip = str(record_row["ip"])
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                continue
            record_time = cls._event_timestamp(record_row["observed_at"])
            if not math.isfinite(record_time):
                continue
            if ip in newest_record_time_of_ip:
                if newest_record_time_of_ip[ip] >= record_time:
                    continue
            newest_record_time_of_ip[ip] = record_time
        history.executemany(
            "INSERT INTO host_snapshots(ip,observed_at,data) VALUES (?,?,?) "
            "ON CONFLICT(ip) DO UPDATE SET observed_at="
            "MAX(host_snapshots.observed_at,excluded.observed_at)",
            [
                (ip, record_time, cls._build_basic_host_snapshot(ip))
                for ip, record_time in newest_record_time_of_ip.items()
            ],
        )

    @staticmethod
    def _json_value(value: Any, default: Any) -> Any:
        """Decode a JSON value with a fallback."""
        if value is None:
            return default
        if isinstance(value, (dict, list)):
            return value
        try:
            return json.loads(value)
        except (TypeError, ValueError):
            return default

    @staticmethod
    def _event_timestamp(value: Any) -> float:
        """
        Normalize numeric, ISO, and Slips timestamps.

        Parameters:
            value: Timestamp value from Redis or alerts.json.

        Returns:
            Unix timestamp, or zero when the value is invalid.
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
    def _list_value(value: Any) -> List[str]:
        """
        Normalize one serialized identifier collection.

        Parameters:
            value: JSON string, collection, or scalar identifier.

        Returns:
            List of string identifiers.
        """
        decoded = HistoryCollector._json_value(value, value)
        if decoded is None:
            return []
        if isinstance(decoded, (list, tuple, set)):
            return [str(item) for item in decoded]
        return [str(decoded)]

    @staticmethod
    def _detection_schema(connection: sqlite3.Connection) -> bool:
        """
        Add durable detection tables to an older flow database.

        Parameters:
            connection: Writable flows.sqlite connection.

        Returns:
            True when durable detection columns were added.
        """
        statements = (
            "CREATE INDEX IF NOT EXISTS alerts_time_idx "
            "ON alerts(alert_time DESC, alert_id)",
            "CREATE INDEX IF NOT EXISTS alerts_ip_time_idx "
            "ON alerts(ip_alerted, alert_time DESC, alert_id)",
            "CREATE TABLE IF NOT EXISTS evidence ("
            "evidence_id TEXT PRIMARY KEY, evidence_time REAL, "
            "profile_ip TEXT, timewindow TEXT, threat_level TEXT, "
            "evidence_type TEXT, source_module TEXT, description TEXT, "
            "confidence REAL, data TEXT, "
            "accumulated_threat_level REAL, accumulated_ratl REAL, "
            "whitelisted INTEGER DEFAULT 0)",
            "CREATE TABLE IF NOT EXISTS evidence_flows ("
            "evidence_id TEXT, uid TEXT, PRIMARY KEY (evidence_id, uid))",
            "CREATE TABLE IF NOT EXISTS alert_evidence ("
            "alert_id TEXT, evidence_id TEXT, PRIMARY KEY (alert_id, evidence_id))",
            "CREATE INDEX IF NOT EXISTS evidence_time_idx "
            "ON evidence(evidence_time DESC, evidence_id)",
            "CREATE INDEX IF NOT EXISTS evidence_profile_time_idx "
            "ON evidence(profile_ip, evidence_time DESC, evidence_id)",
            "CREATE INDEX IF NOT EXISTS evidence_type_idx "
            "ON evidence(evidence_type, evidence_time DESC)",
            "CREATE INDEX IF NOT EXISTS evidence_threat_idx "
            "ON evidence(threat_level, evidence_time DESC)",
            "CREATE INDEX IF NOT EXISTS evidence_flows_uid_idx ON evidence_flows(uid)",
            "CREATE INDEX IF NOT EXISTS alert_evidence_evidence_idx "
            "ON alert_evidence(evidence_id)",
        )
        for statement in statements:
            connection.execute(statement)
        additions = {
            "alerts": {
                "accumulated_threat_level": "REAL",
                "accumulated_ratl": "REAL",
                "risk_weight": "REAL",
            },
            "evidence": {
                "accumulated_threat_level": "REAL",
                "accumulated_ratl": "REAL",
                "whitelisted": "INTEGER DEFAULT 0",
                "source_module": "TEXT",
            },
        }
        upgraded = False
        for table_name, columns in additions.items():
            existing = {
                str(row[1])
                for row in connection.execute(
                    f"PRAGMA table_info({table_name})"
                ).fetchall()
            }
            for column_name, column_type in columns.items():
                if column_name not in existing:
                    connection.execute(
                        f"ALTER TABLE {table_name} "
                        f"ADD COLUMN {column_name} {column_type}"
                    )
                    upgraded = True
        return upgraded

    def _redis_belongs_to_run(self) -> bool:
        """
        Check whether Redis advertises this collector's output directory.

        Returns:
            True only when Redis belongs to the configured run.
        """
        try:
            redis_output_dir = self.redis.hget("analysis", "output_dir")
        except redis.RedisError:
            return False
        if not redis_output_dir:
            return False
        if isinstance(redis_output_dir, bytes):
            redis_output_dir = redis_output_dir.decode(errors="replace")
        expected = self.output_dir.as_posix().rstrip("/")
        actual = Path(str(redis_output_dir)).as_posix().rstrip("/")
        return actual == expected

    def _backfill_redis_evidence(self, connection: sqlite3.Connection) -> int:
        """
        Copy currently retained Redis evidence and relationships.

        Parameters:
            connection: Writable flows.sqlite connection.

        Returns:
            Number of evidence records observed.
        """
        count = 0
        deleted_records = self._get_deleted_record_ids(connection)
        try:
            evidence_keys = list(
                self.redis.scan_iter(match="profile_*_timewindow*_evidence")
            )
        except redis.RedisError:
            return 0
        for key in evidence_keys:
            profile_window = str(key)[: -len("_evidence")]
            profile_id, separator, window_number = profile_window.rpartition(
                "_timewindow"
            )
            if not separator:
                continue
            try:
                records = self.redis.hgetall(key)
            except redis.RedisError:
                continue
            for evidence_id, raw in records.items():
                evidence = self._json_value(raw, {})
                if not isinstance(evidence, dict):
                    continue
                canonical_id = str(evidence.get("id") or evidence_id)
                # redis can still have evidence that slips moved to an
                # archive, that is too old to keep, or that the user
                # deleted. none of them is copied back
                if self._is_evidence_archived(connection, canonical_id):
                    continue
                if self._is_too_old_to_backfill(evidence.get("timestamp")):
                    continue
                if ("evidence", canonical_id) in deleted_records:
                    continue
                profile = evidence.get("profile", {})
                profile_ip = (
                    str(profile.get("ip", ""))
                    if isinstance(profile, dict)
                    else str(profile).removeprefix("profile_")
                )
                uids = self._list_value(evidence.get("uid", []))
                if not uids:
                    try:
                        uids = self._list_value(
                            self.redis.hget(
                                "flows_causing_evidence", canonical_id
                            )
                        )
                    except redis.RedisError:
                        pass
                connection.execute(
                    "INSERT OR IGNORE INTO evidence "
                    "(evidence_id, evidence_time, profile_ip, timewindow, "
                    "threat_level, evidence_type, source_module, description, "
                    "confidence, data) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        canonical_id,
                        self._event_timestamp(evidence.get("timestamp")),
                        profile_ip or profile_id.removeprefix("profile_"),
                        f"timewindow{window_number}",
                        str(evidence.get("threat_level", "info")).lower(),
                        str(evidence.get("evidence_type", "unknown")),
                        str(evidence.get("source_module", "")),
                        str(evidence.get("description", "")),
                        float(evidence.get("confidence") or 0),
                        json.dumps(evidence),
                    ),
                )
                connection.executemany(
                    "INSERT OR IGNORE INTO evidence_flows "
                    "(evidence_id, uid) VALUES (?, ?)",
                    [(canonical_id, uid) for uid in uids],
                )
                count += 1
        try:
            alert_keys = self.redis.scan_iter(match="profile_*_timewindow*")
            for key in alert_keys:
                if (
                    str(key).endswith("_evidence")
                    or self.redis.type(key) != "hash"
                ):
                    continue
                alerts = self._json_value(self.redis.hget(key, "alerts"), {})
                if not isinstance(alerts, dict):
                    continue
                for alert_id, evidence_ids in alerts.items():
                    if ("alert", str(alert_id)) in deleted_records:
                        continue
                    connection.executemany(
                        "INSERT OR IGNORE INTO alert_evidence "
                        "(alert_id, evidence_id) VALUES (?, ?)",
                        [
                            (str(alert_id), evidence_id)
                            for evidence_id in self._list_value(evidence_ids)
                            if ("evidence", evidence_id) not in deleted_records
                        ],
                    )
        except redis.RedisError:
            pass
        return count

    @staticmethod
    def _get_deleted_record_ids(
        connection: sqlite3.Connection,
    ) -> set[tuple[str, str]]:
        """
        Returns the evidence and alerts the user deleted in the web
        interface. They can still be in redis or in alerts.json, and should
        not be copied back from there.

        Parameters:
            connection: connection to the flows.sqlite of the run.

        Returns:
            (entity, record id) pairs, where entity is "evidence" or
            "alert". empty when the review_deletions table doesn't exist,
            which means nothing was deleted yet.
        """
        has_deletions_table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' "
            "AND name = 'review_deletions'"
        ).fetchone()
        if not has_deletions_table:
            return set()
        return {
            (str(deletion_row[0]), str(deletion_row[1]))
            for deletion_row in connection.execute(
                "SELECT entity, record_id FROM review_deletions"
            ).fetchall()
        }

    def _is_evidence_archived(
        self, connection: sqlite3.Connection, evidence_id: str
    ) -> bool:
        """
        Returns True if slips already moved this evidence from flows.sqlite
        to an archive. Always False when flows.sqlite has no
        history_archived_ids table, see backfill_detections().

        Parameters:
            connection: connection to the flows.sqlite of the run.
            evidence_id: id of the evidence.
        """
        if not getattr(self, "_archive_tombstones_available", False):
            return False
        return bool(
            connection.execute(
                "SELECT 1 FROM history_archived_ids "
                "WHERE entity='evidence' AND record_id=?",
                (evidence_id,),
            ).fetchone()
        )

    def _is_alert_file_record_archived(
        self, connection: sqlite3.Connection, entity: str, record_id: str
    ) -> bool:
        """
        Returns True if slips already moved this alerts.json record from
        flows.sqlite to an archive. Always False when flows.sqlite has no
        history_archived_ids table, see backfill_detections().

        Parameters:
            connection: connection to the flows.sqlite of the run.
            entity: "alert" or "evidence".
            record_id: id of the alert or evidence.
        """
        if not getattr(self, "_archive_tombstones_available", False):
            return False
        # history_archived_ids calls the alerts "alerts", not "alert"
        archive_entity = "alerts" if entity == "alert" else "evidence"
        return bool(
            connection.execute(
                "SELECT 1 FROM history_archived_ids "
                "WHERE entity=? AND record_id=?",
                (archive_entity, record_id),
            ).fetchone()
        )

    def _is_too_old_to_backfill(self, record_time: Any) -> bool:
        """
        Returns True if an evidence or alert is older than what slips
        keeps in flows.sqlite on a live run. Always False when
        backfill_detections() didn't set a limit.

        Parameters:
            record_time: time of the evidence or alert, in any format
                _event_timestamp() can read.
        """
        oldest_time_to_keep = getattr(self, "_active_history_cutoff", None)
        if oldest_time_to_keep is None:
            return False
        return self._event_timestamp(record_time) < oldest_time_to_keep

    def _backfill_alert_record(
        self,
        connection: sqlite3.Connection,
        record: Dict[str, Any],
        deleted_records: Optional[set[tuple[str, str]]] = None,
    ) -> None:
        """
        Copy one IDMEF event or incident into durable detection tables.

        Parameters:
            connection: Writable flows.sqlite connection.
            record: Parsed alerts.json line.
            deleted_records: the (entity, record id) pairs the user
                deleted, from _get_deleted_record_ids(). they are read from
                the db when not given.
        """
        record_id = str(record.get("ID", ""))
        if not record_id:
            return
        if deleted_records is None:
            deleted_records = self._get_deleted_record_ids(connection)
        entity = "alert" if record.get("Status") == "Incident" else "evidence"
        # alerts.json can still have records that slips moved to an
        # archive, that are too old to keep, or that the user deleted.
        # none of them is copied back
        if self._is_alert_file_record_archived(connection, entity, record_id):
            return
        if self._is_too_old_to_backfill(record.get("CreateTime")):
            return
        if (entity, record_id) in deleted_records:
            return
        note = self._json_value(record.get("Note"), {})
        source = record.get("Source") or [{}]
        profile_ip = str(source[0].get("IP", "")) if source else ""
        if record.get("Status") == "Incident":
            accumulated_threat_level = note.get("accumulated_threat_level")
            accumulated_ratl = note.get("accumulated_ratl")
            risk_weight = None
            try:
                if float(accumulated_threat_level):
                    risk_weight = float(accumulated_ratl) / float(
                        accumulated_threat_level
                    )
            except (TypeError, ValueError):
                pass
            connection.execute(
                "INSERT INTO alerts "
                "(alert_id, alert_time, ip_alerted, timewindow, "
                "tw_start, tw_end, label, accumulated_threat_level, "
                "accumulated_ratl, risk_weight) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(alert_id) DO UPDATE SET "
                "accumulated_threat_level = "
                "COALESCE(alerts.accumulated_threat_level, "
                "excluded.accumulated_threat_level), "
                "accumulated_ratl = COALESCE(alerts.accumulated_ratl, "
                "excluded.accumulated_ratl), "
                "risk_weight = "
                "COALESCE(alerts.risk_weight, excluded.risk_weight)",
                (
                    record_id,
                    self._event_timestamp(record.get("CreateTime")),
                    profile_ip,
                    f"timewindow{note.get('timewindow', '')}",
                    record.get("StartTime", ""),
                    note.get("EndTime", ""),
                    "malicious",
                    accumulated_threat_level,
                    accumulated_ratl,
                    risk_weight,
                ),
            )
            connection.executemany(
                "INSERT OR IGNORE INTO alert_evidence "
                "(alert_id, evidence_id) VALUES (?, ?)",
                [
                    (record_id, evidence_id)
                    for evidence_id in self._list_value(record.get("CorrelID"))
                    if ("evidence", evidence_id) not in deleted_records
                ],
            )
            return
        if record.get("Status") != "Event":
            return
        threat_level = str(
            note.get("threat_level") or record.get("Priority") or "info"
        ).lower()
        evidence_type = str(note.get("evidence_type") or "IDMEF_EVENT")
        connection.execute(
            "INSERT INTO evidence "
            "(evidence_id, evidence_time, profile_ip, timewindow, "
            "threat_level, evidence_type, description, confidence, data, "
            "source_module, accumulated_threat_level, accumulated_ratl) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(evidence_id) DO UPDATE SET "
            "source_module = COALESCE(NULLIF(excluded.source_module, ''), "
            "evidence.source_module), "
            "accumulated_threat_level = "
            "COALESCE(evidence.accumulated_threat_level, "
            "excluded.accumulated_threat_level), "
            "accumulated_ratl = "
            "COALESCE(evidence.accumulated_ratl, excluded.accumulated_ratl)",
            (
                record_id,
                self._event_timestamp(record.get("StartTime")),
                profile_ip,
                f"timewindow{note.get('timewindow', '')}",
                threat_level,
                evidence_type,
                str(record.get("Description", "")),
                float(record.get("Confidence") or 0),
                json.dumps(record),
                str(note.get("source_module", "")),
                note.get("accumulated_threat_level"),
                note.get("risk_accumulated_threat_level"),
            ),
        )
        connection.executemany(
            "INSERT OR IGNORE INTO evidence_flows (evidence_id, uid) VALUES (?, ?)",
            [
                (record_id, uid)
                for uid in self._list_value(note.get("uids", []))
            ],
        )

    def _backfill_alert_file(
        self, connection: sqlite3.Connection, maximum: int = 5000
    ) -> int:
        """
        Copy one bounded alerts.json batch after Redis expiry.

        Parameters:
            connection: Writable flows.sqlite connection.
            maximum: Maximum complete JSON lines to process.

        Returns:
            Number of parsed records.
        """
        alerts_path = self.output_dir / "alerts" / "alerts.json"
        if not alerts_path.exists():
            return 0
        with connect_history(self.history_path) as history:
            offset = int(
                self._metadata_get(history, "alerts_json_offset", "0")
            )
            alerts_stat = alerts_path.stat()
            alerts_file_id = f"{alerts_stat.st_dev}:{alerts_stat.st_ino}"
            saved_alerts_file_id = self._metadata_get(
                history, "alerts_json_inode", alerts_file_id
            )
            if saved_alerts_file_id != alerts_file_id:
                # alerts.json is a new file now, read it from the start
                offset = 0
            self._metadata_set(history, "alerts_json_inode", alerts_file_id)
        deleted_records = self._get_deleted_record_ids(connection)
        try:
            if alerts_path.stat().st_size < offset:
                offset = 0
        except OSError:
            return 0
        count = 0
        new_offset = offset
        # stop after 50 ms so 1 call doesn't hold the collector for long,
        # the next call continues from where this one stopped
        deadline = time.monotonic() + 0.05
        try:
            with alerts_path.open(
                "r", encoding="utf-8", errors="replace"
            ) as handle:
                handle.seek(offset)
                while count < maximum and time.monotonic() < deadline:
                    line_start = handle.tell()
                    line = handle.readline()
                    if not line:
                        break
                    if not line.endswith("\n"):
                        new_offset = line_start
                        break
                    new_offset = handle.tell()
                    try:
                        record = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(record, dict):
                        self._backfill_alert_record(
                            connection, record, deleted_records
                        )
                        count += 1
        except OSError:
            return 0
        connection.commit()
        with connect_history(self.history_path) as history:
            self._metadata_set(history, "alerts_json_offset", new_offset)
        return count

    def backfill_detections(self) -> int:
        """
        Upgrade an active or completed run with durable detections.

        Returns:
            Number of Redis and alerts.json records examined.
        """
        if not self.flows_path.exists():
            return 0
        history_policy = ConfigParser().detection_history_policy()
        is_live_run = self._is_live_run()
        # on a live run slips only keeps the evidence and alerts of the
        # last active_days in flows.sqlite, older ones are not copied back
        oldest_time_to_keep = None
        if is_live_run and history_policy["enabled"]:
            oldest_time_to_keep = (
                time.time() - int(history_policy["active_days"]) * 86400
            )
        self._active_history_cutoff = oldest_time_to_keep
        try:
            # slips writes to flows.sqlite too, so take the same lock file
            # it uses. timeout=0 because we never wait for a busy db, the
            # next call tries again
            with (
                SQLiteFlock("sqlite_db", self.root_pid).acquire(),
                sqlite3.connect(self.flows_path, timeout=0) as connection,
            ):
                # the table with the ids slips moved to an archive
                self._archive_tombstones_available = bool(
                    connection.execute(
                        "SELECT 1 FROM sqlite_master "
                        "WHERE name='history_archived_ids'"
                    ).fetchone()
                )
                schema_upgraded = False
                if not self._detection_schema_ready:
                    schema_upgraded = self._detection_schema(connection)
                    self._detection_schema_ready = True
                if schema_upgraded:
                    with connect_history(self.history_path) as history:
                        self._metadata_set(history, "alerts_json_offset", 0)
                redis_count = 0
                if not self._redis_detection_backfill_complete:
                    with connect_history(self.history_path) as history:
                        checkpoint = self._metadata_get(
                            history,
                            "redis_detection_backfill_complete",
                            "0",
                        )
                    if checkpoint != "0":
                        self._redis_detection_backfill_complete = True
                    else:
                        durable_evidence = int(
                            connection.execute(
                                "SELECT EXISTS(SELECT 1 FROM evidence LIMIT 1)"
                            ).fetchone()[0]
                        )
                        redis_available = self._redis_belongs_to_run()
                        if not durable_evidence and redis_available:
                            redis_count = self._backfill_redis_evidence(
                                connection
                            )
                        if durable_evidence or redis_available:
                            with connect_history(self.history_path) as history:
                                self._metadata_set(
                                    history,
                                    "redis_detection_backfill_complete",
                                    time.time(),
                                )
                            self._redis_detection_backfill_complete = True
                file_count = self._backfill_alert_file(connection)
            return redis_count + file_count
        except sqlite3.Error:
            return 0

    def sample_storage(self) -> None:
        """Record database size and recent growth without deleting data."""
        try:
            size = self.flows_path.stat().st_size
        except OSError:
            size = 0
        now = time.time()
        with connect_history(self.history_path) as connection:
            old_size = int(
                self._metadata_get(connection, "storage_size", str(size))
            )
            old_time = float(
                self._metadata_get(connection, "storage_checked_at", str(now))
            )
            elapsed = max(now - old_time, 1.0)
            growth = max((size - old_size) / elapsed, 0.0)
            self._metadata_set(connection, "storage_size", size)
            self._metadata_set(connection, "storage_growth_bps", growth)
            self._metadata_set(connection, "storage_checked_at", now)

    def rollup_metrics(self) -> int:
        """
        Roll one-second samples older than 24 hours into minute buckets.

        Returns:
            Number of minute buckets written.
        """
        cutoff = time.time() - RAW_METRIC_RETENTION_SECONDS
        complete_minute_cutoff = int(cutoff // 60) * 60
        with connect_history(self.history_path) as connection:
            rows = connection.execute(
                "SELECT CAST(ts / 60 AS INTEGER) * 60 AS bucket, "
                "AVG(cpu_percent), MAX(cpu_percent), "
                "AVG(memory_mb), MAX(memory_mb), "
                "AVG(flows_per_second), MAX(flows_per_second), "
                "SUM(flow_delta), COUNT(*) "
                "FROM runtime_metrics_1s WHERE ts < ? GROUP BY bucket",
                (complete_minute_cutoff,),
            ).fetchall()
            if rows:
                connection.executemany(
                    "INSERT OR REPLACE INTO runtime_metrics_1m "
                    "(bucket_ts, cpu_avg, cpu_max, memory_avg, memory_max, "
                    "fps_avg, fps_max, flow_total, samples) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [tuple(row) for row in rows],
                )
                connection.execute(
                    "DELETE FROM runtime_metrics_1s WHERE ts < ?",
                    (complete_minute_cutoff,),
                )
            self._rollup_redis_metrics(connection, complete_minute_cutoff)

        return len(rows)

    @staticmethod
    def _rollup_redis_metrics(
        connection: sqlite3.Connection, complete_minute_cutoff: int
    ) -> None:
        """
        Replaces the per-second cpu and memory samples of the redis
        servers that are older than the given time with 1 row per minute
        that has their averages. does for redis_metrics_1s what
        rollup_metrics() does for runtime_metrics_1s.

        Parameters:
            connection: connection to the web history db.
            complete_minute_cutoff: unix timestamp in seconds, at the start
                of a minute. samples older than it are replaced.
        """
        minute_averages = connection.execute(
            "SELECT CAST(ts / 60 AS INTEGER) * 60 AS bucket, "
            "AVG(run_cpu), AVG(run_memory), AVG(cache_cpu), AVG(cache_memory) "
            "FROM redis_metrics_1s WHERE ts < ? GROUP BY bucket",
            (complete_minute_cutoff,),
        ).fetchall()
        if not minute_averages:
            return
        connection.executemany(
            "INSERT OR REPLACE INTO redis_metrics_1m VALUES (?,?,?,?,?)",
            [tuple(minute_row) for minute_row in minute_averages],
        )
        connection.execute(
            "DELETE FROM redis_metrics_1s WHERE ts < ?",
            (complete_minute_cutoff,),
        )

    def _is_live_run(self) -> bool:
        """
        Returns True if this run has no end, so slips is reading from an
        interface, stdin or cyst and not from a file.
        """
        input_type = self.redis.hget("analysis", "input_type")
        return input_type in {"interface", "stdin", "cyst"}

    def delete_old_logs_metrics_and_hosts(self, now: float) -> int:
        """
        Deletes the log events, the per-minute metrics (of slips and of
        the redis servers) and the host snapshots of the web history db
        that are older than the active_days of the detection_history
        settings. Only on live runs,
        and only when detection_history is enabled. At most
        FLOW_INDEX_BATCH_SIZE rows of each table are deleted in one call,
        the oldest first.

        Parameters:
            now: current unix time.

        Returns:
            number of rows deleted from the 4 tables together.
        """
        history_policy = ConfigParser().detection_history_policy()
        if not history_policy["enabled"] or not self._is_live_run():
            return 0
        oldest_time_to_keep = now - int(history_policy["active_days"]) * 86400
        deleted_rows = 0
        with connect_history(self.history_path) as connection:
            for table, time_column in (
                ("error_events", "event_time"),
                ("runtime_metrics_1m", "bucket_ts"),
                ("redis_metrics_1m", "bucket_ts"),
                ("host_snapshots", "observed_at"),
            ):
                deleted_rows += connection.execute(
                    f"DELETE FROM {table} WHERE rowid IN "
                    f"(SELECT rowid FROM {table} "
                    f"WHERE {time_column}<? ORDER BY {time_column} LIMIT ?)",
                    (oldest_time_to_keep, FLOW_INDEX_BATCH_SIZE),
                ).rowcount
        return deleted_rows

    def collect_once(self) -> None:
        """Run one bounded collector iteration."""
        now = time.time()
        self.record_backend_heartbeat(now)
        if now - self._last_host_snapshot >= HOST_SNAPSHOT_INTERVAL_SECONDS:
            self.snapshot_hosts()
            self.sample_storage()
            self._last_host_snapshot = now
        self.index_new_flows()
        if now - self._last_flow_reconcile >= 60:
            self.delete_index_of_deleted_flows()
            self._last_flow_reconcile = now
        self.sample_metrics()
        self.tail_errors()
        self.save_new_slips_log_events()
        if now - self._last_rollup >= 60:
            self.rollup_metrics()
            self.delete_old_logs_metrics_and_hosts(now)
            self._last_rollup = now
