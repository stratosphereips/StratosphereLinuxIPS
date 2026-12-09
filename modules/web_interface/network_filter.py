"""Filters what the web interface shows by the network slips was connected
to when each flow, evidence or alert was seen. The times each interface
changed network are kept in the network_visits table of the web history db."""

import math
import sqlite3
from bisect import bisect_right
from dataclasses import dataclass
from functools import wraps
from pathlib import Path
from typing import Any, Callable

from modules.web_interface.history import find_current_connection_of_interface
from slips_files.core.database.sqlite_db.detection_history import (
    EVIDENCE_INTERFACE_SQL,
    EVIDENCE_NETWORK_ID_SQL,
)
from slips_files.core.database.sqlite_db.host_profiles import HostProfileStore

# rows kept in the network_visits table, the oldest are deleted first
MAX_SAVED_NETWORK_CHANGES = 4096
# the (database, prefix of the views) pairs the filtered views are made for
SUPPORTED_VIEW_TARGETS = {("main", ""), ("run_db", "scoped_")}


def _get_query_from_call(args: tuple[Any, ...], kwargs: dict[str, Any]) -> Any:
    """
    Returns the url query an endpoint was called with.

    Parameters:
        args: positional arguments of the call.
        kwargs: keyword arguments of the call.

    Returns:
        the "query" keyword argument, or the last positional argument that
        is a dict, or {} if there is none.
    """
    query = kwargs.get("query")
    if query is not None:
        return query
    for argument in reversed(args):
        if isinstance(argument, dict):
            return argument
    return {}


def _is_network_filter_requested(query: Any) -> bool:
    """
    Returns True if the url query asks for the current network, the current
    connection, 1 interface or 1 network id.

    Parameters:
        query: the url query. each name has a list of values, like
            {"network": ["current"]}.
    """
    if not isinstance(query, dict):
        return False
    if query.get("network", [""])[0] in {"current", "connection"}:
        return True
    if query.get("interface", [""])[0]:
        return True
    if query.get("network_id", [""])[0]:
        return True
    return query.get("range", [""])[0] == "connection"


def _is_run_network_id(network_id: str) -> bool:
    """
    Returns True for the "run:<run name>" id slips gives a network when it
    doesn't know the MAC of its router. This id only says which run saw the
    network, not which network it is.

    Parameters:
        network_id: the network id to check.
    """
    return network_id.startswith("run:")


def _is_real_network_id(network_id: str) -> bool:
    """
    Returns True if the id says which network it is, so not empty and not a
    "run:" id.

    Parameters:
        network_id: the network id stored with a record, "" if none.
    """
    return bool(network_id and not _is_run_network_id(network_id))


def _check_view_target(database: str, prefix: str) -> None:
    """
    Raises ValueError if we don't make filtered views for this database and
    prefix. Both are put inside sql, so only the known pairs are allowed.

    Parameters:
        database: name of the database in the sqlite connection.
        prefix: what the names of the views start with.
    """
    if (database, prefix) not in SUPPORTED_VIEW_TARGETS:
        raise ValueError("Unsupported network view")


def _get_table_names(
    connection: sqlite3.Connection, database: str
) -> set[str]:
    """
    Returns the names of the tables of one database of the connection.

    Parameters:
        connection: sqlite connection.
        database: "main", or the name a database was attached with.
    """
    return {
        table_row[0]
        for table_row in connection.execute(
            f"SELECT name FROM {database}.sqlite_master WHERE type='table'"
        )
    }


def _has_temp_view(connection: sqlite3.Connection, view_name: str) -> bool:
    """
    Returns True if the connection has a temp view with this name.

    Parameters:
        connection: sqlite connection.
        view_name: name of the view to look for.
    """
    return bool(
        connection.execute(
            "SELECT 1 FROM sqlite_temp_master WHERE type='view' AND name=?",
            (view_name,),
        ).fetchone()
    )


def _has_temp_table_or_view(connection: sqlite3.Connection, name: str) -> bool:
    """
    Returns True if the connection has a temp table or view with this name.

    Parameters:
        connection: sqlite connection.
        name: name to look for.
    """
    return bool(
        connection.execute(
            "SELECT 1 FROM sqlite_temp_master WHERE name=?", (name,)
        ).fetchone()
    )


def filter_by_selected_network(
    method: Callable[..., Any],
) -> Callable[..., Any]:
    """
    Decorator for the web interface endpoints that can show one network
    only. When the url query asks for a network, an interface or the
    current connection, the endpoint runs on a copy of the reader that only
    sees that. Otherwise the endpoint runs as usual.

    Parameters:
        method: the endpoint, a RunDataReader method that gets the url
            query as a dict.

    Returns:
        the wrapped endpoint.
    """

    @wraps(method)
    def filtered(reader: Any, *args: Any, **kwargs: Any) -> Any:
        """
        Runs the endpoint, on a filtered copy of the reader if the url
        query asks for it.

        Parameters:
            reader: the RunDataReader the endpoint belongs to.
            args: positional arguments of the endpoint.
            kwargs: keyword arguments of the endpoint.

        Returns:
            what the endpoint returns.
        """
        query = _get_query_from_call(args, kwargs)
        if not _is_network_filter_requested(query):
            return method(reader, *args, **kwargs)
        # a reader that is already filtered keeps its filter
        if not getattr(reader, "_active_network_filter", None):
            reader = reader._get_reader_for_requested_networks(query)
        return method(reader, *args, **kwargs)

    return filtered


def get_network_changes(
    state: dict[str, Any],
    run_name: str,
    saved: dict[str, Any] | None = None,
) -> tuple[tuple[float, str], ...]:
    """
    Returns when an interface changed network and which network it joined
    each time, from the state of the interface that slips keeps in redis.

    Parameters:
        state: current state of the interface (connected, changed_at,
            gateway_mac) with its previous states in "history". only the
            last 10 previous states are used.
        run_name: used as the network id when the router MAC is unknown.
        saved: what find_current_connection_of_interface() returned for this
        interface
            the last time it was saved in the web history db, or None.

    Returns:
        (unix time of the change, network id) pairs, oldest first. the
        network id is "" when the interface got disconnected.
    """
    previous_states = state.get("history", [])
    if not isinstance(previous_states, list):
        previous_states = []
    interface_states = previous_states[-10:] + [state]
    current_connection = find_current_connection_of_interface(state, saved)
    if current_connection.get("start") is not None:
        # the current connection can be older than the states we still
        # have, so add when it really started
        interface_states.append(
            {**state, "changed_at": current_connection["start"]}
        )
    network_id_by_change_time: dict[float, str] = {}
    for interface_state in interface_states:
        if not isinstance(interface_state, dict):
            continue
        try:
            changed_at = float(interface_state["changed_at"])
        except (KeyError, TypeError, ValueError):
            continue
        if not math.isfinite(changed_at):
            continue
        if interface_state.get("connected"):
            network_id = HostProfileStore.build_network_id(
                interface_state, run_name
            )
        else:
            network_id = ""
        network_id_by_change_time[changed_at] = network_id
    return tuple(sorted(network_id_by_change_time.items()))


def save_network_changes(
    path: Path,
    interface: str,
    state: dict[str, Any],
    run_name: str,
    saved: dict[str, Any] | None = None,
) -> tuple[tuple[float, str], ...]:
    """
    Saves the network changes of an interface in the network_visits table
    of the web history db, so they are still known after redis forgets
    them. Creates the table if missing and deletes the oldest rows when
    there are more than MAX_SAVED_NETWORK_CHANGES.

    Parameters:
        path: the web history db.
        interface: name of the interface slips is capturing from.
        state: current state of the interface with its previous states,
            same as in get_network_changes().
        run_name: used as the network id when the router MAC is unknown.
        saved: what find_current_connection_of_interface() returned for this
        interface
            the last time it was saved in the web history db, or None.

    Returns:
        all the (unix time of the change, network id) pairs saved for this
        interface, oldest first.
    """
    visit_rows = [
        (interface, changed_at, network_id)
        for changed_at, network_id in get_network_changes(
            state, run_name, saved
        )
    ]
    with sqlite3.connect(path, timeout=5) as connection:
        connection.execute(
            "CREATE TABLE IF NOT EXISTS network_visits "
            "(interface TEXT NOT NULL,"
            "changed_at REAL NOT NULL,network_id TEXT NOT NULL,"
            "PRIMARY KEY(interface,changed_at))"
        )
        connection.executemany(
            "INSERT INTO network_visits VALUES (?,?,?) "
            "ON CONFLICT(interface,changed_at) "
            "DO UPDATE SET network_id=excluded.network_id "
            "WHERE network_id<>excluded.network_id",
            visit_rows,
        )
        connection.execute(
            "DELETE FROM network_visits WHERE rowid IN "
            "(SELECT rowid FROM network_visits "
            "ORDER BY changed_at DESC LIMIT -1 OFFSET ?)",
            (MAX_SAVED_NETWORK_CHANGES,),
        )
        return tuple(
            connection.execute(
                "SELECT changed_at,network_id FROM network_visits "
                "WHERE interface=? ORDER BY changed_at",
                (interface,),
            )
        )


@dataclass(frozen=True)
class InterfaceNetworkFilter:
    """
    The network that 1 interface of slips is connected to: the id of the
    network, the times the interface changed network before, and when the
    current connection started.

    The network changes come from the network_visits table of the web
    history db, <output_dir>/web_interface/history.sqlite (see
    save_network_changes()). This class doesn't write to any db, it only
    creates temp tables and temp views that are gone when the connection
    of the request is closed.

    Why we need it:
        - a laptop running slips moves between networks (home, office,
          cafe) and the same private IP is a different device in each one.
        - so the web interface should only show the flows, evidence and
          alerts that slips saw on the network the user is looking at.
        - most records only have a time, not a network, so we compare
          that time with the times the interface changed network.

    How we use it:
        - RunDataReader._get_network_filter_of_each_interface() in server.py
          creates one for each interface slips is capturing from.
        - RunDataReader._get_reader_for_requested_networks() puts the selected
          ones in a SelectedNetworksFilter, which is what filters a request.
        - create_filtered_detection_views() and create_filtered_flow_view() are
          called when the request opens a db connection. they create temp views
          of evidence, alerts and flow_index without the rows of other
          networks, so the queries of the web interface don't change.
        - save_filtered_evidence_ids() is called by the pages that query the
          evidence many times, so the network of each evidence is checked
          once only.
        - is_seen_on_network() checks what is not stored in sqlite tables we
          can filter, like the p2p messages.
    """

    # "gateway:<router MAC>", or "run:<run name>" when the router is
    # unknown. server.py sets "unavailable" when the interface is
    # disconnected
    network_id: str
    # (unix time the interface changed network, network id) pairs, oldest
    # first. the id is "" when the interface got disconnected
    visits: tuple[tuple[float, str], ...]
    # unix time the current connection started, None when disconnected
    connection_start: float | None

    def is_seen_on_network(
        self, timestamp: float, network_id: str = "", interface: str = ""
    ) -> bool:
        """
        Returns True if something seen at the given time was seen on this
        network.

        Parameters:
            timestamp: unix time it was seen.
            network_id: the network id stored with it, "" if none.
            interface: not used here,
            SelectedNetworksFilter.is_seen_on_network() needs it.

        Returns:
            True if the stored id is this network. when there is no stored
            id, or only a "run:" id, True if the interface was on this
            network at that time.
        """
        if not math.isfinite(timestamp):
            return False
        if _is_real_network_id(network_id):
            return network_id == self.network_id
        # "\uffff" sorts after every network id, so a change that happened
        # exactly at this time is counted too
        last_change_index = (
            bisect_right(self.visits, (timestamp, "\uffff")) - 1
        )
        if last_change_index < 0:
            return False
        return self.visits[last_change_index][1] == self.network_id

    def _save_network_changes_in_temp_table(
        self, connection: sqlite3.Connection
    ) -> str:
        """
        Copies the network changes of this interface to the scope_visits
        temp table of the connection, so sql can look them up by time.

        Parameters:
            connection: the sqlite connection of 1 request.

        Returns:
            the id of this network quoted as an sql string, ready to be put
            inside a query.
        """
        connection.execute(
            "CREATE TEMP TABLE IF NOT EXISTS scope_visits "
            "(changed_at REAL PRIMARY KEY,network_id TEXT)"
        )
        connection.executemany(
            "INSERT OR IGNORE INTO scope_visits VALUES (?,?)", self.visits
        )
        return connection.execute(
            "SELECT quote(?)", (self.network_id,)
        ).fetchone()[0]

    @staticmethod
    def _build_was_on_network_sql(
        time_sql: str, quoted_network_id: str
    ) -> str:
        """
        Builds the sql condition that is true when the interface was on
        this network at the time of a row.

        Parameters:
            time_sql: sql expression for the time of the row. it is put in
                the query as is, so it must never come from the user.
            quoted_network_id: the network id as a quoted sql string.

        Returns:
            sql condition that reads the last network change before that
            time from the scope_visits temp table.
        """
        return (
            "(SELECT network_id FROM scope_visits WHERE changed_at<="
            + time_sql
            + " ORDER BY changed_at DESC LIMIT 1)="
            + quoted_network_id
        )

    def _build_network_filter_sql(
        self,
        connection: sqlite3.Connection,
        time_sql: str,
        stored_network_id_sql: str = "''",
        interface_sql: str = "''",
    ) -> str:
        """
        Builds the sql condition that only keeps the rows seen on this
        network. The sql expressions are put in the query as is, so they
        must never come from the user.

        Parameters:
            connection: the sqlite connection of 1 request.
            time_sql: sql expression for the time of a row.
            stored_network_id_sql: sql expression for the network id stored
                with a row. '' when the table doesn't store one.
            interface_sql: not used here,
            SelectedNetworksFilter._build_network_filter_sql()
                needs it.

        Returns:
            sql condition that is true when the stored id is this network.
            when there is no stored id, or only a "run:" id, it is true
            when the interface was on this network at the time of the row.
        """
        quoted_network_id = self._save_network_changes_in_temp_table(
            connection
        )
        was_on_network_sql = self._build_was_on_network_sql(
            time_sql, quoted_network_id
        )
        return (
            f"CASE ({stored_network_id_sql}) WHEN {quoted_network_id} THEN 1 "
            f"WHEN '' THEN {was_on_network_sql} "
            f"ELSE CASE WHEN ({stored_network_id_sql}) LIKE 'run:%' "
            f"THEN {was_on_network_sql} ELSE 0 END END"
        )

    def create_filtered_detection_views(
        self,
        connection: sqlite3.Connection,
        database: str = "main",
        prefix: str = "",
    ) -> None:
        """
        Creates temp views of the evidence and alerts tables that only have
        the rows of this network. The stored tables are not changed.
        Raises ValueError for any other database and prefix than the 2
        below.

        Parameters:
            connection: the sqlite connection of 1 request.
            database: "main" when the connection is to the flows.sqlite of
                the run, "run_db" when flows.sqlite is attached to a web
                history connection.
            prefix: "" with "main": the views are called evidence and
                alerts, and are read instead of the real tables.
                "scoped_" with "run_db": the views are called
                scoped_evidence and scoped_alerts.
        """
        _check_view_target(database, prefix)
        table_names = _get_table_names(connection, database)
        if "evidence" in table_names:
            self._create_evidence_view(
                connection, database, prefix, table_names
            )
        if "alerts" in table_names:
            self._create_alerts_view(connection, database, prefix, table_names)
        if database == "main":
            self._hide_totals_of_all_networks(connection, table_names)

    def _create_evidence_view(
        self,
        connection: sqlite3.Connection,
        database: str,
        prefix: str,
        table_names: set[str],
    ) -> None:
        """
        Creates the temp view <prefix>evidence with the evidence of this
        network only.

        Parameters:
            connection: the sqlite connection of 1 request.
            database: "main" or "run_db", where the evidence table is.
            prefix: "" or "scoped_", what the name of the view starts with.
            table_names: the tables that exist in that database.
        """
        stored_network_id_sql = EVIDENCE_NETWORK_ID_SQL.format(alias="e.")
        interface_sql = EVIDENCE_INTERFACE_SQL.format(alias="e.")
        has_flows_of_evidence = "evidence_flows" in table_names and (
            table_names & {"flows", "altflows"}
        )
        if has_flows_of_evidence:
            interface_sql = self._build_evidence_interface_sql(
                database, table_names, interface_sql
            )
        is_on_network_sql = self._build_network_filter_sql(
            connection,
            "e.evidence_time",
            stored_network_id_sql,
            interface_sql,
        )
        connection.execute(
            f"CREATE TEMP VIEW {prefix}evidence AS "
            f"SELECT e.* FROM {database}.evidence e "
            f"WHERE {is_on_network_sql}"
        )

    @staticmethod
    def _build_evidence_interface_sql(
        database: str, table_names: set[str], stored_interface_sql: str
    ) -> str:
        """
        Builds the sql expression for the interface an evidence was seen
        on. An evidence that doesn't store its interface gets the one of
        the flows that caused it, if all of them were seen on the same
        interface.

        Parameters:
            database: "main" or "run_db", where the tables are.
            table_names: the tables that exist in that database. at least
                one of flows and altflows has to be there.
            stored_interface_sql: sql expression for the interface stored
                in the evidence itself.

        Returns:
            sql expression that gives the interface name, or '' when it
            is unknown.
        """
        flow_tables = [
            (table_name, alias)
            for table_name, alias in (("flows", "rf"), ("altflows", "af"))
            if table_name in table_names
        ]
        flow_json_columns = [f"{alias}.flow" for _, alias in flow_tables]
        if len(flow_json_columns) == 1:
            flow_json_sql = flow_json_columns[0]
        else:
            flow_json_sql = f"COALESCE({','.join(flow_json_columns)})"
        flow_interface_sql = (
            f"CASE WHEN json_valid({flow_json_sql}) THEN "
            f"NULLIF(json_extract({flow_json_sql},'$.interface'),'default') "
            "END"
        )
        flow_joins_sql = " ".join(
            f"LEFT JOIN {database}.{table_name} {alias} "
            f"ON {alias}.uid=ef.uid"
            for table_name, alias in flow_tables
        )
        # NULL unless every flow of the evidence has the same interface
        interface_of_flows_sql = (
            f"(SELECT CASE WHEN COUNT(DISTINCT {flow_interface_sql})=1 "
            f"AND COUNT(*)=COUNT({flow_interface_sql}) "
            f"THEN MIN({flow_interface_sql}) END "
            f"FROM {database}.evidence_flows ef {flow_joins_sql} "
            "WHERE ef.evidence_id=e.evidence_id)"
        )
        return (
            f"COALESCE(NULLIF(({stored_interface_sql}),''),"
            f"{interface_of_flows_sql},'')"
        )

    def _create_alerts_view(
        self,
        connection: sqlite3.Connection,
        database: str,
        prefix: str,
        table_names: set[str],
    ) -> None:
        """
        Creates the temp view <prefix>alerts with the alerts of this
        network only.

        Parameters:
            connection: the sqlite connection of 1 request.
            database: "main" or "run_db", where the alerts table is.
            prefix: "" or "scoped_", what the name of the view starts with.
            table_names: the tables that exist in that database.
        """
        is_on_network_sql = self._build_network_filter_sql(
            connection, "CAST(a.alert_time AS REAL)"
        )
        if {"evidence", "alert_evidence"} <= table_names:
            is_on_network_sql = self._build_alert_filter_sql(
                database, prefix, is_on_network_sql
            )
        connection.execute(
            f"CREATE TEMP VIEW {prefix}alerts AS "
            f"SELECT a.* FROM {database}.alerts a WHERE {is_on_network_sql}"
        )

    def _build_alert_filter_sql(
        self, database: str, prefix: str, alert_time_filter_sql: str
    ) -> str:
        """
        Builds the sql condition that keeps an alert when one of its
        evidence is in the <prefix>evidence view. An alert with no evidence
        linked to it is kept by its own time instead.

        Parameters:
            database: "main" or "run_db", where the alert_evidence table is.
            prefix: "" or "scoped_", what the name of the evidence view
                starts with.
            alert_time_filter_sql: sql condition that is true when the time
                of the alert is on this network.

        Returns:
            the sql condition.
        """
        # both forms keep the alerts that have evidence in the view, they
        # only differ in how sqlite runs them
        if getattr(self, "connection_only", False):
            has_evidence_on_network_sql = (
                f"a.alert_id IN (SELECT ae.alert_id FROM {prefix}evidence e "
                f"JOIN {database}.alert_evidence ae "
                "ON ae.evidence_id=e.evidence_id)"
            )
        else:
            has_evidence_on_network_sql = (
                f"EXISTS (SELECT 1 FROM {database}.alert_evidence ae "
                f"JOIN {prefix}evidence e "
                "ON e.evidence_id=ae.evidence_id WHERE ae.alert_id=a.alert_id)"
            )
        return (
            f"{has_evidence_on_network_sql} OR "
            f"(NOT EXISTS (SELECT 1 FROM {database}.alert_evidence ae "
            f"WHERE ae.alert_id=a.alert_id) AND {alert_time_filter_sql})"
        )

    @staticmethod
    def _hide_totals_of_all_networks(
        connection: sqlite3.Connection, table_names: set[str]
    ) -> None:
        """
        Creates temp views that hide the saved row counts of the evidence
        and alerts tables. Those counts are for all the networks together,
        so with them hidden the web interface counts the filtered rows.

        Parameters:
            connection: the sqlite connection of 1 request.
            table_names: the tables that exist in the main database.
        """
        if "history_totals" in table_names:
            connection.execute(
                "CREATE TEMP VIEW history_totals AS "
                "SELECT * FROM main.history_totals WHERE 0"
            )
        if "history_state" in table_names:
            connection.execute(
                "CREATE TEMP VIEW history_state AS "
                "SELECT * FROM main.history_state "
                "WHERE key<>'summary_complete'"
            )

    def save_filtered_evidence_ids(
        self,
        connection: sqlite3.Connection,
        database: str = "main",
        prefix: str = "",
    ) -> None:
        """
        Saves the ids of the evidence of this network in a temp table, and
        makes the <prefix>evidence view read from it. The view from
        create_filtered_detection_views() checks the network of every evidence
        each time it is read, which is slow for a request that reads it many
        times. This way it is checked once.

        Does nothing if create_filtered_detection_views() didn't create the
        view, or if this was already done in this connection. Raises ValueError
        for a database and prefix that create_filtered_detection_views()
        doesn't accept.

        Parameters:
            connection: the sqlite connection of 1 request, after
                create_filtered_detection_views() was called on it.
            database: "main" or "run_db", same as in
            create_filtered_detection_views().
            prefix: "" or "scoped_", same as in
            create_filtered_detection_views().
        """
        _check_view_target(database, prefix)
        evidence_view = f"{prefix}evidence"
        if not _has_temp_view(connection, evidence_view):
            return
        evidence_ids_table = f"{prefix}scope_evidence_ids"
        if _has_temp_table_or_view(connection, evidence_ids_table):
            return
        connection.execute(
            f"CREATE TEMP TABLE {evidence_ids_table} "
            "(evidence_id TEXT PRIMARY KEY) WITHOUT ROWID"
        )
        connection.execute(
            f"INSERT INTO {evidence_ids_table} "
            f"SELECT evidence_id FROM {evidence_view}"
        )
        connection.execute(f"DROP VIEW temp.{evidence_view}")
        connection.execute(
            f"CREATE TEMP VIEW {evidence_view} AS "
            f"SELECT e.* FROM {evidence_ids_table} s "
            f"JOIN {database}.evidence e ON e.evidence_id=s.evidence_id"
        )

    def create_filtered_flow_view(
        self, connection: sqlite3.Connection
    ) -> None:
        """
        Creates a temp view called flow_index with the flows of this
        network only. It is read instead of the real flow_index table of
        the web history db, which is not changed. A flow is kept when it
        was seen on this network, or when it caused an evidence of this
        network.

        Parameters:
            connection: a web history connection that has the flows.sqlite
                of the run attached as run_db, after
                create_filtered_detection_views(connection, "run_db",
                "scoped_") was called on it.
        """
        interface_sql = self._build_flow_interface_sql(connection)
        is_on_network_sql = self._build_network_filter_sql(
            connection,
            "f.event_time",
            interface_sql=f"COALESCE({interface_sql},'')",
        )
        run_table_names = _get_table_names(connection, "run_db")
        if {"evidence", "evidence_flows"} <= run_table_names:
            is_on_network_sql += (
                " OR EXISTS (SELECT 1 FROM run_db.evidence_flows ef "
                "JOIN scoped_evidence e "
                "ON e.evidence_id=ef.evidence_id WHERE ef.uid=f.uid)"
            )
        connection.execute(
            "CREATE TEMP VIEW flow_index AS "
            f"SELECT f.* FROM main.flow_index f WHERE {is_on_network_sql}"
        )

    @staticmethod
    def _build_flow_interface_sql(connection: sqlite3.Connection) -> str:
        """
        Builds the sql expression for the interface a flow of flow_index
        was seen on.

        Parameters:
            connection: a web history connection with run_db attached.

        Returns:
            sql expression that reads the interface from the
            flow_interfaces table of the web history db when that table
            exists, and from the json of the flow in run_db.flows
            otherwise.
        """
        interface_in_flow_json_sql = (
            "(SELECT CASE WHEN json_valid(rf.flow) THEN COALESCE("
            "NULLIF(json_extract(rf.flow,'$.interface'),'default'),'') "
            "ELSE '' END FROM run_db.flows rf WHERE rf.uid=f.uid)"
        )
        has_flow_interfaces_table = connection.execute(
            "SELECT 1 FROM main.sqlite_master WHERE name='flow_interfaces'"
        ).fetchone()
        if not has_flow_interfaces_table:
            return interface_in_flow_json_sql
        return (
            "COALESCE("
            "(SELECT interface FROM main.flow_interfaces WHERE uid=f.uid),"
            f"{interface_in_flow_json_sql},'')"
        )


@dataclass(frozen=True)
class SelectedNetworksFilter(InterfaceNetworkFilter):
    """
    The interfaces and networks the user chose to look at in the web
    interface. It is a group of InterfaceNetworkFilter objects, 1 for each
    selected interface, and it filters the same way a InterfaceNetworkFilter
    does.

    It doesn't write to any db. The network changes of its members come
    from the network_visits table of the web history db,
    <output_dir>/web_interface/history.sqlite, and it only creates temp
    tables (scope_attachments and scope_interface_visits) that are gone
    when the connection of the request is closed.

    Why we need it:
        - slips can capture from several interfaces at once, and each one
          changes network at its own times, so the list of network changes
          of 1 interface is not enough.
        - the user can ask for the current network, 1 interface, 1 network
          id, or only what was seen since the current connection started.

    How we use it:
        - RunDataReader._get_reader_for_requested_networks() in server.py
          creates one for each request that asks for a filter, and puts it in a
          copy of the reader as _active_network_filter.
        - the reader calls create_filtered_detection_views(),
          create_filtered_flow_view(), save_filtered_evidence_ids() and
          is_seen_on_network() on it, same as explained in
          InterfaceNetworkFilter.
        - only is_seen_on_network() and the sql condition are different here:
          every record is checked against the network of its own interface.
        - the filtering only uses the members. network_id here is just a
          label ("all", "multiple", "unavailable" or the one network id),
          visits is empty, and connection_start is the earliest start of
          the members.
    """

    # (interface name, its InterfaceNetworkFilter) for each selected interface
    members: tuple[tuple[str, InterfaceNetworkFilter], ...] = ()
    # True when slips captures from 1 interface only, so a record with no
    # interface stored can only be from that one
    allow_untagged: bool = False
    # True to keep only what was seen since the current connection of each
    # interface started
    connection_only: bool = False
    # True when no network was chosen. everything the selected interfaces
    # saw is kept, on any network
    all_networks: bool = False
    # True when the user chose 1 interface
    filter_interface: bool = False

    @property
    def selected_network_ids(self) -> frozenset[str]:
        """Returns the network ids of the selected interfaces."""
        return frozenset(member.network_id for _, member in self.members)

    def is_seen_on_network(
        self, timestamp: float, network_id: str = "", interface: str = ""
    ) -> bool:
        """
        Returns True if something seen at the given time was seen by one of
        the selected interfaces on its network.

        Parameters:
            timestamp: unix time it was seen.
            network_id: the network id stored with it, "" if none.
            interface: the interface stored with it, "" if none.
        """
        if self.all_networks:
            if not math.isfinite(timestamp):
                return False
            return any(
                member_interface == interface
                for member_interface, _ in self.members
            )
        has_real_network_id = _is_real_network_id(network_id)
        if self._is_stored_network_id_enough(has_real_network_id):
            return (
                math.isfinite(timestamp)
                and network_id in self.selected_network_ids
            )
        # with no interface and no real network id stored, we can only
        # guess the interface, and only when slips has just 1
        if not (interface or has_real_network_id or self.allow_untagged):
            return False
        return any(
            self._is_seen_by_member(
                member_interface, member, timestamp, network_id, interface
            )
            for member_interface, member in self.members
        )

    def _is_stored_network_id_enough(self, has_real_network_id: bool) -> bool:
        """
        Returns True if a record can be accepted by its stored network id
        alone, without checking its interface or its time.

        Parameters:
            has_real_network_id: True if the record stores an id that says
                which network it is.
        """
        if not has_real_network_id:
            return False
        return not self.connection_only and not self.filter_interface

    def _is_member_limited_to_connection(
        self, member: InterfaceNetworkFilter
    ) -> bool:
        """
        Returns True if only what this interface saw since its current
        connection started should be kept. That is the case when the user
        asked for it, and for a "run:" network, because without the router
        MAC we can't tell that an older connection was to the same network.

        Parameters:
            member: the InterfaceNetworkFilter of one selected interface.
        """
        return self.connection_only or _is_run_network_id(member.network_id)

    def _is_seen_by_member(
        self,
        member_interface: str,
        member: InterfaceNetworkFilter,
        timestamp: float,
        network_id: str,
        interface: str,
    ) -> bool:
        """
        Returns True if something was seen by the given selected interface
        on its network.

        Parameters:
            member_interface: name of the selected interface.
            member: the InterfaceNetworkFilter of that interface.
            timestamp: unix time it was seen.
            network_id: the network id stored with it, "" if none.
            interface: the interface stored with it, "" if none.
        """
        if interface and interface != member_interface:
            return False
        if self._is_member_limited_to_connection(member):
            if member.connection_start is None:
                return False
            if timestamp < member.connection_start:
                return False
        return member.is_seen_on_network(timestamp, network_id)

    def _build_network_filter_sql(
        self,
        connection: sqlite3.Connection,
        time_sql: str,
        stored_network_id_sql: str = "''",
        interface_sql: str = "''",
    ) -> str:
        """
        Builds the sql condition that only keeps the rows seen by one of
        the selected interfaces on its network. It is the sql version of
        is_seen_on_network(). The sql expressions are put in the query as is,
        so they must never come from the user.

        Parameters:
            connection: the sqlite connection of 1 request.
            time_sql: sql expression for the time of a row.
            stored_network_id_sql: sql expression for the network id stored
                with a row. '' when the table doesn't store one.
            interface_sql: sql expression for the interface stored with a
                row. '' when the table doesn't store one.

        Returns:
            the sql condition, or "0" when nothing can match.
        """
        self._save_members_in_temp_tables(connection)
        if self.all_networks:
            return (
                "EXISTS (SELECT 1 FROM scope_attachments a "
                f"WHERE ({interface_sql})=a.interface)"
            )
        member_filter_sql = self._build_member_filter_sql(
            time_sql, stored_network_id_sql, interface_sql
        )
        if not self._are_all_members_limited_to_connection():
            return member_filter_sql
        connection_starts = [
            member.connection_start
            for _, member in self.members
            if member.connection_start is not None
        ]
        if not connection_starts:
            return "0"
        # the earliest start is compared first and on its own, so sqlite
        # can use its index on the time column
        return (
            f"{time_sql}>={min(connection_starts)!r} "
            f"AND ({member_filter_sql})"
        )

    def _are_all_members_limited_to_connection(self) -> bool:
        """
        Returns True if every selected interface only keeps what it saw
        since its current connection started.
        """
        return self.connection_only or all(
            _is_run_network_id(member.network_id) for _, member in self.members
        )

    def _save_members_in_temp_tables(
        self, connection: sqlite3.Connection
    ) -> None:
        """
        Copies the selected interfaces to the scope_attachments temp table
        and their network changes to scope_interface_visits, so the sql
        condition of _build_network_filter_sql() can read them.

        Parameters:
            connection: the sqlite connection of 1 request.
        """
        connection.execute(
            "CREATE TEMP TABLE IF NOT EXISTS scope_attachments "
            "(interface TEXT PRIMARY KEY,network_id TEXT,start REAL,"
            "connection_only INTEGER)"
        )
        connection.execute(
            "CREATE TEMP TABLE IF NOT EXISTS scope_interface_visits "
            "(interface TEXT,changed_at REAL,network_id TEXT,"
            "PRIMARY KEY(interface,changed_at)) WITHOUT ROWID"
        )
        connection.executemany(
            "INSERT OR IGNORE INTO scope_attachments VALUES (?,?,?,?)",
            [
                (
                    member_interface,
                    member.network_id,
                    member.connection_start,
                    self._is_member_limited_to_connection(member),
                )
                for member_interface, member in self.members
            ],
        )
        connection.executemany(
            "INSERT OR IGNORE INTO scope_interface_visits VALUES (?,?,?)",
            [
                (member_interface, changed_at, network_id)
                for member_interface, member in self.members
                for changed_at, network_id in member.visits
            ],
        )

    def _build_member_filter_sql(
        self, time_sql: str, stored_network_id_sql: str, interface_sql: str
    ) -> str:
        """
        Builds the sql condition that is true when a row was seen by one of
        the interfaces in the scope_attachments temp table (alias a) on its
        network. Same checks as is_seen_on_network(), in the same order.

        Parameters:
            time_sql: sql expression for the time of a row.
            stored_network_id_sql: sql expression for the network id stored
                with a row.
            interface_sql: sql expression for the interface stored with a
                row.

        Returns:
            the sql condition.
        """
        # the stored network id is enough
        has_network_id_of_member_sql = (
            f"(NOT a.connection_only AND {int(not self.filter_interface)} "
            f"AND ({stored_network_id_sql})=a.network_id)"
        )
        # the row is from this interface. a row with no interface is
        # accepted when slips has 1 interface, or when it has a real
        # network id to check
        is_from_member_interface_sql = (
            f"(({interface_sql})=a.interface OR (({interface_sql})='' AND "
            f"({int(self.allow_untagged)} OR "
            f"(({stored_network_id_sql})<>'' "
            f"AND ({stored_network_id_sql}) NOT LIKE 'run:%'))))"
        )
        is_since_connection_sql = (
            f"(NOT a.connection_only OR {time_sql}>=a.start)"
        )
        was_on_network_sql = (
            "(SELECT v.network_id FROM scope_interface_visits v "
            f"WHERE v.interface=a.interface AND v.changed_at<={time_sql} "
            "ORDER BY v.changed_at DESC LIMIT 1)=a.network_id"
        )
        is_on_network_of_member_sql = (
            f"CASE WHEN ({stored_network_id_sql})=a.network_id THEN 1 "
            f"WHEN ({stored_network_id_sql})='' "
            f"OR ({stored_network_id_sql}) LIKE 'run:%' "
            f"THEN {was_on_network_sql} ELSE 0 END"
        )
        return (
            "EXISTS (SELECT 1 FROM scope_attachments a WHERE "
            f"({has_network_id_of_member_sql} OR "
            f"({is_from_member_interface_sql} "
            f"AND {is_since_connection_sql} "
            f"AND {is_on_network_of_member_sql})))"
        )
