"""The recent SMB activity of each client, kept in memory within limits."""

import ipaddress
import math
from collections import OrderedDict
from dataclasses import dataclass, field
from itertools import islice
from typing import Any, NamedTuple

from slips_files.common.scan_progress import ConfirmedScan

from .detection_settings_reader import SMBDetectionSettings

# the kinds of things remembered about a client
CONNECTION_ATTEMPT = "connection_attempt"
OPENED_SHARE = "opened_share"
MISMATCHED_PATH = "mismatched_path"
FAILED_LOGIN = "failed_login"
CHANGED_FILE = "changed_file"
# the old and the open-file names used to follow a file through renames
RENAMED_FILE = "renamed_file"
OPEN_FILE = "open_file"
WRITTEN_PROGRAM = "written_program"
SERVICE_REQUEST = "service_request"
# these are kept for max_seconds_between_related_actions, the rest for counting_window_seconds
LONG_KEPT_KINDS = {WRITTEN_PROGRAM, SERVICE_REQUEST}

# old entries looked at after each flow, so cleaning never takes long
CLEANUP_BATCH_SIZE = 8


class Observation(NamedTuple):
    """One thing a client did that we need to remember for a while."""

    timestamp: float
    # the server IP. for changed files it is the file instead
    target: str
    # depends on the kind: share name, account, file action, ...
    value: str
    uid: str


@dataclass
class ClientHistory:
    """
    What one client recently did on one network.

    Usage:
    - SMBBehaviorFinder keeps one per client and counts its observations.

    Why it is needed:
    - Most SMB behaviors only show up when several flows of the same client
      are looked at together.
    """

    # {(kind, what makes it different): Observation}
    observations: OrderedDict = field(default_factory=OrderedDict)
    # the kinds ever stored, to skip searching for kinds never seen
    observation_kinds: set[str] = field(default_factory=set)
    latest_flow_time: float = 0
    last_counted_at: float = -math.inf
    last_scan_time: float = -math.inf
    connection_attempt_count: int = 0
    # {evidence name: scan that is confirmed and still going}
    confirmed_scans: dict[str, ConfirmedScan] = field(default_factory=dict)


@dataclass
class SMBConnection:
    """
    What the different zeek logs said about one connection.

    Usage:
    - Filled from conn.log and smb_mapping.log lines with the same uid.

    Why it is needed:
    - Sent bytes are in conn.log while the proof that it is SMB is often in
      smb_mapping.log, and either one can arrive first.
    """

    latest_flow_time: float
    conn_flow: dict[str, Any] | None = None
    is_smb_in_conn_log: bool = False
    has_share_mapping: bool = False
    has_mismatched_path: bool = False
    # the IP written in the share path, when it isn't the server's IP
    path_server_ip: str | None = None
    share_observations: list[Observation] = field(default_factory=list)


@dataclass
class FlowBeingChecked:
    """
    The flow that is being checked now, with the values parsed from it.

    Usage:
    - Built once per flow by SMBBehaviorFinder.check_flow().

    Why it is needed:
    - Saves passing the same many values to every check.
    """

    flow: dict[str, Any]
    network_id: str
    history: ClientHistory
    timestamp: float
    server_ip: ipaddress.IPv4Address | ipaddress.IPv6Address
    port: int

    @property
    def uid(self) -> str:
        """The record id of SMB log lines, or the connection uid."""
        return str(self.flow.get("record_id") or self.flow["uid"])


def delete_old_entries(
    table: OrderedDict, oldest_useful_time: float
) -> list[Any]:
    """
    Deletes a few of the oldest entries of a memory table if they are too
    old to matter.

    Parameters:
        table: a table ordered from the least to the most recently used.
        oldest_useful_time: entries last used before this are deleted.

    Return:
        the deleted entries.
    """
    deleted_entries = []
    for key in list(islice(table, CLEANUP_BATCH_SIZE)):
        if _get_entry_time(table[key]) < oldest_useful_time:
            deleted_entries.append(table.pop(key))
    return deleted_entries


def _get_entry_time(entry: Any) -> float:
    """
    Parameters:
        entry: a value of one of the memory tables.

    Return:
        the capture time the entry was last used.
    """
    if isinstance(entry, (ClientHistory, SMBConnection)):
        return entry.latest_flow_time
    if isinstance(entry, tuple):
        return entry[0]
    return entry


class SMBHistoryKeeper:
    """
    Remembers clients, connections and flows, and forgets the oldest ones
    when a memory limit is reached.

    Usage:
    - The checkers of the smb_analyzer store and read observations here.

    Why it is needed:
    - A flood of flows must not make the module use more and more memory.
    """

    def __init__(self, settings: SMBDetectionSettings) -> None:
        """
        Parameters:
            settings: the smb_analyzer options, with the memory limits.
        """
        self.settings = settings
        # {(network id, client IP): ClientHistory}
        self.history_per_client: OrderedDict = OrderedDict()
        # {(network id, connection uid): SMBConnection}
        self.smb_connections: OrderedDict = OrderedDict()
        # {(network id, record id): time}
        self.checked_record_ids: OrderedDict = OrderedDict()
        self.newest_flow_time = 0.0
        self.total_observation_count = 0
        # how many times something was forgotten because of a memory limit
        self.dropped_context_count = 0

    def is_too_late(self, timestamp: float) -> bool:
        """
        Also keeps track of the newest capture time seen.

        Parameters:
            timestamp: capture time of a flow.

        Return:
            True if the flow arrived too long after newer ones to be used.
        """
        self.newest_flow_time = max(self.newest_flow_time, timestamp)
        return timestamp < (
            self.newest_flow_time - self.settings.max_flow_delay_seconds
        )

    def get_oldest_useful_time(self) -> float:
        """Entries older than this can't be related to any new flow."""
        return (
            self.newest_flow_time
            - self.settings.max_flow_delay_seconds
            - self.settings.max_seconds_between_related_actions
        )

    def delete_expired_entries(self) -> None:
        """
        Forgets a few of the oldest entries that are too old to matter,
        including those of clients that went quiet.
        """
        oldest_useful_time = self.get_oldest_useful_time()
        for history in delete_old_entries(
            self.history_per_client, oldest_useful_time
        ):
            self.total_observation_count -= len(history.observations)
        delete_old_entries(self.smb_connections, oldest_useful_time)
        delete_old_entries(self.checked_record_ids, oldest_useful_time)

    def _drop_expired_observations(self, history: ClientHistory) -> None:
        """
        Forgets the oldest observations of a client that are too old to
        matter.

        Parameters:
            history: the client's history.
        """
        for observation_key in list(
            islice(history.observations, CLEANUP_BATCH_SIZE)
        ):
            if observation_key[0] in LONG_KEPT_KINDS:
                kept_seconds = (
                    self.settings.max_seconds_between_related_actions
                )
            else:
                kept_seconds = self.settings.counting_window_seconds
            observation = history.observations[observation_key]
            if observation.timestamp < self.newest_flow_time - kept_seconds:
                del history.observations[observation_key]
                self.total_observation_count -= 1

    def _enforce_observation_limits(self, history: ClientHistory) -> None:
        """
        Forgets the oldest observations until both the limit of this client
        and the limit of all clients together are respected.

        Parameters:
            history: the client that just got a new observation.
        """
        while (
            len(history.observations)
            > self.settings.max_actions_kept_per_client
        ):
            history.observations.popitem(last=False)
            self.total_observation_count -= 1
            self.dropped_context_count += 1
        while (
            self.total_observation_count
            > self.settings.max_actions_kept_for_all_clients
        ):
            oldest_client = next(iter(self.history_per_client))
            oldest_history = self.history_per_client[oldest_client]
            if not oldest_history.observations:
                self.history_per_client.pop(oldest_client)
                continue
            oldest_history.observations.popitem(last=False)
            self.total_observation_count -= 1
            self.dropped_context_count += 1

    def store_observation(
        self,
        history: ClientHistory,
        kind: str,
        key: str,
        observation: Observation,
    ) -> None:
        """
        Remembers one thing a client did. Storing the same key again only
        updates it, so retries don't increase any count.

        Parameters:
            history: the client's history.
            kind: one of the kinds defined at the top of this file.
            key: what makes it different, e.g. a server or a file.
            observation: what to remember.
        """
        self._drop_expired_observations(history)
        history.observation_kinds.add(kind)
        observation_key = (kind, key)
        previous = history.observations.get(observation_key)
        if previous and previous.timestamp > observation.timestamp:
            return
        if observation_key not in history.observations:
            self.total_observation_count += 1
        history.observations[observation_key] = observation
        history.observations.move_to_end(observation_key)
        self._enforce_observation_limits(history)

    def get_recent_observations(
        self,
        history: ClientHistory,
        kind: str,
        end_time: float,
        seconds: float | None = None,
    ) -> list[Observation]:
        """
        Parameters:
            history: the client's history.
            kind: the kind of observations wanted.
            end_time: newest capture time to include.
            seconds: how far back to look. defaults to counting_window_seconds.

        Return:
            the observations of this kind in that time range.
        """
        if kind not in history.observation_kinds:
            return []
        if seconds is None:
            seconds = self.settings.counting_window_seconds
        return [
            observation
            for (stored_kind, _), observation in history.observations.items()
            if stored_kind == kind
            and end_time - seconds <= observation.timestamp <= end_time
        ]

    def delete_observations(self, history: ClientHistory, kind: str) -> None:
        """
        Forgets all observations of one kind, once a followed scan replaces
        them.

        Parameters:
            history: the client's history.
            kind: the kind to forget.
        """
        for observation_key in [
            key for key in history.observations if key[0] == kind
        ]:
            del history.observations[observation_key]
            self.total_observation_count -= 1
        history.observation_kinds.discard(kind)

    def get_client_history(
        self, client_key: tuple[str, str], timestamp: float
    ) -> ClientHistory:
        """
        Returns the history of a client, creating it if needed, and forgets
        the clients seen longest ago when a memory limit is reached.

        Parameters:
            client_key: (network id, client IP).
            timestamp: capture time of the flow.
        """
        history = self.history_per_client.setdefault(
            client_key, ClientHistory()
        )
        history.latest_flow_time = max(history.latest_flow_time, timestamp)
        self.history_per_client.move_to_end(client_key)
        while (
            len(self.history_per_client)
            > self.settings.max_clients_kept_in_memory
            or self.total_observation_count
            > self.settings.max_actions_kept_for_all_clients
        ):
            _, dropped = self.history_per_client.popitem(last=False)
            self.total_observation_count -= len(dropped.observations)
            self.dropped_context_count += 1
        return history

    def is_already_checked(
        self, network_id: str, flow: dict[str, Any], timestamp: float
    ) -> bool:
        """
        Remembers the flow so that receiving it twice doesn't count twice.

        Parameters:
            network_id: the network the flow was seen on.
            flow: the flow.
            timestamp: capture time of the flow.

        Return:
            True if this flow was checked before.
        """
        record_key = (
            network_id,
            flow.get("record_id") or (flow.get("type_"), flow["uid"]),
        )
        if record_key in self.checked_record_ids:
            return True
        self.checked_record_ids[record_key] = timestamp
        while (
            len(self.checked_record_ids)
            > self.settings.max_actions_kept_for_all_clients
        ):
            self.checked_record_ids.popitem(last=False)
        return False

    def get_smb_connection(
        self, network_id: str, flow: dict[str, Any], timestamp: float
    ) -> SMBConnection:
        """
        Parameters:
            network_id: the network the flow was seen on.
            flow: a flow of the connection.
            timestamp: capture time of the flow.

        Return:
            what we know about this connection. connections that moved no
            data yet aren't kept, to save memory.
        """
        connection_key = (network_id, flow["uid"])
        connection = self.smb_connections.get(connection_key) or SMBConnection(
            timestamp
        )
        connection.latest_flow_time = max(
            connection.latest_flow_time, timestamp
        )
        is_worth_keeping = (
            flow.get("type_") != "conn"
            or connection_key in self.smb_connections
            or float(flow.get("sbytes") or 0) + float(flow.get("dbytes") or 0)
            > 0
        )
        if is_worth_keeping:
            self.smb_connections[connection_key] = connection
            self.smb_connections.move_to_end(connection_key)
        while (
            len(self.smb_connections)
            > self.settings.max_smb_connections_kept_in_memory
        ):
            self.smb_connections.popitem(last=False)
            self.dropped_context_count += 1
        return connection
