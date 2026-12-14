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
# these are kept for max_seconds_between_related_actions, the rest for
# counting_window_seconds
ACTION_KINDS_KEPT_LONGER = {WRITTEN_PROGRAM, SERVICE_REQUEST}

# old entries looked at after each flow, so cleaning never takes long
CLEANUP_BATCH_SIZE = 8


class ClientAction(NamedTuple):
    """One thing a client did that we need to remember for a while."""

    timestamp: float
    # the server IP. for changed files it is the file instead
    server_ip_or_file: str
    # depends on the kind: share name, account, file action, ...
    action_detail: str
    uid: str


@dataclass
class ClientHistory:
    """
    What one client recently did on one network.

    Usage:
    - SMBBehaviorFinder keeps one per client and counts its actions.

    Why it is needed:
    - Most SMB behaviors only show up when several flows of the same client
      are looked at together.
    """

    # {(kind, what makes it different): ClientAction}
    client_actions: OrderedDict = field(default_factory=OrderedDict)
    # the kinds ever stored, to skip searching for kinds never seen
    stored_action_kinds: set[str] = field(default_factory=set)
    latest_flow_time: float = 0
    last_behavior_count_time: float = -math.inf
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
    conn_log_flow: dict[str, Any] | None = None
    is_smb_in_conn_log: bool = False
    has_share_mapping: bool = False
    has_mismatched_path: bool = False
    # the IP written in the share path, when it isn't the server's IP
    ip_in_share_path: str | None = None
    opened_share_actions: list[ClientAction] = field(default_factory=list)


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
    client_history: ClientHistory
    timestamp: float
    server_ip: ipaddress.IPv4Address | ipaddress.IPv6Address
    server_port: int

    @property
    def uid(self) -> str:
        """The record id of SMB log lines, or the connection uid."""
        return str(self.flow.get("record_id") or self.flow["uid"])


def delete_old_entries(
    memory_table: OrderedDict, oldest_useful_time: float
) -> list[Any]:
    """
    Deletes a few of the oldest entries of a memory table if they are too
    old to matter.

    Parameters:
        memory_table: a table ordered from the least to the most recently used.
        oldest_useful_time: entries last used before this are deleted.

    Return:
        the deleted entries.
    """
    deleted_entries = []
    for entry_key in list(islice(memory_table, CLEANUP_BATCH_SIZE)):
        if _get_last_used_time(memory_table[entry_key]) < oldest_useful_time:
            deleted_entries.append(memory_table.pop(entry_key))
    return deleted_entries


def _get_last_used_time(entry: Any) -> float:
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
    - The checkers of the smb_analyzer store and read client actions here.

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
        self.connection_per_uid: OrderedDict = OrderedDict()
        # {(network id, record id): time}
        self.checked_record_ids: OrderedDict = OrderedDict()
        self.newest_flow_time = 0.0
        self.total_stored_action_count = 0
        # how many times something was forgotten because of a memory limit
        self.forgotten_entry_count = 0

    def is_flow_too_late(self, timestamp: float) -> bool:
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

    def delete_expired_memory_entries(self) -> None:
        """
        Forgets a few of the oldest entries that are too old to matter,
        including those of clients that went quiet.
        """
        oldest_useful_time = self.get_oldest_useful_time()
        for client_history in delete_old_entries(
            self.history_per_client, oldest_useful_time
        ):
            self.total_stored_action_count -= len(
                client_history.client_actions
            )
        delete_old_entries(self.connection_per_uid, oldest_useful_time)
        delete_old_entries(self.checked_record_ids, oldest_useful_time)

    def _delete_expired_client_actions(
        self, client_history: ClientHistory
    ) -> None:
        """
        Forgets the oldest actions of a client that are too old to matter.

        Parameters:
            client_history: the client's history.
        """
        for action_key in list(
            islice(client_history.client_actions, CLEANUP_BATCH_SIZE)
        ):
            if action_key[0] in ACTION_KINDS_KEPT_LONGER:
                kept_seconds = (
                    self.settings.max_seconds_between_related_actions
                )
            else:
                kept_seconds = self.settings.counting_window_seconds
            client_action = client_history.client_actions[action_key]
            if client_action.timestamp < self.newest_flow_time - kept_seconds:
                del client_history.client_actions[action_key]
                self.total_stored_action_count -= 1

    def _enforce_action_memory_limits(
        self, client_history: ClientHistory
    ) -> None:
        """
        Forgets the oldest actions until both the limit of this client
        and the limit of all clients together are respected.

        Parameters:
            client_history: the client that just got a new action.
        """
        while (
            len(client_history.client_actions)
            > self.settings.max_actions_kept_per_client
        ):
            client_history.client_actions.popitem(last=False)
            self.total_stored_action_count -= 1
            self.forgotten_entry_count += 1
        while (
            self.total_stored_action_count
            > self.settings.max_actions_kept_for_all_clients
        ):
            oldest_client = next(iter(self.history_per_client))
            oldest_client_history = self.history_per_client[oldest_client]
            if not oldest_client_history.client_actions:
                self.history_per_client.pop(oldest_client)
                continue
            oldest_client_history.client_actions.popitem(last=False)
            self.total_stored_action_count -= 1
            self.forgotten_entry_count += 1

    def store_client_action(
        self,
        client_history: ClientHistory,
        action_kind: str,
        entry_key: str,
        client_action: ClientAction,
    ) -> None:
        """
        Remembers one thing a client did. Storing the same key again only
        updates it, so retries don't increase any count.

        Parameters:
            client_history: the client's history.
            action_kind: one of the kinds defined at the top of this file.
            entry_key: what makes it different, e.g. a server or a file.
            client_action: what to remember.
        """
        self._delete_expired_client_actions(client_history)
        client_history.stored_action_kinds.add(action_kind)
        action_key = (action_kind, entry_key)
        previous_action = client_history.client_actions.get(action_key)
        if (
            previous_action
            and previous_action.timestamp > client_action.timestamp
        ):
            return
        if action_key not in client_history.client_actions:
            self.total_stored_action_count += 1
        client_history.client_actions[action_key] = client_action
        client_history.client_actions.move_to_end(action_key)
        self._enforce_action_memory_limits(client_history)

    def get_recent_client_actions(
        self,
        client_history: ClientHistory,
        action_kind: str,
        end_time: float,
        seconds: float | None = None,
    ) -> list[ClientAction]:
        """
        Parameters:
            client_history: the client's history.
            action_kind: the kind of actions wanted.
            end_time: newest capture time to include.
            seconds: how far back to look. defaults to counting_window_seconds.

        Return:
            the actions of this kind in that time range.
        """
        if action_kind not in client_history.stored_action_kinds:
            return []
        if seconds is None:
            seconds = self.settings.counting_window_seconds
        return [
            client_action
            for (
                stored_kind,
                _,
            ), client_action in client_history.client_actions.items()
            if stored_kind == action_kind
            and end_time - seconds <= client_action.timestamp <= end_time
        ]

    def delete_client_actions_of_kind(
        self, client_history: ClientHistory, action_kind: str
    ) -> None:
        """
        Forgets all actions of one kind, once a followed scan replaces
        them.

        Parameters:
            client_history: the client's history.
            action_kind: the kind to forget.
        """
        for action_key in [
            entry_key
            for entry_key in client_history.client_actions
            if entry_key[0] == action_kind
        ]:
            del client_history.client_actions[action_key]
            self.total_stored_action_count -= 1
        client_history.stored_action_kinds.discard(action_kind)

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
        client_history = self.history_per_client.setdefault(
            client_key, ClientHistory()
        )
        client_history.latest_flow_time = max(
            client_history.latest_flow_time, timestamp
        )
        self.history_per_client.move_to_end(client_key)
        while (
            len(self.history_per_client)
            > self.settings.max_clients_kept_in_memory
            or self.total_stored_action_count
            > self.settings.max_actions_kept_for_all_clients
        ):
            _, forgotten_history = self.history_per_client.popitem(last=False)
            self.total_stored_action_count -= len(
                forgotten_history.client_actions
            )
            self.forgotten_entry_count += 1
        return client_history

    def is_flow_already_checked(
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
        connection = self.connection_per_uid.get(
            connection_key
        ) or SMBConnection(timestamp)
        connection.latest_flow_time = max(
            connection.latest_flow_time, timestamp
        )
        is_worth_keeping = (
            flow.get("type_") != "conn"
            or connection_key in self.connection_per_uid
            or float(flow.get("sbytes") or 0) + float(flow.get("dbytes") or 0)
            > 0
        )
        if is_worth_keeping:
            self.connection_per_uid[connection_key] = connection
            self.connection_per_uid.move_to_end(connection_key)
        while (
            len(self.connection_per_uid)
            > self.settings.max_smb_connections_kept_in_memory
        ):
            self.connection_per_uid.popitem(last=False)
            self.forgotten_entry_count += 1
        return connection
