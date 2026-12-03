"""Remembers what each client recently did over SMB and finds the suspicious
behaviors in it."""

import ipaddress
import math
from collections import OrderedDict
from dataclasses import dataclass, field
from itertools import islice
from typing import Any, NamedTuple

from slips_files.common.scan_progress import ConfirmedScan, get_scan_confidence
from slips_files.core.supported_logfiles import SMB_LOG_TYPES

from .detection_settings_reader import SMBDetectionSettings

CHECKED_FLOW_TYPES = {"conn", *SMB_LOG_TYPES}
# zeek TCP states of connections that were never established
FAILED_TCP_STATES = {"S0", "REJ", "RSTOS0"}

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
# these are kept for correlation_seconds, the rest for window_seconds
LONG_KEPT_KINDS = {WRITTEN_PROGRAM, SERVICE_REQUEST}

# results of a connection attempt
FAILED_AFTER_SYN = "failed_after_syn"
FAILED_WITHOUT_SYN = "failed_without_syn"
ANSWERED = "answered"

# what a followed scan counts, shown in the evidence
SERVERS = "SMB hosts"
SHARE_NAMES = "SMB share names"

# old entries looked at after each flow, so cleaning never takes long
CLEANUP_BATCH_SIZE = 8
# supporting uids added to one evidence besides the triggering flow
MAX_SUPPORTING_UIDS = 18


@dataclass
class SMBFinding:
    """
    One suspicious behavior, with all that is needed to set its evidence.

    Usage:
    - SMBBehaviorFinder.check_flow() returns them and the SMBAnalyzer
      module turns each one into an evidence.

    Why it is needed:
    - It keeps the detection logic away from the database and the evidence
      format.
    """

    evidence_type_name: str
    # the flow that made us report this
    flow: dict[str, Any]
    description: str
    uids: list[str]
    details: dict[str, Any]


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


class SMBBehaviorFinder:
    """
    Finds suspicious SMB behaviors in zeek flows.

    Usage:
    - Give every conn and SMB related flow to check_flow(), it returns the
      behaviors found.

    Why it is needed:
    - It keeps a limited amount of recent history in memory, so it needs no
      redis keys or disk queries.
    """

    def __init__(self, settings: SMBDetectionSettings) -> None:
        """
        Parameters:
            settings: thresholds and limits. they are validated here.
        """
        settings.validate()
        self.settings = settings
        # {(network id, client IP): ClientHistory}
        self.history_per_client: OrderedDict = OrderedDict()
        # {(network id, connection uid): SMBConnection}
        self.smb_connections: OrderedDict = OrderedDict()
        # {(network id, client, evidence, server): (time, confidence)}
        self.last_report_per_evidence: OrderedDict = OrderedDict()
        # {(network id, record id): time}
        self.checked_record_ids: OrderedDict = OrderedDict()
        self.newest_flow_time = 0.0
        self.total_observation_count = 0
        # how many times something was forgotten because of a memory limit
        self.dropped_context_count = 0
        self.allowed_external_networks = [
            ipaddress.ip_network(network, strict=False)
            for network in settings.external_allowed_networks
        ]

    @staticmethod
    def split_share_path(path: str) -> tuple[str, str]:
        """
        Splits a path like \\\\server\\share without looking up the server.

        Parameters:
            path: the SMB path as zeek logged it.

        Return:
            (server, share) in lower case, or two empty strings if the path
            doesn't have both.
        """
        parts = str(path or "").replace("/", "\\").lstrip("\\").split("\\")
        if len(parts) < 2:
            return "", ""
        return parts[0].lower(), parts[1].lower()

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
                kept_seconds = self.settings.correlation_seconds
            else:
                kept_seconds = self.settings.window_seconds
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
        while len(history.observations) > self.settings.max_events_per_source:
            history.observations.popitem(last=False)
            self.total_observation_count -= 1
            self.dropped_context_count += 1
        while self.total_observation_count > self.settings.max_total_events:
            oldest_client = next(iter(self.history_per_client))
            oldest_history = self.history_per_client[oldest_client]
            if not oldest_history.observations:
                self.history_per_client.pop(oldest_client)
                continue
            oldest_history.observations.popitem(last=False)
            self.total_observation_count -= 1
            self.dropped_context_count += 1

    def _store_observation(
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

    def _get_recent_observations(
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
            seconds: how far back to look. defaults to window_seconds.

        Return:
            the observations of this kind in that time range.
        """
        if kind not in history.observation_kinds:
            return []
        if seconds is None:
            seconds = self.settings.window_seconds
        return [
            observation
            for (stored_kind, _), observation in history.observations.items()
            if stored_kind == kind
            and end_time - seconds <= observation.timestamp <= end_time
        ]

    def _delete_observations(self, history: ClientHistory, kind: str) -> None:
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

    def _add_finding(
        self,
        findings: list[SMBFinding],
        network_id: str,
        evidence_type_name: str,
        flow: dict[str, Any],
        description: str,
        observations: list[Observation] | None = None,
        server_ip: str = "",
        **details: Any,
    ) -> bool:
        """
        Adds a finding unless the evidence is turned off, or it was reported
        recently and nothing got worse.

        Parameters:
            findings: list to add to.
            network_id: the network the flow was seen on.
            evidence_type_name: name of the SMB evidence.
            flow: the flow that triggered it.
            description: text of the evidence.
            observations: what else supports this finding.
            server_ip: set it to repeat the evidence per server, not only
                per client.
            details: counts and other facts stored with the evidence.

        Return:
            True if the finding was added.
        """
        is_enabled, _, default_confidence = self.settings.get_rule_options(
            evidence_type_name
        )
        if not is_enabled:
            return False
        timestamp = float(flow["starttime"])
        report_key = (network_id, flow["saddr"], evidence_type_name, server_ip)
        last_time, last_confidence = self.last_report_per_evidence.get(
            report_key, (-math.inf, 0)
        )
        confidence = details.get("scan_confidence", default_confidence)
        if (
            timestamp < last_time + self.settings.cooldown_seconds
            and confidence <= last_confidence
            and not details.get("continuation")
            and not details.get("confirmation")
        ):
            return False
        self._remember_report(report_key, timestamp, confidence)
        findings.append(
            SMBFinding(
                evidence_type_name,
                flow.copy(),
                description,
                self._collect_uids(flow, observations or []),
                {
                    "window_seconds": self.settings.window_seconds,
                    "connection_uid": flow["uid"],
                    **details,
                },
            )
        )
        return True

    def _remember_report(
        self, report_key: tuple, timestamp: float, confidence: float
    ) -> None:
        """
        Saves when an evidence was reported, so it isn't repeated too soon.

        Parameters:
            report_key: (network id, client, evidence, server).
            timestamp: capture time of the report.
            confidence: confidence that was reported.
        """
        self.last_report_per_evidence[report_key] = (timestamp, confidence)
        self.last_report_per_evidence.move_to_end(report_key)
        while len(self.last_report_per_evidence) > self.settings.max_cooldowns:
            self.last_report_per_evidence.popitem(last=False)

    @staticmethod
    def _collect_uids(
        flow: dict[str, Any], observations: list[Observation]
    ) -> list[str]:
        """
        Parameters:
            flow: the flow that triggered the finding.
            observations: what else supports it.

        Return:
            the uids to attach to the evidence, without repeats.
        """
        uids = [str(flow.get("record_id") or flow["uid"]), str(flow["uid"])]
        uids.extend(
            observation.uid
            for observation in observations[-MAX_SUPPORTING_UIDS:]
        )
        return list(dict.fromkeys(uids))

    def _count_into_confirmed_scan(
        self,
        history: ClientHistory,
        network_id: str,
        evidence_type_name: str,
        flow: dict[str, Any],
        target: str,
    ) -> list[SMBFinding]:
        """
        Adds one more target to a scan that is already confirmed, and reports
        it again only when it grew a lot.

        Parameters:
            history: the client's history.
            network_id: the network the flow was seen on.
            evidence_type_name: SMB_SCAN or SMB_SHARE_SWEEP.
            flow: the flow that reached the target.
            target: the server or share name. retries of it count once.

        Return:
            a finding when the next milestone is reached, otherwise nothing.
        """
        scan = history.confirmed_scans[evidence_type_name]
        timestamp = float(flow["starttime"])
        findings: list[SMBFinding] = []
        if timestamp < scan.first_flow_time:
            return findings
        scan.add_target(
            target, str(flow.get("record_id") or flow["uid"]), timestamp
        )
        if evidence_type_name == "SMB_SCAN":
            history.last_scan_time = max(history.last_scan_time, timestamp)
        if not scan.has_reached_next_milestone():
            return findings
        is_enabled = self.settings.get_rule_options(evidence_type_name)[0]
        if not is_enabled:
            scan.raise_next_milestone()
            return findings
        if self._add_growing_scan_finding(
            findings, network_id, evidence_type_name, flow, scan
        ):
            scan.raise_next_milestone()
        return findings

    def _add_growing_scan_finding(
        self,
        findings: list[SMBFinding],
        network_id: str,
        evidence_type_name: str,
        flow: dict[str, Any],
        scan: ConfirmedScan,
    ) -> bool:
        """
        Reports how big a confirmed scan became.

        Parameters:
            findings: list to add to.
            network_id: the network the flow was seen on.
            evidence_type_name: SMB_SCAN or SMB_SHARE_SWEEP.
            flow: the flow that reached the milestone.
            scan: the followed scan.

        Return:
            True if the finding was added.
        """
        timestamp = float(flow["starttime"])
        target_count = scan.distinct_targets.estimate()
        if evidence_type_name == "SMB_SCAN":
            activity = "SMB scan"
        else:
            activity = "SMB share sweep"
        recent_targets = [
            Observation(timestamp, "", "", uid)
            for uid in scan.uid_per_recent_target.values()
        ]
        return self._add_finding(
            findings,
            network_id,
            evidence_type_name,
            flow,
            f"{flow['saddr']} is still doing a confirmed {activity}: about "
            f"{target_count} different {scan.counted_item_name} in "
            f"{timestamp - scan.first_flow_time:g}s.",
            recent_targets,
            scan_confidence=1.0,
            continuation=True,
            approximate=True,
            distinct_count=target_count,
            count_unit=scan.counted_item_name,
        )

    def _start_following_scan(
        self,
        history: ClientHistory,
        evidence_type_name: str,
        target_uid_pairs: list[tuple[str, str]],
        observations: list[Observation],
        confirmed_at: float,
        counted_item_name: str,
        observation_kind: str,
    ) -> None:
        """
        Replaces the remembered targets of a confirmed scan with a small
        counter, to save memory while the scan goes on.

        Parameters:
            history: the client's history.
            evidence_type_name: SMB_SCAN or SMB_SHARE_SWEEP.
            target_uid_pairs: (target, uid) pairs that confirmed the scan.
            observations: the observations that confirmed the scan.
            confirmed_at: capture time of the confirmation.
            counted_item_name: SERVERS or SHARE_NAMES.
            observation_kind: the kind of observations to forget.
        """
        history.confirmed_scans[evidence_type_name] = (
            ConfirmedScan.start_from_targets(
                target_uid_pairs,
                min(observation.timestamp for observation in observations),
                confirmed_at,
                counted_item_name,
            )
        )
        self._delete_observations(history, observation_kind)

    def _rate_scan(self, attempts: list[Observation]) -> tuple[float, bool]:
        """
        Only failed connections where we saw the SYN can make us more sure
        that this is a scan.

        Parameters:
            attempts: recent connection attempts, one per server.

        Return:
            (confidence of the scan, True if it is confirmed).
        """
        failed_after_syn_ratio = sum(
            attempt.value == FAILED_AFTER_SYN for attempt in attempts
        ) / len(attempts)
        confidence = get_scan_confidence(
            self.settings.get_rule_options("SMB_SCAN")[2],
            len(attempts),
            self.settings.scan_min_hosts,
            failed_after_syn_ratio,
        )
        is_confirmed = (
            len(attempts) >= max(100, 10 * self.settings.scan_min_hosts)
            and failed_after_syn_ratio >= 0.95
        )
        return confidence, is_confirmed

    def _check_scan(
        self,
        findings: list[SMBFinding],
        history: ClientHistory,
        network_id: str,
        flow: dict[str, Any],
        attempts: list[Observation],
    ) -> None:
        """
        Looks for connection attempts to many servers where most failed.

        Parameters:
            findings: list to add to.
            history: the client's history.
            network_id: the network the flow was seen on.
            flow: the flow being checked.
            attempts: recent connection attempts, one per server.
        """
        if len(attempts) < self.settings.scan_min_hosts:
            return
        failed_count = sum(
            attempt.value in {FAILED_AFTER_SYN, FAILED_WITHOUT_SYN}
            for attempt in attempts
        )
        if failed_count / len(attempts) < self.settings.scan_min_failure_ratio:
            return
        timestamp = float(flow["starttime"])
        history.last_scan_time = max(history.last_scan_time, timestamp)
        confidence, is_confirmed = self._rate_scan(attempts)
        was_added = self._add_finding(
            findings,
            network_id,
            "SMB_SCAN",
            flow,
            f"{flow['saddr']} tried to connect to {len(attempts)} different "
            f"SMB servers in {self.settings.window_seconds:g}s, and "
            f"{failed_count} of those connections failed.",
            attempts,
            distinct_hosts=len(attempts),
            failed_hosts=failed_count,
            scan_confidence=confidence,
            confirmation=is_confirmed,
        )
        is_enabled = self.settings.get_rule_options("SMB_SCAN")[0]
        if is_confirmed and (was_added or not is_enabled):
            self._start_following_scan(
                history,
                "SMB_SCAN",
                [(attempt.target, attempt.uid) for attempt in attempts],
                attempts,
                timestamp,
                SERVERS,
                CONNECTION_ATTEMPT,
            )

    def _rate_share_sweep(self, server_count: int, name_count: int) -> float:
        """
        Parameters:
            server_count: servers with an opened share.
            name_count: different share names opened.

        Return:
            confidence of the sweep, from whichever of the two is stronger.
        """
        base_confidence = self.settings.get_rule_options("SMB_SHARE_SWEEP")[2]
        return max(
            get_scan_confidence(
                base_confidence, server_count, self.settings.share_min_hosts
            ),
            get_scan_confidence(
                base_confidence, name_count, self.settings.share_min_names
            ),
        )

    def _start_following_share_sweep(
        self,
        history: ClientHistory,
        opened_shares: list[Observation],
        confirmed_at: float,
        is_counting_servers: bool,
    ) -> None:
        """
        Keeps counting only what confirmed the sweep: servers or share names.

        Parameters:
            history: the client's history.
            opened_shares: the shares that confirmed the sweep.
            confirmed_at: capture time of the confirmation.
            is_counting_servers: False to count share names instead.
        """
        if is_counting_servers:
            counted_item_name = SERVERS
            pairs = [(share.target, share.uid) for share in opened_shares]
        else:
            counted_item_name = SHARE_NAMES
            pairs = [(share.value, share.uid) for share in opened_shares]
        self._start_following_scan(
            history,
            "SMB_SHARE_SWEEP",
            pairs,
            opened_shares,
            confirmed_at,
            counted_item_name,
            OPENED_SHARE,
        )

    def _check_share_sweep(
        self,
        findings: list[SMBFinding],
        history: ClientHistory,
        network_id: str,
        flow: dict[str, Any],
        opened_shares: list[Observation],
    ) -> None:
        """
        Looks for shares opened on many servers, or many share names.

        Parameters:
            findings: list to add to.
            history: the client's history.
            network_id: the network the flow was seen on.
            flow: the flow being checked.
            opened_shares: recently opened shares.
        """
        servers = {share.target for share in opened_shares}
        share_names = {share.value for share in opened_shares}
        if (
            len(servers) < self.settings.share_min_hosts
            and len(share_names) < self.settings.share_min_names
        ):
            return
        has_enough_servers = len(servers) >= max(
            100, 10 * self.settings.share_min_hosts
        )
        has_enough_names = len(share_names) >= max(
            100, 10 * self.settings.share_min_names
        )
        is_confirmed = has_enough_servers or has_enough_names
        was_added = self._add_finding(
            findings,
            network_id,
            "SMB_SHARE_SWEEP",
            flow,
            f"{flow['saddr']} opened {len(share_names)} different SMB share "
            f"names on {len(servers)} servers in "
            f"{self.settings.window_seconds:g}s.",
            opened_shares,
            distinct_hosts=len(servers),
            distinct_share_names=len(share_names),
            scan_confidence=self._rate_share_sweep(
                len(servers), len(share_names)
            ),
            confirmation=is_confirmed,
        )
        is_enabled = self.settings.get_rule_options("SMB_SHARE_SWEEP")[0]
        if is_confirmed and (was_added or not is_enabled):
            self._start_following_share_sweep(
                history,
                opened_shares,
                float(flow["starttime"]),
                has_enough_servers,
            )

    def _get_most_repeated_mismatch(
        self, history: ClientHistory, end_time: float
    ) -> list[Observation]:
        """
        Parameters:
            history: the client's history.
            end_time: newest capture time to include.

        Return:
            the recent mismatches of the wrong path IP that was sent to the
            most servers.
        """
        mismatches_per_path_ip: dict[str, list[Observation]] = {}
        for mismatch in self._get_recent_observations(
            history, MISMATCHED_PATH, end_time
        ):
            mismatches_per_path_ip.setdefault(mismatch.value, []).append(
                mismatch
            )
        return max(mismatches_per_path_ip.values(), key=len, default=[])

    def _is_spreading(
        self,
        history: ClientHistory,
        timestamp: float,
        attempted_count: int,
        opened_count: int,
        mismatched_count: int,
    ) -> bool:
        """
        Parameters:
            history: the client's history.
            timestamp: capture time of the flow being checked.
            attempted_count: servers it recently tried to connect to.
            opened_count: servers it recently opened shares on.
            mismatched_count: servers that got the same wrong path IP.

        Return:
            True if the client reached many servers or recently did a
            confirmed scan.
        """
        enough_servers = self.settings.propagation_min_hosts
        if max(attempted_count, opened_count, mismatched_count) >= (
            enough_servers
        ):
            return True
        return (
            "SMB_SCAN" in history.confirmed_scans
            and timestamp - history.last_scan_time
            <= self.settings.correlation_seconds
        )

    def _check_mismatched_paths(
        self,
        findings: list[SMBFinding],
        history: ClientHistory,
        network_id: str,
        flow: dict[str, Any],
        attempts: list[Observation],
        opened_shares: list[Observation],
    ) -> None:
        """
        Looks for the same wrong path IP sent to several servers, and for
        signs that the client is spreading while doing it.

        Parameters:
            findings: list to add to.
            history: the client's history.
            network_id: the network the flow was seen on.
            flow: the flow being checked.
            attempts: recent connection attempts.
            opened_shares: recently opened shares.
        """
        timestamp = float(flow["starttime"])
        mismatches = self._get_most_repeated_mismatch(history, timestamp)
        if (
            len({mismatch.target for mismatch in mismatches})
            < self.settings.mismatch_min_hosts
        ):
            return
        path_ip = mismatches[0].value
        self._add_finding(
            findings,
            network_id,
            "SMB_SHARE_PATH_MISMATCH",
            flow,
            f"{flow['saddr']} sent share paths with the IP {path_ip} to "
            f"{len(mismatches)} servers that have other IPs.",
            mismatches,
            claimed_server=path_ip,
            actual_hosts=len(mismatches),
        )
        opened_count = len({share.target for share in opened_shares})
        if not self._is_spreading(
            history, timestamp, len(attempts), opened_count, len(mismatches)
        ):
            return
        self._add_finding(
            findings,
            network_id,
            "SMB_SUSPECTED_PROPAGATION",
            flow,
            f"Suspected SMB propagation by {flow['saddr']}: it scanned or "
            "opened shares on many servers, and sent the same wrong share "
            f"path IP to {len(mismatches)} of them.",
            mismatches + attempts[-8:],
            mismatch_hosts=len(mismatches),
            probed_hosts=len(attempts),
            share_hosts=opened_count,
        )

    def _check_failed_logins(
        self,
        findings: list[SMBFinding],
        history: ClientHistory,
        network_id: str,
        flow: dict[str, Any],
    ) -> None:
        """
        Looks for password guessing and password spraying.

        Parameters:
            findings: list to add to.
            history: the client's history.
            network_id: the network the flow was seen on.
            flow: the flow being checked.
        """
        failed_logins = self._get_recent_observations(
            history, FAILED_LOGIN, float(flow["starttime"])
        )
        if len(failed_logins) < self.settings.auth_min_failures:
            return
        accounts = {login.value for login in failed_logins if login.value}
        servers = {login.target for login in failed_logins}
        self._add_finding(
            findings,
            network_id,
            "SMB_PASSWORD_GUESSING",
            flow,
            f"{flow['saddr']} had {len(failed_logins)} SMB connections with "
            f"a failed login in {self.settings.window_seconds:g}s, on "
            f"{len(servers)} servers and with {len(accounts)} known accounts.",
            failed_logins,
            failures=len(failed_logins),
            accounts=len(accounts),
            hosts=len(servers),
        )
        if (
            len(accounts) < self.settings.spray_min_accounts
            and len(servers) < self.settings.spray_min_hosts
        ):
            return
        self._add_finding(
            findings,
            network_id,
            "SMB_PASSWORD_SPRAYING",
            flow,
            f"Possible SMB password spraying by {flow['saddr']}: "
            f"{len(failed_logins)} failed logins with {len(accounts)} "
            f"accounts on {len(servers)} servers.",
            failed_logins,
            failures=len(failed_logins),
            accounts=len(accounts),
            hosts=len(servers),
        )

    def _check_changed_files(
        self,
        findings: list[SMBFinding],
        history: ClientHistory,
        network_id: str,
        flow: dict[str, Any],
    ) -> None:
        """
        Looks for many files changed in a short time, and for the renames
        plus writes that ransomware does.

        Parameters:
            findings: list to add to.
            history: the client's history.
            network_id: the network the flow was seen on.
            flow: the flow being checked.
        """
        changes = self._get_recent_observations(
            history, CHANGED_FILE, float(flow["starttime"])
        )
        renamed_files = {
            change.target for change in changes if change.value == "RENAME"
        }
        written_or_deleted_files = {
            change.target
            for change in changes
            if change.value in {"WRITE", "DELETE"}
        }
        changed_files = {change.target for change in changes}
        if len(changed_files) >= self.settings.file_change_min_files:
            self._add_finding(
                findings,
                network_id,
                "SMB_RAPID_FILE_CHANGES",
                flow,
                f"{flow['saddr']} wrote, renamed or deleted "
                f"{len(changed_files)} different SMB files in "
                f"{self.settings.window_seconds:g}s.",
                changes,
                distinct_files=len(changed_files),
                renames=len(renamed_files),
                other_changes=len(written_or_deleted_files),
            )
        if (
            len(renamed_files) >= self.settings.ransomware_min_renames
            and len(written_or_deleted_files)
            >= self.settings.ransomware_min_other_changes
        ):
            self._add_finding(
                findings,
                network_id,
                "SMB_RANSOMWARE_BEHAVIOR",
                flow,
                f"Possible ransomware activity by {flow['saddr']}: in a short "
                f"time it renamed {len(renamed_files)} different SMB files, "
                "and wrote or deleted "
                f"{len(written_or_deleted_files)} different files.",
                changes,
                renames=len(renamed_files),
                other_changed_files=len(written_or_deleted_files),
            )

    def _check_counted_behaviors(
        self, history: ClientHistory, network_id: str, flow: dict[str, Any]
    ) -> list[SMBFinding]:
        """
        Runs all the checks that count what the client recently did.

        Parameters:
            history: the client's history.
            network_id: the network the flow was seen on.
            flow: the flow being checked, with the client's latest time as
                its starttime.

        Return:
            the behaviors found.
        """
        findings: list[SMBFinding] = []
        timestamp = float(flow["starttime"])
        # read these before the checks, a confirmed scan deletes them
        attempts = self._get_recent_observations(
            history, CONNECTION_ATTEMPT, timestamp
        )
        self._check_scan(findings, history, network_id, flow, attempts)
        opened_shares = self._get_recent_observations(
            history, OPENED_SHARE, timestamp
        )
        self._check_share_sweep(
            findings, history, network_id, flow, opened_shares
        )
        self._check_mismatched_paths(
            findings, history, network_id, flow, attempts, opened_shares
        )
        self._check_failed_logins(findings, history, network_id, flow)
        self._check_changed_files(findings, history, network_id, flow)
        return findings

    def _has_recent_repeated_mismatch(
        self,
        history: ClientHistory,
        connection: SMBConnection,
        end_time: float,
    ) -> bool:
        """
        Parameters:
            history: the client's history.
            connection: the connection that sent a lot of data.
            end_time: newest capture time to include.

        Return:
            True if the wrong path IP of this connection was also sent to
            other servers recently.
        """
        if not connection.has_mismatched_path:
            return False
        servers = {
            mismatch.target
            for mismatch in self._get_recent_observations(
                history,
                MISMATCHED_PATH,
                end_time,
                self.settings.correlation_seconds,
            )
            if mismatch.value == connection.path_server_ip
        }
        return len(servers) >= self.settings.mismatch_min_hosts

    def _check_transfer(
        self,
        network_id: str,
        history: ClientHistory,
        connection: SMBConnection,
    ) -> list[SMBFinding]:
        """
        Looks for a lot of data moved over a connection known to be SMB.

        Parameters:
            network_id: the network the connection was seen on.
            history: the client's history.
            connection: what we know about the connection.

        Return:
            a large transfer finding, plus a suspicious one if the client
            also scanned or repeated a wrong share path.
        """
        findings: list[SMBFinding] = []
        flow = connection.conn_flow
        if flow is None:
            return findings
        sent_bytes = float(flow.get("sbytes") or 0)
        received_bytes = float(flow.get("dbytes") or 0)
        is_smb = connection.has_share_mapping or connection.is_smb_in_conn_log
        if (
            not is_smb
            or max(sent_bytes, received_bytes)
            < self.settings.large_transfer_bytes
        ):
            return findings
        self._add_finding(
            findings,
            network_id,
            "SMB_LARGE_TRANSFER",
            flow,
            f"SMB connection {flow['saddr']} → {flow['daddr']}: the client "
            f"sent {sent_bytes:,.0f} bytes and received "
            f"{received_bytes:,.0f} bytes.",
            connection.share_observations,
            server_ip=flow["daddr"],
            sent_bytes=sent_bytes,
            received_bytes=received_bytes,
            smb_mapping_seen=connection.has_share_mapping,
        )
        if sent_bytes >= self.settings.large_transfer_bytes:
            self._check_suspicious_upload(
                findings, network_id, history, connection
            )
        return findings

    def _check_suspicious_upload(
        self,
        findings: list[SMBFinding],
        network_id: str,
        history: ClientHistory,
        connection: SMBConnection,
    ) -> None:
        """
        Reports a large upload when the client also scanned for SMB servers
        or sent the same wrong share path to several servers.

        Parameters:
            findings: list to add to.
            network_id: the network the connection was seen on.
            history: the client's history.
            connection: a connection that uploaded a lot of data.
        """
        flow = connection.conn_flow
        started_at = float(flow["starttime"])
        sent_bytes = float(flow.get("sbytes") or 0)
        has_recent_scan = (
            abs(history.last_scan_time - started_at)
            <= self.settings.correlation_seconds
        )
        has_repeated_mismatch = self._has_recent_repeated_mismatch(
            history, connection, max(started_at, history.latest_flow_time)
        )
        if not (has_recent_scan or has_repeated_mismatch):
            return
        if has_recent_scan:
            reason = "it also did a recent SMB scan"
        else:
            reason = "it sent the same wrong share path IP to several servers"
        self._add_finding(
            findings,
            network_id,
            "SMB_SUSPICIOUS_TRANSFER",
            flow,
            f"Suspicious SMB data transfer from {flow['saddr']} to "
            f"{flow['daddr']}: the client sent {sent_bytes:,.0f} bytes, and "
            f"{reason}.",
            connection.share_observations,
            server_ip=flow["daddr"],
            sent_bytes=sent_bytes,
            received_bytes=float(flow.get("dbytes") or 0),
            scan_context=has_recent_scan,
            mismatched_path=has_repeated_mismatch,
            connection_start=started_at,
            connection_end=started_at + float(flow.get("dur") or 0),
        )

    def _handle_connection(
        self, checked: FlowBeingChecked, connection: SMBConnection
    ) -> None:
        """
        Remembers a conn.log flow: the attempt to reach a server, and
        whether zeek saw SMB in it.

        Parameters:
            checked: the conn flow being checked.
            connection: what we know about this connection.
        """
        flow = checked.flow
        history = checked.history
        zeek_history = str(flow.get("history", ""))
        has_syn = "S" in zeek_history
        has_failed = flow.get("state") in FAILED_TCP_STATES
        if "SMB_SCAN" not in history.confirmed_scans and (
            has_syn or flow.get("state") in {"S0", "REJ"}
        ):
            if not has_failed:
                result = ANSWERED
            elif has_syn:
                result = FAILED_AFTER_SYN
            else:
                result = FAILED_WITHOUT_SYN
            server = str(checked.server_ip)
            self._store_observation(
                history,
                CONNECTION_ATTEMPT,
                server,
                Observation(checked.timestamp, server, result, checked.uid),
            )
            history.connection_attempt_count += 1
        connection.conn_flow = flow.copy()
        services = str(flow.get("appproto", "")).lower().split(",")
        connection.is_smb_in_conn_log = (
            "smb" in services and float(flow.get("dbytes") or 0) > 0
        )

    def _remember_opened_share(
        self, checked: FlowBeingChecked, share_name: str
    ) -> list[SMBFinding]:
        """
        Counts an opened share, either as a new observation or as one more
        target of a confirmed share sweep.

        Parameters:
            checked: the smb_mapping flow being checked.
            share_name: the opened share.

        Return:
            a finding if a confirmed sweep reached its next milestone.
        """
        history = checked.history
        server = str(checked.server_ip)
        sweep = history.confirmed_scans.get("SMB_SHARE_SWEEP")
        if sweep is None:
            self._store_observation(
                history,
                OPENED_SHARE,
                f"{server}/{share_name}",
                Observation(
                    checked.timestamp, server, share_name, checked.uid
                ),
            )
            return []
        if sweep.counted_item_name == SERVERS:
            target = server
        else:
            target = share_name
        return self._count_into_confirmed_scan(
            history,
            checked.network_id,
            "SMB_SHARE_SWEEP",
            checked.flow,
            target,
        )

    @staticmethod
    def _is_other_server_ip(
        path_server: str,
        server_ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    ) -> bool:
        """
        Parameters:
            path_server: the server written in the share path.
            server_ip: the server the client is connected to.

        Return:
            True if the path has an IP and it isn't the server's IP. server
            names are never compared.
        """
        try:
            return ipaddress.ip_address(path_server) != server_ip
        except ValueError:
            return False

    def _handle_share_mapping(
        self, checked: FlowBeingChecked, connection: SMBConnection
    ) -> list[SMBFinding]:
        """
        Checks a smb_mapping.log line, which means a share was opened.

        Parameters:
            checked: the smb_mapping flow being checked.
            connection: what we know about this connection.

        Return:
            the findings of this line alone.
        """
        flow = checked.flow
        server = str(checked.server_ip)
        path_server, share_name = self.split_share_path(flow.get("path", ""))
        findings: list[SMBFinding] = []
        if share_name:
            findings.extend(self._remember_opened_share(checked, share_name))
        connection.has_share_mapping = True
        connection.share_observations = [
            Observation(checked.timestamp, server, share_name, checked.uid)
        ]
        if not share_name or not self._is_other_server_ip(
            path_server, checked.server_ip
        ):
            return findings
        connection.has_mismatched_path = True
        connection.path_server_ip = path_server
        self._add_finding(
            findings,
            checked.network_id,
            "SMB_SHARE_IP_MISMATCH",
            flow,
            f"{flow['saddr']} connected to SMB server {server}:"
            f"{checked.port} but asked for the share {flow['path']}, which "
            f"has the IP {path_server}.",
            server_ip=server,
            actual_server=server,
            claimed_server=path_server,
            requested_path=flow["path"],
        )
        self._store_observation(
            checked.history,
            MISMATCHED_PATH,
            f"{path_server}/{server}",
            Observation(checked.timestamp, server, path_server, checked.uid),
        )
        return findings

    @staticmethod
    def _get_file_action(flow: dict[str, Any]) -> str:
        """
        Parameters:
            flow: a smb_files flow.

        Return:
            the action without zeek's prefix, e.g. "WRITE" for
            "SMB::FILE_WRITE".
        """
        action = str(flow.get("action", "")).split("::")[-1]
        return action.removeprefix("FILE_")

    def _remember_file_identity(
        self, checked: FlowBeingChecked, action: str
    ) -> str:
        """
        Finds which file this line is about, so that renaming or reopening
        one file doesn't count as many files.

        Parameters:
            checked: the smb_files flow being checked.
            action: the file action.

        Return:
            a key that stays the same for the file.
        """
        flow = checked.flow
        history = checked.history
        server = str(checked.server_ip)
        folder = str(flow.get("path", "")).lower()
        name = str(flow.get("name", ""))
        name_key = f"{server}/{folder}/{name.lower()}"
        open_file_id = str(flow.get("file_id") or flow.get("fuid") or "")
        open_file = None
        if open_file_id:
            open_file = history.observations.get((OPEN_FILE, open_file_id))
        known_name = history.observations.get((RENAMED_FILE, name_key))
        fallback_key = name_key
        if action == "RENAME" and flow.get("prev_name"):
            fallback_key = (
                f"{server}/{folder}/{str(flow['prev_name']).lower()}"
            )
            known_name = history.observations.get((RENAMED_FILE, fallback_key))
        if open_file:
            file_key = open_file.value
        elif known_name:
            file_key = known_name.value
        else:
            file_key = fallback_key
        identity = Observation(
            checked.timestamp, server, file_key, checked.uid
        )
        if action == "RENAME":
            self._store_observation(history, RENAMED_FILE, name_key, identity)
        if open_file_id and name:
            self._store_observation(history, OPEN_FILE, open_file_id, identity)
        return file_key

    def _check_large_file(
        self, checked: FlowBeingChecked, action: str
    ) -> list[SMBFinding]:
        """
        Reports a read, write or close of a very big file.

        Parameters:
            checked: the smb_files flow being checked.
            action: the file action.

        Return:
            the finding, if the file is big enough.
        """
        flow = checked.flow
        findings: list[SMBFinding] = []
        if (
            action not in {"READ", "WRITE", "CLOSE"}
            or float(flow.get("size") or 0) < self.settings.large_file_bytes
        ):
            return findings
        server = str(checked.server_ip)
        folder = str(flow.get("path", ""))
        name = str(flow.get("name", ""))
        self._add_finding(
            findings,
            checked.network_id,
            "SMB_LARGE_FILE",
            flow,
            f"{flow['saddr']} accessed the SMB file {folder}\\{name} on "
            f"{server}, reported size {float(flow['size']):,.0f} bytes.",
            server_ip=server,
            name=name,
            path=folder,
            reported_size=flow["size"],
            action=action,
        )
        return findings

    def _remember_program_on_admin_share(
        self, checked: FlowBeingChecked, action: str
    ) -> None:
        """
        Remembers a program file written to an admin share, the first step of
        remote execution.

        Parameters:
            checked: the smb_files flow being checked.
            action: the file action.
        """
        flow = checked.flow
        folder = str(flow.get("path", ""))
        name = str(flow.get("name", ""))
        was_written = action == "WRITE" or (
            action == "CLOSE" and flow.get("write_seen") in (True, "T")
        )
        share_name = self.split_share_path(folder)[1]
        admin_shares = {share.lower() for share in self.settings.admin_shares}
        is_program = any(
            name.lower().endswith(extension.lower())
            for extension in self.settings.executable_extensions
        )
        if not (was_written and share_name in admin_shares and is_program):
            return
        server = str(checked.server_ip)
        self._store_observation(
            checked.history,
            WRITTEN_PROGRAM,
            f"{server}/{folder}/{name}",
            Observation(checked.timestamp, server, name, checked.uid),
        )

    def _handle_file_action(
        self, checked: FlowBeingChecked
    ) -> list[SMBFinding]:
        """
        Checks a smb_files.log line.

        Parameters:
            checked: the smb_files flow being checked.

        Return:
            the findings of this line alone.
        """
        action = self._get_file_action(checked.flow)
        file_key = self._remember_file_identity(checked, action)
        if checked.flow.get("name") and action in {
            "WRITE",
            "RENAME",
            "DELETE",
        }:
            self._store_observation(
                checked.history,
                CHANGED_FILE,
                f"{file_key}/{action}",
                Observation(checked.timestamp, file_key, action, checked.uid),
            )
        findings = self._check_large_file(checked, action)
        self._remember_program_on_admin_share(checked, action)
        return findings

    def _is_failed_login(self, flow: dict[str, Any]) -> bool:
        """
        Parameters:
            flow: a ntlm or smb_cmd flow.

        Return:
            True only if the log clearly says the login was rejected.
        """
        if flow.get("type_") == "ntlm":
            return flow.get("success") in (False, "F")
        status = (
            str(flow.get("status", ""))
            .upper()
            .removeprefix("NT_STATUS_")
            .removeprefix("STATUS_")
        )
        return (
            "SESSION_SETUP" in str(flow.get("command", "")).upper()
            and status in self.settings.authentication_failure_statuses
        )

    def _remember_failed_login(self, checked: FlowBeingChecked) -> None:
        """
        Remembers a failed login. It is stored per connection, because
        ntlm.log and smb_cmd.log can both report the same one.

        Parameters:
            checked: the ntlm or smb_cmd flow being checked.
        """
        flow = checked.flow
        if not self._is_failed_login(flow):
            return
        account = str(flow.get("username") or "").lower()
        previous = checked.history.observations.get(
            (FAILED_LOGIN, flow["uid"])
        )
        if not account and previous:
            account = previous.value
        self._store_observation(
            checked.history,
            FAILED_LOGIN,
            flow["uid"],
            Observation(
                checked.timestamp,
                str(checked.server_ip),
                account,
                checked.uid,
            ),
        )

    def _remember_service_request(self, checked: FlowBeingChecked) -> None:
        """
        Remembers a request to create or start a service on a server.

        Parameters:
            checked: the dce_rpc flow being checked.
        """
        flow = checked.flow
        operation = str(flow.get("operation", ""))
        if (
            str(flow.get("endpoint", "")).lower() != "svcctl"
            or operation not in self.settings.remote_service_operations
        ):
            return
        self._store_observation(
            checked.history,
            SERVICE_REQUEST,
            checked.uid,
            Observation(
                checked.timestamp,
                str(checked.server_ip),
                operation,
                checked.uid,
            ),
        )

    def _check_remote_execution(
        self, checked: FlowBeingChecked
    ) -> list[SMBFinding]:
        """
        Looks for a program written to an admin share followed by a service
        request to the same server. The two log lines can arrive in any
        order.

        Parameters:
            checked: a dce_rpc or smb_files flow.

        Return:
            the findings.
        """
        history = checked.history
        findings: list[SMBFinding] = []
        for request in self._get_recent_observations(
            history,
            SERVICE_REQUEST,
            history.latest_flow_time,
            self.settings.correlation_seconds,
        ):
            programs = [
                program
                for program in self._get_recent_observations(
                    history,
                    WRITTEN_PROGRAM,
                    request.timestamp,
                    self.settings.correlation_seconds,
                )
                if program.target == request.target
            ]
            if not programs:
                continue
            trigger_flow = {
                **checked.flow,
                "starttime": max(checked.timestamp, request.timestamp),
                "daddr": request.target,
            }
            self._add_finding(
                findings,
                checked.network_id,
                "SMB_REMOTE_EXECUTION",
                trigger_flow,
                f"{checked.flow['saddr']} wrote a program file to an admin "
                f"share on {request.target}, then requested the service "
                f"operation {request.value} on it.",
                programs + [request],
                server_ip=request.target,
                operation=request.value,
                files=[program.value for program in programs[-8:]],
            )
        return findings

    def _check_external_server(
        self, checked: FlowBeingChecked
    ) -> list[SMBFinding]:
        """
        Reports SMB used with a public server that the user didn't allow.

        Parameters:
            checked: a flow that proves SMB was spoken.

        Return:
            the finding, if the server is public and not allowed.
        """
        findings: list[SMBFinding] = []
        server_ip = checked.server_ip
        if not server_ip.is_global or any(
            server_ip in network for network in self.allowed_external_networks
        ):
            return findings
        self._add_finding(
            findings,
            checked.network_id,
            "SMB_EXTERNAL_CONNECTION",
            checked.flow,
            f"{checked.flow['saddr']} used SMB with the public server "
            f"{server_ip}:{checked.port}, which is not in the allowed "
            "external SMB networks.",
            server_ip=str(server_ip),
        )
        return findings

    def _parse_flow(
        self, flow: dict[str, Any]
    ) -> tuple[float, Any, Any, int] | None:
        """
        Parameters:
            flow: a conn or SMB related flow.

        Return:
            (time, client IP, server IP, server port), or None for flows
            that can't or shouldn't be checked.
        """
        try:
            timestamp = float(flow["starttime"])
            client_ip = ipaddress.ip_address(flow["saddr"])
            server_ip = ipaddress.ip_address(flow["daddr"])
            port = int(flow.get("dport") or 0)
        except (ValueError, TypeError, KeyError):
            return None
        flow_type = flow.get("type_")
        if (
            flow_type not in CHECKED_FLOW_TYPES
            or not math.isfinite(timestamp)
            or client_ip.is_multicast
            or server_ip.is_multicast
            or client_ip.is_unspecified
            or server_ip.is_unspecified
            or str(server_ip) == "255.255.255.255"
            or not flow.get("uid")
        ):
            return None
        # service requests use other ports than SMB itself
        if flow_type != "dce_rpc" and port not in self.settings.ports:
            return None
        # "^" means zeek guessed which side started the connection
        if flow_type == "conn" and (
            str(flow.get("proto")).lower() != "tcp"
            or "^" in str(flow.get("history", ""))
        ):
            return None
        return timestamp, client_ip, server_ip, port

    def _get_client_history(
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
            len(self.history_per_client) > self.settings.max_sources
            or self.total_observation_count > self.settings.max_total_events
        ):
            _, dropped = self.history_per_client.popitem(last=False)
            self.total_observation_count -= len(dropped.observations)
            self.dropped_context_count += 1
        return history

    def _forget_quiet_scans(
        self, history: ClientHistory, timestamp: float
    ) -> None:
        """
        Stops following the confirmed scans that had no new target for
        cooldown_seconds.

        Parameters:
            history: the client's history.
            timestamp: capture time of the flow.
        """
        for evidence_type_name, scan in tuple(history.confirmed_scans.items()):
            if timestamp - scan.last_flow_time >= (
                self.settings.cooldown_seconds
            ):
                del history.confirmed_scans[evidence_type_name]

    def _is_already_checked(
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
        while len(self.checked_record_ids) > self.settings.max_total_events:
            self.checked_record_ids.popitem(last=False)
        return False

    def _get_smb_connection(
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
        while len(self.smb_connections) > self.settings.max_sessions:
            self.smb_connections.popitem(last=False)
            self.dropped_context_count += 1
        return connection

    @staticmethod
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

    def _delete_expired_entries(self) -> None:
        """
        Forgets a few of the oldest entries that no new flow can be related
        to anymore, including those of clients that went quiet.
        """
        oldest_useful_time = (
            self.newest_flow_time
            - self.settings.max_lateness_seconds
            - self.settings.correlation_seconds
        )
        for table in (
            self.history_per_client,
            self.smb_connections,
            self.checked_record_ids,
            self.last_report_per_evidence,
        ):
            for key in list(islice(table, CLEANUP_BATCH_SIZE)):
                if self._get_entry_time(table[key]) >= oldest_useful_time:
                    continue
                removed = table.pop(key)
                if isinstance(removed, ClientHistory):
                    self.total_observation_count -= len(removed.observations)

    def _is_counting_due(self, checked: FlowBeingChecked) -> bool:
        """
        Counting on every connection is slow, so for connections it is done
        every evaluation_interval_seconds or every scan_min_hosts attempts.

        Parameters:
            checked: the flow being checked.

        Return:
            True if the counted behaviors should be checked now.
        """
        history = checked.history
        return (
            checked.flow.get("type_") != "conn"
            or checked.timestamp
            >= history.last_counted_at
            + self.settings.evaluation_interval_seconds
            or history.connection_attempt_count % self.settings.scan_min_hosts
            == 0
        )

    def _handle_by_flow_type(
        self, checked: FlowBeingChecked, connection: SMBConnection
    ) -> list[SMBFinding]:
        """
        Remembers what the flow shows, depending on which zeek log it is
        from.

        Parameters:
            checked: the flow being checked.
            connection: what we know about its connection.

        Return:
            the findings of this flow alone.
        """
        flow_type = checked.flow.get("type_")
        if flow_type == "conn":
            self._handle_connection(checked, connection)
        elif flow_type == "smb_mapping":
            return self._handle_share_mapping(checked, connection)
        elif flow_type == "smb_files":
            return self._handle_file_action(checked)
        elif flow_type in {"ntlm", "smb_cmd"}:
            self._remember_failed_login(checked)
        elif flow_type == "dce_rpc":
            self._remember_service_request(checked)
        return []

    def _check_behaviors(
        self, checked: FlowBeingChecked, connection: SMBConnection
    ) -> list[SMBFinding]:
        """
        Remembers the flow and runs every check on it.

        Parameters:
            checked: the flow being checked.
            connection: what we know about its connection.

        Return:
            the behaviors found.
        """
        flow_type = checked.flow.get("type_")
        history = checked.history
        findings = self._handle_by_flow_type(checked, connection)
        if flow_type in {"dce_rpc", "smb_files"}:
            findings.extend(self._check_remote_execution(checked))
        if flow_type == "smb_mapping" or (
            flow_type == "conn" and connection.is_smb_in_conn_log
        ):
            findings.extend(self._check_external_server(checked))
        if self._is_counting_due(checked):
            latest_flow = {
                **checked.flow,
                "starttime": history.latest_flow_time,
            }
            findings.extend(
                self._check_counted_behaviors(
                    history, checked.network_id, latest_flow
                )
            )
            history.last_counted_at = max(
                history.last_counted_at, checked.timestamp
            )
        findings.extend(
            self._check_transfer(checked.network_id, history, connection)
        )
        return findings

    def check_flow(
        self, flow: dict[str, Any], network_id: str = "capture"
    ) -> list[SMBFinding]:
        """
        Checks one conn or SMB related flow.

        Parameters:
            flow: a slips flow as a dict, with a unix timestamp as its
                starttime.
            network_id: keeps the history of different networks apart.

        Return:
            the behaviors found with this flow.
        """
        if not self.settings.enabled:
            return []
        parsed_flow = self._parse_flow(flow)
        if parsed_flow is None:
            return []
        timestamp, client_ip, server_ip, port = parsed_flow
        self.newest_flow_time = max(self.newest_flow_time, timestamp)
        if timestamp < (
            self.newest_flow_time - self.settings.max_lateness_seconds
        ):
            return []
        history = self._get_client_history(
            (network_id, str(client_ip)), timestamp
        )
        self._forget_quiet_scans(history, timestamp)
        # failed attempts of a confirmed scan only need to be counted
        if (
            flow.get("type_") == "conn"
            and "SMB_SCAN" in history.confirmed_scans
            and "S" in str(flow.get("history", ""))
            and flow.get("state") in FAILED_TCP_STATES
        ):
            return self._count_into_confirmed_scan(
                history, network_id, "SMB_SCAN", flow, str(server_ip)
            )
        if self._is_already_checked(network_id, flow, timestamp):
            return []
        checked = FlowBeingChecked(
            flow, network_id, history, timestamp, server_ip, port
        )
        connection = self._get_smb_connection(network_id, flow, timestamp)
        findings = self._check_behaviors(checked, connection)
        self._delete_expired_entries()
        return findings
