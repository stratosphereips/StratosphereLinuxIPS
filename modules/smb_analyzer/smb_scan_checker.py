"""Finds clients that try many SMB servers or open many shares."""

from typing import Any

from slips_files.common.scan_progress import ConfirmedScan, get_scan_confidence

from .detection_settings_reader import SMBDetectionSettings
from .smb_finding_reporter import SMBFinding, SMBFindingReporter
from .smb_history_keeper import (
    CONNECTION_ATTEMPT,
    OPENED_SHARE,
    ClientHistory,
    FlowBeingChecked,
    Observation,
    SMBHistoryKeeper,
)

# zeek TCP states of connections that were never established
FAILED_TCP_STATES = {"S0", "REJ", "RSTOS0"}

# results of a connection attempt
FAILED_AFTER_SYN = "failed_after_syn"
FAILED_WITHOUT_SYN = "failed_without_syn"
ANSWERED = "answered"

# what a followed scan counts, shown in the evidence
SERVERS = "SMB hosts"
SHARE_NAMES = "SMB share names"


class SMBScanChecker:
    """
    Checks for SMB scans and share sweeps, and keeps counting the ones that
    are already confirmed.

    Usage:
    - Used by SMBBehaviorFinder.

    Why it is needed:
    - A scan can reach thousands of servers, which need to be counted
      without keeping all of them.
    """

    def __init__(
        self,
        settings: SMBDetectionSettings,
        history_keeper: SMBHistoryKeeper,
        reporter: SMBFindingReporter,
    ) -> None:
        """
        Parameters:
            settings: the smb_analyzer options.
            history_keeper: what each client recently did.
            reporter: collects the findings.
        """
        self.settings = settings
        self.history_keeper = history_keeper
        self.reporter = reporter

    def remember_connection_attempt(self, checked: FlowBeingChecked) -> None:
        """
        Remembers that the client tried to reach a server, and how that went.

        Parameters:
            checked: the conn flow being checked.
        """
        flow = checked.flow
        history = checked.history
        has_syn = "S" in str(flow.get("history", ""))
        has_failed = flow.get("state") in FAILED_TCP_STATES
        if "SMB_SCAN" in history.confirmed_scans or not (
            has_syn or flow.get("state") in {"S0", "REJ"}
        ):
            return
        if not has_failed:
            result = ANSWERED
        elif has_syn:
            result = FAILED_AFTER_SYN
        else:
            result = FAILED_WITHOUT_SYN
        server = str(checked.server_ip)
        self.history_keeper.store_observation(
            history,
            CONNECTION_ATTEMPT,
            server,
            Observation(checked.timestamp, server, result, checked.uid),
        )
        history.connection_attempt_count += 1

    def forget_quiet_scans(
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

    def remember_opened_share(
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
            self.history_keeper.store_observation(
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
        return self.count_into_confirmed_scan(
            history,
            checked.network_id,
            "SMB_SHARE_SWEEP",
            checked.flow,
            target,
        )

    def count_into_confirmed_scan(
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
        return self.reporter.add_finding(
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
        self.history_keeper.delete_observations(history, observation_kind)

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

    def check_scan(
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
        was_added = self.reporter.add_finding(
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

    def check_share_sweep(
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
        was_added = self.reporter.add_finding(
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
