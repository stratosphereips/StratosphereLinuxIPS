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
    ClientAction,
    SMBHistoryKeeper,
)

# zeek TCP states of connections that were never established
FAILED_TCP_STATES = {"S0", "REJ", "RSTOS0"}

# results of a connection attempt
CONNECTION_FAILED_AFTER_SYN = "failed_after_syn"
CONNECTION_FAILED_WITHOUT_SYN = "failed_without_syn"
CONNECTION_ANSWERED = "answered"

# what a followed scan counts, shown in the evidence
COUNTED_SERVERS = "SMB hosts"
COUNTED_SHARE_NAMES = "SMB share names"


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
        finding_reporter: SMBFindingReporter,
    ) -> None:
        """
        Parameters:
            settings: the smb_analyzer options.
            history_keeper: what each client recently did.
            finding_reporter: collects the findings.
        """
        self.settings = settings
        self.history_keeper = history_keeper
        self.finding_reporter = finding_reporter

    def remember_connection_attempt(
        self, flow_being_checked: FlowBeingChecked
    ) -> None:
        """
        Remembers that the client tried to reach a server, and how that went.

        Parameters:
            flow_being_checked: the conn flow being checked.
        """
        flow = flow_being_checked.flow
        client_history = flow_being_checked.client_history
        was_syn_seen = "S" in str(flow.get("history", ""))
        has_failed = flow.get("state") in FAILED_TCP_STATES
        if "SMB_SCAN" in client_history.confirmed_scans or not (
            was_syn_seen or flow.get("state") in {"S0", "REJ"}
        ):
            return
        if not has_failed:
            attempt_result = CONNECTION_ANSWERED
        elif was_syn_seen:
            attempt_result = CONNECTION_FAILED_AFTER_SYN
        else:
            attempt_result = CONNECTION_FAILED_WITHOUT_SYN
        server = str(flow_being_checked.server_ip)
        self.history_keeper.store_client_action(
            client_history,
            CONNECTION_ATTEMPT,
            server,
            ClientAction(
                flow_being_checked.timestamp,
                server,
                attempt_result,
                flow_being_checked.uid,
            ),
        )
        client_history.connection_attempt_count += 1

    def forget_stopped_scans(
        self, client_history: ClientHistory, timestamp: float
    ) -> None:
        """
        Forgets the confirmed scans that stopped, meaning they had no new
        target for seconds_before_repeating_evidence.

        Parameters:
            client_history: the client's history.
            timestamp: capture time of the flow.
        """
        for evidence_type_name, scan in tuple(
            client_history.confirmed_scans.items()
        ):
            if timestamp - scan.last_flow_time >= (
                self.settings.seconds_before_repeating_evidence
            ):
                del client_history.confirmed_scans[evidence_type_name]

    def remember_opened_share(
        self, flow_being_checked: FlowBeingChecked, share_name: str
    ) -> list[SMBFinding]:
        """
        Counts an opened share, either as a new action or as one more
        target of a confirmed share sweep.

        Parameters:
            flow_being_checked: the smb_mapping flow being checked.
            share_name: the opened share.

        Return:
            a finding if a confirmed sweep reached its next milestone.
        """
        client_history = flow_being_checked.client_history
        server = str(flow_being_checked.server_ip)
        confirmed_sweep = client_history.confirmed_scans.get("SMB_SHARE_SWEEP")
        if confirmed_sweep is None:
            self.history_keeper.store_client_action(
                client_history,
                OPENED_SHARE,
                f"{server}/{share_name}",
                ClientAction(
                    flow_being_checked.timestamp,
                    server,
                    share_name,
                    flow_being_checked.uid,
                ),
            )
            return []
        if confirmed_sweep.counted_item_name == COUNTED_SERVERS:
            target = server
        else:
            target = share_name
        return self.add_target_to_confirmed_scan(
            client_history,
            flow_being_checked.network_id,
            "SMB_SHARE_SWEEP",
            flow_being_checked.flow,
            target,
        )

    def add_target_to_confirmed_scan(
        self,
        client_history: ClientHistory,
        network_id: str,
        evidence_type_name: str,
        flow: dict[str, Any],
        target: str,
    ) -> list[SMBFinding]:
        """
        Adds one more target to a scan that is already confirmed, and reports
        it again only when it grew a lot.

        Parameters:
            client_history: the client's history.
            network_id: the network the flow was seen on.
            evidence_type_name: SMB_SCAN or SMB_SHARE_SWEEP.
            flow: the flow that reached the target.
            target: the server or share name. retries of it count once.

        Return:
            a finding when the next milestone is reached, otherwise nothing.
        """
        scan = client_history.confirmed_scans[evidence_type_name]
        timestamp = float(flow["starttime"])
        findings: list[SMBFinding] = []
        if timestamp < scan.first_flow_time:
            return findings
        scan.add_target(
            target, str(flow.get("record_id") or flow["uid"]), timestamp
        )
        if evidence_type_name == "SMB_SCAN":
            client_history.last_scan_time = max(
                client_history.last_scan_time, timestamp
            )
        if not scan.has_reached_next_milestone():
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
            scan_description = "SMB scan"
        else:
            scan_description = "SMB share sweep"
        recent_targets = [
            ClientAction(timestamp, "", "", uid)
            for uid in scan.uid_per_recent_target.values()
        ]
        return self.finding_reporter.add_finding(
            findings,
            network_id,
            evidence_type_name,
            flow,
            f"{flow['saddr']} is still doing a confirmed "
            f"{scan_description}: about "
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
        client_history: ClientHistory,
        evidence_type_name: str,
        target_uid_pairs: list[tuple[str, str]],
        client_actions: list[ClientAction],
        confirmed_at: float,
        counted_item_name: str,
        action_kind_to_forget: str,
    ) -> None:
        """
        Replaces the remembered targets of a confirmed scan with a small
        counter, to save memory while the scan goes on.

        Parameters:
            client_history: the client's history.
            evidence_type_name: SMB_SCAN or SMB_SHARE_SWEEP.
            target_uid_pairs: (target, uid) pairs that confirmed the scan.
            client_actions: the actions that confirmed the scan.
            confirmed_at: capture time of the confirmation.
            counted_item_name: COUNTED_SERVERS or COUNTED_SHARE_NAMES.
            action_kind_to_forget: the kind of actions to forget.
        """
        client_history.confirmed_scans[evidence_type_name] = (
            ConfirmedScan.start_from_targets(
                target_uid_pairs,
                min(
                    client_action.timestamp for client_action in client_actions
                ),
                confirmed_at,
                counted_item_name,
            )
        )
        self.history_keeper.delete_client_actions_of_kind(
            client_history, action_kind_to_forget
        )

    def _calculate_scan_confidence(
        self, connection_attempts: list[ClientAction]
    ) -> tuple[float, bool]:
        """
        Only failed connections where we saw the SYN can make us more sure
        that this is a scan.

        Parameters:
            connection_attempts: recent connection attempts, one per server.

        Return:
            (confidence of the scan, True if it is confirmed).
        """
        failed_after_syn_ratio = sum(
            connection_attempt.action_detail == CONNECTION_FAILED_AFTER_SYN
            for connection_attempt in connection_attempts
        ) / len(connection_attempts)
        confidence = get_scan_confidence(
            self.settings.get_threat_level_and_confidence("SMB_SCAN")[1],
            len(connection_attempts),
            self.settings.scan_min_servers,
            failed_after_syn_ratio,
        )
        is_confirmed = (
            len(connection_attempts)
            >= max(100, 10 * self.settings.scan_min_servers)
            and failed_after_syn_ratio >= 0.95
        )
        return confidence, is_confirmed

    def check_server_scan(
        self,
        findings: list[SMBFinding],
        client_history: ClientHistory,
        network_id: str,
        flow: dict[str, Any],
        connection_attempts: list[ClientAction],
    ) -> None:
        """
        Looks for connection attempts to many servers where most failed.

        Parameters:
            findings: list to add to.
            client_history: the client's history.
            network_id: the network the flow was seen on.
            flow: the flow being checked.
            connection_attempts: recent connection attempts, one per server.
        """
        if len(connection_attempts) < self.settings.scan_min_servers:
            return
        failed_count = sum(
            connection_attempt.action_detail
            in {CONNECTION_FAILED_AFTER_SYN, CONNECTION_FAILED_WITHOUT_SYN}
            for connection_attempt in connection_attempts
        )
        if (
            failed_count / len(connection_attempts)
            < self.settings.scan_min_failure_ratio
        ):
            return
        timestamp = float(flow["starttime"])
        client_history.last_scan_time = max(
            client_history.last_scan_time, timestamp
        )
        confidence, is_confirmed = self._calculate_scan_confidence(
            connection_attempts
        )
        was_added = self.finding_reporter.add_finding(
            findings,
            network_id,
            "SMB_SCAN",
            flow,
            f"{flow['saddr']} tried to connect to {len(connection_attempts)} "
            "different "
            f"SMB servers in {self.settings.counting_window_seconds:g}s, and "
            f"{failed_count} of those connections failed.",
            connection_attempts,
            distinct_hosts=len(connection_attempts),
            failed_hosts=failed_count,
            scan_confidence=confidence,
            confirmation=is_confirmed,
        )
        if is_confirmed and was_added:
            self._start_following_scan(
                client_history,
                "SMB_SCAN",
                [
                    (
                        connection_attempt.server_ip_or_file,
                        connection_attempt.uid,
                    )
                    for connection_attempt in connection_attempts
                ],
                connection_attempts,
                timestamp,
                COUNTED_SERVERS,
                CONNECTION_ATTEMPT,
            )

    def _calculate_share_sweep_confidence(
        self, server_count: int, name_count: int
    ) -> float:
        """
        Parameters:
            server_count: servers with an opened share.
            name_count: different share names opened.

        Return:
            confidence of the sweep, from whichever of the two is stronger.
        """
        base_confidence = self.settings.get_threat_level_and_confidence(
            "SMB_SHARE_SWEEP"
        )[1]
        return max(
            get_scan_confidence(
                base_confidence,
                server_count,
                self.settings.share_sweep_min_servers,
            ),
            get_scan_confidence(
                base_confidence,
                name_count,
                self.settings.share_sweep_min_share_names,
            ),
        )

    def _start_following_share_sweep(
        self,
        client_history: ClientHistory,
        opened_shares: list[ClientAction],
        confirmed_at: float,
        is_counting_servers: bool,
    ) -> None:
        """
        Keeps counting only what confirmed the sweep: servers or share names.

        Parameters:
            client_history: the client's history.
            opened_shares: the shares that confirmed the sweep.
            confirmed_at: capture time of the confirmation.
            is_counting_servers: False to count share names instead.
        """
        if is_counting_servers:
            counted_item_name = COUNTED_SERVERS
            target_uid_pairs = [
                (share.server_ip_or_file, share.uid) for share in opened_shares
            ]
        else:
            counted_item_name = COUNTED_SHARE_NAMES
            target_uid_pairs = [
                (share.action_detail, share.uid) for share in opened_shares
            ]
        self._start_following_scan(
            client_history,
            "SMB_SHARE_SWEEP",
            target_uid_pairs,
            opened_shares,
            confirmed_at,
            counted_item_name,
            OPENED_SHARE,
        )

    def check_share_sweep(
        self,
        findings: list[SMBFinding],
        client_history: ClientHistory,
        network_id: str,
        flow: dict[str, Any],
        opened_shares: list[ClientAction],
    ) -> None:
        """
        Looks for shares opened on many servers, or many share names.

        Parameters:
            findings: list to add to.
            client_history: the client's history.
            network_id: the network the flow was seen on.
            flow: the flow being checked.
            opened_shares: recently opened shares.
        """
        servers = {share.server_ip_or_file for share in opened_shares}
        share_names = {share.action_detail for share in opened_shares}
        if (
            len(servers) < self.settings.share_sweep_min_servers
            and len(share_names) < self.settings.share_sweep_min_share_names
        ):
            return
        has_enough_servers = len(servers) >= max(
            100, 10 * self.settings.share_sweep_min_servers
        )
        has_enough_names = len(share_names) >= max(
            100, 10 * self.settings.share_sweep_min_share_names
        )
        is_confirmed = has_enough_servers or has_enough_names
        was_added = self.finding_reporter.add_finding(
            findings,
            network_id,
            "SMB_SHARE_SWEEP",
            flow,
            f"{flow['saddr']} opened {len(share_names)} different SMB share "
            f"names on {len(servers)} servers in "
            f"{self.settings.counting_window_seconds:g}s.",
            opened_shares,
            distinct_hosts=len(servers),
            distinct_share_names=len(share_names),
            scan_confidence=self._calculate_share_sweep_confidence(
                len(servers), len(share_names)
            ),
            confirmation=is_confirmed,
        )
        if is_confirmed and was_added:
            self._start_following_share_sweep(
                client_history,
                opened_shares,
                float(flow["starttime"]),
                has_enough_servers,
            )
