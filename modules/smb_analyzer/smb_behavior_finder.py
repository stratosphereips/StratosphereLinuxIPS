"""Checks each conn and SMB related flow and collects the suspicious
behaviors in it."""

import ipaddress
import math
from typing import Any

from slips_files.core.supported_logfiles import SMB_LOG_TYPES

from .detection_settings_reader import SMBDetectionSettings
from .smb_file_checker import SMBFileChecker
from .smb_finding_reporter import SMBFinding, SMBFindingReporter
from .smb_history_keeper import (
    CONNECTION_ATTEMPT,
    OPENED_SHARE,
    ClientHistory,
    FlowBeingChecked,
    SMBConnection,
    SMBHistoryKeeper,
)
from .smb_login_checker import SMBLoginChecker
from .smb_scan_checker import FAILED_TCP_STATES, SMBScanChecker
from .smb_share_path_checker import SMBSharePathChecker

CHECKED_FLOW_TYPES = {"conn", *SMB_LOG_TYPES}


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
        self.history_keeper = SMBHistoryKeeper(settings)
        self.finding_reporter = SMBFindingReporter(settings)
        shared_checker_arguments = (
            settings,
            self.history_keeper,
            self.finding_reporter,
        )
        self.scan_checker = SMBScanChecker(*shared_checker_arguments)
        self.share_path_checker = SMBSharePathChecker(
            *shared_checker_arguments, self.scan_checker
        )
        self.file_checker = SMBFileChecker(*shared_checker_arguments)
        self.login_checker = SMBLoginChecker(*shared_checker_arguments)
        self.allowed_external_networks = [
            ipaddress.ip_network(network, strict=False)
            for network in settings.external_allowed_networks
        ]

    def _check_counted_behaviors(
        self,
        client_history: ClientHistory,
        network_id: str,
        flow: dict[str, Any],
    ) -> list[SMBFinding]:
        """
        Runs all the checks that count what the client recently did.

        Parameters:
            client_history: the client's history.
            network_id: the network the flow was seen on.
            flow: the flow being checked, with the client's latest time as
                its starttime.

        Return:
            the behaviors found.
        """
        findings: list[SMBFinding] = []
        timestamp = float(flow["starttime"])
        # read these before the checks, a confirmed scan deletes them
        connection_attempts = self.history_keeper.get_recent_client_actions(
            client_history, CONNECTION_ATTEMPT, timestamp
        )
        self.scan_checker.check_server_scan(
            findings, client_history, network_id, flow, connection_attempts
        )
        opened_shares = self.history_keeper.get_recent_client_actions(
            client_history, OPENED_SHARE, timestamp
        )
        self.scan_checker.check_share_sweep(
            findings, client_history, network_id, flow, opened_shares
        )
        self.share_path_checker.check_mismatched_paths(
            findings,
            client_history,
            network_id,
            flow,
            connection_attempts,
            opened_shares,
        )
        self.login_checker.check_failed_logins(
            findings, client_history, network_id, flow
        )
        self.file_checker.check_rapid_file_changes(
            findings, client_history, network_id, flow
        )
        return findings

    def _check_large_connection(
        self,
        network_id: str,
        client_history: ClientHistory,
        connection: SMBConnection,
    ) -> list[SMBFinding]:
        """
        Looks for a lot of data moved over a connection known to be SMB.

        Parameters:
            network_id: the network the connection was seen on.
            client_history: the client's history.
            connection: what we know about the connection.

        Return:
            a large connection finding, plus a suspicious upload if the client
            also scanned or repeated a wrong share path.
        """
        findings: list[SMBFinding] = []
        flow = connection.conn_log_flow
        if flow is None:
            return findings
        sent_bytes = float(flow.get("sbytes") or 0)
        received_bytes = float(flow.get("dbytes") or 0)
        is_smb = connection.has_share_mapping or connection.is_smb_in_conn_log
        if (
            not is_smb
            or max(sent_bytes, received_bytes)
            < self.settings.large_connection_bytes
        ):
            return findings
        self.finding_reporter.add_finding(
            findings,
            network_id,
            "SMB_LARGE_CONNECTION",
            flow,
            f"SMB connection {flow['saddr']} → {flow['daddr']}: the client "
            f"sent {sent_bytes:,.0f} bytes and received "
            f"{received_bytes:,.0f} bytes.",
            connection.opened_share_actions,
            server_ip=flow["daddr"],
            sent_bytes=sent_bytes,
            received_bytes=received_bytes,
            smb_mapping_seen=connection.has_share_mapping,
        )
        if sent_bytes >= self.settings.large_connection_bytes:
            self._check_suspicious_upload(
                findings, network_id, client_history, connection
            )
        return findings

    def _check_suspicious_upload(
        self,
        findings: list[SMBFinding],
        network_id: str,
        client_history: ClientHistory,
        connection: SMBConnection,
    ) -> None:
        """
        Reports a large upload when the client also scanned for SMB servers
        or sent the same wrong share path to several servers.

        Parameters:
            findings: list to add to.
            network_id: the network the connection was seen on.
            client_history: the client's history.
            connection: a connection that uploaded a lot of data.
        """
        flow = connection.conn_log_flow
        started_at = float(flow["starttime"])
        sent_bytes = float(flow.get("sbytes") or 0)
        has_recent_scan = (
            abs(client_history.last_scan_time - started_at)
            <= self.settings.max_seconds_between_related_actions
        )
        has_repeated_mismatch = (
            self.share_path_checker.has_recent_repeated_mismatch(
                client_history,
                connection,
                max(started_at, client_history.latest_flow_time),
            )
        )
        if not (has_recent_scan or has_repeated_mismatch):
            return
        if has_recent_scan:
            reason = "it also did a recent SMB scan"
        else:
            reason = "it sent the same wrong share path IP to several servers"
        self.finding_reporter.add_finding(
            findings,
            network_id,
            "SMB_SUSPICIOUS_UPLOAD",
            flow,
            f"Suspicious SMB upload from {flow['saddr']} to "
            f"{flow['daddr']}: the client sent {sent_bytes:,.0f} bytes, and "
            f"{reason}.",
            connection.opened_share_actions,
            server_ip=flow["daddr"],
            sent_bytes=sent_bytes,
            received_bytes=float(flow.get("dbytes") or 0),
            scan_context=has_recent_scan,
            mismatched_path=has_repeated_mismatch,
            connection_start=started_at,
            connection_end=started_at + float(flow.get("dur") or 0),
        )

    def _remember_conn_log_flow(
        self, flow_being_checked: FlowBeingChecked, connection: SMBConnection
    ) -> None:
        """
        Remembers a conn.log flow: the attempt to reach a server, and
        whether zeek saw SMB in it.

        Parameters:
            flow_being_checked: the conn flow being checked.
            connection: what we know about this connection.
        """
        self.scan_checker.remember_connection_attempt(flow_being_checked)
        flow = flow_being_checked.flow
        connection.conn_log_flow = flow.copy()
        services = str(flow.get("appproto", "")).lower().split(",")
        connection.is_smb_in_conn_log = (
            "smb" in services and float(flow.get("dbytes") or 0) > 0
        )

    def _check_external_server(
        self, flow_being_checked: FlowBeingChecked
    ) -> list[SMBFinding]:
        """
        Reports SMB used with a public server that the user didn't allow.

        Parameters:
            flow_being_checked: a flow that proves SMB was spoken.

        Return:
            the finding, if the server is public and not allowed.
        """
        findings: list[SMBFinding] = []
        server_ip = flow_being_checked.server_ip
        if not server_ip.is_global or any(
            server_ip in network for network in self.allowed_external_networks
        ):
            return findings
        self.finding_reporter.add_finding(
            findings,
            flow_being_checked.network_id,
            "SMB_EXTERNAL_CONNECTION",
            flow_being_checked.flow,
            f"{flow_being_checked.flow['saddr']} used SMB with the public "
            f"server {server_ip}:{flow_being_checked.server_port}, which is "
            "not in the allowed "
            "external SMB networks.",
            server_ip=str(server_ip),
        )
        return findings

    def _parse_time_ips_and_port(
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
            server_port = int(flow.get("dport") or 0)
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
        if (
            flow_type != "dce_rpc"
            and server_port not in self.settings.smb_server_ports
        ):
            return None
        # "^" means zeek guessed which side started the connection
        if flow_type == "conn" and (
            str(flow.get("proto")).lower() != "tcp"
            or "^" in str(flow.get("history", ""))
        ):
            return None
        return timestamp, client_ip, server_ip, server_port

    def _is_time_to_count_behaviors(
        self, flow_being_checked: FlowBeingChecked
    ) -> bool:
        """
        Counting on every connection is slow, so for connections it is done
        every connection_check_interval_seconds or every scan_min_servers
        attempts.

        Parameters:
            flow_being_checked: the flow being checked.

        Return:
            True if the counted behaviors should be checked now.
        """
        client_history = flow_being_checked.client_history
        return (
            flow_being_checked.flow.get("type_") != "conn"
            or flow_being_checked.timestamp
            >= client_history.last_behavior_count_time
            + self.settings.connection_check_interval_seconds
            or client_history.connection_attempt_count
            % self.settings.scan_min_servers
            == 0
        )

    def _check_flow_by_its_type(
        self, flow_being_checked: FlowBeingChecked, connection: SMBConnection
    ) -> list[SMBFinding]:
        """
        Remembers what the flow shows, depending on which zeek log it is
        from.

        Parameters:
            flow_being_checked: the flow being checked.
            connection: what we know about its connection.

        Return:
            the findings of this flow alone.
        """
        flow_type = flow_being_checked.flow.get("type_")
        if flow_type == "conn":
            self._remember_conn_log_flow(flow_being_checked, connection)
        elif flow_type == "smb_mapping":
            return self.share_path_checker.check_share_mapping(
                flow_being_checked, connection
            )
        elif flow_type == "smb_files":
            return self.file_checker.check_file_action(flow_being_checked)
        elif flow_type in {"ntlm", "smb_cmd"}:
            self.login_checker.remember_failed_login(flow_being_checked)
        elif flow_type == "dce_rpc":
            self.file_checker.remember_service_request(flow_being_checked)
        return []

    def _run_all_checks(
        self, flow_being_checked: FlowBeingChecked, connection: SMBConnection
    ) -> list[SMBFinding]:
        """
        Remembers the flow and runs every check on it.

        Parameters:
            flow_being_checked: the flow being checked.
            connection: what we know about its connection.

        Return:
            the behaviors found.
        """
        flow_type = flow_being_checked.flow.get("type_")
        client_history = flow_being_checked.client_history
        findings = self._check_flow_by_its_type(flow_being_checked, connection)
        if flow_type in {"dce_rpc", "smb_files"}:
            findings.extend(
                self.file_checker.check_remote_execution(flow_being_checked)
            )
        if flow_type == "smb_mapping" or (
            flow_type == "conn" and connection.is_smb_in_conn_log
        ):
            findings.extend(self._check_external_server(flow_being_checked))
        if self._is_time_to_count_behaviors(flow_being_checked):
            flow_at_latest_time = {
                **flow_being_checked.flow,
                "starttime": client_history.latest_flow_time,
            }
            findings.extend(
                self._check_counted_behaviors(
                    client_history,
                    flow_being_checked.network_id,
                    flow_at_latest_time,
                )
            )
            client_history.last_behavior_count_time = max(
                client_history.last_behavior_count_time,
                flow_being_checked.timestamp,
            )
        findings.extend(
            self._check_large_connection(
                flow_being_checked.network_id, client_history, connection
            )
        )
        return findings

    @staticmethod
    def _is_failed_attempt_of_confirmed_scan(
        flow: dict[str, Any], client_history: ClientHistory
    ) -> bool:
        """
        Parameters:
            flow: the flow being checked.
            client_history: the client's history.

        Return:
            True if it is a failed connection of a client whose SMB scan is
            already confirmed.
        """
        return (
            flow.get("type_") == "conn"
            and "SMB_SCAN" in client_history.confirmed_scans
            and "S" in str(flow.get("history", ""))
            and flow.get("state") in FAILED_TCP_STATES
        )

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
        parsed_flow = self._parse_time_ips_and_port(flow)
        if parsed_flow is None:
            return []
        timestamp, client_ip, server_ip, server_port = parsed_flow
        if self.history_keeper.is_flow_too_late(timestamp):
            return []
        client_history = self.history_keeper.get_client_history(
            (network_id, str(client_ip)), timestamp
        )
        self.scan_checker.forget_stopped_scans(client_history, timestamp)
        # failed attempts of a confirmed scan only need to be counted
        if self._is_failed_attempt_of_confirmed_scan(flow, client_history):
            return self.scan_checker.add_target_to_confirmed_scan(
                client_history, network_id, "SMB_SCAN", flow, str(server_ip)
            )
        if self.history_keeper.is_flow_already_checked(
            network_id, flow, timestamp
        ):
            return []
        flow_being_checked = FlowBeingChecked(
            flow, network_id, client_history, timestamp, server_ip, server_port
        )
        connection = self.history_keeper.get_smb_connection(
            network_id, flow, timestamp
        )
        findings = self._run_all_checks(flow_being_checked, connection)
        self.history_keeper.delete_expired_memory_entries()
        self.finding_reporter.delete_expired_reports(
            self.history_keeper.get_oldest_useful_time()
        )
        return findings
