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
        self.reporter = SMBFindingReporter(settings)
        helpers = (settings, self.history_keeper, self.reporter)
        self.scan_checker = SMBScanChecker(*helpers)
        self.share_path_checker = SMBSharePathChecker(
            *helpers, self.scan_checker
        )
        self.file_checker = SMBFileChecker(*helpers)
        self.login_checker = SMBLoginChecker(*helpers)
        self.allowed_external_networks = [
            ipaddress.ip_network(network, strict=False)
            for network in settings.external_allowed_networks
        ]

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
        attempts = self.history_keeper.get_recent_observations(
            history, CONNECTION_ATTEMPT, timestamp
        )
        self.scan_checker.check_scan(
            findings, history, network_id, flow, attempts
        )
        opened_shares = self.history_keeper.get_recent_observations(
            history, OPENED_SHARE, timestamp
        )
        self.scan_checker.check_share_sweep(
            findings, history, network_id, flow, opened_shares
        )
        self.share_path_checker.check_mismatched_paths(
            findings, history, network_id, flow, attempts, opened_shares
        )
        self.login_checker.check_failed_logins(
            findings, history, network_id, flow
        )
        self.file_checker.check_changed_files(
            findings, history, network_id, flow
        )
        return findings

    def _check_large_connection(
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
            a large connection finding, plus a suspicious upload if the client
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
            < self.settings.large_connection_bytes
        ):
            return findings
        self.reporter.add_finding(
            findings,
            network_id,
            "SMB_LARGE_CONNECTION",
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
        if sent_bytes >= self.settings.large_connection_bytes:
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
            <= self.settings.max_seconds_between_related_actions
        )
        has_repeated_mismatch = (
            self.share_path_checker.has_recent_repeated_mismatch(
                history, connection, max(started_at, history.latest_flow_time)
            )
        )
        if not (has_recent_scan or has_repeated_mismatch):
            return
        if has_recent_scan:
            reason = "it also did a recent SMB scan"
        else:
            reason = "it sent the same wrong share path IP to several servers"
        self.reporter.add_finding(
            findings,
            network_id,
            "SMB_SUSPICIOUS_UPLOAD",
            flow,
            f"Suspicious SMB upload from {flow['saddr']} to "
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
        self.scan_checker.remember_connection_attempt(checked)
        flow = checked.flow
        connection.conn_flow = flow.copy()
        services = str(flow.get("appproto", "")).lower().split(",")
        connection.is_smb_in_conn_log = (
            "smb" in services and float(flow.get("dbytes") or 0) > 0
        )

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
        self.reporter.add_finding(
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
        if (
            flow_type != "dce_rpc"
            and port not in self.settings.smb_server_ports
        ):
            return None
        # "^" means zeek guessed which side started the connection
        if flow_type == "conn" and (
            str(flow.get("proto")).lower() != "tcp"
            or "^" in str(flow.get("history", ""))
        ):
            return None
        return timestamp, client_ip, server_ip, port

    def _is_counting_due(self, checked: FlowBeingChecked) -> bool:
        """
        Counting on every connection is slow, so for connections it is done
        every connection_check_interval_seconds or every scan_min_servers attempts.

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
            + self.settings.connection_check_interval_seconds
            or history.connection_attempt_count
            % self.settings.scan_min_servers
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
            return self.share_path_checker.check_share_mapping(
                checked, connection
            )
        elif flow_type == "smb_files":
            return self.file_checker.check_file_action(checked)
        elif flow_type in {"ntlm", "smb_cmd"}:
            self.login_checker.remember_failed_login(checked)
        elif flow_type == "dce_rpc":
            self.file_checker.remember_service_request(checked)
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
            findings.extend(self.file_checker.check_remote_execution(checked))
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
            self._check_large_connection(
                checked.network_id, history, connection
            )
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
        if self.history_keeper.is_too_late(timestamp):
            return []
        history = self.history_keeper.get_client_history(
            (network_id, str(client_ip)), timestamp
        )
        self.scan_checker.forget_quiet_scans(history, timestamp)
        # failed attempts of a confirmed scan only need to be counted
        if (
            flow.get("type_") == "conn"
            and "SMB_SCAN" in history.confirmed_scans
            and "S" in str(flow.get("history", ""))
            and flow.get("state") in FAILED_TCP_STATES
        ):
            return self.scan_checker.count_into_confirmed_scan(
                history, network_id, "SMB_SCAN", flow, str(server_ip)
            )
        if self.history_keeper.is_already_checked(network_id, flow, timestamp):
            return []
        checked = FlowBeingChecked(
            flow, network_id, history, timestamp, server_ip, port
        )
        connection = self.history_keeper.get_smb_connection(
            network_id, flow, timestamp
        )
        findings = self._check_behaviors(checked, connection)
        self.history_keeper.delete_expired_entries()
        self.reporter.delete_expired_reports(
            self.history_keeper.get_oldest_useful_time()
        )
        return findings
