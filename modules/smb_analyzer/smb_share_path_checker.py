"""Finds share paths that name another server than the connected one."""

import ipaddress
from typing import Any

from .detection_settings_reader import SMBDetectionSettings
from .smb_finding_reporter import SMBFinding, SMBFindingReporter
from .smb_history_keeper import (
    MISMATCHED_PATH,
    ClientHistory,
    FlowBeingChecked,
    ClientAction,
    SMBConnection,
    SMBHistoryKeeper,
)
from .smb_scan_checker import SMBScanChecker


def split_into_server_and_share(path: str) -> tuple[str, str]:
    """
    Splits a path like \\\\server\\share without looking up the server.

    Parameters:
        path: the SMB path as zeek logged it.

    Return:
        (server, share) in lower case, or two empty strings if the path
        doesn't have both.
    """
    path_parts = str(path or "").replace("/", "\\").lstrip("\\").split("\\")
    if len(path_parts) < 2:
        return "", ""
    return path_parts[0].lower(), path_parts[1].lower()


class SMBSharePathChecker:
    """
    Checks the paths of opened shares, and if a client that sends wrong ones
    seems to be spreading.

    Usage:
    - Used by SMBBehaviorFinder.

    Why it is needed:
    - Malware can reuse one hardcoded share path against many servers.
    """

    def __init__(
        self,
        settings: SMBDetectionSettings,
        history_keeper: SMBHistoryKeeper,
        finding_reporter: SMBFindingReporter,
        scan_checker: SMBScanChecker,
    ) -> None:
        """
        Parameters:
            settings: the smb_analyzer options.
            history_keeper: what each client recently did.
            finding_reporter: collects the findings.
            scan_checker: counts the opened shares.
        """
        self.settings = settings
        self.history_keeper = history_keeper
        self.finding_reporter = finding_reporter
        self.scan_checker = scan_checker

    @staticmethod
    def _is_ip_of_another_server(
        server_in_share_path: str,
        server_ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    ) -> bool:
        """
        Parameters:
            server_in_share_path: the server written in the share path.
            server_ip: the server the client is connected to.

        Return:
            True if the path has an IP and it isn't the server's IP. server
            names are never compared.
        """
        try:
            return ipaddress.ip_address(server_in_share_path) != server_ip
        except ValueError:
            return False

    def check_share_mapping(
        self, flow_being_checked: FlowBeingChecked, connection: SMBConnection
    ) -> list[SMBFinding]:
        """
        Checks a smb_mapping.log line, which means a share was opened.

        Parameters:
            flow_being_checked: the smb_mapping flow being checked.
            connection: what we know about this connection.

        Return:
            the findings of this line alone.
        """
        flow = flow_being_checked.flow
        server = str(flow_being_checked.server_ip)
        server_in_share_path, share_name = split_into_server_and_share(
            flow.get("path", "")
        )
        findings: list[SMBFinding] = []
        if share_name:
            findings.extend(
                self.scan_checker.remember_opened_share(
                    flow_being_checked, share_name
                )
            )
        connection.has_share_mapping = True
        connection.opened_share_actions = [
            ClientAction(
                flow_being_checked.timestamp,
                server,
                share_name,
                flow_being_checked.uid,
            )
        ]
        if not share_name or not self._is_ip_of_another_server(
            server_in_share_path, flow_being_checked.server_ip
        ):
            return findings
        connection.has_mismatched_path = True
        connection.ip_in_share_path = server_in_share_path
        self.finding_reporter.add_finding(
            findings,
            flow_being_checked.network_id,
            "SMB_SHARE_IP_MISMATCH",
            flow,
            f"{flow['saddr']} connected to SMB server {server}:"
            f"{flow_being_checked.server_port} but asked for the share "
            f"{flow['path']}, which "
            f"has the IP {server_in_share_path}.",
            server_ip=server,
            actual_server=server,
            claimed_server=server_in_share_path,
            requested_path=flow["path"],
        )
        self.history_keeper.store_client_action(
            flow_being_checked.client_history,
            MISMATCHED_PATH,
            f"{server_in_share_path}/{server}",
            ClientAction(
                flow_being_checked.timestamp,
                server,
                server_in_share_path,
                flow_being_checked.uid,
            ),
        )
        return findings

    def _get_most_repeated_mismatch(
        self, client_history: ClientHistory, end_time: float
    ) -> list[ClientAction]:
        """
        Parameters:
            client_history: the client's history.
            end_time: newest capture time to include.

        Return:
            the recent mismatches of the wrong path IP that was sent to the
            most servers.
        """
        mismatches_per_path_ip: dict[str, list[ClientAction]] = {}
        for mismatch in self.history_keeper.get_recent_client_actions(
            client_history, MISMATCHED_PATH, end_time
        ):
            mismatches_per_path_ip.setdefault(
                mismatch.action_detail, []
            ).append(mismatch)
        return max(mismatches_per_path_ip.values(), key=len, default=[])

    def _is_spreading(
        self,
        client_history: ClientHistory,
        timestamp: float,
        attempted_count: int,
        opened_count: int,
        mismatched_count: int,
    ) -> bool:
        """
        Parameters:
            client_history: the client's history.
            timestamp: capture time of the flow being checked.
            attempted_count: servers it recently tried to connect to.
            opened_count: servers it recently opened shares on.
            mismatched_count: servers that got the same wrong path IP.

        Return:
            True if the client reached many servers or recently did a
            confirmed scan.
        """
        enough_servers = self.settings.propagation_min_servers
        if max(attempted_count, opened_count, mismatched_count) >= (
            enough_servers
        ):
            return True
        return (
            "SMB_SCAN" in client_history.confirmed_scans
            and timestamp - client_history.last_scan_time
            <= self.settings.max_seconds_between_related_actions
        )

    def check_mismatched_paths(
        self,
        findings: list[SMBFinding],
        client_history: ClientHistory,
        network_id: str,
        flow: dict[str, Any],
        connection_attempts: list[ClientAction],
        opened_shares: list[ClientAction],
    ) -> None:
        """
        Looks for the same wrong path IP sent to several servers, and for
        signs that the client is spreading while doing it.

        Parameters:
            findings: list to add to.
            client_history: the client's history.
            network_id: the network the flow was seen on.
            flow: the flow being checked.
            connection_attempts: recent connection attempts.
            opened_shares: recently opened shares.
        """
        timestamp = float(flow["starttime"])
        mismatches = self._get_most_repeated_mismatch(
            client_history, timestamp
        )
        if (
            len({mismatch.server_ip_or_file for mismatch in mismatches})
            < self.settings.path_mismatch_min_servers
        ):
            return
        path_ip = mismatches[0].action_detail
        self.finding_reporter.add_finding(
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
        opened_count = len(
            {share.server_ip_or_file for share in opened_shares}
        )
        if not self._is_spreading(
            client_history,
            timestamp,
            len(connection_attempts),
            opened_count,
            len(mismatches),
        ):
            return
        self.finding_reporter.add_finding(
            findings,
            network_id,
            "SMB_SUSPECTED_PROPAGATION",
            flow,
            f"Suspected SMB propagation by {flow['saddr']}: it scanned or "
            "opened shares on many servers, and sent the same wrong share "
            f"path IP to {len(mismatches)} of them.",
            mismatches + connection_attempts[-8:],
            mismatch_hosts=len(mismatches),
            probed_hosts=len(connection_attempts),
            share_hosts=opened_count,
        )

    def has_recent_repeated_mismatch(
        self,
        client_history: ClientHistory,
        connection: SMBConnection,
        end_time: float,
    ) -> bool:
        """
        Parameters:
            client_history: the client's history.
            connection: the connection that sent a lot of data.
            end_time: newest capture time to include.

        Return:
            True if the wrong path IP of this connection was also sent to
            other servers recently.
        """
        if not connection.has_mismatched_path:
            return False
        servers = {
            mismatch.server_ip_or_file
            for mismatch in self.history_keeper.get_recent_client_actions(
                client_history,
                MISMATCHED_PATH,
                end_time,
                self.settings.max_seconds_between_related_actions,
            )
            if mismatch.action_detail == connection.ip_in_share_path
        }
        return len(servers) >= self.settings.path_mismatch_min_servers
