"""Finds share paths that name another server than the connected one."""

import ipaddress
from typing import Any

from .detection_settings_reader import SMBDetectionSettings
from .smb_finding_reporter import SMBFinding, SMBFindingReporter
from .smb_history_keeper import (
    MISMATCHED_PATH,
    ClientHistory,
    FlowBeingChecked,
    Observation,
    SMBConnection,
    SMBHistoryKeeper,
)
from .smb_scan_checker import SMBScanChecker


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
        reporter: SMBFindingReporter,
        scan_checker: SMBScanChecker,
    ) -> None:
        """
        Parameters:
            settings: the smb_analyzer options.
            history_keeper: what each client recently did.
            reporter: collects the findings.
            scan_checker: counts the opened shares.
        """
        self.settings = settings
        self.history_keeper = history_keeper
        self.reporter = reporter
        self.scan_checker = scan_checker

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

    def check_share_mapping(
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
        path_server, share_name = split_share_path(flow.get("path", ""))
        findings: list[SMBFinding] = []
        if share_name:
            findings.extend(
                self.scan_checker.remember_opened_share(checked, share_name)
            )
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
        self.reporter.add_finding(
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
        self.history_keeper.store_observation(
            checked.history,
            MISMATCHED_PATH,
            f"{path_server}/{server}",
            Observation(checked.timestamp, server, path_server, checked.uid),
        )
        return findings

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
        for mismatch in self.history_keeper.get_recent_observations(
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
        enough_servers = self.settings.propagation_min_servers
        if max(attempted_count, opened_count, mismatched_count) >= (
            enough_servers
        ):
            return True
        return (
            "SMB_SCAN" in history.confirmed_scans
            and timestamp - history.last_scan_time
            <= self.settings.max_seconds_between_related_actions
        )

    def check_mismatched_paths(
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
            < self.settings.path_mismatch_min_servers
        ):
            return
        path_ip = mismatches[0].value
        self.reporter.add_finding(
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
        self.reporter.add_finding(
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

    def has_recent_repeated_mismatch(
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
            for mismatch in self.history_keeper.get_recent_observations(
                history,
                MISMATCHED_PATH,
                end_time,
                self.settings.max_seconds_between_related_actions,
            )
            if mismatch.value == connection.path_server_ip
        }
        return len(servers) >= self.settings.path_mismatch_min_servers
