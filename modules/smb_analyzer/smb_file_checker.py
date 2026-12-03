"""Finds suspicious file operations and remote execution over SMB."""

from typing import Any

from .detection_settings_reader import SMBDetectionSettings
from .smb_finding_reporter import SMBFinding, SMBFindingReporter
from .smb_history_keeper import (
    CHANGED_FILE,
    OPEN_FILE,
    RENAMED_FILE,
    SERVICE_REQUEST,
    WRITTEN_PROGRAM,
    ClientHistory,
    FlowBeingChecked,
    Observation,
    SMBHistoryKeeper,
)
from .smb_share_path_checker import split_share_path


class SMBFileChecker:
    """
    Checks for very large files, many changed files, ransomware like
    changes and programs started on another computer.

    Usage:
    - Used by SMBBehaviorFinder.

    Why it is needed:
    - These come from smb_files.log and dce_rpc.log and need to follow
      files through renames.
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
            self.history_keeper.store_observation(
                history, RENAMED_FILE, name_key, identity
            )
        if open_file_id and name:
            self.history_keeper.store_observation(
                history, OPEN_FILE, open_file_id, identity
            )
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
        self.reporter.add_finding(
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
        share_name = split_share_path(folder)[1]
        admin_shares = {share.lower() for share in self.settings.admin_shares}
        is_program = any(
            name.lower().endswith(extension.lower())
            for extension in self.settings.executable_extensions
        )
        if not (was_written and share_name in admin_shares and is_program):
            return
        server = str(checked.server_ip)
        self.history_keeper.store_observation(
            checked.history,
            WRITTEN_PROGRAM,
            f"{server}/{folder}/{name}",
            Observation(checked.timestamp, server, name, checked.uid),
        )

    def check_file_action(self, checked: FlowBeingChecked) -> list[SMBFinding]:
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
            self.history_keeper.store_observation(
                checked.history,
                CHANGED_FILE,
                f"{file_key}/{action}",
                Observation(checked.timestamp, file_key, action, checked.uid),
            )
        findings = self._check_large_file(checked, action)
        self._remember_program_on_admin_share(checked, action)
        return findings

    def check_changed_files(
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
        changes = self.history_keeper.get_recent_observations(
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
        if len(changed_files) >= self.settings.rapid_changes_min_files:
            self.reporter.add_finding(
                findings,
                network_id,
                "SMB_RAPID_FILE_CHANGES",
                flow,
                f"{flow['saddr']} wrote, renamed or deleted "
                f"{len(changed_files)} different SMB files in "
                f"{self.settings.counting_window_seconds:g}s.",
                changes,
                distinct_files=len(changed_files),
                renames=len(renamed_files),
                other_changes=len(written_or_deleted_files),
            )
        if (
            len(renamed_files) >= self.settings.ransomware_min_renamed_files
            and len(written_or_deleted_files)
            >= self.settings.ransomware_min_written_or_deleted_files
        ):
            self.reporter.add_finding(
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

    def remember_service_request(self, checked: FlowBeingChecked) -> None:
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
        self.history_keeper.store_observation(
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

    def check_remote_execution(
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
        for request in self.history_keeper.get_recent_observations(
            history,
            SERVICE_REQUEST,
            history.latest_flow_time,
            self.settings.max_seconds_between_related_actions,
        ):
            programs = [
                program
                for program in self.history_keeper.get_recent_observations(
                    history,
                    WRITTEN_PROGRAM,
                    request.timestamp,
                    self.settings.max_seconds_between_related_actions,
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
            self.reporter.add_finding(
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
