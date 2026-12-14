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
    ClientAction,
    SMBHistoryKeeper,
)
from .smb_share_path_checker import split_into_server_and_share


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

    @staticmethod
    def _get_file_action(flow: dict[str, Any]) -> str:
        """
        Parameters:
            flow: a smb_files flow.

        Return:
            the action without zeek's prefix, e.g. "WRITE" for
            "SMB::FILE_WRITE".
        """
        file_action = str(flow.get("action", "")).split("::")[-1]
        return file_action.removeprefix("FILE_")

    def _get_and_remember_file_key(
        self, flow_being_checked: FlowBeingChecked, file_action: str
    ) -> str:
        """
        Finds which file this line is about, so that renaming or reopening
        one file doesn't count as many files.

        Parameters:
            flow_being_checked: the smb_files flow being checked.
            file_action: the file action.

        Return:
            a key that stays the same for the file.
        """
        flow = flow_being_checked.flow
        client_history = flow_being_checked.client_history
        server = str(flow_being_checked.server_ip)
        folder_path = str(flow.get("path", "")).lower()
        file_name = str(flow.get("name", ""))
        name_key = f"{server}/{folder_path}/{file_name.lower()}"
        open_file_id = str(flow.get("file_id") or flow.get("fuid") or "")
        open_file = None
        if open_file_id:
            open_file = client_history.client_actions.get(
                (OPEN_FILE, open_file_id)
            )
        known_name = client_history.client_actions.get(
            (RENAMED_FILE, name_key)
        )
        fallback_key = name_key
        if file_action == "RENAME" and flow.get("prev_name"):
            fallback_key = (
                f"{server}/{folder_path}/{str(flow['prev_name']).lower()}"
            )
            known_name = client_history.client_actions.get(
                (RENAMED_FILE, fallback_key)
            )
        if open_file:
            file_key = open_file.action_detail
        elif known_name:
            file_key = known_name.action_detail
        else:
            file_key = fallback_key
        file_key_action = ClientAction(
            flow_being_checked.timestamp,
            server,
            file_key,
            flow_being_checked.uid,
        )
        if file_action == "RENAME":
            self.history_keeper.store_client_action(
                client_history, RENAMED_FILE, name_key, file_key_action
            )
        if open_file_id and file_name:
            self.history_keeper.store_client_action(
                client_history, OPEN_FILE, open_file_id, file_key_action
            )
        return file_key

    def _check_large_file(
        self, flow_being_checked: FlowBeingChecked, file_action: str
    ) -> list[SMBFinding]:
        """
        Reports a read, write or close of a very big file.

        Parameters:
            flow_being_checked: the smb_files flow being checked.
            file_action: the file action.

        Return:
            the finding, if the file is big enough.
        """
        flow = flow_being_checked.flow
        findings: list[SMBFinding] = []
        if (
            file_action not in {"READ", "WRITE", "CLOSE"}
            or float(flow.get("size") or 0) < self.settings.large_file_bytes
        ):
            return findings
        server = str(flow_being_checked.server_ip)
        folder_path = str(flow.get("path", ""))
        file_name = str(flow.get("name", ""))
        self.finding_reporter.add_finding(
            findings,
            flow_being_checked.network_id,
            "SMB_LARGE_FILE",
            flow,
            f"{flow['saddr']} accessed the SMB file "
            f"{folder_path}\\{file_name} on {server}, reported size "
            f"{float(flow['size']):,.0f} bytes.",
            server_ip=server,
            name=file_name,
            path=folder_path,
            reported_size=flow["size"],
            action=file_action,
        )
        return findings

    def _remember_program_on_admin_share(
        self, flow_being_checked: FlowBeingChecked, file_action: str
    ) -> None:
        """
        Remembers a program file written to an admin share, the first step of
        remote execution.

        Parameters:
            flow_being_checked: the smb_files flow being checked.
            file_action: the file action.
        """
        flow = flow_being_checked.flow
        folder_path = str(flow.get("path", ""))
        file_name = str(flow.get("name", ""))
        was_written = file_action == "WRITE" or (
            file_action == "CLOSE" and flow.get("write_seen") in (True, "T")
        )
        share_name = split_into_server_and_share(folder_path)[1]
        admin_shares = {share.lower() for share in self.settings.admin_shares}
        is_program = any(
            file_name.lower().endswith(extension.lower())
            for extension in self.settings.executable_extensions
        )
        if not (was_written and share_name in admin_shares and is_program):
            return
        server = str(flow_being_checked.server_ip)
        self.history_keeper.store_client_action(
            flow_being_checked.client_history,
            WRITTEN_PROGRAM,
            f"{server}/{folder_path}/{file_name}",
            ClientAction(
                flow_being_checked.timestamp,
                server,
                file_name,
                flow_being_checked.uid,
            ),
        )

    def check_file_action(
        self, flow_being_checked: FlowBeingChecked
    ) -> list[SMBFinding]:
        """
        Checks a smb_files.log line.

        Parameters:
            flow_being_checked: the smb_files flow being checked.

        Return:
            the findings of this line alone.
        """
        file_action = self._get_file_action(flow_being_checked.flow)
        file_key = self._get_and_remember_file_key(
            flow_being_checked, file_action
        )
        if flow_being_checked.flow.get("name") and file_action in {
            "WRITE",
            "RENAME",
            "DELETE",
        }:
            self.history_keeper.store_client_action(
                flow_being_checked.client_history,
                CHANGED_FILE,
                f"{file_key}/{file_action}",
                ClientAction(
                    flow_being_checked.timestamp,
                    file_key,
                    file_action,
                    flow_being_checked.uid,
                ),
            )
        findings = self._check_large_file(flow_being_checked, file_action)
        self._remember_program_on_admin_share(flow_being_checked, file_action)
        return findings

    def check_rapid_file_changes(
        self,
        findings: list[SMBFinding],
        client_history: ClientHistory,
        network_id: str,
        flow: dict[str, Any],
    ) -> None:
        """
        Looks for many files changed in a short time, and for the renames
        plus writes that ransomware does.

        Parameters:
            findings: list to add to.
            client_history: the client's history.
            network_id: the network the flow was seen on.
            flow: the flow being checked.
        """
        file_changes = self.history_keeper.get_recent_client_actions(
            client_history, CHANGED_FILE, float(flow["starttime"])
        )
        renamed_files = {
            file_change.server_ip_or_file
            for file_change in file_changes
            if file_change.action_detail == "RENAME"
        }
        written_or_deleted_files = {
            file_change.server_ip_or_file
            for file_change in file_changes
            if file_change.action_detail in {"WRITE", "DELETE"}
        }
        changed_files = {
            file_change.server_ip_or_file for file_change in file_changes
        }
        if len(changed_files) >= self.settings.rapid_changes_min_files:
            self.finding_reporter.add_finding(
                findings,
                network_id,
                "SMB_RAPID_FILE_CHANGES",
                flow,
                f"{flow['saddr']} wrote, renamed or deleted "
                f"{len(changed_files)} different SMB files in "
                f"{self.settings.counting_window_seconds:g}s.",
                file_changes,
                distinct_files=len(changed_files),
                renames=len(renamed_files),
                other_changes=len(written_or_deleted_files),
            )
        if (
            len(renamed_files) >= self.settings.ransomware_min_renamed_files
            and len(written_or_deleted_files)
            >= self.settings.ransomware_min_written_or_deleted_files
        ):
            self.finding_reporter.add_finding(
                findings,
                network_id,
                "SMB_RANSOMWARE_BEHAVIOR",
                flow,
                f"Possible ransomware activity by {flow['saddr']}: in a short "
                f"time it renamed {len(renamed_files)} different SMB files, "
                "and wrote or deleted "
                f"{len(written_or_deleted_files)} different files.",
                file_changes,
                renames=len(renamed_files),
                other_changed_files=len(written_or_deleted_files),
            )

    def remember_service_request(
        self, flow_being_checked: FlowBeingChecked
    ) -> None:
        """
        Remembers a request to create or start a service on a server.

        Parameters:
            flow_being_checked: the dce_rpc flow being checked.
        """
        flow = flow_being_checked.flow
        operation = str(flow.get("operation", ""))
        if (
            str(flow.get("endpoint", "")).lower() != "svcctl"
            or operation not in self.settings.remote_service_operations
        ):
            return
        self.history_keeper.store_client_action(
            flow_being_checked.client_history,
            SERVICE_REQUEST,
            flow_being_checked.uid,
            ClientAction(
                flow_being_checked.timestamp,
                str(flow_being_checked.server_ip),
                operation,
                flow_being_checked.uid,
            ),
        )

    def check_remote_execution(
        self, flow_being_checked: FlowBeingChecked
    ) -> list[SMBFinding]:
        """
        Looks for a program written to an admin share followed by a service
        request to the same server. The two log lines can arrive in any
        order.

        Parameters:
            flow_being_checked: a dce_rpc or smb_files flow.

        Return:
            the findings.
        """
        client_history = flow_being_checked.client_history
        findings: list[SMBFinding] = []
        for service_request in self.history_keeper.get_recent_client_actions(
            client_history,
            SERVICE_REQUEST,
            client_history.latest_flow_time,
            self.settings.max_seconds_between_related_actions,
        ):
            written_programs = [
                written_program
                for written_program in (
                    self.history_keeper.get_recent_client_actions(
                        client_history,
                        WRITTEN_PROGRAM,
                        service_request.timestamp,
                        self.settings.max_seconds_between_related_actions,
                    )
                )
                if written_program.server_ip_or_file
                == service_request.server_ip_or_file
            ]
            if not written_programs:
                continue
            trigger_flow = {
                **flow_being_checked.flow,
                "starttime": max(
                    flow_being_checked.timestamp, service_request.timestamp
                ),
                "daddr": service_request.server_ip_or_file,
            }
            self.finding_reporter.add_finding(
                findings,
                flow_being_checked.network_id,
                "SMB_REMOTE_EXECUTION",
                trigger_flow,
                f"{flow_being_checked.flow['saddr']} wrote a program file to "
                f"an admin share on {service_request.server_ip_or_file}, then "
                "requested the service operation "
                f"{service_request.action_detail} on it.",
                written_programs + [service_request],
                server_ip=service_request.server_ip_or_file,
                operation=service_request.action_detail,
                files=[
                    written_program.action_detail
                    for written_program in written_programs[-8:]
                ],
            )
        return findings
