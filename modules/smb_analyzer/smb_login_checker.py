"""Finds password guessing and password spraying over SMB."""

from typing import Any

from .detection_settings_reader import SMBDetectionSettings
from .smb_finding_reporter import SMBFinding, SMBFindingReporter
from .smb_history_keeper import (
    FAILED_LOGIN,
    ClientHistory,
    FlowBeingChecked,
    ClientAction,
    SMBHistoryKeeper,
)


class SMBLoginChecker:
    """
    Remembers failed logins and counts them.

    Usage:
    - Used by SMBBehaviorFinder.

    Why it is needed:
    - ntlm.log and smb_cmd.log say that a login failed in different ways.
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

    def remember_failed_login(
        self, flow_being_checked: FlowBeingChecked
    ) -> None:
        """
        Remembers a failed login. It is stored per connection, because
        ntlm.log and smb_cmd.log can both report the same one.

        Parameters:
            flow_being_checked: the ntlm or smb_cmd flow being checked.
        """
        flow = flow_being_checked.flow
        if not self._is_failed_login(flow):
            return
        account = str(flow.get("username") or "").lower()
        previous_failure = (
            flow_being_checked.client_history.client_actions.get(
                (FAILED_LOGIN, flow["uid"])
            )
        )
        if not account and previous_failure:
            account = previous_failure.action_detail
        self.history_keeper.store_client_action(
            flow_being_checked.client_history,
            FAILED_LOGIN,
            flow["uid"],
            ClientAction(
                flow_being_checked.timestamp,
                str(flow_being_checked.server_ip),
                account,
                flow_being_checked.uid,
            ),
        )

    def check_failed_logins(
        self,
        findings: list[SMBFinding],
        client_history: ClientHistory,
        network_id: str,
        flow: dict[str, Any],
    ) -> None:
        """
        Looks for password guessing and password spraying.

        Parameters:
            findings: list to add to.
            client_history: the client's history.
            network_id: the network the flow was seen on.
            flow: the flow being checked.
        """
        failed_logins = self.history_keeper.get_recent_client_actions(
            client_history, FAILED_LOGIN, float(flow["starttime"])
        )
        if (
            len(failed_logins)
            < self.settings.password_guessing_min_failed_logins
        ):
            return
        account_names = {
            failed_login.action_detail
            for failed_login in failed_logins
            if failed_login.action_detail
        }
        servers = {
            failed_login.server_ip_or_file for failed_login in failed_logins
        }
        self.finding_reporter.add_finding(
            findings,
            network_id,
            "SMB_PASSWORD_GUESSING",
            flow,
            f"{flow['saddr']} had {len(failed_logins)} SMB connections with "
            f"a failed login in "
            f"{self.settings.counting_window_seconds:g}s, on "
            f"{len(servers)} servers and with {len(account_names)} known "
            "accounts.",
            failed_logins,
            failures=len(failed_logins),
            accounts=len(account_names),
            hosts=len(servers),
        )
        if (
            len(account_names) < self.settings.password_spraying_min_accounts
            and len(servers) < self.settings.password_spraying_min_servers
        ):
            return
        self.finding_reporter.add_finding(
            findings,
            network_id,
            "SMB_PASSWORD_SPRAYING",
            flow,
            f"Possible SMB password spraying by {flow['saddr']}: "
            f"{len(failed_logins)} failed logins with {len(account_names)} "
            f"accounts on {len(servers)} servers.",
            failed_logins,
            failures=len(failed_logins),
            accounts=len(account_names),
            hosts=len(servers),
        )
