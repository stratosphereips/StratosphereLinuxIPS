"""Finds password guessing and password spraying over SMB."""

from typing import Any

from .detection_settings_reader import SMBDetectionSettings
from .smb_finding_reporter import SMBFinding, SMBFindingReporter
from .smb_history_keeper import (
    FAILED_LOGIN,
    ClientHistory,
    FlowBeingChecked,
    Observation,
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

    def remember_failed_login(self, checked: FlowBeingChecked) -> None:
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
        self.history_keeper.store_observation(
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

    def check_failed_logins(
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
        failed_logins = self.history_keeper.get_recent_observations(
            history, FAILED_LOGIN, float(flow["starttime"])
        )
        if (
            len(failed_logins)
            < self.settings.password_guessing_min_failed_logins
        ):
            return
        accounts = {login.value for login in failed_logins if login.value}
        servers = {login.target for login in failed_logins}
        self.reporter.add_finding(
            findings,
            network_id,
            "SMB_PASSWORD_GUESSING",
            flow,
            f"{flow['saddr']} had {len(failed_logins)} SMB connections with "
            f"a failed login in {self.settings.counting_window_seconds:g}s, on "
            f"{len(servers)} servers and with {len(accounts)} known accounts.",
            failed_logins,
            failures=len(failed_logins),
            accounts=len(accounts),
            hosts=len(servers),
        )
        if (
            len(accounts) < self.settings.password_spraying_min_accounts
            and len(servers) < self.settings.password_spraying_min_servers
        ):
            return
        self.reporter.add_finding(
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
