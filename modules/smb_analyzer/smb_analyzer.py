"""Reads Zeek connections and SMB logs, and sets an evidence for each
suspicious SMB behavior."""

import json
import time
from collections import OrderedDict
from datetime import datetime
from typing import Any

from modules.supported_module_names import Modules
from slips_files.common.abstracts.imodule import IModule
from slips_files.common.slips_utils import utils
from slips_files.core.structures.evidence import (
    Attacker,
    Direction,
    Evidence,
    EvidenceType,
    IoCType,
    ProfileID,
    Proto,
    ThreatLevel,
    TimeWindow,
    Victim,
)

from .detection_settings_reader import SMBDetectionSettings
from .smb_behavior_finder import SMBBehaviorFinder
from .smb_finding_reporter import SMBFinding

SMB_CHANNELS = ("new_smb", "new_flow")
# how many flows one main() call handles at most
MAX_FLOWS_PER_LOOP = 64
WARNING_INTERVAL_SECONDS = 60
NETWORK_STATE_CACHE_SECONDS = 5
MAX_CACHED_INTERFACES = 16


class SMBAnalyzer(IModule):
    """
    Finds suspicious use of Windows file sharing.

    Usage:
    - Started by slips. It reads new_flow and new_smb, and sets SMB_*
      evidence.

    Why it is needed:
    - Scans, password guessing, ransomware and spreading over SMB can't be
      seen by looking at one flow.
    """

    name = Modules.SMB_ANALYZER.value
    description = "Detects suspicious SMB behaviors"
    authors = ["Sebastian Garcia"]

    def init(self) -> None:
        """Reads the settings and starts with an empty history."""
        self.settings = SMBDetectionSettings.from_config(self.conf)
        self.behavior_finder = SMBBehaviorFinder(self.settings)
        # True for an interface or a growing zeek dir, not for old files
        self.is_running_non_stop = self.db.is_running_non_stop()
        # {interface: (time when it expires, network state)}
        self.cached_network_state_per_interface: OrderedDict = OrderedDict()
        self.next_allowed_warning_time = 0.0
        self.warned_forgotten_entry_count = 0
        # {channel: (flow start time, msg)} read but not checked yet
        self.pending_flow_per_channel: dict[str, tuple[float, dict]] = {}

    def subscribe_to_channels(self) -> None:
        """Subscribes to connections and to SMB related flows."""
        self.channels = {
            channel: self.db.subscribe(channel) for channel in SMB_CHANNELS
        }

    def pre_main(self) -> None:
        """Gives up root, this module doesn't need it."""
        utils.drop_root_privs_permanently()

    def _get_interface_name(self, flow: dict[str, Any]) -> str:
        """
        Parameters:
            flow: a flow as a dict.

        Return:
            the interface the flow was captured on, or "default".
        """
        interface = flow.get("interface") or "default"
        monitored_interfaces = getattr(self.args, "interface", []) or []
        if interface == "default" and len(monitored_interfaces) == 1:
            return str(monitored_interfaces[0])
        return str(interface)

    def _get_cached_network_state(self, interface: str) -> dict:
        """
        Asks the database about the network of an interface at most once
        every few seconds, since this runs for every flow.

        Parameters:
            interface: name of the interface.

        Return:
            the network state, or an empty dict if it isn't known.
        """
        now = time.monotonic()
        cached_entry = self.cached_network_state_per_interface.get(interface)
        if cached_entry is not None and now <= cached_entry[0]:
            return cached_entry[1]
        network_state = self.db.get_network_state(interface)
        if not isinstance(network_state, dict):
            network_state = {}
        self.cached_network_state_per_interface[interface] = (
            now + NETWORK_STATE_CACHE_SECONDS,
            network_state,
        )
        self.cached_network_state_per_interface.move_to_end(interface)
        while (
            len(self.cached_network_state_per_interface)
            > MAX_CACHED_INTERFACES
        ):
            self.cached_network_state_per_interface.popitem(last=False)
        return network_state

    @staticmethod
    def _get_network_state_at(network_state: dict, timestamp: float) -> dict:
        """
        Parameters:
            network_state: the current network state with its history.
            timestamp: capture time of a flow.

        Return:
            the network state that was active at that time.
        """
        if timestamp >= float(network_state.get("changed_at") or 0):
            return network_state
        older_states = [
            state
            for state in network_state.get("history", [])
            if float(state.get("changed_at") or 0) <= timestamp
        ]
        return max(
            older_states,
            key=lambda state: float(state.get("changed_at") or 0),
            default={},
        )

    def _get_network_id(self, flow: dict[str, Any]) -> str:
        """
        The same private IP can be a different machine after the host moves
        to another network, so each network gets its own history.

        Parameters:
            flow: a flow with its starttime as a unix timestamp.

        Return:
            a text that identifies the network the flow was seen on.
        """
        interface = self._get_interface_name(flow)
        if not self.is_running_non_stop:
            return interface
        network_state = self._get_network_state_at(
            self._get_cached_network_state(interface),
            float(flow["starttime"]),
        )
        return json.dumps(
            [
                interface,
                network_state.get("gateway_mac", ""),
                network_state.get("local_network", ""),
                network_state.get("changed_at", ""),
            ]
        )

    def _is_connection_without_smb(self, flow: dict[str, Any]) -> bool:
        """
        Parameters:
            flow: a flow as a dict.

        Return:
            True for conn flows that aren't TCP to an SMB port. Most traffic
            is, so it is dropped before doing any work.
        """
        if flow.get("type_") != "conn":
            return False
        try:
            port = int(flow.get("dport") or 0)
        except (TypeError, ValueError):
            return True
        return (
            port not in self.settings.smb_server_ports
            or str(flow.get("proto", "")).lower() != "tcp"
        )

    def _is_flow_to_ignore(self, flow: Any, profile_id: str | None) -> bool:
        """
        Parameters:
            flow: the flow of a msg, a dict if the msg is valid.
            profile_id: the profile the msg was sent for.

        Return:
            True if there is no flow, it was sent for another profile than
            the client's, or it is a connection without SMB.
        """
        if not isinstance(flow, dict):
            return True
        if profile_id != f"profile_{flow.get('saddr')}":
            return True
        return self._is_connection_without_smb(flow)

    @staticmethod
    def _convert_to_unix_time(timestamp: Any) -> float:
        """
        Parameters:
            timestamp: a datetime, a number or a formatted time.

        Return:
            the time as a unix timestamp.
        """
        if isinstance(timestamp, datetime):
            return timestamp.timestamp()
        try:
            return float(timestamp)
        except (ValueError, TypeError):
            return float(utils.convert_ts_format(timestamp, "unixtimestamp"))

    def _print_rate_limited_warning(self, warning: str) -> bool:
        """
        Prints a warning at most once a minute, to not flood the terminal.

        Parameters:
            warning: the text to print.

        Return:
            True if it was printed.
        """
        now = time.monotonic()
        if now < self.next_allowed_warning_time:
            return False
        self.print(warning, 0, 1)
        self.next_allowed_warning_time = now + WARNING_INTERVAL_SECONDS
        return True

    def _warn_about_forgotten_history(self) -> None:
        """Tells the user when a memory limit made us forget something."""
        drop_count = self.behavior_finder.history_keeper.forgotten_entry_count
        if drop_count <= self.warned_forgotten_entry_count:
            return
        if self._print_rate_limited_warning(
            "The SMB analyzer reached a memory limit and forgot older "
            "activity. Raise the max_* options of smb_analyzer if needed."
        ):
            self.warned_forgotten_entry_count = drop_count

    def set_smb_evidence(self, finding: SMBFinding, twid_number: int) -> None:
        """
        Sets an evidence against the client that started the connection.

        Parameters:
            finding: the behavior that was found.
            twid_number: time window of the flow that triggered it.
        """
        flow = finding.flow
        threat_level, confidence = (
            self.settings.get_threat_level_and_confidence(
                finding.evidence_type_name
            )
        )
        confidence = finding.details.get("scan_confidence", confidence)
        self.db.set_evidence(
            Evidence(
                evidence_type=EvidenceType[finding.evidence_type_name],
                attacker=Attacker(Direction.SRC, IoCType.IP, flow["saddr"]),
                victim=Victim(Direction.DST, IoCType.IP, flow["daddr"]),
                threat_level=ThreatLevel[threat_level.upper()],
                confidence=confidence,
                description=finding.description,
                profile=ProfileID(flow["saddr"]),
                timewindow=TimeWindow(twid_number),
                timestamp=flow["starttime"],
                uid=finding.uids,
                src_port=flow.get("sport") or None,
                dst_port=flow.get("dport") or None,
                proto=Proto.TCP,
                interface=flow.get("interface", "default"),
                detection_details={
                    "smb": finding.details,
                    "confidence_meaning": "How sure Slips is that this "
                    "behavior happened, not the chance of malware.",
                },
            )
        )

    def check_smb_flow(self, flow_msg: dict[str, Any]) -> None:
        """
        Checks one flow and sets the evidence it leads to. Only the copy sent
        for the client's profile is used, so nothing is counted twice.

        Parameters:
            flow_msg: msg of new_flow or new_smb, with the profileid, twid
                and flow.
        """
        flow = flow_msg.get("flow")
        if self._is_flow_to_ignore(flow, flow_msg.get("profileid")):
            return
        flow = flow.copy()
        flow["starttime"] = self._convert_to_unix_time(flow.get("starttime"))
        twid_number = int(str(flow_msg["twid"]).replace("timewindow", ""))
        findings = self.behavior_finder.check_flow(
            flow, self._get_network_id(flow)
        )
        for finding in findings:
            self.set_smb_evidence(finding, twid_number)
        self._warn_about_forgotten_history()

    def _read_pending_flow_per_channel(self, empty_channels: set[str]) -> None:
        """
        Makes sure one msg of each channel is waiting, if the channel has
        any.

        Parameters:
            empty_channels: channels with nothing to read. they are added
                here and not read again in this loop.
        """
        for channel in SMB_CHANNELS:
            if (
                channel in self.pending_flow_per_channel
                or channel in empty_channels
            ):
                continue
            redis_msg = self.get_msg(channel)
            if not redis_msg:
                empty_channels.add(channel)
                continue
            try:
                flow_msg = json.loads(redis_msg["data"])
                flow_start_time = float(flow_msg["flow"]["starttime"])
            except (ValueError, TypeError, KeyError) as error:
                self._print_rate_limited_warning(
                    f"Invalid SMB flow skipped: {error}"
                )
                continue
            self.pending_flow_per_channel[channel] = (
                flow_start_time,
                flow_msg,
            )

    def _check_oldest_pending_flow(self) -> None:
        """Checks the pending flow that happened first."""
        # get the channel with the oldest flow
        _, channel = min(
            (flow_start_time, channel)
            for channel, (flow_start_time, _) in (
                self.pending_flow_per_channel.items()
            )
        )

        # get the actual oldest flow
        _, flow_msg = self.pending_flow_per_channel.pop(channel)
        try:
            self.check_smb_flow(flow_msg)
        except (ValueError, TypeError, KeyError) as error:
            self._print_rate_limited_warning(
                f"Invalid SMB flow skipped: {error}"
            )

    def main(self) -> None:
        """
        Checks the flows of both channels in the order they happened. Without
        this, the few SMB flows would run far ahead of the many connections.
        """
        empty_channels: set[str] = set()
        for _ in range(MAX_FLOWS_PER_LOOP):
            self._read_pending_flow_per_channel(empty_channels)
            if not self.pending_flow_per_channel:
                break
            self._check_oldest_pending_flow()

    def shutdown_gracefully(self) -> None:
        """Checks the flows that were read but are still waiting."""
        for _, flow_msg in sorted(
            self.pending_flow_per_channel.values(),
            key=lambda pending_flow: pending_flow[0],
        ):
            try:
                self.check_smb_flow(flow_msg)
            except (ValueError, TypeError, KeyError) as error:
                self.print(f"Invalid SMB flow skipped: {error}", 0, 1)
        self.pending_flow_per_channel.clear()
