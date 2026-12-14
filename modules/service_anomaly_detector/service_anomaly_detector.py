"""Reads Zeek connections and sets evidence for a new local service, a
new client of a service, an unusual hour or an unusual connection length."""

import json
import sqlite3
import time
from collections.abc import Iterable
from dataclasses import replace
from pathlib import Path
from typing import Any

from modules.supported_module_names import Modules
from slips_files.common.abstracts.imodule import IModule
from slips_files.common.input_type import InputType
from slips_files.common.slips_utils import utils

from .detection_settings_reader import ServiceAnomalySettings
from .device_identifier import DeviceIdentifier
from .learned_habits_saver import LearnedHabitsSaver
from .new_service_finder import NewServiceFinder
from .service_connection_reader import ServiceConnection
from .evidence_reporter import ServiceEvidenceReporter
from .service_habit_tracker import ServiceHabitTracker

# how many flows one main() call handles at most
MAX_FLOWS_PER_LOOP = 32
CAPTURE_HOST_CHECK_SECONDS = 5
WARNING_INTERVAL_SECONDS = 60
# sqlite's "database is busy" error code
SQLITE_BUSY = 5
# flows with these labels are checked but never learned
ATTACK_LABELS = {"malicious", "malware", "attack"}
DATABASE_FILE_NAME = "baseline.sqlite"


class ServiceAnomalyDetector(IModule):
    """
    The slips module that reads zeek TCP and UDP connections, learns which
    ports local computers answer on, which clients use each service, at what
    hours and for how long. after training, it sets evidence for a new local
    service, an unknown client, an unusual start hour or an unusually long or
    short connection.

    Why we need it:
        - none of these can be seen by looking at one flow, we first have to
          know what is normal in this network.

    How we use it:
        - slips starts it if service_anomaly_detector.enabled isn't false. it
          reads the new_flow channel.
        - each connection goes to the NewServiceFinder and the
          ServiceHabitTracker, and their reasons go to the
          ServiceEvidenceReporter.
        - what was learned is saved by LearnedHabitsSaver in
          service_anomaly_detector/baseline.sqlite, inside permanent_dir for
          live traffic, or inside the output dir for old files.
    """

    name = Modules.SERVICE_ANOMALY_DETECTOR.value
    description = (
        "Finds new local services and unusual clients, hours and "
        "connection lengths"
    )
    authors = ["Sebastian Garcia"]

    def init(self) -> None:
        """Reads the settings and starts with nothing learned."""
        self.settings = ServiceAnomalySettings.read_from_config(self.conf)
        self.habit_tracker = ServiceHabitTracker(self.settings)
        self.new_service_finder = NewServiceFinder(self.settings)
        # opened in pre_main
        self.saver: LearnedHabitsSaver | None = None
        # True for an interface or a growing zeek dir, not for old files
        self.is_live_capture = (
            self.db.get_input_type() == InputType.INTERFACE
            or bool(getattr(self.args, "growing", False))
        )
        self.interfaces = getattr(self.args, "interface", []) or []
        if isinstance(self.interfaces, str):
            self.interfaces = [self.interfaces]
        self.this_run_network_id = f"run:{self.parent_output_dir}:{self.ppid}"
        self.device_identifier = DeviceIdentifier(
            self.db,
            self.is_live_capture,
            self.interfaces,
            self.this_run_network_id,
        )
        self.evidence_reporter = ServiceEvidenceReporter(self.db)
        self.next_save_time = 0.0
        self.next_allowed_warning_time = 0.0
        self.next_capture_host_check_time = 0.0
        self.capture_start_time = time.time()

    def subscribe_to_channels(self) -> None:
        """Subscribes to connections."""
        self.channels = {"new_flow": self.db.subscribe("new_flow")}

    def pre_main(self) -> None:
        """Gives up root, then loads what was learned before."""
        utils.drop_root_privs_permanently()
        self._open_learned_habits_saver()
        self.habit_tracker.restore_saved_services(self.saver.load_services())
        self.new_service_finder.restore_saved_hosts(self.saver.load_hosts())
        self._mark_restored_local_services()
        relearned_services_count = 0
        if self.settings.mode != "detect":
            relearned_services_count = (
                self.habit_tracker.forget_local_services_missing_clients()
            )
        self._record_capture_host_activity()
        self._print_startup_summary(relearned_services_count)

    def _mark_restored_local_services(self) -> None:
        """
        Tells the habit tracker which of the services loaded from disk run
        on a local computer. a service is local when the new service finder
        knows its server, by its device id or by its IP.
        """
        for service_key in self.habit_tracker.services:
            network_id, server_id, _, _ = json.loads(service_key)
            if self._is_restored_local_host(network_id, server_id):
                self.habit_tracker.local_service_keys.add(service_key)

    def _is_restored_local_host(self, network_id: str, server_id: str) -> bool:
        """
        Parameters:
            network_id: the network of a saved service.
            server_id: "mac:..." or "ip:..." id of its server.

        Returns:
            True if the server is one of the local computers loaded from
            disk.
        """
        host_key = json.dumps([network_id, server_id], separators=(",", ":"))
        if host_key in self.new_service_finder.hosts:
            return True
        return (
            server_id.startswith("ip:")
            and (network_id, server_id[3:])
            in self.new_service_finder.host_key_per_ip
        )

    def _open_learned_habits_saver(self) -> None:
        """
        Opens the file that what the module learned is saved in.
        Only 1 slips can use the file in the permanent dir at a time, so
        when another running slips already has it, this run starts with
        nothing learned and saves in its own output dir instead of
        crashing.
        """
        database_path = self._get_database_path()
        try:
            self.saver = LearnedHabitsSaver(database_path, self.settings)
        except BlockingIOError:
            output_dir_path = (
                Path(self.parent_output_dir) / self.name / DATABASE_FILE_NAME
            )
            self.print(
                f"Warning: another running Slips is using {database_path}. "
                f"This run starts with nothing learned and saves in "
                f"{output_dir_path} instead.",
                1,
                0,
            )
            self.saver = LearnedHabitsSaver(output_dir_path, self.settings)

    def _get_database_path(self) -> Path:
        """
        Returns where to save. Live captures keep learning between runs,
        old files keep it in their own output dir.
        """
        root = (
            Path(self.conf.permanent_dir())
            if self.is_live_capture
            else Path(self.parent_output_dir)
        )
        return root / self.name / DATABASE_FILE_NAME

    def _print_startup_summary(self, relearned_services_count: int) -> None:
        """
        Prints the main settings and how much was loaded.

        Parameters:
            relearned_services_count: local services that are learned
                again because their client list was incomplete.
        """
        self.print(
            f"Service anomaly mode={self.settings.mode}; "
            f"restored {len(self.habit_tracker.services)} services and "
            f"{self.habit_tracker.total_client_count} clients; "
            f"timezone={self.settings.timezone}; "
            f"new services={self.settings.detect_new_services}; "
            f"host training={self.settings.training_hours:g} hours; "
            f"restored {len(self.new_service_finder.hosts)} local hosts; "
            f"learning {relearned_services_count} local services again, "
            f"their client list was incomplete; "
            f"limits={self.settings.max_services_kept_in_memory} services, "
            f"{self.settings.max_clients_kept_in_memory} clients, "
            f"{self.settings.max_hosts_kept_in_memory} hosts",
            1,
            0,
        )

    def _record_capture_host_activity(self) -> None:
        """
        Starts learning the computer slips runs on, even if nobody connects
        to it. Only for live captures.
        """
        if not self.is_live_capture or not self.settings.detect_new_services:
            return
        now = time.monotonic()
        if now < self.next_capture_host_check_time:
            return
        self.next_capture_host_check_time = now + CAPTURE_HOST_CHECK_SECONDS
        timestamp = time.time()
        for interface in self.interfaces:
            self._record_interface_host_activity(interface, timestamp)

    def _record_interface_host_activity(
        self, interface: str, timestamp: float
    ) -> None:
        """
        Parameters:
            interface: a monitored interface.
            timestamp: the current time.
        """
        network_id, state, is_current = (
            self.device_identifier.get_network_context(interface, timestamp)
        )
        started_at = max(
            self.capture_start_time, float(state.get("changed_at") or 0)
        )
        for ip in self._get_interface_ips(state):
            if not ip or not self.device_identifier.is_local_host(ip, state):
                continue
            device_id = self.device_identifier.get_device_id(
                ip, state.get("mac", ""), network_id, state, is_current
            )
            host_key = self.new_service_finder.record_host_activity(
                network_id, device_id, ip, started_at
            )
            if host_key is not None:
                self.new_service_finder.update_host_last_seen(
                    host_key, timestamp
                )

    @staticmethod
    def _get_interface_ips(state: dict) -> Iterable[str]:
        """
        Parameters:
            state: network details of an interface.

        Returns:
            the IPs of this computer on it, without repeats.
        """
        ips = [state.get("host_ip", "")] + [
            item.get("ip", "")
            for item in state.get("addresses", [])
            if isinstance(item, dict)
        ]
        return dict.fromkeys(ips)

    def handle_flow(self, payload: dict[str, Any]) -> None:
        """
        Checks one connection and sets one evidence per unusual thing.

        Parameters:
            payload: a new_flow message.
        """
        flow = payload.get("flow")
        if not isinstance(flow, dict):
            return
        timewindow_number = self._read_timewindow_number(payload)
        connection = self._read_connection(flow)
        if timewindow_number is None or connection is None:
            return
        network_id, state, is_current = (
            self.device_identifier.get_network_context(
                connection.interface, connection.start_time
            )
        )
        if self.device_identifier.is_broadcast_on_local_network(
            (connection.client_ip, connection.server_ip), state
        ):
            return

        server_id = self.device_identifier.get_device_id(
            connection.server_ip,
            flow.get("dmac", ""),
            network_id,
            state,
            is_current,
        )
        client_id = self.device_identifier.get_device_id(
            connection.client_ip,
            flow.get("smac", ""),
            network_id,
            state,
            is_current,
        )
        reasons = self._find_why_conn_is_unusual(
            connection,
            (network_id, state),
            (client_id, server_id),
            not self._is_labeled_as_attack(payload, flow),
        )
        if reasons:
            self.evidence_reporter.set_service_anomaly_evidence(
                connection, timewindow_number, reasons
            )

    @staticmethod
    def _read_timewindow_number(payload: dict[str, Any]) -> int | None:
        """
        Parameters:
            payload: a new_flow message.

        Returns:
            the number from "timewindowN", or None if it is missing.
        """
        try:
            return int(str(payload["twid"]).replace("timewindow", ""))
        except (ValueError, TypeError, KeyError):
            return None

    def _read_connection(
        self, flow: dict[str, Any]
    ) -> ServiceConnection | None:
        """
        Parameters:
            flow: the flow fields.

        Returns:
            the connection, with the real interface name when slips listens
            on only one. None if the flow can't be used.
        """
        connection = ServiceConnection.build_from_zeek_flow(flow)
        if (
            connection is not None
            and self.is_live_capture
            and connection.interface == "default"
            and len(self.interfaces) == 1
        ):
            return replace(connection, interface=self.interfaces[0])
        return connection

    @staticmethod
    def _is_labeled_as_attack(
        payload: dict[str, Any], flow: dict[str, Any]
    ) -> bool:
        """
        Parameters:
            payload: a new_flow message.
            flow: its flow fields.

        Returns:
            True if the flow is labeled as an attack.
        """
        labels = {
            str(payload.get("label") or "").casefold(),
            str(flow.get("ground_truth_label") or "").casefold(),
        }
        return bool(labels & ATTACK_LABELS)

    def _find_why_conn_is_unusual(
        self,
        connection: ServiceConnection,
        network_context: tuple[str, dict],
        device_ids: tuple[str, str],
        allow_learning: bool,
    ) -> list[dict]:
        """
        Runs the new service check, then the checks of the service's
        clients, hours and lengths.

        Parameters:
            connection: the connection.
            network_context: (network id, network details).
            device_ids: (client id, server id).
            allow_learning: False for flows that must not be learned.

        Returns:
            why the connection is unusual, or an empty list.
        """
        network_id, state = network_context
        client_id, server_id = device_ids
        service_key = json.dumps(
            [network_id, server_id, connection.proto, connection.server_port],
            separators=(",", ":"),
        )
        new_service_reason, is_port_new = self._check_new_service(
            connection,
            network_context,
            device_ids,
            service_key,
            allow_learning,
        )
        habit_reasons = self.habit_tracker.check_connection(
            connection,
            service_key,
            client_id,
            allow_learning=allow_learning and not is_port_new,
            is_local_service=self.device_identifier.is_local_host(
                connection.server_ip, state
            ),
        )
        if new_service_reason:
            return [new_service_reason, *habit_reasons]
        return habit_reasons

    def _check_new_service(
        self,
        connection: ServiceConnection,
        network_context: tuple[str, dict],
        device_ids: tuple[str, str],
        service_key: str,
        allow_learning: bool,
    ) -> tuple[dict | None, bool]:
        """
        Records that both computers were seen, then checks the port the
        server answered on.

        Parameters:
            connection: the connection.
            network_context: (network id, network details).
            device_ids: (client id, server id).
            service_key: the service of the connection.
            allow_learning: False for flows that must not be learned.

        Returns:
            (new service reason or None, whether this port is still not
            accepted as normal).
        """
        if (
            not self.settings.detect_new_services
            or self.habit_tracker.is_already_checked(connection.uid)
        ):
            return None, False
        network_id, state = network_context
        client_id, server_id = device_ids
        self._record_local_host(
            connection.client_ip,
            client_id,
            network_id,
            state,
            connection.start_time,
        )
        if not connection.server_replied:
            return None, False
        host_key = self._record_local_host(
            connection.server_ip,
            server_id,
            network_id,
            state,
            connection.start_time,
        )
        if host_key is None:
            return None, False
        reason = self.new_service_finder.check_answering_port(
            host_key,
            connection.proto,
            connection.server_port,
            connection.start_time,
            allow_learning=allow_learning,
            previously_known=self.habit_tracker.was_service_learned(
                service_key, connection.start_time
            ),
        )
        return reason, self.new_service_finder.is_port_reported_as_new(
            host_key, connection.proto, connection.server_port
        )

    def _record_local_host(
        self,
        ip: str,
        device_id: str,
        network_id: str,
        state: dict,
        start_time: float,
    ) -> str | None:
        """
        Parameters:
            ip: one side of a connection.
            device_id: its id.
            network_id: which network it is on.
            state: network details.
            start_time: when the connection started.

        Returns:
            the host key, or None if the computer isn't local or can't be
            remembered.
        """
        if not self.device_identifier.is_local_host(ip, state):
            return None
        if self.is_live_capture:
            start_time = max(start_time, self.capture_start_time)
        return self.new_service_finder.record_host_activity(
            network_id, device_id, ip, start_time
        )

    def _save_learned_habits(self, force: bool = False) -> None:
        """
        Saves from time to time what changed.

        Parameters:
            force: save now, used on shutdown.
        """
        now = time.monotonic()
        if self.saver is None or (not force and now < self.next_save_time):
            return
        self.next_save_time = now + self.settings.seconds_between_saves
        self._try_saving(now)
        self._warn_about_full_memory(now)

    def _warn_about_full_memory(self, now: float) -> None:
        """
        Prints how many things weren't learned because memory was full since
        the last warning, and the limits to raise in slips.yaml.

        Parameters:
            now: the current monotonic time.
        """
        skipped_services_or_clients = (
            self.habit_tracker.skipped_because_full_count
        )
        skipped_hosts_or_ports = (
            self.new_service_finder.skipped_because_full_count
        )
        if not skipped_services_or_clients and not skipped_hosts_or_ports:
            return
        was_printed = self._print_warning_once_a_minute(
            now,
            "Service anomaly memory limit reached: "
            f"{skipped_services_or_clients} services or clients and "
            f"{skipped_hosts_or_ports} hosts or ports were not learned. "
            f"Limits: {self.settings.max_services_kept_in_memory} services, "
            f"{self.settings.max_clients_kept_in_memory} clients, "
            f"{self.settings.max_hosts_kept_in_memory} hosts. New client or "
            "new service evidence is not set where the list is incomplete. "
            "Check the max_* options in slips.yaml.",
        )
        if was_printed:
            self.habit_tracker.skipped_because_full_count = 0
            self.new_service_finder.skipped_because_full_count = 0

    def _try_saving(self, now: float) -> None:
        """
        A busy database is only a warning, the next save tries again.

        Parameters:
            now: the current monotonic time.
        """
        try:
            self.saver.save(self.habit_tracker, self.new_service_finder)
        except sqlite3.OperationalError as error:
            if not self._is_database_busy(error):
                raise
            self._print_warning_once_a_minute(
                now, "Service anomaly database is busy, will save later."
            )

    @staticmethod
    def _is_database_busy(error: sqlite3.OperationalError) -> bool:
        """
        Parameters:
            error: what sqlite raised.

        Returns:
            True if someone else is using the database.
        """
        code = getattr(error, "sqlite_errorcode", None)
        if code is not None:
            # the low byte holds the main error code
            return code & 255 == SQLITE_BUSY
        # older python versions give only the text
        return str(error).lower() in {
            "database is locked",
            "database is busy",
        }

    def _print_warning_once_a_minute(self, now: float, text: str) -> bool:
        """
        Parameters:
            now: the current monotonic time.
            text: the warning.

        Returns:
            True if the warning was printed, False if another warning was
            printed less than a minute ago.
        """
        if now < self.next_allowed_warning_time:
            return False
        self.print(text, 0, 1)
        self.next_allowed_warning_time = now + WARNING_INTERVAL_SECONDS
        return True

    def main(self) -> None:
        """Handles waiting flows and saves when it is time."""
        self._record_capture_host_activity()
        self._handle_waiting_flows()
        self._save_learned_habits()

    def _handle_waiting_flows(self) -> None:
        """Handles a limited number of waiting new_flow messages."""
        for _ in range(MAX_FLOWS_PER_LOOP):
            message = self.get_msg("new_flow")
            if not message:
                return
            try:
                payload = json.loads(message["data"])
            except (ValueError, TypeError):
                continue
            if isinstance(payload, dict):
                self.handle_flow(payload)

    def shutdown_gracefully(self) -> None:
        """Saves what was learned and closes the file."""
        if self.saver is None:
            return
        try:
            self._save_learned_habits(force=True)
        finally:
            self.saver.close()
            self.saver = None
