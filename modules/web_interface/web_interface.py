# SPDX-License-Identifier: GPL-2.0-only
"""Launch the local web interface for the current Slips run."""

import ipaddress
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import IO, Any, Optional

import psutil
import redis

from modules.web_interface.history import HistoryCollector
from slips_files.common.abstracts.imodule import IModule
from slips_files.common.parsers.analysis_config import (
    is_isolated_run,
)
from slips_files.common.slips_utils import utils
from slips_files.core.database.redis_db.redis_auth import (
    try_connect_with_and_without_password,
)
from slips_files.core.database.sqlite_db.host_profiles import (
    HOST_PROFILES_DB_SUBPATH,
)


class WebInterface(IModule):
    """Keep a run-scoped local dashboard available during and after analysis."""

    name = "web_interface"
    description = "Local dashboard for the current Slips run"
    authors = ["Sebastian Garcia"]
    LOOPBACK_ADDRESS = "127.0.0.1"

    def init(self, **kwargs: object) -> None:
        """Initialize launcher and history collector state."""
        self.server_process: Optional[subprocess.Popen] = None
        self.server_log: Optional[IO[str]] = None
        self.history_collector: Optional[HistoryCollector] = None
        self.history_thread: Optional[threading.Thread] = None
        self.backfill_thread: Optional[threading.Thread] = None
        self.history_stop = threading.Event()
        # the IP that the web server listens on now, and the
        # web_interface.bind of this run ("localhost" or "interface").
        # main() needs them to follow an interface that changes its IP.
        self.bound_address: Optional[str] = None
        self.bind_mode: str = "localhost"

    def _get_host_profiles_db_path(self) -> Path:
        """
        Returns:
            Path of the sqlite db of the host profiles (host names, notes,
            ...) in the permanent dir.
        """
        return Path(self.conf.permanent_dir()) / HOST_PROFILES_DB_SUBPATH

    def _start_web_server(self, bind_address: str, port: int) -> None:
        """
        Starts the web server of this run as a separate process and stores
        its PID in the db. The server writes its output to server.log, and
        has its own session so it can keep showing the page after slips
        stops.

        Parameters:
            bind_address: the IPv4 address that the server listens on.
            port: the port of the web interface.
        """
        command = [
            sys.executable,
            "-m",
            "modules.web_interface.server",
            "--bind-address",
            bind_address,
            "--port",
            str(port),
            "--permanent-dir",
            str(Path(self.conf.permanent_dir())),
            "--host-profiles-path",
            str(self._get_host_profiles_db_path()),
            "--redis-port",
            str(self.redis_port),
            "--output-dir",
            self.parent_output_dir,
        ]
        self.server_process = subprocess.Popen(
            command,
            cwd=Path.cwd(),
            stdin=subprocess.DEVNULL,
            stdout=self.server_log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        self.bound_address = bind_address
        self.db.store_pid("Web Interface", self.server_process.pid)

    def _stop_own_web_server(self) -> bool:
        """
        Stops the web server that this module started, so it can be started
        again on another IP. Asks it to stop first, and kills it if it is
        still running 3 seconds later.

        Returns:
            True if the server is not running anymore, False if it could
            not be stopped.
        """
        if not self.server_process or self.server_process.poll() is not None:
            return True
        try:
            self.server_process.terminate()
            self.server_process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.server_process.kill()
            try:
                self.server_process.wait(timeout=2)
            except (subprocess.TimeoutExpired, OSError):
                return False
        except OSError:
            return False
        return True

    def subscribe_to_channels(self) -> None:
        """Declare that the launcher does not consume Redis channels."""
        self.channels = {}

    @staticmethod
    def _port_is_available(port: int, bind_address: str) -> bool:
        """
        Check whether the configured address and port can be bound.

        Parameters:
            port: TCP port to check.
            bind_address: Exact IPv4 listen address.

        Returns:
            True when a new server can bind the port.
        """
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                listener.bind((bind_address, port))
            except OSError:
                return False
        return True

    @staticmethod
    def _listener_pid(port: int) -> Optional[int]:
        """
        Find a process listening on the configured TCP port.

        Parameters:
            port: Local TCP port.

        Returns:
            Listener PID when visible.
        """
        try:
            connections = psutil.net_connections(kind="tcp")
        except (psutil.Error, OSError):
            connections = []
        for connection in connections:
            if (
                WebInterface._is_listening_on_port(connection, port)
                and connection.pid
            ):
                return connection.pid
        return WebInterface._find_listener_pid_process_by_process(port)

    @staticmethod
    def _is_listening_on_port(connection: Any, port: int) -> bool:
        """
        Parameters:
            connection: a tcp connection as psutil returns it.
            port: local tcp port.

        Returns:
            True if it is a socket that listens on this port.
        """
        return bool(
            connection.status == psutil.CONN_LISTEN
            and connection.laddr
            and connection.laddr.port == port
        )

    @staticmethod
    def _find_listener_pid_process_by_process(port: int) -> Optional[int]:
        """
        Asks each process for its own connections to find who listens on
        the port. Needed on macOS, where the list of all the connections of
        the machine doesn't give the PIDs to a user that isn't root, but
        the user can still look at their own processes.

        Parameters:
            port: local tcp port.

        Returns:
            PID of the process that listens on the port, or None if none of
            the processes we are allowed to look at does.
        """
        try:
            for process in psutil.process_iter(["pid"]):
                try:
                    process_connections = process.net_connections(kind="tcp")
                except (psutil.Error, OSError, AttributeError):
                    continue
                for connection in process_connections:
                    if WebInterface._is_listening_on_port(connection, port):
                        return process.pid
        except (psutil.Error, OSError):
            return None
        return None

    def _bind_address(self, mode: str) -> Optional[str]:
        """Resolve the configured web bind mode to an exact IPv4 address.

        Parameters:
            mode: ``localhost`` or ``interface`` configuration value.

        Returns:
            Exact IPv4 listen address, or None when no monitored address
            exists.
        """
        if mode != "interface":
            return self.LOOPBACK_ADDRESS
        interfaces = utils.get_all_interfaces(self.args)
        if interfaces == ["default"]:
            return None
        try:
            addresses = psutil.net_if_addrs()
        except psutil.Error:
            return None
        for interface_name in interfaces:
            for address in addresses.get(interface_name, []):
                if address.family != socket.AF_INET:
                    continue
                try:
                    candidate = ipaddress.ip_address(address.address)
                except ValueError:
                    continue
                if not candidate.is_loopback and not candidate.is_unspecified:
                    return str(candidate)
        return None

    @staticmethod
    def _is_owned_web_server(process: psutil.Process, port: int) -> bool:
        """
        Verify a listener is this user's Slips web server.

        Parameters:
            process: Candidate listener.
            port: Expected configured port.

        Returns:
            True only for the expected module command and effective user.
        """
        try:
            command = process.cmdline()
            process_uid = process.uids().effective
        except (psutil.Error, AttributeError):
            return False
        module_marker = "modules.web_interface.server"
        has_port = any(
            value == "--port"
            and index + 1 < len(command)
            and command[index + 1] == str(port)
            for index, value in enumerate(command)
        )
        return (
            process_uid == os.geteuid()
            and module_marker in command
            and has_port
        )

    def _replace_stale_server(self, port: int, bind_address: str) -> bool:
        """
        Stop a verified previous Slips server occupying the configured port.

        Parameters:
            port: Configured HTTP port.
            bind_address: Exact IPv4 listen address for the new server.

        Returns:
            True when the port is available after replacement.
        """
        if self._listener_pid(port):
            return self.stop_verified_server(port)
        return self._port_is_available(port, bind_address)

    @classmethod
    def is_verified_server_running(cls, port: int) -> bool:
        """
        Check whether the configured listener is this user's Slips server.

        Parameters:
            port: Configured HTTP port.

        Returns:
            True only while the verified Slips web server is listening.
        """
        pid = cls._listener_pid(port)
        if not pid:
            return False
        try:
            process = psutil.Process(pid)
        except psutil.Error:
            return False
        return cls._is_owned_web_server(process, port)

    @classmethod
    def stop_verified_server(cls, port: int) -> bool:
        """
        Stop the verified Slips web server on the configured port.

        Parameters:
            port: Configured HTTP port.

        Returns:
            True when no Slips server remains on the port.
        """
        pid = cls._listener_pid(port)
        if not pid:
            return True
        try:
            process = psutil.Process(pid)
        except psutil.Error:
            return False
        if not cls._is_owned_web_server(process, port):
            return False
        try:
            process.terminate()
            process.wait(timeout=3)
        except psutil.TimeoutExpired:
            process.kill()
            try:
                process.wait(timeout=2)
            except psutil.Error:
                return False
        except psutil.NoSuchProcess:
            pass
        except psutil.Error:
            return False
        return cls._listener_pid(port) is None

    def _collect_history(self) -> None:
        """Collect one bounded history batch each second."""
        while not self.history_stop.is_set():
            started = time.monotonic()
            try:
                if self.history_collector:
                    self.history_collector.collect_once()
            except Exception as error:
                self.print(f"History collector error: {error}", 0, 1)
            elapsed = time.monotonic() - started
            self.history_stop.wait(max(1.0 - elapsed, 0.05))

    def _backfill_history(self) -> None:
        """Recover durable detection history once per minute."""
        while not self.history_stop.is_set():
            try:
                if self.history_collector:
                    self.history_collector.backfill_detections()
            except Exception as error:
                self.print(f"Detection backfill error: {error}", 0, 1)
            self.history_stop.wait(60)

    def pre_main(self) -> bool:
        """
        Start the run-specific history collector and configured HTTP server.

        Returns:
            True when startup failed and the module should stop.
        """
        utils.drop_root_privs_permanently()
        port = self.conf.web_interface_port
        # isolated runs only listen on localhost
        bind_mode = (
            "localhost" if is_isolated_run() else self.conf.web_interface_bind
        )
        self.bind_mode = bind_mode
        bind_address = self._bind_address(bind_mode)
        if not bind_address:
            self.print(
                "Cannot start the web interface: bind=interface requires "
                "a monitored interface with an IPv4 address.",
                0,
                1,
            )
            return True
        if not self._replace_stale_server(port, bind_address):
            self.print(
                f"Cannot start the web interface: {bind_address}:{port} "
                "belongs to another process.",
                0,
                1,
            )
            return True

        history_path = Path(
            self.get_module_specific_output_path("history.sqlite")
        )
        redis_client = try_connect_with_and_without_password(
            redis.Redis,
            host="127.0.0.1",
            port=self.redis_port,
            db=0,
            decode_responses=True,
            socket_timeout=2,
        )
        self.history_collector = HistoryCollector(
            self.parent_output_dir,
            history_path,
            redis_client,
            self.ppid,
            host_profiles_path=self._get_host_profiles_db_path(),
        )
        # Publish live hosts before the HTTP server accepts requests. Detection
        # backfill runs separately so it cannot delay live host refreshes.
        self.history_collector.record_backend_heartbeat()
        self.history_collector.snapshot_hosts()
        self.history_thread = threading.Thread(
            target=self._collect_history,
            daemon=True,
            name="web_interface_history",
        )
        utils.start_thread(self.history_thread, self.db)
        log_path = self.get_module_specific_output_path("server.log")
        self.server_log = open(log_path, "a", encoding="utf-8")
        self._start_web_server(bind_address, port)
        self.backfill_thread = threading.Thread(
            target=self._backfill_history,
            daemon=True,
            name="web_interface_detection_backfill",
        )
        utils.start_thread(self.backfill_thread, self.db)
        display_host = (
            "localhost" if bind_mode == "localhost" else bind_address
        )
        self.print(
            f"Web interface available at http://{display_host}:{port}/ "
            f"[PID {self.server_process.pid}]"
        )
        return False

    def _move_server_if_interface_ip_changed(self) -> None:
        """
        Restarts the web server on the new IP of the monitored interface
        when that IP changed, e.g. the machine joined another network.
        The old server listens on an IP that nobody can reach anymore.
        Does nothing while the IP is the same or the interface has none.
        """
        new_address = self._bind_address("interface")
        if not new_address or new_address == self.bound_address:
            return
        if not self._stop_own_web_server():
            self.print(
                "Could not move the web interface to its new IP.",
                0,
                1,
            )
            return
        self._start_web_server(new_address, self.conf.web_interface_port)
        self.print(
            f"Web interface moved to http://{new_address}:"
            f"{self.conf.web_interface_port}/ after network change."
        )

    def main(self) -> bool:
        """
        Monitor whether the detached HTTP server is still running.

        Returns:
            True when the server exited and the launcher should stop.
        """
        time.sleep(1)
        if not self.server_process:
            return True
        if self.server_process.poll() is None:
            if self.bind_mode == "interface":
                self._move_server_if_interface_ip_changed()
            return False
        self.print(
            f"Web interface stopped with exit code "
            f"{self.server_process.returncode}. See server.log.",
            0,
            1,
        )
        return True

    def shutdown_gracefully(self) -> None:
        """Stop collection while main owns the final server lifecycle."""
        self.history_stop.set()
        if self.history_thread:
            self.history_thread.join(timeout=2)
        if self.backfill_thread:
            self.backfill_thread.join(timeout=2)
        if self.history_collector:
            try:
                # save the hosts as they are now in history.sqlite, so the
                # page still has them after slips stops
                self.history_collector.snapshot_hosts()
                self.history_collector.collect_once()
            except Exception as error:
                self.print(f"Final history collection error: {error}", 0, 1)
            try:
                self.history_collector.mark_backend_disconnected()
            except Exception as error:
                self.print(f"Backend disconnect marker error: {error}", 0, 1)
        if self.server_log:
            self.server_log.close()
            self.server_log = None
