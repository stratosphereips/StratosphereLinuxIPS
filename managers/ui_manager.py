# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
from slips_files.common.slips_utils import utils
from slips_files.common.ips import LOCALHOST_HOSTNAME
from slips_files.common.style import green

import socket
import subprocess
import os
import sys
import threading
from queue import Queue

from slips_files.common.parsers.arg_parser import (
    AUTO_WEB_PORT_ENV,
    get_web_port_override,
)


class UIManager:
    def __init__(self, main):
        self.main = main
        # (busy port, free port) when this run had to move its web interface
        self.moved_web_port: tuple[int, int] | None = None

    @property
    def web_interface_port(self) -> int:
        """The port this run serves its web interface on."""
        return self.main.conf.web_interface_port

    @staticmethod
    def _is_port_free(port: int) -> bool:
        """
        Check that nothing listens on the port, on any address of this
        machine. A server bound to one interface address also counts.

        Parameters:
            port: TCP port to check.

        Returns:
            True when the port can be bound.
        """
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                probe.bind(("0.0.0.0", port))
            except OSError:
                return False
        return True

    def pick_free_web_port_if_busy(self) -> None:
        """
        Move this run's web interface to the next free port when the
        configured one is in use, e.g. by another Slips run.

        Does nothing when the web interface is off. A port the user chose
        with --web-port is never replaced: if it is busy, Slips stops and
        asks for another port.

        Raises:
            SystemExit: when the port given with --web-port is busy.
        """
        # a restarted Slips inherits the port its previous run picked
        os.environ.pop(AUTO_WEB_PORT_ENV, None)
        if not self.main.conf.web_interface_enabled():
            return
        requested_port = get_web_port_override()
        if requested_port is not None:
            if not self._is_port_free(requested_port):
                raise SystemExit(
                    f"Web interface port {requested_port} is busy. "
                    f"Choose another port with --web-port. Without "
                    f"--web-port, Slips uses a free port automatically."
                )
            return
        busy_port = self.main.conf.web_interface_port
        if self._is_port_free(busy_port):
            return
        for candidate in range(busy_port + 1, 65536):
            if self._is_port_free(candidate):
                # modules are started later, so they inherit the new port
                os.environ[AUTO_WEB_PORT_ENV] = str(candidate)
                self.moved_web_port = (busy_port, candidate)
                return

    def announce_web_port_change(self) -> None:
        """Tell the user which port the web interface moved to, and why."""
        if not self.moved_web_port:
            return
        busy_port, free_port = self.moved_web_port
        self.main.print(
            f"Web interface port {busy_port} is in use, so this run will "
            f"use the free port {free_port}. Use --web-port to choose "
            f"another port."
        )

    def check_if_webinterface_started(self):
        if not hasattr(self, "webinterface_return_value"):
            return

        # now that the web interface had enough time to start,
        # check if it successfully started or not
        if self.webinterface_return_value.empty():
            # to make sure this function is only executed once
            delattr(self, "webinterface_return_value")
            return

        if not self.webinterface_return_value.get():
            # to make sure this function is only executed once
            delattr(self, "webinterface_return_value")
            return

        self.main.print(
            f"Slips {green('web interface')} running on "
            f"http://{LOCALHOST_HOSTNAME}:{self.web_interface_port}/ "
            f"[PID {green(self.web_interface_pid)}]\n"
            f"The web interface on this port will remain open after slips is "
            f"done with the analysis unless you manually kill it.\n"
        )
        delattr(self, "webinterface_return_value")

    def start_webinterface(self):
        """
        Starts the web interface unless web_interface.enabled is false
        """

        def detach_child():
            """
            Detach the web interface from the parent process group(slips.py),
             the child(web interface)
             will no longer receive signals and should be manually killed in
             shutdown_gracefully()
            """
            os.setpgrp()

        def run_webinterface():
            command = [sys.executable, "-m", "webinterface.app"]

            webinterface = subprocess.Popen(
                command,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                preexec_fn=detach_child,
                cwd=os.getcwd(),
            )

            self.main.db.store_pid("Web Interface", webinterface.pid)
            self.web_interface_pid = webinterface.pid
            # we'll assume that it started, and if not, the return value will
            # immediately change and this thread will
            # print an error
            self.webinterface_return_value.put(True)

            # waits for process to terminate, so if no errors occur
            # we will never get the return value of this thread
            error = webinterface.communicate()[1]
            if error:
                # pop the return value we just added
                self.webinterface_return_value.get()
                # set false as the return value of this thread
                self.webinterface_return_value.put(False)

                self.main.print("Web interface error:", verbose=1, debug=3)
                for line in error.strip().decode().splitlines():
                    self.main.print(f"{line}")

        if utils.is_port_in_use(self.web_interface_port):
            pid = self.main.metadata_man.get_pid_using_port(
                self.web_interface_port
            )
            self.main.print(
                f"Failed to start web interface. "
                f"Port {self.web_interface_port} is used by PID {pid}",
                verbose=1,
                debug=3,
            )
            return

        # if there's an error, this webinterface_return_value will be set
        # to false, and the error will be printed
        self.webinterface_return_value = Queue()
        self.webinterface_thread = threading.Thread(
            target=run_webinterface,
            daemon=True,
        )
        self.webinterface_thread.start()
        # we'll be checking the return value of this thread later
