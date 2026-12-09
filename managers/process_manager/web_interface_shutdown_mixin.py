# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
# WebInterfaceShutdownMixin groups the decisions, prompts, and cleanup
# needed to stop the local Slips web interface for ProcessManager.
import select
import sys
import time

from modules.supported_module_names import Modules
from modules.web_interface.web_interface import WebInterface
from slips_files.common.parsers.analysis_config import (
    is_isolated_run,
)
from slips_files.common.slips_utils import utils


class WebInterfaceShutdownMixin:
    """Provide web interface shutdown orchestration helpers."""

    def _is_web_interface_enabled(self) -> bool:
        """
        Check whether CLI or configuration enabled the local web interface.

        Returns:
            True when this run started the local web interface.
        """
        if getattr(self.main.args, "webinterface", False) is True:
            return True

        return self.main.conf.web_interface_enabled()

    def _should_delay_web_interface_stopped_msg(
        self, module_name: object
    ) -> bool:
        """
        Decide whether to delay printing that a module stopped.

        Only the web interface qualifies: its module process just starts
        the web server and exits, while the server keeps serving the
        results. Printing "web_interface Stopped" at that point would be
        wrong, so the message waits in modules_with_delayed_stopped_msg
        until _report_web_interface_stopped() prints it.

        Parameters:
            module_name: Name of the child process that exited.

        Returns:
            True when this is the web interface module and its web server
            is still running.
        """
        if str(module_name).casefold() != Modules.WEB_INTERFACE.value:
            return False
        if not self._is_web_interface_enabled():
            return False
        if self.web_interface_shutdown:
            return False
        port = int(self.main.conf.web_interface_port)
        return WebInterface.is_verified_server_running(port)

    def _report_web_interface_stopped(self) -> None:
        """Report the web interface only after its HTTP server has stopped."""
        self.modules_with_delayed_stopped_msg.discard(
            Modules.WEB_INTERFACE.value
        )
        total_modules = max(
            len(getattr(self, "children", [])), len(self.stopped_modules) + 1
        )
        self.print_stopped_module(
            Modules.WEB_INTERFACE.value,
            total_modules=total_modules,
        )

    def _ask_user_to_stop_web_interface(self) -> bool:
        """
        Ask whether to stop the local web interface after analysis stops.

        Returns:
            True when the server should stop immediately.
        """
        if not sys.stdin or not sys.stdin.isatty():
            self.main.print(
                "No interactive console is available; stopping the web interface."
            )
            return True

        prompt = "Slips analysis has stopped. Stop the web interface? [y/N] "
        # the question is only shown in the terminal, keep it in the log too
        self.main.print(prompt.strip(), log_to_logfiles_only=True)
        print(
            prompt,
            end="",
            flush=True,
        )
        while not self.shutdown_signal_received:
            try:
                readable, _, _ = select.select([sys.stdin], [], [], 0.25)
            except (OSError, ValueError):
                return True
            if not readable:
                continue
            response = sys.stdin.readline()
            if response == "":
                return True
            return response.strip().lower() in {"y", "yes"}
        return True

    def _stop_web_interface(self, port: int) -> None:
        """
        Stop only the verified Slips web server on the configured port.

        Parameters:
            port: Configured HTTP port.
        """
        if WebInterface.stop_verified_server(port):
            self.web_interface_shutdown = True
            self._report_web_interface_stopped()
            return
        self.main.print(
            f"Could not stop the verified web interface on port {port}.",
            0,
            1,
        )

    def _should_force_stop_web_interface(
        self, normal_completion: bool
    ) -> bool:
        """
        Decide whether the web interface must stop without prompting.

        Parameters:
            normal_completion: Whether finite input completed without a stop signal.

        Returns:
            True when a forced or non-graceful shutdown requires an
            immediate stop.
        """
        # normal_completion and keyboard_interrupt_received both mean a
        # human is around to answer the "stop it too?" prompt (input just
        # finished, or they pressed Ctrl-C once);
        # a SIGTERM or a second Ctrl-C is treated as unattended shutdown of
        # slips and skips straight to stopping it.
        keep_web_interface_available = (
            normal_completion or self.keyboard_interrupt_received
        )
        return self.is_forced_shutdown() or not keep_web_interface_available

    def _get_web_interface_display_host(self) -> str:
        """
        Resolve the host to show in the web interface's shutdown message.

        Returns:
            The bound interface's IP, or "localhost" when not bound to one.
        """
        bind_mode = getattr(self.main.conf, "web_interface_bind", "localhost")
        if not isinstance(bind_mode, str):
            bind_mode = "localhost"
        # isolated runs only listen on localhost
        if bind_mode != "interface" or is_isolated_run():
            return "localhost"
        for interface in utils.get_all_interfaces(self.main.args):
            candidate = self.main.db.get_host_ip(interface)
            if isinstance(candidate, str) and candidate:
                return candidate
        return "localhost"

    def _wait_until_web_interface_should_stop(self, port: int) -> None:
        """
        Block until the web server stops or a shutdown signal arrives.

        Parameters:
            port: Configured HTTP port.
        """
        try:
            while (
                WebInterface.is_verified_server_running(port)
                and not self.shutdown_signal_received
            ):
                time.sleep(0.5)
        except KeyboardInterrupt:
            self.shutdown_signal_received = True

    def _handle_web_interface_after_analysis(
        self, normal_completion: bool
    ) -> None:
        """
        Prompt the user and wait after normal completion
         or force stop the web interface on forced shutdown.

        Parameters:
            normal_completion: Whether finite input completed without a stop signal.
        """
        if not self._is_web_interface_enabled():
            return
        port = int(self.main.conf.web_interface_port)
        if not WebInterface.is_verified_server_running(port):
            self.web_interface_shutdown = True
            self._report_web_interface_stopped()
            return

        if self._should_force_stop_web_interface(normal_completion):
            self._stop_web_interface(port)
            return

        # The first Ctrl-C stopped the analysis. It must not also cancel the
        # web-interface prompt; a later Ctrl-C remains a forced shutdown.
        self.shutdown_signal_received = False
        if self._ask_user_to_stop_web_interface():
            self._stop_web_interface(port)
            return

        display_host = self._get_web_interface_display_host()
        self.main.print(
            f"Web interface remains available at "
            f"http://{display_host}:{port}/. "
            "Press CTRL-C to stop it and exit Slips."
        )
        self._wait_until_web_interface_should_stop(port)
        self._stop_web_interface(port)
