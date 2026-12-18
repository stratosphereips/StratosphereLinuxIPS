"""Tests for the local web interface launcher."""

import os
import socket
from queue import Queue
from unittest.mock import patch

import pytest

from managers.ui_manager import UIManager
from slips_files.common.parsers.arg_parser import (
    AUTO_WEB_PORT_ENV,
    get_auto_web_port,
)
from tests.module_factory import ModuleFactory


def test_webinterface_result_uses_thread_queue() -> None:
    """The launcher thread needs no multiprocessing semaphores."""
    factory = ModuleFactory()
    main = factory.logger
    main.conf.web_interface_port = 55000
    manager = UIManager(main)

    with (
        patch("managers.ui_manager.utils.is_port_in_use", return_value=False),
        patch("managers.ui_manager.threading.Thread") as thread,
    ):
        manager.start_webinterface()

    assert isinstance(manager.webinterface_return_value, Queue)
    thread.return_value.start.assert_called_once_with()


def _listen_on_loopback() -> socket.socket:
    """
    Returns:
        A socket that listens on a free loopback port, like a Slips web
        server of another run.
    """
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    return listener


def _manager_for_port(port: int, enabled: bool = True) -> UIManager:
    """
    Parameters:
        port: Web port in the configuration.
        enabled: Value of web_interface.enabled.

    Returns:
        A manager whose run is configured for this web port.
    """
    main = ModuleFactory().logger
    main.conf.web_interface_port = port
    main.conf.web_interface_enabled.return_value = enabled
    return UIManager(main)


def test_busy_web_port_is_replaced_by_the_next_free_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    A second run finds the web port taken by the first run and moves to
    a free port, instead of reusing the port or failing.
    """
    monkeypatch.delenv(AUTO_WEB_PORT_ENV, raising=False)
    first_run = _listen_on_loopback()
    busy_port = first_run.getsockname()[1]
    manager = _manager_for_port(busy_port)

    with patch("managers.ui_manager.get_web_port_override", return_value=None):
        manager.pick_free_web_port_if_busy()
    first_run.close()

    assert manager.moved_web_port is not None
    assert manager.moved_web_port[0] == busy_port
    assert manager.moved_web_port[1] > busy_port
    assert os.environ[AUTO_WEB_PORT_ENV] == str(manager.moved_web_port[1])
    assert get_auto_web_port() == manager.moved_web_port[1]
    os.environ.pop(AUTO_WEB_PORT_ENV)


def test_free_web_port_is_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    """Nothing changes when the configured web port is free."""
    monkeypatch.delenv(AUTO_WEB_PORT_ENV, raising=False)
    probe = _listen_on_loopback()
    free_port = probe.getsockname()[1]
    probe.close()
    manager = _manager_for_port(free_port)

    with patch("managers.ui_manager.get_web_port_override", return_value=None):
        manager.pick_free_web_port_if_busy()

    assert manager.moved_web_port is None
    assert AUTO_WEB_PORT_ENV not in os.environ


def test_busy_web_port_given_with_web_port_flag_stops_slips(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    A busy port that the user asked for with --web-port is never replaced.
    Slips stops and says how to choose another port.
    """
    monkeypatch.delenv(AUTO_WEB_PORT_ENV, raising=False)
    first_run = _listen_on_loopback()
    busy_port = first_run.getsockname()[1]
    manager = _manager_for_port(busy_port)

    with patch(
        "managers.ui_manager.get_web_port_override", return_value=busy_port
    ):
        with pytest.raises(SystemExit) as stop:
            manager.pick_free_web_port_if_busy()
    first_run.close()

    message = str(stop.value)
    assert str(busy_port) in message
    assert "busy" in message
    assert "--web-port" in message
    assert "free port automatically" in message
    assert manager.moved_web_port is None
    assert AUTO_WEB_PORT_ENV not in os.environ


def test_free_web_port_given_with_web_port_flag_is_kept(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A free port given with --web-port is used as it is."""
    monkeypatch.delenv(AUTO_WEB_PORT_ENV, raising=False)
    probe = _listen_on_loopback()
    free_port = probe.getsockname()[1]
    probe.close()
    manager = _manager_for_port(free_port)

    with patch(
        "managers.ui_manager.get_web_port_override", return_value=free_port
    ):
        manager.pick_free_web_port_if_busy()

    assert manager.moved_web_port is None
    assert AUTO_WEB_PORT_ENV not in os.environ


def test_busy_web_port_is_kept_when_web_interface_is_off(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A run without a web interface does not take another port."""
    monkeypatch.delenv(AUTO_WEB_PORT_ENV, raising=False)
    first_run = _listen_on_loopback()
    manager = _manager_for_port(first_run.getsockname()[1], enabled=False)

    manager.pick_free_web_port_if_busy()
    first_run.close()

    assert manager.moved_web_port is None
    assert AUTO_WEB_PORT_ENV not in os.environ


def test_port_of_an_earlier_run_is_not_inherited(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A restarted Slips checks the configured port again."""
    monkeypatch.setenv(AUTO_WEB_PORT_ENV, "55999")
    probe = _listen_on_loopback()
    free_port = probe.getsockname()[1]
    probe.close()
    manager = _manager_for_port(free_port)

    with patch("managers.ui_manager.get_web_port_override", return_value=None):
        manager.pick_free_web_port_if_busy()

    assert AUTO_WEB_PORT_ENV not in os.environ


def test_user_is_told_which_port_the_web_interface_moved_to() -> None:
    """The console message names the busy port and the new one."""
    manager = _manager_for_port(55000)
    manager.moved_web_port = (55000, 55001)

    manager.announce_web_port_change()

    message = manager.main.print.call_args.args[0]
    assert "55000" in message
    assert "55001" in message


def test_nothing_is_announced_when_the_port_did_not_move() -> None:
    """No message is printed for a run that kept its port."""
    manager = _manager_for_port(55000)

    manager.announce_web_port_change()

    manager.main.print.assert_not_called()
