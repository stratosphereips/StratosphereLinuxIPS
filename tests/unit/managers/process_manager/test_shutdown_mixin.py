# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import json
import signal
import multiprocessing
import subprocess
import sys
import time
from unittest.mock import Mock, call, patch

import pytest

from modules.supported_module_names import Modules
from slips_files.common.input_type import InputType
from slips_files.common.slips_utils import utils
from tests.module_factory import ModuleFactory


@pytest.mark.parametrize("unread", [False, True])
def test_shutdown_queue_cleanup_cannot_hold_interpreter_open(unread: bool) -> None:
    """Exit after the workers stop, even if unread data is left in the queue pipes.

    Parameters:
        unread: Whether dead consumers left more data than a pipe can hold.
    """
    _manager = ModuleFactory().create_process_manager_obj()
    script = '''
from multiprocessing import get_context
from types import SimpleNamespace
from managers.process_manager.shutdown_mixin import ShutdownMixin
manager = ShutdownMixin()
queues = [get_context("spawn").Queue() for _ in range(5)]
manager.profiler_queue, manager.aid_queue, manager.evidence_worker_queue, manager.evidence_logger_q, startup = queues
manager.main = SimpleNamespace(logger=SimpleNamespace(_startup_queue=startup))
if UNREAD:
    for queue in queues:
        queue.put(b"x" * (1024 * 1024))
manager._close_queues_owned_by_main()
assert all(queue._closed and queue._joincancelled for queue in queues)
print("closed")
'''.replace("UNREAD", repr(unread))
    result = subprocess.run([sys.executable, "-c", script], capture_output=True,
                            text=True, timeout=20, check=False)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "closed"


def abandon_event_lock(event: object, ready: object) -> None:
    """Take the lock of a shared event and never release it, like a worker killed mid-way.

    Parameters:
        event: Stop event whose condition becomes unusable.
        ready: Pipe reporting when the lock is held.
    """
    event._cond.acquire()
    ready.send(True)
    ready.close()


def test_shutdown_notification_cannot_hang_on_an_abandoned_lock() -> None:
    """Reproduce the real semaphore deadlock, and check that shutdown still stops at the deadline."""
    manager = ModuleFactory().create_process_manager_obj()
    context = multiprocessing.get_context("spawn")
    event = context.Event()
    receiver, sender = context.Pipe(duplex=False)
    child = context.Process(target=abandon_event_lock, args=(event, sender))
    try:
        child.start()
        assert receiver.poll(20)
        assert receiver.recv() is True
        child.join(5)
        assert child.exitcode == 0
        before = time.monotonic()
        assert not manager._set_stop_event_within_deadline(event, before + 0.05)
        assert time.monotonic() - before < 1
        manager.main.print.assert_called_with(
            "Could not deliver the stop signal before the shutdown deadline; "
            "terminating the remaining workers.", 0, 1,
        )
    finally:
        if child.is_alive():
            child.kill()
            child.join(5)
        event._cond.release()
        for thread, _ in getattr(manager, "_stop_event_setter_threads", {}).values():
            thread.join(2)
            assert not thread.is_alive()
        child.close()
        sender.close()
        receiver.close()


@pytest.mark.parametrize("failed", [False, True])
def test_shutdown_notification_reports_failure_and_reuses_one_thread(failed: bool) -> None:
    """Set each event once, and keep the errors raised in the helper threads.

    Parameters:
        failed: Whether signalling raises an exception.
    """
    manager = ModuleFactory().create_process_manager_obj()
    event = Mock()
    if failed:
        event.set.side_effect = RuntimeError("damaged event")
    for _ in range(2):
        assert manager._set_stop_event_within_deadline(event, time.monotonic() + 1) is (not failed)
    assert len(manager._stop_event_setter_threads) == 1
    event.set.assert_called_once_with()


def test_get_hitlist_in_order_uses_supported_module_name_values() -> None:
    """Test hitlist lookups use the shared supported module names enum."""
    process_manager = ModuleFactory().create_process_manager_obj()
    process_manager.main.args.blocking = True
    process_manager.main.db.get_disabled_modules.return_value = []
    process_manager.main.db.get_pid_of.side_effect = lambda module_name: {
        "evidence_handler": 10,
        Modules.BLOCKING: 20,
        Modules.ARP_POISONER: 30,
        Modules.EXPORTING_ALERTS: 40,
    }.get(module_name)
    process_manager.children = [
        Mock(pid=10),
        Mock(pid=20),
        Mock(pid=30),
        Mock(pid=40),
        Mock(pid=50),
    ]

    to_kill_first, to_kill_last = process_manager.get_hitlist_in_order()

    assert [process.pid for process in to_kill_first] == [50]
    assert [process.pid for process in to_kill_last] == [10, 20, 30, 40]


@pytest.mark.parametrize(
    "pending_module_names, expected_print_calls",
    [
        # Test case 1: No pending modules, no additional print calls
        ([], 1),
        # Test case 2: Pending modules without feeds_update_manager, one additional print call
        (["Module1", "Module2"], 1),
        # Test case 3: Pending update manager prints the extra warning
        ([Modules.FEEDS_UPDATE_MANAGER], 2),
    ],
)
def test_warn_about_pending_modules(
    pending_module_names, expected_print_calls
):
    process_manager = ModuleFactory().create_process_manager_obj()
    process_manager.warning_printed_once = False
    pending_modules = []
    for module_name in pending_module_names:
        pending_module = Mock()
        pending_module.name = module_name
        pending_modules.append(pending_module)

    with patch.object(process_manager.main, "print") as mock_print:
        process_manager.warn_about_pending_modules(pending_modules)

        assert mock_print.call_count == expected_print_calls
        expected_result = True
        assert process_manager.warning_printed_once == expected_result

    with patch.object(process_manager.main, "print") as mock_print:
        process_manager.warn_about_pending_modules(pending_modules)

        mock_print.assert_not_called()


def test_get_hitlist_in_order_follows_the_late_stop_stages():
    """Late modules are listed in stage order, the rest stop first."""
    process_manager = ModuleFactory().create_process_manager_obj()
    process_manager.main.db.get_pid_of.side_effect = {
        Modules.EVIDENCE_HANDLER: 3,
        Modules.T_CELL: 8,
        Modules.EXPORTING_ALERTS: 5,
        Modules.ALERT_SUMMARY: 6,
        Modules.LLM_PROXY: 7,
    }.get
    process_manager.children = [Mock(pid=pid) for pid in range(1, 10)]

    to_kill_first, to_kill_last = process_manager.get_hitlist_in_order()

    assert [p.pid for p in to_kill_first] == [1, 2, 4, 9]
    assert [p.pid for p in to_kill_last] == [3, 8, 5, 6, 7]


@pytest.mark.parametrize(
    "alive_statuses, expected_alive_count",
    [  # Testcase1: two processes still alive
        ([True, True, False], 2),
        # Testcase2: all processes finished
        ([False, False, False], 0),
        # Tetscase3: first and third processes alive
        ([True, False, True], 2),
    ],
)
def test_wait_for_processes_to_finish(alive_statuses, expected_alive_count):
    process_manager = ModuleFactory().create_process_manager_obj()

    # create mock process objects based on the `alive_statuses`
    mock_processes = [
        Mock(name=f"Process{i}") for i in range(len(alive_statuses))
    ]

    # set up the is_alive of each process
    for i, process in enumerate(mock_processes):
        process.is_alive.return_value = alive_statuses[i]

    with patch.object(
        process_manager, "print_stopped_module"
    ) as mock_print_stopped:
        alive_processes = process_manager.wait_for_processes_to_finish(
            mock_processes
        )

    # assertions
    # verify the number of alive processes matches the expected count
    assert len(alive_processes) == expected_alive_count, (
        f"Expected {expected_alive_count} alive processes, but got "
        f"{len(alive_processes)}"
    )

    # verify the `print_stopped_module` method is called for all stopped processes
    expected_stopped_count = len(alive_statuses) - expected_alive_count
    assert mock_print_stopped.call_count == expected_stopped_count, (
        f"Expected `print_stopped_module` to be called "
        f"{expected_stopped_count} times, "
        f"but it was called {mock_print_stopped.call_count} times"
    )


@pytest.mark.parametrize(
    "interrupted, expected_seconds",
    [(False, 604800), (True, 30)],
)
def test_interrupt_caps_module_shutdown_wait(
    interrupted: bool, expected_seconds: int
) -> None:
    """Wait long on a normal shutdown, but cap the wait after Ctrl-C.

    Parameters:
        interrupted: Whether Ctrl-C requested shutdown.
        expected_seconds: Effective module grace period.
    """
    process_manager = ModuleFactory().create_process_manager_obj()
    process_manager.main.conf.wait_for_modules_to_finish.return_value = 10080
    process_manager.shutdown_signal_received = interrupted
    process_manager.shutdown_cause = "natural"

    assert process_manager._get_module_shutdown_timeout() == expected_seconds


@pytest.mark.parametrize(
    "cause", ["control", "input_failure", "core_failure", "live_update", ""]
)
def test_abnormal_shutdown_cannot_wait_the_configured_week(cause: str) -> None:
    """Use the short grace period for failed capture and unattended stop requests.

    Parameters:
        cause: Reason that input did not complete normally.
    """
    manager = ModuleFactory().create_process_manager_obj()
    manager.main.conf.wait_for_modules_to_finish.return_value = 10080
    manager.shutdown_cause = cause
    assert manager._get_module_shutdown_timeout() == 30


def test_failed_input_starts_shutdown_before_the_process_exits() -> None:
    """A crashed decoder must not wait for its still-draining input process."""
    manager = ModuleFactory().create_process_manager_obj()
    manager.all_children_started = True
    manager.is_slips_live_updating_event.clear()
    manager.is_input_failed_event.set()
    manager._did_a_core_module_fail = Mock(return_value=False)
    manager.is_stop_msg_received = Mock(return_value=False)
    assert manager.should_stop_slips() is True
    assert manager.shutdown_cause == "input_failure"
    assert manager.core_module_failure is False
    manager.is_stop_msg_received.assert_not_called()


@pytest.mark.parametrize("notification_blocked", [False, True])
def test_late_sigterm_shortens_existing_week_long_drain(
    notification_blocked: bool,
) -> None:
    """Stop a real pending worker after SIGTERM arrives inside a long drain.

    Parameters:
        notification_blocked: Hold the stop event's lock to block notification.
    """
    _manager = ModuleFactory().create_process_manager_obj()
    script = """
import json, multiprocessing, os, signal, threading, time
from unittest.mock import Mock
from tests.module_factory import ModuleFactory
from slips_files.common.slips_utils import utils
manager = ModuleFactory().create_process_manager_obj()
manager.main.pid = os.getpid()
manager.main.conf.wait_for_modules_to_finish.return_value = 10080
manager.shutdown_cause = "natural"
manager.INTERRUPT_SHUTDOWN_GRACE_SECONDS = 0.2
manager._track_children_and_descendants = Mock()
manager.kill_all_children = Mock()
child = multiprocessing.get_context("spawn").Process(target=time.sleep, args=(60,))
child.start()
manager.get_hitlist_in_order = Mock(return_value=([child], []))
manager.install_shutdown_signal_handlers()
locked = NOTIFICATION_BLOCKED
if locked:
    manager.termination_event._cond.acquire()
def request_stop():
    time.sleep(0.1)
    os.kill(os.getpid(), signal.SIGTERM)
sender = threading.Thread(target=request_stop, daemon=True)
utils.start_thread(sender, manager.main.db)
started = time.monotonic()
try:
    reason = manager._stop_modules_within_deadline(started + 604800, 604800, print)
    elapsed = time.monotonic() - started
    assert elapsed < 2, elapsed
    assert manager.shutdown_signal_received
    assert manager._get_shutdown_deadline(started + 604800) < started + 1
    if not locked:
        assert "0.2 seconds" in reason, reason
    else:
        assert manager.force_shutdown_requested
        manager.kill_all_children.assert_called_once_with(force=True)
    print(json.dumps({"elapsed":elapsed,"reason":reason}))
finally:
    if locked:
        manager.termination_event._cond.release()
    sender.join(2)
    child.kill()
    child.join(5)
    child.close()
    manager._close_queues_owned_by_main()
""".replace("NOTIFICATION_BLOCKED", repr(notification_blocked))
    result = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_interrupt_wait_uses_remaining_global_deadline() -> None:
    """After Ctrl-C, don't wait 3 seconds for each module that is still running."""
    process_manager = ModuleFactory().create_process_manager_obj()
    children = [Mock(name="first"), Mock(name="second")]
    for child in children:
        child.is_alive.return_value = True

    with patch(
        "managers.process_manager.shutdown_mixin.time.monotonic",
        return_value=100.0,
    ):
        process_manager.wait_for_processes_to_finish(children, 100.1)

    children[0].join.assert_called_once_with(pytest.approx(0.1))
    children[1].join.assert_called_once_with(pytest.approx(0.1))


def test_forced_child_cleanup_skips_another_grace_wait() -> None:
    """Kill the children as soon as the grace period is over."""
    process_manager = ModuleFactory().create_process_manager_obj()
    child = Mock(pid=123, name="test_module")
    child.is_alive.return_value = True
    process_manager.children = [child]
    process_manager.main.db.get_name_of_module_at.return_value = "test_module"
    process_manager._should_delay_web_interface_stopped_msg = Mock(
        return_value=False
    )
    process_manager.print_stopped_module = Mock()
    process_manager.kill_process_tree = Mock()

    process_manager.kill_all_children(force=True)

    process_manager.kill_process_tree.assert_called_once_with(123)
    child.join.assert_called_once_with(1)


@pytest.mark.parametrize("recorded_stopped", [False, True])
def test_child_cleanup_does_not_depend_on_redis_metadata(recorded_stopped: bool) -> None:
    """Kill a child we started even if Redis or the stopped message lost its PID.

    Parameters:
        recorded_stopped: Whether the module already reported completion.
    """
    process_manager = ModuleFactory().create_process_manager_obj()
    child = Mock(pid=123, name="flow_alerts")
    child.name = "flow_alerts"
    child.is_alive.return_value = True
    process_manager.children = [child]
    process_manager.main.db.get_name_of_module_at.side_effect = RuntimeError("Redis unavailable")
    process_manager.stopped_modules = {"flow_alerts"} if recorded_stopped else set()
    process_manager.modules_with_delayed_stopped_msg = set()
    process_manager._should_delay_web_interface_stopped_msg = Mock(return_value=False)
    process_manager.print_stopped_module = Mock()
    process_manager.kill_process_tree = Mock()

    process_manager.kill_all_children(force=True)

    process_manager.kill_process_tree.assert_called_once_with(123)
    child.join.assert_called_once_with(1)
    assert process_manager.print_stopped_module.call_count == (0 if recorded_stopped else 1)


@pytest.mark.parametrize(
    "end_date_str, start_time_str, expected_analysis_time",
    [
        # Test case 1: Analysis time is 10 minutes
        (
            1680343800,
            1680343200,
            10.0,
        ),  # "2023-04-01 10:10:00", "2023-04-01 10:00:00"
        # Test case 2: Analysis time is 1 hour
        (
            1680346800,
            1680343200,
            60.0,
        ),  # "2023-04-01 11:00:00", "2023-04-01 10:00:00"
        # Test case 3: Analysis time is less than a minute
        (
            1680343230,
            1680343200,
            0.5,
        ),  # "2023-04-01 10:00:30", "2023-04-01 10:00:00"
    ],
)
def test_get_analysis_time(
    end_date_str, start_time_str, expected_analysis_time
):
    process_manager = ModuleFactory().create_process_manager_obj()
    process_manager.main.db.get_slips_start_time.return_value = start_time_str

    with patch.object(utils, "convert_ts_format", return_value=end_date_str):
        analysis_time = process_manager.get_analysis_time()

    assert analysis_time == (expected_analysis_time, end_date_str)


@pytest.mark.parametrize(
    "message, msg_recvd_in_control_channel, expected_result",
    [
        # Test case 1: Message is None
        (None, True, False),
        # Test case 2: Message doesn't contain "stop_slips"
        ({"data": "some_other_message"}, True, False),
        # Test case 3: Wrapped plain-text messages should be decoded first
        (
            {
                "data": json.dumps(
                    {"text": "stop_slips", "version": "test-version"}
                )
            },
            True,
            True,
        ),
        # Test case 3: Message contains
        # "stop_slips" but not intended for control channel
        ({"data": "stop_slips"}, False, False),
        # Test case 4: Message contains
        # "stop_slips" and intended for control channel
        ({"data": "stop_slips"}, True, True),
    ],
)
def test_is_stop_msg_received(
    message, msg_recvd_in_control_channel, expected_result
):
    process_manager = ModuleFactory().create_process_manager_obj()
    process_manager.main.c1.get_message.return_value = message

    with patch(
        "slips_files.common.slips_utils.utils.is_msg_intended_for"
    ) as mock_is_intended_for:
        mock_is_intended_for.return_value = msg_recvd_in_control_channel
        assert process_manager.is_stop_msg_received() == expected_result


@pytest.mark.parametrize(
    "mock_return_value, expected_result",
    [
        (None, False),
        (Mock(), True),
    ],
)
def test_is_debugger_active(
    mock_return_value: object, expected_result: bool
) -> None:
    process_manager = ModuleFactory().create_process_manager_obj()

    with patch("sys.gettrace", return_value=mock_return_value):
        assert process_manager.is_debugger_active() is expected_result


@pytest.mark.parametrize(
    "debugger_active, running_non_stop, expected",
    [
        (True, False, True),
        (False, True, True),
        (False, False, False),
    ],
)
def test_should_run_non_stop(
    debugger_active: bool, running_non_stop: bool, expected: bool
) -> None:
    process_manager = ModuleFactory().create_process_manager_obj()
    process_manager.is_debugger_active = Mock(return_value=debugger_active)
    process_manager.main.db.is_running_non_stop.return_value = running_non_stop

    assert process_manager.should_run_non_stop() is expected


@pytest.mark.parametrize(
    "input_acquired, profiler_acquired, expected_result",
    [  # Test case 1: Both semaphores are not acquired
        (False, False, False),
        # Test case 2: Only input semaphore is acquired
        (True, False, False),
        # Testcase 3: Only profiler acquired
        (False, True, False),
        # Testcase 4: Both semaphores are acquired
        (True, True, True),
    ],
)
def test_is_done_receiving_new_flows(
    input_acquired, profiler_acquired, expected_result
):
    process_manager = ModuleFactory().create_process_manager_obj()
    process_manager.can_acquire_semaphore = Mock(
        side_effect=[input_acquired, profiler_acquired]
    )
    assert process_manager.is_done_receiving_new_flows() == expected_result


def test_stop_llm_stack_if_llm_module_stopped_kills_dependents() -> None:
    process_manager = ModuleFactory().create_process_manager_obj()
    process_manager.module_dependencies = {
        Modules.LLM_PROXY: (),
        Modules.REGEX_GENERATOR: (Modules.LLM_PROXY,),
        Modules.ALERT_SUMMARY: (Modules.LLM_PROXY,),
    }
    process_manager.main.db.get_pid_of.side_effect = lambda module_name: {
        Modules.LLM_PROXY: 100,
        Modules.REGEX_GENERATOR: 101,
        Modules.ALERT_SUMMARY: 102,
    }.get(module_name)

    with (
        patch(
            "managers.process_manager.shutdown_mixin.os.kill",
            side_effect=ProcessLookupError,
        ),
        patch.object(
            process_manager, "kill_process_tree"
        ) as mock_kill_process_tree,
        patch.object(process_manager.main, "print") as mock_print,
    ):
        process_manager._stop_llm_stack_if_llm_module_stopped()

    assert mock_kill_process_tree.call_args_list == [call(101), call(102)]
    assert process_manager.stopped_modules == [
        str(Modules.REGEX_GENERATOR),
        str(Modules.ALERT_SUMMARY),
        str(Modules.LLM_PROXY),
    ]
    mock_print.assert_called_once_with(
        "Stopping modules because llm_proxy stopped: "
        "['Modules.REGEX_GENERATOR', 'Modules.ALERT_SUMMARY']"
    )


@pytest.mark.parametrize(
    "llm_enabled, os_kill_side_effect, stopped_modules",
    [
        (False, None, []),
        (True, None, []),
        (True, ProcessLookupError, [str(Modules.REGEX_GENERATOR)]),
    ],
)
def test_stop_llm_stack_if_llm_module_stopped_skips_unneeded_shutdown(
    llm_enabled: bool,
    os_kill_side_effect: type[BaseException] | None,
    stopped_modules: list[str],
) -> None:
    process_manager = ModuleFactory().create_process_manager_obj()
    process_manager.module_dependencies = {
        Modules.LLM_PROXY: (),
        Modules.REGEX_GENERATOR: (Modules.LLM_PROXY,),
    }
    process_manager.main.conf.llm_enabled.return_value = llm_enabled
    process_manager.main.db.get_pid_of.side_effect = lambda module_name: {
        Modules.LLM_PROXY: 100,
        Modules.REGEX_GENERATOR: 101,
    }.get(module_name)
    process_manager.stopped_modules = stopped_modules

    with (
        patch(
            "managers.process_manager.shutdown_mixin.os.kill",
            side_effect=os_kill_side_effect,
        ),
        patch.object(
            process_manager, "kill_process_tree"
        ) as mock_kill_process_tree,
        patch.object(process_manager.main, "print") as mock_print,
    ):
        process_manager._stop_llm_stack_if_llm_module_stopped()

    if llm_enabled and os_kill_side_effect is ProcessLookupError:
        mock_kill_process_tree.assert_called_once_with(101)
        mock_print.assert_called_once_with(
            "Stopping modules because llm_proxy stopped: ['Modules.REGEX_GENERATOR']"
        )
    else:
        mock_kill_process_tree.assert_not_called()
        mock_print.assert_not_called()


@pytest.mark.parametrize(
    "live_update, stop_received, done_receiving, expected_result, expected_cause",
    [
        (True, False, False, True, "live_update"),
        (False, True, False, True, "control"),
        (False, False, True, True, "natural"),
        (False, False, False, False, ""),
    ],
)
def test_should_stop_slips(
    live_update,
    stop_received,
    done_receiving,
    expected_result,
    expected_cause,
):
    """
    Test whether Slips should stop for live updates, stop messages, or done input.

    Parameters:
    live_update: Whether a live update is in progress.
    stop_received: Whether a stop message was received.
    done_receiving: Whether input and profiler finished processing.
    expected_result: Expected stop decision.
    expected_cause: Expected recorded shutdown cause.

    Return:
    None.
    """
    process_manager = ModuleFactory().create_process_manager_obj()
    process_manager.is_slips_live_updating_event.is_set = Mock(
        return_value=live_update
    )
    process_manager.is_stop_msg_received = Mock(return_value=stop_received)
    process_manager.is_done_receiving_new_flows = Mock(
        return_value=done_receiving
    )
    process_manager._did_a_core_module_fail = Mock(return_value=False)
    process_manager.all_children_started = True

    assert process_manager.should_stop_slips() == expected_result
    assert process_manager.shutdown_cause == expected_cause


def test_install_signal_handlers_registers_sigterm_sighup_sigquit() -> None:
    """Register the shutdown handler for every signal Slips reacts to."""
    process_manager = ModuleFactory().create_process_manager_obj()
    process_manager.main.pid = 1234

    with patch(
        "managers.process_manager.shutdown_mixin.signal.signal"
    ) as mock_signal:
        process_manager.install_shutdown_signal_handlers()

    registered_signals = [call.args[0] for call in mock_signal.call_args_list]
    assert registered_signals == [
        signal.SIGTERM,
        signal.SIGHUP,
        signal.SIGQUIT,
    ]
    # every registration uses the same handler function
    handlers = {call.args[1] for call in mock_signal.call_args_list}
    assert len(handlers) == 1


@pytest.mark.parametrize(
    "sig, expected_sigterm_received",
    [
        (signal.SIGTERM, True),
        (signal.SIGHUP, False),
        (signal.SIGQUIT, False),
    ],
)
def test_signal_handler_records_the_shutdown_signal(
    sig: int, expected_sigterm_received: bool
) -> None:
    """The installed handler records the signal and prints a notice."""
    process_manager = ModuleFactory().create_process_manager_obj()
    process_manager.main.pid = 1234

    with (
        patch(
            "managers.process_manager.shutdown_mixin.signal.signal"
        ) as mock_signal,
        patch(
            "managers.process_manager.shutdown_mixin.os.getpid",
            return_value=1234,
        ),
    ):
        process_manager.install_shutdown_signal_handlers()
        installed_handler = mock_signal.call_args_list[0].args[1]
        installed_handler(sig, None)

    assert process_manager.shutdown_signal_received is True
    assert process_manager.sigterm_received is expected_sigterm_received
    process_manager.main.print.assert_any_call(
        f"{signal.Signals(sig).name} received, shutting down Slips."
    )


def test_signal_handler_ignores_signals_in_child_processes() -> None:
    """Only the main process coordinates shutdown, not its children."""
    process_manager = ModuleFactory().create_process_manager_obj()
    process_manager.main.pid = 1234

    with (
        patch(
            "managers.process_manager.shutdown_mixin.signal.signal"
        ) as mock_signal,
        patch(
            "managers.process_manager.shutdown_mixin.os.getpid",
            return_value=5678,
        ),
    ):
        process_manager.install_shutdown_signal_handlers()
        installed_handler = mock_signal.call_args_list[0].args[1]
        installed_handler(signal.SIGTERM, None)

    assert process_manager.shutdown_signal_received is False


def test_signal_handler_ignores_repeated_signals() -> None:
    """A second signal doesn't overwrite the already-recorded cause."""
    process_manager = ModuleFactory().create_process_manager_obj()
    process_manager.main.pid = 1234
    process_manager.shutdown_signal_received = True
    process_manager.sigterm_received = True

    with (
        patch(
            "managers.process_manager.shutdown_mixin.signal.signal"
        ) as mock_signal,
        patch(
            "managers.process_manager.shutdown_mixin.os.getpid",
            return_value=1234,
        ),
    ):
        process_manager.install_shutdown_signal_handlers()
        installed_handler = mock_signal.call_args_list[0].args[1]
        installed_handler(signal.SIGHUP, None)

    # sigterm_received keeps its original value, not overwritten by SIGHUP
    assert process_manager.sigterm_received is True


def test_handle_keyboard_interrupt_sets_shutdown_flags() -> None:
    """Record an interactive Ctrl-C as a shutdown request."""
    process_manager = ModuleFactory().create_process_manager_obj()

    process_manager.handle_keyboard_interrupt()

    assert process_manager.keyboard_interrupt_received is True
    assert process_manager.shutdown_signal_received is True
    process_manager.main.print.assert_called_once_with(
        "Interrupt received, shutting down Slips."
    )


@pytest.mark.parametrize(
    "shutdown_signal_received, shutdown_cause, expected_result",
    [
        (False, "natural", True),
        (True, "natural", False),
        (False, "control", False),
        (False, "core_failure", False),
    ],
)
def test_did_slips_finish_normally(
    shutdown_signal_received: bool,
    shutdown_cause: str,
    expected_result: bool,
) -> None:
    """Analysis completed normally only if undisturbed and input-driven."""
    process_manager = ModuleFactory().create_process_manager_obj()
    process_manager.shutdown_signal_received = shutdown_signal_received
    process_manager.shutdown_cause = shutdown_cause

    assert process_manager._did_slips_finish_normally() is expected_result


@pytest.mark.parametrize(
    "force_shutdown_requested, sigterm_received, expected_result",
    [
        (False, False, False),
        (True, False, True),
        (False, True, True),
        (True, True, True),
    ],
)
def test_is_forced_shutdown(
    force_shutdown_requested: bool,
    sigterm_received: bool,
    expected_result: bool,
) -> None:
    """A forced shutdown is a SIGTERM or a user-forced immediate stop."""
    process_manager = ModuleFactory().create_process_manager_obj()
    process_manager.force_shutdown_requested = force_shutdown_requested
    process_manager.sigterm_received = sigterm_received

    assert process_manager.is_forced_shutdown() is expected_result


@pytest.mark.parametrize(
    "input_exitcode, profiler_exitcode, evidence_exitcode, expected_result",
    [
        (None, None, None, False),
        (0, None, None, False),
        (None, 1, None, True),
        (0, 1, None, False),
        (None, None, 0, True),
    ],
)
def test_did_a_core_module_fail_for_file_input(
    input_exitcode: int | None,
    profiler_exitcode: int | None,
    evidence_exitcode: int | None,
    expected_result: bool,
) -> None:
    """
    Test core module failure detection for finite file inputs.

    Parameters:
    input_exitcode: Input process exit code.
    profiler_exitcode: Profiler process exit code.
    evidence_exitcode: Evidence process exit code.
    expected_result: Expected failure detection result.

    Return:
    None.
    """
    process_manager = ModuleFactory().create_process_manager_obj()
    process_manager.input_process = Mock()
    process_manager.profiler_process = Mock()
    process_manager.evidence_process = Mock()
    process_manager.input_process.exitcode = input_exitcode
    process_manager.profiler_process.exitcode = profiler_exitcode
    process_manager.evidence_process.exitcode = evidence_exitcode
    process_manager.main.db.is_running_non_stop.return_value = False

    assert process_manager._did_a_core_module_fail() == expected_result


@pytest.mark.parametrize("input_done", [False, True])
@pytest.mark.parametrize("profiler_done", [False, True])
@pytest.mark.parametrize("profiler_exitcode", [0, 1, -9])
def test_finished_profiler_can_exit_before_input(
    input_done: bool, profiler_done: bool, profiler_exitcode: int
) -> None:
    """
    A profiler that exits before input is only a failure if it didn't
    exit with 0 after both input and profiler said they're done.

    Parameters:
        input_done: input sent all flows to the profiler.
        profiler_done: profiler processed all the flows it got.
        profiler_exitcode: clean exit, crash, or killed profiler.
    """
    manager = ModuleFactory().create_process_manager_obj()
    manager.main.db.is_running_non_stop.return_value = False
    manager.input_process = Mock(exitcode=None)
    manager.profiler_process = Mock(exitcode=profiler_exitcode)
    manager.evidence_process = Mock(exitcode=None)
    manager.is_input_done_event.is_set = Mock(return_value=input_done)
    manager.is_profiler_done_event.is_set = Mock(return_value=profiler_done)
    assert manager._did_a_core_module_fail() is not (
        input_done and profiler_done and profiler_exitcode == 0
    )


@pytest.mark.parametrize(
    "input_type",
    [
        InputType.INTERFACE,
        InputType.STDIN,
        InputType.CYST,
    ],
)
@pytest.mark.parametrize(
    "input_exitcode, profiler_exitcode, evidence_exitcode, expected_result",
    [
        (None, None, None, False),
        (0, None, None, True),
        (None, 1, None, True),
        (None, None, 0, True),
    ],
)
def test_did_a_core_module_fail_for_forever_growing_input(
    input_type: InputType,
    input_exitcode: int | None,
    profiler_exitcode: int | None,
    evidence_exitcode: int | None,
    expected_result: bool,
) -> None:
    """
    Test core module failure detection for forever-growing inputs.

    Parameters:
    input_exitcode: Input process exit code.
    profiler_exitcode: Profiler process exit code.
    evidence_exitcode: Evidence process exit code.
    expected_result: Expected failure detection result.

    Return:
    None.
    """
    process_manager = ModuleFactory().create_process_manager_obj()
    process_manager.main.input_type = input_type
    process_manager.input_process = Mock()
    process_manager.profiler_process = Mock()
    process_manager.evidence_process = Mock()
    process_manager.input_process.exitcode = input_exitcode
    process_manager.profiler_process.exitcode = profiler_exitcode
    process_manager.evidence_process.exitcode = evidence_exitcode
    process_manager.main.db.is_running_non_stop.return_value = True

    assert process_manager._did_a_core_module_fail() == expected_result


def test_should_stop_slips_sets_core_module_failure() -> None:
    """
    Test should_stop_slips marks core module failures for shutdown handling.

    Return:
    None.
    """
    process_manager = ModuleFactory().create_process_manager_obj()
    process_manager.is_slips_live_updating_event.is_set = Mock(
        return_value=False
    )
    process_manager._did_a_core_module_fail = Mock(return_value=True)
    process_manager.is_stop_msg_received = Mock()
    process_manager.is_done_receiving_new_flows = Mock()
    process_manager.all_children_started = True

    assert process_manager.should_stop_slips() is True
    assert process_manager.core_module_failure is True
    assert process_manager.shutdown_cause == "core_failure"
    process_manager.is_stop_msg_received.assert_not_called()
    process_manager.is_done_receiving_new_flows.assert_not_called()


def test_shutdown_gracefully_handles_core_module_failure() -> None:
    """
    Test shutdown avoids waiting for modules after a core module failure.

    Return:
    None.
    """
    process_manager = ModuleFactory().create_process_manager_obj()
    process_manager.core_module_failure = True
    process_manager.main.args.stopdaemon = False
    process_manager.main.args.blocking = False
    process_manager.main.input_information = "test_input"
    process_manager.main.conf.wait_for_modules_to_finish.return_value = 1
    process_manager.main.conf.export_labeled_flows.return_value = False
    process_manager.main.conf.web_interface_enabled.return_value = False
    process_manager.main.conf.enable_local_whitelist.return_value = False
    process_manager.main.db.get_flows_count.return_value = 42
    process_manager.main.db.check_tw_to_close = Mock()
    process_manager.main.db.close_all_dbs = Mock()
    process_manager.main.metadata_man = Mock()
    process_manager.main.profilers_manager = Mock()
    process_manager.main.store_zeek_dir_copy = Mock()
    process_manager.main.delete_zeek_files = Mock()
    process_manager.get_hitlist_in_order = Mock(return_value=([], []))
    process_manager.shutdown_interactive = Mock()
    process_manager.kill_all_children = Mock()
    process_manager.get_analysis_time = Mock(
        return_value=(1.23, "2026/05/21 12:00:00")
    )
    process_manager.is_slips_live_updating_event.is_set = Mock(
        return_value=False
    )

    with patch(
        "managers.process_manager.shutdown_mixin.multiprocessing.active_children",
        return_value=[],
    ):
        process_manager.shutdown_gracefully()

    process_manager.shutdown_interactive.assert_not_called()
    assert process_manager.kill_all_children.call_count == 2
    assert process_manager.profiler_queue._closed
    assert process_manager.aid_queue._closed
    assert process_manager.evidence_worker_queue._closed
    assert process_manager.evidence_logger_q._closed
    process_manager.main.logger._startup_queue.close.assert_called_once_with()
    process_manager.main.print.assert_any_call(
        "[Process Manager] Slips didn't shutdown gracefully - Core module failure.\n",
        log_to_logfiles_only=True,
    )


@pytest.mark.parametrize("interrupted", [False, True])
def test_failed_stop_notification_always_reaps_workers(interrupted: bool) -> None:
    """Never wait forever for children when the stop signal failed or was interrupted.

    Parameters:
        interrupted: Whether a second Ctrl-C interrupts the event notification.
    """
    manager = ModuleFactory().create_process_manager_obj()
    manager.shutdown_signal_received = True
    manager.main.conf.wait_for_modules_to_finish.return_value = 1
    manager.main.conf.export_labeled_flows.return_value = False
    manager.main.conf.enable_local_whitelist.return_value = False
    manager._generate_plots = Mock()
    manager.get_hitlist_in_order = Mock(return_value=([], []))
    manager._set_stop_event_within_deadline = Mock(return_value=False)
    if interrupted:
        manager._set_stop_event_within_deadline.side_effect = KeyboardInterrupt()
    manager.shutdown_interactive = Mock()
    manager.kill_all_children = Mock()
    manager.get_analysis_time = Mock(return_value=(1.0, "2026/10/24 16:39:54"))
    manager._handle_firewall_after_analysis = Mock()
    manager._handle_web_interface_after_analysis = Mock()
    manager._is_web_interface_enabled = Mock(return_value=False)
    with patch("managers.process_manager.shutdown_mixin.multiprocessing.active_children", return_value=[]):
        manager.shutdown_gracefully()
    manager.shutdown_interactive.assert_not_called()
    assert manager.kill_all_children.call_count >= 1
    assert all(item.kwargs.get("force") is True for item in manager.kill_all_children.call_args_list)
    assert manager.force_shutdown_requested is True
    assert manager.profiler_queue._closed


@pytest.mark.parametrize("still_alive", [False, True])
def test_kill_all_children_only_kills_running_processes(
    still_alive: bool,
) -> None:
    """Clean up children that exited, and force-kill only the ones still running.

    Parameters:
        still_alive: Whether the child survived the initial join.
    """
    process_manager = ModuleFactory().create_process_manager_obj()
    child = Mock(pid=123, name="test_module")
    child.is_alive.return_value = still_alive
    process_manager.children = [child]
    process_manager.main.db.get_name_of_module_at.return_value = "test_module"
    process_manager._should_delay_web_interface_stopped_msg = Mock(
        return_value=False
    )
    process_manager.print_stopped_module = Mock()
    process_manager.kill_process_tree = Mock()

    process_manager.kill_all_children()

    assert child.join.call_count == (2 if still_alive else 1)
    if still_alive:
        process_manager.kill_process_tree.assert_called_once_with(123)
    else:
        process_manager.kill_process_tree.assert_not_called()


def test_kill_daemon_children_excludes_thread_pids_from_logging_count():
    """Exclude stored thread PIDs from daemon-child shutdown log counts."""
    process_manager = ModuleFactory().create_process_manager_obj()
    process_manager.main.db.get_pids.return_value = {
        "module_one": 123,
        "module_thread": 456,
        "module_two": 789,
    }

    with (
        patch.object(
            process_manager, "kill_process_tree"
        ) as mock_kill_process_tree,
        patch.object(
            process_manager, "print_stopped_module"
        ) as mock_print_stopped_module,
    ):
        process_manager.kill_daemon_children()

    assert mock_kill_process_tree.call_args_list == [call(123), call(789)]
    assert mock_print_stopped_module.call_args_list == [
        call("module_one", total_modules=2),
        call("module_two", total_modules=2),
    ]


def test_shutdown_exception_still_kills_tracked_processes() -> None:
    """Still do the final cleanup if a shutdown step fails with an unexpected error."""
    manager = ModuleFactory().create_process_manager_obj()
    manager._generate_plots = Mock(side_effect=RuntimeError("failed plot"))
    manager._kill_tracked_processes = Mock()
    with patch("managers.process_manager.shutdown_mixin.multiprocessing.active_children", return_value=[]):
        with pytest.raises(RuntimeError, match="failed plot"):
            manager.shutdown_gracefully()
    manager._kill_tracked_processes.assert_called_once_with()
    assert manager.profiler_queue._closed


def test_final_process_cleanup_cannot_be_interrupted_by_ctrl_c() -> None:
    """Put the SIGINT handler back only after the cleanup is done."""
    manager = ModuleFactory().create_process_manager_obj()
    owned = manager._tracked_processes = Mock()
    previous = signal.getsignal(signal.SIGINT)
    owned.kill_all.side_effect = lambda _: signal.getsignal(signal.SIGINT) == signal.SIG_IGN or pytest.fail("cleanup left interruptible")
    manager._kill_tracked_processes()
    owned.kill_all.assert_called_once_with(frozenset())
    assert signal.getsignal(signal.SIGINT) == previous


def test_shutdown_interactive_does_not_signal_evidence_handler_while_modules_are_pending():
    """Keep the evidence handler running while earlier modules are pending."""
    process_manager = ModuleFactory().create_process_manager_obj()
    pending_process = Mock()
    last_process = Mock()

    with (
        patch.object(
            process_manager,
            "wait_for_processes_to_finish",
            return_value=[pending_process],
        ) as mock_wait,
        patch.object(
            process_manager, "warn_about_pending_modules"
        ) as mock_warn,
        patch.object(
            process_manager.evidence_handler_termination_event, "set"
        ) as mock_set,
    ):
        result = process_manager.shutdown_interactive(
            [pending_process], [last_process]
        )

    assert result == ([pending_process], [last_process])
    mock_wait.assert_called_once_with([pending_process], None)
    mock_warn.assert_called_once_with([pending_process, last_process])
    mock_set.assert_not_called()


def test_shutdown_interactive_stops_late_modules_one_stage_at_a_time():
    """Each stage gets its stop signal only after the one before it exited."""
    process_manager = ModuleFactory().create_process_manager_obj()
    pids = {
        Modules.EVIDENCE_HANDLER: 3,
        Modules.T_CELL: 4,
        Modules.ALERT_SUMMARY: 6,
        Modules.LLM_PROXY: 7,
    }
    process_manager.main.db.get_pid_of.side_effect = pids.get
    processes = {pid: Mock(pid=pid) for pid in pids.values()}
    events = []
    process_manager._set_stop_event_within_deadline = lambda event, _: (
        events.append(("signal", process_manager.late_stop_events.index(event)))
        or True
    )
    process_manager.wait_for_processes_to_finish = lambda stage, _: (
        events.append(("wait", [p.pid for p in stage])) or []
    )

    result = process_manager.shutdown_interactive(
        [], list(processes.values())
    )

    assert result == (None, None)
    assert events == [
        ("wait", []),
        ("signal", 0),
        ("wait", [3]),
        ("signal", 1),
        ("wait", [4]),
        ("signal", 2),
        ("wait", [6]),
        ("signal", 3),
        ("wait", [7]),
    ]


def test_shutdown_interactive_does_not_signal_later_stages_while_one_runs():
    """Keep the LLM modules running while the evidence handler can still
    generate alerts."""
    process_manager = ModuleFactory().create_process_manager_obj()
    pids = {Modules.EVIDENCE_HANDLER: 3, Modules.ALERT_SUMMARY: 6}
    process_manager.main.db.get_pid_of.side_effect = pids.get
    evidence_handler = Mock(pid=3)
    alert_summary = Mock(pid=6)
    process_manager.wait_for_processes_to_finish = Mock(
        side_effect=[[], [evidence_handler]]
    )
    process_manager.warn_about_pending_modules = Mock()

    result = process_manager.shutdown_interactive(
        [], [evidence_handler, alert_summary]
    )

    assert result == ([], [evidence_handler, alert_summary])
    assert not any(e.is_set() for e in process_manager.late_stop_events[1:])


@pytest.mark.parametrize(
    "response, expected_keep",
    [
        ("y\n", True),
        ("\n", True),
        ("n\n", False),
        ("delete\n", False),
    ],
)
def test_ask_to_keep_firewall_rules(
    response: str,
    expected_keep: bool,
) -> None:
    """Interpret the interactive firewall shutdown decision.

    Parameters:
        response: Console response to the prompt.
        expected_keep: Whether Slips should leave the rules installed.
    """
    process_manager = ModuleFactory().create_process_manager_obj()
    stdin = Mock()
    stdin.isatty.return_value = True
    stdin.readline.return_value = response
    process_manager.shutdown_signal_received = False

    with (
        patch("managers.process_manager.shutdown_mixin.sys.stdin", stdin),
        patch(
            "managers.process_manager.shutdown_mixin.select.select",
            return_value=([stdin], [], []),
        ),
    ):
        result = process_manager._ask_to_keep_firewall_rules()

    assert result is expected_keep


@pytest.mark.parametrize("system", ["Linux", "Darwin"])
def test_firewall_shutdown_delete_removes_rules_and_local_state(
    system: str,
) -> None:
    """Delete inherited rules and every corresponding Redis record.

    Parameters:
        system: Operating system whose firewall rules are removed.
    """
    process_manager = ModuleFactory().create_process_manager_obj()
    process_manager.main.mode = "interactive"
    process_manager.force_shutdown_requested = False
    process_manager.sigterm_received = False
    process_manager.shutdown_signal_received = True
    process_manager.main.db.get_firewall_block_states.return_value = {
        "1.2.3.4": {},
        "5.6.7.8": {},
    }

    with (
        patch(
            "managers.process_manager.shutdown_mixin.platform.system",
            return_value=system,
        ),
        patch(
            "managers.process_manager.shutdown_mixin."
            "has_slips_firewall_rules",
            return_value=True,
        ),
        patch.object(
            process_manager,
            "_ask_to_keep_firewall_rules",
            return_value=False,
        ),
        patch(
            "managers.process_manager.shutdown_mixin."
            "del_slips_blocking_chain",
            return_value=True,
        ) as delete_chain,
    ):
        process_manager._handle_firewall_after_analysis()

    delete_chain.assert_called_once_with()
    assert process_manager.main.db.del_firewall_block_state.call_args_list == [
        call("1.2.3.4"),
        call("5.6.7.8"),
    ]
    assert process_manager.main.db.del_blocked_ip.call_args_list == [
        call("1.2.3.4"),
        call("5.6.7.8"),
    ]


def test_firewall_shutdown_keep_leaves_rules_installed() -> None:
    """Retain managed rules when the operator accepts the default choice."""
    process_manager = ModuleFactory().create_process_manager_obj()
    process_manager.main.mode = "interactive"
    process_manager.force_shutdown_requested = False
    process_manager.sigterm_received = False

    with (
        patch(
            "managers.process_manager.shutdown_mixin.platform.system",
            return_value="Linux",
        ),
        patch(
            "managers.process_manager.shutdown_mixin."
            "has_slips_firewall_rules",
            return_value=True,
        ),
        patch.object(
            process_manager,
            "_ask_to_keep_firewall_rules",
            return_value=True,
        ),
        patch(
            "managers.process_manager.shutdown_mixin."
            "del_slips_blocking_chain"
        ) as delete_chain,
    ):
        process_manager._handle_firewall_after_analysis()

    delete_chain.assert_not_called()


@pytest.mark.parametrize("system", ["Windows"])
def test_firewall_shutdown_skips_non_linux_systems(system: str) -> None:
    """Avoid invoking Linux firewall commands on unsupported systems.

    Parameters:
        system: Non-Linux operating-system name reported by Python.
    """
    process_manager = ModuleFactory().create_process_manager_obj()

    with (
        patch(
            "managers.process_manager.shutdown_mixin.platform.system",
            return_value=system,
        ),
        patch(
            "managers.process_manager.shutdown_mixin."
            "has_slips_firewall_rules"
        ) as has_rules,
    ):
        process_manager._handle_firewall_after_analysis()

    has_rules.assert_not_called()


def test_firewall_shutdown_skips_runs_without_blocking() -> None:
    """Avoid privileged firewall checks when blocking was not enabled."""
    process_manager = ModuleFactory().create_process_manager_obj()
    process_manager.main.args.blocking = False

    with (
        patch(
            "managers.process_manager.shutdown_mixin.platform.system",
            return_value="Linux",
        ),
        patch(
            "managers.process_manager.shutdown_mixin."
            "has_slips_firewall_rules"
        ) as has_rules,
    ):
        process_manager._handle_firewall_after_analysis()

    has_rules.assert_not_called()


@pytest.mark.parametrize("finished", [False, True])
def test_stdin_eof_allows_normal_shutdown(finished: bool) -> None:
    """Keep waiting while stdin is open, and finish normally once it ends.

    Parameters:
        finished: Whether the input process has signalled end of input.
    """
    process_manager = ModuleFactory().create_process_manager_obj()
    process_manager.main.input_type = InputType.STDIN
    process_manager.main.db.is_running_non_stop.return_value = True
    process_manager.is_input_done_event.is_set = Mock(return_value=finished)
    process_manager.is_debugger_active = Mock(return_value=False)
    process_manager.input_process = Mock(exitcode=0)
    process_manager.profiler_process = Mock(exitcode=0)
    process_manager.evidence_process = Mock(exitcode=None)
    assert process_manager.should_run_non_stop() is not finished
    assert process_manager._did_a_core_module_fail() is not finished
