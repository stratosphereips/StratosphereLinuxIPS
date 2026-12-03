# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import multiprocessing
import subprocess
import sys
from unittest.mock import MagicMock, mock_open, patch, call as mockedcall
import pytest
from slips_files.core.output import Output
from tests.module_factory import ModuleFactory
from pathlib import Path


@pytest.mark.parametrize(
    "msg, expected_log_content",
    [
        (
            # Testcase1:Regular message logging
            {"from": "sender", "txt": "message_text"},
            "formatted_datetime [sender] message_text\n",
        ),
        (
            # Testcase2:Empty message handling
            {"from": "sender", "txt": ""},
            "formatted_datetime [sender] \n",
        ),
        (
            # Testcase3:Message with special characters
            {"from": "sender", "txt": "Message with !@#$%^&*()_+=-`~"},
            "formatted_datetime [sender] Message with !@#$%^&*()_+=-`~\n",
        ),
    ],
)
@patch("slips_files.common.slips_utils.utils.get_human_readable_datetime")
def test_log_line(mock_get_human_readable_datetime, msg, expected_log_content):
    """Test that the log_line method logs the correct message
    to the slips.log file."""
    mock_get_human_readable_datetime.return_value = "formatted_datetime"

    output = ModuleFactory().create_output_obj()
    output.slips_logfile = "path/to/slips.log"

    with patch("builtins.open", mock_open()) as mock_file:
        output.log_line(msg)

        mock_file.assert_called_once_with("path/to/slips.log", "a")
        handle = mock_file()
        handle.write.assert_called_once_with(expected_log_content)


def test_print():
    output = ModuleFactory().create_output_obj()
    sender = "SenderName"
    txt = "This is a test message."

    with patch("builtins.print") as mock_print:
        output.print(sender, txt)

    (mock_print.assert_called_once_with(f"[{sender}] {txt}", end="\n"))


def test_print_skips_stuck_terminal_lock() -> None:
    """Do not block monitoring when another process holds the CLI lock."""
    output = ModuleFactory().create_output_obj()
    output.cli_lock = MagicMock()
    output.cli_lock.acquire.return_value = False

    with patch("builtins.print") as mock_print:
        output.print("main", "status")

    output.cli_lock.acquire.assert_called_once_with(timeout=2)
    output.cli_lock.release.assert_not_called()
    mock_print.assert_not_called()


@pytest.mark.parametrize(
    "output_verbose, input_verbose, expected_result",
    [  # Testcase1: Input verbose less than output verbose
        (2, 1, True),
        # Testcase2: Input verbose equal to output verbose
        (2, 2, True),
        # Testcase3: Input verbose greater than output verbose
        (2, 3, False),
        # Testcase4: Input verbose is 0
        (1, 0, False),
        # Testcase5: Input verbose is negative
        (1, -1, False),
        # Testcase6: Input verbose greater than the maximum
        (3, 4, False),
    ],
)
def test_enough_verbose(output_verbose, input_verbose, expected_result):
    """Test that the enough_verbose method returns the correct result."""
    output = ModuleFactory().create_output_obj()
    output.verbose = output_verbose

    assert output.enough_verbose(input_verbose) == expected_result


@pytest.mark.parametrize(
    "output_debug, input_debug, expected_result",
    [  # Testcase1: Input debug less than output debug
        (2, 1, True),
        # Testcase2: Input debug equal to output debug
        (2, 2, True),
        # Testcase3: Input debug greater than output debug
        (2, 3, False),
        # Testcase4: Input debug is 0
        (1, 0, False),
        # Testcase5: Input debug is negative
        (1, -1, False),
        # Testcase6: Input debug greater than the maximum
        (3, 4, False),
    ],
)
def test_enough_debug(output_debug, input_debug, expected_result):
    """Test that the enough_debug method returns the correct result."""
    output = ModuleFactory().create_output_obj()
    output.debug = output_debug

    assert output.enough_debug(input_debug) == expected_result


@patch("slips_files.core.output.Output.print")
@patch("slips_files.core.output.Output.log_line")
@patch("slips_files.core.output.Output.log_error")
def test_output_line_all_outputs(mock_log_error, mock_log_line, mock_print):
    output = ModuleFactory().create_output_obj()
    output.verbose = 2
    output.debug = 2

    msg = {
        "from": "SenderName",
        "txt": "Normal message",
        "verbose": 2,
        "debug": 1,
    }

    output.output_line_to_cli_and_logfiles(msg)

    mock_print.assert_called_with(msg["from"], msg["txt"], end="\n")
    mock_log_line.assert_called_with(msg)
    mock_log_error.assert_called_with(msg)


@patch("slips_files.core.output.Output.print")
@patch("slips_files.core.output.Output.log_line")
@patch("slips_files.core.output.Output.log_error")
def test_output_line_no_outputs(mock_log_error, mock_log_line, mock_print):
    """
    Test that output_line doesn't print or log when the provided
    verbose level (3) is higher than the module's verbose level (2).
    """
    output = ModuleFactory().create_output_obj()
    output.verbose = 2
    output.debug = 2

    msg = {
        "from": "SenderName",
        "txt": "High verbose message",
        "verbose": 3,
        "debug": 0,
    }

    output.output_line_to_cli_and_logfiles(msg)

    mock_print.assert_not_called()
    mock_log_line.assert_not_called()
    mock_log_error.assert_not_called()


@patch("slips_files.core.output.Output.print")
@patch("slips_files.core.output.Output.log_line")
@patch("slips_files.core.output.Output.log_error")
def test_output_line_no_error_log(mock_log_error, mock_log_line, mock_print):
    output = ModuleFactory().create_output_obj()
    output.verbose = 2
    output.debug = 2

    msg = {
        "from": "SenderName",
        "txt": "Non-error debug message",
        "verbose": 1,
        "debug": 2,
    }

    output.output_line_to_cli_and_logfiles(msg)

    mock_print.assert_called_with(msg["from"], msg["txt"], end="\n")
    mock_log_line.assert_called_with(msg)
    mock_log_error.assert_not_called()


@pytest.mark.parametrize(
    "msg, expected_output_line_calls",
    [
        (  # Testcase 1: a valid msg
            {"from": "SenderName", "txt": "This is a test message."},
            [{"from": "SenderName", "txt": "This is a test message."}],
        ),
        (  # Testcase 2: Empty message
            {},
            [{}],
        ),
    ],
)
def test_update(msg, expected_output_line_calls):
    """Test that the update method handles
    different cases correctly."""
    output = ModuleFactory().create_output_obj()
    output.output_line_to_cli_and_logfiles = MagicMock()

    output.update(msg)

    assert output.output_line_to_cli_and_logfiles.call_count == len(
        expected_output_line_calls
    )
    for call in expected_output_line_calls:
        output.output_line_to_cli_and_logfiles.assert_any_call(call)


def test_update_log_to_logfiles_only():
    """Test that the update method handles
    log_to_logfiles_only correctly."""
    output = ModuleFactory().create_output_obj()
    output.log_line = MagicMock()

    msg = {
        "from": "SenderName",
        "txt": "Log only message",
        "log_to_logfiles_only": True,
    }
    output.update(msg)

    output.log_line.assert_called_once_with(msg)


def test_create_logfile_existing():
    output = ModuleFactory().create_output_obj()
    path = "/existing/path/file.log"

    with patch("builtins.open", mock_open()) as mocked_open:
        with patch.object(Path, "mkdir") as mock_mkdir:
            output.create_logfile(path)

            mocked_open.assert_called_once_with(path, "a")
            mock_mkdir.assert_not_called()
            mocked_open().close.assert_called_once()


def test_create_logfile_new():
    output = ModuleFactory().create_output_obj()
    path = "/new/path/newfile.log"
    mock_file_error = mock_open()
    mock_file_error.side_effect = FileNotFoundError
    mock_file_success = mock_open()

    open_mocks = [mock_file_error, mock_file_success]

    def side_effect(*args, **kwargs):
        return open_mocks.pop(0)()

    with patch("builtins.open", side_effect=side_effect) as mocked_open:
        with patch.object(Path, "mkdir") as mock_mkdir:
            with patch("os.path.dirname", return_value="/new/path"):
                output.create_logfile(path)

            assert mocked_open.call_count == 2
            mocked_open.assert_has_calls(
                [mockedcall(path, "a"), mockedcall(path, "w")]
            )
            mock_mkdir.assert_called_once_with(parents=True, exist_ok=True)
            mock_file_success().close.assert_called_once()


@pytest.mark.parametrize(
    "path, error",
    [
        ("/root/restricted.log", PermissionError),
        ("/mnt/full_disk/file.log", IOError),
    ],
)
def test_create_logfile_propagates_unrecoverable_errors(path, error):
    output = ModuleFactory().create_output_obj()

    with patch("builtins.open", side_effect=error):
        with pytest.raises(error):
            output.create_logfile(path)


def _hold_lock_in_child(output: Output, result_queue) -> None:
    """Report whether the child sees the parent's lock and flag state."""
    result_queue.put(
        (
            output.cli_lock.acquire(False),
            output._cli_has_dangling_line.value,
        )
    )


def test_output_locks_are_shared_with_spawned_child() -> None:
    """A spawned child must use the parent's locks, not create its own."""
    # the locks are created in __init__, a bare Output.__new__ has none
    output = ModuleFactory().create_output_obj()
    output.cli_lock.acquire()
    output._cli_has_dangling_line.value = True
    try:
        context = multiprocessing.get_context("spawn")
        result_queue = context.Queue()
        child = context.Process(
            target=_hold_lock_in_child, args=(output, result_queue)
        )
        child.start()
        lock_acquired, dangling_line = result_queue.get(timeout=30)
        child.join()
    finally:
        output.cli_lock.release()
        output._cli_has_dangling_line.value = False

    assert lock_acquired is False
    assert bool(dangling_line) is True


def _flip_shared_state_in_child(output):
    output._startup_in_progress.value = True
    output._startup_deadline.value = 42.0
    output._startup_queue.put({"txt": "from child"})
    output._cli_has_dangling_line.value = True


def test_shared_state_reaches_spawned_child():
    """
    The spawned child uses the parent's startup queue and shared flags.
    """
    output = ModuleFactory().create_output_obj()
    output._startup_in_progress.value = False
    output._cli_has_dangling_line.value = False

    proc = multiprocessing.get_context("spawn").Process(
        target=_flip_shared_state_in_child, args=(output,)
    )
    proc.start()
    proc.join(timeout=30)

    assert proc.exitcode == 0
    assert output._startup_in_progress.value
    assert output._startup_deadline.value == 42.0
    assert output._cli_has_dangling_line.value
    assert output._startup_queue.get(timeout=5) == {"txt": "from child"}

    output._startup_in_progress.value = False
    output._cli_has_dangling_line.value = False


@pytest.mark.skipif(
    "forkserver" not in multiprocessing.get_all_start_methods(),
    reason="forkserver is unavailable",
)
def test_forkserver_logger_import_does_not_leak_semaphores() -> None:
    """Unpickling a logger in a forkserver worker must allocate no new locks."""
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            """
import multiprocessing
multiprocessing.set_start_method("forkserver")
from slips_files.core.output import Output
output = Output(create_logfiles=False)
worker = multiprocessing.Process(target=hasattr, args=(output, "cli_lock"))
worker.start()
worker.join()
assert worker.exitcode == 0
""",
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    assert "leaked semaphore" not in result.stderr, result.stderr


def test_msgs_that_wont_be_printed_are_not_queued_during_startup():
    """Debug msgs below the -d level are dropped, not queued then dropped."""
    output = ModuleFactory().create_output_obj()
    output.verbose, output.debug = 1, 0
    output._startup_queue = MagicMock()
    output.begin_startup_announcements()
    try:
        output.update(
            {"from": "input", "txt": "sent line", "verbose": 0, "debug": 3}
        )
        output.update(
            {"from": "input", "txt": "stopping", "verbose": 1, "debug": 0}
        )
    finally:
        output._startup_in_progress.value = False

    output._startup_queue.put.assert_called_once()
    assert output._startup_queued.value == 1


def test_flush_reads_every_queued_msg_even_if_it_arrives_late():
    """A slow process' msg can reach the pipe after a few empty reads."""
    from queue import Empty

    output = ModuleFactory().create_output_obj()
    output._startup_in_progress.value = True
    output._startup_queued.value = 2
    output._startup_queue = MagicMock()
    output._startup_queue.get.side_effect = [
        {"txt": "first"},
        Empty(),
        Empty(),
        Empty(),
        Empty(),
        {"txt": "late"},
    ]
    output._dispatch = MagicMock()

    with patch("slips_files.core.output.print_separator"):
        output._flush_startup_queue()

    assert output._dispatch.call_args_list == [
        mockedcall({"txt": "first"}),
        mockedcall({"txt": "late"}),
    ]
    assert output._startup_queued.value == 0
    assert not output._startup_in_progress.value


def test_flush_gives_up_after_its_timeout():
    """A msg that never arrives doesn't keep the flush (and startup) going."""
    from queue import Empty

    output = ModuleFactory().create_output_obj()
    output.STARTUP_FLUSH_TIMEOUT_SECS = 0.2
    output._startup_in_progress.value = True
    output._startup_queued.value = 1
    output._startup_queue = MagicMock()
    output._startup_queue.get.side_effect = Empty()

    with patch("slips_files.core.output.print_separator"):
        output._flush_startup_queue()

    assert not output._startup_in_progress.value
    assert output._startup_queued.value == 0
