# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import json
from datetime import datetime, timedelta
import threading
import pytest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from tests.module_factory import ModuleFactory
from slips_files.common.parsers.config_parser import ConfigParser
from slips_files.common.input_type import InputType
from slips_files.core.input.zeek.utils.zeek_input_utils import ZeekInputUtils


@pytest.mark.parametrize(
    "seconds_since_last_line,expected",
    [(119, False), (121, True)],
)
def test_reached_timeout_stops_a_stuck_pcap_zeek(
    seconds_since_last_line: int, expected: bool
) -> None:
    """
    Pcaps time out only if zeek wrote nothing for bro_timeout seconds,
    even if zeek is still running, so a stuck zeek can't keep slips
    running forever.

    Parameters:
        seconds_since_last_line: seconds since the last log line was read.
        expected: whether the timeout should fire.
    """
    input_process = ModuleFactory().create_input_obj("", InputType.PCAP)
    zeek_utils = input_process.zeek_utils
    input_process.bro_timeout = 120
    zeek_utils.pcap_zeek_process = Mock()
    zeek_utils.pcap_zeek_process.poll.return_value = None
    zeek_utils.cache_lines = {}
    zeek_utils.last_updated_file_time = datetime.now() - timedelta(
        seconds=seconds_since_last_line
    )

    assert zeek_utils.reached_timeout() is expected


def _make_pcap_zeek_utils(
    zeek_dir: Path, should_stop: bool, polls_before_exit: int
) -> tuple[ZeekInputUtils, SimpleNamespace, dict]:
    """
    Builds a ZeekInputUtils reading a pcap, with a fake zeek process that
    exits after the given number of poll() calls, and a fake db that keeps
    the zeek files in a dict.

    Parameters:
        zeek_dir: dir the fake zeek wrote its logs to.
        should_stop: what input.should_stop() returns.
        polls_before_exit: poll() calls that say zeek is still running.

    Returns:
        the zeek utils, the fake input process, and the db's zeek files.
    """
    zeek_files: dict = {}
    db = Mock()
    db.is_running_non_stop.return_value = False
    db.add_zeek_file.side_effect = zeek_files.__setitem__
    db.get_all_zeek_files.side_effect = lambda: dict(zeek_files)
    input_process = SimpleNamespace(
        args=Mock(),
        # the drain should end the reading long before this
        bro_timeout=120,
        conf=Mock(),
        db=db,
        give_profiler=Mock(),
        is_slips_live_updating_event=None,
        is_zeek_tabs=False,
        lines=0,
        print=Mock(),
        should_stop=Mock(return_value=should_stop),
        store_flows_read_per_second=Mock(),
        testing=False,
    )
    zeek_utils = ZeekInputUtils(input_process)
    zeek_utils.dos_protector.get_number_of_flows_to_skip = Mock(
        return_value=0
    )
    zeek_utils.zeek_dir = str(zeek_dir)
    zeek_utils.pcap_or_interface = "capture.pcap"
    polls = iter([None] * polls_before_exit)
    zeek_utils.pcap_zeek_process = Mock()
    zeek_utils.pcap_zeek_process.poll.side_effect = lambda: next(polls, 0)
    return zeek_utils, input_process, zeek_files


def test_read_zeek_files_drains_pcap_logs_after_zeek_exits(
    tmp_path: Path,
) -> None:
    """
    Reading a pcap stops only after zeek exits and every log is read,
    including the logs the observer didn't add to the db yet.
    """
    conn_log = tmp_path / "conn.log"
    conn_log.write_text(
        json.dumps({"ts": 1, "uid": "flow-1"})
        + "\n"
        + json.dumps({"ts": 2, "uid": "flow-2"})
        + "\n",
        encoding="utf-8",
    )
    # the observer missed this one
    dns_log = tmp_path / "dns.log"
    dns_log.write_text(
        json.dumps({"ts": 3, "uid": "flow-3"}) + "\n", encoding="utf-8"
    )
    zeek_utils, input_process, zeek_files = _make_pcap_zeek_utils(
        tmp_path, should_stop=False, polls_before_exit=5
    )
    zeek_files[str(conn_log)] = "capture.pcap"

    assert zeek_utils.read_zeek_files() == 3
    assert input_process.give_profiler.call_count == 3
    assert zeek_files[str(dns_log)] == "capture.pcap"


def test_read_zeek_files_pcap_drain_stops_when_slips_stops(
    tmp_path: Path,
) -> None:
    """
    Unlike a live update drain, a pcap drain stops when slips is asked
    to stop.
    """
    conn_log = tmp_path / "conn.log"
    conn_log.write_text(
        json.dumps({"ts": 1, "uid": "flow-1"}) + "\n", encoding="utf-8"
    )
    zeek_utils, input_process, zeek_files = _make_pcap_zeek_utils(
        tmp_path, should_stop=True, polls_before_exit=0
    )
    zeek_files[str(conn_log)] = "capture.pcap"

    assert zeek_utils.read_zeek_files() == 0
    input_process.give_profiler.assert_not_called()


@pytest.mark.parametrize(
    "contents,expected",
    [
        ("#separator \x09\n", True),
        ("field1\tfield2\n", True),
        (json.dumps({"ts": 1}), False),
    ],
)
def test_is_zeek_tabs_file_detects_format(tmp_path, contents, expected):
    input_process = ModuleFactory().create_input_obj(
        "", InputType.ZEEK_LOG_FILE
    )
    test_file = tmp_path / "conn.log"
    test_file.write_text(contents, encoding="utf-8")

    assert (
        input_process.zeek_utils.is_zeek_tabs_file(str(test_file)) == expected
    )


def test_close_rotated_file_handle_closes_and_removes_handle() -> None:
    """Test closing a rotated Zeek file removes its cached handle."""
    input_process = ModuleFactory().create_input_obj(
        "", InputType.ZEEK_LOG_FILE
    )
    file_handle = Mock()
    input_process.zeek_utils.open_file_handles["conn.log"] = file_handle

    input_process.zeek_utils.close_rotated_file_handle("conn.log")

    file_handle.close.assert_called_once_with()
    assert "conn.log" not in input_process.zeek_utils.open_file_handles


def test_print_update_msg_only_prints_once() -> None:
    """Test the live-update notice is emitted only once."""
    input_process = ModuleFactory().create_input_obj(
        "", InputType.ZEEK_LOG_FILE
    )
    input_process.zeek_utils.print = Mock()

    input_process.zeek_utils._print_update_msg()
    input_process.zeek_utils._print_update_msg()

    input_process.zeek_utils.print.assert_called_once_with(
        "Slips is live updating. Slips will stop receiving new flows in this "
        "instance and start receiving new flows using the updated version. "
    )


def test_start_zeek_process_stores_pid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Test starting Zeek records its PID and uses the validated directory."""
    input_process = ModuleFactory().create_input_obj("", InputType.PCAP)
    zeek_process = Mock(pid=4321)
    owned = input_process.zeek_utils.zeek_processes = Mock()
    popen = Mock(return_value=zeek_process)
    monkeypatch.setattr(
        "slips_files.core.input.zeek.utils.zeek_input_utils.subprocess.Popen",
        popen,
    )

    result = input_process.zeek_utils._start_zeek_process(
        ["zeek", "-r", "capture.pcap"], "zeek_files"
    )

    assert result is zeek_process
    assert input_process.zeek_utils.zeek_pids == [4321]
    assert input_process.zeek_utils.pcap_zeek_process is zeek_process
    owned.track.assert_called_once_with(4321)
    popen.assert_called_once_with(
        ["zeek", "-r", "capture.pcap"],
        stdout=-1,
        stderr=-1,
        stdin=-1,
        cwd="zeek_files",
        start_new_session=True,
    )


@pytest.mark.parametrize(
    "shutdown_requested,returncode,expected",
    [(True, -15, True), (True, None, False), (False, -15, False)],
)
def test_did_zeek_stop_bc_slips_asked_it_to(
    shutdown_requested: bool,
    returncode: int | None,
    expected: bool,
) -> None:
    """Test expected Zeek shutdowns require both a request and process exit."""
    input_process = ModuleFactory().create_input_obj("", InputType.PCAP)
    input_process.zeek_utils.zeek_shutdown_requested = shutdown_requested
    zeek_process = Mock(returncode=returncode)

    result = input_process.zeek_utils._did_zeek_stop_bc_slips_asked_it_to(
        zeek_process
    )

    assert result is expected


def test_get_zeek_cmd_and_logs_dir_logs_command_to_logfiles_only(
    tmp_path: Path,
) -> None:
    """Test Zeek command logging is restricted to log files."""
    input_process = ModuleFactory().create_input_obj("", InputType.PCAP)
    input_process.print = Mock()
    command = ["zeek", "-r", "pcaps/input file.pcap"]
    input_process.zeek_utils._construct_zeek_cmd = Mock(return_value=command)

    returned_command, zeek_dir = (
        input_process.zeek_utils._get_zeek_cmd_and_logs_dir(
            str(tmp_path), "pcaps/input file.pcap"
        )
    )

    assert returned_command == command
    assert zeek_dir == str(tmp_path)
    input_process.print.assert_called_once_with(
        "Zeek command: zeek -r 'pcaps/input file.pcap'",
        log_to_logfiles_only=True,
    )


def test_read_zeek_files_drains_generated_lines_during_live_update(tmp_path):
    test_file = tmp_path / "conn.log"
    test_file.write_text(
        "\n".join(
            [
                json.dumps({"ts": 1, "uid": "flow-1"}),
                json.dumps({"ts": 2, "uid": "flow-2"}),
                "",
            ]
        ),
        encoding="utf-8",
    )
    live_update_event = Mock()
    live_update_event.is_set.return_value = True
    db = Mock()
    db.is_running_non_stop.return_value = False
    db.get_all_zeek_files.return_value = {str(test_file): "eth0"}
    input_process = SimpleNamespace(
        args=Mock(),
        bro_timeout=100,
        conf=Mock(),
        db=db,
        give_profiler=Mock(),
        is_slips_live_updating_event=live_update_event,
        is_zeek_tabs=False,
        lines=0,
        print=Mock(),
        should_stop=Mock(return_value=True),
        store_flows_read_per_second=Mock(),
    )
    zeek_utils = ZeekInputUtils(input_process)
    zeek_utils.shutdown_zeek_runtime = Mock()
    get_flows_to_skip = Mock(return_value=0)
    zeek_utils.dos_protector.get_number_of_flows_to_skip = get_flows_to_skip

    assert zeek_utils.read_zeek_files() == 2
    assert input_process.give_profiler.call_count == 2
    zeek_utils.shutdown_zeek_runtime.assert_called_once()
    assert get_flows_to_skip.call_count >= 2


@pytest.mark.parametrize(
    "store_in_output, expected_dir",
    [
        (True, "output/zeek_files"),
        (False, "zeek_files_inputfile"),
    ],
)
def test_create_zeek_output_dir(store_in_output, expected_dir):
    input_process = ModuleFactory().create_input_obj(
        "pcaps/inputfile.pcap", InputType.PCAP
    )
    input_process.zeek_dir = None
    input_process.args.output = "output"
    input_process.zeek_utils.is_running_non_stop = True
    input_process.conf.auto_update_slips.return_value = False
    input_process.conf.store_zeek_files_in_the_output_dir.return_value = (
        store_in_output
    )

    assert input_process.zeek_utils.create_zeek_output_dir() == expected_dir


# def test_run_zeek_publishes_stop_on_zeek_error(monkeypatch):
#     input_process = ModuleFactory().create_input_obj(
#         "pcaps/inputfile.pcap", InputType.PCAP
#     )
#     input_process.db.publish_stop = Mock()
#     input_process.print = Mock()
#
#     zeek_process = Mock()
#     zeek_process.pid = 4321
#     zeek_process.returncode = 1
#     zeek_process.communicate.return_value = (b"", b"zeek failed")
#
#     monkeypatch.setattr(
#         input_process.zeek_utils,
#         "_construct_zeek_cmd",
#         Mock(return_value=["zeek", "-r", "pcaps/inputfile.pcap"]),
#     )
#     monkeypatch.setattr(
#         subprocess,
#         "Popen",
#         Mock(return_value=zeek_process),
#     )
#
#     input_process.zeek_utils.run_zeek(".", "pcaps/inputfile.pcap")
#
#     input_process.print.assert_any_call(
#         "Zeek error. return code: 1 \nzeek failed"
#     )
#     input_process.db.publish_stop.assert_called_once_with()
#

# def test_run_zeek_publishes_stop_on_nonzero_return_code_without_stderr(
#     monkeypatch,
# ):
#     input_process = ModuleFactory().create_input_obj(
#         "pcaps/inputfile.pcap", InputType.PCAP
#     )
#     input_process.db.publish_stop = Mock()
#     input_process.print = Mock()
#
#     zeek_process = Mock()
#     zeek_process.pid = 4321
#     zeek_process.returncode = 2
#     zeek_process.communicate.return_value = (b"", b"")
#
#     monkeypatch.setattr(
#         input_process.zeek_utils,
#         "_construct_zeek_cmd",
#         Mock(return_value=["zeek", "-r", "pcaps/inputfile.pcap"]),
#     )
#     monkeypatch.setattr(
#         subprocess,
#         "Popen",
#         Mock(return_value=zeek_process),
#     )
#
#     input_process.zeek_utils.run_zeek(".", "pcaps/inputfile.pcap")
#
#     input_process.print.assert_any_call("Zeek exited with return code 2.")
#     input_process.db.publish_stop.assert_called_once_with()


def test_init_zeek_and_start_the_zeek_thread_returns_false_on_error(
    monkeypatch, tmp_path
):
    input_process = ModuleFactory().create_input_obj(
        "pcaps/inputfile.pcap", InputType.PCAP
    )
    observer = Mock()
    input_process.args.is_slips_started_by_an_update = False

    def mock_run_zeek(*args, **_kwargs):
        args[3]["error"] = "zeek failed"
        args[2].set()

    monkeypatch.setattr(
        input_process.zeek_utils,
        "run_zeek",
        mock_run_zeek,
    )

    assert (
        input_process.zeek_utils.init_zeek_and_start_the_zeek_thread(
            observer,
            str(tmp_path),
            "pcaps/inputfile.pcap",
        )
        is False
    )
    observer.start.assert_called_once_with(
        str(tmp_path), "pcaps/inputfile.pcap"
    )
    input_process.is_input_failed_event.set.assert_called_once_with()


def test_init_zeek_and_start_the_zeek_thread_returns_false_on_timeout(
    monkeypatch, tmp_path
):
    input_process = ModuleFactory().create_input_obj(
        "pcaps/inputfile.pcap", InputType.PCAP
    )
    observer = Mock()
    input_process.args.is_slips_started_by_an_update = False
    input_process.db.publish_stop = Mock()

    def mock_run_zeek(*_args, **_kwargs):
        return None

    monkeypatch.setattr(
        input_process.zeek_utils,
        "run_zeek",
        mock_run_zeek,
    )

    assert (
        input_process.zeek_utils.init_zeek_and_start_the_zeek_thread(
            observer,
            str(tmp_path),
            "pcaps/inputfile.pcap",
        )
        is False
    )
    input_process.print.assert_any_call(
        "Zeek startup timed out. Stopping Slips."
    )
    input_process.is_input_failed_event.set.assert_called_once_with()
    input_process.db.publish_stop.assert_called_once_with()


def test_check_zeek_startup_accepts_running_process(monkeypatch):
    input_process = ModuleFactory().create_input_obj(
        "pcaps/inputfile.pcap", InputType.PCAP
    )
    zeek = Mock()
    zeek.poll.return_value = None

    monkeypatch.setattr(
        "slips_files.core.input.zeek.utils.zeek_input_utils.time.sleep",
        Mock(),
    )
    monkeypatch.setattr(
        "slips_files.core.input.zeek.utils.zeek_input_utils.time.time",
        Mock(side_effect=[0, 1, 3]),
    )

    assert (
        input_process.zeek_utils._did_zeek_startup_successfully(
            zeek,
        )
        is True
    )
    zeek.communicate.assert_not_called()


def test_check_zeek_startup_rejects_immediate_exit(monkeypatch):
    input_process = ModuleFactory().create_input_obj(
        "pcaps/inputfile.pcap", InputType.PCAP
    )
    zeek = Mock()
    zeek.poll.return_value = 1
    zeek.returncode = 1
    zeek.communicate.return_value = (b"", b"startup failed")

    monkeypatch.setattr(
        "slips_files.core.input.zeek.utils.zeek_input_utils.time.time",
        Mock(return_value=0),
    )

    assert (
        input_process.zeek_utils._did_zeek_startup_successfully(
            zeek,
        )
        is False
    )
    zeek.communicate.assert_not_called()
    input_process.db.publish_stop.assert_not_called()


def test_run_zeek_skips_runtime_output_after_startup_exit(tmp_path):
    input_process = ModuleFactory().create_input_obj(
        "pcaps/inputfile.pcap", InputType.PCAP
    )
    input_process.zeek_utils._prep_and_start_the_zeek_proc = Mock()
    input_process.zeek_utils._did_zeek_startup_successfully = Mock(
        return_value=False
    )
    input_process.zeek_utils._check_running_zeek_output = Mock()

    input_process.zeek_utils.run_zeek(
        str(tmp_path),
        "pcaps/inputfile.pcap",
        startup_status={},
        startup_finished_event=threading.Event(),
    )

    input_process.zeek_utils._check_running_zeek_output.assert_not_called()


def test_handle_zeek_process_result_suppresses_expected_shutdown_stderr():
    input_process = ModuleFactory().create_input_obj(
        "pcaps/inputfile.pcap", InputType.PCAP
    )
    zeek = Mock()
    zeek.returncode = -9
    input_process.zeek_utils.zeek_shutdown_requested = True

    assert (
        input_process.zeek_utils._handle_zeek_process_result(
            zeek,
            b"",
            b"<command line>, line 3: listening on eth0",
            startup_status={},
        )
        is True
    )
    input_process.print.assert_not_called()
    input_process.db.publish_stop.assert_not_called()


@pytest.mark.parametrize(
    "isolated, expected",
    [(True, "output/zeek_files"), (False, "zeek_files_inputfile")],
)
def test_only_isolated_runs_override_the_zeek_files_dir(
    isolated: bool, expected: str
) -> None:
    """Follow slips.yaml unless the file analysis is isolated.

    Parameters:
        isolated: Whether the run is an isolated file analysis.
        expected: Where the zeek files should be stored.
    """
    input_process = ModuleFactory().create_input_obj(
        "pcaps/inputfile.pcap", InputType.PCAP
    )
    input_process.zeek_dir = None
    input_process.args.output = "output"
    input_process.zeek_utils.is_running_non_stop = False
    input_process.conf.store_zeek_files_in_the_output_dir.return_value = False

    with patch(
        "slips_files.core.input.zeek.utils.zeek_input_utils."
        "is_isolated_run",
        return_value=isolated,
    ), patch.object(Path, "mkdir"):
        assert input_process.zeek_utils.create_zeek_output_dir() == expected


@pytest.mark.parametrize(
    "smb_section, disabled_modules, is_extra_logging_on",
    [
        ({}, [], True),
        ({"enabled": True}, ["template"], True),
        ({"enabled": False}, [], False),
        # an empty "enabled:" line in slips.yaml
        ({"enabled": None}, [], False),
        ({"enabled": "yes please"}, [], False),
        ({"enabled": True}, ["smb_analyzer"], False),
        ({"enabled": True}, [" SMB-Analyzer "], False),
    ],
)
def test_smb_logging_is_off_when_smb_analyzer_will_not_run(
    smb_section: dict, disabled_modules: list, is_extra_logging_on: bool
) -> None:
    """Zeek only does the extra SMB logging if someone is going to read it."""
    input_process = ModuleFactory().create_input_obj("", InputType.PCAP)
    conf = ConfigParser()
    conf.config = {
        "smb_analyzer": smb_section,
        "modules": {"disable": disabled_modules},
    }
    input_process.conf = conf

    zeek_args = input_process.zeek_utils._get_smb_logging_zeek_args()

    expected_args = []
    if not is_extra_logging_on:
        expected_args = [
            "-e",
            "redef SMB::slips_log_file_operations=F;",
            "-e",
            "redef SMB::slips_log_authentication_failures=F;",
        ]
    assert zeek_args == expected_args
