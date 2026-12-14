"""Checks which SMB rows our Zeek script lets into the Zeek logs."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ZEEK_PATH = shutil.which("zeek") or shutil.which("bro")
SMB_CONNECTION_IN_ZEEK = (
    "[$orig_h=192.168.1.120, $orig_p=50000/tcp, "
    "$resp_h=10.0.0.1, $resp_p=445/tcp]"
)

pytestmark = pytest.mark.skipif(
    ZEEK_PATH is None, reason="Zeek is not installed"
)


def run_smb_zeek_script(
    log_dir: Path, option_name: str, option_value: str, zeek_code: str
) -> None:
    """
    Runs the real smb-logging.zeek with some extra Zeek code that writes
    log rows by hand, so no pcap is needed.

    Parameters:
        log_dir: folder Zeek writes its logs to
        option_name: the on/off option of smb-logging.zeek to set
        option_value: "T" or "F", as Zeek writes true and false
        zeek_code: the Zeek code that writes the log rows
    """
    redefs = (
        f'redef Log::default_logdir = "{log_dir}"; '
        f"redef {option_name}={option_value}; "
    )
    zeek_run = subprocess.run(
        [
            ZEEK_PATH,
            "zeek-scripts/smb-logging.zeek",
            "LogAscii::use_json=T",
            "-e",
            redefs + zeek_code,
        ],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert zeek_run.returncode == 0, zeek_run.stderr


def read_log_rows(log_path: Path) -> list[dict]:
    """
    Reads a JSON Zeek log. Zeek doesn't create the file at all when no row
    was logged.

    Parameters:
        log_path: the Zeek log to read

    Return:
        one dict per logged row
    """
    if not log_path.exists():
        return []
    return [json.loads(line) for line in log_path.read_text().splitlines()]


@pytest.mark.parametrize(
    "option_value, expected_actions",
    [
        ("T", ["SMB::FILE_READ", "SMB::FILE_WRITE", "SMB::FILE_CLOSE"]),
        ("F", []),
    ],
)
def test_zeek_logs_one_read_one_write_and_one_close_per_open_file(
    tmp_path: Path, option_value: str, expected_actions: list[str]
) -> None:
    """
    A big file is read and written in many pieces, which must not fill
    smb_files.log with one row per piece.

    Parameters:
        tmp_path: folder Zeek writes its logs to
        option_value: whether logging of file operations is on
        expected_actions: the actions that should end up in the log
    """
    zeek_code = f"""
    event zeek_init() &priority=-10
        {{
        local smb_connection: conn_id = {SMB_CONNECTION_IN_ZEEK};
        local open_file = SMB::FileInfo($uid="Csmb", $id=smb_connection,
            $name="test.exe", $action=SMB::FILE_READ);
        local smb_state = SMB::State($current_file=open_file);
        for ( i in vector(1, 2, 3) )
            SMB::write_file_log(smb_state);
        open_file$action = SMB::FILE_WRITE;
        for ( i in vector(1, 2, 3) )
            SMB::write_file_log(smb_state);
        open_file$action = SMB::FILE_CLOSE;
        SMB::write_file_log(smb_state);
        }}
    """

    run_smb_zeek_script(
        tmp_path, "SMB::slips_log_file_operations", option_value, zeek_code
    )

    file_rows = read_log_rows(tmp_path / "smb_files.log")
    assert [row["action"] for row in file_rows] == expected_actions
    if file_rows:
        close_row = file_rows[-1]
        # slips reads these to know what happened to the file and when
        assert close_row["slips_read_seen"] is True
        assert close_row["slips_write_seen"] is True
        assert "slips_event_ts" in close_row


@pytest.mark.parametrize(
    "option_value, expected_failed_logins",
    [
        ("T", ["SESSION_SETUP_ANDX", "SESSION_SETUP"]),
        ("F", []),
    ],
)
def test_zeek_command_log_keeps_only_failed_logins(
    tmp_path: Path, option_value: str, expected_failed_logins: list[str]
) -> None:
    """
    smb_cmd.log is only needed for wrong passwords, so successful and
    unfinished logins and all other commands must stay out of it.

    Parameters:
        tmp_path: folder Zeek writes its logs to
        option_value: whether logging of failed logins is on
        expected_failed_logins: the commands that should end up in the log
    """
    zeek_code = f"""
    event zeek_init() &priority=-10
        {{
        local smb_connection: conn_id = {SMB_CONNECTION_IN_ZEEK};
        local command = SMB::CmdInfo($ts=network_time(), $uid="Csmb",
            $id=smb_connection, $command="SESSION_SETUP_ANDX",
            $status="LOGON_FAILURE", $version="SMB1");
        Log::write(SMB::CMD_LOG, command);
        local statuses_to_drop = vector("SUCCESS",
            "MORE_PROCESSING_REQUIRED", "PENDING");
        for ( i in statuses_to_drop )
            {{
            command$status = statuses_to_drop[i];
            Log::write(SMB::CMD_LOG, command);
            }}
        command$status = "LOGON_FAILURE";
        command$command = "SESSION_SETUP";
        command$version = "SMB2";
        Log::write(SMB::CMD_LOG, command);
        command$command = "TREE_CONNECT";
        Log::write(SMB::CMD_LOG, command);
        }}
    """

    run_smb_zeek_script(
        tmp_path,
        "SMB::slips_log_authentication_failures",
        option_value,
        zeek_code,
    )

    command_rows = read_log_rows(tmp_path / "smb_cmd.log")
    assert [row["command"] for row in command_rows] == expected_failed_logins
    assert all(row["status"] == "LOGON_FAILURE" for row in command_rows)
