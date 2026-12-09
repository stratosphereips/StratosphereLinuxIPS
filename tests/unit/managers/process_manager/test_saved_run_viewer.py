"""
Tests of ./slips.py --view, which opens the web interface of a saved run
without analyzing any traffic.
"""

import argparse
import errno
import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
from unittest.mock import Mock, patch

import pytest
import redis

from managers.process_manager import saved_run_viewer as viewer
from managers.process_manager import instance_control as control

# imported here so it reads the real slips.yaml when it loads, before any
# test replaces ConfigParser with a mock
import modules.web_interface.server  # noqa: F401
from tests.module_factory import ModuleFactory


def create_saved_run_folder(tmp_path: Path) -> Path:
    """
    Creates the output folder of a finished run, with the two files the
    viewer needs: a flows.sqlite and a redis dump.rdb (not a real one).

    Parameters:
        tmp_path: where the folder is created.

    Returns:
        Path of the folder.
    """
    output = tmp_path / "saved"
    databases = output / "databases"
    databases.mkdir(parents=True)
    (databases / "dump.rdb").write_bytes(b"original-snapshot")
    with sqlite3.connect(databases / "flows.sqlite") as connection:
        connection.execute("CREATE TABLE flows(uid TEXT)")
    return output


@pytest.mark.parametrize("missing", [None, "dump.rdb", "flows.sqlite"])
def test_saved_run_is_accepted_only_with_its_redis_and_sqlite_files(
    tmp_path: Path, missing: str | None
) -> None:
    """
    The viewer refuses a folder that has no dump.rdb or no flows.sqlite,
    and says which file is missing.

    Parameters:
        missing: the file to delete from the folder, or None to keep both.
    """
    _factory = ModuleFactory()
    output = create_saved_run_folder(tmp_path)
    if missing:
        (output / "databases" / missing).unlink()
    with patch.object(viewer, "list_instances", return_value=[]):
        if missing:
            with pytest.raises(ValueError, match="missing"):
                viewer.check_saved_run_folder(str(output))
        else:
            assert viewer.check_saved_run_folder(str(output)).resolve() == output


@pytest.mark.parametrize("same,other_viewer", [(True, False), (False, False), (True, True)])
def test_folder_that_a_running_slips_still_writes_to_is_rejected(
    tmp_path: Path, same: bool, other_viewer: bool
) -> None:
    """
    The viewer doesn't open a folder that a running Slips is still writing
    its results to. A Slips that writes to another folder, or another
    viewer of this same folder, doesn't stop it.

    Parameters:
        same: the other Slips uses this folder.
        other_viewer: the other Slips is a viewer (--view), not a capture.
    """
    _factory = ModuleFactory()
    output = create_saved_run_folder(tmp_path)
    flag = "--view" if other_viewer else "-o"
    args = (flag, str(output if same else tmp_path / "live"))
    instance = control.RunningInstance(12345, 1.0, args)
    with patch.object(viewer, "list_instances", return_value=[instance]), patch.object(viewer.psutil, "Process") as process:
        process.return_value.cwd.return_value = str(Path.cwd())
        if same and not other_viewer:
            with pytest.raises(ValueError, match="still used"):
                viewer.check_saved_run_folder(str(output))
        else:
            assert viewer.check_saved_run_folder(str(output)).resolve() == output


@pytest.mark.parametrize("location", ["local", "snapshot", "fallback"])
def test_viewer_reads_the_hosts_db_that_belongs_to_the_saved_run(
    tmp_path: Path, location: str
) -> None:
    """
    The viewer shows the host names as the saved run knew them: it reads
    the hosts db inside the output folder (a pcap or file run), or the one
    in the permanent_dir of the config saved with the run (a non stop run).
    Only when the run has none it reads the hosts db of the current config.

    Parameters:
        location: where the hosts db of the run is. "local" is
            <output>/host_profiles/hosts.sqlite, "snapshot" is the
            permanent_dir of the saved slips.yaml, "fallback" means the
            run has none.
    """
    _factory = ModuleFactory()
    output = tmp_path / "saved"
    fallback = str(tmp_path / "shared" / "hosts.sqlite")
    expected = fallback
    if location != "fallback":
        permanent = tmp_path / "custom"
        hosts_root = output if location == "local" else permanent
        hosts = hosts_root / "host_profiles" / "hosts.sqlite"
        hosts.parent.mkdir(parents=True)
        hosts.touch()
        expected = str(hosts) if location == "local" else os.path.relpath(hosts)
        if location == "snapshot":
            metadata = output / "metadata"
            metadata.mkdir(parents=True)
            (metadata / "slips.yaml").write_text(f"parameters:\n  permanent_dir: {permanent}\n")
    assert viewer.find_host_profiles_db_of_saved_run(output, fallback) == expected


@pytest.mark.parametrize("state", ["exited", "running", "stuck"])
def test_redis_of_the_viewer_is_asked_to_stop_and_killed_only_if_it_does_not(
    state: str,
) -> None:
    """
    The redis server that the viewer started is asked to stop when it is
    still running, and killed when it doesn't stop in time, so it is never
    left behind.

    Parameters:
        state: "exited" when redis is already gone, "running" when it stops
            when asked, "stuck" when it doesn't.
    """
    _factory = ModuleFactory()
    process = Mock()
    process.poll.return_value = 0 if state == "exited" else None
    if state == "stuck":
        process.wait.side_effect = [subprocess.TimeoutExpired("redis", 5), 0]
    viewer.stop_viewer_redis(process)
    assert process.terminate.call_count == (state != "exited")
    assert process.kill.call_count == (state == "stuck")


@pytest.mark.parametrize(
    "command,snapshot,override,expected",
    [
        (None, "web_interface:\n  port: 55005\n", None, (55005, True)),
        ("python3 slips.py -f test.pcap --web-port 55006", "web_interface:\n  port: 55005\n", None, (55006, True)),
        ("python3 slips.py --web-port 55006", "web_interface:\n  port: 55005\n", 55007, (55007, True)),
        (None, None, None, (55000, False)),
        (None, "[broken yaml", None, (55000, False)),
        (None, "web_interface:\n  port: 65536\n", None, (55000, False)),
        ("python3 slips.py --web-port 0", "web_interface:\n  port: '55005'\n", None, (55005, True)),
        ("python3 slips.py -f 'unclosed", "web_interface:\n  port: 55005\n", None, (55005, True)),
    ],
    ids=[
        "port_of_saved_config",
        "port_of_saved_command_wins_over_config",
        "port_given_to_viewer_wins",
        "nothing_saved",
        "unreadable_saved_config",
        "invalid_port_in_saved_config",
        "invalid_port_in_saved_command",
        "unreadable_saved_command",
    ],
)
def test_viewer_uses_the_web_port_of_the_saved_run_unless_it_is_given_one(
    tmp_path: Path, command: str | None, snapshot: str | None,
    override: int | None, expected: tuple[int, bool],
) -> None:
    """
    The page of a saved run opens on the port that the run used, so its old
    links keep working. --web-port of the viewer wins, then the --web-port
    of the command that started the run, then the port of its saved config.
    A saved value that can't be read or is not a valid port is skipped, and
    the saved config is never changed.

    Parameters:
        command: the command that started the run, saved in info.txt.
        snapshot: content of the slips.yaml saved with the run.
        override: --web-port given to the viewer.
        expected: (the port, whether the viewer must use exactly that
            port). Only the default port can be replaced by a free one.
    """
    _factory = ModuleFactory()
    metadata = tmp_path / "metadata"
    metadata.mkdir()
    if command is not None:
        (metadata / "info.txt").write_text(f"Command: {command}\n")
    if snapshot is not None:
        (metadata / "slips.yaml").write_text(snapshot)
    assert viewer.pick_viewer_web_port(tmp_path, override, 55000) == expected
    if snapshot is not None:
        assert (metadata / "slips.yaml").read_text() == snapshot


@pytest.mark.parametrize("failure", [None, "exited", "missing_identity", "connect_error", "wrong_owner"])
def test_saved_redis_dump_is_loaded_from_a_copy_and_never_written_back(
    tmp_path: Path, failure: str | None
) -> None:
    """
    The viewer starts its own redis on a copy of dump.rdb, with saving to
    disk turned off and without the password in the command line, so the
    saved dump.rdb stays as it was. When loading fails, that redis is
    stopped again and the error is raised.

    Parameters:
        failure: what goes wrong while loading, or None when it works.
            "wrong_owner" means another redis answered on the port.
    """
    _factory = ModuleFactory()
    output = create_saved_run_folder(tmp_path)
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    process = Mock(pid=12345)
    process.poll.return_value = 1 if failure == "exited" else None
    client = Mock()
    client.info.return_value = {"process_id": 54321 if failure == "wrong_owner" else process.pid}
    client.hget.return_value = None if failure == "missing_identity" else "old-location"
    if failure == "connect_error":
        client.ping.side_effect = redis.AuthenticationError("bad credentials")
    with patch("slips_files.core.database.redis_db.redis_auth.ensure_redis_password", return_value="test-secret"), patch("slips_files.core.database.redis_db.redis_auth.get_redis_auth_conf_path", return_value="permanent/test.conf"), patch.object(viewer.shutil, "which", return_value="redis-server"), patch.object(viewer.subprocess, "Popen", return_value=process) as launch, patch.object(viewer.redis, "Redis", return_value=client), patch.object(viewer, "stop_viewer_redis") as stop:
        with (tmp_path / "redis.log").open("w") as log:
            if failure:
                with pytest.raises((ValueError, redis.RedisError)):
                    viewer.start_redis_with_saved_snapshot(output, runtime, log)
                stop.assert_called_once_with(process)
                client.close.assert_called_once()
            else:
                actual_process, actual_client, port = viewer.start_redis_with_saved_snapshot(output, runtime, log)
                assert actual_process is process and actual_client is client
                assert port != 6379
                client.hset.assert_called_once_with("analysis", "output_dir", str(output))
                client.delete.assert_called_once_with("PIDs")
                stop.assert_not_called()
    command = launch.call_args.args[0]
    assert command[command.index("--dir") + 1] == str(runtime)
    assert command[command.index("--save") + 1] == ""
    assert command[command.index("--appendonly") + 1] == "no"
    assert "test-secret" not in command
    assert (runtime / "dump.rdb").read_bytes() == b"original-snapshot"
    assert (output / "databases" / "dump.rdb").read_bytes() == b"original-snapshot"
    if failure == "connect_error":
        client.ping.assert_called_once()
    if failure == "wrong_owner":
        client.hset.assert_not_called()
        client.delete.assert_not_called()


@pytest.mark.parametrize("explicit", [False, True])
def test_busy_web_port_fails_when_it_was_chosen_and_moves_to_the_next_otherwise(
    explicit: bool,
) -> None:
    """
    When the port is busy, the viewer fails with a message about --web-port
    if the user or the saved run chose that port. With the default port it
    tries the next one instead.

    Parameters:
        explicit: the viewer must use exactly this port.
    """
    _factory = ModuleFactory()
    reader = Mock()
    with patch("modules.web_interface.server.SlipsHTTPServer") as server:
        server.side_effect = [OSError(errno.EADDRINUSE, "busy"), Mock()]
        if explicit:
            with pytest.raises(ValueError, match="--web-port"):
                viewer.create_viewer_web_server(reader, 55000, explicit)
            assert server.call_count == 1
        else:
            viewer.create_viewer_web_server(reader, 55000, explicit)
            assert server.call_args_list[-1].args[0] == ("127.0.0.1", 55001)


@pytest.mark.parametrize("arguments", [
    ["--view", "saved", "-f", "capture.pcap"],
    ["--view", "saved", "--web-port", "0"],
    ["--view"],
])
def test_view_with_a_capture_option_or_a_bad_port_ends_with_a_usage_error(
    arguments: list[str],
) -> None:
    """
    --view can't be mixed with the options that start an analysis, needs a
    folder and a valid --web-port. Slips exits with a usage error before it
    looks at the saved files.

    Parameters:
        arguments: a command line that the viewer doesn't accept.
    """
    _factory = ModuleFactory()
    with patch.object(viewer, "check_saved_run_folder") as validate:
        with pytest.raises(SystemExit) as error:
            viewer.handle_view_command(arguments)
    assert error.value.code == 2
    validate.assert_not_called()


@pytest.mark.parametrize("background", [False, True])
def test_view_command_starts_the_viewer_in_the_foreground_or_with_d_in_the_background(
    tmp_path: Path, background: bool
) -> None:
    """
    --view starts the viewer with the given --web-port, in the background
    when -D is given too. A command line without --view is left for the
    normal start of Slips.

    Parameters:
        background: -D is in the command line.
    """
    _factory = ModuleFactory()
    arguments = ["--view", str(tmp_path), "--web-port", "55002"]
    if background:
        arguments.append("-D")
    with patch.object(viewer, "check_saved_run_folder", return_value=tmp_path), patch.object(viewer, "run_viewer", return_value=0) as foreground, patch.object(viewer, "start_viewer_in_background", return_value=0) as daemon:
        assert viewer.handle_view_command(arguments) == 0
    selected = daemon if background else foreground
    selected.assert_called_once()
    assert selected.call_args.args[0].web_port == 55002
    assert viewer.handle_view_command(["-i", "eth0"]) is None


@pytest.mark.parametrize(
    "failure,override", [(False, None), (True, None), (False, 55001)]
)
def test_viewer_stops_its_redis_and_deletes_its_temp_folder_when_it_ends(
    tmp_path: Path, failure: bool, override: int | None
) -> None:
    """
    The viewer exits with 0 after Ctrl-C and with 1 when the web server
    can't start. In both cases its redis is stopped and its temporary
    folder is deleted.

    Parameters:
        failure: the web server can't use the port.
        override: --web-port given to the viewer, None to use the port
            saved with the run (55005).
    """
    _factory = ModuleFactory()
    process, client = Mock(), Mock()
    reader = Mock()
    conf = Mock()
    conf.permanent_dir.return_value = "permanent"
    conf.web_interface_port = 55000
    conf.detection_history_policy.return_value = {"enabled": False}
    metadata = tmp_path / "metadata"
    metadata.mkdir()
    (metadata / "slips.yaml").write_text("web_interface:\n  port: 55005\n")
    server = Mock()
    server.server_port = 55001
    server.serve_forever.side_effect = KeyboardInterrupt
    context = Mock()
    context.__enter__ = Mock(return_value=server)
    context.__exit__ = Mock(return_value=False)
    with patch("slips_files.common.parsers.config_parser.ConfigParser", return_value=conf), patch("modules.web_interface.server.RunDataReader", return_value=reader) as create_reader, patch.object(viewer, "start_redis_with_saved_snapshot", return_value=(process, client, 12345)), patch.object(viewer, "stop_viewer_redis") as stop, patch.object(viewer, "create_viewer_web_server", side_effect=ValueError("busy") if failure else None, return_value=context) as bind:
        status = viewer.run_viewer(argparse.Namespace(view=tmp_path, web_port=override))
    assert status == int(failure)
    bind.assert_called_once_with(reader, override or 55005, True)
    assert create_reader.call_args.kwargs == {"cache_redis_port": 12345, "saved_view": True}
    stop.assert_called_once_with(process)
    client.close.assert_called_once()
    assert not list((tmp_path / "web_interface").glob("view-*"))


@pytest.mark.parametrize("result", [0, 1, None])
def test_background_viewer_returns_how_its_start_went_and_stops_a_silent_child(
    tmp_path: Path, result: int | None
) -> None:
    """
    --view -D waits for the background viewer to say whether its page is
    up, and exits with that status. A viewer that ends without saying
    anything is stopped, and the exit status is 1.

    Parameters:
        result: the status that the background viewer reports, None when
            it reports nothing.
    """
    _factory = ModuleFactory()
    payload = b"" if result is None else json.dumps({"status": result, "message": "viewer startup"}).encode() + b"\n"
    with patch.object(viewer.os, "fork", return_value=12345), patch.object(viewer.os, "pipe", return_value=(21, 22)), patch.object(viewer.os, "close"), patch.object(viewer.select, "select", return_value=([21], [], [])), patch.object(viewer.os, "read", return_value=payload), patch.object(viewer.os, "kill") as kill, patch.object(viewer.os, "waitpid"):
        assert viewer.start_viewer_in_background(argparse.Namespace(view=tmp_path)) == (1 if result is None else result)
    if result is None:
        kill.assert_called_once_with(12345, signal.SIGTERM)
    else:
        kill.assert_not_called()


@pytest.mark.parametrize("input_type", ["pcap", "interface"])
def test_saved_run_counts_the_live_range_from_its_last_event_not_from_now(
    input_type: str,
) -> None:
    """
    In a saved run the "live" range is the last hour before the last stored
    event, also when the run was captured on an interface. The machine may
    be on another network now, so a saved run has no current network.

    Parameters:
        input_type: what the saved run analyzed.
    """
    _factory = ModuleFactory()
    from modules.web_interface.server import RunDataReader

    reader = object.__new__(RunDataReader)
    reader.redis = Mock()
    reader.redis.hget.return_value = input_type
    reader.saved_view = True
    with patch("modules.web_interface.server.time.time", return_value=20000):
        assert reader._time_bounds({"range": ["live"]}, latest_event=7000) == (3400, 7000, "live")
    assert reader._get_current_connection_start() is None
    assert reader._get_header_networks() == {}
    assert reader._get_start_time_for_network_filter({"network": ["current"]}, 3400) == 3400


@pytest.mark.parametrize("saved", [False, True])
def test_reader_of_a_saved_run_keeps_its_cache_in_the_redis_of_the_viewer(
    tmp_path: Path, saved: bool
) -> None:
    """
    The reader of a normal run keeps its cache in db 1 of the redis on port
    6379. The reader of a saved run uses the redis that the viewer started
    for it, so it never writes to the redis of another running Slips.

    Parameters:
        saved: the reader is opened by the viewer of a saved run.
    """
    _factory = ModuleFactory()
    from modules.web_interface.server import RunDataReader

    with patch("modules.web_interface.server.try_connect_with_and_without_password") as connect, patch.object(RunDataReader, "_detector_score_settings", return_value=("RATL", 5)), patch("modules.web_interface.server.initialize_history"):
        if saved:
            RunDataReader(12345, str(tmp_path), cache_redis_port=12345, saved_view=True)
        else:
            RunDataReader(12345, str(tmp_path))
    assert connect.call_args_list[0].kwargs["port"] == 12345
    assert connect.call_args_list[0].kwargs["db"] == 0
    assert connect.call_args_list[1].kwargs["port"] == (12345 if saved else 6379)
    assert connect.call_args_list[1].kwargs["db"] == 1
