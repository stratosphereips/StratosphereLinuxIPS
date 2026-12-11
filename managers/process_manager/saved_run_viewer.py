"""
Implements ./slips.py --view <output folder>: opens the web interface of a
saved run again, without capturing or analyzing any traffic.

It loads a copy of the run's dump.rdb into a redis server of its own, and
starts only the web server on top of it and of the sqlite files of the run.
"""

import argparse
import contextlib
import errno
import json
import os
from pathlib import Path
import select
import shlex
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import traceback
from types import FrameType
from typing import IO, TYPE_CHECKING, Any, Iterator, NoReturn

import redis
import psutil
import yaml

from managers.process_manager.instance_control import (
    ARGS,
    NOT_SET,
    PREFIXES,
    RunningInstance,
    _get_argument_value,
    list_instances,
)
from slips_files.common.parsers.arg_parser import (
    create_view_parser,
    parse_web_port,
)

if TYPE_CHECKING:
    # only for the type annotations. importing the web server for real is
    # slow, so it is done inside the functions that need it.
    from modules.web_interface.server import RunDataReader, SlipsHTTPServer
    from slips_files.common.parsers.config_parser import ConfigParser

LOOPBACK_ADDRESS = "127.0.0.1"
VIEWER_LOG_NAME = "viewer.log"
SECONDS_TO_WAIT_FOR_REDIS_TO_LOAD = 60
SECONDS_TO_WAIT_FOR_REDIS_TO_STOP = 5
SECONDS_TO_WAIT_FOR_BACKGROUND_VIEWER = 90
# how many ports to try, starting from the default one, when it is busy
WEB_PORTS_TO_TRY = 100
NOTHING_IS_ANALYZED_NOTE = (
    "No capture or detection modules are running in this viewer. "
    "Ctrl-C or --stop PID closes it."
)


def check_saved_run_folder(folder: str) -> Path:
    """
    Checks that the viewer can open the given output folder.

    Raises ValueError if dump.rdb or flows.sqlite is missing, or if a
    running slips still writes to this folder. Raises sqlite3.Error if
    flows.sqlite can't be read.

    Parameters:
        folder: the output folder given to --view.

    Returns:
        The same folder, as a path relative to the current directory.
    """
    output_dir = Path(os.path.relpath(Path(folder).resolve()))
    _check_saved_databases_exist(output_dir)
    _check_flows_db_is_readable(output_dir)
    _check_no_running_slips_writes_to(output_dir)
    return output_dir


def _check_saved_databases_exist(output_dir: Path) -> None:
    """
    Raises ValueError if the redis or the sqlite file of the run is not in
    <output folder>/databases/. The viewer needs both.

    Parameters:
        output_dir: output folder of the saved run.
    """
    for database_name in ("dump.rdb", "flows.sqlite"):
        database_path = output_dir / "databases" / database_name
        if not database_path.is_file():
            raise ValueError(f"Cannot view this run: missing {database_path}")


def _check_flows_db_is_readable(output_dir: Path) -> None:
    """
    Reads one row from flows.sqlite, so a broken file fails here with
    sqlite3.Error and not later in the web page. It is opened read-only.

    Parameters:
        output_dir: output folder of the saved run.
    """
    flows_db_path = output_dir / "databases" / "flows.sqlite"
    with sqlite3.connect(
        flows_db_path.resolve().as_uri() + "?mode=ro",
        uri=True,
    ) as connection:
        connection.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone()


def _check_no_running_slips_writes_to(output_dir: Path) -> None:
    """
    Raises ValueError if a running slips was started with this folder as
    its -o. That run is still changing the files, and it has its own web
    page to look at.

    Parameters:
        output_dir: output folder of the saved run.
    """
    for instance in list_instances(Path("slips.py")):
        used_output_dir = _get_output_dir_of_running_slips(instance)
        if used_output_dir is None:
            continue
        if output_dir.resolve() == used_output_dir.resolve():
            raise ValueError(
                f"This folder is still used by Slips PID {instance.pid}. "
                "Use its existing webpage or stop that run first."
            )


def _get_output_dir_of_running_slips(
    instance: RunningInstance,
) -> Path | None:
    """
    Parameters:
        instance: a running slips from this slips directory.

    Returns:
        The folder given to its -o, or None if it is another viewer
        (viewers only read), it was started without -o, or it is gone.
    """
    if _get_argument_value(instance.arguments, *ARGS.view) != NOT_SET:
        return None
    output_arg = _get_argument_value(instance.arguments, *ARGS.output)
    if output_arg == NOT_SET:
        return None
    try:
        # -o is relative to the directory that slips was started from
        return Path(psutil.Process(instance.pid).cwd()) / output_arg
    except psutil.Error:
        return None


def find_host_profiles_db_of_saved_run(
    output_dir: Path, default_hosts_db: str
) -> str:
    """
    Finds the host profiles db (host names, notes, ...) that belongs to the
    saved run, so the page shows the hosts as that run knew them.

    Looks in this order:
        1. <output folder>/host_profiles/hosts.sqlite. slips writes it
           there when the run was on a pcap or a file.
        2. host_profiles/hosts.sqlite in the permanent_dir of the first
           slips.yaml copy saved in <output folder>/metadata/. slips
           writes it there when the run was non stop (an interface or a
           growing zeek dir).
        3. default_hosts_db

    Parameters:
        output_dir: output folder of the saved run.
        default_hosts_db: path of the hosts db of the current config, used
            when the run has none of its own.

    Returns:
        Path of the hosts.sqlite that the viewer should read.
    """
    from slips_files.core.database.sqlite_db.host_profiles import (
        build_host_profiles_db_path,
    )

    hosts_db_in_output_dir = build_host_profiles_db_path(
        is_running_non_stop=False, permanent_dir="", output_dir=output_dir
    )
    if hosts_db_in_output_dir.is_file():
        return str(hosts_db_in_output_dir)
    saved_config_files = sorted((output_dir / "metadata").glob("*.yaml"))
    if saved_config_files:
        saved_config = yaml.safe_load(saved_config_files[0].read_text()) or {}
        if not isinstance(saved_config, dict):
            return default_hosts_db
        permanent_dir = (saved_config.get("parameters") or {}).get(
            "permanent_dir"
        )
        if permanent_dir:
            hosts_db_in_permanent_dir = build_host_profiles_db_path(
                is_running_non_stop=True,
                permanent_dir=permanent_dir,
                output_dir=output_dir,
            )
            if hosts_db_in_permanent_dir.is_file():
                return os.path.relpath(hosts_db_in_permanent_dir)
    return default_hosts_db


def pick_viewer_web_port(
    output_dir: Path, port_from_cli: int | None, default_port: int
) -> tuple[int, bool]:
    """
    Picks the port of the viewer's web page. It reuses the port that the
    run had when possible, so the links of that run keep working.

    Looks in this order, the first valid port (1-65535) wins:
        1. --web-port given to the viewer
        2. --web-port in the command that started the run, saved in
           <output folder>/metadata/info.txt
        3. web_interface.port of the slips.yaml copies saved in
           <output folder>/metadata/
        4. default_port

    Parameters:
        output_dir: output folder of the saved run.
        port_from_cli: the viewer's --web-port, or None if it wasn't given.
        default_port: web_interface.port of the current config.

    Returns:
        (port, must_use_this_port). must_use_this_port is False only for
        default_port: the viewer may then use one of the next ports if
        that one is busy.
    """
    if port_from_cli is not None:
        return port_from_cli, True
    metadata_dir = output_dir / "metadata"
    saved_ports = [
        _read_web_port_of_saved_command(metadata_dir),
        *_read_web_ports_of_saved_configs(metadata_dir),
    ]
    for saved_port in saved_ports:
        try:
            return parse_web_port(str(saved_port)), True
        except argparse.ArgumentTypeError:
            continue
    return default_port, False


def _read_web_port_of_saved_command(metadata_dir: Path) -> str:
    """
    Parameters:
        metadata_dir: the metadata folder of the saved run.

    Returns:
        The --web-port value in the "Command: ..." line of info.txt, as it
        was typed. A dash (NOT_SET) if there is no info.txt, no such line
        or no --web-port in it.
    """
    try:
        info_lines = (metadata_dir / "info.txt").read_text().splitlines()
        for line in info_lines:
            if line.startswith("Command: "):
                saved_command = tuple(
                    shlex.split(line.removeprefix("Command: "))
                )
                return _get_argument_value(saved_command, "--web-port")
    except (OSError, ValueError):
        # no info.txt, or a command with an unclosed quote
        pass
    return NOT_SET


def _read_web_ports_of_saved_configs(metadata_dir: Path) -> list[Any]:
    """
    Parameters:
        metadata_dir: the metadata folder of the saved run.

    Returns:
        web_interface.port of each slips.yaml copy in the folder that has a
        web_interface section, as written in the file (not checked yet).
        Files that can't be read or parsed are skipped.
    """
    saved_ports = []
    for saved_config_file in sorted(metadata_dir.glob("*.yaml")):
        try:
            saved_config = yaml.safe_load(saved_config_file.read_text())
        except (OSError, yaml.YAMLError):
            continue
        if _has_web_interface_section(saved_config):
            saved_ports.append(saved_config["web_interface"].get("port"))
    return saved_ports


def _has_web_interface_section(saved_config: Any) -> bool:
    """
    Parameters:
        saved_config: what yaml loaded from a saved slips.yaml copy. Can be
            anything when the file is not a real slips config.

    Returns:
        True if it has a web_interface section with settings in it.
    """
    return isinstance(saved_config, dict) and isinstance(
        saved_config.get("web_interface"), dict
    )


def stop_viewer_redis(redis_server: subprocess.Popen) -> None:
    """
    Stops the redis server that this viewer started, and no other. Asks it
    to stop first, and kills it if it is still running 5 seconds later.

    Parameters:
        redis_server: the redis-server process started by this viewer.
    """
    if redis_server.poll() is None:
        redis_server.terminate()
        try:
            redis_server.wait(timeout=SECONDS_TO_WAIT_FOR_REDIS_TO_STOP)
        except subprocess.TimeoutExpired:
            redis_server.kill()
            redis_server.wait()


def start_redis_with_saved_snapshot(
    output_dir: Path, viewer_temp_dir: Path, viewer_log: IO[str]
) -> tuple[subprocess.Popen, redis.Redis, int]:
    """
    Starts a redis server only for this viewer and loads a copy of the
    run's dump.rdb into it.

    The saved dump.rdb and the other redis servers of this machine are
    never touched: the server listens on 127.0.0.1 on a free port, asks for
    the slips redis password and never saves to disk. If anything fails,
    the server is stopped again before the error is raised.

    Parameters:
        output_dir: output folder of the saved run.
        viewer_temp_dir: temporary folder of this viewer, the copy of
            dump.rdb goes there.
        viewer_log: open viewer.log, redis writes its output to it.

    Returns:
        (the redis-server process, a client connected to it, its port).
    """
    from slips_files.core.database.redis_db.redis_auth import (
        ensure_redis_password,
    )

    redis_binary = shutil.which("redis-server")
    if not redis_binary:
        raise ValueError(
            "redis-server is required to open saved Slips results"
        )
    redis_password = ensure_redis_password()
    shutil.copyfile(
        output_dir / "databases" / "dump.rdb", viewer_temp_dir / "dump.rdb"
    )
    redis_port = _get_free_local_port()
    redis_server = _launch_redis_server(
        redis_binary, redis_port, viewer_temp_dir, viewer_log
    )
    redis_client = redis.Redis(
        host=LOOPBACK_ADDRESS,
        port=redis_port,
        password=redis_password,
        decode_responses=True,
        socket_connect_timeout=1,
        socket_timeout=1,
    )
    try:
        _wait_for_redis_to_load_snapshot(
            redis_server, redis_client, output_dir
        )
        return redis_server, redis_client, redis_port
    except BaseException:
        redis_client.close()
        stop_viewer_redis(redis_server)
        raise


def _get_free_local_port() -> int:
    """
    Returns:
        A tcp port of 127.0.0.1 that was free a moment ago, picked by the
        OS. Another process can still take it before redis does,
        _check_redis_has_our_snapshot() catches that.
    """
    with socket.socket() as port_finder:
        port_finder.bind((LOOPBACK_ADDRESS, 0))
        return port_finder.getsockname()[1]


def _launch_redis_server(
    redis_binary: str,
    redis_port: int,
    viewer_temp_dir: Path,
    viewer_log: IO[str],
) -> subprocess.Popen:
    """
    Starts redis-server in the foreground of its own session, so a Ctrl-C
    in the terminal doesn't reach it before the viewer is done with it.

    Parameters:
        redis_binary: path of the redis-server program.
        redis_port: the port redis should listen on.
        viewer_temp_dir: folder that has the dump.rdb copy to load.
        viewer_log: open viewer.log, redis writes its output to it.

    Returns:
        The started redis-server process. It may still be loading.
    """
    from slips_files.core.database.redis_db.redis_auth import (
        get_redis_auth_conf_path,
    )

    return subprocess.Popen(
        [
            redis_binary,
            # this file has the requirepass line with the slips password
            "--include",
            os.path.relpath(get_redis_auth_conf_path()),
            "--bind",
            LOOPBACK_ADDRESS,
            "--protected-mode",
            "yes",
            "--port",
            str(redis_port),
            "--dir",
            str(viewer_temp_dir),
            "--dbfilename",
            "dump.rdb",
            # never write anything back to disk
            "--save",
            "",
            "--appendonly",
            "no",
            "--daemonize",
            "no",
        ],
        stdin=subprocess.DEVNULL,
        stdout=viewer_log,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )


def _wait_for_redis_to_load_snapshot(
    redis_server: subprocess.Popen,
    redis_client: redis.Redis,
    output_dir: Path,
) -> None:
    """
    Waits up to 60 seconds for the viewer's redis to finish loading
    dump.rdb, then gets the loaded copy ready for the web server.

    Raises ValueError if redis exits or takes too long, and whatever
    _check_redis_has_our_snapshot() raises.

    Parameters:
        redis_server: the redis-server process started by this viewer.
        redis_client: client connected to that redis.
        output_dir: output folder of the saved run.
    """
    deadline = time.monotonic() + SECONDS_TO_WAIT_FOR_REDIS_TO_LOAD
    while time.monotonic() < deadline:
        if redis_server.poll() is not None:
            raise ValueError(
                "Cannot load dump.rdb; see web_interface/viewer.log"
            )
        try:
            if redis_client.ping():
                _check_redis_has_our_snapshot(redis_server, redis_client)
                _update_run_info_of_snapshot(redis_client, output_dir)
                return
        except redis.AuthenticationError:
            # a wrong password never fixes itself, don't retry
            raise
        except (redis.ConnectionError, redis.BusyLoadingError):
            # not listening yet, or still loading dump.rdb
            time.sleep(0.1)
    raise ValueError(
        "Loading dump.rdb timed out; see web_interface/viewer.log"
    )


def _check_redis_has_our_snapshot(
    redis_server: subprocess.Popen, redis_client: redis.Redis
) -> None:
    """
    Raises ValueError if the redis that answered is not the one we started
    (another process took the port first), or if the loaded dump.rdb was
    not saved by slips.

    Parameters:
        redis_server: the redis-server process started by this viewer.
        redis_client: client connected to the viewer's redis port.
    """
    if redis_client.info("server").get("process_id") != redis_server.pid:
        raise ValueError(
            "Redis port was claimed by another process; try --view again"
        )
    if not redis_client.hget("analysis", "output_dir"):
        raise ValueError("dump.rdb has no Slips run identity")


def _update_run_info_of_snapshot(
    redis_client: redis.Redis, output_dir: Path
) -> None:
    """
    Fixes what is no longer true in the loaded copy: the output folder,
    which may have been moved or renamed since the run, and the PIDs of
    the slips processes of that run, which are not running anymore.
    Only the viewer's copy changes, never the saved dump.rdb.

    Parameters:
        redis_client: client connected to the viewer's redis.
        output_dir: output folder of the saved run, where it is now.
    """
    redis_client.hset("analysis", "output_dir", str(output_dir))
    redis_client.delete("PIDs")


def create_viewer_web_server(
    run_data_reader: "RunDataReader", web_port: int, must_use_this_port: bool
) -> "SlipsHTTPServer":
    """
    Creates the web server of the viewer on 127.0.0.1.

    If the port is busy and must_use_this_port is False, it tries the
    next 99 ports too. Raises ValueError when no port could be used.

    Parameters:
        run_data_reader: reads the saved run for the web pages.
        web_port: the port to listen on.
        must_use_this_port: True to fail instead of trying other ports.

    Returns:
        The web server, listening but not answering requests yet.
    """
    from modules.web_interface.server import RequestHandler, SlipsHTTPServer

    if must_use_this_port:
        ports_to_try = 1
    else:
        ports_to_try = WEB_PORTS_TO_TRY
    for port in range(web_port, min(65536, web_port + ports_to_try)):
        try:
            return SlipsHTTPServer(
                (LOOPBACK_ADDRESS, port), RequestHandler, run_data_reader
            )
        except OSError as error:
            if error.errno != errno.EADDRINUSE:
                raise
    raise ValueError(
        f"Web port {web_port} is busy. Use --web-port <unused-port>."
    )


def _raise_keyboard_interrupt(signum: int, frame: FrameType | None) -> None:
    """
    Signal handler of the viewer. Makes SIGTERM (./slips.py --stop) stop
    the viewer the same way Ctrl-C does, so the cleanup always runs.

    Parameters:
        signum: the signal that was received.
        frame: the code that was running when it arrived, not used.
    """
    raise KeyboardInterrupt


def _build_startup_message(output_dir: Path, web_port: int) -> str:
    """
    Parameters:
        output_dir: output folder of the saved run.
        web_port: the port that the web server listens on.

    Returns:
        The text shown when the page is up: the folder, the url of the
        page and the PID of the viewer.
    """
    return (
        f"Saved results: {output_dir}\n"
        f"Webpage: http://{LOOPBACK_ADDRESS}:{web_port}/\n"
        f"Viewer PID: {os.getpid()}"
    )


def _report_startup_to_terminal(
    ready_fd: int, exit_status: int, message: str
) -> None:
    """
    Tells start_viewer_in_background(), which waits in the terminal, how the
    start of the background viewer went. Writes one json line to the pipe.

    Parameters:
        ready_fd: write end of the pipe that start_viewer_in_background()
        reads.
        exit_status: 0 if the web page is up, 1 if the viewer failed.
        message: the text to print in the terminal.
    """
    startup_report = {"status": exit_status, "message": message}
    os.write(ready_fd, json.dumps(startup_report).encode() + b"\n")


def _report_startup_failure(error: Exception, ready_fd: int | None) -> None:
    """
    Prints why the viewer could not start, and tells the terminal that
    started a background viewer about it too.

    Parameters:
        error: what went wrong.
        ready_fd: write end of the pipe of start_viewer_in_background(), or
        None
            for a viewer that runs in the foreground.
    """
    error_message = f"Cannot open saved results: {error}"
    if ready_fd is not None:
        # the terminal may have stopped waiting already
        with contextlib.suppress(BrokenPipeError):
            _report_startup_to_terminal(ready_fd, 1, error_message)
    print(error_message, file=sys.stderr, flush=True)


def _get_default_hosts_db(conf: "ConfigParser") -> str:
    """
    Parameters:
        conf: the current slips config.

    Returns:
        Path of the host profiles db in the permanent_dir of the config.
        This is where slips keeps it when running non stop.
    """
    from slips_files.core.database.sqlite_db.host_profiles import (
        HOST_PROFILES_DB_SUBPATH,
    )

    return str(Path(conf.permanent_dir()) / HOST_PROFILES_DB_SUBPATH)


@contextlib.contextmanager
def _open_saved_run_server(
    output_dir: Path,
    conf: "ConfigParser",
    web_port: int,
    must_use_this_port: bool,
) -> Iterator["SlipsHTTPServer"]:
    """
    Starts everything the web page of a saved run needs: the viewer's
    redis with the loaded dump.rdb, the reader of the run and the web
    server. All of it is closed again when the with block ends, also on
    Ctrl-C and on errors.

    Parameters:
        output_dir: output folder of the saved run.
        conf: the current slips config.
        web_port: the port of the web page.
        must_use_this_port: True to fail if web_port is busy.

    Yields:
        The web server, listening but not answering requests yet.
    """
    from modules.web_interface.server import RunDataReader

    web_dir = output_dir / "web_interface"
    with tempfile.TemporaryDirectory(
        prefix="view-", dir=web_dir
    ) as viewer_temp_dir:
        with (web_dir / VIEWER_LOG_NAME).open("a") as viewer_log:
            redis_server, redis_client, redis_port = (
                start_redis_with_saved_snapshot(
                    output_dir, Path(viewer_temp_dir), viewer_log
                )
            )
            try:
                hosts_db = find_host_profiles_db_of_saved_run(
                    output_dir, _get_default_hosts_db(conf)
                )
                run_data_reader = RunDataReader(
                    redis_port,
                    str(output_dir),
                    hosts_db,
                    cache_redis_port=redis_port,
                    saved_view=True,
                )
                run_data_reader.validate_run_identity()
                with create_viewer_web_server(
                    run_data_reader, web_port, must_use_this_port
                ) as server:
                    yield server
            finally:
                # a second Ctrl-C must not interrupt the cleanup
                signal.signal(signal.SIGINT, signal.SIG_IGN)
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
                redis_client.close()
                stop_viewer_redis(redis_server)


def _serve_requests_until_interrupted(
    server: "SlipsHTTPServer",
    viewer_log_path: Path,
    log_rotation_policy: dict[str, int | bool],
) -> None:
    """
    Answers web requests until Ctrl-C or SIGTERM raises KeyboardInterrupt.
    What the server prints meanwhile goes to viewer.log, not the terminal.

    Parameters:
        server: the listening web server.
        viewer_log_path: path of viewer.log.
        log_rotation_policy: the detection_history settings, they say when
            the log is rotated.
    """
    from slips_files.common.log_rotation import RotatingTextLog

    rotating_viewer_log = RotatingTextLog(viewer_log_path, log_rotation_policy)
    with contextlib.redirect_stdout(
        rotating_viewer_log
    ), contextlib.redirect_stderr(rotating_viewer_log):
        server.serve_forever(poll_interval=0.5)


def run_viewer(
    options: argparse.Namespace, ready_fd: int | None = None
) -> int:
    """
    Shows the web page of a saved run until Ctrl-C or SIGTERM
    (./slips.py --stop <PID>). The viewer's redis is always stopped on
    the way out.

    Parameters:
        options: the viewer's arguments. options.view is the output folder
            checked by check_saved_run_folder(), options.web_port is the
            --web-port or None.
        ready_fd: write end of the pipe of start_viewer_in_background(), which
        is
            told when the page is up or the start failed. None for a
            viewer that runs in the foreground.

    Returns:
        0 when the user stopped the viewer, 1 when it could not start.
    """
    from slips_files.common.log_rotation import rotate_log
    from slips_files.common.parsers.config_parser import ConfigParser

    output_dir = options.view
    conf = ConfigParser()
    web_port, must_use_this_port = pick_viewer_web_port(
        output_dir, options.web_port, conf.web_interface_port
    )
    viewer_log_path = output_dir / "web_interface" / VIEWER_LOG_NAME
    viewer_log_path.parent.mkdir(parents=True, exist_ok=True)
    log_rotation_policy = conf.detection_history_policy()
    rotate_log(viewer_log_path, log_rotation_policy)
    old_signal_handlers = {}
    try:
        for signum in (signal.SIGINT, signal.SIGTERM):
            old_signal_handlers[signum] = signal.signal(
                signum, _raise_keyboard_interrupt
            )
        with _open_saved_run_server(
            output_dir, conf, web_port, must_use_this_port
        ) as server:
            startup_message = _build_startup_message(
                output_dir, server.server_port
            )
            if ready_fd is not None:
                _report_startup_to_terminal(ready_fd, 0, startup_message)
                os.close(ready_fd)
                ready_fd = None
            print(startup_message, flush=True)
            print(NOTHING_IS_ANALYZED_NOTE, flush=True)
            _serve_requests_until_interrupted(
                server, viewer_log_path, log_rotation_policy
            )
    except KeyboardInterrupt:
        return 0
    except (OSError, ValueError, redis.RedisError, sqlite3.Error) as error:
        _report_startup_failure(error, ready_fd)
        return 1
    finally:
        if ready_fd is not None:
            os.close(ready_fd)
        for signum, old_handler in old_signal_handlers.items():
            signal.signal(signum, old_handler)
    return 0


def start_viewer_in_background(options: argparse.Namespace) -> int:
    """
    Starts the viewer as a background process (--view <folder> -D), and
    waits in the terminal until it says how its start went. This way the
    user sees the url of the page, or the error, before the prompt is back.

    Parameters:
        options: the viewer's arguments, see run_viewer().

    Returns:
        0 if the background viewer is up. 1 if it failed to start, or said
        nothing for 90 seconds and was stopped.
    """
    viewer_log_path = options.view / "web_interface" / VIEWER_LOG_NAME
    viewer_log_path.parent.mkdir(parents=True, exist_ok=True)
    read_fd, write_fd = os.pipe()
    # so the child doesn't print again what is still waiting to be printed
    sys.stdout.flush()
    sys.stderr.flush()
    viewer_pid = os.fork()
    if viewer_pid == 0:
        os.close(read_fd)
        _run_viewer_in_forked_child(options, write_fd, viewer_log_path)
    os.close(write_fd)
    try:
        startup_report = _read_startup_report(read_fd)
        if startup_report is not None:
            print(startup_report["message"], flush=True)
            return int(startup_report["status"])
        print(
            f"Viewer did not finish starting. See {viewer_log_path}",
            file=sys.stderr,
        )
        _stop_background_viewer(viewer_pid)
        return 1
    except KeyboardInterrupt:
        _stop_background_viewer(viewer_pid)
        return 1
    finally:
        os.close(read_fd)


def _run_viewer_in_forked_child(
    options: argparse.Namespace, ready_fd: int, viewer_log_path: Path
) -> NoReturn:
    """
    Runs the viewer in the child process that start_viewer_in_background()
    forked. Detaches it from the terminal first: its own session, no input, and
    everything it prints goes to viewer.log. Never returns, the process exits
    with the status of run_viewer().

    Parameters:
        options: the viewer's arguments, see run_viewer().
        ready_fd: write end of the pipe that start_viewer_in_background()
        reads.
        viewer_log_path: path of viewer.log.
    """
    os.setsid()
    with open(os.devnull, "r") as devnull:
        with viewer_log_path.open("a") as viewer_log:
            os.dup2(devnull.fileno(), 0)
            os.dup2(viewer_log.fileno(), 1)
            os.dup2(viewer_log.fileno(), 2)
    try:
        exit_status = run_viewer(options, ready_fd)
    except BaseException:
        traceback.print_exc()
        exit_status = 1
    sys.stdout.flush()
    sys.stderr.flush()
    # skip the exit handlers that the child inherited from the terminal's
    # slips process
    os._exit(exit_status)


def _read_startup_report(read_fd: int) -> dict[str, Any] | None:
    """
    Waits up to 90 seconds for the json line that the background viewer
    writes when its web page is up or its start failed.

    Parameters:
        read_fd: read end of the pipe that the background viewer writes to.

    Returns:
        {"status": 0 or 1, "message": text}, or None if the viewer closed
        the pipe without a report or the time ran out.
    """
    received_bytes = b""
    deadline = time.monotonic() + SECONDS_TO_WAIT_FOR_BACKGROUND_VIEWER
    while time.monotonic() < deadline:
        readable_fds, _, _ = select.select([read_fd], [], [], 1)
        if not readable_fds:
            continue
        chunk = os.read(read_fd, 4096)
        if not chunk:
            # the viewer closed the pipe without reporting
            return None
        received_bytes += chunk
        if b"\n" in received_bytes:
            return json.loads(received_bytes.split(b"\n", 1)[0])
    return None


def _stop_background_viewer(viewer_pid: int) -> None:
    """
    Asks the background viewer to stop and waits until it is gone, so it
    is not left running with nobody knowing about it.

    Parameters:
        viewer_pid: PID of the forked viewer process.
    """
    os.kill(viewer_pid, signal.SIGTERM)
    os.waitpid(viewer_pid, 0)


def _is_view_command(arguments: list[str]) -> bool:
    """
    Parameters:
        arguments: the command line arguments, without the program name.

    Returns:
        True if --view is one of them.
    """
    return any(
        argument in ARGS.view or argument.startswith(PREFIXES.view)
        for argument in arguments
    )


def handle_view_command(arguments: list[str]) -> int | None:
    """
    Runs the viewer if --view is in the command line. slips.py calls this
    before it loads the rest of slips, because a normal start would set up
    a new capture in the output folder.

    The options that can't be used with --view (-f, -i, ...) end slips
    with a usage error.

    Parameters:
        arguments: the command line arguments, without the program name.

    Returns:
        The exit code of the viewer, or None if --view was not given and
        slips should start as usual.
    """
    if not _is_view_command(arguments):
        return None
    options = create_view_parser().parse_args(arguments)
    try:
        options.view = check_saved_run_folder(options.view)
        if options.daemon:
            return start_viewer_in_background(options)
        return run_viewer(options)
    except (OSError, ValueError, sqlite3.Error) as error:
        print(f"Cannot open saved results: {error}", file=sys.stderr)
        return 1
