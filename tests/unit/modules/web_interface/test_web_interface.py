import inspect
import socket
from pathlib import Path
from unittest.mock import Mock, mock_open, patch

import pytest

from tests.module_factory import ModuleFactory
from modules.web_interface.history import HistoryCollector, connect_history


@pytest.mark.parametrize(
    "asset_name, expected_text",
    [
        ("index.html", 'id="drawer-resize"'),
        ("index.html", 'id="drawer-back"'),
        ("index.html", 'id="evidence-view"'),
        ("index.html", 'value="grouped" selected'),
        ("index.html", 'id="host-evidence-table"'),
        ("app.js", "function configureTable(name, layout, headers, loader)"),
        ("app.js", "function bindView(name, loader)"),
        ("app.js", "function renderDnsDetails(dns)"),
        ("app.js", "function protocolFlowCard(record)"),
        ("app.js", "Query type"),
        ("app.js", "View complete ${label} record (JSON)"),
        ("app.js", "async function inspectHost(ip)"),
        ("app.js", "function backDrawer()"),
        ("app.js", "async function loadHostEvidence()"),
        ("app.js", "scrollTop: body.scrollTop"),
        ("style.css", ".flow-path"),
        ("style.css", ".protocol-card"),
        ("style.css", ".host-alert-chip"),
        ("style.css", "cursor: ew-resize"),
    ],
)
def test_investigation_panel_assets(
    asset_name: str,
    expected_text: str,
) -> None:
    """Verify investigation assets retain resize, labels, and host navigation."""
    module_factory = ModuleFactory()
    module = module_factory.create_web_interface_obj()
    asset_dir = Path(inspect.getfile(type(module))).parent

    assert expected_text in (asset_dir / asset_name).read_text()


def test_pre_main_starts_server_for_current_run() -> None:
    module_factory = ModuleFactory()
    module = module_factory.create_web_interface_obj()
    module.parent_output_dir = "output/current_run"
    module.redis_port = 32768
    module.conf.web_interface_bind = "localhost"
    module.conf.permanent_dir.return_value = "custom_perm"
    # for a pcap the db manager gives a path inside the output dir
    module.db.get_host_profiles_db_path.return_value = Path(
        "output/current_run/host_profiles/hosts.sqlite"
    )
    module.args.interface = None
    module.args.access_point = None
    module.args.config = "custom_config/slips.yaml"
    process = Mock(pid=1234)

    with (
        patch.object(module, "_replace_stale_server", return_value=True),
        patch.object(
            module,
            "get_module_specific_output_path",
            return_value="output/current_run/web_interface/server.log",
        ),
        patch(
            "modules.web_interface.web_interface.HistoryCollector"
        ) as collector,
        patch(
            "modules.web_interface.web_interface.utils.start_thread"
        ) as start_thread,
        patch(
            "modules.web_interface.web_interface.utils.drop_root_privs_permanently"
        ),
        patch("builtins.open", mock_open()),
        patch(
            "modules.web_interface.web_interface.try_connect_with_and_without_password",
        ),
        patch(
            "modules.web_interface.web_interface.subprocess.Popen",
            return_value=process,
        ) as popen,
    ):
        result = module.pre_main()

    assert result is False
    command = popen.call_args.args[0]
    assert command[command.index("--bind-address") + 1] == "127.0.0.1"
    assert command[command.index("--host-profiles-path") + 1] == (
        "output/current_run/host_profiles/hosts.sqlite"
    )
    # the server has to read the slips.yaml given to this run with -c
    assert command[command.index("--config") + 1] == "custom_config/slips.yaml"
    assert command[-3:] == [
        "32768",
        "--output-dir",
        "output/current_run",
    ]
    assert "modules.web_interface.server" in command
    collector.return_value.snapshot_hosts.assert_called_once_with()
    collector.return_value.record_backend_heartbeat.assert_called_once_with()
    collector.return_value.backfill_detections.assert_not_called()
    assert start_thread.call_count == 2
    module.db.store_pid.assert_any_call("Web Interface", 1234)


def test_detection_backfill_runs_outside_live_collector() -> None:
    """Run durable recovery in its own stoppable worker loop."""
    module = ModuleFactory().create_web_interface_obj()
    module.history_collector = Mock()
    module.history_stop = Mock()
    module.history_stop.is_set.side_effect = [False, True]

    module._backfill_history()

    module.history_collector.backfill_detections.assert_called_once_with()
    module.history_stop.wait.assert_called_once_with(60)


def test_pre_main_rejects_used_port() -> None:
    module_factory = ModuleFactory()
    module = module_factory.create_web_interface_obj()
    module.conf.web_interface_bind = "localhost"
    module.args.interface = None
    module.args.access_point = None

    with (
        patch.object(type(module), "_port_is_available", return_value=False),
        patch.object(type(module), "_listener_pid", return_value=None),
        patch(
            "modules.web_interface.web_interface.utils.drop_root_privs_permanently"
        ),
    ):
        result = module.pre_main()

    assert result is True
    module.print.assert_called_once()


@pytest.mark.parametrize(
    "mode, interface, expected",
    [
        ("localhost", None, "127.0.0.1"),
        ("interface", "eno1", "192.0.2.25"),
        ("interface", None, None),
    ],
)
def test_bind_address_uses_only_the_monitored_interface(
    mode: str, interface: str | None, expected: str | None
) -> None:
    """Resolve localhost or the exact monitored IPv4 address.

    Parameters:
        mode: Configured web bind mode.
        interface: Interface supplied to Slips.
        expected: Exact address expected by the HTTP server.
    """
    module = ModuleFactory().create_web_interface_obj()
    module.args.interface = interface
    module.args.access_point = None
    address = Mock(family=socket.AF_INET, address="192.0.2.25")

    with patch(
        "modules.web_interface.web_interface.psutil.net_if_addrs",
        return_value={"eno1": [address]},
    ):
        result = module._bind_address(mode)

    assert result == expected


def test_main_reports_stopped_server() -> None:
    module_factory = ModuleFactory()
    module = module_factory.create_web_interface_obj()
    module.server_process = Mock(returncode=7)
    module.server_process.poll.return_value = 7

    with patch("modules.web_interface.web_interface.time.sleep"):
        result = module.main()

    assert result is True
    assert "exit code 7" in module.print.call_args.args[0]


def test_server_restarts_on_the_new_ip_after_the_interface_ip_changes() -> (
    None
):
    """
    When the web interface listens on the IP of the monitored interface and
    that IP changes, the server is stopped and started again on the new IP,
    so the page stays reachable.
    """
    module = ModuleFactory().create_web_interface_obj()
    module.bind_mode = "interface"
    module.bound_address = "192.168.1.20"
    module.conf.web_interface_port = 55000
    module.server_process = Mock(pid=1234)
    module.server_process.poll.return_value = None

    with (
        patch("modules.web_interface.web_interface.time.sleep"),
        patch.object(module, "_bind_address", return_value="10.0.0.25"),
        patch.object(module, "_stop_own_web_server", return_value=True) as stop,
        patch.object(module, "_start_web_server") as start,
    ):
        result = module.main()

    assert result is False
    stop.assert_called_once_with()
    start.assert_called_once_with("10.0.0.25", 55000)
    assert "10.0.0.25" in module.print.call_args.args[0]


@pytest.mark.parametrize("is_system_list_denied", [False, True])
def test_listener_pid_is_found_in_its_process_when_the_system_list_cannot_tell(
    is_system_list_denied: bool,
) -> None:
    """
    The PID of the process that listens on the web port is still found, by
    looking at the connections of each process, when the connections list
    of the system doesn't give it. This happens on macOS.

    Parameters:
        is_system_list_denied: True when this user is not allowed to list
            the connections of the system. False when the list has the
            listener, but without the PID of its process.
    """
    module_factory = ModuleFactory()
    module = module_factory.create_web_interface_obj()
    if is_system_list_denied:
        system_connections = {"side_effect": PermissionError}
    else:
        listener_without_pid = Mock(
            status="LISTEN", laddr=Mock(port=55000), pid=None
        )
        system_connections = {"return_value": [listener_without_pid]}
    process_connection = Mock(
        status="LISTEN",
        laddr=Mock(port=55000),
    )
    process = Mock(pid=1234)
    process.net_connections.return_value = [process_connection]

    with (
        patch(
            "modules.web_interface.web_interface.psutil.net_connections",
            **system_connections,
        ),
        patch(
            "modules.web_interface.web_interface.psutil.process_iter",
            return_value=[process],
        ),
    ):
        result = module._listener_pid(55000)

    assert result == 1234


@pytest.mark.parametrize(
    "owned_server, expected",
    [
        (True, True),
        (False, False),
    ],
)
def test_stop_verified_server_only_stops_owned_listener(
    owned_server: bool, expected: bool
) -> None:
    """
    Test shutdown never terminates an unrelated listener.

    Parameters:
        owned_server: Whether listener verification accepts the process.
        expected: Expected stop result.
    """
    module = ModuleFactory().create_web_interface_obj()
    process = Mock()

    with (
        patch.object(
            type(module),
            "_listener_pid",
            side_effect=[1234, None] if owned_server else [1234],
        ),
        patch.object(
            type(module), "_is_owned_web_server", return_value=owned_server
        ),
        patch(
            "modules.web_interface.web_interface.psutil.Process",
            return_value=process,
        ),
    ):
        result = module.stop_verified_server(55000)

    assert result is expected
    if owned_server:
        process.terminate.assert_called_once_with()
        process.wait.assert_called_once_with(timeout=3)
    else:
        process.terminate.assert_not_called()


def test_shutdown_marks_retained_page_backend_disconnected() -> None:
    """Mark backend loss after the final history collection completes."""
    module_factory = ModuleFactory()
    module = module_factory.create_web_interface_obj()
    module.history_collector = Mock()
    module.history_thread = None
    module.backfill_thread = None
    module.server_log = None

    module.shutdown_gracefully()

    module.history_collector.collect_once.assert_called_once_with()
    module.history_collector.mark_backend_disconnected.assert_called_once_with()


def test_hosts_seen_after_the_last_snapshot_are_saved_at_shutdown(
    tmp_path: Path,
) -> None:
    """
    Hosts are saved once a minute. A capture that ends before the next save
    (a short pcap) still gets its hosts saved when Slips shuts down, or the
    hosts tab of the finished run would be empty.
    """
    module = ModuleFactory().create_web_interface_obj()
    client = Mock()
    client.zrange.return_value = ["profile_192.0.2.10"]
    identities = Mock()
    identities.execute.return_value = [{"host_name": "pcap-host"}, "{}", []]
    scores = Mock()
    scores.execute.return_value = [0]
    client.pipeline.side_effect = [identities, scores]
    client.hget.return_value = "0.32"
    collector = HistoryCollector(
        str(tmp_path), tmp_path / "history.sqlite", client, 999999,
        host_profiles_path=tmp_path / "hosts.sqlite",
    )
    seconds_since_last_snapshot = 1
    collector._last_host_snapshot = 100 - seconds_since_last_snapshot
    collector.collect_once = Mock()
    collector.mark_backend_disconnected = Mock()
    module.history_collector = collector

    with patch("modules.web_interface.history.time.time", return_value=100):
        module.shutdown_gracefully()

    with connect_history(collector.history_path, read_only=True) as connection:
        row = connection.execute(
            "SELECT ip, data FROM host_snapshots"
        ).fetchone()
    assert row["ip"] == "192.0.2.10"
    assert '"hostname": "pcap-host"' in row["data"]
