# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only

import errno
import ipaddress
import json
import os
import signal
import socket
import sqlite3
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

import pytest

from modules.p2p_trust.catchup_exchanger import CatchupExchanger
from modules.p2p_trust.p2p_trust import Trust, netifaces
from modules.p2p_trust.utils.utils import (
    get_ip_info_from_slips,
    is_unicast_ip,
)
from slips_files.common.abstracts.imodule import IModule
from slips_files.core.structures.evidence import EvidenceType, ThreatLevel
from tests.module_factory import ModuleFactory
from tests.unit.modules.p2p_trust.catchup_test_helpers import (
    NETWORK_ID,
    build_incident,
    create_incidents_keeper,
)


def create_trust():
    """Returns a Trust object with mocked dependencies."""
    trust = Trust.__new__(Trust)
    trust.start_pigeon = True
    trust.args = SimpleNamespace(is_slips_started_by_an_update=False)
    trust.conf = Mock()
    trust.conf.use_local_p2p.return_value = False
    trust.db = Mock()
    trust.termination_event = Mock()
    trust.print = Mock()
    trust.parent_output_dir = "output"
    trust.pigeon_binary_dir = "p2p4slips"
    trust.pigeon_binary = "p2p4slips/p2p4slips"
    trust._store_peer_trust_samples = Mock()
    trust.slips_version = "1.2.3"
    trust._does_pigeon_support_flag = Mock(return_value=True)
    return trust


def test_pigeon_connections_are_recorded_in_both_directions() -> None:
    """
    Each open socket of pigeon is stored as slips' own traffic, once per scan
    interval.
    """
    _module_factory = ModuleFactory()
    trust = create_trust()
    trust.db.main_pid = 123
    trust.pigeon = Mock(pid=456)
    trust.pigeon.poll.return_value = None
    connection = SimpleNamespace(
        type=socket.SOCK_STREAM,
        laddr=("192.0.2.10", 6668),
        raddr=("198.51.100.20", 51234),
    )
    with (
        patch("modules.p2p_trust.p2p_trust.psutil.Process") as process,
        patch("modules.p2p_trust.p2p_trust.time.monotonic", return_value=20),
    ):
        process.return_value.net_connections.return_value = [connection]
        trust._record_pigeon_connections()
        trust._record_pigeon_connections()

    process.return_value.net_connections.assert_called_once_with(kind="inet")
    assert trust.db.record_slips_own_connection.call_args_list == [
        call(123, "tcp", "192.0.2.10", 6668, "198.51.100.20", 51234),
        call(123, "tcp", "198.51.100.20", 51234, "192.0.2.10", 6668),
    ]


@pytest.mark.parametrize(
    "own_field,expected", [("profile", True), ("attacker", False)]
)
def test_should_share_skips_evidence_where_we_are_the_attacker(
    own_field: str, expected: bool
) -> None:
    """
    We never report our own IP, but we report a remote attacker of our profile.
    """
    _module_factory = ModuleFactory()
    trust = create_trust()
    evidence = Mock()
    evidence.profile.ip = (
        "192.168.1.170" if own_field == "profile" else "8.8.8.8"
    )
    evidence.attacker.value = (
        "192.168.1.170" if own_field == "attacker" else "8.8.8.8"
    )
    evidence.attacker.ioc_type = "IP"
    evidence.evidence_type = EvidenceType.ARP_SCAN
    trust.extract_confidence = Mock(return_value=0.8)
    trust.extract_threat_level = Mock(return_value=ThreatLevel.LOW)
    with patch(
        "modules.p2p_trust.p2p_trust.utils.get_own_ips",
        return_value=["192.168.1.170"],
    ) as own_ips:
        assert trust.should_share(evidence) is expected

    own_ips.assert_called_once_with(ret="List", include_public=False)


def test_same_evidence_is_reported_to_peers_once_per_5_minutes() -> None:
    """
    Our evidence is shared even if peers already rated the IP, but not twice in
    a row.
    """
    _module_factory = ModuleFactory()
    trust = create_trust()
    trust.pygo_channel = "p2p_pygo"
    trust.trust_db = Mock()
    trust.trust_db.get_cached_network_opinion.return_value = (
        0.8,
        0.9,
        0.7,
        123,
    )
    evidence = Mock()
    evidence.attacker.value = "192.0.2.44"
    evidence.threat_level.value = 0.8
    evidence.confidence = 0.9
    with (
        patch(
            "modules.p2p_trust.p2p_trust.dict_to_evidence",
            return_value=evidence,
        ),
        patch.object(trust, "should_share", return_value=True),
        patch(
            "modules.p2p_trust.p2p_trust.p2p_utils.send_evaluation_to_go"
        ) as send_report,
        patch(
            "modules.p2p_trust.p2p_trust.time.monotonic",
            side_effect=[100, 101, 401],
        ),
    ):
        for _ in range(3):
            trust.new_evidence_callback({"data": "{}"})

    assert send_report.call_count == 2
    send_report.assert_called_with(
        "192.0.2.44", 0.8, 0.9, "*", "p2p_pygo", trust.db
    )
    trust.trust_db.get_cached_network_opinion.assert_not_called()


@pytest.mark.parametrize(
    "ip,evidence_type,expected",
    [
        ("192.0.2.44", "ARP_SCAN", True),
        ("192.168.1.170", "ARP_SCAN", False),
        ("192.0.2.44", "P2P_REPORT", False),
        ("224.0.0.251", "ARP_SCAN", False),
    ],
)
def test_alert_sends_blame_only_for_remote_hosts_we_detected_ourselves(
    ip: str, evidence_type: str, expected: bool
) -> None:
    """
    No blame for our own IP, for multicast, or for alerts caused by a peer
    report.
    """
    _module_factory = ModuleFactory()
    trust = create_trust()
    trust.pygo_channel = "p2p_pygo"
    payload = {
        "profile": {"ip": ip},
        "last_evidence": {"evidence_type": evidence_type},
        "confidence": 0.7,
    }
    with (
        patch(
            "modules.p2p_trust.p2p_trust.utils.get_own_ips",
            return_value=["192.168.1.170"],
        ),
        patch(
            "modules.p2p_trust.p2p_trust.p2p_utils.send_blame_to_go"
        ) as send_blame,
        patch(
            "modules.p2p_trust.p2p_trust.p2p_utils.get_ip_info_from_slips",
            return_value=(0.8, 0.6),
        ),
    ):
        trust.new_alert_callback({"data": json.dumps(payload)})

    assert send_blame.called is expected
    if expected:
        send_blame.assert_called_once_with(ip, 0.8, 0.6, "p2p_pygo", trust.db)


@pytest.mark.parametrize("local_reputation", [(0.2, 0.7), (None, None)])
def test_get_ip_info_uses_only_our_own_opinion(
    local_reputation: tuple[float | None, float | None],
) -> None:
    """
    What a peer told us (stored in redis) is never sent back as slips' opinion.
    """
    _module_factory = ModuleFactory()
    db = Mock()
    db.trust_db.get_reporter_reputation.return_value = local_reputation
    db.get_ip_info.return_value = "critical"

    assert get_ip_info_from_slips("192.0.2.44", db) == local_reputation
    db.get_ip_info.assert_not_called()


@pytest.mark.parametrize(
    "address,expected",
    [
        ("192.168.1.196", True),
        ("fe80::1", True),
        ("224.0.0.251", False),
        ("ff02::fb", False),
        ("255.255.255.255", False),
        ("127.0.0.1", False),
        ("not-an-ip", False),
    ],
)
def test_is_unicast_ip_rejects_multicast_broadcast_and_loopback(
    address: str, expected: bool
) -> None:
    """
    mDNS and other IPs that are not 1 host are never discussed with peers.
    """
    _module_factory = ModuleFactory()
    assert is_unicast_ip(address) is expected


@pytest.mark.parametrize(
    "address,should_request",
    [("8.8.8.8", True), ("224.0.0.251", False)],
)
def test_data_request_asks_peers_and_uses_only_their_new_replies(
    address: str, should_request: bool
) -> None:
    """
    Reports older than our question don't count, and multicast IPs are not
    asked about.
    """
    _module_factory = ModuleFactory()
    trust = create_trust()
    trust.trust_db = Mock()
    trust.trust_db.get_cached_network_opinion.return_value = (
        None,
        None,
        None,
        None,
    )
    trust.trust_db.get_latest_report_id.return_value = 42
    trust.reputation_model = Mock()
    trust.reputation_model.get_opinion_on_ip.return_value = (None, None)
    trust.process_network_response = Mock()
    trust.pygo_channel = "p2p_pygo"

    with (
        patch("modules.p2p_trust.p2p_trust.time.sleep"),
        patch(
            "modules.p2p_trust.p2p_trust.p2p_utils.send_request_to_go"
        ) as send_request,
    ):
        trust.handle_data_request(json.dumps({"ip": address, "cache_age": 1}))

    if should_request:
        send_request.assert_called_once_with(address, "p2p_pygo", trust.db)
        trust.reputation_model.get_opinion_on_ip.assert_called_once_with(
            address, 42
        )
        result_info = trust.process_network_response.call_args.args[3]
        assert result_info["report_after_id"] == 42
    else:
        send_request.assert_not_called()
        trust.reputation_model.get_opinion_on_ip.assert_not_called()


@pytest.mark.parametrize(
    "ip_state, expected_flow, peer_ips, expected_peers",
    [
        (
            "srcip",
            "Connection from blacklisted IP 8.8.8.8 to 10.0.0.1",
            [(1, "192.0.2.10"), (2, "192.0.2.20")],
            "peer-a (192.0.2.10), peer-b (192.0.2.20)",
        ),
        (
            "dstip",
            "Connection to blacklisted IP 8.8.8.8 from 10.0.0.1",
            [(False, False), (2, "192.0.2.20")],
            "peer-a, peer-b (192.0.2.20)",
        ),
    ],
)
def test_p2p_evidence_names_the_peers_that_replied(
    ip_state: str,
    expected_flow: str,
    peer_ips: list[tuple],
    expected_peers: str,
) -> None:
    """
    The evidence is about the reported IP and lists each peer with its IP when
    we know it.
    """
    _module_factory = ModuleFactory()
    trust = create_trust()
    trust.trust_db = Mock()
    trust.trust_db.get_reporter_peerids_for_ip.return_value = {
        "peer-a",
        "peer-b",
    }
    trust.trust_db.get_ip_of_peer.side_effect = peer_ips

    trust.set_evidence_malicious_ip(
        {
            "ip": "8.8.8.8",
            "profileid": "profile_10.0.0.1",
            "twid": "timewindow1",
            "ip_state": ip_state,
            "uid": "flow-1",
            "stime": "2026/10/04 10:00:00.000000+0000",
            "report_after_id": 12,
        },
        0.8,
        0.9,
    )

    trust.trust_db.get_reporter_peerids_for_ip.assert_called_once_with(
        "8.8.8.8", 12
    )
    trust.db.set_evidence.assert_called_once()
    evidence = trust.db.set_evidence.call_args.args[0]
    assert evidence.attacker.value == "8.8.8.8"
    assert str(evidence.profile) == "profile_8.8.8.8"
    assert evidence.description.startswith(expected_flow)
    assert (
        f"Replied to this lookup, peers: {expected_peers}."
        in evidence.description
    )


def test_should_stop_does_not_wait_for_unread_peer_messages() -> None:
    """
    p2p stops as soon as slips is stopping, even with msgs left in its
    channels.
    """
    trust = create_trust()
    trust.termination_event.is_set.return_value = True
    trust.channel_tracker = {"p2p_gopy": {"msg_received": True}}

    assert trust.should_stop() is True


@pytest.mark.parametrize(
    "is_slips_started_by_an_update,use_local_p2p,expected",
    [
        (False, False, False),
        (False, True, False),
        (True, False, False),
        (True, True, True),
    ],
)
def test_should_rebuild_pigeon_binary(
    is_slips_started_by_an_update, use_local_p2p, expected
):
    """
    p2p4slips is rebuilt only when an update restarted slips and local p2p is
    on.
    """
    trust = create_trust()
    trust.args.is_slips_started_by_an_update = is_slips_started_by_an_update
    trust.conf.use_local_p2p.return_value = use_local_p2p

    assert trust._should_rebuild_pigeon_binary() is expected


def test_rebuild_pigeon_binary_after_slips_update_runs_go_build():
    """After a live update, p2p4slips is rebuilt with go build."""
    trust = create_trust()
    trust.args.is_slips_started_by_an_update = True
    trust.conf.use_local_p2p.return_value = True

    with patch("modules.p2p_trust.p2p_trust.subprocess.run") as mock_run:
        assert trust._rebuild_pigeon_binary_after_slips_update() is True

    mock_run.assert_called_once_with(
        ["go", "build", "-buildvcs=false"],
        cwd="p2p4slips",
        check=True,
        capture_output=True,
        text=True,
    )
    assert trust.print.call_args_list == [
        call(
            "Rebuilding p2p4slips after Slips update. This can take "
            "some time."
        ),
        call("Done rebuilding p2p4slips after Slips update."),
    ]


def test_rebuild_pigeon_binary_after_slips_update_stops_on_build_error():
    """A failed build is printed and reported to the caller as False."""
    trust = create_trust()
    trust.args.is_slips_started_by_an_update = True
    trust.conf.use_local_p2p.return_value = True

    with patch(
        "modules.p2p_trust.p2p_trust.subprocess.run",
        side_effect=OSError("go not found"),
    ):
        assert trust._rebuild_pigeon_binary_after_slips_update() is False

    assert trust.print.call_args_list == [
        call(
            "Rebuilding p2p4slips after Slips update. This can take "
            "some time."
        ),
        call(
            "Warning: Failed to rebuild p2p4slips after Slips update. "
            "Error: go not found"
        ),
    ]


def test_start_pigeon_passes_runtime_arguments_to_go():
    """
    Pigeon is started with our key file, redis, rendezvous, version and host.
    """
    trust = create_trust()
    trust.port = 32769
    trust.host = "172.16.2.4"
    trust.redis_port = 32768
    trust.pygo_channel_raw = "p2p_pygo"
    trust.gopy_channel_raw = "p2p_gopy"
    trust.create_p2p_logfile = False
    trust.p2p_trust_runtime_dir = "permanent/p2p_trust_runtime"
    trust.pigeon_key_file = "pigeon;peer1.keys"
    trust._rebuild_pigeon_binary_after_slips_update = Mock(return_value=True)

    with (
        patch("modules.p2p_trust.p2p_trust.shutil.which", return_value=True),
        patch("modules.p2p_trust.p2p_trust.subprocess.Popen") as mock_popen,
    ):
        mock_popen.return_value.poll.return_value = None
        trust._start_pigeon()

    executable = mock_popen.call_args.args[0]
    key_index = executable.index("-key-file")
    assert executable[key_index + 1] == "pigeonpeer1.keys"
    assert "--redis-db" in executable
    assert f"localhost:{trust.redis_port}" in executable
    rendezvous_index = executable.index("-rendezvous")
    assert executable[rendezvous_index + 1] == "slips"
    version_index = executable.index("-slips-version")
    assert executable[version_index + 1] == trust.slips_version
    host_index = executable.index("-host")
    assert executable[host_index + 1] == "0.0.0.0"
    assert mock_popen.call_args.kwargs["cwd"] == "permanent/p2p_trust_runtime"
    assert mock_popen.call_args.kwargs["stderr"] == subprocess.STDOUT


@pytest.mark.parametrize(
    "has_source,build_ok,starts",
    [(False, False, False), (True, False, False), (True, True, True)],
)
def test_start_pigeon_recovers_missing_binary(
    tmp_path: Path, has_source: bool, build_ok: bool, starts: bool
) -> None:
    """Check that startup builds a missing executable when sources exist.

    Parameters:
        tmp_path: Directory for the test submodule files.
        has_source: Whether the submodule has been checked out.
        build_ok: Whether the build succeeds.
        starts: Whether the worker can launch Pigeon.
    """
    _factory = ModuleFactory()
    trust = create_trust()
    trust.pigeon_binary_dir = tmp_path
    trust.port = 6668
    trust.host = "192.0.2.1"
    trust.create_p2p_logfile = False
    trust.p2p_trust_runtime_dir = tmp_path
    trust._build_pigeon_binary = Mock(return_value=build_ok)
    trust._get_pigeon_command = Mock(return_value=[trust.pigeon_binary])
    if has_source:
        (tmp_path / "go.mod").touch()

    with (
        patch("modules.p2p_trust.p2p_trust.shutil.which",
              side_effect=[None, trust.pigeon_binary]),
        patch("modules.p2p_trust.p2p_trust.subprocess.Popen") as launch,
    ):
        launch.return_value.poll.return_value = None
        trust._start_pigeon()

    assert trust._build_pigeon_binary.called is has_source
    assert launch.called is starts
    if not has_source:
        assert "git submodule update --init p2p4slips" in trust.print.call_args.args[0]


def test_bootstrap_peers_are_the_known_peers_of_the_current_subnet():
    """
    Peers we met before in this subnet are dialed directly, the ones of other
    networks are not.
    """
    module_factory = ModuleFactory()
    trust = create_trust()
    trust.logger = module_factory.logger
    trust.port = 6668
    trust.host = "192.168.1.163"
    trust.trust_db = Mock()
    trust.trust_db.get_recent_peer_addresses.return_value = [
        ("peer-current", "192.168.1.196", 6669, 100),
        ("peer-other-network", "10.0.0.5", 6668, 99),
    ]
    trust.trust_db.get_recent_peer_ips.return_value = [
        ("peer-current", "192.168.1.196", 100),
        ("peer-legacy", "192.168.1.170", 98),
    ]
    trust._get_local_subnets = Mock(
        return_value={ipaddress.ip_network("192.168.1.0/24")}
    )

    peers = trust._get_bootstrap_peer_addresses()

    assert peers == [
        "/ip4/192.168.1.196/tcp/6669/p2p/peer-current",
        "/ip4/192.168.1.170/tcp/6668/p2p/peer-legacy",
    ]


@pytest.mark.parametrize(
    "supported, rebuilt, updated, starts",
    [
        (True, False, False, True),
        (False, True, True, True),
        (False, False, False, False),
        (False, True, False, False),
    ],
)
def test_start_pigeon_requires_local_dial_policy(
    supported: bool, rebuilt: bool, updated: bool, starts: bool
) -> None:
    """
    A pigeon binary that can't limit dialing to the local network is rebuilt,
    or not started at all.
    """
    _factory = ModuleFactory()
    trust = create_trust()
    trust.port = 6668
    trust.host = "192.168.1.100"
    trust.create_p2p_logfile = False
    trust.p2p_trust_runtime_dir = "permanent/p2p_trust_runtime"
    trust._rebuild_pigeon_binary_after_slips_update = Mock(return_value=True)
    trust._does_pigeon_support_flag.side_effect = [supported, updated]
    trust._build_pigeon_binary = Mock(return_value=rebuilt)
    trust._get_pigeon_command = Mock(return_value=["p2p4slips/p2p4slips"])
    with (
        patch("modules.p2p_trust.p2p_trust.shutil.which", return_value=True),
        patch("modules.p2p_trust.p2p_trust.subprocess.Popen") as launch,
    ):
        launch.return_value.poll.return_value = None
        trust._start_pigeon()
    assert launch.called is starts
    if supported:
        trust._build_pigeon_binary.assert_not_called()
    else:
        trust._build_pigeon_binary.assert_called_once_with(
            "for local-network peer dialing"
        )
    if not starts:
        assert trust.pigeon is None


def test_local_subnets_include_interfaces_other_than_capture_interface():
    """
    The LANs of all interfaces are returned, not only the monitored one.
    Loopback is skipped.
    """
    module_factory = ModuleFactory()
    trust = create_trust()
    trust.logger = module_factory.logger
    trust.args = SimpleNamespace(interface="en0")
    addresses = {
        "en0": {
            netifaces.AF_INET: [
                {"addr": "192.168.12.24", "netmask": "255.255.255.0"}
            ]
        },
        "en16": {
            netifaces.AF_INET: [
                {"addr": "192.168.1.132", "netmask": "255.255.255.0"}
            ]
        },
        "lo0": {
            netifaces.AF_INET: [{"addr": "127.0.0.1", "netmask": "255.0.0.0"}]
        },
    }
    with (
        patch(
            "modules.p2p_trust.p2p_trust.netifaces.interfaces",
            return_value=list(addresses),
        ),
        patch(
            "modules.p2p_trust.p2p_trust.netifaces.ifaddresses",
            side_effect=lambda name: addresses[name],
        ),
    ):
        assert trust._get_local_subnets() == {
            ipaddress.ip_network("192.168.12.0/24"),
            ipaddress.ip_network("192.168.1.0/24"),
        }


@pytest.mark.parametrize(
    "flag,stdout,stderr,expected",
    [
        ("-slips-version", "  -slips-version string\n", "", True),
        ("-slips-version", "", "  -slips-version string\n", True),
        ("-slips-version", "  -rendezvous string\n", "", False),
    ],
)
def test_pigeon_supports_flag(
    flag: str, stdout: str, stderr: str, expected: bool
) -> None:
    """
    The flag is looked up in the -help output of pigeon, in stdout and stderr.
    """
    trust = create_trust()
    del trust._does_pigeon_support_flag
    result = subprocess.CompletedProcess([], 0, stdout, stderr)

    with patch(
        "modules.p2p_trust.p2p_trust.subprocess.run", return_value=result
    ) as run:
        assert trust._does_pigeon_support_flag(flag) is expected

    run.assert_called_once_with(
        [str(trust.pigeon_binary), "-help"],
        capture_output=True,
        check=False,
        text=True,
        timeout=5,
    )


def test_start_pigeon_omits_unsupported_version_flag() -> None:
    """
    An old pigeon binary is started without the -slips-version flag it doesn't
    know.
    """
    trust = create_trust()
    trust.port = 32769
    trust.host = "172.16.2.4"
    trust.redis_port = 32768
    trust.pygo_channel_raw = "p2p_pygo"
    trust.gopy_channel_raw = "p2p_gopy"
    trust.create_p2p_logfile = False
    trust.p2p_trust_runtime_dir = "permanent/p2p_trust_runtime"
    trust.pigeon_key_file = "pigeon.keys"
    trust._does_pigeon_support_flag.side_effect = (
        lambda flag: flag == "-local-dial-version"
    )
    trust._rebuild_pigeon_binary_after_slips_update = Mock(return_value=True)

    with (
        patch("modules.p2p_trust.p2p_trust.shutil.which", return_value=True),
        patch("modules.p2p_trust.p2p_trust.subprocess.Popen") as mock_popen,
    ):
        mock_popen.return_value.poll.return_value = None
        trust._start_pigeon()

    executable = mock_popen.call_args.args[0]
    assert "-slips-version" not in executable
    trust.print.assert_any_call(
        "Warning: The installed p2p4slips binary does not support "
        "-slips-version; starting in legacy compatibility mode."
    )


def test_start_pigeon_passes_redis_auth_conf_to_go():
    """
    Pigeon gets the path of slips' redis auth conf so it can log in to redis.
    """
    trust = create_trust()
    trust.port = 32769
    trust.host = "172.16.2.4"
    trust.redis_port = 32768
    trust.pygo_channel_raw = "p2p_pygo"
    trust.gopy_channel_raw = "p2p_gopy"
    trust.create_p2p_logfile = False
    trust.p2p_trust_runtime_dir = "permanent/p2p_trust_runtime"
    trust.pigeon_key_file = "pigeon.keys"
    trust._rebuild_pigeon_binary_after_slips_update = Mock(return_value=True)
    auth_conf = "/slips/permanent/redis_auth.conf"

    with (
        patch("modules.p2p_trust.p2p_trust.shutil.which", return_value=True),
        patch(
            "modules.p2p_trust.p2p_trust.get_redis_auth_conf_path",
            return_value=auth_conf,
        ),
        patch("modules.p2p_trust.p2p_trust.subprocess.Popen") as mock_popen,
    ):
        trust._start_pigeon()

    executable = mock_popen.call_args.args[0]
    conf_index = executable.index("-redis-auth-conf")
    assert executable[conf_index + 1] == auth_conf


def test_start_pigeon_rebuilds_and_retries_on_exec_format_error():
    """A binary built for another system is rebuilt here and started again."""
    trust = create_trust()
    trust.port = 32769
    trust.host = "172.16.2.4"
    trust.redis_port = 32768
    trust.pygo_channel_raw = "p2p_pygo"
    trust.gopy_channel_raw = "p2p_gopy"
    trust.create_p2p_logfile = False
    trust.p2p_trust_runtime_dir = "permanent/p2p_trust_runtime"
    trust.pigeon_key_file = "pigeon.keys"
    trust._rebuild_pigeon_binary_after_slips_update = Mock(return_value=True)
    trust._build_pigeon_binary = Mock(return_value=True)
    exec_error = OSError(errno.ENOEXEC, "Exec format error")
    pigeon_process = Mock()
    pigeon_process.poll.return_value = None

    with (
        patch("modules.p2p_trust.p2p_trust.shutil.which", return_value=True),
        patch(
            "modules.p2p_trust.p2p_trust.subprocess.Popen",
            side_effect=[exec_error, pigeon_process],
        ) as mock_popen,
    ):
        trust._start_pigeon()

    assert trust.pigeon == pigeon_process
    assert mock_popen.call_count == 2
    trust._build_pigeon_binary.assert_called_once_with("for this system")
    trust.print.assert_any_call(
        "Warning: p2p4slips binary is not executable on this system. "
        "Trying to rebuild it locally."
    )


def test_start_pigeon_reports_start_errors_without_retry():
    """Other start errors are printed and don't trigger a rebuild."""
    trust = create_trust()
    trust.port = 32769
    trust.host = "172.16.2.4"
    trust.redis_port = 32768
    trust.pygo_channel_raw = "p2p_pygo"
    trust.gopy_channel_raw = "p2p_gopy"
    trust.create_p2p_logfile = False
    trust.p2p_trust_runtime_dir = "permanent/p2p_trust_runtime"
    trust.pigeon_key_file = "pigeon.keys"
    trust._rebuild_pigeon_binary_after_slips_update = Mock(return_value=True)
    trust._build_pigeon_binary = Mock()

    with (
        patch("modules.p2p_trust.p2p_trust.shutil.which", return_value=True),
        patch(
            "modules.p2p_trust.p2p_trust.subprocess.Popen",
            side_effect=OSError(errno.EACCES, "Permission denied"),
        ) as mock_popen,
    ):
        trust._start_pigeon()

    assert trust.pigeon is None
    mock_popen.assert_called_once()
    trust._build_pigeon_binary.assert_not_called()
    trust.print.assert_any_call(
        "Warning: Failed to start p2p4slips. Error: "
        "[Errno 13] Permission denied"
    )


def test_start_pigeon_reports_immediate_child_failure() -> None:
    """
    When pigeon dies right after starting we print a warning, not "P2P is
    listening".
    """
    trust = create_trust()
    trust.port = 32769
    trust.host = "172.16.2.4"
    trust.redis_port = 32768
    trust.pygo_channel_raw = "p2p_pygo"
    trust.gopy_channel_raw = "p2p_gopy"
    trust.create_p2p_logfile = False
    trust.p2p_trust_runtime_dir = "permanent/p2p_trust_runtime"
    trust.pigeon_key_file = "pigeon.keys"
    trust._rebuild_pigeon_binary_after_slips_update = Mock(return_value=True)

    with (
        patch("modules.p2p_trust.p2p_trust.shutil.which", return_value=True),
        patch("modules.p2p_trust.p2p_trust.subprocess.Popen") as mock_popen,
    ):
        mock_popen.return_value.poll.return_value = 2
        trust._start_pigeon()

    assert trust.pigeon is None
    trust.print.assert_any_call(
        "Warning: p2p4slips exited during startup with return code 2. "
        f"Check {os.devnull}."
    )
    assert call("P2P is listening on 172.16.2.4 port 32769.") not in (
        trust.print.call_args_list
    )


@pytest.mark.parametrize(
    "ip_info",
    [
        {},
        {"score": None, "confidence": 0.8},
        {"score": "invalid", "confidence": 0.8},
        {"score": 0.5},
        {"score": 0.5, "confidence": None},
        {"score": 0.5, "confidence": "invalid"},
        {"threat_level": "invalid", "confidence": 0.8},
    ],
)
def test_get_ip_info_rejects_missing_or_malformed_values(
    ip_info: dict,
) -> None:
    """
    No opinion is returned when the score or confidence in redis is missing or
    not a number.
    """
    module_factory = ModuleFactory()
    db = module_factory.create_go_director_obj().db
    db.get_ip_info.side_effect = lambda _ip, field: ip_info.get(field)

    assert get_ip_info_from_slips("192.0.2.1", db) == (None, None)


def test_main_continues_after_one_malformed_gopy_message() -> None:
    """
    A bad msg of pigeon is skipped with a warning and the next one is still
    handled.
    """
    module_factory = ModuleFactory()
    trust = create_trust()
    trust.logger = module_factory.logger
    trust.create_p2p_logfile = False
    trust.p2p_data_request_channel = "p2p_data_request"
    trust.gopy_channel = "p2p_gopy"
    trust.pigeon = Mock()
    trust.pigeon.poll.return_value = None
    trust.mutliaddress_printed = True
    valid_data = {
        "message_type": "peer_update",
        "message_contents": {"peerid": "peer-1"},
    }
    trust.get_msg = Mock(
        side_effect=[
            None,
            None,
            None,
            {"data": "malformed"},
            None,
            None,
            None,
            {"data": json.dumps(valid_data)},
        ]
    )
    trust.go_director = Mock()
    trust.gopy_callback = Mock(wraps=trust.gopy_callback)

    trust.main()
    trust.main()

    assert trust.gopy_callback.call_count == 2
    trust.go_director.handle_gopy_data.assert_called_once_with(valid_data)
    warning = trust.print.call_args.args
    assert warning[0].startswith(
        "Warning: Ignoring malformed p2p_gopy message after processing failed:"
    )
    assert warning[1:] == (0, 1)


@pytest.mark.parametrize(
    "message_type,expected",
    [
        ("connection_update", True),
        ("unexpected", False),
    ],
)
def test_gopy_msgs_are_accepted_only_with_a_known_message_type(
    message_type: str, expected: bool
) -> None:
    """
    Pigeon msgs have no slips version, so they are checked by their message
    type.
    """
    module_factory = ModuleFactory()
    trust = create_trust()
    trust.logger = module_factory.logger
    trust.gopy_channel = "p2p_gopy"
    message = {
        "data": json.dumps(
            {"message_type": message_type, "message_contents": {}}
        )
    }

    assert trust.is_msg_version_compatible(message, "p2p_gopy") is expected


@pytest.mark.parametrize(
    "error_message,handled",
    [
        ("database is locked", True),
        ("database table is locked", True),
        ("malformed SQL", False),
    ],
)
def test_main_retries_report_compaction_later_when_db_is_locked(
    error_message: str, handled: bool
) -> None:
    """
    A locked trust db doesn't stop p2p, any other sqlite error still does.
    """
    module_factory = ModuleFactory()
    trust = create_trust()
    trust.logger = module_factory.logger
    trust.create_p2p_logfile = False
    trust.p2p_data_request_channel = "p2p_data_request"
    trust.gopy_channel = "p2p_gopy"
    trust.pigeon = Mock()
    trust.pigeon.poll.return_value = None
    trust.mutliaddress_printed = True
    trust.get_msg = Mock(return_value=None)
    trust._restart_pigeon_if_network_changed = Mock()
    trust.trust_db = Mock()
    trust.trust_db.compact_reports.side_effect = sqlite3.OperationalError(
        error_message
    )
    trust.last_p2p_connection_heartbeat_time = 100
    trust.last_report_compaction_time = 90

    with patch("modules.p2p_trust.p2p_trust.time.time", return_value=100):
        if handled:
            trust.main()
        else:
            with pytest.raises(sqlite3.OperationalError):
                trust.main()

    trust.trust_db.compact_reports.assert_called_once()
    if handled:
        assert trust.last_report_compaction_time == 100
        trust.print.assert_any_call(
            f"Deferring P2P report compaction: {error_message}", 0, 1
        )
        trust.termination_event.wait.assert_called_once_with(0.05)
    else:
        assert trust.last_report_compaction_time == 90
        trust.termination_event.wait.assert_not_called()


def test_stop_pigeon_waits_for_child_exit() -> None:
    """Pigeon gets a SIGINT and we wait up to 5s for it to exit."""
    module_factory = ModuleFactory()
    trust = create_trust()
    trust.logger = module_factory.logger
    trust.pigeon = Mock()
    trust.pigeon.poll.return_value = None
    pigeon = trust.pigeon

    trust._stop_pigeon()

    pigeon.send_signal.assert_called_once_with(signal.SIGINT)
    pigeon.wait.assert_called_once_with(timeout=5)
    assert trust.pigeon is None


def test_pigeon_restarts_when_monitored_interface_address_changes() -> None:
    """
    After a wifi change pigeon is restarted on the new IP and the old peers are
    forgotten.
    """
    module_factory = ModuleFactory()
    trust = create_trust()
    trust.logger = module_factory.logger
    trust.host = "192.168.1.247"
    trust.last_local_ip_check = 0
    trust.local_ip_check_interval = 5
    trust.pigeon = Mock()
    trust.mutliaddress_printed = True
    trust.get_local_IP = Mock(return_value="192.168.1.163")
    trust._stop_pigeon = Mock()
    trust._start_pigeon = Mock()

    with patch("modules.p2p_trust.p2p_trust.time.monotonic", return_value=10):
        trust._restart_pigeon_if_network_changed()

    assert trust.host == "192.168.1.163"
    assert trust.mutliaddress_printed is False
    trust._stop_pigeon.assert_called_once_with()
    trust.db.clear_authenticated_p2p_connections.assert_called_once_with()
    trust.db.store_connected_peers.assert_called_once_with([])
    trust._start_pigeon.assert_called_once_with()


def test_pigeon_restarts_when_gateway_changes_with_same_ip() -> None:
    """
    2 networks can give us the same IP and subnet, the gateway MAC tells them
    apart.
    """
    _module_factory = ModuleFactory()
    trust = create_trust()
    trust.args.interface = "en0"
    trust.host = "192.168.1.163"
    trust.get_local_IP = Mock(return_value=trust.host)
    trust.pigeon = Mock()
    trust.last_local_ip_check = 0
    trust._networks_pigeon_started_in = (
        ("en0", "192.168.1.0/24", "00:11:22:33:44:55"),
    )
    trust.db.get_network_state.return_value = {
        "connected": True,
        "local_network": "192.168.1.0/24",
        "gateway_mac": "00:aa:bb:cc:dd:ee",
    }
    trust._stop_pigeon = Mock()
    trust._start_pigeon = Mock()

    with patch("modules.p2p_trust.p2p_trust.time.monotonic", return_value=10):
        trust._restart_pigeon_if_network_changed()

    trust._stop_pigeon.assert_called_once()
    trust._start_pigeon.assert_called_once()
    trust.db.store_connected_peers.assert_called_once_with([])


def test_get_ip_info_has_no_opinion_of_ips_with_info_threat_level() -> None:
    """
    An "info" threat level in redis doesn't mean we think the IP is benign.
    """
    _module_factory = ModuleFactory()
    db = Mock()
    db.trust_db = None
    db.get_ip_info.side_effect = lambda _ip, key: {
        "threat_level": "info",
        "score": 0,
        "confidence": 1,
    }.get(key)

    assert get_ip_info_from_slips("192.0.2.10", db) == (None, None)


def test_run_stops_pigeon_after_unexpected_module_exit() -> None:
    """Pigeon is stopped even when the module crashes."""
    module_factory = ModuleFactory()
    trust = create_trust()
    trust.logger = module_factory.logger
    trust._stop_pigeon = Mock()

    with patch.object(IModule, "run", side_effect=RuntimeError("boom")):
        with pytest.raises(RuntimeError, match="boom"):
            trust.run()

    trust._stop_pigeon.assert_called_once_with()


def create_trust_for_blame(network_opinion, local_opinion):
    """
    Returns a Trust object for the evaluate_blame_report() tests.
    network_opinion is the (score, confidence) of the peers about the IP
    and local_opinion is the (score, confidence) of slips itself.
    """
    trust = create_trust()
    trust.ips_weight = 0.5
    trust.blame_threshold = 0.5
    trust.reputation_model = Mock()
    trust.reputation_model.get_opinion_on_ip.return_value = network_opinion
    trust.local_opinion = local_opinion
    return trust


def blame_report(ip="1.2.3.4"):
    return {
        "message_type": "blame",
        "key": ip,
        "key_type": "ip",
        "evaluation_type": "score_confidence",
        "evaluation": {"score": 1, "confidence": 1},
    }


def test_evaluate_blame_report_ignores_non_blame_messages():
    """
    A plain "report" must never reach the network's opinion lookup or
    the blocking pipeline - only "blame" messages are evaluated here.
    """
    trust = create_trust_for_blame((1, 1), (1, 1))
    data = blame_report()
    data["message_type"] = "report"

    trust.evaluate_blame_report("peer1", 123, data)

    trust.reputation_model.get_opinion_on_ip.assert_not_called()
    trust.db.publish.assert_not_called()


def test_evaluate_blame_report_no_network_opinion_yet():
    """
    If the trust model has no aggregated opinion on the IP yet (e.g.
    the trustdb has no usable reports), the blame must not be
    forwarded.
    """
    trust = create_trust_for_blame((None, None), (1, 1))

    with patch(
        "modules.p2p_trust.p2p_trust.p2p_utils.get_ip_info_from_slips",
        return_value=trust.local_opinion,
    ):
        trust.evaluate_blame_report("peer1", 123, blame_report())

    trust.db.publish.assert_not_called()


def test_evaluate_blame_report_above_threshold_is_forwarded():
    """
    A blame about an IP that both the network and Slips agree is
    malicious enough must be forwarded to the "new_blame" channel.
    """
    trust = create_trust_for_blame((1, 1), (1, 1))
    data = blame_report()

    with patch(
        "modules.p2p_trust.p2p_trust.p2p_utils.get_ip_info_from_slips",
        return_value=trust.local_opinion,
    ):
        trust.evaluate_blame_report("peer1", 123, data)

    trust.db.publish.assert_called_once_with("new_blame", json.dumps(data))


def test_evaluate_blame_report_single_malicious_peer_is_not_enough():
    """
    Regression test for the thesis' core safety requirement: a single
    peer's blame, unsupported by the network's aggregated opinion or
    by Slips' own local opinion, must never directly cause a block.
    """
    trust = create_trust_for_blame((0, 0), (0, 0))

    with patch(
        "modules.p2p_trust.p2p_trust.p2p_utils.get_ip_info_from_slips",
        return_value=trust.local_opinion,
    ):
        trust.evaluate_blame_report("malicious_peer", 123, blame_report())

    trust.db.publish.assert_not_called()


@pytest.mark.parametrize(
    "score,confidence,expected", [(None, 0, 0.35), (0, 1, 0.85), (1, 1, -0.15)]
)
@pytest.mark.parametrize("agreement", [0.0, 0.1])
def test_trust_samples_are_stored_once_a_minute_for_online_peers_only(
    score: float | None, confidence: float, expected: float, agreement: float
) -> None:
    """
    1 sample per connected peer we have a reliability for, loopback and
    repeated connections are skipped.
    """
    _module_factory = ModuleFactory()
    trust = create_trust()
    trust._get_network_id = Mock(return_value="network-a")
    trust.db.get_authenticated_p2p_connections.return_value = [
        {"peer_id": "peer-a", "remote_ip": "192.0.2.1"},
        {"peer_id": "peer-a", "remote_ip": "192.0.2.9"},
        {"peer_id": "peer-a", "remote_ip": "192.0.2.1"},
        {"peer_id": "peer-unknown", "remote_ip": "192.0.2.2"},
        {"peer_id": "loopback", "remote_ip": "127.0.0.1"},
    ]
    trust.trust_db = Mock()
    trust.trust_db.get_reporter_reliability.side_effect = [1.0, None]
    trust.trust_db.get_reporter_reputation.return_value = (0.5, 0)
    from modules.p2p_trust.trust.report_validator import ReportValidator
    from modules.p2p_trust.trust.base_model import BaseModel

    trust.report_validator = Mock(spec=ReportValidator)
    trust.report_validator.get_local_opinion_of_target.return_value = (
        score,
        confidence,
        [],
    )
    trust.report_validator.get_agreement_trust_adjustment_of_peer.return_value = {
        "adjustment": agreement,
        "targets": 4,
    }
    trust.reputation_model = BaseModel.__new__(BaseModel)
    trust.reputation_model.reliability_weight = 0.7
    Trust._store_peer_trust_samples(trust, 100)
    Trust._store_peer_trust_samples(trust, 101)
    samples, timestamp, days = (
        trust.trust_db.store_peer_trust_samples.call_args.args
    )
    effective = min(0.85, expected + (agreement if score != 1 else 0))
    assert samples == [
        ("peer-a", "192.0.2.1", "network-a", pytest.approx(effective), 1.0)
    ]
    assert timestamp == 100 and days == 90
    trust.trust_db.store_peer_trust_samples.assert_called_once()
    trust.report_validator.get_local_opinion_of_target.assert_called_once_with(
        "network-a|192.0.2.1", max_age=None, decay_half_life=86400
    )


@pytest.mark.parametrize(
    "has_local_evidence, allowed_peers, peers_used_different_detectors, "
    "incident_age_seconds, expected_block",
    [
        pytest.param(False, [], True, 5, False, id="no_peer_is_allowed"),
        pytest.param(False, ["one"], True, 5, False, id="1_allowed_peer"),
        pytest.param(False, ["one", "two"], True, 5, True, id="2_peers_agree"),
        pytest.param(
            False, ["one", "two"], False, 5, False, id="2_peers_same_detector"
        ),
        pytest.param(
            False, ["one", "two"], True, 600, False, id="incidents_too_old"
        ),
        pytest.param(True, [], True, 5, True, id="we_saw_it_too"),
    ],
)
def test_catchup_incident_blocks_target_only_with_enough_support(
    tmp_path: Path,
    has_local_evidence: bool,
    allowed_peers: list[str],
    peers_used_different_detectors: bool,
    incident_age_seconds: int,
    expected_block: bool,
) -> None:
    """
    A block needs our own evidence, or 2 allowed peers with different detectors
    and fresh incidents.
    """
    _factory = ModuleFactory()
    trust = create_trust()
    trust.args.interface = "en0"
    trust.args.access_point = None
    trust._get_catchup_network_id = lambda: NETWORK_ID
    trust._get_network_id = lambda: NETWORK_ID
    trust.catchup_protection_config = {
        "enabled": True,
        "peer_ids": allowed_peers,
    }
    trust.db.get_pid_of.return_value = 1
    trust.db.get_network_state.return_value = {}
    trust.report_validator = Mock()
    trust.report_validator.get_local_opinion_of_target.return_value = (
        (0.9, 0.95, [{"method": "SIGNATURE"}])
        if has_local_evidence
        else (None, None, [])
    )
    keeper = create_incidents_keeper(tmp_path)
    trust.catchup = CatchupExchanger(
        keeper, lambda: NETWORK_ID, lambda: "me", Mock()
    )
    second_detector = (
        "smb_analyzer" if peers_used_different_detectors else "http_analyzer"
    )
    for author, detector in [
        ("one", "http_analyzer"),
        ("two", second_detector),
    ]:
        seen_at = time.time() - incident_age_seconds
        incident = build_incident(
            author,
            module=detector,
            target="8.8.4.4",
            evidence_type="SUSPICIOUS_ACTIVITY",
            last_seen=seen_at,
            first_seen=seen_at - 1,
            expires=seen_at + 900,
        )
        assert keeper.store_incident(incident, "signed", author)

    with patch(
        "modules.p2p_trust.p2p_trust.utils.get_own_ips", return_value=[]
    ):
        trust._block_or_unblock_target_of_incident(incident)

    assert trust.db.publish.called is expected_block
    if expected_block:
        channel, blocking_request = trust.db.publish.call_args.args
        blocking_request = json.loads(blocking_request)
        assert channel == "new_blocking"
        assert blocking_request["lease_owner"].startswith("p2p-catchup:")
        assert 0 < blocking_request["lease_until"] - time.time() <= 300
