"""A host keeps the name slips saved for it after Redis forgets its profile."""

import json
from pathlib import Path
import shutil
import socket
import subprocess
import time
from types import SimpleNamespace
from typing import Iterator

import pytest
import redis

from modules.web_interface.history import HistoryCollector, connect_history
from modules.web_interface.server import RunDataReader
from slips_files.core.database.database_manager import DBManager
from slips_files.core.database.redis_db.constants import Constants
from slips_files.core.database.redis_db.database import RedisDB
from slips_files.core.structures.evidence import ProfileID
from tests.module_factory import ModuleFactory


@pytest.fixture
def private_redis(tmp_path: Path) -> Iterator[redis.Redis]:
    """
    Starts a Redis server only for this test, on a free local port, so a
    running slips is never touched.

    Yields:
        A client connected to that server.
    """
    executable = shutil.which("redis-server")
    if not executable:
        pytest.skip("redis-server is required")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    process = subprocess.Popen(
        [
            executable,
            "--bind",
            "127.0.0.1",
            "--port",
            str(port),
            "--save",
            "",
            "--appendonly",
            "no",
            "--dir",
            str(tmp_path),
            "--logfile",
            str(tmp_path / "redis.log"),
        ]
    )
    client = redis.Redis(
        host="127.0.0.1", port=port, decode_responses=True, socket_timeout=1
    )
    try:
        deadline = time.monotonic() + 5
        while True:
            try:
                client.ping()
                break
            except redis.ConnectionError:
                if process.poll() is not None or time.monotonic() >= deadline:
                    pytest.fail("The Redis server of this test did not start")
                time.sleep(0.02)
        yield client
    finally:
        client.close()
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def test_host_name_is_still_shown_after_its_redis_profile_expires(
    tmp_path: Path, private_redis: redis.Redis
) -> None:
    """
    Redis deletes a profile after a while, and the host name with it. The
    name saved in the host profiles db is still used in the evidence text,
    in the host snapshots of the web history and in the web interface.
    """
    factory = ModuleFactory()
    profileid = "profile_192.168.1.128"
    network_state = {
        "interface": "en0",
        "connected": True,
        "local_network": "192.168.1.0/24",
        "gateway_mac": "aa:bb:cc:dd:ee:01",
    }
    host_profiles_path = (
        tmp_path / "permanent" / "host_profiles" / "hosts.sqlite"
    )
    store = factory.create_host_profile_store_obj(
        host_profiles_path, "first-run", lambda _: network_state, ["en0"]
    )
    store.save_host_identity_from_flow(
        SimpleNamespace(
            type_="dhcp",
            interface="en0",
            starttime=100,
            saddr="192.168.1.128",
            daddr="192.168.1.1",
            smac="00:08:9b:d1:04:d2",
            host_name="elhuevito.local",
        )
    )
    # RedisDB and DBManager are built without their constructors, so they
    # only talk to the Redis server of this test
    rdb = object.__new__(RedisDB)
    rdb.r = private_redis
    rdb.constants = Constants()
    # profiles expire after 1 second
    rdb.extended_ttl = 1
    rdb.set_profileid_field(profileid, "host_name", "elhuevito.local")
    ttl_after_first_write = private_redis.pttl(profileid)
    # writing to the profile again doesn't postpone its expiry
    rdb.set_profileid_field(profileid, "threat_level", "high")
    assert 0 < private_redis.pttl(profileid) <= ttl_after_first_write
    private_redis.hset("network_states", "en0", json.dumps(network_state))
    private_redis.zadd("profiles", {profileid: 100})
    private_redis.hset(
        "analysis", mapping={"input_type": "interface", "interface": "en0"}
    )
    db = object.__new__(DBManager)
    db.rdb = rdb
    db.host_profile_store = store
    db.all_interfaces = ["en0"]
    db.output_dir = str(tmp_path / "run")
    db.main_pid = 123
    assert db.get_hostname_from_profile(profileid) == "elhuevito.local"

    deadline = time.monotonic() + 3
    while private_redis.exists(profileid):
        assert time.monotonic() < deadline
        time.sleep(0.02)

    # Redis forgot the name, the host profiles db didn't
    assert db.get_cached_hostname_from_profile(profileid) is None
    assert db.get_hostname_from_profile(profileid) == "elhuevito.local"
    formatter = factory.create_evidence_formatter_obj()
    formatter.db = db
    assert "elhuevito.local" in formatter.get_printable_profile_info(
        SimpleNamespace(profile=ProfileID(ip="192.168.1.128"))
    )
    assert not private_redis.exists(profileid)

    # new traffic creates the profile again, without the name DHCP gave it
    rdb.set_profileid_field(profileid, "threat_level", "high")
    history_path = tmp_path / "run" / "web_interface" / "history.sqlite"
    collector = HistoryCollector(
        db.output_dir,
        history_path,
        private_redis,
        db.main_pid,
        host_profiles_path=host_profiles_path,
    )
    assert collector.snapshot_hosts() == 1
    assert collector.snapshot_hosts() == 1
    with connect_history(history_path, read_only=True) as connection:
        saved_host = json.loads(
            connection.execute(
                "SELECT data FROM host_snapshots WHERE ip='192.168.1.128'"
            ).fetchone()[0]
        )
    assert saved_host["hostname"] == "elhuevito.local"
    assert saved_host["mac"] == "00:08:9b:d1:04:d2"

    reader = RunDataReader.__new__(RunDataReader)
    reader.redis = private_redis
    reader.cache = private_redis
    reader.output_dir = Path(db.output_dir)
    reader.host_profiles_path = host_profiles_path
    reader.history_path = history_path
    host_names = reader.get_host_names({"ip": ["192.168.1.128"]})["names"]
    assert host_names["192.168.1.128"]["name"] == "elhuevito.local"
