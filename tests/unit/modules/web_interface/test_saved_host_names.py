"""
Tests that the web interface shows the host names saved in the host
profiles db when redis doesn't have them anymore.
"""

import json
import sqlite3
from pathlib import Path

import pytest

from modules.web_interface.history import connect_history
from tests.module_factory import ModuleFactory
from tests.unit.modules.web_interface.test_server import _create_reader_of_a_run_that_changed_network


@pytest.mark.parametrize("device", [False, True])
def test_name_saved_in_an_older_run_is_shown_and_searchable_for_the_same_device(
    tmp_path: Path, device: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    A device told its mDNS name two weeks ago, in another run. Redis and the
    last host snapshot have no name for its IP now, but the device has the
    same MAC, so its saved name is shown in the labels, in the hosts list
    (also when searching for the name) and in the page of the host.

    Parameters:
        device: True lists the hosts grouped by device, False lists each
            IP on its own.
    """
    _factory = ModuleFactory()
    now = 2_000_000_000.0
    monkeypatch.setattr("modules.web_interface.server.time.time", lambda: now)
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    reader.redis.pipeline.return_value.execute.return_value = [None] * 4
    state = {
        "local_network": "192.168.1.0/24",
        "gateway_mac": "aa:bb:cc:dd:ee:01",
    }
    store = ModuleFactory().create_host_profile_store_obj(
        reader.host_profiles_path, "first-run", lambda _: state, ["en0"]
    )
    store._save_host_facts(
        "192.168.1.128",
        "en0",
        now - 14 * 86400,
        [("mac", "00:08:9b:d1:04:d2"), ("mdns_hostname", "elhuevito.local")],
        observed_traffic=True,
    )
    returned = ModuleFactory().create_host_profile_store_obj(
        reader.host_profiles_path, "returned-run", lambda _: state, ["en0"]
    )
    returned._save_host_facts(
        "192.168.1.128",
        "en0",
        now - 60,
        [("mac", "00:08:9b:d1:04:d2")],
        observed_traffic=True,
    )
    with connect_history(reader.history_path) as connection:
        connection.execute(
            "INSERT INTO host_snapshots VALUES (?,?,?)",
            (
                "192.168.1.128",
                now,
                json.dumps(
                    {
                        "ip": "192.168.1.128",
                        "scope": "local",
                        "hostname": "",
                        "mac": "",
                    }
                ),
            ),
        )
        connection.execute(
            "INSERT INTO flow_index(uid,flow_rowid,event_time,src_ip,dst_ip,proto,bytes,packets) VALUES ('returned',1,?,'192.168.1.128','8.8.8.8','tcp',100,1)",
            (now - 60,),
        )
    query = {
        "network": ["current"],
        "range": ["all"],
        "device": ["1" if device else "0"],
    }
    assert reader.get_host_names({**query, "ip": ["192.168.1.128"]})["names"][
        "192.168.1.128"
    ] == {"name": "elhuevito.local", "source": "mDNS"}
    page = reader.hosts({**query, "search": ["elhuevito"]})
    assert len(page["items"]) == 1
    assert page["items"][0]["hostname"] == "elhuevito.local"
    assert page["items"][0]["mac"] == "00:08:9b:d1:04:d2"
    detail = reader.host("192.168.1.128", query)
    assert detail["hostname"] == "elhuevito.local"
    assert detail["hostname_source"] == "mDNS"


def test_ip_given_to_another_device_does_not_show_the_name_of_the_old_device(
    tmp_path: Path,
) -> None:
    """
    The IP now belongs to a device with another MAC. The name of the old
    device is not shown for it, even though the old host snapshot and the
    DNS cache of redis still have that name. The old name stays saved with
    the old device.
    """
    _factory = ModuleFactory()
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    state = {
        "local_network": "192.168.1.0/24",
        "gateway_mac": "aa:bb:cc:dd:ee:01",
    }
    store = ModuleFactory().create_host_profile_store_obj(
        reader.host_profiles_path, "old", lambda _: state, ["en0"]
    )
    store._save_host_facts(
        "192.168.1.128",
        "en0",
        100,
        [("mac", "00:08:9b:d1:04:d2"), ("hostname", "elhuevito")],
        observed_traffic=True,
    )
    store._save_host_facts(
        "192.168.1.128",
        "en0",
        300,
        [("mac", "02:00:00:00:00:99")],
        observed_traffic=True,
    )
    with connect_history(reader.history_path) as connection:
        connection.execute(
            "INSERT INTO host_snapshots VALUES (?,?,?)",
            (
                "192.168.1.128",
                100,
                json.dumps(
                    {
                        "ip": "192.168.1.128",
                        "hostname": "elhuevito",
                        "mac": "00:08:9b:d1:04:d2",
                        "dns": {"domains": ["elhuevito.local"]},
                    }
                ),
            ),
        )
    reader.redis.pipeline.return_value.execute.return_value = [
        None,
        json.dumps({"domains": ["elhuevito.local"]}),
        None,
        "02:00:00:00:00:99",
    ]
    assert (
        reader.get_host_names({"ip": ["192.168.1.128"]})["names"]["192.168.1.128"][
            "name"
        ]
        == ""
    )
    records = [
        {
            "ip": "192.168.1.128",
            "hostname": "elhuevito",
            "mac": "00:08:9b:d1:04:d2",
        }
    ]
    reader._restore_host_identities(records, {})
    assert records[0]["hostname"] == ""
    assert records[0]["mac"] == "02:00:00:00:00:99"
    with sqlite3.connect(reader.host_profiles_path) as connection:
        assert (
            connection.execute(
                "SELECT value FROM facts WHERE kind='hostname'"
            ).fetchone()[0]
            == "elhuevito"
        )
