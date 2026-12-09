"""
Tests of the network filter of the web interface: which evidence, alerts
and flows belong to the network and to the connection Slips is on now.
"""

import json
import sqlite3
from pathlib import Path

import pytest

from modules.web_interface.history import connect_history
from modules.web_interface.network_filter import InterfaceNetworkFilter, get_network_changes, save_network_changes
from modules.web_interface.server import RunDataReader
from slips_files.core.database.sqlite_db.host_profiles import HostProfileStore
from tests.module_factory import ModuleFactory
from tests.unit.modules.web_interface.test_server import _create_reader_of_a_run_that_changed_network


def repeated_visits(tmp_path: Path) -> RunDataReader:
    """
    Returns a reader of a run whose interface was on the home network, then
    on a guest network, then came back home 600 seconds ago. The same host
    IP has evidence from the three visits.

    Some of the evidence has the id of its network saved in it. The
    "legacy" ones don't, as evidence stored by older versions.

    Parameters:
        tmp_path: where the sqlite files of the test are created.
    """
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    state = json.loads(reader.redis.hget("network_states", "en0"))
    home = HostProfileStore.build_network_id(state, "")
    guest_state = {**state, "gateway_mac": "aa:bb:cc:dd:ee:02"}
    guest = HostProfileStore.build_network_id(guest_state, "")
    state["history"] = [
        {**state, "changed_at": 1_999_995_000},
        {**guest_state, "changed_at": 1_999_997_000},
        {"connected": False, "changed_at": 1_999_999_300},
    ]
    original_hget = reader.redis.hget.side_effect
    reader.redis.hget.side_effect = lambda key, field: (
        json.dumps(state) if key == "network_states" else original_hget(key, field)
    )
    with sqlite3.connect(reader.sqlite_path) as connection:
        for identifier, stamp, network, excluded in [
            ("home-old", 1_999_996_000, home, 0),
            ("home-excluded", 1_999_996_500, home, 1),
            ("guest-same-ip", 1_999_998_000, guest, 0),
            ("home-new", 1_999_999_900, home, 0),
            ("legacy-home", 1_999_995_500, "", 0),
            ("legacy-guest", 1_999_997_500, "", 0),
            ("legacy-unknown", 1_999_994_000, "", 0),
        ]:
            data = json.dumps({"detection_provenance": {"network_id": network}})
            connection.execute(
                "INSERT INTO evidence VALUES (?,?,'192.168.1.22','tw','high','SCAN',"
                "'network_discovery','scan',1,?,2,?)",
                (identifier, stamp, data, excluded),
            )
            if identifier in {"home-old", "guest-same-ip", "home-new"}:
                connection.execute("INSERT INTO alerts VALUES (?,'192.168.1.22',?,'malicious',5)", (identifier, stamp))
                connection.execute("INSERT INTO alert_evidence VALUES (?,?)", (identifier, identifier))
        for identifier, stamp in [("home-old", 1_999_996_000), ("home-new", 1_999_999_900)]:
            flow = json.dumps({"saddr": "192.168.1.22", "daddr": "8.8.8.8", "sport": 1234, "dport": 443})
            connection.execute("INSERT INTO flows VALUES (?,?,'benign')", (identifier, flow))
            connection.execute("INSERT INTO evidence_flows VALUES (?,?)", (identifier, identifier))
    with connect_history(reader.history_path) as connection:
        for identifier, stamp in [("home-old", 1_999_996_000), ("home-new", 1_999_999_900)]:
            connection.execute(
                "INSERT INTO flow_index VALUES (?,1,?,'192.168.1.22','8.8.8.8','tcp','',100,2,1,'benign')",
                (identifier, stamp),
            )
    return reader


@pytest.mark.parametrize("mode", ["", "host", "type", "host_type"])
@pytest.mark.parametrize(
    "network,hide_excluded,expected",
    [("current", True, 4), ("current", False, 5), ("connection", True, 2)],
)
def test_current_network_shows_its_earlier_visits_and_connection_only_this_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str,
    network: str, expected: int, hide_excluded: bool,
) -> None:
    """
    After coming back to the home network, "current" shows the evidence of
    both home visits and "connection" only the evidence since coming back.
    The evidence of the guest network is never shown, even though it is
    about the same IP.

    Parameters:
        mode: how the evidence list is grouped, "" is a flat list.
        network: the network filter of the request.
        hide_excluded: hide the evidence that a whitelist excluded. One
            evidence of the first home visit is excluded.
        expected: number of evidence that are shown.
    """
    _factory = ModuleFactory()
    monkeypatch.setattr("modules.web_interface.server.time.time", lambda: 2_000_000_000.0)
    reader = repeated_visits(tmp_path)
    query = {"range": ["7d"], "network": [network], "limit": ["100"]}
    if mode:
        query["group"] = [mode]
    if hide_excluded:
        query["hide_excluded"] = ["1"]
    payload = reader.evidence(query)
    assert payload.get("matching_total", payload["total"]) == expected
    assert sum(item.get("evidence_count", 1) for item in payload["items"]) == expected
    if not mode:
        identifiers = {item["id"] for item in payload["items"]}
        assert not identifiers & {"guest-same-ip", "legacy-guest", "legacy-unknown", "old"}
        assert ("home-old" in identifiers) == (network == "current")
    # the filter hides evidence, it doesn't delete it, and it is not applied
    # to the next request
    assert reader.evidence({"range": ["all"]})["total"] == 9


@pytest.mark.parametrize("network,expected", [("current", 3), ("connection", 2)])
def test_alerts_host_flows_and_overview_apply_the_same_network_filter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network: str, expected: int,
) -> None:
    """
    The alerts list, the page of the host, its flows, its traffic and score
    charts and the counters of the overview all hide what was captured on
    the guest network, so their numbers agree.

    Parameters:
        network: the network filter of the request.
        expected: number of alerts that are shown.
    """
    _factory = ModuleFactory()
    monkeypatch.setattr("modules.web_interface.server.time.time", lambda: 2_000_000_000.0)
    reader = repeated_visits(tmp_path)
    query = {"range": ["7d"], "network": [network], "hide_excluded": ["1"]}
    alerts = reader.alerts(query)
    grouped = reader.alerts({**query, "group": ["host"]})
    assert alerts["total"] == grouped["matching_total"] == expected
    host = reader.host("192.168.1.22", query)
    assert host["alert_count"] == expected
    assert host["evidence_count"] == (4 if network == "current" else 2)
    flow_count = 2 if network == "current" else 1
    assert host["load"]["flows"] == flow_count
    assert reader.flows_for_host("192.168.1.22", query)["total"] == flow_count
    traffic = reader.traffic_summary("192.168.1.22", query)
    assert sum(point["outbound_flows"] for point in traffic["timeline"]) == flow_count
    scores = reader.score_history("192.168.1.22", query)
    assert bool(scores["timeline"])
    assert reader.overview_evidence_counts(query)["evidence"] == (5 if network == "current" else 2)


@pytest.mark.parametrize("timestamp,identity,expected", [
    (22, "home", True), (12, "guest", False),
    (12, "", True), (22, "", False), (32, "run:old", True),
    (5, "", False), (float("nan"), "", False),
])
def test_event_belongs_to_the_network_saved_in_it_or_connected_at_its_time(
    timestamp: float, identity: str, expected: bool,
) -> None:
    """
    An event that has a network id saved in it belongs to that network,
    whatever its time is. An event without one belongs to the network that
    was connected at its time: home from 10, guest from 20, home again
    from 30.

    Parameters:
        timestamp: time of the event.
        identity: network id saved in the event. "" when it has none, and a
            "run:" id (the router was unknown) is treated the same way.
        expected: whether the event belongs to the home network.
    """
    _factory = ModuleFactory()
    scope = InterfaceNetworkFilter("home", ((10, "home"), (20, "guest"), (30, "home")), 30)
    assert scope.is_seen_on_network(timestamp, identity) is expected


def test_only_the_newest_network_visits_are_kept_and_they_survive_a_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Only the newest network changes are kept in the history db, 3 in this
    test. After a restart the new change is added to the saved ones, and the
    network keeps the id it had.
    """
    _factory = ModuleFactory()
    monkeypatch.setattr("modules.web_interface.network_filter.MAX_SAVED_NETWORK_CHANGES", 3)
    path = tmp_path / "history.sqlite"
    state = {"connected": True, "gateway_mac": "aa:bb:cc:dd:ee:01", "changed_at": 50}
    state["history"] = [{**state, "changed_at": stamp} for stamp in range(10, 50, 10)]
    visits = save_network_changes(path, "en0", state, "test")
    assert [stamp for stamp, _ in visits] == [30, 40, 50]
    saved = {"connected": True, "gateway_mac": state["gateway_mac"], "changed_at": 50, "start": 10}
    restarted = save_network_changes(path, "en0", {**state, "changed_at": 60}, "test2", saved)
    assert [stamp for stamp, _ in restarted] == [40, 50, 60]
    assert len({identity for _, identity in restarted}) == 1


@pytest.mark.parametrize("history", [None, [None, {}, {"changed_at": "nan"}]])
def test_malformed_network_history_adds_no_visits(history: object) -> None:
    """
    A network history that is not a list, or whose entries are empty or have
    a nan time, is ignored. Only the current state of the interface counts
    as a visit.
    """
    _factory = ModuleFactory()
    state = {"connected": True, "changed_at": 50, "gateway_mac": "aa", "history": history}
    assert get_network_changes(state, "test") == ((50.0, "gateway:aa"),)


@pytest.mark.parametrize("mode", ["saved_view", "archive_mode", "pcap"])
def test_saved_archived_and_pcap_views_ignore_the_current_network_filter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str,
) -> None:
    """
    A saved run, an archive and a pcap were not captured on the network that
    this machine is on now, so the current network filter hides none of
    their evidence.

    Parameters:
        mode: what kind of old capture the reader is showing.
    """
    _factory = ModuleFactory()
    monkeypatch.setattr("modules.web_interface.server.time.time", lambda: 2_000_000_000.0)
    reader = repeated_visits(tmp_path)
    if mode == "pcap":
        original_hget = reader.redis.hget.side_effect
        original_hgetall = reader.redis.hgetall.side_effect
        reader.redis.hget.side_effect = lambda key, field: "pcap" if (key, field) == ("analysis", "input_type") else original_hget(key, field)
        reader.redis.hgetall.side_effect = lambda key: {"input_type": "pcap"} if key == "analysis" else original_hgetall(key)
    else:
        setattr(reader, mode, True)
    assert reader.evidence({"range": ["all"], "network": ["current"]})["total"] == 9
