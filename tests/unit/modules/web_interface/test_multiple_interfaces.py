"""Tests of the web interface when Slips captures two interfaces at once."""

import json
import sqlite3
from pathlib import Path

import pytest

from modules.web_interface.history import connect_history
from modules.web_interface.server import RunDataReader
from slips_files.core.database.sqlite_db.host_profiles import HostProfileStore
from tests.module_factory import ModuleFactory
from tests.unit.modules.web_interface.test_server import _create_reader_of_a_run_that_changed_network

NOW = 2_000_000_000.0
HOST = "192.168.1.22"


def create_reader_of_two_interfaces(tmp_path: Path, legacy: bool = False, shared: bool = False) -> tuple[RunDataReader, dict]:
    """
    Returns a reader of a run that captures eth0 and wlan_ap0. The same host
    IP has evidence, alerts and flows on both interfaces, from before and
    from after each interface connected to its current network.

    eth0 connected 600 seconds ago and wlan_ap0 200 seconds ago. There is
    also one evidence of a guest network and one that has no interface.

    Parameters:
        tmp_path: where the sqlite files of the test are created.
        legacy: True leaves the interface names out of the run info in
            redis, as older runs did.
        shared: True puts both interfaces on the same router.

    Returns:
        (the reader, the network state of each interface). Changing a state
        changes what the reader sees.
    """
    reader = _create_reader_of_a_run_that_changed_network(tmp_path)
    states = {
        "eth0": {"interface": "eth0", "connected": True, "changed_at": NOW - 600,
                 "gateway_mac": "aa:bb:cc:dd:ee:01", "local_network": "192.168.1.0/24"},
        "wlan_ap0": {"interface": "wlan_ap0", "connected": True, "changed_at": NOW - 200,
                     "gateway_mac": "aa:bb:cc:dd:ee:01" if shared else "aa:bb:cc:dd:ee:02",
                     "local_network": "192.168.1.0/24"},
    }
    analysis = {"input_type": "interface", "output_dir": str(reader.output_dir)}
    if not legacy:
        analysis["interface"] = ",".join(states)
    reader.redis.hgetall.side_effect = lambda key: analysis if key == "analysis" else {n: json.dumps(s) for n, s in states.items()} if key == "network_states" else {}
    reader.redis.hget.side_effect = lambda key, field: json.dumps(states.get(field, {})) if key == "network_states" else analysis.get(field) if key == "analysis" else "123" if (key, field) == ("PIDs", "main") else None
    with sqlite3.connect(reader.sqlite_path) as connection, connect_history(reader.history_path) as history:
        for table in ("flows", "evidence", "alerts", "evidence_flows", "alert_evidence"):
            connection.execute(f"DELETE FROM {table}")
        history.execute("DELETE FROM flow_index")
        for identifier, iface, stamp in [
            ("eth-earlier", "eth0", NOW-400), ("eth-new", "eth0", NOW-50),
            ("ap-earlier", "wlan_ap0", NOW-400), ("ap-new", "wlan_ap0", NOW-50),
            ("guest", "wlan_ap0", NOW-50), ("unknown", "default", NOW-50),
        ]:
            identity = HostProfileStore.build_network_id(states[iface], "") if iface in states else ""
            if identifier == "guest":
                identity = "gateway:aa:bb:cc:dd:ee:03"
            data = json.dumps({"interface": iface, "detection_provenance": {"network_id": identity}})
            connection.execute("INSERT INTO evidence VALUES (?,?,?,'tw','high','SCAN','arp','scan',1,?,2,0)", (identifier, stamp, HOST, data))
            connection.execute("INSERT INTO alerts VALUES (?,?,?,'malicious',5)", (identifier, HOST, stamp))
            connection.execute("INSERT INTO alert_evidence VALUES (?,?)", (identifier, identifier))
            if identifier not in {"guest", "unknown"}:
                flow = json.dumps({"saddr": HOST, "daddr": "8.8.8.8", "starttime": stamp, "interface": iface, "proto": "tcp"})
                connection.execute("INSERT INTO flows VALUES (?,?,'benign')", (identifier, flow))
                connection.execute("INSERT INTO evidence_flows VALUES (?,?)", (identifier, identifier))
                history.execute("INSERT INTO flow_index VALUES (?,1,?,?,'8.8.8.8','tcp','',100,2,1,'benign')", (identifier, stamp, HOST))
    return reader, states


@pytest.mark.parametrize(
    "legacy,shared,group",
    [
        (False, False, ""),
        (False, False, "host_type"),
        (True, False, ""),
        (False, True, ""),
    ],
    ids=["two_routers", "two_routers_grouped", "old_run", "same_router"],
)
@pytest.mark.parametrize("network,expected", [("current", 4), ("connection", 3)])
def test_each_interface_is_filtered_by_its_own_connection_start(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, legacy: bool, shared: bool, group: str, network: str, expected: int) -> None:
    """
    wlan_ap0 connected later than eth0. The connection filter hides what
    wlan_ap0 captured before it connected, without hiding what eth0 captured
    at that same time. Evidence, alerts, the host and its flows all count
    the same records.

    Parameters:
        legacy: the run info has no interface names, as in older runs.
        shared: both interfaces are on the same router.
        group: how the evidence list is grouped, "" is a flat list.
        network: "current" shows all the evidence of the networks that the
            interfaces are on, "connection" only since each one connected.
        expected: number of evidence, alerts and flows that are shown.
    """
    _factory = ModuleFactory()
    monkeypatch.setattr("modules.web_interface.server.time.time", lambda: NOW)
    reader, _ = create_reader_of_two_interfaces(tmp_path, legacy, shared)
    query = {"range": ["all"], "network": [network], "limit": ["100"]}
    payload = reader.evidence({**query, **({"group": [group]} if group else {})})
    assert payload.get("matching_total", payload["total"]) == expected
    assert reader.alerts(query)["total"] == expected
    host = reader.host(HOST, query)
    assert host["evidence_count"] == host["alert_count"] == expected
    assert reader.flows_for_host(HOST, query)["total"] == expected
    # the network filter of one request is not applied to the next one
    all_evidence = reader.evidence({"range": ["all"], "limit": ["100"]})
    assert all_evidence["total"] == 6


@pytest.mark.parametrize("selection,expected", [
    ({"interface": ["eth0"]}, {"eth-earlier", "eth-new"}),
    ({"interface": ["wlan_ap0"]}, {"ap-new"}),
    ({"network_id": ["gateway:aa:bb:cc:dd:ee:02"]}, {"ap-new"}),
    ({"interface": ["absent"]}, set()),
    ({"network_id": ["unknown-network"]}, set()),
])
def test_selected_interface_or_network_shows_only_its_own_evidence_and_flows(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, selection: dict, expected: set[str]) -> None:
    """
    Choosing one interface or one network shows only what was captured on
    it since it connected, even though the same host IP is on both
    interfaces. An interface or a network that Slips doesn't know shows
    nothing.

    Parameters:
        selection: the interface or network chosen in the page.
        expected: ids of the evidence and uids of the flows that are shown.
    """
    _factory = ModuleFactory()
    monkeypatch.setattr("modules.web_interface.server.time.time", lambda: NOW)
    reader, _ = create_reader_of_two_interfaces(tmp_path, legacy=True)
    query = {"range": ["connection"], **selection}
    assert {item["id"] for item in reader.evidence(query)["items"]} == expected
    assert {item["uid"] for item in reader.flows_for_host(HOST, query)["items"]} == expected


def test_reconnecting_one_interface_keeps_the_connection_of_the_other(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    When wlan_ap0 disconnects and connects again, what it captured before
    is no longer part of its connection. eth0 never disconnected, so its
    connection still starts where it did and keeps all its evidence.
    """
    _factory = ModuleFactory()
    monkeypatch.setattr("modules.web_interface.server.time.time", lambda: NOW)
    reader, states = create_reader_of_two_interfaces(tmp_path)
    query = {"range": ["connection"]}
    assert reader.evidence(query)["total"] == 3
    states["wlan_ap0"]["connected"] = False
    assert reader.evidence(query)["total"] == 2
    states["wlan_ap0"].update(connected=True, changed_at=NOW-10)
    assert reader.evidence(query)["total"] == 2
    assert reader._get_current_connection_start() == NOW-600


@pytest.mark.parametrize("is_ap_connected", [True, False])
def test_all_range_shows_everything_the_selected_interface_captured(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, is_ap_connected: bool) -> None:
    """
    Choosing an interface with the "all" range shows all the evidence and
    flows captured on it, also from the networks it was on before, and also
    when the interface is disconnected now.

    Parameters:
        is_ap_connected: whether wlan_ap0 is connected when the page asks.
    """
    _factory = ModuleFactory()
    monkeypatch.setattr("modules.web_interface.server.time.time", lambda: NOW)
    reader, states = create_reader_of_two_interfaces(tmp_path)
    states["wlan_ap0"]["connected"] = is_ap_connected
    query = {"range": ["all"], "interface": ["wlan_ap0"]}
    assert {item["id"] for item in reader.evidence(query)["items"]} == {"ap-earlier", "ap-new", "guest"}
    assert reader.flows_for_host(HOST, query)["total"] == 2


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_browser_interface_and_network_selectors_filter_the_evidence_list(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, theme: str) -> None:
    """
    In the page, choosing an interface or a network in the header reloads
    the evidence list with that choice only, and keeps the other filters of
    the list as they were. Needs Playwright and Chrome, skipped without them.

    Parameters:
        theme: color theme of the page.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    from urllib.parse import parse_qs, unquote, urlparse
    monkeypatch.setattr("modules.web_interface.server.time.time", lambda: NOW)
    reader, states = create_reader_of_two_interfaces(tmp_path, legacy=True)
    assets = Path("modules/web_interface")
    networks = [{**s, "name": "Uplink" if n == "eth0" else "Test AP",
                 "network_id": HostProfileStore.build_network_id(s, ""),
                 "connection_start": s["changed_at"],
                 "host_addresses": {"ipv4": ["192.168.1.170" if n == "eth0" else "192.168.12.1"], "ipv6": []}}
                for n, s in states.items()]
    aggregate = {"interface": "eth0,wlan_ap0", "connected": True, "networks": networks,
                 "host_addresses": {"ipv4": ["192.168.1.170", "192.168.12.1"], "ipv6": []}}
    identity = {"input_type": "interface", "interface": "eth0,wlan_ap0", "network_filter_supported": True,
                "network_scope_version": 3, "current_networks": networks, "current_network": aggregate,
                "current_network_start": NOW-600, "review_actions": True}
    errors = []
    queries = []

    def respond(route: object) -> None:
        """Serve browser assets and real multi-interface data queries.

        Parameters:
            route: Playwright route to fulfill.
        """
        parsed = urlparse(route.request.url)
        query = parse_qs(parsed.query)
        path = parsed.path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        elif path == "/api/identity":
            route.fulfill(json=identity)
        elif path == "/api/overview":
            route.fulfill(json={"run": {"state": "running", "input_type": "interface", "interface": "eth0,wlan_ap0", "output_dir": "output/test-ap"},
                                "network_states": networks, "host_addresses": aggregate["host_addresses"],
                                "counts": {"hosts": 1, "evidence": 4}, "modules": [], "system": {}})
        elif path == "/api/evidence":
            queries.append(query)
            route.fulfill(json=reader.evidence(query))
        elif path == "/api/hosts":
            route.fulfill(json=reader.hosts(query))
        elif path == "/api/alerts":
            route.fulfill(json=reader.alerts(query))
        elif path.startswith("/api/hosts/"):
            route.fulfill(json=reader.host(unquote(path.split("/")[3]), query))
        elif path == "/api/host-names":
            route.fulfill(json={"names": {}})
        elif path == "/api/archives":
            route.fulfill(json={"items": []})
        else:
            route.fulfill(json={"items": [], "total": 0})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page(viewport={"width": 1600, "height": 1000})
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.wait_for_function("state.networkScopeVersion === 3 && state.overview !== null")
            page.evaluate("""theme => { setTheme(theme); clearTimeout(state.timer); clearTimeout(state.statusTimer); }""", theme)
            assert page.locator("#network-selection").input_value() == "current"
            assert page.locator("#network-selection option:checked").inner_text() == "All active networks"
            assert page.locator("#network-states .network-state").count() == 2
            assert "Uplink" in page.locator("#run-meta").inner_text()
            assert "Test AP" in page.locator("#run-meta").inner_text()
            assert "192.168.12.1" in page.locator("#run-addresses").inner_text()
            page.locator('.section-link[data-section="detections"]').click()
            page.locator('.tab[data-tab="evidence"]').click()
            page.wait_for_function("byId('evidence-count').textContent === '3 records'")
            page.evaluate("""() => { byId('evidence-threat').value='low_or_more'; byId('evidence-view').value='grouped'; }""")
            page.locator("#evidence-filter-button").click()
            page.locator("#interface-selection").select_option("eth0")
            page.wait_for_function("byId('evidence-count').textContent === '2 records'")
            assert page.locator("#evidence-threat").input_value() == "low_or_more"
            assert page.locator("#evidence-view").input_value() == "grouped"
            assert queries[-1]["interface"] == ["eth0"]
            assert queries[-1]["range"] == ["connection"]
            assert "from" not in queries[-1]
            page.locator("#interface-selection").select_option("wlan_ap0")
            page.wait_for_function("byId('evidence-count').textContent === '1 records'")
            page.locator("#interface-selection").select_option("")
            page.locator("#network-selection").select_option(networks[1]["network_id"])
            page.wait_for_function("byId('evidence-count').textContent === '1 records'")
            assert queries[-1]["network_id"] == [networks[1]["network_id"]]
            page.locator("#network-selection").select_option("current")
            page.wait_for_function("byId('evidence-count').textContent === '3 records'")
            assert not errors, errors
        finally:
            browser.close()


@pytest.mark.parametrize("iface,identity,timestamp,expected", [
    ("eth0", "", NOW-400, True), ("wlan_ap0", "", NOW-400, False),
    ("wlan_ap0", "", NOW-50, True), ("", "", NOW-50, False),
    ("", "gateway:aa:bb:cc:dd:ee:02", NOW-50, True),
    ("eth0", "gateway:aa:bb:cc:dd:ee:02", NOW-50, False),
])
def test_p2p_message_is_shown_only_in_the_connection_of_its_own_interface(tmp_path: Path, iface: str, identity: str, timestamp: float, expected: bool) -> None:
    """
    A P2P message is part of the current connection when it arrived on an
    interface after that interface connected, or when it names the network
    of an interface. A message with no interface and no network is not
    shown, because it could be from any of the two.

    Parameters:
        iface: interface saved with the message, "" when it has none.
        identity: network id saved with the message, "" when it has none.
        timestamp: when the message arrived.
        expected: whether the message is shown.
    """
    _factory = ModuleFactory()
    reader, _ = create_reader_of_two_interfaces(tmp_path)
    scoped = reader._get_reader_for_requested_networks({"network": ["connection"]})
    events = [{"timestamp": timestamp, "interface": iface, "network_id": identity}]
    assert bool(scoped._filter_p2p_records_by_selected_networks(events)) is expected


@pytest.mark.parametrize(
    "is_protocol_flow,extra_link",
    [
        (False, None),
        (True, None),
        (False, "ap-new"),
        (False, "missing-flow"),
    ],
)
def test_old_evidence_gets_its_interface_from_its_flows_only_when_they_agree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, extra_link: str | None, is_protocol_flow: bool) -> None:
    """
    Evidence of older versions has no interface saved in it. It is shown
    under the interface of its flows, but only when all its flows are still
    stored and were captured on the same interface.

    Parameters:
        is_protocol_flow: the flow of the evidence is in the altflows table
            (ARP, DNS, ...) instead of the flows table.
        extra_link: uid of a second flow of the evidence: one of the other
            interface, one that is not stored anymore, or None.
    """
    _factory = ModuleFactory()
    monkeypatch.setattr("modules.web_interface.server.time.time", lambda: NOW)
    reader, _ = create_reader_of_two_interfaces(tmp_path)
    with sqlite3.connect(reader.sqlite_path) as connection:
        if is_protocol_flow:
            connection.execute("INSERT INTO altflows SELECT uid,flow FROM flows WHERE uid='eth-new'")
            connection.execute("DELETE FROM flows WHERE uid='eth-new'")
        connection.execute("UPDATE evidence SET data='{}' WHERE evidence_id='eth-new'")
        if extra_link:
            connection.execute("INSERT INTO evidence_flows VALUES ('eth-new',?)", (extra_link,))
    query = {"network": ["connection"], "range": ["all"], "interface": ["eth0"]}
    ids = {item["id"] for item in reader.evidence(query)["items"]}
    assert ("eth-new" in ids) is (extra_link is None)
    assert "eth-earlier" in ids


@pytest.mark.parametrize("query,visible", [
    ({"range": ["all"], "network": ["current"]}, True),
    ({"range": ["connection"]}, False),
    ({"range": ["all"], "network": ["current"], "interface": ["eth0"]}, False),
])
def test_evidence_of_an_older_capture_interface_stays_in_its_network(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, query: dict, visible: bool) -> None:
    """
    Evidence that was captured on this network through an interface that
    Slips doesn't capture anymore is still shown with the network. It is
    not part of the current connection or of the interface that captures
    the network now.

    Parameters:
        query: the filter of the request.
        visible: whether the evidence of the older interface is shown.
    """
    _factory = ModuleFactory()
    monkeypatch.setattr("modules.web_interface.server.time.time", lambda: NOW)
    reader, _ = create_reader_of_two_interfaces(tmp_path)
    with sqlite3.connect(reader.sqlite_path) as connection:
        payload = {"interface": "old_capture_nic", "detection_provenance": {"network_id": "gateway:aa:bb:cc:dd:ee:01"}}
        connection.execute("UPDATE evidence SET data=? WHERE evidence_id='eth-new'", (json.dumps(payload),))
    ids = {item["id"] for item in reader.evidence(query)["items"]}
    assert ("eth-new" in ids) is visible


def test_alert_is_shown_in_the_connection_that_its_evidence_belongs_to(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    An alert is part of the current connection when its evidence is. A new
    alert whose evidence is from before the interface connected is not, and
    neither is an alert without evidence: it has no interface, so it could
    be from any of the two.
    """
    _factory = ModuleFactory()
    monkeypatch.setattr("modules.web_interface.server.time.time", lambda: NOW)
    reader, _ = create_reader_of_two_interfaces(tmp_path)
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.executemany(
            "INSERT INTO alerts VALUES (?,?,?,'malicious',5)",
            [
                ("alert-of-new-evidence", HOST, NOW - 50),
                ("alert-of-old-evidence", HOST, NOW - 50),
                ("alert-without-evidence", HOST, NOW - 50),
            ],
        )
        connection.executemany(
            "INSERT INTO alert_evidence VALUES (?,?)",
            [
                ("alert-of-new-evidence", "eth-new"),
                ("alert-of-old-evidence", "ap-earlier"),
            ],
        )
    shown_alerts = reader.alerts({"range": ["all"], "network": ["connection"], "limit": ["100"]})
    assert {alert["alert_id"] for alert in shown_alerts["items"]} == {
        "eth-earlier",
        "eth-new",
        "ap-new",
        "alert-of-new-evidence",
    }
