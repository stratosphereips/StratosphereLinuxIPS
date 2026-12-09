"""
Browser tests of how the web interface shows packet timing evidence. They
are skipped when Playwright is not installed.
"""

from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import pytest

from modules.supported_module_names import Modules
from tests.module_factory import ModuleFactory
from tests.unit.modules.beacon_detector.test_repeating_packet_finder import (
    summary,
)


@pytest.mark.parametrize("theme,width", [("light", 360), ("dark", 800)])
def test_packet_timing_evidence_shows_packet_gaps_and_why_it_was_reported(
    theme: str, width: int,
) -> None:
    """Opening a periodic packets evidence must list the selected packets
    with the time gap before each one and their sizes, and explain the decision
    with the numbers the detector saved (interval, matching gaps and packet
    count). A broken packet list must say the gaps cannot be calculated.

    Parameters:
        width: width of the flows pane in pixels.
    """
    factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    module = factory.create_beacon_detector_obj(packet_timing={"enabled": True})
    base = 1_794_160_000
    flow = summary(
        starttime=base + 304, times=[base + i * 30 for i in range(11)] + [base + 304],
        lengths=[124] + [28] * 10 + [52], is_orig=False, service=["ssl"],
    )
    packet_evidence = module.packet_finder.check_packet_timing(flow, "network")
    assert packet_evidence is not None
    record = {
        "id": "packet-gap-test", "evidence_type": packet_evidence["evidence_type"],
        "module": Modules.BEACON_DETECTOR.value, "profile_ip": packet_evidence["source"],
        "description": packet_evidence["description"], "timestamp": packet_evidence["timestamp"],
        "threat_level": packet_evidence["threat"], "confidence": packet_evidence["confidence"],
        "detection_details": {"packet_timing": packet_evidence["details"]},
    }
    group = {
        "uid": flow["record_id"],
        "network_flow": {"uid": flow["uid"], "flow": {
            "saddr": flow["saddr"], "daddr": flow["daddr"], "sport": flow["sport"],
            "dport": flow["dport"], "proto": "tcp", "starttime": base, "dur": 304,
        }},
        "protocol_flows": [{"uid": flow["record_id"], "flow_type": "packet_timing", "flow": flow}],
    }
    assets = Path("modules/web_interface")
    errors: list[str] = []

    def respond(route: Any) -> None:
        """Answers with the real UI files and the flow of the evidence with its packet timing record.

        Parameters:
            route: the request the page made.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        elif path == "/api/evidence/packet-gap-test/flows":
            route.fulfill(json={"items": [group], "linked_uid_count": 1, "next_cursor": None})
        else:
            route.fulfill(status=503, json={"error": "Isolated fixture"})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page(viewport={"width": 1500, "height": 1300})
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.wait_for_function("typeof openEvidence === 'function'")
            page.evaluate("""async ({record,group,theme,width}) => {
                clearTimeout(state.timer);clearTimeout(state.statusTimer);clearInterval(state.titleTimer);
                setTheme(theme);state.activeTab='overview';state.whitelists={evidence_types:[]};
                window.packetFixture=group;window.originalPacketJSON=JSON.stringify(group);
                await openEvidence(record,[record]);
                const flowPane=document.querySelector('.evidence-detail-flows');
                flowPane.style.width=width+'px';
            }""", {"record": record, "group": group, "theme": theme, "width": width})
            pane = page.locator(".evidence-detail-flows")
            card = pane.locator(".protocol-packet_timing")
            assert pane.get_by_role("tab", name="Related Packet timing · 1", exact=True).get_attribute("aria-selected") == "true"
            assert card.locator("h4").inner_text() == "Packet timing"
            assert "Responder → originator" in card.inner_text()
            assert "12 selected packets · 11 gaps" in card.inner_text()
            assert "Packet times (seconds)" not in card.inner_text()
            rows = card.locator(".packet-gap-table tbody tr")
            assert rows.count() == 12
            assert rows.nth(0).locator("td").nth(1).inner_text() == "—"
            assert rows.nth(1).locator("td").nth(1).inner_text() == "30 s"
            assert rows.last.locator("td").nth(1).inner_text() == "4 s"
            assert rows.nth(0).locator("td").last.inner_text() == "124 B"
            assert rows.last.locator("td").last.inner_text() == "52 B"
            assert "2026" in rows.first.locator("time").get_attribute("title")
            assert "2026" not in card.locator(".packet-gap-table").inner_text()
            assert card.locator(".protocol-context").inner_text().startswith("Connection UID: Cpacket")
            decision = pane.locator(".packet-timing-decision")
            assert "30 s" in decision.inner_text()
            assert "90.9%" in decision.inner_text()
            assert "Decision based on 12 selected packets over 304 s" in decision.inner_text()
            assert not decision.locator("details").evaluate("node => node.open")
            decision.get_by_text("More detection details", exact=True).click()
            assert "83.3%" in decision.inner_text()
            assert "28 B" in decision.inner_text()
            assert page.evaluate("JSON.stringify(packetFixture) === originalPacketJSON")
            assert pane.evaluate("node => node.scrollWidth <= node.clientWidth")
            artifact = Path("output/packet-timing-web-validation")
            artifact.mkdir(parents=True, exist_ok=True)
            decision.get_by_text("More detection details", exact=True).click()
            pane.screenshot(path=str(artifact / f"{theme}-{width}.png"))
            page.evaluate("""() => {
                window.packetEdgeCases = [
                    {times:[1000,1000.25,1000.75],lengths:[1,2,3]},
                    {times:'1000,1000.25,1000.75',lengths:'1,2,3'},
                    {times:[1,null,3]}, {times:[3,2,4]}, {times:[1,'bad',3]},
                    {times:[1,false,3]}, {times:[1,-2,3]}, {times:[1,Infinity,3]},
                    {times:Array(257).fill(1)}, {times:[]}, {times:[0]},
                ].map(sample => {
                    const card=protocolFlowCard({flow_type:'packet_timing',flow:sample});
                    return {text:card.textContent,rows:card.querySelectorAll('tbody tr').length};
                });
            }""")
            edge = page.evaluate("packetEdgeCases")
            assert "250 ms" in edge[0]["text"] and "500 ms" in edge[0]["text"]
            assert edge[0]["text"] == edge[1]["text"]
            assert all(item["rows"] == 0 and "gaps cannot be calculated" in item["text"] for item in edge[2:-1])
            assert edge[-1]["rows"] == 1 and "0 gaps" in edge[-1]["text"]
            assert page.evaluate("buildPacketTimingEvidencePanel({evidence_type:'PERIODIC_PACKETS'}) === null")
            assert page.evaluate("""() => {
                const strong=buildPacketTimingEvidencePanel({evidence_type:'SUSPICIOUS_PACKET_HEARTBEAT',
                    detection_details:{packet_timing:{period:300.503,count:12,span:3305.533,support:1,jitter:.001,uniform_size_fraction:1,sent:8}}});
                const grouped=buildPacketTimingEvidencePanel({evidence_type:'PERIODIC_PACKETS',
                    detection_details:{packet_timing:{period:30,mode:'burst-to-burst'}}});
                return strong.textContent.includes('expected TLS port')
                    && strong.textContent.includes('300.503 s')
                    && grouped.textContent.includes('Between packet groups')
                    && formatPacketGap(0.0000001)==='<0.001 ms';
            }""")
            assert not errors, errors
        finally:
            browser.close()


@pytest.mark.parametrize("evidence_type,mode,theme,width", [
    ("LONG_CONNECTION", "missing", "light", 360),
    ("UNKNOWN_PORT", "connection", "dark", 800),
    ("LONG_CONNECTION", "tls", "light", 360),
])
def test_evidence_not_about_packet_timing_does_not_show_packet_samples(
    evidence_type: str, mode: str, theme: str, width: int,
) -> None:
    """The packet timing records linked to a connection must not be shown
    when the open evidence is not about packet timing.

    Parameters:
        evidence_type: an evidence type that does not use packet timing.
        mode: "missing" the connection record is gone, "connection" it is
            there, "tls" it also has a TLS record.
        width: width of the flows pane in pixels.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    flow = summary(kind="ack", times=[1000 + i * 20.48 for i in range(12)], lengths=[0] * 12)
    protocols = [{"uid": f"Cpacket:packet:{index}", "flow_type": "packet_timing",
                  "flow": {**flow, "record_id": f"Cpacket:packet:{index}", "is_orig": index == 0}}
                 for index in range(2)]
    if mode == "tls":
        protocols.append({"uid": "Cpacket", "flow_type": "ssl", "flow": {"type_": "ssl", "server_name": "example.test"}})
    group = {"uid": "Cpacket", "network_flow": None if mode == "missing" else {
        "uid": "Cpacket", "flow": {"saddr": "10.0.0.1", "daddr": "8.8.8.8", "proto": "tcp", "dur": 3300}},
        "protocol_flows": protocols}
    record = {"id": "long-connection", "uid": ["Cpacket"], "evidence_type": evidence_type,
              "module": "conn_analyzer", "description": "Connection took 55 mins", "threat_level": "low"}
    assets = Path("modules/web_interface")
    script = (assets / "app.js").read_text().split("let viewPreferencesTimer = null;", 1)[0]
    errors: list[str] = []

    def respond(route: Any) -> None:
        """Answers with the real UI files and the flow of the evidence with its packet timing records.

        Parameters:
            route: the request the page made.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/style.css", "/slips-logo.png"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        elif path == "/app.js":
            route.fulfill(body=script, content_type="text/javascript")
        elif path == "/api/evidence/long-connection/flows":
            route.fulfill(json={"items": [group], "linked_uid_count": 1})
        else:
            route.fulfill(json={})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page(viewport={"width": 1500, "height": 1300})
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.evaluate("""async ({record,theme,width}) => {
                setTheme(theme);state.activeTab='overview';state.whitelists={evidence_types:[]};
                await openEvidence(record,[record]);
                document.querySelector('.evidence-detail-flows').style.width=width+'px';
            }""", {"record": record, "theme": theme, "width": width})
            pane = page.locator(".evidence-detail-flows")
            assert pane.locator(".packet-timing-context").count() == 0
            assert "Packet timing" not in pane.inner_text()
            assert "20.48 s" not in pane.inner_text()
            assert pane.locator(".protocol-packet_timing").count() == 0
            assert pane.get_by_role("tab", name="Related Packet timing", exact=False).count() == 0
            assert pane.locator(".packet-timing-decision").count() == 0
            if mode == "missing":
                assert "full connection record is unavailable" in pane.inner_text()
                assert pane.get_by_role("tab").count() == 0
                assert pane.locator(".flow-related-count").count() == 0
            else:
                tab = pane.get_by_role("tab", name="Related SSL · 1" if mode == "tls" else "conn · flow", exact=True)
                assert tab.get_attribute("aria-selected") == "true"
                if mode == "tls":
                    assert pane.locator(".flow-related-count").inner_text() == "1 related protocol record"
                else:
                    assert pane.locator(".flow-related-count").count() == 0
            primary = page.evaluate("""group => {
                const mixed={...group,protocol_flows:[{flow_type:'ssl',flow:{server_name:'example.test'}},
                    ...group.protocol_flows.filter(item => item.flow_type==='packet_timing')]};
                const card=buildFlowCard(mixed,1,1,null,{evidence_type:'PERIODIC_PACKETS'});
                return {tab:card.querySelector('[role=tab][aria-selected=true]').textContent,
                    context:card.querySelectorAll('.packet-timing-context').length};
            }""", group)
            assert primary == {"tab": "Related Packet timing · 2", "context": 0}
            assert not errors, errors
        finally:
            browser.close()
