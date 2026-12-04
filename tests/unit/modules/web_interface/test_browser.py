"""Optional Chrome checks for the real web interface, with isolated API data."""

import json
import sqlite3
from contextlib import suppress
from pathlib import Path
from typing import Any
from types import SimpleNamespace
from urllib.parse import parse_qs, unquote, urlparse
from unittest.mock import Mock, patch

import pytest

from modules.web_interface.server import RunDataReader
from slips_files.common.mac import classify_mac
from slips_files.core.database.sqlite_db.host_profiles import HostProfileStore
from tests.module_factory import ModuleFactory
from tests.unit.modules.web_interface.test_server import _network_scope_reader, _group_records_reader, _record_types_reader
from modules.web_interface.history import connect_history, HistoryCollector
from modules.supported_module_names import Modules
from slips_files.common.slips_utils import utils


def test_alert_origin_badges_require_linked_peer_evidence() -> None:
    """Show P2P origins on individual alerts only when their evidence warrants it."""
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    script = (assets / "app.js").read_text().split("let viewPreferencesTimer = null;", 1)[0]
    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page()
            page.route("**/*", lambda route: route.fulfill(body=script, content_type="text/javascript") if urlparse(route.request.url).path == "/app.js" else route.fulfill(path=str(assets / ("index.html" if urlparse(route.request.url).path == "/" else urlparse(route.request.url).path[1:]))))
            page.goto("http://slips.test/")
            badges = page.evaluate("""() => {
              const examples=[
                {evidence_types:[{type:'UNKNOWN_PORT',count:1}]},
                {evidence_types:[{type:'UNKNOWN_PORT',count:1},{type:'P2P_REPORT',count:1}]},
                {evidence:[{evidence_type:'MALICIOUS_IP_FROM_P2P_NETWORK'}]},
                {evidence:[{record_type:'P2P_REPORT',evidence_type:'ARP_SCAN'}]},
              ];
              return examples.map((alertRecord,index)=>{
                state.alertsWorkspace.items=[{alert_id:`alert-${index}`,alert_time:Date.now()/1000,evidence_count:2,...alertRecord}];
                renderAlertTimeline();
                return document.querySelector('#alerts-list .p2p-origin')?.textContent || null;
              });
            }""")
            assert badges == [None, "Includes P2P", "Includes P2P", "Includes P2P"]
        finally:
            browser.close()


def test_browser_title_updates_only_alerts_from_existing_heartbeat() -> None:
    """Keep the browser title live outside Overview without other count requests."""
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    script = (assets / "app.js").read_text().split("let viewPreferencesTimer = null;", 1)[0]
    count: int | None = 7
    requests: list[str] = []

    def respond(route: Any) -> None:
        """Return only the heartbeat's alert counter alongside real UI assets.

        Parameters:
            route: Intercepted browser request.
        """
        url = urlparse(route.request.url)
        if url.path in {"/", "/style.css", "/slips-logo.png"}:
            route.fulfill(path=str(assets / ("index.html" if url.path == "/" else url.path[1:])))
        elif url.path == "/app.js":
            route.fulfill(body=script, content_type="text/javascript")
        else:
            requests.append(url.path)
            assert url.path == "/api/identity"
            assert parse_qs(url.query)["title_alerts"] == ["1"]
            route.fulfill(json={"alert_count": count, "network_filter_supported": False,
                                "review_actions": True, "backend_status": {"connected": True}})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page()
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.evaluate("""() => {
                state.activeTab='metadata';state.networkOnly=false;
                byId('run-name').textContent='sebas-en0';
                loadArchiveCatalog=async()=>{};scheduleBackendStatusPoll=()=>{};
            }""")
            for count in [7, 0, 1, None]:
                page.evaluate("() => pollBackendStatus()")
                expected = "1 alert" if count in (1, None) else f"{count} alerts"
                assert page.title() == f"Slips ({expected}) · sebas-en0"
            count = 9
            page.evaluate("Object.defineProperty(document,'hidden',{configurable:true,value:true})")
            page.evaluate("() => pollBackendStatus()")
            assert page.title() == "Slips (9 alerts) · sebas-en0"
            assert requests == ["/api/identity"] * 5
            assert page.locator(".tabs .badge").count() == 0
        finally:
            browser.close()


@pytest.mark.parametrize("change_filter", [False, True])
def test_title_uses_overview_selection_and_rejects_stale_heartbeat(change_filter: bool) -> None:
    """Keep a connection's older open alert visible despite a late heartbeat.

    Parameters:
        change_filter: Also switch time range while a response is pending.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    script = (assets / "app.js").read_text().split("let viewPreferencesTimer = null;", 1)[0]
    connection_count = 1
    pending: list[Any] = []
    errors: list[str] = []
    queries: list[dict[str, list[str]]] = []

    def respond(route: Any) -> None:
        """Emulate an older open alert and hold one heartbeat for a race.

        Parameters:
            route: Isolated browser request.
        """
        url = urlparse(route.request.url)
        if url.path in {"/", "/style.css", "/slips-logo.png"}:
            route.fulfill(path=str(assets / ("index.html" if url.path == "/" else url.path[1:])))
        elif url.path == "/app.js":
            route.fulfill(body=script, content_type="text/javascript")
        else:
            query = parse_qs(url.query)
            queries.append(query)
            if url.path == "/api/identity":
                pending.append(route)
            else:
                assert url.path == "/api/alerts"
                count = connection_count if query["range"] == ["connection"] else 0
                payload = {"items": [], "total": count, "full_total": connection_count, "open_total": connection_count}
                if query.get("group") == ["host"]:
                    payload.update(total=int(count > 0), matching_total=count)
                route.fulfill(json=payload)

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page()
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.evaluate("""() => {
                state.activeTab='overview';state.networkOnly=false;state.networkScopeVersion=3;
                byId('run-name').textContent='sebas-en0';byId('alerts-range').value='connection';
                loadArchiveCatalog=async()=>{};scheduleBackendStatusPoll=()=>{};
            }""")
            page.evaluate("void pollBackendStatus()")
            page.wait_for_function("state.requests.has('backendStatus')")
            if change_filter:
                page.locator("#alerts-range").evaluate("element => element.value='live'")
            page.evaluate("""async () => {
                state.overviewAlertQuery=overviewAlertGroupsPath();
                await loadOverviewAlertGroups(state.overviewAlertQuery);
                renderOverviewStatus({counts:{alerts:1}});
            }""")
            expected = 0 if change_filter else 1
            assert page.title() == f"Slips ({expected} {'alert' if expected == 1 else 'alerts'}) · sebas-en0"
            assert ("1 alert across 1 host" if expected else "No alerts match") in page.locator("#overview-status").inner_text()
            assert len(pending) == 1
            assert queries[0]["range"] == ["connection"]
            assert queries[0]["network"] == ["connection"]
            assert queries[0]["review"] == ["open"]
            pending.pop().fulfill(json={"alert_count": 1 if change_filter else 0,
                "network_filter_supported": False, "review_actions": True})
            page.wait_for_function("!state.requests.has('backendStatus')")
            assert page.title() == f"Slips ({expected} {'alert' if expected == 1 else 'alerts'}) · sebas-en0"
            page.evaluate("""() => {
                byId('alerts-range').value='connection';byId('alerts-search').value='known host';
                state.alertsWorkspace.severity='medium_or_more';byId('alerts-review').value='in_review';
                state.interfaceSelection='wlan0';state.networkFilterSupported=true;
                void pollBackendStatus();
            }""")
            page.wait_for_function("state.requests.has('backendStatus')")
            page.wait_for_timeout(20)
            assert len(pending) == 1
            assert queries[-1]["search"] == ["known host"]
            assert queries[-1]["review"] == ["in_review"]
            assert queries[-1]["threat"] == ["medium_or_more"]
            assert queries[-1]["interface"] == ["wlan0"]
            pending.pop().fulfill(json={"alert_count": None})
            page.wait_for_function("!state.requests.has('backendStatus')")
            connection_count = 3
            for grouping in ("host", "individual"):
                page.evaluate("""async grouping => {
                    byId('alerts-range').value='connection';state.networkScopeVersion=3;state.alertsWorkspace.grouping=grouping;
                    await loadAlerts();
                }""", grouping)
                assert page.title() == "Slips (3 alerts) · sebas-en0"
            assert not errors, errors
        finally:
            browser.close()


@pytest.mark.parametrize("mode,theme,width", [("individual", "light", 1500), ("host", "dark", 1500), ("individual", "dark", 390)])
def test_quick_evidence_review_and_ignore(mode: str, theme: str, width: int) -> None:
    """Review individual rows without opening them, and recover ignored records.

    Parameters:
        mode: Individual rows or records inside a selected host group.
        theme: Color theme.
        width: Available browser width.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    script = (assets / "app.js").read_text().split("let viewPreferencesTimer = null;", 1)[0]
    records = [{"id": identifier, "profile_ip": "192.0.2.20", "evidence_type": "UNKNOWN_PORT",
                "module": "conn_analyzer", "timestamp": 1700000000, "threat_level": "high",
                "confidence": 1, "flow_count": 0, "alert_ids": [], "description": identifier,
                "review_status": "unreviewed", "review_note": "Keep this note", "ignored": False}
               for identifier in ("quick-a", "quick-b")]
    group = {**records[0], "id": "host:192.0.2.20", "evidence_count": 2}
    saved: list[dict[str, Any]] = []
    flow_requests: list[str] = []
    errors: list[str] = []
    fail = False

    def respond(route: Any) -> None:
        """Serve shipped assets and durable per-record decisions in isolation.

        Parameters:
            route: Intercepted browser request.
        """
        url = urlparse(route.request.url)
        if url.path in {"/", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if url.path == "/" else "style.css")))
        elif url.path == "/app.js":
            route.fulfill(body=script, content_type="text/javascript")
        elif url.path == "/api/evidence-review":
            change = route.request.post_data_json
            if fail:
                route.fulfill(status=500, json={"error": "Review write failed"})
                return
            saved.append(change)
            record = next(item for item in records if item["id"] == change["id"])
            if change["action"] == "ignore":
                record["ignored"] = change["ignored"]
                result = {"id": record["id"], "ignored": record["ignored"]}
            else:
                record["review_status"] = change["status"]
                result = {"id": record["id"], "status": record["review_status"], "note": record["review_note"]}
            route.fulfill(json=result)
        elif url.path == "/api/evidence":
            query = parse_qs(url.query)
            ignored_only = query.get("review") == ["ignored"]
            items = [item for item in records if item["ignored"] == ignored_only]
            rows = [{**group, "evidence_count": len(items)}] if query.get("group") and items else items
            route.fulfill(json={"items": rows, "total": len(rows), "matching_total": len(items),
                                "page_size": len(rows), "next_cursor": None})
        elif url.path.endswith("/flows"):
            flow_requests.append(url.path)
            route.fulfill(json={"items": [], "total": 0, "linked_uid_count": 0, "next_cursor": None})
        elif url.path == "/api/host-names":
            route.fulfill(json={"names": {}})
        else:
            route.fulfill(status=503, json={"error": "Isolated quick review fixture"})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page(viewport={"width": width, "height": 1000})
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.evaluate("""async ({mode,theme,group}) => {
                setTheme(theme);state.activeTab='evidence';state.reviewAvailable=true;
                state.networkOnly=false;state.deviceView=false;state.hideExcluded=false;
                document.querySelectorAll('.panel').forEach(node=>node.classList.toggle('active',node.id==='evidence'));
                document.body.classList.add('evidence-active');
                byId('evidence-view').value=mode;byId('evidence-range').value='all';
                if(mode!=='individual') state.evidenceWorkspace.group=group;
                await loadEvidence();if(mode!=='individual') await loadEvidenceGroupRecords(true);
            }""", {"mode": mode, "theme": theme, "group": group})
            actions = page.locator('.evidence-quick-actions[data-evidence-id="quick-a"]').first
            assert actions.locator("button").all_text_contents() == ["Ignore", "FP", "TP"]
            if mode != "individual":
                assert page.locator("#evidence-table .evidence-quick-actions").count() == 0
            actions.get_by_role("button", name="FP", exact=True).click()
            page.wait_for_function("state.evidenceReviewPending.size===0")
            assert saved[-1] == {"action": "review", "id": "quick-a", "status": "false_positive"}
            assert actions.get_by_role("button", name="FP", exact=True).get_attribute("aria-pressed") == "true"
            assert flow_requests == []
            fail = True
            actions.get_by_role("button", name="TP", exact=True).click()
            page.wait_for_function("state.evidenceReviewPending.size===0")
            assert records[0]["review_status"] == "false_positive"
            assert actions.get_by_role("button", name="TP", exact=True).is_enabled()
            assert "Review write failed" in page.locator("#toast").inner_text()
            fail = False
            actions.get_by_role("button", name="TP", exact=True).focus()
            page.keyboard.press("Enter")
            page.wait_for_function("state.evidenceReviewPending.size===0")
            assert records[0]["review_status"] == "true_positive"
            assert flow_requests == []
            assert records[0]["review_note"] == "Keep this note"
            actions.locator("xpath=ancestor::tr").locator("td").first.click()
            page.wait_for_selector(".evidence-detail-banner .evidence-quick-actions")
            page.locator('.evidence-quick-actions[data-evidence-id="quick-b"]').first.get_by_role("button", name="Ignore", exact=True).click()
            page.wait_for_function("state.evidenceReviewPending.size===0")
            assert page.evaluate("state.evidenceDetail.record.id") == "quick-a"
            assert page.evaluate("state.evidenceDetail.records.map(item=>item.id)") == ["quick-a"]
            assert page.locator('[data-evidence-step="1"]').is_disabled()
            page.evaluate("""async () => {
                await saveReviewChange('evidence',{action:'ignore',id:'quick-b',ignored:false});
                await refreshAfterReview('evidence',true);
            }""")
            page.locator(".evidence-detail-banner .evidence-quick-actions").get_by_role("button", name="Ignore", exact=True).click()
            page.wait_for_function("state.evidenceReviewPending.size===0")
            assert page.locator('.evidence-quick-actions[data-evidence-id="quick-a"]').count() == 0
            assert records[0]["ignored"] and records[0]["review_status"] == "true_positive"
            if mode != "individual":
                assert page.evaluate("state.evidenceWorkspace.group.id") == group["id"]
            page.evaluate("""async () => {byId('evidence-review').value='ignored';await loadEvidence();
                if(state.evidenceWorkspace.group) await loadEvidenceGroupRecords(true);} """)
            actions.get_by_role("button", name="Unignore", exact=True).click()
            page.wait_for_function("state.evidenceReviewPending.size===0")
            assert records[0]["ignored"] is False
            assert all(change["action"] != "delete" for change in saved)
            assert not errors, errors
            page.evaluate("""async () => {byId('evidence-review').value='all';await loadEvidence();
                if(state.evidenceWorkspace.group) await loadEvidenceGroupRecords(true);} """)
            page.screenshot(path=f"output/evidence-quick-{mode}-{theme}-{width}.png")
            page.evaluate("""record => {
                const fixture=document.createElement('div');fixture.id='quick-card-fixture';
                fixture.append(evidenceCard(record,[record],true));byId('evidence').append(fixture);
            }""", records[1])
            card = page.locator("#quick-card-fixture")
            assert card.locator("button button").count() == 0
            previous_flows = len(flow_requests)
            card.get_by_role("button", name="FP", exact=True).click()
            page.wait_for_function("state.evidenceReviewPending.size===0")
            assert len(flow_requests) == previous_flows
            assert records[1]["review_status"] == "false_positive"
            page.evaluate("""record => {
                state.reviewAvailable=false;byId('quick-card-fixture').replaceChildren(evidenceQuickActions(record));
            }""", records[1])
            assert card.locator("button:disabled").count() == 3
        finally:
            browser.close()


@pytest.mark.parametrize("theme,width", [("light", 1100), ("dark", 390)])
def test_legacy_https_new_server_text_is_readable_without_rewriting_evidence(
    theme: str, width: int,
) -> None:
    """Render old HTTPS text plainly while preserving exact saved evidence.

    Parameters:
        theme: Browser theme.
        width: Available evidence inspector width.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    errors: list[str] = []
    record = {
        "id": "old-https", "evidence_type": "ANOMALOUS_FLOW",
        "module": "anomaly_detection_https", "profile_ip": "192.168.1.26",
        "timestamp": 1794067982, "threat_level": "low", "confidence": 0.5356,
        "description": "HTTPS anomaly: type=flow; confidence=low (0.536); reason=New Server; "
                       "value=files.pythonhosted.org; why=not seen before in this host baseline.",
    }

    def respond(route: Any) -> None:
        """Serve shipped assets and an isolated historical record's flow page.

        Parameters:
            route: Browser request to fulfill.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        elif path == "/api/evidence/old-https/flows":
            route.fulfill(json={"items": [], "linked_uid_count": 0, "next_cursor": None})
        else:
            route.fulfill(status=503, json={"error": "Isolated HTTPS fixture"})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page(viewport={"width": width, "height": 1000})
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.wait_for_function("typeof openEvidence === 'function'")
            page.evaluate("""theme => {
                clearTimeout(state.timer);clearTimeout(state.statusTimer);
                setTheme(theme);state.activeTab='overview';
            }""", theme)
            result = page.evaluate("""async record => {
                const original=JSON.stringify(record);
                await openEvidence(record);
                return {unchanged:original===JSON.stringify(record),
                    description:hostDescription(record).textContent,
                    unsupported:readableEvidenceDescription({...record,
                        description:record.description+' | reason=Other; value=42; why=additional detail'}),
                    otherType:readableEvidenceDescription({...record,evidence_type:'UNKNOWN_PORT'})};
            }""", record)
            banner = page.locator(".evidence-detail-banner")
            assert "Unusual HTTPS connection from" in banner.locator("h2").inner_text()
            assert "files.pythonhosted.org" in banner.locator("h2").inner_text()
            assert "Server files.pythonhosted.org was not previously seen for this host." in banner.inner_text()
            assert "54%" in banner.inner_text()
            assert all(token not in banner.inner_text() for token in ("type=flow", "confidence=", "reason=", "why="))
            assert result["unchanged"]
            assert "was not previously seen" in result["description"]
            assert result["unsupported"].endswith("reason=Other; value=42; why=additional detail")
            assert result["otherType"] == record["description"]
            assert not errors, errors
            page.screenshot(path=f"output/https-legacy-new-server-{theme}.png")
        finally:
            browser.close()


def test_host_evidence_type_groups_cover_all_matching_records() -> None:
    """Group host evidence using full matching counts and scoped filters."""
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    queries: list[dict[str, list[str]]] = []
    errors: list[str] = []
    host = {"ip": "192.0.2.10", "scope": "local", "all_ips": ["192.0.2.10"],
            "alert_count": 0, "evidence_count": 120, "alert_score": 0,
            "alert_threshold": 0.25, "load": {"flows": 0}}

    def route_request(route: Any) -> None:
        """Serve host evidence counts that exceed the bounded record page.

        Parameters:
            route: Intercepted browser request.
        """
        url = urlparse(route.request.url)
        if url.path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if url.path == "/" else url.path[1:])))
        elif url.path == "/api/evidence":
            query = parse_qs(url.query)
            queries.append(query)
            assert query.get("profile") == [host["ip"]]
            p2p = query.get("origin") == ["p2p"]
            groups = ([{"evidence_type": "PRIVATE_IP_CONNECTION", "evidence_count": 4}]
                      if p2p else [{"evidence_type": "PRIVATE_IP_CONNECTION", "evidence_count": 83},
                                   {"evidence_type": "UNKNOWN_PORT", "evidence_count": 37}])
            if query.get("record_group") == ["type"]:
                route.fulfill(json={"items": groups, "total": len(groups),
                                    "matching_total": sum(item["evidence_count"] for item in groups),
                                    "next_cursor": None})
            else:
                evidence_type = query.get("record_type", ["PRIVATE_IP_CONNECTION"])[0]
                item = {"id": f"record-{evidence_type}", "profile_ip": host["ip"],
                        "evidence_type": evidence_type, "threat_level": "low",
                        "description": (f"Periodic ack packets for {evidence_type}: "
                                        "192.0.2.10:52000 → 172.64.155.209:443/TCP; "
                                        "12 packets in one connection over 165.5 seconds; "
                                        "the observed packet gaps were consistently near 15 seconds."),
                        "confidence": 1,
                        "timestamp": 1792830000, "module": Modules.CONN_ANALYZER.value,
                        "flow_count": 0, "alert_ids": [], "twid": "timewindow1"}
                count = next((group["evidence_count"] for group in groups
                              if group["evidence_type"] == evidence_type), 0)
                route.fulfill(json={"items": [item] if count else [], "total": count,
                                    "page_size": int(bool(count)), "next_cursor": None})
        else:
            route.fulfill(status=503, json={"error": "Isolated fixture"})

    with playwright.sync_playwright() as engine:
        try:
            browser = engine.chromium.launch(channel="chrome", headless=True)
        except playwright.Error as error:
            pytest.skip(f"Chrome is unavailable: {error}")
        try:
            page = browser.new_page()
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", route_request)
            page.goto("http://slips.test/")
            page.wait_for_function("() => state.requests.size === 0")
            page.evaluate("""async host => {
              clearTimeout(state.timer); clearTimeout(state.statusTimer); clearInterval(state.titleTimer);
              state.activeTab='hosts'; state.host=host; state.hostActivity='evidence';
              document.querySelectorAll('.panel').forEach(p=>p.classList.toggle('active',p.id==='hosts'));
              byId('hosts-list-view').hidden=true;byId('host-detail-view').hidden=false;
              await showHostActivity('evidence');
            }""", host)
            assert page.locator("#host-evidence-filter-button").is_visible()
            page.locator("#host-evidence-filter-button").click()
            page.locator("#host-evidence-grouping").select_option("type")
            page.locator("#host-evidence-type-sections").get_by_text("83 records").wait_for()
            assert "120 matching records" in page.locator("#host-evidence-type-sections").inner_text()
            assert page.locator("#host-evidence-table tbody tr[data-clickable]").count() == 1
            bounds = page.locator(".host-evidence-type-section.expanded .host-evidence-wrap").evaluate("""wrap => {
                wrap.scrollLeft = wrap.scrollWidth;
                const cell = wrap.querySelector('#host-evidence-table tbody tr td:last-child');
                const description = cell.querySelector('.host-evidence-description');
                return {scrollWidth:wrap.scrollWidth, viewportWidth:wrap.clientWidth,
                    textWidth:description.clientWidth, textScrollWidth:description.scrollWidth,
                    textHeight:description.getBoundingClientRect().height,
                    textRight:description.getBoundingClientRect().right,
                    cellRight:cell.getBoundingClientRect().right,
                    viewportRight:wrap.getBoundingClientRect().right};
            }""")
            assert bounds["scrollWidth"] > bounds["viewportWidth"]
            assert bounds["textScrollWidth"] <= bounds["textWidth"] + 1
            assert bounds["textHeight"] > 25
            assert bounds["textRight"] <= bounds["cellRight"] + 1
            assert bounds["cellRight"] <= bounds["viewportRight"] + 1
            page.locator(".host-evidence-type-section").nth(1).locator("button").click()
            page.wait_for_function("() => state.hostEvidence.selectedType === 'UNKNOWN_PORT' && !state.requests.has('hostEvidence')")
            assert queries[-1].get("record_type") == ["UNKNOWN_PORT"]
            page.locator("#host-evidence-filter-button").click()
            page.locator("#host-evidence-origin").select_option("p2p")
            page.locator("#host-evidence-type-sections").get_by_text("4 records").wait_for()
            assert "4 matching records" in page.locator("#host-evidence-type-sections").inner_text()
            page.locator("#host-evidence-threat").select_option("high_or_more")
            page.wait_for_function("() => !state.requests.has('hostEvidenceTypes') && !state.requests.has('hostEvidence')")
            assert any(query.get("record_group") == ["type"] and query.get("origin") == ["p2p"]
                       and query.get("threat") == ["high_or_more"] for query in queries)
            page.locator(".host-evidence-type-section button").first.click()
            assert not page.locator("#host-evidence-table").is_visible()
            page.locator(".host-evidence-type-section button").first.click()
            page.locator("#host-evidence-table").wait_for(state="visible")
            page.locator("#host-evidence-filter-button").click()
            page.locator("#host-evidence-grouping").select_option("")
            page.locator("#host-evidence-table").wait_for(state="visible")
            assert not errors, errors
        finally:
            browser.close()


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_metadata_more_remains_expanded_during_refresh(theme: str) -> None:
    """Keep the metadata disclosure and keyboard focus across automatic refreshes.

    Parameters:
        theme: Browser color theme.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    errors: list[str] = []
    metadata = {"Slips version":"1.1.24","Branch":"test-branch","Commit":"abc123",
                "File":"en0","Command":"slips.py -i en0","Zeek version":"8"}
    polls = []
    requested: list[str] = []

    def respond(route: Any) -> None:
        """Serve real metadata refreshes using isolated run data.

        Parameters:
            route: Intercepted browser request.
        """
        parsed = urlparse(route.request.url)
        requested.append(parsed.path)
        if parsed.path in {"/","/app.js","/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if parsed.path == "/" else parsed.path[1:])))
        elif parsed.path == "/api/metadata":
            route.fulfill(json={"items":metadata})
        elif parsed.path == "/api/overview":
            polls.append(parsed.query)
            route.fulfill(json={"run":{"state":"running","input_type":"interface","interface":"en0","output_dir":"output/metadata","uptime_seconds":len(polls)},
                                "computer_name":"Test host","host_addresses":{"ipv4":["192.0.2.10"],"ipv6":[]},
                                "counts":{"alerts":0,"evidence":0,"hosts":1,"processed_flows":1},
                                "system":{},"modules":[],"network_states":[]})
        else:
            route.fulfill(status=503,json={"error":"Isolated metadata fixture"})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome",headless=True)
        try:
            page = browser.new_page(viewport={"width":1500,"height":1000})
            page.on("pageerror",lambda error: errors.append(str(error)))
            page.route("**/*",respond)
            page.goto("http://slips.test/")
            page.wait_for_function("typeof loadMetadata === 'function'")
            page.evaluate("""async theme => {
                clearTimeout(state.timer);clearTimeout(state.statusTimer);clearInterval(state.titleTimer);
                setTheme(theme);state.activeTab='metadata';state.networkOnly=false;
                document.querySelectorAll('.panel').forEach(node=>node.classList.toggle('active',node.id==='metadata'));
                await loadMetadata();clearError();
            }""",theme)
            details = page.locator("#run-metadata .metadata-more")
            summary = details.locator("summary")
            assert not details.evaluate("node => node.open")
            summary.click()
            summary.focus()
            page.evaluate("window.metadataDisclosure = byId('run-metadata').querySelector('.metadata-more')")
            for _ in range(3):
                page.evaluate("() => loadMetadata()")
                assert details.evaluate("node => node.open")
                assert details.evaluate("node => node === window.metadataDisclosure")
                assert summary.evaluate("node => node === document.activeElement")
                assert "slips.py -i en0" in details.inner_text()
            assert summary.inner_text() == "More"
            assert page.title() == "Slips · metadata"
            assert "/api/live-counts" not in requested
            assert page.locator(".tabs .badge").count() == 0
            assert not any(character.isdigit() for character in page.locator(".tabs").inner_text().replace("P2P", ""))
            assert "192.0.2.10" in page.locator("#metadata-device").inner_text()
            page.evaluate("""async () => {
                state.metadata.items.Command='slips.py -i eth0';
                state.metadata.items.Branch='updated-branch';await loadMetadata();
            }""")
            assert "slips.py -i eth0" in details.inner_text()
            assert "updated-branch" in page.locator("#run-metadata").inner_text()
            assert details.evaluate("node => node.open")
            summary.press("Enter")
            assert not details.evaluate("node => node.open")
            page.evaluate("() => loadMetadata()")
            assert not details.evaluate("node => node.open")
            summary.press("Enter")
            page.evaluate("renderMetadata({'Slips version':'1.1.24'},state.overview)")
            assert details.is_hidden()
            page.evaluate("() => loadMetadata()")
            assert details.evaluate("node => node.open")
            assert details.is_visible()
            assert len(polls) >= 6
            assert not errors, errors
        finally:
            browser.close()


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_hosts_tab_shows_recovered_finding_only_hosts(tmp_path: Path, theme: str) -> None:
    """Render retained host findings after identity and raw-flow caches are lost.

    Parameters:
        tmp_path: Isolated recovered host inventory and real API data.
        theme: Browser theme.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    reader = _network_scope_reader(tmp_path)
    reader.saved_view = True
    with connect_history(reader.history_path) as connection:
        connection.execute("DELETE FROM host_snapshots")
        connection.execute("DELETE FROM flow_index")
    HistoryCollector.restore_host_inventory(reader.history_path,reader.sqlite_path,complete=True)
    assets = Path("modules/web_interface")
    queries: list[dict[str,list[str]]] = []
    errors: list[str] = []

    def respond(route: Any) -> None:
        """Serve real host queries against the repaired inventory.

        Parameters:
            route: Browser request to fulfill from isolated data.
        """
        parsed = urlparse(route.request.url)
        if parsed.path in {"/","/app.js","/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if parsed.path == "/" else parsed.path[1:])))
        elif parsed.path == "/api/hosts":
            query = parse_qs(parsed.query)
            queries.append(query)
            with patch("modules.web_interface.server.time.time", return_value=2_000_000_000):
                route.fulfill(json=reader.hosts(query))
        elif parsed.path == "/api/host-names":
            route.fulfill(json={"names":{}})
        else:
            route.fulfill(status=503,json={"error":"Isolated host recovery fixture"})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome",headless=True)
        try:
            page = browser.new_page(viewport={"width":1800,"height":1000})
            page.on("pageerror",lambda error: errors.append(str(error)))
            page.route("**/*",respond)
            page.goto("http://slips.test/")
            page.wait_for_function("typeof loadHosts === 'function'")
            page.evaluate("""async theme => {
                clearTimeout(state.timer);clearTimeout(state.statusTimer);clearInterval(state.titleTimer);
                setTheme(theme);state.activeTab='hosts';state.networkOnly=false;
                document.querySelectorAll('.panel').forEach(node=>node.classList.toggle('active',node.id==='hosts'));
                byId('hosts-range').value='7d';await loadHosts();clearError();
            }""",theme)
            table = page.locator("#hosts-table")
            assert table.locator("tbody tr[data-clickable]").count() == 2
            assert "192.168.1.22" in table.inner_text()
            assert page.locator("#hosts-badge").count() == 0
            assert "2 of 2" in page.locator("#hosts-list-status").inner_text()
            page.get_by_role("button",name="Hosts filters",exact=True).click()
            page.locator("#hosts-threat-chips").get_by_role("button",name="Low+",exact=False).click()
            page.wait_for_function("!state.requests.has('hosts')")
            assert queries[-1]["threat"] == ["low_or_more"]
            assert table.locator("tbody tr[data-clickable]").count() == 2
            page.keyboard.press("Escape")
            page.evaluate("async () => {state.deviceView=false;await loadHosts();}")
            assert table.locator("tbody tr[data-clickable]").count() == 2
            assert "device" not in queries[-1]
            page.screenshot(path=f"output/issue-2167-hosts-{theme}.png")
            assert not errors, errors
        finally:
            browser.close()


@pytest.mark.parametrize("theme,width", [("light", 1100), ("dark", 1800)])
@pytest.mark.parametrize("measurement", ["complete", "partial", "unavailable"])
def test_overview_resources_and_separate_throughput(theme: str, width: int, measurement: str) -> None:
    """Distinguish host load, run resource shares and flow throughput.

    Parameters:
        theme: Browser theme.
        width: Browser viewport width.
        measurement: Whether the worker sample is complete, partial or absent.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    errors: list[str] = []
    queries: list[dict[str, list[str]]] = []

    def respond(route: Any) -> None:
        """Serve the real dashboard with isolated resource history.

        Parameters:
            route: Intercepted browser request.
        """
        parsed = urlparse(route.request.url)
        if parsed.path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if parsed.path == "/" else parsed.path[1:])))
        elif parsed.path == "/api/metrics":
            queries.append(parse_qs(parsed.query))
            route.fulfill(json={"redis_shared": True, "redis_run_port": 6379,
                                "redis_cache_port": 6379,
                                "items": [{"ts": 1793800000, "cpu": 12.5, "memory": 768, "fps": 20,
                                           "run_redis_cpu": 2, "run_redis_memory": 256},
                                          {"ts": 1793800060, "cpu": 15, "memory": 800, "fps": 30,
                                           "run_redis_cpu": 3, "run_redis_memory": 260}]})
        else:
            route.fulfill(status=503, json={"error": "Isolated resource fixture"})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page(viewport={"width": width, "height": 1000})
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.wait_for_function("typeof renderOverview === 'function'")
            page.evaluate("""async ({theme,measurement}) => {
                clearTimeout(state.timer);clearTimeout(state.statusTimer);clearInterval(state.titleTimer);
                setTheme(theme);state.overviewAlertGroups={items:[],total:0,matching_total:0,full_total:0};
                state.overview={run:{state:'running',input_type:'interface',interface:'en0',output_dir:'output/resources',uptime_seconds:60},
                    backend_status:{connected:true},computer_name:'Test host',network_states:[],modules:[],
                    evidence_scope:'run',counts:{alerts:0,evidence:3,hosts:2,processed_flows:100},
                    system:{cpu_percent:40,memory_percent:60,output_disk_percent:20,output_disk_free:10000000000,
                        load_average:[1,2,3],flows_db_size:1024,run_resources:measurement==='unavailable'?null:{
                            cpu_percent:12.5,memory_percent:25,memory_bytes:805306368,complete:measurement==='complete'}}};
                renderOverview();await loadMetrics();clearError();
            }""", {"theme":theme,"measurement":measurement})
            assert page.locator("#summary-cards").inner_text().find("Evidence retained · full run") >= 0
            page.evaluate("""() => {
                state.overviewEvidence={evidence:2,modules:{}};
                applyOverviewEvidence(state.overview);renderOverview();
            }""")
            assert page.locator("#summary-cards .summary-card").nth(1).inner_text() == "Evidence\n2"
            assert page.locator("#system-load .metric").count() == 5
            assert page.locator('[data-metric="host-cpu"] strong').inner_text() == "40.0%"
            assert page.locator('[data-metric="host-memory"] strong').inner_text() == "60.0%"
            own_cpu = page.locator('[data-metric="slips-cpu"]')
            own_memory = page.locator('[data-metric="slips-memory"]')
            prefix = "≥ " if measurement == "partial" else ""
            assert own_cpu.locator("strong").inner_text() == ("—" if measurement == "unavailable" else f"{prefix}12.5%")
            if measurement == "unavailable":
                assert own_cpu.get_by_role("meter").get_attribute("aria-valuenow") is None
                assert own_memory.locator("strong").inner_text() == "—"
            else:
                assert own_cpu.get_by_role("meter").get_attribute("aria-valuenow") == "12.5"
                assert own_memory.locator("strong").inner_text() == f"{prefix}25.0% · 768.0 MiB"
            help_button = page.locator('[data-metric="host-cpu"] .resource-info')
            assert "all logical CPU cores" in help_button.get_attribute("data-tooltip")
            help_button.focus()
            assert help_button.evaluate("node => getComputedStyle(node,'::after').display") == "block"
            assert "Swap is excluded" in own_memory.locator(".resource-info").get_attribute("data-tooltip")
            assert page.locator(".overview-performance #fps-chart").count() == 0
            assert page.locator(".overview-throughput #fps-chart").is_visible()
            assert page.locator("#memory-chart").locator("..").locator("figcaption").inner_text() == "Memory ⓘ"
            assert page.locator(".overview-performance .resource-info").count() == 2
            assert page.locator("#cpu-chart .chart-line").count() == 2
            assert page.locator("#memory-chart .redis-run-line").count() == 1
            assert page.locator("#redis-run-legend").inner_text() == "Run + cache Redis :6379"
            assert page.locator("#redis-cache-legend").is_hidden()
            assert "MiB" in page.locator("#memory-chart").text_content()
            with page.expect_response(lambda response: urlparse(response.url).path == "/api/metrics"):
                page.locator("#metrics-range").select_option("1h")
            page.wait_for_function("!state.requests.has('metrics')")
            assert queries[-1]["range"] == ["1h"]
            assert page.locator("#throughput-range").inner_text() == "1 hour"
            help_button.blur()
            artifacts = Path("output/resource-overview-check")
            artifacts.mkdir(parents=True, exist_ok=True)
            page.screenshot(path=str(artifacts / f"{theme}-{width}-{measurement}.png"))
            assert not errors, errors
        finally:
            browser.close()


@pytest.mark.parametrize("tab", ["evidence", "alerts", "hosts"])
@pytest.mark.parametrize("theme,width", [("light", 900), ("dark", 1800)])
def test_tab_filter_popups_keep_queries_and_selections(tab: str, theme: str, width: int) -> None:
    """Apply popup filters while preserving selections and keyboard dismissal.

    Parameters:
        tab: Workspace whose existing filters move into a popup.
        theme: Browser color theme.
        width: Browser viewport width.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    queries: list[dict[str, list[str]]] = []
    errors: list[str] = []

    def respond(route: Any) -> None:
        """Serve real assets and isolated empty result pages.

        Parameters:
            route: Intercepted browser request.
        """
        parsed = urlparse(route.request.url)
        if parsed.path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if parsed.path == "/" else parsed.path[1:])))
        elif parsed.path == f"/api/{tab}":
            queries.append(parse_qs(parsed.query))
            route.fulfill(json={"items": [], "total": 5 if tab == "hosts" else 0, "full_total": 5 if tab == "hosts" else 0, "open_total": 0,
                                "page_size": 0, "next_cursor": None})
        else:
            route.fulfill(status=503, json={"error": "Isolated popup fixture"})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page(viewport={"width": width, "height": 850})
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.wait_for_function("typeof initFilterPopups === 'function'")
            assert not errors, errors
            page.evaluate("""async ({tab,theme}) => {
                clearTimeout(state.timer);clearTimeout(state.statusTimer);clearInterval(state.titleTimer);
                setTheme(theme);await switchTab(tab);clearTimeout(state.timer);
            }""", {"tab": tab, "theme": theme})
            trigger = page.get_by_role("button", name=f"{tab.title()} filters", exact=True)
            popup = page.locator(f"#{tab}-filter-popup")
            assert page.locator(f"#{tab}-search").is_visible()
            assert popup.is_hidden()
            assert page.locator(f"#{tab}-range").is_hidden()
            trigger.click()
            page.wait_for_function("tab => byId(`${tab}-filter-button`).getAttribute('aria-expanded') === 'true'", arg=tab)
            assert popup.is_visible()
            for suffix in ("from", "to"):
                field = page.locator(f"#{tab}-{suffix}")
                assert field.is_hidden()
                assert field.locator("..").is_hidden()
            if tab == "hosts":
                for group in ("threat", "scope"):
                    assert page.locator(f"#hosts-{group}-chips button").first.inner_text() == "All"
            bounds = popup.bounding_box()
            assert 0 <= bounds["x"] and bounds["x"] + bounds["width"] <= width
            assert 0 <= bounds["y"] and bounds["y"] + bounds["height"] <= 850
            with page.expect_response(lambda response: urlparse(response.url).path == f"/api/{tab}"):
                page.locator(f"#{tab}-range").select_option("7d")
            page.wait_for_function("tab => !state.requests.has(tab)", arg=tab)
            with page.expect_response(lambda response: urlparse(response.url).path == f"/api/{tab}"):
                if tab == "evidence":
                    page.locator("#evidence-threat").select_option("high_or_more")
                else:
                    group = "#alerts-severity-filters" if tab == "alerts" else "#hosts-threat-chips"
                    page.locator(group).get_by_role("button", name="High+", exact=False).click()
            page.wait_for_function("tab => !state.requests.has(tab)", arg=tab)
            with page.expect_response(lambda response: urlparse(response.url).path == f"/api/{tab}"):
                if tab == "alerts":
                    popup.get_by_role("button", name="All alerts", exact=True).click()
                elif tab == "hosts":
                    page.locator("#hosts-scope-chips").get_by_role("button", name="Local", exact=True).click()
                else:
                    page.locator("#evidence-group-controls").get_by_role("button", name="None", exact=True).click()
            page.wait_for_function("tab => !state.requests.has(tab)", arg=tab)
            assert queries[-1]["range"] == ["7d"]
            assert queries[-1]["threat"] == ["high_or_more"]
            assert popup.is_visible()
            assert "7 days" in page.locator(f"#{tab}-filter-summary").inner_text()
            assert "High+" in page.locator(f"#{tab}-filter-summary").inner_text()
            assert int(trigger.locator(".filter-count").inner_text()) >= 2
            popup.locator("select:not(:disabled)").first.focus()
            page.keyboard.press("Escape")
            assert popup.is_hidden()
            assert trigger.evaluate("node => node === document.activeElement")
            trigger.click()
            popup.get_by_role("button", name=f"Close {tab} filters", exact=True).click()
            assert popup.is_hidden()
            trigger.click()
            assert page.locator(f"#{tab}-range").input_value() == "7d"
            with page.expect_response(lambda response: urlparse(response.url).path == f"/api/{tab}"):
                page.locator(f"#{tab}-range").select_option("custom")
            assert page.locator(f"#{tab}-from").is_visible()
            assert page.locator(f"#{tab}-to").is_visible()
            assert page.locator(f"#{tab}-from").locator("..").inner_text() == "From"
            assert page.locator(f"#{tab}-to").locator("..").inner_text() == "To"
            with page.expect_response(lambda response: urlparse(response.url).path == f"/api/{tab}"):
                page.locator(f"#{tab}-range").select_option("7d")
            page.wait_for_function("tab => !state.requests.has(tab)", arg=tab)
            for suffix in ("from", "to"):
                assert page.locator(f"#{tab}-{suffix}").locator("..").is_hidden()
            if tab == "hosts":
                for group in ("threat", "scope"):
                    assert page.locator(f"#hosts-{group}-chips button").first.inner_text() == "All"
            for field in popup.locator("select, input:not([hidden])").all():
                if field.is_visible():
                    box = field.bounding_box()
                    assert box["width"] <= bounds["width"]
            page.locator(f"#{tab}-search").click()
            assert popup.is_hidden()
            trigger.click()
            page.evaluate("() => switchTab('overview')")
            assert popup.is_hidden()
            assert not errors, errors
            artifacts = Path("output/filter-popup-check")
            artifacts.mkdir(parents=True, exist_ok=True)
            page.evaluate("tab => switchTab(tab)", tab)
            trigger.click()
            page.screenshot(path=str(artifacts / f"{tab}-{theme}-{width}.png"))
        finally:
            browser.close()


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_runtime_logs_show_both_sources_and_honest_daemon_times(theme: str) -> None:
    """Show source, severity and time provenance in the table and event drawer.

    Parameters:
        theme: Browser color theme.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    errors: list[str] = []
    records = [
        {"event_time":1793797504,"module":"main","message":"Network settings changed on en0",
         "line":"[main] Network settings changed on en0","source":"slips.log","time_source":"observed"},
        {"event_time":0,"module":"main","message":"Historical network change",
         "line":"[main] Historical network change","source":"slips.log","time_source":"unknown"},
        {"event_time":1793797505,"module":"worker","message":"Traceback: failure",
         "line":"Traceback: failure\nValueError: bad data","source":"errors.log","time_source":"logged"},
    ]

    def respond(route: Any) -> None:
        """Serve local UI assets without access to a live run.

        Parameters:
            route: Browser request intercepted before network access.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        else:
            route.fulfill(status=503, json={"error":"Isolated fixture"})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page(viewport={"width":1500,"height":1000})
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.wait_for_function("typeof renderLogs === 'function'")
            page.evaluate("""({theme,records}) => {
                clearTimeout(state.timer); clearTimeout(state.statusTimer); clearInterval(state.titleTimer);
                setTheme(theme); state.activeTab='logs';
                document.querySelectorAll('.panel').forEach(panel => panel.classList.toggle('active',panel.id==='logs'));
                renderLogs({items:records,total:records.length,scope:'history'}); clearError();
            }""", {"theme":theme,"records":records})
            assert "SOURCE" in page.locator("#logs-table thead").inner_text()
            rows = page.locator("#logs-table tbody tr")
            assert rows.count() == 3
            normal = rows.filter(has_text="Network settings changed")
            assert normal.locator(".log-level").text_content() == "info"
            assert "slips.log" in normal.inner_text()
            assert normal.locator("time").inner_text().startswith("≈")
            assert "source has no timestamp" in normal.locator("time").get_attribute("title")
            historical = rows.filter(has_text="Historical network change")
            assert "Time not recorded" in historical.inner_text()
            assert historical.locator("time").count() == 0
            normal.click()
            assert "slips.log" in page.locator(".log-console-titlebar").inner_text()
            assert page.locator(".log-console.info").count() == 1
            assert page.locator(".log-console-raw pre").inner_text() == records[0]["line"]
            page.evaluate("record => openLog(record)", records[2])
            assert "errors.log" in page.locator(".log-console-titlebar").inner_text()
            assert "ValueError: bad data" in page.locator(".log-console-raw pre").inner_text()
            assert page.locator(".log-console.critical").count() == 1
            assert errors == []
        finally:
            browser.close()


@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("width", [1100, 2200])
def test_compact_evidence_filters_and_headers(theme: str, width: int) -> None:
    """Keep evidence controls visible and summaries compact without losing facts.

    Parameters:
        theme: Browser theme.
        width: Wrapped laptop or wide desktop layout.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    source, destination = "fe80::44d6:6ff0:6f58:42b7", "fe80::143c:dd8d:c4ba:b95"
    record = {"id": "compact-evidence", "profile_ip": source, "evidence_type": "CONNECTION_TO_PRIVATE_IP", "twid": "timewindow1",
              "module": "conn_analyzer", "timestamp": 1793000000, "threat_level": "info",
              "confidence": .8, "alert_score": 0, "alert_threshold": 5,
              "description": f"Connecting to private IP: {destination} on destination port: 37222. Extra diagnostic detail stays visible.",
              "attacker": {"value": source, "ioc_type": "IP"},
              "victim": {"value": destination, "ioc_type": "IP"}, "alert_ids": []}
    group = {**record, "id": "group", "evidence_count": 4, "network_name": "Home-Wifi6"}
    queries: list[dict[str, list[str]]] = []
    errors: list[str] = []

    def respond(route: Any) -> None:
        """Serve the real UI with a bounded group and one evidence record.

        Parameters:
            route: Intercepted request.
        """
        parsed = urlparse(route.request.url)
        if parsed.path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if parsed.path == "/" else parsed.path[1:])))
        elif parsed.path == "/api/evidence":
            query = parse_qs(parsed.query)
            queries.append(query)
            route.fulfill(json={"items": [group if query.get("group") else record], "total": 1,
                                "page_size": 1, "next_cursor": None})
        elif parsed.path.endswith("/flows"):
            route.fulfill(json={"items": [], "linked_uid_count": 0})
        elif parsed.path == "/api/host-names":
            route.fulfill(json={"names": {}})
        else:
            route.fulfill(status=503, json={"error": "Isolated fixture"})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page(viewport={"width": width, "height": 1100})
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.wait_for_function("typeof openEvidence === 'function'")
            page.evaluate("""async ({theme,source,destination}) => {
                clearTimeout(state.timer); clearTimeout(state.statusTimer); clearInterval(state.titleTimer);
                applyRunIdentity({output_dir:'output/compact-test',analysis_start:'layout-test',server_pid:1});
                setTheme(theme); state.activeTab='evidence'; state.deviceView=false;
                document.body.classList.add('evidence-active');
                document.querySelectorAll('.panel').forEach(panel => panel.classList.toggle('active', panel.id==='evidence'));
                state.ownAddresses=new Set([source]); state.computerName='Cherry.local';
                state.hostNames.set(destination,{name:'never-you-mind.local',checkedAt:Date.now()});
                state.hideExcluded=true; syncExcludedVisibility(); byId('evidence-range').value='all';
                updateEvidenceViewportHeight(); await loadEvidence(); clearError();
                selectEvidenceGroup(state.pages.evidence.items[0]);
            }""", {"theme": theme, "source": source, "destination": destination})
            page.wait_for_function("state.evidenceWorkspace.recordsLoaded")
            toolbar = page.locator(".evidence-toolbar")
            assert toolbar.locator("details").count() == 0
            assert page.locator("#evidence-link").is_hidden()
            page.get_by_role("button", name="Evidence filters", exact=True).click()
            assert page.locator("#evidence-link").is_visible()
            assert page.locator("#evidence-range").is_visible()
            metrics = toolbar.evaluate("""node => ['#evidence-search','#evidence-review','#evidence-threat',
                '#evidence-group-controls','.evidence-toolbar-check','.excluded-visibility-toggle',
                '#evidence-link','#evidence-range'].map(selector => {
                    const el=node.querySelector(selector), style=getComputedStyle(el);
                    return [el.getBoundingClientRect().height,style.fontSize,style.fontFamily];
                })""")
            assert len({metric[0] for metric in metrics}) == 1
            assert len({metric[1] for metric in metrics}) == 1
            assert len({metric[2] for metric in metrics}) == 1
            summary = page.locator(".evidence-group-summary")
            assert summary.inner_text().count(source) == 1
            assert summary.locator(".type-chip").count() == 1
            assert summary.locator(".investigation-stat").count() == 3
            assert summary.locator(".investigation-stat").first.evaluate("node => getComputedStyle(node).borderTopWidth") == "0px"
            for host in summary.locator(".host-label").all():
                assert host.locator("code").evaluate("node => getComputedStyle(node).fontSize") == host.locator(".host-name").evaluate("node => getComputedStyle(node).fontSize"), host.evaluate("node => [node.outerHTML,getComputedStyle(node).fontSize,getComputedStyle(node.parentElement).fontSize,node.closest('#evidence')?.id]")
                assert host.locator(".host-name").evaluate("node => getComputedStyle(node,'::before').content") == '"["'
                assert host.locator(".host-name").evaluate("node => getComputedStyle(node).textTransform") == "none"
            toggle = toolbar.get_by_role("button", name="Show Whitelisted Evidence", exact=True)
            toggle.click()
            page.wait_for_function("!state.requests.has('evidence')")
            assert not page.evaluate("state.hideExcluded")
            assert all(value == "false" for value in page.locator(".excluded-visibility-toggle").evaluate_all("nodes => nodes.map(node => node.dataset.hidden)"))
            assert all(label == "Hide Whitelisted Evidence" for label in page.locator(".excluded-visibility-toggle").all_text_contents())
            assert "hide_excluded" not in queries[-1]
            page.locator("#evidence-range").select_option("24h")
            page.wait_for_function("!state.requests.has('evidence')")
            assert queries[-1]["range"] == ["24h"]
            page.evaluate("""() => {saveViewPreferences(); state.hideExcluded=true;
                syncExcludedVisibility(); restoreViewPreferences(state.viewPreferencesKey);}""")
            assert toolbar.get_by_role("button", name="Hide Whitelisted Evidence", exact=True).get_attribute("data-hidden") == "false"
            page.keyboard.press("Escape")
            page.locator("#evidence-records-table tbody tr[data-clickable]").first.click()
            page.wait_for_function("state.evidenceDetail.inPane && !state.requests.has('evidenceFlows')")
            banner = page.locator(".evidence-detail-banner")
            assert banner.inner_text().count(destination) == 1
            assert banner.inner_text().count(source) == 1
            assert "never-you-mind.local" in banner.inner_text()
            assert banner.locator(".evidence-detail-description").inner_text() == "Extra diagnostic detail stays visible."
            assert page.locator(".evidence-detail-breadcrumb").inner_text() == "← Close record"
            assert banner.locator(".investigation-stat").first.evaluate("node => getComputedStyle(node).borderTopWidth") == "0px"
            artifacts = Path("output/compact-evidence-check")
            artifacts.mkdir(parents=True, exist_ok=True)
            page.screenshot(path=str(artifacts / f"summary-{theme}-{width}.png"))
            page.evaluate("record => openEvidence({...record,description:record.description.split('. ')[0]+'.'})", record)
            assert banner.locator(".evidence-detail-description").is_hidden()
            assert "never-you-mind.local" in banner.locator("h2").inner_text()
            assert not errors, errors
        finally:
            browser.close()


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_threat_intelligence_sources_filter_sort_and_refresh(theme: str) -> None:
    """Show source status and counts without polling or fetching indicators.

    Parameters:
        theme: Browser presentation to exercise.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    requests: list[str] = []
    errors: list[str] = []
    common = {"url": "", "counts": None, "entries": None, "download_bytes": None,
              "downloaded_at": None, "loaded_at": None, "checked_at": None,
              "update_period": None, "tags": [], "threat_level": "", "error": ""}
    payload = {"available": True, "checked_at": 1793180000, "totals": {"ips": 120, "domains": 80},
               "items": [{**common, "source": "https://example.com/beacons.txt", "url": "https://example.com/beacons.txt",
                          "kind": "IP / domain", "status": "ready", "entries": 9,
                          "counts": {"ips": 9}, "loaded_at": 1793100000, "downloaded_at": 1793000000,
                          "checked_at": 1793170000, "download_bytes": 1024, "update_period": 86400,
                          "tags": ["botnet"]},
                         {**common, "source": "old.csv", "kind": "Local data", "status": "unrecorded"},
                         {**common, "source": "failed.txt", "kind": "JA3", "status": "error",
                          "counts": {"ja3": 0}, "entries": 0}]}

    def respond(route: Any) -> None:
        """Serve UI assets and the compact source-status endpoint.

        Parameters:
            route: Intercepted browser request.
        """
        path = urlparse(route.request.url).path
        if path == "/api/threat-intelligence":
            requests.append(path)
            route.fulfill(json=payload)
        elif path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        else:
            route.fulfill(status=503, json={"error": "Isolated fixture"})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page(viewport={"width": 1800, "height": 1000})
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.wait_for_function("typeof loadThreatIntelligence === 'function'")
            page.evaluate("theme => {setTheme(theme); clearTimeout(state.timer)}", theme)
            page.get_by_role("button", name="Threat Intelligence", exact=True).click()
            page.wait_for_function("state.threatIntelligence !== undefined")
            table = page.locator("#ti-sources-table")
            assert table.is_visible()
            assert table.locator("tbody tr").count() == 3
            assert "120" in page.locator("#ti-summary").inner_text()
            assert "Not recorded" in table.inner_text()
            assert "9 IPs" in table.inner_text()
            assert "0 JA3 fingerprints" in table.inner_text()
            page.locator("#ti-search").fill("botnet")
            assert table.locator("tbody tr").count() == 1
            page.locator("#ti-search").fill("")
            page.locator("#ti-status").select_option("error")
            assert table.locator("tbody tr").count() == 1
            assert "failed.txt" in table.inner_text()
            page.locator("#ti-status").select_option("")
            table.locator('th[data-sort="entries"]').click()
            assert "beacons.txt" in table.locator("tbody tr").first.inner_text()
            assert "old.csv" in table.locator("tbody tr").last.inner_text()
            assert page.evaluate("activeRangeIsLive()") is False
            assert len(requests) == 1
            page.locator("#threat-intelligence").get_by_role("button", name="Refresh", exact=True).click()
            page.wait_for_function("!state.requests.has('threat-intelligence')")
            assert len(requests) == 2
            artifacts = Path("output/ti-panel-check")
            artifacts.mkdir(parents=True, exist_ok=True)
            page.screenshot(path=str(artifacts / f"sources-{theme}.png"))
            assert not errors, errors
        finally:
            browser.close()


@pytest.mark.parametrize("clipboard_mode", ["api", "http", "api_denied", "blocked"])
def test_json_copy_buttons(clipboard_mode: str) -> None:
    """Copy the displayed JSON without closing viewers or eagerly rendering it.

    Parameters:
        clipboard_mode: Browser clipboard availability or permission outcome.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    errors: list[str] = []

    def respond(route: Any) -> None:
        """Serve actual assets with no connection to a running analysis.

        Parameters:
            route: Intercepted browser request.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        else:
            route.fulfill(status=503, json={"error": "Isolated browser fixture"})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page(viewport={"width": 1600, "height": 1000})
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.wait_for_function("typeof rawBlock === 'function'")
            page.evaluate("""mode => {
                clearTimeout(state.timer); clearTimeout(state.statusTimer); clearInterval(state.titleTimer);
                window.testCopied=null; window.copyCommands=0; window.serializationReads=0;
                Object.defineProperty(navigator,'clipboard',{configurable:true,value:
                  mode==='http' ? undefined : {writeText:async value => {
                    if (mode!=='api') throw new Error('Clipboard access denied');
                    window.testCopied=value;
                  }}});
                document.execCommand=command => {
                  if (command!=='copy') throw new Error('Unexpected command');
                  window.copyCommands++;
                  if (mode==='blocked') return false;
                  window.testCopied=document.activeElement.value; return true;
                };
                const root=document.createElement('section'); root.id='copy-json-fixture';
                for (const label of ['evidence','alert','flow','DNS protocol flow','SMB protocol flow','packet timing protocol flow']) {
                  const record={id:label,timestamp:1793160000};
                  Object.defineProperty(record,'payload',{enumerable:true,get:() => {
                    window.serializationReads++;
                    return {text:'<img src=x> \\"quoted\\" café',items:[1,true,null]};
                  }});
                  root.append(rawBlock(record,label));
                }
                document.body.append(root);
            }""", clipboard_mode)
            assert page.evaluate("window.serializationReads") == 0
            viewers = page.locator("#copy-json-fixture details")
            assert viewers.locator("pre").count() == 0

            def check_copy(container: Any) -> None:
                """Compare clipboard output with this viewer's visible JSON.

                Parameters:
                    container: Expanded JSON viewer or message panel.
                """
                expected = container.locator("pre").last.inner_text()
                json.loads(expected)
                page.evaluate("window.testCopied=null")
                button = container.get_by_role("button", name="Copy JSON", exact=True)
                button.click()
                if clipboard_mode == "blocked":
                    page.wait_for_function("byId('toast').textContent.startsWith('Could not copy')")
                    assert page.evaluate("window.testCopied") is None
                else:
                    page.wait_for_function("expected => window.testCopied === expected", arg=expected)
                assert button.evaluate("el => document.activeElement === el")
                assert page.locator("textarea[style*='position: fixed']").count() == 0

            for index in range(viewers.count()):
                viewer = viewers.nth(index)
                viewer.locator("summary").click()
                viewer.locator("pre").wait_for()
                assert viewer.locator(".json-key").count() > 0
                check_copy(viewer)
                assert viewer.evaluate("el => el.open")
            assert page.evaluate("window.serializationReads") == viewers.count()
            page.evaluate("""() => {
                state.activeTab='p2p';
                document.querySelectorAll('.panel').forEach(panel => panel.classList.toggle('active',panel.id==='p2p'));
                renderP2PMessageDetail({message_type:'request',direction:'sent',timestamp:100,
                  peer:'fixture-peer',message:{nested:{value:'P2P payload'}}});
            }""")
            check_copy(page.locator("#p2p-message-detail"))
            page.evaluate("""() => {
                state.activeTab='hosts';
                document.querySelectorAll('.panel').forEach(panel => panel.classList.toggle('active',panel.id==='hosts'));
                byId('hosts-list-view').hidden=true; byId('host-detail-view').hidden=false;
                renderJson(byId('host-ti'),JSON.stringify({source:'cached TI',items:[{score:0.8}]},null,2));
                byId('host-ti-copy').hidden=false; byId('host-ti').closest('details').open=true;
            }""")
            check_copy(page.locator("#host-ti").locator(".."))
            assert page.evaluate("window.copyCommands") == (0 if clipboard_mode == "api" else 8)
            assert not errors, errors
        finally:
            browser.close()


@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("width", [800, 1600])
def test_json_formatting_preserves_content(theme: str, width: int) -> None:
    """Keep highlighted JSON safe, copyable and bounded in both pane sizes.

    Parameters:
        theme: Active browser theme.
        width: Browser width for a narrow or wide pane.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    errors: list[str] = []
    record = {"source": "192.168.1.163", "destination": "37.48.125.108",
              "protocol": "tcp", "destination_port": 443, "confidence": 0.95,
              "established": True, "blocked": False, "missing": None,
              "details": {"path": "C:\\Users\\Cherry", "message": 'Hello "Cherry" · café',
                          "payload": '<img src=x onerror="window.jsonInjected=true">',
                          "long_value": "unbroken-value-" * 45},
              "samples": [39, 0, -1.25, 1e-8]}

    def respond(route: Any) -> None:
        """Serve shipped assets without connecting to any running analysis.

        Parameters:
            route: Browser asset or API request.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        else:
            route.fulfill(status=503, json={"error": "Isolated browser fixture"})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page(viewport={"width": width, "height": 1000})
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.wait_for_function("typeof renderJson === 'function'")
            page.evaluate("""({record,theme,width}) => {
                clearTimeout(state.timer); clearTimeout(state.statusTimer); clearInterval(state.titleTimer);
                document.documentElement.dataset.theme=theme;
                const root=document.createElement('section'); root.id='json-format-fixture';
                root.className='surface';
                root.style.cssText=`margin:16px;padding:20px;width:${width < 1000 ? 380 : 760}px`;
                root.append(text('h3','Connection record'),rawBlock(record,'flow'));
                document.body.append(root);
                window.displayedJson=JSON.stringify(displayData(record),null,2);
            }""", {"record": record, "theme": theme, "width": width})
            viewer = page.locator("#json-format-fixture details")
            assert viewer.locator("pre").count() == 0
            viewer.locator("summary").click()
            pre = viewer.locator("pre")
            pre.wait_for()
            expected = page.evaluate("window.displayedJson")
            assert pre.inner_text() == expected
            assert pre.text_content() == expected
            assert json.loads(expected)["details"]["payload"] == record["details"]["payload"]
            assert pre.locator("img, script").count() == 0
            assert page.evaluate("window.jsonInjected") is None
            for kind in ["key", "string", "number", "boolean"]:
                assert pre.locator(f".json-{kind}").count() > 0
            colors = pre.evaluate("el => ['key','string','number','boolean'].map(kind => getComputedStyle(el.querySelector('.json-'+kind)).color)")
            assert len(set(colors)) == 4
            assert pre.evaluate("el => el.scrollWidth <= el.clientWidth")
            assert pre.get_attribute("tabindex") == "0"
            assert pre.evaluate("""el => {
                const first=el.firstChild;
                renderJson(el,window.displayedJson);
                return el.firstChild===first;
            }""")
            artifacts = Path("output/pretty-json-check")
            artifacts.mkdir(parents=True, exist_ok=True)
            page.locator("#json-format-fixture").screenshot(path=str(artifacts / f"json-{theme}-{width}.png"))
            viewer.locator("summary").click()
            viewer.locator("summary").click()
            assert pre.text_content() == expected
            assert viewer.locator("pre").count() == 1
            page.evaluate("""() => {
                const nullable=document.createElement('pre');
                renderJson(nullable,'{"value": null}');
                if (nullable.querySelector('.json-null')?.textContent!=='null')
                  throw new Error('JSON null must have its own style');
                for (const record of [{payload:'x'.repeat(262145)},
                    {samples:Array.from({length:13000},(_,index)=>index)}]) {
                  const pre=document.createElement('pre');
                  const source=JSON.stringify(record,null,2);
                  renderJson(pre,source);
                  if (pre.textContent!==source || pre.querySelectorAll('*').length!==1)
                    throw new Error('Large JSON must preserve all text with bounded markup');
                }
            }""")
            assert not errors, errors
        finally:
            browser.close()


@pytest.mark.parametrize(
    ("workspace", "decision"),
    [("grouped", "false_positive"), ("individual", "true_positive"),
     ("host", "inconclusive"), ("alert-evidence", "expected_behavior"),
     ("alert", "resolved"), ("drawer", "resolved")],
)
def test_review_keeps_investigation_open(workspace: str, decision: str) -> None:
    """Keep the selected investigation when a saved review removes its list row.

    Parameters:
        workspace: Evidence, host, alert or drawer investigation context.
        decision: Saved review state that no longer matches the active filter.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    script = (assets / "app.js").read_text().split("let viewPreferencesTimer = null;", 1)[0]
    evidence = {"id": "review-evidence", "profile_ip": "192.0.2.20",
                "evidence_type": "UNKNOWN_PORT", "module": "conn_analyzer",
                "timestamp": 1700000000, "threat_level": "high", "confidence": 1,
                "flow_count": 0, "alert_ids": ["review-alert"], "description": "Review fixture"}
    alert = {"alert_id": "review-alert", "ip_alerted": "192.0.2.20",
             "alert_time": 1700000000, "threat_level": "high", "evidence_count": 1,
             "evidence": [evidence], "review_status": "active"}
    saved: list[dict[str, Any]] = []
    flow_requests: list[str] = []
    fail_review = False
    errors: list[str] = []

    def respond(route: Any) -> None:
        """Serve isolated review writes and filtered lists without touching a run.

        Parameters:
            route: Browser request to fulfill.
        """
        url = urlparse(route.request.url)
        if url.path in {"/", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if url.path == "/" else "style.css")))
        elif url.path.endswith("-review"):
            change = route.request.post_data_json
            if fail_review and change["action"] == "review":
                route.fulfill(status=500, json={"error": "Review write failed"})
                return
            saved.append(change)
            if change["action"] == "delete":
                route.fulfill(json={"evidence_removed": 1, "flows_removed": 0, "shared_preserved": 0})
            else:
                route.fulfill(json={"id": change["id"], "status": change["status"],
                                    "note": change["note"].strip(), "verdict": change["verdict"]})
        elif url.path.endswith("/flows"):
            flow_requests.append(url.path)
            route.fulfill(json={"items": [], "total": 0, "linked_uid_count": 0, "next_cursor": None})
        elif url.path in {"/api/evidence", "/api/alerts"}:
            query = parse_qs(url.query)
            items = [] if saved else [evidence if url.path.endswith("evidence") else alert]
            if query.get("search") == ["review-alert"]:
                items = [alert]
            route.fulfill(json={"items": items, "total": len(items), "page_size": len(items),
                                "next_cursor": None})
        elif url.path == "/api/host-names":
            route.fulfill(json={"names": {}})
        else:
            route.fulfill(body="", content_type="text/javascript")

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page(viewport={"width": 1900, "height": 1000})
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.add_script_tag(content=script)
            page.evaluate("""async ({workspace, evidence, alert}) => {
                state.reviewAvailable=true; state.deviceView=false; state.networkOnly=false;
                state.hideExcluded=false;
                state.activeTab=['grouped','individual'].includes(workspace) ? 'evidence'
                  : workspace==='host' ? 'hosts' : 'alerts';
                document.querySelectorAll('.panel').forEach(panel =>
                  panel.classList.toggle('active',panel.id===state.activeTab));
                document.body.classList.toggle('evidence-active',state.activeTab==='evidence');
                byId('evidence-range').value='all'; byId('evidence-review').value='unreviewed';
                byId('alerts-range').value='all'; byId('alerts-review').value='open';
                state.pages.evidence.items=[evidence]; state.pages.evidence.total=1;
                state.pages.evidence.index=1; state.pages.evidence.cursors=[null,'page-two'];
                if (workspace==='grouped') {
                  state.evidenceWorkspace.group={id:'host:192.0.2.20',profile_ip:'192.0.2.20',evidence_count:1};
                  state.evidenceWorkspace.records=[evidence]; state.evidenceWorkspace.recordsLoaded=true;
                  state.evidenceWorkspace.listSignature=evidenceGroupQuery().toString();
                  byId('evidence-view').value='host'; renderEvidenceGroup();
                } else if (workspace==='individual') byId('evidence-view').value='individual';
                if (workspace==='host') {
                  state.host={ip:'192.0.2.20'}; state.hostActivity='evidence';
                  byId('hosts-list-view').hidden=true; byId('host-detail-view').hidden=false;
                  // Aggregate charts are outside this review/navigation regression.
                  refreshHostWorkspace=async () => { await loadHostEvidence(); };
                }
                if (workspace==='alert' || workspace==='alert-evidence') {
                  state.alertsWorkspace.host={ip_alerted:'192.0.2.20',alert_count:1};
                  state.alertsWorkspace.listSignature=alertRangeSignature();
                  await selectAlertDetailPane(alert);
                }
                if (workspace==='drawer') await openAlert(alert);
                else if (state.activeTab==='evidence') await selectEvidenceRecord(evidence);
                else if (workspace!=='alert') await openEvidence(evidence,[evidence],workspace==='alert-evidence');
            }""", {"workspace": workspace, "evidence": evidence, "alert": alert})
            selector = "#drawer-body" if workspace == "drawer" else (
                "#alerts-detail" if workspace == "alert" else "#evidence-detail")
            pane = page.locator(selector)
            editor = pane.locator(".review-editor")
            assert editor.evaluate("node => node.parentElement.lastElementChild === node")
            editor.locator("select").first.select_option(decision)
            editor.locator("textarea").fill("  Checked manually  ")
            editor.get_by_role("button", name="Save review", exact=True).click()
            page.wait_for_function("() => !state.requests.size")
            page.wait_for_function("""selector =>
                !document.querySelector(selector + ' .review-editor button').disabled""", arg=selector)
            assert saved[-1]["status"] == decision
            assert pane.is_visible()
            assert editor.evaluate("node => node.parentElement.lastElementChild === node")
            assert f"Current: {decision.replace('_', ' ')}" in editor.inner_text()
            assert editor.locator("textarea").input_value() == "Checked manually"
            if workspace not in {"alert", "drawer"}:
                assert page.evaluate("state.evidenceDetail.record.id") == "review-evidence"
                assert len(flow_requests) == 1
            if workspace == "grouped":
                assert page.evaluate("state.evidenceWorkspace.record.id") == "review-evidence"
                assert page.evaluate("state.evidenceWorkspace.group.id") == "host:192.0.2.20"
                page.evaluate("() => loadEvidenceGroupRecords(true)")
                assert page.evaluate("state.evidenceWorkspace.record.id") == "review-evidence"
            if workspace in {"grouped", "individual"}:
                assert page.evaluate("state.pages.evidence.index") == 1
                assert page.locator("#evidence-review").input_value() == "unreviewed"
            if workspace in {"alert", "alert-evidence"}:
                assert page.evaluate("state.alertsWorkspace.alert.alert_id") == "review-alert"
                assert page.evaluate("state.alertsWorkspace.host.ip_alerted") == "192.0.2.20"
            fail_review = True
            editor.get_by_role("button", name="Save review", exact=True).click()
            page.wait_for_function("selector => document.querySelector(selector + ' .review-feedback').textContent === 'Review write failed'", arg=selector)
            assert pane.is_visible()
            if workspace == "grouped":
                page.once("dialog", lambda dialog: dialog.accept())
                editor.get_by_role("button", name="Delete…", exact=True).click()
                page.wait_for_function("state.evidenceDetail.record === null")
                assert pane.is_hidden()
                assert saved[-1]["action"] == "delete"
            assert not errors, errors
        finally:
            browser.close()


@pytest.mark.parametrize("input_type", ["zeek_folder", "interface"])
def test_saved_filters_follow_new_analysis(input_type: str) -> None:
    """Keep selected evidence filters after page reloads and Slips restarts.

    Parameters:
        input_type: Original saved input, including a completed live capture.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    script = (assets / "app.js").read_text().split("let viewPreferencesTimer = null;", 1)[0]
    errors: list[str] = []

    def respond(route: Any) -> None:
        """Serve local assets without connecting to any active Slips run.

        Parameters:
            route: Isolated browser request.
        """
        path = urlparse(route.request.url).path
        if path == "/":
            route.fulfill(path=str(assets / "index.html"))
        elif path == "/style.css":
            route.fulfill(path=str(assets / "style.css"))
        else:
            route.fulfill(body="", content_type="text/javascript")

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page()
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.evaluate("""() => localStorage.setItem('slips-view-preferences-v1', JSON.stringify({
              controls: {'device-view': false, 'evidence-range':'24h', 'evidence-search':'live host',
                'evidence-threat':'high', 'evidence-review':'true_positive', 'evidence-view':'host',
                'evidence-scored-only':true, 'evidence-link':'linked'}, hideExcluded:false,
                evidenceRecordGrouping:'handling', evidenceRecordOrigin:'p2p', evidenceRecordThreat:'high_or_more'
            }))""")
            page.add_script_tag(content=script)
            page.evaluate("""() => {
              applyRunIdentity({output_dir:'output/en0',analysis_start:'live-start',server_pid:1});
              initializeRanges({input_type:'interface'});
              byId('evidence-range').value='24h'; byId('evidence-search').value='live host';
              state.rangeChoices.add('evidence-range');
              saveViewPreferences();
            }""")
            page.reload()
            page.add_script_tag(content=script)
            page.evaluate("""inputType => {
              applyRunIdentity({output_dir:'output/pcap',analysis_start:'capture-start',server_pid:2});
              initializeRanges({input_type:inputType}, true);
            }""", input_type)
            assert page.locator("#evidence-range").input_value() == "24h"
            assert page.locator("#evidence-search").input_value() == "live host"
            assert page.locator("#evidence-threat").input_value() == "high_or_more"
            assert page.locator("#evidence-review").input_value() == "true_positive"
            assert page.locator("#evidence-view").input_value() == "host"
            assert page.locator("#evidence-scored-only").is_checked()
            assert page.locator("#evidence-link").input_value() == "linked"
            assert page.evaluate("[state.evidenceWorkspace.recordGrouping, state.evidenceWorkspace.recordOrigin, state.evidenceWorkspace.recordThreat]") == ["handling", "p2p", "high_or_more"]
            assert page.locator("#device-view").count() == 0
            assert page.evaluate("state.hideExcluded") is False
            page.evaluate("""() => {
              byId('evidence-search').value='pcap host'; byId('evidence-range').value='7d';
              state.rangeChoices.add('evidence-range');
              saveViewPreferences();
            }""")
            page.reload()
            page.add_script_tag(content=script)
            page.evaluate("""inputType => {
              applyRunIdentity({output_dir:'output/pcap',analysis_start:'capture-start',server_pid:3});
              initializeRanges({input_type:inputType}, true);
            }""", input_type)
            assert page.locator("#evidence-search").input_value() == "pcap host"
            assert page.locator("#evidence-range").input_value() == "7d"
            page.evaluate("""inputType => {
              applyRunIdentity({output_dir:'output/pcap',analysis_start:'new-start',server_pid:4});
              initializeRanges({input_type:inputType}, true);
            }""", input_type)
            assert page.locator("#evidence-search").input_value() == "pcap host"
            assert page.locator("#evidence-range").input_value() == "7d"
            assert not errors, errors
        finally:
            browser.close()


@pytest.mark.parametrize("theme,width", [("light", 1900), ("dark", 1100)])
def test_group_records_by_type_keeps_parent_filters_and_full_pagination(
    tmp_path: Path, theme: str, width: int,
) -> None:
    """Group the selected host's records without changing the Evidence view.

    Parameters:
        tmp_path: Independent database with mixed record types.
        theme: Color scheme used for the real assets.
        width: Wide or narrower desktop viewport.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    reader = _record_types_reader(tmp_path)
    assets = Path("modules/web_interface")
    script = (assets / "app.js").read_text().split("let viewPreferencesTimer = null;", 1)[0]
    errors: list[str] = []
    queries: list[dict[str, list[str]]] = []

    def respond(route: Any) -> None:
        """Serve shipped assets and actual SQL-backed group record responses.

        Parameters:
            route: Isolated browser request.
        """
        url = urlparse(route.request.url)
        if url.path in {"/", "/style.css", "/slips-logo.png"}:
            route.fulfill(path=str(assets / ("index.html" if url.path == "/" else url.path[1:])))
        elif url.path == "/app.js":
            route.fulfill(body=script, content_type="text/javascript")
        elif url.path == "/api/evidence":
            query = parse_qs(url.query)
            queries.append(query)
            route.fulfill(json=reader.evidence(query))
        elif url.path.endswith("/flows"):
            route.fulfill(json={"items": [], "total": 0})
        else:
            route.fulfill(json={})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page(viewport={"width": width, "height": 1000})
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.evaluate("""theme => {
                setTheme(theme); state.activeTab='evidence'; state.deviceView=false; state.hideExcluded=false;
                document.body.classList.add('evidence-active');
                document.querySelectorAll('.panel').forEach(panel => panel.classList.toggle('active', panel.id==='evidence'));
                byId('evidence-range').value='all'; byId('evidence-threat').value='low_or_more';
                state.evidenceWorkspace.recordSort='time'; state.evidenceWorkspace.recordOrder='desc';
                initFilterPopups(); updateEvidenceViewportHeight();
                selectEvidenceGroup({id:'host:192.0.2.20',profile_ip:'192.0.2.20',evidence_count:122,
                    module:'conn_analyzer,p2p_trust',threat_level:'high',alert_score:0.122,alert_threshold:5});
            }""", theme)
            page.wait_for_function("state.evidenceWorkspace.recordsLoaded")
            page.get_by_role("button", name="Filters for records in this evidence group", exact=True).click()
            popup = page.locator("#evidence-record-filter-popup")
            assert "only records inside the selected evidence group" in popup.inner_text()
            page.locator("#evidence-record-grouping").select_option("type")
            page.wait_for_function("state.evidenceWorkspace.recordTypesMatching === 97 && !state.requests.has('evidenceGroupPane')")
            assert popup.is_visible()
            assert page.locator("#evidence-threat").input_value() == "low_or_more"
            assert page.evaluate("state.evidenceWorkspace.recordSort") == "time"
            assert page.locator(".evidence-record-type-toggle").count() == 3
            assert page.locator('.evidence-record-type-toggle[data-evidence-type="UNKNOWN_PORT"]').inner_text().endswith("64 records")
            assert page.locator('.evidence-record-type-toggle[data-evidence-type="ANOMALOUS_FLOW"]').inner_text().endswith("24 records")
            popup.get_by_role("button", name="Close group record filters").click()
            unknown = page.locator('.evidence-record-type-toggle[data-evidence-type="UNKNOWN_PORT"]')
            unknown.click()
            page.wait_for_function("state.evidenceWorkspace.recordType === 'UNKNOWN_PORT' && state.evidenceWorkspace.records.length === 50")
            assert queries[-1]["record_type"] == ["UNKNOWN_PORT"]
            assert queries[-1]["profile"] == ["192.0.2.20"]
            assert queries[-1]["threat"] == ["low_or_more"]
            assert queries[-1]["sort"] == ["time"]
            page.get_by_role("button", name="Load more · 50 of 64", exact=True).click()
            page.wait_for_function("state.evidenceWorkspace.records.length === 64")
            assert page.locator("#evidence-records-table tbody tr[data-clickable]").count() == 64
            assert page.locator(".evidence-record-type-toggle .evidence-quick-actions").count() == 0
            page.locator("#evidence-records-table tbody tr[data-clickable] td").first.click()
            page.wait_for_function("state.evidenceDetail.inPane && !state.requests.has('evidenceFlows')")
            assert page.locator("#evidence-detail").is_visible()
            page.evaluate("closeEvidenceDetail(false, true)")
            unknown.click()
            page.wait_for_function("state.evidenceWorkspace.recordType === '' && state.evidenceWorkspace.recordsLoaded")
            assert page.locator('.evidence-record-type-toggle[aria-expanded="true"]').count() == 0
            assert page.locator("#evidence-records-table").count() == 1
            unknown.click()
            page.wait_for_function("state.evidenceWorkspace.records.length === 50")
            page.get_by_role("button", name="Filters for records in this evidence group", exact=True).click()
            page.locator("#evidence-record-origin").select_option("p2p")
            page.wait_for_function("state.evidenceWorkspace.recordTypesMatching === 24 && !state.requests.has('evidenceGroupPane')")
            page.locator("#evidence-record-threat").select_option("high")
            page.wait_for_function("state.evidenceWorkspace.recordTypesMatching === 6 && !state.requests.has('evidenceGroupPane')")
            assert page.locator(".evidence-record-type-toggle").count() == 2
            assert page.locator("#evidence-records-table tbody tr[data-clickable]").count() == 4
            assert page.locator("#evidence-threat").input_value() == "low_or_more"
            page.locator("#evidence-record-grouping").select_option("")
            page.wait_for_function("state.evidenceWorkspace.total === 6 && !state.requests.has('evidenceGroupPane')")
            assert page.locator("#evidence-record-origin").input_value() == "p2p"
            assert page.locator("#evidence-record-threat").input_value() == "high"
            assert page.locator("#evidence-threat").input_value() == "low_or_more"
            page.get_by_role("button", name="Reset group filters", exact=True).click()
            page.wait_for_function("state.evidenceWorkspace.total === 97 && !state.requests.has('evidenceGroupPane')")
            assert page.locator("#evidence-threat").input_value() == "low_or_more"
            assert page.locator("#evidence-record-origin").input_value() == ""
            page.locator("#evidence-record-grouping").select_option("threat")
            page.wait_for_function("state.evidenceWorkspace.recordGrouping === 'threat' && state.evidenceWorkspace.recordsLoaded && !state.requests.has('evidenceGroupPane')")
            assert page.locator(".evidence-record-group-row").count() == 4
            assert page.locator("#evidence-records-table tbody tr[data-clickable]").count() == 50
            assert sum(int(row.inner_text().split(" · ")[1].split()[0])
                       for row in page.locator(".evidence-record-group-row").all()) == 50
            page.locator("#evidence-record-threat").select_option("high_or_more")
            page.wait_for_function("state.evidenceWorkspace.total === 48 && !state.requests.has('evidenceGroupPane')")
            assert queries[-1]["record_threat"] == ["high_or_more"]
            assert page.locator(".evidence-record-group-row").count() == 2
            assert page.locator("#evidence-threat").input_value() == "low_or_more"
            page.locator("#evidence-record-threat").select_option("")
            page.wait_for_function("state.evidenceWorkspace.total === 97 && !state.requests.has('evidenceGroupPane')")
            page.locator("#evidence-record-grouping").select_option("module")
            page.wait_for_function("state.evidenceWorkspace.recordGrouping === 'module' && state.evidenceWorkspace.recordsLoaded && !state.requests.has('evidenceGroupPane')")
            assert page.locator(".evidence-record-group-row").count() == 2
            page.locator("#evidence-record-grouping").select_option("handling")
            page.wait_for_function("state.evidenceWorkspace.recordGrouping === 'handling' && state.evidenceWorkspace.recordsLoaded && !state.requests.has('evidenceGroupPane')")
            assert page.locator(".evidence-record-group-row").count() == 2
            assert page.locator(".evidence-record-group-row").all_inner_texts() == ["EXCLUDED · 1 LOADED", "SCORED · 49 LOADED"]
            page.get_by_role("button", name="Load more · 50 of 97", exact=True).click()
            page.wait_for_function("state.evidenceWorkspace.records.length === 97")
            assert sum(int(row.inner_text().split(" · ")[1].split()[0])
                       for row in page.locator(".evidence-record-group-row").all()) == 97
            assert page.evaluate("state.evidenceWorkspace.recordSort") == "time"
            first_record = page.locator("#evidence-records-table tbody tr[data-clickable]").first.get_attribute("data-evidence-id")
            page.locator("#evidence-records-table tbody tr[data-clickable] td").first.click()
            page.wait_for_function("state.evidenceDetail.inPane && !state.requests.has('evidenceFlows')")
            assert page.evaluate("state.evidenceDetail.records[0].id") == first_record
            page.evaluate("closeEvidenceDetail(false, true)")
            page.get_by_role("button", name="Filters for records in this evidence group", exact=True).click()
            page.locator("#evidence-record-grouping").select_option("type")
            page.wait_for_function("state.evidenceWorkspace.recordTypesMatching === 97 && !state.requests.has('evidenceGroupPane')")
            artifacts = Path("output/evidence-record-types-check")
            artifacts.mkdir(parents=True, exist_ok=True)
            page.screenshot(path=str(artifacts / f"types-{theme}.png"))
            popup.get_by_role("button", name="Close group record filters").click()
            page.screenshot(path=str(artifacts / f"groups-{theme}.png"))
            page.evaluate("""() => {
                const filters=state.evidenceWorkspace;
                filters.recordSearch='same search';filters.recordOrigin='p2p';filters.recordThreat='high';
                selectEvidenceGroup({id:'host:192.0.2.21',profile_ip:'192.0.2.21',
                    evidence_count:1,module:'conn_analyzer',threat_level:'high'});
            }""")
            assert page.locator("#evidence-record-search").input_value() == "same search"
            assert page.locator("#evidence-record-origin").input_value() == "p2p"
            assert page.locator("#evidence-record-threat").input_value() == "high"
            assert not errors, errors
        finally:
            browser.close()


def test_many_record_types_keep_table_readable_and_selected_type_in_view(tmp_path: Path) -> None:
    """Keep an opened record list usable among many collapsed type sections.

    Parameters:
        tmp_path: Isolated evidence database with more than a dozen types.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    reader = _record_types_reader(tmp_path)
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.executemany("UPDATE evidence SET evidence_type=? WHERE evidence_id=?", [
            (f"TEST_TYPE_{index:02}", f"record-{index:03}") for index in range(20, 40) if index % 4])
    assets = Path("modules/web_interface")
    script = (assets / "app.js").read_text().split("let viewPreferencesTimer = null;", 1)[0]
    errors: list[str] = []

    def respond(route: Any) -> None:
        """Serve the actual UI with its group queries backed by fixture SQL.

        Parameters:
            route: Intercepted test request.
        """
        url = urlparse(route.request.url)
        if url.path in {"/", "/style.css", "/slips-logo.png"}:
            route.fulfill(path=str(assets / ("index.html" if url.path == "/" else url.path[1:])))
        elif url.path == "/app.js":
            route.fulfill(body=script, content_type="text/javascript")
        elif url.path == "/api/evidence":
            route.fulfill(json=reader.evidence(parse_qs(url.query)))
        else:
            route.fulfill(json={})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page(viewport={"width": 1800, "height": 1100})
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.evaluate("""() => {
                state.activeTab='evidence'; state.deviceView=false; state.hideExcluded=false;
                document.body.classList.add('evidence-active');
                document.querySelectorAll('.panel').forEach(panel => panel.classList.toggle('active', panel.id==='evidence'));
                byId('evidence-range').value='all'; state.evidenceWorkspace.recordGrouping='type';
                updateEvidenceViewportHeight();
                selectEvidenceGroup({id:'host:192.0.2.20',profile_ip:'192.0.2.20',evidence_count:122});
            }""")
            page.wait_for_function("state.evidenceWorkspace.recordsLoaded")
            assert page.locator(".evidence-record-type-toggle").count() == 18
            table = page.locator(".evidence-record-table-scroll")
            assert table.bounding_box()["height"] >= 250
            last = page.locator(".evidence-record-type-toggle").last
            last.click()
            page.wait_for_function("state.evidenceWorkspace.recordType === 'UNKNOWN_PORT' && state.evidenceWorkspace.recordsLoaded")
            assert table.bounding_box()["height"] >= 250
            sections = page.locator(".evidence-record-type-sections")
            selected = page.locator(".evidence-record-type-toggle[aria-expanded='true']")
            assert selected.bounding_box()["y"] >= sections.bounding_box()["y"] - 1
            assert table.bounding_box()["y"] + table.bounding_box()["height"] <= sections.bounding_box()["y"] + sections.bounding_box()["height"] + 1
            position = sections.evaluate("element => element.scrollTop")
            page.evaluate("renderEvidenceGroup()")
            assert sections.evaluate("element => element.scrollTop") == position
            page.get_by_role("button", name="Load more · 50 of 65", exact=True).click()
            page.wait_for_function("state.evidenceWorkspace.records.length === 65")
            assert abs(sections.evaluate("element => element.scrollTop") - position) <= 8
            assert not errors, errors
        finally:
            browser.close()


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_group_record_table_sorts_filters_and_opens_details(tmp_path: Path, theme: str) -> None:
    """Exercise full-group record controls against real SQLite API responses.

    Parameters:
        tmp_path: Independent evidence database.
        theme: Daylight or dark presentation.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    reader = _group_records_reader(tmp_path)
    assets = Path("modules/web_interface")
    queries: list[dict[str, list[str]]] = []
    errors: list[str] = []

    def route_request(route: Any) -> None:
        """Serve the actual web assets and read only the fixture database.

        Parameters:
            route: Isolated browser request.
        """
        url = urlparse(route.request.url)
        if url.path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if url.path == "/" else url.path[1:])))
        elif url.path == "/api/evidence":
            query = parse_qs(url.query)
            queries.append(query)
            route.fulfill(json=reader.evidence(query))
        elif url.path.endswith("/flows"):
            route.fulfill(json={"items": [], "total": 0, "next_cursor": None})
        elif url.path == "/api/host-names":
            route.fulfill(json={"names": {}})
        else:
            route.fulfill(status=503, json={"error": "Isolated browser fixture"})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        page = browser.new_page(viewport={"width": 1900, "height": 1000})
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.route("**/*", route_request)
        page.goto("http://slips.test/")
        page.wait_for_function("typeof selectEvidenceGroup === 'function'")
        page.evaluate("""theme => {
            clearTimeout(state.timer); clearTimeout(state.statusTimer); clearInterval(state.titleTimer);
            setTheme(theme); state.activeTab='evidence'; state.deviceView=false; state.hideExcluded=false;
            document.body.classList.add('evidence-active');
            document.querySelectorAll('.panel').forEach(panel => panel.classList.toggle('active',panel.id==='evidence'));
            byId('evidence-range').value='all'; updateEvidenceViewportHeight();
            selectEvidenceGroup({id:'host:192.0.2.20',profile_ip:'192.0.2.20',evidence_count:123,
                module:'conn_analyzer,p2p_trust',threat_level:'high',alert_score:0.122,alert_threshold:5});
        }""", theme)
        page.wait_for_function("state.evidenceWorkspace.recordsLoaded && state.evidenceWorkspace.records.length === 50")
        table = page.locator("#evidence-records-table")
        rows = table.locator("tbody tr[data-clickable]")
        assert table.locator("th").count() == 8
        assert "timewindow" not in table.inner_text().lower()
        assert "From P2P" in table.inner_text()
        assert "reporter-" in table.inner_text()
        assert "Unavailable" in table.locator('tr[data-evidence-id="record-120"]').inner_text()
        assert "Excluded" in table.locator('tr[data-evidence-id="record-121"]').inner_text()
        page.get_by_role("button", name="Load more", exact=False).click()
        page.wait_for_function("state.evidenceWorkspace.records.length === 100")
        assert queries[-1].get("cursor")
        assert rows.count() == 100
        for key in ("time", "type", "threat", "score", "confidence", "flows", "alert", "description"):
            header = table.locator(f'th[data-sort="{key}"]')
            previous = page.evaluate("state.evidenceWorkspace.generation")
            header.click()
            page.wait_for_function("value => state.evidenceWorkspace.generation > value && !state.requests.has('evidenceGroupPane')", arg=previous)
            assert queries[-1]["sort"] == [key]
            assert not queries[-1].get("cursor")
            assert header.get_attribute("aria-sort") in {"ascending", "descending"}
            direction = queries[-1]["order"][0]
            previous = page.evaluate("state.evidenceWorkspace.generation")
            header.press("Enter")
            page.wait_for_function("value => state.evidenceWorkspace.generation > value && !state.requests.has('evidenceGroupPane')", arg=previous)
            assert queries[-1]["order"] == (["asc"] if direction == "desc" else ["desc"])
        search = page.locator("#evidence-record-search")
        page.evaluate("byId('evidence-search').value='alpha'")
        search.fill("needle")
        search.press("Enter")
        page.wait_for_function("state.evidenceWorkspace.total === 1 && !state.requests.has('evidenceGroupPane')")
        assert rows.count() == 1
        assert rows.first.get_attribute("data-evidence-id") == "record-003"
        assert queries[-1]["search"] == ["alpha"]
        assert queries[-1]["record_search"] == ["needle"]
        assert all(query.get("include_full_total") == ["0"] for query in queries)
        assert search.evaluate("element => document.activeElement === element")
        page.evaluate("byId('evidence-search').value='beta'")
        search.press("Enter")
        page.wait_for_function("state.evidenceWorkspace.total === 0 && !state.requests.has('evidenceGroupPane')")
        assert "No matching records" in table.inner_text()
        assert page.locator(".evidence-record-list > .evidence-right-head h3").inner_text() == "Records · 0"
        page.evaluate("byId('evidence-search').value=''")
        search.fill("")
        page.get_by_role("button", name="Filters for records in this evidence group", exact=True).click()
        origin = page.locator("#evidence-record-origin")
        origin.select_option("p2p")
        page.wait_for_function("state.evidenceWorkspace.total === 31 && !state.requests.has('evidenceGroupPane')")
        assert rows.count() == 31
        assert rows.locator(".p2p-origin").count() == 31
        assert queries[-1]["origin"] == ["p2p"]
        level = page.locator("#evidence-record-threat")
        level.select_option("high")
        page.wait_for_function("state.evidenceWorkspace.total === 6 && !state.requests.has('evidenceGroupPane')")
        assert rows.locator(".threat-high").count() == 6
        assert queries[-1]["record_threat"] == ["high"]
        level.select_option("")
        page.wait_for_function("state.evidenceWorkspace.total === 31 && !state.requests.has('evidenceGroupPane')")
        page.evaluate("() => loadEvidenceGroupRecords(true)")
        assert origin.input_value() == "p2p"
        origin.select_option("local")
        page.wait_for_function("state.evidenceWorkspace.total === 92 && !state.requests.has('evidenceGroupPane')")
        assert rows.locator(".p2p-origin").count() == 0
        page.evaluate("""() => {
            const table=document.querySelector('.evidence-record-table-scroll');
            table.scrollLeft=200; table.scrollTop=100;
        }""")
        position = page.locator(".evidence-record-table-scroll").evaluate("el => [el.scrollLeft,el.scrollTop]")
        page.evaluate("() => loadEvidenceGroupRecords(true)")
        assert page.locator(".evidence-record-table-scroll").evaluate("el => [el.scrollLeft,el.scrollTop]") == position
        origin.select_option("")
        page.wait_for_function("state.evidenceWorkspace.total === 123 && !state.requests.has('evidenceGroupPane')")
        page.evaluate("""() => {
            state.evidenceWorkspace.recordSort='time'; state.evidenceWorkspace.recordOrder='desc';
            return loadEvidenceGroupRecords(true);
        }""")
        page.locator(".evidence-record-table-scroll").evaluate("el => {el.scrollLeft=0; el.scrollTop=0;}")
        artifacts = Path("output/evidence-record-table-check")
        artifacts.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(artifacts / f"records-{theme}.png"))
        rows.first.click()
        page.wait_for_function("state.evidenceDetail.inPane && !state.requests.has('evidenceFlows')")
        assert page.locator("#evidence-detail").is_visible()
        assert table.is_visible()
        page.evaluate("renderEvidenceGroupControls()")
        page.get_by_role("button", name="Evidence filters", exact=True).click()
        page.locator("#evidence-group-controls").get_by_role("button", name="None", exact=True).click()
        page.wait_for_function("!state.requests.has('evidence') && state.pages.evidence.items.length > 1")
        page.keyboard.press("Escape")
        workspace = page.locator("#evidence-workspace")
        evidence_list = page.locator(".evidence-left")
        assert page.locator("#evidence-right").is_hidden()
        assert page.locator("#evidence-group-divider").is_hidden()
        assert page.locator("#evidence-detail-divider").is_hidden()
        assert evidence_list.bounding_box()["width"] == workspace.bounding_box()["width"]
        page.locator("#evidence-table tbody tr[data-clickable]").first.click()
        page.wait_for_function("state.evidenceDetail.inPane && !state.requests.has('evidenceFlows')")
        assert page.locator("#evidence-right").is_hidden()
        assert page.locator("#evidence-right").inner_html() == ""
        assert page.locator("#evidence-detail-divider").is_hidden()
        assert .49 < evidence_list.bounding_box()["width"] / workspace.bounding_box()["width"] < .51
        assert page.locator("#evidence-detail").bounding_box()["width"] > .48 * workspace.bounding_box()["width"]
        divider = page.locator("#evidence-group-divider")
        assert divider.is_visible()
        width = evidence_list.bounding_box()["width"]
        divider.focus()
        divider.press("ArrowLeft")
        assert evidence_list.bounding_box()["width"] == pytest.approx(width - 24, abs=1)
        width = evidence_list.bounding_box()["width"]
        first_id = page.evaluate("state.evidenceDetail.record.id")
        second = page.locator("#evidence-table tbody tr[data-clickable]").nth(1)
        second.focus()
        second.press("Enter")
        page.wait_for_function("id => state.evidenceDetail.record.id !== id", arg=first_id)
        assert second.get_attribute("class") and "selected" in second.get_attribute("class")
        page.evaluate("() => loadEvidence()")
        assert page.locator("#evidence-right").is_hidden()
        assert evidence_list.bounding_box()["width"] == width
        assert page.locator("#evidence-detail").is_visible()
        page.evaluate("closeEvidenceDetail()")
        assert evidence_list.bounding_box()["width"] == workspace.bounding_box()["width"]
        assert divider.is_hidden()
        page.locator("#evidence-table tbody tr[data-clickable]").first.click()
        page.wait_for_function("state.evidenceDetail.inPane && !state.requests.has('evidenceFlows')")
        assert evidence_list.bounding_box()["width"] == width
        page.get_by_role("button", name="Evidence filters", exact=True).click()
        page.locator("#evidence-group-controls").get_by_role("button", name="Type", exact=True).click()
        page.wait_for_function("!state.requests.has('evidence') && state.pages.evidence.items.length > 0")
        page.keyboard.press("Escape")
        assert page.locator("#evidence-right").is_visible()
        assert divider.is_visible()
        page.locator("#evidence-table tbody tr[data-clickable]").first.click()
        page.wait_for_function("state.evidenceWorkspace.recordsLoaded && !state.requests.has('evidenceGroupPane')")
        page.locator("#evidence-records-table tbody tr[data-clickable]").first.click()
        page.wait_for_function("state.evidenceDetail.inPane && !state.requests.has('evidenceFlows')")
        assert page.locator("#evidence-right").is_visible()
        assert page.locator("#evidence-detail-divider").is_visible()
        assert not errors
        browser.close()


@pytest.mark.parametrize("storage", ["fresh", "saved", "blocked"])
def test_web_defaults_and_saved_view_choices(storage: str) -> None:
    """Start with light, device and current-network views while retaining choices.

    Parameters:
        storage: Fresh browser, explicit old choices, or unavailable storage.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    errors: list[str] = []
    queries: list[dict[str, list[str]]] = []

    def route_request(route: Any) -> None:
        """Serve isolated assets and advertise live filtering support.

        Parameters:
            route: Intercepted browser request.
        """
        url = urlparse(route.request.url)
        if url.path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if url.path == "/" else url.path[1:])))
        elif url.path == "/api/identity":
            route.fulfill(json={"input_type":"interface", "network_filter_supported":True,
                "device_view_supported":True, "current_network_start":100})
        elif url.path == "/api/hosts":
            queries.append(parse_qs(url.query))
            route.fulfill(json={"items":[], "total":0})
        else:
            route.fulfill(status=503, json={"error":"Isolated fixture"})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        page = browser.new_page()
        page.on("pageerror", lambda error: errors.append(str(error)))
        if storage == "saved":
            page.add_init_script("""if (!sessionStorage.getItem('seeded')) {
                localStorage.setItem('slips-theme','dark');
                localStorage.setItem('slips-network-only','0');
                localStorage.setItem('slips-view-preferences-v1',JSON.stringify({controls:{'device-view':false}}));
                sessionStorage.setItem('seeded','1');
            }""")
        elif storage == "blocked":
            page.add_init_script("""Storage.prototype.getItem = () => { throw new Error('Storage unavailable'); };
                Storage.prototype.setItem = () => { throw new Error('Storage unavailable'); };""")
        page.route("**/*", route_request)
        page.goto("http://slips.test/")
        page.wait_for_function("state.networkFilterSupported && state.deviceViewSupported")
        enabled = storage != "saved"
        assert page.locator("html").get_attribute("data-theme") == ("light" if enabled else "dark")
        assert page.locator("#device-view").count() == 0
        assert page.evaluate("state.deviceView") is True
        assert page.locator("#network-filter").is_checked() is enabled
        page.evaluate("() => loadHosts()")
        assert queries[-1].get("network") == ["connection"]
        assert queries[-1].get("device") == ["1"]
        if storage == "fresh":
            page.locator("#theme-toggle").click()
            page.get_by_role("button", name="Overview filters", exact=True).click()
            page.locator("#network-filter").uncheck()
            page.reload()
            page.wait_for_function("state.networkFilterSupported && state.deviceViewSupported")
            assert page.locator("html").get_attribute("data-theme") == "dark"
            assert page.locator("#device-view").count() == 0
            assert page.evaluate("state.deviceView") is True
            assert not page.locator("#network-filter").is_checked()
        page.evaluate("""() => {
            updateNetworkFilterAvailability({input_type:'pcap',network_filter_supported:false});
            updateDeviceViewAvailability({device_view_supported:false});
        }""")
        assert page.locator("#network-filter").is_disabled()
        assert page.locator("#device-view").count() == 0
        assert page.evaluate("() => rangeQuery('hosts').has('network') || rangeQuery('hosts').has('device')") is False
        assert not errors
        browser.close()


@pytest.mark.parametrize("protocol", ["arp", "dns"])
@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("width", [320, 900])
def test_protocol_only_cards_and_reverse_dns_outcomes(protocol: str, theme: str, width: int) -> None:
    """Explain natural ARP records and distinguish reverse DNS outcomes.

    Parameters:
        protocol: Standalone protocol record shown in the investigation pane.
        theme: Browser color theme.
        width: Available detail pane width in pixels.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")

    def route_request(route: Any) -> None:
        """Serve assets and empty API data for an isolated browser.

        Parameters:
            route: Browser request to fulfill.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        else:
            route.fulfill(status=503, json={"error": "Isolated test"})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        page = browser.new_page()
        page.route("**/*", route_request)
        page.goto("http://slips.test/")
        page.wait_for_function("typeof flowCard === 'function'")
        card = page.evaluate("""protocol => {
            const card = flowCard({uid:'arp-or-dns', network_flow:null,
                protocol_flows:[{flow_type:protocol, flow:{type_:protocol, uid:'arp-or-dns'}}]});
            return {message:card.textContent, warnings:card.querySelectorAll('.flow-missing').length};
        }""", protocol)
        if protocol == "arp":
            assert card["warnings"] == 0
            assert "does not create a conn.log" in card["message"]
            assert "Related ARP" not in card["message"]
            page.evaluate("""({theme, width}) => {
                document.documentElement.dataset.theme = theme;
                const pane = document.createElement('section');
                pane.id = 'arp-layout-test';
                pane.style.width = width + 'px';
                pane.append(flowCard({uid:'arp-layout', network_flow:null, protocol_flows:[{
                    flow_type:'arp', flow:{saddr:'192.168.1.20', daddr:'192.168.1.212', operation:'request'}
                }]}));
                document.body.append(pane);
            }""", {"theme": theme, "width": width})
            pane = page.locator("#arp-layout-test")
            for inspector in (False, True):
                pane.evaluate("(pane, inspector) => pane.classList.toggle('host-flow-inspector', inspector)", inspector)
                fields = pane.locator(".protocol-field")
                source, destination = fields.nth(0), fields.nth(1)
                assert source.locator(":scope > small").inner_text() == "SOURCE IP"
                assert destination.locator(":scope > small").inner_text() == "DESTINATION IP"
                assert "192.168.1.20" in source.inner_text()
                assert "192.168.1.212" in destination.inner_text()
                assert source.locator("button").count() == 1
                assert destination.locator("button").count() == 1
                left, right = source.bounding_box(), destination.bounding_box()
                assert left["x"] + left["width"] <= right["x"]
                assert left["y"] == right["y"]
                assert left["width"] == pytest.approx(right["width"], abs=1)
        else:
            assert card["warnings"] == 1
        assert "primary flow row is unavailable" not in card["message"]
        for status, expected in [
            ("no_record", "Lookup returned no reverse DNS name"),
            ("error", "Lookup failed; Slips will retry"),
            ("", "No lookup result recorded yet"),
        ]:
            assert page.evaluate("status => reverseDnsDetails({ti:{reverse_dns_lookup:{status}}}).textContent", status) == expected
        assert page.evaluate("reverseDnsDetails({ti:{reverse_dns:'dns.google'}}).textContent") == "dns.google"
        browser.close()


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_subnet_findings_keep_source_and_destination_roles(theme: str) -> None:
    """Show high source and informational destination findings separately.

    Parameters:
        theme: Browser color theme.
    """
    factory = ModuleFactory()
    helper = factory.create_conn_analyzer_set_evidence_helper()
    helper.different_localnet_usage("timewindow1", SimpleNamespace(
        saddr="10.0.2.2", daddr="10.0.2.15", proto="icmp", sport=11, dport=0,
        interface="default", starttime=147.026993, uid="subnet-flow",
    ), "both", "192.168.0.0/16")
    records = []
    for call in helper.db.set_evidence.call_args_list:
        evidence = call.args[0]
        records.append({**utils.to_dict(evidence), "profile_ip": evidence.profile.ip,
            "timestamp": 147.026993, "threat_level": str(evidence.threat_level),
            "module": Modules.CONN_ANALYZER.value, "alert_ids": [],
            "twid": "timewindow1", "flow_count": 1})
    assert [record["threat_level"] for record in records] == ["high", "info"]
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    errors: list[str] = []

    def route_request(route: Any) -> None:
        """Serve assets and isolated flow results.

        Parameters:
            route: Browser request intercepted for this test.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        elif path.endswith("/flows"):
            route.fulfill(json={"items": [{"uid": "subnet-flow", "network_flow": {
                "uid": "subnet-flow", "table": "flows", "flow": {
                    "saddr": "10.0.2.2", "daddr": "10.0.2.15", "proto": "icmp", "sport": 11, "dport": 0,
                }}, "protocol_flows": []}], "linked_uid_count": 1})
        elif path == "/api/host-names":
            route.fulfill(json={"names": {}})
        else:
            route.fulfill(status=503, json={"error": "Isolated fixture"})

    with playwright.sync_playwright() as engine:
        try:
            browser = engine.chromium.launch(channel="chrome", headless=True)
        except playwright.Error as error:
            pytest.skip(f"Chrome is unavailable: {error}")
        page = browser.new_page(viewport={"width": 1600, "height": 1100})
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.route("**/*", route_request)
        page.goto("http://slips.test/")
        page.wait_for_function("() => state.requests.size === 0")
        page.evaluate("""({theme}) => {
            clearTimeout(state.timer); clearTimeout(state.statusTimer); clearInterval(state.titleTimer);
            setTheme(theme); state.activeTab='evidence'; state.deviceView=false;
            document.querySelectorAll('.panel').forEach(panel => panel.classList.toggle('active',panel.id==='evidence'));
            document.body.classList.add('evidence-active');
            state.whitelists={evidence_types:[]};
        }""", {"theme": theme})
        for record in records:
            page.evaluate("async (record) => { await openEvidence(record); }", record)
            detail = page.locator("#evidence-detail-content")
            metadata = detail.locator("details.evidence-detail-record")
            assert not metadata.evaluate("el => el.open")
            assert metadata.locator(".entity-card").count() == 0
            assert not metadata.locator(".detail-row").first.is_visible()
            assert metadata.get_by_role("button", name="Copy ID", exact=True).is_visible()
            assert metadata.get_by_role("button", name="JSON", exact=True).is_visible()
            metadata.get_by_text("Evidence record", exact=True).click()
            assert metadata.evaluate("el => el.open")
            assert record["id"] in metadata.inner_text()
            assert metadata.locator(".detail-row .ip-link").count() == 0
            metadata.locator("summary").press("Enter")
            assert not metadata.evaluate("el => el.open")
            assert record["description"].split(". ")[0] == detail.locator("h2").evaluate("""node => {
                const copy=node.cloneNode(true);
                copy.querySelectorAll('.host-name').forEach(name => name.remove());
                return copy.textContent;
            }""")
            assert "ICMP type: 11; code: 0" in detail.inner_text()
            assert "Source port" not in detail.locator(".evidence-detail-record").inner_text()
            assert "Destination port" not in detail.locator(".evidence-detail-record").inner_text()
            assert detail.locator(".whitelist-dst-port").evaluate("el => el.closest('label').hidden")
            assert detail.locator(".flow-path").inner_text().count("Port ") == 0
            assert "ICMP type 11" in detail.locator(".flow-path").inner_text()
            assert "ICMP code 0" in detail.locator(".flow-path").inner_text()
            assert record["threat_level"] in detail.locator(".evidence-detail-stats").inner_text()
            assert page.evaluate("(record) => [...whitelistSuggestions(record, [{network_flow:{flow:{proto:'icmp',saddr:'10.0.2.2',daddr:'10.0.2.15',sport:11,dport:0}}}])].map(([key]) => key)", record) == [record["profile_ip"], record["victim"]["value"]]
        assert errors == []
        browser.close()


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_peer_detection_details_lead_in_evidence_hosts_and_p2p(
    theme: str,
) -> None:
    """Show the actual finding first and retain the peer packet in every view.

    Parameters:
        theme: Browser color theme.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    errors: list[str] = []
    requests: list[str] = []
    detection = {
        "evidence_type": "UNKNOWN_PORT",
        "module": "conn_analyzer",
        "rule_version": "rule-1",
        "description": "Connection to unknown TCP port 8123",
        "proto": "tcp",
        "src_port": 45000,
        "dst_port": 8123,
        "src_ip": "192.0.2.10",
        "dst_ip": "192.0.2.20",
        "observed_at": 1792830000,
    }
    record = {
        "id": "peer-evidence",
        "evidence_type": "P2P_REPORT",
        "profile_ip": "192.0.2.10",
        "timestamp": 1792830001,
        "description": "Peer report",
        "module": "p2p_trust",
        "threat_level": "low",
        "confidence": 0.8,
        "flow_count": 0,
        "alert_ids": [],
        "twid": "timewindow1",
        "peer_report": {
            "peer_id": "peer-A",
            "peer_ip": "192.0.2.2",
            "message_type": "report",
            "score": 0.2,
            "confidence": 0.8,
            "provenance": [detection],
        },
    }
    RunDataReader._annotate_peer_detection(record)
    activity = {
        "timestamp": 1792830001,
        "message_type": "report",
        "direction": "received",
        "peer": "peer-A",
        "target": "192.0.2.10",
        "score": 0.2,
        "confidence": 0.8,
        "message": {
            "key": "192.0.2.10",
            "evaluation": {
                "score": 0.2,
                "confidence": 0.8,
                "provenance": [
                    detection,
                    {
                        **detection,
                        "evidence_type": "LONG_CONNECTION",
                        "description": "Connection lasted one hour",
                    },
                ],
            },
        },
    }

    def route_request(route: Any) -> None:
        """Use real assets and isolated API records without a running capture.

        Parameters:
            route: Intercepted browser request.
        """
        path = urlparse(route.request.url).path
        requests.append(path)
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(
                path=str(assets / ("index.html" if path == "/" else path[1:]))
            )
        elif path == "/api/evidence":
            route.fulfill(
                json={
                    "items": [record],
                    "total": 1,
                    "page_size": 1,
                    "next_cursor": None,
                }
            )
        elif path == "/api/host-names":
            route.fulfill(json={"names": {}})
        else:
            route.fulfill(status=503, json={"error": "Isolated fixture"})

    with playwright.sync_playwright() as engine:
        try:
            browser = engine.chromium.launch(channel="chrome", headless=True)
        except playwright.Error as error:
            pytest.skip(f"Chrome is unavailable: {error}")
        page = browser.new_page(viewport={"width": 1600, "height": 1100})
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.route("**/*", route_request)
        page.goto("http://slips.test/")
        page.wait_for_function("() => state.requests.size === 0")
        page.evaluate(
            """async ({record,activity,theme}) => {
            clearTimeout(state.timer); clearTimeout(state.statusTimer); clearInterval(state.titleTimer);
            setTheme(theme); state.activeTab='evidence'; state.deviceView=false;
            state.computerName='Cherry.local';
            state.whitelists={evidence_types:[]}; state.pages.evidence.items=[record];
            byId('evidence-view').value='individual'; renderEvidenceTable({items:[record]});
            await openEvidence(record);
            window.peerTestRecord=record; window.peerTestActivity=activity;
        }""",
            {"record": record, "activity": activity, "theme": theme},
        )
        evidence_type = (
            page.locator("#evidence-table tbody tr")
            .first.locator("td")
            .nth(2)
            .inner_text()
        )
        assert (
            evidence_type.startswith("Unknown Port")
            and "From P2P" in evidence_type
        )
        detail = page.locator("#evidence-detail-content")
        assert "timewindow" not in detail.inner_text().lower()
        assert "time window" not in detail.inner_text().lower()
        assert detail.locator("h2").inner_text() == "192.0.2.10 connected to unknown port 8123/TCP on 192.0.2.20"
        summary = detail.locator(".peer-evidence-summary")
        assert summary.locator(".peer-evidence-endpoints > span").nth(0).inner_text().startswith("Source: 192.0.2.10")
        assert summary.locator(".peer-evidence-endpoints > span").nth(1).inner_text().startswith("Destination: 192.0.2.20")
        assert "Reported by 192.0.2.2" in summary.inner_text()
        assert summary.locator("button").count() == 3
        assert "Connection to unknown TCP port 8123" in detail.inner_text()
        metadata = detail.locator("details.evidence-detail-record")
        assert not metadata.evaluate("el => el.open")
        metadata.evaluate("el => el.open = true")
        assert "time window" not in metadata.inner_text().lower()
        assert "timewindow1" not in metadata.inner_text().lower()
        assert (
            "peer-A" in detail.inner_text()
            and "192.0.2.2" in detail.inner_text()
        )
        metadata.evaluate("el => el.open = false")
        assert not any(path.endswith("/flows") for path in requests)
        connection_nodes = detail.locator(".peer-connection .peer-role-node")
        assert "Source" in connection_nodes.nth(0).inner_text()
        assert "192.0.2.10" in connection_nodes.nth(0).inner_text()
        assert "192.0.2.20" in connection_nodes.nth(1).inner_text()
        assert connection_nodes.locator(".host-label > code").all_text_contents() == ["192.0.2.10", "192.0.2.20"]
        delivery_nodes = detail.locator(".peer-delivery .peer-role-node")
        assert "Reporting Slips" in delivery_nodes.nth(0).inner_text()
        assert "192.0.2.2" in delivery_nodes.nth(0).inner_text()
        assert "Report receiver" in delivery_nodes.nth(1).inner_text()
        assert "Cherry.local" in delivery_nodes.nth(1).inner_text()
        assert "does not establish an attack" not in detail.inner_text()
        page.evaluate("""async () => {
            state.host={ip:'192.0.2.10',evidence_count:1}; state.activeTab='hosts';
            await loadHostEvidence();
        }""")
        host_type = (
            page.locator("#host-evidence-table tbody tr")
            .first.locator("td")
            .nth(2)
            .inner_text()
        )
        assert host_type.startswith("Unknown Port") and "From P2P" in host_type
        page.evaluate("""() => {
            state.p2p={activity:[window.peerTestActivity], peers:[{peer_id:'peer-A',ip:'192.0.2.2'}]};
            renderP2PMessages(); openP2PMessage(window.peerTestActivity);
        }""")
        p2p_type = (
            page.locator("#p2p-activity-table tbody tr")
            .first.locator("td")
            .nth(2)
            .inner_text()
        )
        assert "Unknown Port" in p2p_type and "Long Connection" in p2p_type
        message = page.locator("#p2p-message-detail")
        assert "Connection to unknown TCP port 8123" in message.inner_text()
        assert "Connection lasted one hour" in message.inner_text()
        assert "peer-A" in message.inner_text()
        page.evaluate("renderP2PMessageDetail({...window.peerTestActivity, direction:'sent'})")
        sent_nodes = message.locator(".peer-delivery .peer-role-node")
        assert "Cherry.local" in sent_nodes.nth(0).inner_text()
        assert "192.0.2.2" in sent_nodes.nth(1).inner_text()
        assert (
            page.evaluate("p2pMessageContent(window.peerTestActivity)")
            == activity["message"]
        )
        assert (
            page.evaluate(
                "evidenceTypeLabel({message_type:'report',message:{evaluation:{score:0}}})"
            )
            == "Type not supplied"
        )
        for raw, expected in [
            ("UNKNOWN_PORT", "Unknown Port"), ("Unknown port", "Unknown Port"),
            ("unknown port", "Unknown Port"), ("ARP_SCAN", "ARP Scan"),
            ("CONNECTION_WITHOUT_DNS", "Connection Without DNS"),
            ("ML_ONLINE_MALICIOUS_FLOW", "ML Suspicious Flow · Online"),
            ("TLS_PROVIDER_IMPERSONATION", "Suspected TLS Provider Impersonation"),
            ("HTTP_BINARY_POST_WITHOUT_CONTENT_TYPE", "Binary HTTP POST Without Content-Type"),
        ]:
            assert page.evaluate("value => evidenceTypeLabel({evidence_type:value,module:'conn_analyzer'})", raw) == expected
            assert page.evaluate("value => alertTypeName(value)", raw) == expected
        assert record["peer_report"]["provenance"][0]["evidence_type"] == "UNKNOWN_PORT"
        assert page.evaluate("evidenceTypeCell({evidence_type:'UNKNOWN_PORT',module:'conn_analyzer,p2p_trust'}).textContent").endswith("Includes P2P")
        assert page.evaluate("evidenceTypeLabel({message_type:'report',archived_report:true})") == "Type unavailable"
        assert page.evaluate("""() => {
            const panel=peerDetectionPanel({message:{evaluation:{provenance:[{evidence_type:'UNKNOWN_PORT',proto:17,
                description:'<img src=x onerror=alert(1)>',dst_port:false}]}}});
            return !panel.querySelector('img') && panel.textContent.includes('<img');
        }""")
        page.evaluate("record => openEvidence(record,[record],true)", record)
        assert page.locator("#alerts-evidence-pane .peer-connection").count() == 1
        assert page.locator("#alerts-evidence-pane .peer-delivery").count() == 1
        page.evaluate("""record => {
            state.activeTab='evidence';
            return openEvidence(record,[record]);
        }""", record)
        legacy = {**record, "profile_ip": "192.168.1.249", "peer_report": {
            **record["peer_report"], "peer_ip": "192.168.1.196", "provenance": [{
                "evidence_type": "UNKNOWN_PORT", "module": "conn_analyzer",
                "description": "Connection to unknown destination port 6668/TCP destination IP 192.168.1.200.",
                "src_port": 6668, "dst_port": 6668,
            }]}}
        legacy.pop("reported_detections", None)
        screenshot_record = {**legacy, "profile_ip": "192.168.1.163", "peer_report": {
            **legacy["peer_report"], "peer_ip": "192.168.1.170", "provenance": [{
                "evidence_type": "UNKNOWN_PORT", "module": "conn_analyzer",
                "description": "Connection to unknown destination port 55000/TCP destination IP 192.168.1.170.",
                "src_port": 59146, "dst_port": 55000,
            }]}}
        page.evaluate("""async record => {
            state.hostNames.set('192.168.1.163',{name:'Cherry',checkedAt:Date.now()});
            state.hostNames.set('192.168.1.170',{name:'rpi-slips',checkedAt:Date.now()});
            await openEvidence(record);
            document.querySelectorAll('.panel').forEach(panel => panel.classList.toggle('active', ['evidence','evidence-detail'].includes(panel.id)));
        }""", screenshot_record)
        banner = detail.locator(".evidence-detail-banner")
        assert banner.locator("h2").inner_text() == "192.168.1.163 connected to unknown port 55000/TCP on 192.168.1.170"
        assert "Cherry" in banner.locator(".peer-evidence-endpoints > span").nth(0).inner_text()
        assert "Reported by 192.168.1.170" in banner.text_content()
        artifact = Path("output/p2p-report-roles")
        artifact.mkdir(parents=True, exist_ok=True)
        banner.screenshot(path=str(artifact / f"headline-{theme}.png"))
        for width in (320, 900):
            page.set_viewport_size({"width": width + 60, "height": 1100})
            banner.evaluate("(banner,width) => banner.style.width=width+'px'", width)
            assert banner.locator(".peer-evidence-summary").evaluate("summary => summary.scrollWidth <= summary.clientWidth")
        page.set_viewport_size({"width": 1600, "height": 1100})
        for detection, expected in [
            ({"evidence_type":"ARP_SCAN","module":"arp","description":"ARP scan"}, "ARP Scan · report about 192.168.1.163"),
            ({"evidence_type":"UNKNOWN_PORT","module":"conn_analyzer","description":"No endpoints supplied"}, "Unknown Port · report about 192.168.1.163"),
            ({"evidence_type":"UNKNOWN_PORT","src_ip":"192.168.1.170","dst_ip":"192.168.1.163","dst_port":22}, "192.168.1.170 connected to unknown port 22 on 192.168.1.163"),
            ({"evidence_type":"UNKNOWN_PORT","dst_ip":"192.168.1.170","dst_port":55000}, "Unknown Port · report about 192.168.1.163"),
            ({"evidence_type":"LONG_CONNECTION","src_ip":"2001:db8::1","dst_ip":"2001:db8::2","proto":"icmp","src_port":8,"dst_port":0}, "Long Connection: 2001:db8::1 → 2001:db8::2"),
        ]:
            variant = {**screenshot_record, "peer_report": {**screenshot_record["peer_report"], "provenance": [detection]}}
            assert page.evaluate("record => evidenceDetailHeadline(record)", variant) == expected
            if detection.get("proto") == "icmp":
                assert " · port " not in page.evaluate("record => peerEvidenceDescription(record).textContent", variant).lower()
            if not detection.get("src_ip"):
                assert "Source: 192.168.1.163" not in page.evaluate("record => peerEvidenceDescription(record).textContent", variant)
        no_details = {**screenshot_record, "peer_report": {"peer_id": "peer-A"}}
        assert "Reported host: 192.168.1.163" in page.evaluate("record => peerEvidenceDescription(record).textContent", no_details)
        page.evaluate("""record => {
            document.querySelectorAll('.panel').forEach(panel => panel.classList.toggle('active', ['evidence','evidence-detail'].includes(panel.id)));
            byId('evidence-detail-content').replaceChildren(peerDetectionPanel(record));
        }""", legacy)
        legacy_panel = detail.locator(".peer-detection-details")
        legacy_nodes = legacy_panel.locator(".peer-connection .peer-role-node")
        assert "192.168.1.249" in legacy_nodes.nth(0).inner_text()
        assert "192.168.1.200" in legacy_nodes.nth(1).inner_text()
        assert "TCP" in legacy_panel.locator(".peer-connection .peer-role-arrow").inner_text()
        assert "Older report" in legacy_panel.inner_text()
        for width in (320, 900):
            legacy_panel.evaluate("(panel,width) => panel.style.width=width+'px'", width)
            left, right = legacy_nodes.nth(0).bounding_box(), legacy_nodes.nth(1).bounding_box()
            assert left["x"] + left["width"] <= right["x"]
            assert left["y"] == right["y"]
            assert legacy_panel.evaluate("panel => panel.scrollWidth <= panel.clientWidth")
        for invalid in ("<img src=x>", "192.0.2.999", "example.org", "192.0.2.1/path"):
            assert page.evaluate("peerAddress", invalid) == ""
        assert page.evaluate("peerAddress('2001:db8::1')") == "2001:db8::1"
        assert page.evaluate("""() => peerConnection({evidence_type:'ARP_SCAN',module:'arp',
            description:'Connection to unknown destination port 6668/TCP destination IP 192.168.1.200.'},
            {profile_ip:'192.168.1.249'}).src_ip""") == ""
        artifact = Path("output/p2p-report-roles")
        artifact.mkdir(parents=True, exist_ok=True)
        legacy_panel.evaluate("panel => panel.style.width='650px'")
        legacy_panel.screenshot(path=str(artifact / f"{theme}.png"))
        assert errors == []
        browser.close()


def test_blocking_only_whitelist_editor_in_chrome() -> None:
    """Save a blocking-only IP rule while keeping detection options explicit."""
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    errors: list[str] = []

    def route_request(route: Any) -> None:
        """Serve local assets without contacting a running capture.

        Parameters:
            route: Intercepted browser request.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        else:
            route.fulfill(status=503, json={"error": "Isolated fixture"})

    with playwright.sync_playwright() as engine:
        try:
            browser = engine.chromium.launch(channel="chrome", headless=True)
        except playwright.Error as error:
            pytest.skip(f"Chrome is unavailable: {error}")
        page = browser.new_page()
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.route("**/*", route_request)
        page.goto("http://slips.test/")
        page.wait_for_function("() => state.requests.size === 0")
        page.evaluate("""() => {
            clearTimeout(state.timer); clearTimeout(state.statusTimer); clearInterval(state.titleTimer);
            state.whitelists = {evidence_types:['ARP_SCAN']}; state.deviceView = false;
            saveWhitelistRule = async change => {window.savedWhitelist = change; return change;};
            const editor = whitelistEditor('blocking-test', null, {ip:'192.0.2.10'});
            editor.id = 'blocking-test'; document.body.append(editor);
        }""")
        editor = page.locator("#blocking-test")
        assert editor.get_attribute("open") is None
        editor.locator("summary").click()
        selects = editor.locator("select")
        selects.nth(2).select_option("blocking")
        assert selects.nth(1).input_value() == "both"
        assert selects.nth(1).is_disabled()
        assert selects.nth(3).input_value() == ""
        assert selects.nth(3).is_disabled()
        editor.get_by_role("button", name="Add rule", exact=True).click()
        page.wait_for_function("() => window.savedWhitelist")
        assert page.evaluate("window.savedWhitelist") == {
            "action": "add", "rule_type": "ip", "value": "192.0.2.10",
            "direction": "both", "ignore": "blocking", "evidence_type": "",
        }
        assert "detections stay enabled" in editor.locator(".whitelist-feedback").text_content()
        selects.nth(2).select_option("alerts")
        assert not selects.nth(1).is_disabled()
        assert not selects.nth(3).is_disabled()
        selects.nth(2).select_option("blocking")
        selects.nth(0).select_option("uri")
        assert selects.nth(2).input_value() == "flows"
        assert not selects.nth(1).is_disabled()
        assert not selects.nth(3).is_disabled()
        assert errors == []
        browser.close()


@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("width", [1600, 1000, 768])
def test_host_evidence_opens_beside_table_in_chrome(theme: str, width: int) -> None:
    """Keep host evidence beside its table through navigation and refresh.

    Parameters:
        theme: Browser color theme.
        width: Desktop or narrow host workspace width.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    errors: list[str] = []
    host = {"ip": "192.0.2.10", "scope": "local", "all_ips": ["192.0.2.10"],
            "alert_count": 0, "evidence_count": 2, "alert_score": 0,
            "alert_threshold": 0.25, "load": {"flows": 2}}
    records = [{"id": f"host-evidence-{index}", "profile_ip": host["ip"],
                "evidence_type": "UNKNOWN_PORT", "threat_level": "low",
                "description": f"Unknown port {23423 + index}", "confidence": 1,
                "timestamp": 1792830000 + index, "module": Modules.CONN_ANALYZER.value,
                "flow_count": 1, "alert_ids": [], "twid": "timewindow1"}
               for index in range(2)]

    def route_request(route: Any) -> None:
        """Serve real assets and isolated host evidence with a triggering flow.

        Parameters:
            route: Intercepted browser request.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        elif path == "/api/evidence":
            route.fulfill(json={"items": records, "total": 2, "page_size": 2})
        elif path.startswith("/api/evidence/") and path.endswith("/flows"):
            route.fulfill(json={"items": [{"uid": "host-flow", "network_flow": {
                "uid": "host-flow", "flow": {"uid": "host-flow", "type_": "conn",
                "saddr": "192.0.2.20", "daddr": host["ip"], "sport": 50000,
                "dport": 23423, "proto": "tcp", "state": "SF", "dur": 12}}}],
                "linked_uid_count": 1})
        elif path == "/api/host-names":
            route.fulfill(json={"names": {}})
        elif path.startswith("/api/hosts/"):
            route.fulfill(json={**host, "ip": path.rsplit("/", 1)[-1]})
        else:
            route.fulfill(status=503, json={"error": "Isolated fixture"})

    with playwright.sync_playwright() as engine:
        try:
            browser = engine.chromium.launch(channel="chrome", headless=True)
        except playwright.Error as error:
            pytest.skip(f"Chrome is unavailable: {error}")
        page = browser.new_page(viewport={"width": width, "height": 1100})
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.route("**/*", route_request)
        page.goto("http://slips.test/")
        page.wait_for_function("() => state.requests.size === 0")
        page.evaluate("""async ({host, theme}) => {
            clearTimeout(state.timer); clearTimeout(state.statusTimer); clearInterval(state.titleTimer);
            setTheme(theme); clearError(); state.activeTab = 'hosts'; state.host = host;
            state.whitelists = {evidence_types:[]}; state.hostActivity = 'evidence';
            document.body.classList.add('hosts-active');
            document.body.classList.remove('overview-active');
            document.querySelectorAll('.panel').forEach(p => p.classList.toggle('active', p.id === 'hosts'));
            byId('hosts-list-view').hidden = true; byId('host-detail-view').hidden = false;
            byId('host-alerts-panel').hidden = true; byId('host-evidence-panel').hidden = false;
            renderHostCards(host); updateHostViewportHeight(); await loadHostEvidence();
        }""", {"host": host, "theme": theme})
        rows = page.locator("#host-evidence-table tbody tr[data-clickable]")
        rows.first.locator("td").first.click()
        page.wait_for_function("() => state.evidenceDetail.record?.id === 'host-evidence-0' && !state.requests.has('evidenceFlows')")
        inspector = page.locator("#host-evidence-pane #evidence-detail")
        assert inspector.is_visible()
        assert rows.first.is_visible()
        assert page.locator("#host-title").is_visible()
        assert not page.evaluate("document.body.classList.contains('evidence-detail-active')")
        assert inspector.bounding_box()["x"] > page.locator(".host-center-column").bounding_box()["x"]
        assert inspector.bounding_box()["x"] + inspector.bounding_box()["width"] <= width
        assert inspector.locator(".flow-card").count() == 1
        assert inspector.locator(".review-editor").evaluate("""node =>
            node.parentElement.id === 'evidence-detail-content'
            && node.parentElement.lastElementChild === node
            && node.getBoundingClientRect().top >= node.parentElement.querySelector('.evidence-detail-columns').getBoundingClientRect().bottom""")
        assert "1 of 1 linked flows loaded" in inspector.inner_text()
        inspector.get_by_role("button", name="next ↓").click()
        page.wait_for_function("() => state.evidenceDetail.record?.id === 'host-evidence-1' && !state.requests.has('evidenceFlows')")
        page.evaluate("() => loadHostEvidence()")
        assert inspector.is_visible()
        assert "Record 2 of 2" in inspector.inner_text()
        page.evaluate("""async (record) => {
            await openAlert({alert_id:'host-alert',ip_alerted:record.profile_ip,
                evidence:[record],evidence_count:1,alert_time:record.timestamp});
        }""", records[0])
        drawer = page.locator("#drawer")
        assert drawer.is_visible()
        drawer.locator(".investigation-card").first.click()
        page.wait_for_function("() => state.evidenceDetail.record?.id === 'host-evidence-0' && !state.requests.has('evidenceFlows')")
        assert inspector.is_visible()
        assert drawer.is_hidden()
        page.keyboard.press("Escape")
        assert drawer.is_visible()
        assert page.evaluate("state.evidenceDetail.record.id") == "host-evidence-1"
        page.keyboard.press("Escape")
        assert drawer.is_hidden()
        assert inspector.is_visible()
        divider = page.locator("#host-evidence-divider")
        divider.focus()
        before = inspector.bounding_box()["width"]
        divider.press("ArrowRight")
        assert inspector.bounding_box()["width"] < before
        page.keyboard.press("Escape")
        assert inspector.count() == 0
        assert page.locator("#evidence-detail").is_hidden()
        assert rows.first.is_visible()
        rows.first.focus()
        rows.first.press("Enter")
        page.wait_for_function("() => state.evidenceDetail.inHostPane")
        inspector.get_by_role("button", name="Close evidence details", exact=True).click()
        assert not page.evaluate("state.evidenceDetail.inHostPane")
        rows.first.locator("td").first.click()
        page.wait_for_function("() => state.evidenceDetail.inHostPane")
        page.evaluate("() => closeHost()")
        assert page.locator("#host-evidence-pane").is_hidden()
        assert page.locator("#hosts-list-view").is_visible()
        assert errors == []
        browser.close()


@pytest.mark.parametrize("profiled", [True, False])
def test_host_back_restores_evidence_investigation(profiled: bool) -> None:
    """Return from a linked IP to the selected evidence and its host filters.

    Parameters:
        profiled: Whether the destination has a host profile.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    source, destination = "192.0.2.10", "198.51.100.20"
    host = {"ip": source, "scope": "local", "all_ips": [source],
            "alert_count": 0, "evidence_count": 2, "alert_score": 0,
            "alert_threshold": 5, "load": {"flows": 2}}
    records = [{"id": f"return-evidence-{index}", "profile_ip": source,
                "evidence_type": "UNKNOWN_PORT", "threat_level": "medium",
                "description": "Unknown destination port", "confidence": 1,
                "timestamp": 1792830000 + index, "module": Modules.CONN_ANALYZER.value,
                "flow_count": 1, "alert_ids": []} for index in range(2)]
    queries, errors = [], []

    def respond(route: Any) -> None:
        """Serve a host investigation and its linked destination in isolation.

        Parameters:
            route: Browser request to fulfill.
        """
        url = urlparse(route.request.url)
        if url.path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if url.path == "/" else url.path[1:])))
        elif url.path == "/api/evidence":
            queries.append(parse_qs(url.query))
            route.fulfill(json={"items": records, "total": 2, "page_size": 2})
        elif url.path.startswith("/api/evidence/") and url.path.endswith("/flows"):
            route.fulfill(json={"items": [{"uid": "return-flow", "network_flow": {"uid": "return-flow", "flow": {
                "uid": "return-flow", "type_": "conn", "saddr": source, "daddr": destination,
                "sport": 50000, "dport": 23423, "proto": "tcp", "dur": 12}}}], "linked_uid_count": 1})
        elif url.path == f"/api/hosts/{destination}" and not profiled:
            route.fulfill(status=404, json={"error": "No profile"})
        elif url.path.endswith("/traffic-summary"):
            route.fulfill(json={"timeline": [], "protocols": [], "peers": []})
        elif url.path.endswith("/score-history"):
            route.fulfill(json={"timeline": [], "threshold": 5, "evidence_total": 2})
        elif url.path.startswith("/api/hosts/"):
            route.fulfill(json={**host, "ip": url.path.split("/")[3]})
        elif url.path == "/api/host-names":
            route.fulfill(json={"names": {}})
        else:
            route.fulfill(status=503, json={"error": "Isolated investigation fixture"})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page(viewport={"width": 1800, "height": 1000})
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.wait_for_function("typeof openHost === 'function'")
            page.evaluate("""async host => {
                clearTimeout(state.timer);clearTimeout(state.statusTimer);clearInterval(state.titleTimer);
                state.activeTab='hosts';state.hostActivity='evidence';state.hostActivityPreferred=true;
                state.networkOnly=false;state.deviceView=false;state.whitelists={evidence_types:[]};
                document.body.classList.add('hosts-active');document.body.classList.remove('overview-active');
                document.querySelectorAll('.panel').forEach(node=>node.classList.toggle('active',node.id==='hosts'));
                await openHost(host.ip,host);
                byId('host-range').value='7d';byId('host-evidence-search').value='destination';
                state.hostActivityGroups.evidence='module';state.hostActivityThreats.evidence='medium_or_more';
                Object.assign(state.pages['host-evidence'],{index:1,cursors:[null,'source-page-2'],sort:'type',order:'asc'});
                await showHostActivity('evidence');
            }""", host)
            page.locator("#host-evidence-table tbody tr[data-clickable]").nth(1).click()
            page.wait_for_function("state.evidenceDetail.record?.id==='return-evidence-1' && !state.requests.has('evidenceFlows')")
            inspector = page.locator("#host-evidence-pane #evidence-detail")
            inspector.locator(".review-editor textarea").fill("Unsaved investigation note")
            inspector.locator(".flow-card .ip-link").filter(has_text=source).click()
            assert page.evaluate("state.hostHistory.length") == 0
            assert inspector.locator(".review-editor textarea").input_value() == "Unsaved investigation note"
            inspector.evaluate("node => node.scrollTop = 100")
            inspector.locator(".flow-card .ip-link").filter(has_text=destination).click()
            page.wait_for_function("ip => state.host?.ip===ip || byId('host-unprofiled').hidden===false", arg=destination)
            saved_scroll = page.evaluate("state.hostHistory[0].scroll.find(item=>item.node.id==='evidence-detail').top")
            if profiled:
                page.evaluate("() => inspectHost('203.0.113.30')")
                assert page.evaluate("state.hostHistory.length") == 2
                page.locator("#host-back").click()
                page.wait_for_function("state.host?.ip==='198.51.100.20' && !state.requests.has('hostEvidence')")
            page.locator("#host-back").click()
            page.wait_for_function("state.host?.ip==='192.0.2.10' && state.evidenceDetail.record?.id==='return-evidence-1' && !state.requests.has('evidenceFlows')")
            assert inspector.is_visible()
            assert abs(inspector.evaluate("node => node.scrollTop") - saved_scroll) <= 1
            assert "Record 2 of 2" in inspector.inner_text()
            assert inspector.locator(".review-editor textarea").input_value() == "Unsaved investigation note"
            assert page.locator("#host-range").input_value() == "7d"
            assert page.locator("#host-evidence-search").input_value() == "destination"
            assert page.locator("#host-activity-group").input_value() == "module"
            assert page.locator("#host-activity-threat").input_value() == "medium_or_more"
            assert queries[-1]["profile"] == [source]
            assert queries[-1]["cursor"] == ["source-page-2"]
            assert queries[-1]["range"] == ["7d"]
            assert queries[-1]["sort"] == ["type"]
            inspector.get_by_role("button", name="↑ prev").click()
            page.wait_for_function("state.evidenceDetail.record?.id==='return-evidence-0' && !state.requests.has('evidenceFlows')")
            page.locator("#host-back").click()
            assert page.locator("#hosts-list-view").is_visible()
            assert not errors, errors
        finally:
            browser.close()


@pytest.mark.parametrize("activity", ["alerts", "evidence", "flows"])
@pytest.mark.parametrize("theme", ["light", "dark"])
def test_host_tab_names_stay_plain_during_polling_in_chrome(activity: str, theme: str) -> None:
    """Keep names free of totals during refreshes and host changes.

    Parameters:
        activity: Host tab refreshed by the five-second timer.
        theme: Browser color theme.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    pending: list[Any] = []
    errors: list[str] = []
    host = {"ip": "192.0.2.10", "scope": "local", "all_ips": ["192.0.2.10"],
            "alert_count": 0, "evidence_count": 0, "alert_score": 0,
            "alert_threshold": 0.25, "load": {"flows": 41}}

    def route_request(route: Any) -> None:
        """Hold the activity response while serving fresh host metadata.

        Parameters:
            route: Intercepted browser request.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        elif path in {"/api/alerts", "/api/evidence"} or path.endswith("/flows"):
            pending.append(route)
        elif path.startswith("/api/hosts/"):
            route.fulfill(json={**host, "ip": path.rsplit("/", 1)[-1]})
        else:
            route.fulfill(status=503, json={"error": "Isolated fixture"})

    with playwright.sync_playwright() as engine:
        try:
            browser = engine.chromium.launch(channel="chrome", headless=True)
        except playwright.Error as error:
            pytest.skip(f"Chrome is not available: {error}")
        page = browser.new_page()
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.route("**/*", route_request)
        page.goto("http://slips.test/")
        page.wait_for_function("() => state.requests.size === 0")
        page.clock.install()
        page.clock.pause_at(page.evaluate("Date.now() + 100"))
        page.evaluate("""({host, activity, theme}) => {
            clearTimeout(state.timer); clearTimeout(state.statusTimer); clearInterval(state.titleTimer);
            setTheme(theme); clearError(); state.failures = 0;
            state.activeTab = 'hosts'; state.host = host; state.hostActivity = activity;
            state.hostActivityPreferred = true;
            document.querySelectorAll('.panel').forEach(panel => panel.classList.toggle('active', panel.id === 'hosts'));
            byId('hosts-list-view').hidden = true; byId('host-detail-view').hidden = false;
            byId('host-range').value = 'live';
            renderHostCards(host);
            ['alerts', 'evidence', 'flows'].forEach(kind => {
                byId(`host-${kind}-panel`).hidden = kind !== activity;
            });
            loadHostSummary = async () => {}; loadHostScoreHistory = async () => {};
            schedulePoll();
        }""", {"host": host, "activity": activity, "theme": theme})
        labels = [page.locator(f'[data-host-activity="{kind}"]') for kind in ["alerts", "evidence", "flows"]]
        before = [label.bounding_box() for label in labels]
        page.clock.run_for(5000)
        page.wait_for_function("() => state.requests.has({alerts:'hostAlerts', evidence:'hostEvidence', flows:'hostFlows'}[state.hostActivity])")
        assert [label.text_content() for label in labels] == ["Alerts", "Evidence", "Flows"]
        assert [label.bounding_box() for label in labels] == before
        total = 0 if theme == "light" else 42
        assert len(pending) == 1
        pending.pop().fulfill(json={"items": [], "total": total, "page_size": 0})
        page.wait_for_function("() => !state.requests.has({alerts:'hostAlerts', evidence:'hostEvidence', flows:'hostFlows'}[state.hostActivity])")
        assert [label.text_content() for label in labels] == ["Alerts", "Evidence", "Flows"]
        page.evaluate("() => {clearTimeout(state.timer); window.openingHost = openHost('192.0.2.11');}")
        page.wait_for_function("() => state.host.ip === '192.0.2.11'")
        assert [label.text_content() for label in labels] == ["Alerts", "Evidence", "Flows"]
        assert len(pending) == 1
        pending.pop().fulfill(json={"items": [], "total": 3, "page_size": 0})
        page.evaluate("() => window.openingHost")
        assert [label.text_content() for label in labels] == ["Alerts", "Evidence", "Flows"]
        assert page.locator(".host-activity-tabs span").count() == 0
        assert errors == []
        browser.close()


def test_log_history_selection_is_explicit_in_chrome() -> None:
    """Default to this run and request older errors only after selection."""
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    requests: list[str] = []
    errors: list[str] = []

    def route_request(route: Any) -> None:
        """Serve local assets and scoped log fixtures.

        Parameters:
            route: Intercepted browser request.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        elif path == "/api/logs":
            requests.append(route.request.url)
            scope = parse_qs(urlparse(route.request.url).query)["scope"][0]
            route.fulfill(json={"scope": scope, "run_started_at": 1792835627,
                "items": [{"event_time": 1792835628, "module": "Profiler",
                           "message": "current error", "line": "current raw"}]
                         + ([{"event_time": 100, "module": "OldModule", "message": "old error", "line": "old raw"}] if scope == "history" else []),
                "total": 2 if scope == "history" else 1})
        else:
            route.fulfill(status=503, json={"error": "Isolated fixture"})

    with playwright.sync_playwright() as engine:
        try:
            browser = engine.chromium.launch(channel="chrome", headless=True)
        except playwright.Error as error:
            pytest.skip(f"Chrome is not available: {error}")
        page = browser.new_page()
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.route("**/*", route_request)
        page.goto("http://slips.test/")
        page.locator('[data-tab="logs"]').click()
        page.wait_for_function("() => state.logs?.total === 1")
        assert "old error" not in page.locator("#logs-table").inner_text()
        assert "This run started" in page.locator("#logs-scope-note").inner_text()
        page.locator("#logs-history-source").select_option("history")
        page.wait_for_function("() => state.logs?.total === 2")
        assert "old error" in page.locator("#logs-table").inner_text()
        page.locator("#logs-history-source").select_option("current")
        page.wait_for_function("() => state.logs?.total === 1")
        assert "old error" not in page.locator("#logs-table").inner_text()
        assert [parse_qs(urlparse(url).query)["scope"][0] for url in requests][-3:] == ["current", "history", "current"]
        page.evaluate("() => {state.runIdentity = 'old'; byId('logs-history-source').value = 'history'; applyRunIdentity({output_dir:'new',server_pid:42});}")
        assert page.locator("#logs-history-source").input_value() == "current"
        assert errors == []
        browser.close()


def test_archive_selection_is_scoped_and_read_only_in_chrome() -> None:
    """Send archive queries and restore active controls when leaving an archive."""
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    requests: list[str] = []
    errors: list[str] = []

    def route_request(route: Any) -> None:
        """Serve the real interface with an isolated archive catalogue.

        Parameters:
            route: Intercepted browser request.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(
                path=str(assets / ("index.html" if path == "/" else path[1:]))
            )
        elif path == "/api/archives":
            route.fulfill(
                json={
                    "items": [
                        {
                            "id": "detections-2026-09-0001.sqlite",
                            "label": "2026-09-0001",
                            "start_time": 1790208000,
                            "end_time": 1790294400,
                            "size_bytes": 4096,
                        }
                    ]
                }
            )
        elif path == "/api/evidence":
            requests.append(route.request.url)
            route.fulfill(json={"items": [], "total": 0, "full_total": 0})
        else:
            route.fulfill(status=503, json={"error": "Isolated fixture"})

    with playwright.sync_playwright() as engine:
        try:
            browser = engine.chromium.launch(channel="chrome", headless=True)
        except playwright.Error as error:
            pytest.skip(f"Chrome is not available: {error}")
        page = browser.new_page()
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.route("**/*", route_request)
        page.goto("http://slips.test/")
        page.evaluate("() => loadArchiveCatalog()")
        page.wait_for_function("() => document.querySelector('#history-source').options.length === 2")
        label = page.locator('#history-source option').nth(1).inner_text()
        assert "2026" in label and "part 1" in label
        assert "0001" not in label
        assert "Sep" in label
        page.locator('[data-tab="evidence"]').click()
        page.locator("#history-source").select_option(
            "detections-2026-09-0001.sqlite"
        )
        page.wait_for_function("() => !state.requests.has('evidence')")
        assert parse_qs(urlparse(requests[-1]).query)["archive"] == [
            "detections-2026-09-0001.sqlite"
        ]
        assert parse_qs(urlparse(requests[-1]).query)["range"] == ["all"]
        assert page.locator("#evidence-export").is_hidden()
        assert page.locator("#network-filter").is_disabled()
        assert page.evaluate("() => state.reviewAvailable") is False
        page.locator("#history-source").select_option("")
        assert page.locator("#evidence-export").is_visible()
        assert page.evaluate("() => state.reviewAvailable") is True
        assert errors == []
        browser.close()


@pytest.mark.parametrize("tab", ["evidence", "hosts"])
@pytest.mark.parametrize("theme", ["light", "dark"])
def test_polling_preserves_slow_table_requests_in_chrome(tab: str, theme: str) -> None:
    """Let slow tables finish while allowing filters to replace stale requests.

    Parameters:
        tab: Primary table whose request exceeds the polling interval.
        theme: Browser color theme.
    """
    _module_factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    pending: list[Any] = []
    errors: list[str] = []

    def route_request(route: Any) -> None:
        """Hold table responses and serve local assets with isolated API data.

        Parameters:
            route: Browser request intercepted before network access.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(
                path=str(assets / ("index.html" if path == "/" else path[1:]))
            )
        elif path == f"/api/{tab}":
            pending.append(route)
        else:
            route.fulfill(status=503, json={"error": "Isolated fixture"})

    with playwright.sync_playwright() as engine:
        try:
            browser = engine.chromium.launch(channel="chrome", headless=True)
        except playwright.Error as error:
            pytest.skip(f"Chrome is not available: {error}")
        page = browser.new_page()
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.route("**/*", route_request)
        page.goto("http://slips.test/")
        page.evaluate("theme => setTheme(theme)", theme)
        page.clock.install()
        page.locator(f'[data-tab="{tab}"]').click()
        page.wait_for_function("() => state.requests.has(state.activeTab)")
        page.wait_for_timeout(50)
        assert len(pending) == 1
        assert page.locator("#request-status").is_visible()
        assert page.locator("#request-status-label").inner_text() == "Loading…"
        assert page.locator("main").get_attribute("aria-busy") == "true"
        page.evaluate("() => schedulePoll()")
        page.clock.run_for(15000)
        assert len(pending) == 1
        assert page.evaluate("() => state.requests.has(state.activeTab)")

        page.locator(f"#{tab}-search").fill("scan")
        page.locator(f"#{tab}-search").press("Enter")
        page.wait_for_timeout(50)
        assert len(pending) == 2
        assert page.locator("#request-status-label").inner_text() == "Searching…"
        page.clock.run_for(300)
        assert len(pending) == 2
        pending[-1].fulfill(json={"items": [], "total": 0})
        page.locator("#request-status").wait_for(state="hidden")
        assert page.locator("main").get_attribute("aria-busy") == "false"
        page.locator(f"#{tab}-search").fill("other")
        page.locator(f"#{tab}-search").press("Enter")
        page.wait_for_timeout(50)
        assert page.locator("#request-status").is_visible()
        page.screenshot(path=f"output/request-status-{tab}-{theme}.png")
        pending[-1].fulfill(status=503, json={"error": "Search fixture failed"})
        page.locator("#request-status").wait_for(state="hidden")
        assert "Search fixture failed" in page.locator("#error-banner").inner_text()
        assert errors == []
        browser.close()


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_host_network_summary_requires_matching_device_evidence_in_chrome(theme: str) -> None:
    """Keep guest DNS mentions and reused-IP devices out of device network history.

    Parameters:
        theme: Browser color theme.
    """
    _module_factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    ip = "192.168.1.185"
    mac = "2c:cf:67:5a:2e:bd"
    base = {"ip":ip,"first_seen":100,"last_seen":500,"user_name":"","user_note":"",
        "endpoint_first_seen":None,"endpoint_last_seen":None}
    profiles = [
        {**base,"network_id":"gateway:home","network_label":"Home-Wifi6","user_name":"homeassistant",
         "endpoint_first_seen":110,"endpoint_last_seen":190,
         "facts":[{"kind":"mac","value":mac,"first_seen":110,"last_seen":190,"observations":3},
                  {"kind":"mdns_hostname","value":"homeassistant.local","first_seen":110,"last_seen":190,"observations":2}]},
        {**base,"network_id":"gateway:guest","network_label":"Stratoguest",
         "facts":[{"kind":"dns_name","value":"homeassistant.local","first_seen":210,"last_seen":210,"observations":1}]},
        {**base,"network_id":"gateway:routed","network_label":"Routed network",
         "endpoint_first_seen":220,"endpoint_last_seen":230,"facts":[]},
        {**base,"network_id":"gateway:reused","network_label":"Reused private IP",
         "facts":[{"kind":"mac","value":"d8:58:d7:01:ff:e1","first_seen":300,"last_seen":400,"observations":2},
                  {"kind":"mdns_hostname","value":"router.local","first_seen":300,"last_seen":400,"observations":2}]},
    ]
    host = {"ip":ip,"mac":mac,"user_name":"homeassistant","scope":"local","live":True,
        "permanent_profiles":profiles,"alert_score":0,"alert_threshold":5,"load":{}}
    errors: list[str] = []

    def route_request(route: Any) -> None:
        """Serve shipped assets with isolated identity data.

        Parameters:
            route: Request intercepted before network access.
        """
        path = urlparse(route.request.url).path
        if path in {"/","/app.js","/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        elif path == "/api/host-names":
            route.fulfill(json={"names":{}})
        else:
            route.fulfill(status=503,json={"error":"Isolated fixture"})

    with playwright.sync_playwright() as engine:
        try:
            browser = engine.chromium.launch(channel="chrome",headless=True)
        except playwright.Error as error:
            pytest.skip(f"Chrome is not available: {error}")
        page = browser.new_page(viewport={"width":1600,"height":1100})
        page.on("pageerror",lambda error: errors.append(str(error)))
        page.route("**/*",route_request)
        page.goto("http://slips.test/")
        page.wait_for_function("typeof renderHostCards === 'function'")
        page.evaluate("""data => {
            clearTimeout(state.timer); clearTimeout(state.statusTimer); clearInterval(state.titleTimer);
            setTheme(data.theme); state.host=data.host; state.activeTab='hosts'; state.networkOnly=false;
            document.body.classList.add('hosts-active');
            document.querySelectorAll('.panel').forEach(panel => panel.classList.toggle('active',panel.id==='hosts'));
            byId('hosts-list-view').hidden=true; byId('host-detail-view').hidden=false;
            rememberHostRecord(data.host); renderHostCards(data.host); updateHostViewportHeight(); clearError();
        }""",{"theme":theme,"host":host})
        summary = page.locator("#host-networks-seen")
        assert summary.locator(".host-clue-row").count() == 1
        assert "Home-Wifi6" in summary.inner_text()
        assert "MAC observed" in summary.inner_text()
        assert "Stratoguest" not in summary.inner_text()
        assert "Routed network" not in summary.inner_text()
        assert "Reused private IP" not in summary.inner_text()
        assert "3 unverified address histories" in summary.inner_text()
        assert summary.locator("strong").evaluate("node => getComputedStyle(node).whiteSpace") == "normal"
        assert "Verified device networks" in page.locator("#host-summary").inner_text()
        assert page.locator("#host-summary .summary-card").last.locator("strong").text_content() == "1 network"
        assert "router.local" not in page.locator("#host-mdns-names").inner_text()
        assert "homeassistant.local" in page.locator("#host-mdns-names").inner_text()
        assert "homeassistant" in page.locator("#host-title").inner_text()
        page.locator("#host-saved-history-label").click()
        archive = page.locator("#host-permanent-profiles")
        guest = archive.locator(".permanent-host-profile").filter(has_text="Stratoguest")
        assert guest.is_visible()
        assert "Device presence is unverified" in guest.inner_text()
        assert "homeassistant.local" in guest.inner_text()
        assert "Device attachment is unverified" in archive.inner_text()
        assert "A different device MAC" in archive.inner_text()
        markers = page.locator("#host-identity .mac-badge").all_text_contents()
        assert markers and set(markers) == {"U"}
        page.screenshot(path=f"output/host-network-presence-{theme}.png")
        assert errors == []
        browser.close()


@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("scope", ["device", "device-legacy-summary", "profile", "legacy-aliases"])
def test_host_device_flows_match_cards_and_charts(tmp_path: Path, theme: str, scope: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Show verified alias flows without admitting unrelated rows in IP view.

    Parameters:
        tmp_path: Isolated run and history databases.
        theme: Browser color theme.
        scope: Device, exact profile, or an old backend leaking alias rows.
        monkeypatch: Use the isolated capture's live clock.
    """
    _factory = ModuleFactory()
    monkeypatch.setattr("modules.web_interface.server.time.time", lambda: 2_000_000_000.0)
    reader = _network_scope_reader(tmp_path)
    ip = "192.168.12.1"
    query = {"range": ["all"], "network": ["current"]}
    if scope.startswith("device"):
        query["device"] = ["1"]
    host = {"ip": ip, "all_ips": reader._host_ips(ip, query),
        "device_ips": reader._host_ips(ip, query), "scope": "local",
        "hostname": "pirogue.local", "mac": "02:00:00:00:00:20",
        "load": reader._host_load(ip, query), "alert_score": 0,
        "alert_threshold": 5, "alert_count": 0, "evidence_count": 0,
        "permanent_profiles": [], "seen_on_current_network": True}
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    errors: list[str] = []

    def route_request(route: Any) -> None:
        """Serve shipped assets and real flow/traffic APIs on isolated data.

        Parameters:
            route: Browser request intercepted before network access.
        """
        url = urlparse(route.request.url)
        params = parse_qs(url.query)
        if url.path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if url.path == "/" else url.path[1:])))
        elif url.path.endswith(("/flows", "/traffic-summary")):
            if scope == "legacy-aliases":
                params["device"] = ["1"]
            method = reader.flows_for_host if url.path.endswith("/flows") else reader.traffic_summary
            payload = method(ip, params)
            if scope == "device-legacy-summary" and url.path.endswith("/traffic-summary"):
                payload.pop("host_ips", None)
            route.fulfill(json=payload)
        elif url.path == "/api/host-names":
            route.fulfill(json={"names": {}})
        else:
            route.fulfill(status=503, json={"error": "Isolated fixture"})

    with playwright.sync_playwright() as engine:
        try:
            browser = engine.chromium.launch(channel="chrome", headless=True)
        except playwright.Error as error:
            pytest.skip(f"Chrome is unavailable: {error}")
        page = browser.new_page(viewport={"width": 1600, "height": 1100})
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.route("**/*", route_request)
        page.goto("http://slips.test/")
        page.wait_for_function("() => state.requests.size === 0")
        page.evaluate("""async ({host, theme, scope}) => {
            clearTimeout(state.timer); clearTimeout(state.statusTimer); clearInterval(state.titleTimer);
            setTheme(theme); state.activeTab='hosts'; state.deviceView=scope.startsWith('device');
            state.deviceViewSupported=true; state.networkOnly=true; state.networkFilterSupported=true;
            state.host=host; state.hostActivity='flows'; state.hideExcluded=false;
            state.hostActivityThreats.flows=''; state.hostActivityGroups.flows='';
            byId('host-range').value='all'; byId('host-flow-search').value='';
            document.querySelectorAll('.panel').forEach(panel => panel.classList.toggle('active',panel.id==='hosts'));
            byId('hosts-list-view').hidden=true; byId('host-detail-view').hidden=false;
            resetPage('hostFlows'); renderHostCards(host);
            await Promise.all([loadHostFlows(), loadHostSummary()]); clearError();
        }""", {"host": host, "theme": theme, "scope": scope})
        expected = "2" if scope.startswith("device") else "0"
        assert page.locator("#host-summary .summary-card").nth(4).locator("strong").inner_text() == expected
        assert page.locator("#host-flows-tab-count").count() == 0
        assert page.evaluate("state.pages.hostFlows.items.length") == int(expected)
        if scope.startswith("device"):
            assert page.evaluate("state.pages.hostFlows.items.map(row => row.uid).sort()") == ["current-v4", "current-v6"]
            assert "device view · 2 addresses" in page.locator("#host-flow-count").inner_text()
            assert "discarded" not in page.locator("#host-flow-count").inner_text()
            assert "No matching records" not in page.locator("#host-flows-table").inner_text()
            assert page.locator("#host-flow-chart .chart-line").count() == 2
            assert page.locator("#host-byte-chart .chart-line").count() == 2
            assert "2 verified device addresses" in page.locator("#host-traffic-status").inner_text()
        elif scope == "legacy-aliases":
            assert "2 rows outside the selected profile discarded" in page.locator("#host-flow-count").inner_text()
            assert "withheld" in page.locator("#host-traffic-status").inner_text()
        else:
            assert "exact profile IP only" in page.locator("#host-flow-count").inner_text()
        assert errors == []
        browser.close()


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_host_header_shows_full_device_addresses_in_chrome(theme: str) -> None:
    """Keep device addresses, identity and controls visible as aliases change.

    Parameters:
        theme: Browser color theme.
    """
    _module_factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    addresses = ["fe80::4c79:8745:56b3:21b5", "192.168.1.176",
        "fd9f:2ebd:5f8:0:47d:ecd3:3d81:ac52",
        *[f"2001:db8:1234:abcd:1111:2222:3333:{index}" for index in range(1, 9)]]
    host = {"ip": addresses[0], "device_ips": addresses, "all_ips": addresses,
        "hostname": "android_aehweocc.local", "scope": "local",
        "mac": "b8:7b:d4:97:ce:be", "mac_vendor": "Example device manufacturer",
        "alert_score": 0, "alert_threshold": 5, "peak_alert_score": 3.36,
        "alert_count": 0, "evidence_count": 0, "permanent_profiles": [],
        "capture_network": {"name": "Home-Wifi6"}, "seen_on_current_network": True}
    errors: list[str] = []
    score_requests: list[str] = []

    def route_request(route: Any) -> None:
        """Serve host refreshes and assets without accessing a running capture.

        Parameters:
            route: Browser request intercepted before network access.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        elif path.startswith("/api/hosts/"):
            if path.endswith("/flows"):
                route.fulfill(json={"items": [], "total": 0, "next_cursor": None})
            elif path.endswith("/traffic-summary"):
                route.fulfill(json={"timeline": [], "protocols": [], "peers": []})
            elif path.endswith("/score-history"):
                score_ip = unquote(path.removeprefix("/api/hosts/").removesuffix("/score-history"))
                score_requests.append(score_ip)
                route.fulfill(json={"timeline": [
                    {"ts": 100, "score": 0.5, "peak_score": 0.5, "threshold": 5},
                    {"ts": 101, "score": 1.2, "peak_score": 1.2, "threshold": 5},
                ] if score_ip == addresses[1] else [], "score_profile_ip": score_ip,
                    "evidence_total": 2, "scored_evidence": 2, "peak_score": 1.2,
                    "threshold": 5, "reset_count": 0})
            else:
                route.fulfill(json={**host, "ip": unquote(path.removeprefix("/api/hosts/"))})
        elif path == "/api/host-names":
            route.fulfill(json={"names": {}})
        else:
            route.fulfill(status=503, json={"error": "Isolated fixture"})

    with playwright.sync_playwright() as engine:
        try:
            browser = engine.chromium.launch(channel="chrome", headless=True)
        except playwright.Error as error:
            pytest.skip(f"Chrome is not available: {error}")
        page = browser.new_page(viewport={"width": 1334, "height": 1100})
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.route("**/*", route_request)
        page.goto("http://slips.test/")
        page.wait_for_function("typeof renderHostCards === 'function'")
        page.evaluate("""data => {
            clearTimeout(state.timer); clearTimeout(state.statusTimer); clearInterval(state.titleTimer);
            setTheme(data.theme); state.activeTab='hosts'; state.deviceView=true;
            state.networkOnly=true; state.networkFilterSupported=true;
            state.host=data.host; state.hostActivity='flows';
            document.body.classList.add('hosts-active');
            document.querySelectorAll('.panel').forEach(panel => panel.classList.toggle('active',panel.id==='hosts'));
            byId('hosts-list-view').hidden=true; byId('host-detail-view').hidden=false;
            rememberHostRecord(data.host); renderHostCards(data.host); updateHostViewportHeight();
            clearError();
        }""", {"theme": theme, "host": host})
        heading = page.locator(".host-heading-copy")
        address_list = heading.locator(".device-addresses")
        assert address_list.text_content() == f"{len(addresses)} addresses · " + " · ".join(addresses)
        assert "android_aehweocc.local" in heading.inner_text()
        assert heading.locator(".host-label code").first.inner_text() == addresses[1]
        assert "Home-Wifi6" in heading.inner_text()
        assert "Example device manufacturer" in heading.inner_text()
        assert "b8:7b:d4:97:ce:be" in heading.inner_text()
        assert heading.locator(".mac-badge").text_content() == "U"
        assert page.locator("#host-current-score strong").inner_text() == "0 / 5"
        assert page.locator("#host-peak-score strong").inner_text() == "3.36 / 5"
        for width in (900, 1334, 1920):
            page.set_viewport_size({"width": width, "height": 1100})
            geometry = page.evaluate("""addresses => {
                const header=byId('host-title').closest('.host-workspace-head');
                const box=header.getBoundingClientRect();
                const list=header.querySelector('.device-addresses');
                const style=getComputedStyle(list);
                const fits=rect => rect.left>=box.left-1 && rect.right<=box.right+1
                    && rect.top>=box.top-1 && rect.bottom<=box.bottom+1 && rect.right<=innerWidth;
                return {unclipped:style.whiteSpace==='normal' && style.overflow==='visible'
                        && list.scrollWidth<=list.clientWidth+1,
                    addresses:addresses.every(ip => {
                        const range=document.createRange(); const start=list.textContent.indexOf(ip);
                        range.setStart(list.firstChild,start); range.setEnd(list.firstChild,start+ip.length);
                        return [...range.getClientRects()].every(fits);
                    }),
                    identity:[...header.querySelectorAll('.host-label,.host-name,#host-subtitle')]
                        .every(node => fits(node.getBoundingClientRect())),
                    controls:[...header.querySelectorAll('button,select,input')]
                        .filter(node => !node.hidden && node.getClientRects().length)
                        .every(node => fits(node.getBoundingClientRect()))};
            }""", addresses)
            assert all(geometry.values()), (width, geometry)
            assert address_list.bounding_box()["width"] > 400
            assert page.evaluate("""() => {
                const cards=[...byId('host-summary').children];
                return cards[0].id==='host-current-score' && cards[1].id==='host-peak-score'
                    && cards.slice(0,2).every(card => {
                        const score=card.querySelector('.slips-score');
                        const box=card.getBoundingClientRect();const value=score.getBoundingClientRect();
                        return parseFloat(getComputedStyle(score).fontSize)>=23
                            && value.left>=box.left && value.right<=box.right && box.right<=innerWidth;
                    });
            }"""), width
        page.set_viewport_size({"width": 1334, "height": 1100})
        page.screenshot(path=f"output/host-device-addresses-{theme}.png")
        rotated = addresses[:-1] + ["2001:db8:1234:abcd:aaaa:bbbb:cccc:dddd"]
        host.update(device_ips=rotated, all_ips=rotated)
        page.evaluate("refreshHostWorkspace()")
        assert address_list.text_content() == f"{len(rotated)} addresses · " + " · ".join(rotated)
        assert addresses[-1] not in address_list.text_content()
        page.evaluate("""() => {
            byId('host-range').value='custom'; byId('host-from').hidden=false; byId('host-to').hidden=false;
        }""")
        page.set_viewport_size({"width": 900, "height": 1100})
        assert page.locator(".host-workspace-head").evaluate("""header => {
            const box=header.getBoundingClientRect();
            return [...header.querySelectorAll('button,select,input')].filter(node => !node.hidden)
                .every(node => {const rect=node.getBoundingClientRect();
                    return rect.right<=innerWidth && rect.bottom<=box.bottom;});
        }""")
        page.evaluate("""() => {
            const compact=deviceIdentity(state.host); byId('hosts-list-view').append(compact);
            const style=getComputedStyle(compact.querySelector('.device-addresses'));
            window.compactAddressStyle={whiteSpace:style.whiteSpace,textOverflow:style.textOverflow};
            compact.remove(); state.deviceView=false; renderHostCards(state.host);
        }""")
        assert page.evaluate("window.compactAddressStyle") == {"whiteSpace": "nowrap", "textOverflow": "ellipsis"}
        assert heading.locator(".device-addresses").count() == 0
        assert addresses[0] in heading.inner_text()
        assert "android_aehweocc.local" in heading.inner_text()
        page.evaluate("""async ip => {
            state.deviceView=true; state.pages.hosts.items=[{...state.host}];
            state.pages.hosts.total=1; renderHostsPage(); await openHost(ip);
        }""", addresses[0])
        assert page.locator("#hosts-table tbody .host-label code").first.inner_text() == addresses[1]
        assert page.evaluate("state.host.ip") == addresses[1]
        assert heading.locator(".host-label code").first.inner_text() == addresses[1]
        assert page.locator("#host-score-source").inner_text() == addresses[1]
        assert page.locator("#host-score-chart .chart-line").count() == 3
        assert score_requests[-1] == addresses[1]
        assert errors == []
        browser.close()


@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("input_label", [None, "Malicious"])
def test_host_flow_inspector_uses_shared_cards_in_chrome(
    tmp_path: Path, theme: str, input_label: str | None,
) -> None:
    """Inspect host flows with readable cards, related records, JSON and resizing.

    Parameters:
        tmp_path: Isolated retained flow database.
        theme: Browser color theme.
        input_label: Label supplied in the input, distinct from stored defaults.
    """
    _module_factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    source = "fe80::4c79:8745:56b3:21b5"
    flows = [
        {"uid":"CaT8UtWwR1tbb8k7b", "starttime":100, "saddr":source, "daddr":"ff02::fb",
         "sport":5353, "dport":5353, "proto":"udp", "appproto":"dns", "dur":8.1939,
         "pkts":6,"bytes":1027,"state":"S0","smac":"b8:7b:d4:97:ce:be","dmac":"33:33:00:00:00:fb","history":"D","empty_field":""},
        {"uid":"http-flow", "starttime":90,"saddr":source,"daddr":"192.0.2.10","sport":50000,"dport":80,"proto":"tcp","appproto":"http","pkts":10,"bytes":2000},
        {"uid":"tls-flow", "starttime":80,"saddr":"2001:db8::10","daddr":source,"sport":443,"dport":50001,"proto":"tcp","appproto":"ssl","pkts":4,"bytes":500},
        {"uid":"plain-flow", "starttime":70,"saddr":source,"daddr":"192.0.2.11","sport":2000,"dport":2001,"proto":"udp","pkts":1,"bytes":5},
    ]
    if input_label:
        flows[0]["ground_truth_label"] = input_label
        flows[0]["detailed_ground_truth_label"] = "Malicious RAT"
    else:
        flows[0]["ground_truth_label"] = ""
        flows[0]["detailed_ground_truth_label"] = ""
    rows = [{"uid":flow["uid"],"raw":flow,"event_time":flow["starttime"],"src_ip":flow["saddr"],"dst_ip":flow["daddr"],
        "src_port":flow["sport"],"dst_port":flow["dport"],"proto":flow["proto"],"app_proto":flow.get("appproto",""),
        "direction":"inbound" if flow["uid"] == "tls-flow" else "outbound", "peer":flow["saddr"] if flow["uid"] == "tls-flow" else flow["daddr"],
        "state":flow.get("state",""),"packets":flow["pkts"],"bytes":flow["bytes"],"duration":flow.get("dur",0),"label":"benign"} for flow in flows]
    rows[-1]["raw"] = {}
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.executescript("CREATE TABLE flows(uid TEXT PRIMARY KEY,flow TEXT,label TEXT);"
            "CREATE TABLE altflows(uid TEXT,flow TEXT,flow_type TEXT);CREATE INDEX alt_uid ON altflows(uid);")
        connection.executemany("INSERT INTO flows VALUES (?,?,'benign')", [(flow["uid"],json.dumps(flow)) for flow in flows])
        connection.execute("UPDATE flows SET flow='{}' WHERE uid='plain-flow'")
        for index in range(23):
            connection.execute("INSERT INTO altflows VALUES (?,?,'dns')", (flows[0]["uid"],json.dumps({"uid":flows[0]["uid"],"query":f"printer-{index}.local","answers":["192.168.1.20"],"rcode_name":"NOERROR"})))
        connection.execute("INSERT INTO altflows VALUES ('http-flow',?,'http')", (json.dumps({"host":"example.test","uri":"/status","method":"GET","status_code":200}),))
        connection.execute("INSERT INTO altflows VALUES ('tls-flow',?,'ssl')", (json.dumps({"server_name":"secure.example.test","version":"TLSv13","validation_status":"ok"}),))
    requests: list[str] = []
    errors: list[str] = []
    held: list[Any] = []
    fail_http = False

    def route_request(route: Any) -> None:
        """Read selected flow details without touching a running capture.

        Parameters:
            route: Browser request intercepted before network access.
        """
        parsed = urlparse(route.request.url)
        if parsed.path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if parsed.path == "/" else parsed.path[1:])))
        elif parsed.path.startswith("/api/flows/"):
            uid = unquote(parsed.path[len("/api/flows/"):])
            requests.append(uid)
            if uid == "slow-flow":
                held.append(route)
            elif uid == "http-flow" and fail_http:
                route.fulfill(status=404, json={"error":"Temporarily unavailable"})
            else:
                route.fulfill(json=reader.flow_details(uid, parse_qs(parsed.query)))
        elif parsed.path == "/api/host-names":
            route.fulfill(json={"names":{source:{"name":"Android","source":"User name"}}})
        else:
            route.fulfill(status=503, json={"error":"Isolated fixture"})

    with playwright.sync_playwright() as engine:
        try:
            browser = engine.chromium.launch(channel="chrome", headless=True)
        except playwright.Error as error:
            pytest.skip(f"Chrome is not available: {error}")
        page = browser.new_page(viewport={"width":1600,"height":1100})
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.route("**/*", route_request)
        page.goto("http://slips.test/")
        page.wait_for_function("typeof openHostFlow === 'function'")
        page.evaluate("""data => {
            setTheme(data.theme); state.activeTab='hosts'; state.host={ip:data.source};
            document.querySelectorAll('.panel').forEach(panel => panel.classList.toggle('active',panel.id==='hosts'));
            byId('hosts-list-view').hidden=true; byId('host-detail-view').hidden=false;
            state.pages.hostFlows.items=data.rows; state.pages.hostFlows.total=data.rows.length;
            rememberHostName(data.source,'Android','User name');
            showHostActivity('flows'); renderHostFlows();
            Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async value => {window.testCopied=value;}}});
        }""", {"theme":theme,"rows":rows,"source":source})
        assert requests == []
        table = page.locator("#host-flows-table")
        assert table.locator('th[data-sort="label"]').is_visible() is bool(input_label)
        assert "benign" not in table.inner_text()
        assert page.locator('#host-activity-group option[value="label"]').count() == int(bool(input_label))
        if not input_label:
            page.evaluate("""() => {
                state.hostActivityGroups.flows='label';
                state.localSorts['host-flows-table']={key:'label',order:'asc'};
                renderHostFlows();
            }""")
            assert page.evaluate("state.hostActivityGroups.flows") == ""
            assert page.evaluate("state.localSorts['host-flows-table'].key") == "event_time"
        table.locator("tbody tr").first.click()
        page.wait_for_function("document.querySelector('.host-flow-protocol-status').textContent.includes('20 of 23')")
        page.evaluate("clearTimeout(state.timer); clearTimeout(state.statusTimer); clearInterval(state.titleTimer); clearError();")
        inspector = page.locator(".host-flow-inspector")
        assert inspector.locator(".flow-group").count() == 1
        assert inspector.get_by_role("tab", name="Related DNS · 1", exact=True).get_attribute("aria-selected") == "true"
        assert inspector.locator(".protocol-dns").is_visible()
        inspector.get_by_role("tab", name="conn · flow", exact=True).click()
        assert source in inspector.locator(".flow-path").inner_text()
        assert inspector.locator(".flow-path .host-name").first.text_content() == "Android"
        assert "ff02::fb" in inspector.locator(".flow-path").inner_text()
        assert "Port 5353" in inspector.locator(".flow-path").inner_text()
        assert inspector.locator(".flow-metric").count() == (9 if input_label else 8)
        label_metric = inspector.locator(".flow-metric").filter(has_text="Input label")
        assert label_metric.count() == int(bool(input_label))
        if input_label:
            assert input_label in label_metric.inner_text()
        else:
            assert not any("ground truth label" in value for value in
                           inspector.locator(".evidence-flow-fields").all_text_contents())
        assert "8.194 s" in inspector.inner_text()
        assert "1.0 KiB" in inspector.inner_text()
        assert inspector.locator(".json-details pre").count() == 0
        inspector.locator(".evidence-flow-actions button").click()
        assert page.evaluate("window.testCopied") == flows[0]["uid"]
        inspector.get_by_role("tab",name="Related DNS · 1",exact=True).click()
        assert "printer-0.local" in inspector.locator(".protocol-dns").inner_text()
        assert inspector.locator(".protocol-dns").count() == 1
        inspector.get_by_role("button",name="Load more protocol records",exact=True).click()
        page.wait_for_function("document.querySelector('.host-flow-protocol-status').textContent.includes('23 of 23')")
        assert inspector.get_by_role("tab",name="Related DNS · 1",exact=True).get_attribute("aria-selected") == "true"
        inspector.get_by_role("tab",name="Related DNS · 23",exact=True).click()
        assert "printer-22.local" in inspector.inner_text()
        inspector.get_by_role("tab",name="conn · flow",exact=True).click()
        assert inspector.locator(".mac-badge").all_text_contents() == ["U","M"]
        assert "Source" not in inspector.locator(".evidence-flow-table").inner_text()
        inspector.get_by_role("button",name="Show 1 empty fields",exact=True).click()
        assert inspector.get_by_role("button",name="Hide 1 empty fields",exact=True).is_visible()
        inspector.locator('[role="tabpanel"]:not([hidden]) summary').click()
        page.wait_for_function("document.querySelector('.host-flow-inspector .json-details pre') !== null")
        assert flows[0]["uid"] in inspector.locator(".json-details pre").inner_text()
        page.screenshot(path=f"output/host-flow-inspector-{theme}.png")
        handle = page.locator("#drawer-resize")
        handle.focus()
        before = page.locator("#drawer").bounding_box()["width"]
        handle.press("ArrowLeft")
        assert page.locator("#drawer").bounding_box()["width"] > before
        page.evaluate("setDrawerWidth(440)")
        assert inspector.locator(".flow-metrics").evaluate("node => getComputedStyle(node).gridTemplateColumns.split(' ').length") == 2
        assert inspector.evaluate("node => node.scrollWidth <= node.clientWidth"), inspector.evaluate("node => ({width:node.clientWidth,scroll:node.scrollWidth,overflow:[...node.querySelectorAll('*')].filter(child => child.getBoundingClientRect().right > node.getBoundingClientRect().right+1).map(child => [child.tagName,child.className,child.getBoundingClientRect().width])})")
        page.locator("#drawer-close").click()
        assert table.locator("tbody tr").count() == 4
        assert page.locator("#drawer-body").inner_text() == ""
        for index, kind, expected in ((1,"http","example.test"),(2,"ssl","secure.example.test")):
            table.locator("tbody tr").nth(index).click()
            page.wait_for_function("document.querySelector('.host-flow-protocol-status').textContent.includes('1 of 1')")
            assert inspector.get_by_role("tab",name=f"Related {kind.upper()} · 1",exact=True).get_attribute("aria-selected") == "true"
            assert expected in inspector.locator(f".protocol-{kind}").inner_text()
            page.locator("#drawer-close").click()
        table.locator("tbody tr").nth(3).click()
        page.wait_for_function("document.querySelector('.host-flow-protocol-status').textContent.includes('No related')")
        assert inspector.get_by_role("tab", name="conn · flow", exact=True).get_attribute("aria-selected") == "true"
        assert inspector.locator(".flow-metric").count() == 8
        assert "192.0.2.11" in inspector.locator(".flow-path").inner_text()
        page.locator("#drawer-close").click()
        fail_http = True
        table.locator("tbody tr").nth(1).click()
        page.get_by_role("button",name="Retry loading protocol records",exact=True).wait_for()
        assert inspector.locator(".flow-path").is_visible()
        fail_http = False
        inspector.get_by_role("button",name="Retry loading protocol records",exact=True).click()
        page.wait_for_function("document.querySelector('.host-flow-protocol-status').textContent.includes('1 of 1')")
        assert inspector.get_by_role("tab", name="Related HTTP · 1", exact=True).get_attribute("aria-selected") == "true"
        page.locator("#drawer-close").click()
        page.evaluate("row => {openHostFlow({...row,uid:'slow-flow'});}", rows[0])
        page.wait_for_function("state.requests.has('hostFlowDetail')")
        page.locator("#drawer-close").click()
        page.wait_for_function("!state.requests.has('hostFlowDetail')")
        for route in held:
            with suppress(playwright.Error):
                route.abort()
        assert page.locator("#drawer-body").inner_text() == ""
        assert errors == []
        browser.close()


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_p2p_chart_matches_reliability_column_in_chrome(theme: str) -> None:
    """Identify the plotted metric and match its points and hover to the table.

    Parameters:
        theme: Browser color theme.
    """
    _module_factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    first_id = "QmFirstPeerWithAFullAuthenticatedIdentity123456789"
    second_id = "QmSecondPeerWithAFullAuthenticatedIdentity987654321"
    payload = {
        "enabled": True, "trust_range": "all",
        "counts": {"connected": 1, "known": 2},
        "peers": [
            {"peer_id": first_id, "ip": "192.168.1.170", "connected": True,
             "trust": 0.350, "reliability": 1, "first_seen": 50, "last_seen": 200,
             "trust_details": {"communication": 0.35, "local_behavior": 0,
                               "local_assessed": False, "communication_limit": 0.35}},
            {"peer_id": second_id, "ip": "192.168.1.248", "connected": False,
             "trust": 0.34125, "reliability": 0.975, "first_seen": 75, "last_seen": 300},
        ],
        "calculated_trust_history": [
            {"peer_id": first_id, "timestamp": 100, "trust": -0.5},
            {"peer_id": first_id, "timestamp": 200, "trust": 0.350},
            {"peer_id": second_id, "timestamp": 100, "trust": 0.85},
            {"peer_id": second_id, "timestamp": 400, "trust": 0.34125},
        ],
        "trust_history": [
            {"peer_id": first_id, "timestamp": 100, "reliability": 0.9},
            {"peer_id": second_id, "timestamp": 100, "reliability": 0.94},
            {"peer_id": first_id, "timestamp": 200, "reliability": 1},
            {"peer_id": second_id, "timestamp": 300, "reliability": 0.975},
            {"peer_id": "missing-reliability", "timestamp": 350, "reliability": None},
            {"peer_id": "missing-time", "timestamp": None, "reliability": 0.5},
        ],
    }
    errors: list[str] = []
    ranges: list[str] = []

    def route_request(route: Any) -> None:
        """Serve a reliability history with distinct calculated trust values.

        Parameters:
            route: Browser request intercepted before network access.
        """
        parsed = urlparse(route.request.url)
        if parsed.path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if parsed.path == "/" else parsed.path[1:])))
        elif parsed.path == "/api/p2p":
            selected_range = parse_qs(parsed.query)["range"][0]
            ranges.append(selected_range)
            route.fulfill(json={**payload, "trust_range": selected_range})
        elif parsed.path == "/api/host-names":
            route.fulfill(json={"names": {}})
        else:
            route.fulfill(status=503, json={"error": "Isolated fixture"})

    with playwright.sync_playwright() as engine:
        try:
            browser = engine.chromium.launch(channel="chrome", headless=True)
        except playwright.Error as error:
            pytest.skip(f"Chrome is not available: {error}")
        page = browser.new_page(viewport={"width": 1800, "height": 1100})
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.route("**/*", route_request)
        page.goto("http://slips.test/")
        page.wait_for_function("typeof loadP2P === 'function'")
        page.evaluate("""async theme => {
            setTheme(theme); state.activeTab='p2p';
            document.querySelectorAll('.panel').forEach(panel => panel.classList.toggle('active', panel.id==='p2p'));
            byId('p2p-range').value='all'; await loadP2P();
        }""", theme)
        assert page.locator(".p2p-chart-heading h3").inner_text() == "Peer reliability history"
        assert "table’s Reliability column" in page.locator(".p2p-chart-heading p").inner_text()
        assert page.locator("#p2p-range").get_attribute("aria-label") == "Peer reliability and trust history range"
        rows = page.locator("#p2p-peers-table tbody tr")
        trust_cell = rows.nth(0).locator("td").nth(3)
        assert trust_cell.locator("code").inner_text() == "0.350"
        assert trust_cell.locator("small").inner_text() == "Communication only"
        explanation = trust_cell.locator(".p2p-trust-value").get_attribute("title")
        assert "0.35000 from communication + 0.00000 from local behavior = 0.35000" in explanation
        assert "No local benign or malicious assessment" in explanation
        assert "most 0.350" in explanation
        assert rows.nth(0).locator("td").nth(4).inner_text() == "1.000"
        assert rows.nth(1).locator("td").nth(3).inner_text() == "0.341"
        assert rows.nth(1).locator("td").nth(4).inner_text() == "0.975"
        assert page.locator("#p2p-trust-legend > span").count() == 2
        assert page.locator("#p2p-trust-legend code").first.inner_text() != first_id
        assert page.locator("#p2p-trust-legend > span").first.get_attribute("title") == first_id
        chart = page.locator("#p2p-trust-chart")
        assert chart.locator(".chart-y-label").all_text_contents() == ["0.800", "0.900", "1.000"]
        for index, reliability in enumerate((1, 0.975)):
            endpoint = chart.locator(f".peer-trust-line-{index}").evaluate(
                "path => path.getPointAtLength(path.getTotalLength()).y"
            )
            assert endpoint == pytest.approx(100 - (reliability - 0.8) / 0.2 * 88, abs=0.01)
        area = chart.locator(".chart-hit-area").bounding_box()
        for fraction, ip, expected in ((150 / 350, "192.168.1.170", "1.000"), (250 / 350, "192.168.1.248", "0.975")):
            page.mouse.move(area["x"] + area["width"] * fraction, area["y"] + area["height"] / 2)
            tooltip = chart.locator("..").locator(".chart-tooltip")
            assert tooltip.is_visible()
            assert ip in tooltip.inner_text()
            assert tooltip.inner_text().endswith(f": {expected}")
        page.evaluate("() => { window.savedReliabilityPath = document.querySelector('#p2p-trust-chart .chart-line'); }")
        page.evaluate("() => loadP2P()")
        assert page.evaluate("() => window.savedReliabilityPath === document.querySelector('#p2p-trust-chart .chart-line')")
        trust_chart = page.locator("#p2p-calculated-trust-chart")
        assert trust_chart.locator(".chart-y-label").all_text_contents() == ["0.000", "0.425", "0.850"]
        assert trust_chart.locator(".chart-line").count() == 2
        assert trust_chart.locator(".chart-time-label").all_text_contents() == chart.locator(".chart-time-label").all_text_contents()
        for svg in (chart, trust_chart):
            endpoint = svg.locator(".peer-trust-line-0").evaluate("path => path.getPointAtLength(path.getTotalLength()).x")
            bounds = svg.locator(".chart-hit-area").evaluate("node => ({left:Number(node.getAttribute('x')),width:Number(node.getAttribute('width'))})")
            assert endpoint == pytest.approx(bounds["left"] + 150 / 350 * bounds["width"], abs=0.01)
        for index, trust in enumerate((0.35, 0.34125)):
            endpoint = trust_chart.locator(f".peer-trust-line-{index}").evaluate("path => path.getPointAtLength(path.getTotalLength()).y")
            assert endpoint == pytest.approx(100 - trust / 0.85 * 88, abs=0.01)
            assert trust_chart.locator(f".peer-trust-line-{index}").get_attribute("clip-path")
        assert page.evaluate("() => state.p2p.calculated_trust_history[0].trust") == -0.5
        trust_chart.scroll_into_view_if_needed()
        area = trust_chart.locator(".chart-hit-area").bounding_box()
        page.mouse.move(area["x"] + area["width"] * 0.999, area["y"] + area["height"] / 2)
        assert trust_chart.locator("..").locator(".chart-tooltip").inner_text().endswith(": 0.341")
        page.screenshot(path=f"output/p2p-reliability-{theme}.png")
        page.locator("#p2p-range").select_option("24h")
        page.wait_for_function("state.p2p.trust_range === '24h'")
        assert ranges[-1] == "24h"
        assert chart.locator(".chart-line").count() == 2
        assert trust_chart.locator(".chart-time-label").all_text_contents() == chart.locator(".chart-time-label").all_text_contents()
        page.evaluate("() => { window.savedTrustPath = document.querySelector('#p2p-calculated-trust-chart .chart-line'); }")
        payload["trust_history"].append({"peer_id": first_id, "timestamp": 500, "reliability": 1})
        page.evaluate("() => loadP2P()")
        assert not page.evaluate("() => window.savedTrustPath === document.querySelector('#p2p-calculated-trust-chart .chart-line')")
        assert trust_chart.locator(".chart-time-label").all_text_contents() == chart.locator(".chart-time-label").all_text_contents()
        for key in ("trust_history", "calculated_trust_history"):
            saved = payload[key]
            payload[key] = []
            page.evaluate("() => loadP2P()")
            assert trust_chart.locator(".chart-time-label").all_text_contents() == chart.locator(".chart-time-label").all_text_contents()
            assert len(chart.locator(".chart-time-label").all_text_contents()) == 3
            payload[key] = saved
        payload["peers"][0]["trust"] = 0.375
        payload["peers"][0]["agreed_reports"] = 1
        payload["peers"][0]["trust_details"]["agreement"] = 0.025
        payload["calculated_trust_history"].append({"peer_id": first_id, "timestamp": 500, "trust": 0.375})
        page.evaluate("() => loadP2P()")
        assert rows.nth(0).locator("td").nth(3).locator("code").inner_text() == "0.375"
        assert "+0.025 from agreement" in rows.nth(0).inner_text()
        assert "Agreed 1" in rows.nth(0).inner_text()
        endpoint = trust_chart.locator(".peer-trust-line-0").evaluate("path => path.getPointAtLength(path.getTotalLength()).y")
        assert endpoint == pytest.approx(100 - 0.375 / 0.85 * 88, abs=0.01)
        assert trust_chart.locator(".chart-time-label").all_text_contents() == chart.locator(".chart-time-label").all_text_contents()
        assert errors == []
        browser.close()


@pytest.mark.parametrize("width", [900, 1280, 1800])
@pytest.mark.parametrize("theme", ["light", "dark"])
def test_request_indicator_preserves_header_geometry_in_chrome(width: int, theme: str) -> None:
    """Keep loading, searching and idle header geometry identical.

    Parameters:
        width: Desktop or compact browser viewport width.
        theme: Browser color theme.
    """
    _module_factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")

    def route_request(route: Any) -> None:
        """Serve local assets and isolate the header from live API traffic.

        Parameters:
            route: Intercepted browser request.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        else:
            route.fulfill(status=503, json={"error": "Isolated fixture"})

    with playwright.sync_playwright() as engine:
        try:
            browser = engine.chromium.launch(channel="chrome", headless=True)
        except playwright.Error as error:
            pytest.skip(f"Chrome is not available: {error}")
        page = browser.new_page(viewport={"width": width, "height": 1100})
        page.route("**/*", route_request)
        page.goto("http://slips.test/")
        page.wait_for_function("() => state.requests.size === 0")
        layouts = page.evaluate("""theme => {
            setTheme(theme);
            byId('run-name').textContent='sebas-en0';
            byId('run-device').textContent='This device · sebas-MacBook-Pro.local';
            byId('history-source-label').hidden=false;
            state.requests.clear(); renderRequestActivity();
            const measure = () => ({
                scrollWidth:document.documentElement.scrollWidth,
                clientWidth:document.documentElement.clientWidth,
                brandScrollWidth:document.querySelector('.brand').scrollWidth,
                brandClientWidth:document.querySelector('.brand').clientWidth,
                checkboxWidths:[...document.querySelectorAll('.topbar .network-filter input')].map(input=>input.getBoundingClientRect().width),
                boxes:['.topbar','.brand','.topbar-actions','.tabs','main','#request-status'].map(selector => {
                    const rect=document.querySelector(selector).getBoundingClientRect();
                    return [rect.x,rect.y,rect.width,rect.height];
                }),
            });
            const layouts=[measure()];
            for (const label of ['Loading…','Searching…','Loading…']) {
                const controller=new AbortController(); controller.activityLabel=label;
                state.requests.set('layout-test',controller); renderRequestActivity();
                layouts.push(measure());
                state.requests.delete('layout-test'); renderRequestActivity();
                layouts.push(measure());
            }
            return layouts;
        }""", theme)
        for layout in layouts:
            assert layout["scrollWidth"] <= layout["clientWidth"] + 1
            assert layout["brandScrollWidth"] <= layout["brandClientWidth"] + 1
            assert all(width <= 24 for width in layout["checkboxWidths"])
            assert layout["scrollWidth"] == layouts[0]["scrollWidth"]
            for actual, expected in zip(layout["boxes"], layouts[0]["boxes"]):
                assert actual == pytest.approx(expected, abs=0.1)
        assert page.locator("#request-status").is_hidden()
        assert page.locator("main").get_attribute("aria-busy") == "false"
        browser.close()


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_header_shows_all_ips_and_refreshes_outside_overview_in_chrome(theme: str) -> None:
    """All monitored IPs stay visible and current while another tab is selected.

    Parameters:
        theme: Browser color theme.
    """
    _module_factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    ipv4 = ["192.168.1.247", "192.168.1.251"]
    ipv6 = ["fe80::4d6:6ff0:6f58:42b7", "fd9f:2ebd:5f8:0:47d:ecd3:3d81:ac52",
            *[f"2001:db8:1234:abcd:1111:2222:3333:{index}" for index in range(1, 8)]]
    heartbeat = {"interface":"en0", "connected":True, "name":"Home", "network_id":"home",
                 "host_ip":ipv4[0], "host_addresses":{"ipv4":ipv4, "ipv6":ipv6}}
    current_start = 100
    errors: list[str] = []

    def route_request(route: Any) -> None:
        """Supply current interface snapshots without reading a live run.

        Parameters:
            route: Browser request intercepted before network access.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        elif path == "/api/identity":
            route.fulfill(json={"review_actions":True, "network_filter_supported":True,
                "device_view_supported":True, "current_network_start":current_start, "current_network":heartbeat})
        elif path == "/api/host-names":
            route.fulfill(json={"names":{}})
        else:
            route.fulfill(status=503, json={"error":"Isolated fixture"})

    with playwright.sync_playwright() as engine:
        try:
            browser = engine.chromium.launch(channel="chrome", headless=True)
        except playwright.Error as error:
            pytest.skip(f"Chrome is not available: {error}")
        page = browser.new_page(viewport={"width":1600, "height":1100})
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.route("**/*", route_request)
        page.goto("http://slips.test/")
        page.wait_for_function("typeof renderRunContext === 'function'")
        page.evaluate("""data => {
            setTheme(data.theme); state.activeTab='logs'; state.networkOnly=false;
            state.networkFilterSupported=true; state.deviceViewSupported=true; state.currentNetworkStart=100;
            state.headerNetwork=null;
            state.overview={run:{interface:'en0',input_type:'interface',output_dir:'output/run',state:'running',uptime_seconds:10},
                run_metadata:{'Slips version':'1.1.24'},computer_name:'Cherry.local',
                host_addresses:{ipv4:data.ipv4,ipv6:[...data.ipv6,data.ipv6[0]]},
                computer_addresses:{ipv4:[...data.ipv4,'198.51.100.20'],ipv6:data.ipv6},
                network_states:[{interface:'en0',connected:true,name:'Home',host_ip:data.ipv4[0]}],
                backend_status:{connected:true},counts:{alerts:0,evidence:0,hosts:0,module_errors:0}};
            renderRunContext(state.overview);
        }""", {"theme":theme,"ipv4":ipv4,"ipv6":ipv6})
        addresses = page.locator("#run-addresses")
        assert addresses.is_visible()
        assert addresses.locator("code").all_text_contents() == ipv4 + ipv6
        for width in (900, 1600):
            page.set_viewport_size({"width":width,"height":1100})
            for code in addresses.locator("code").all():
                assert code.is_visible()
                bounds = code.bounding_box()
                assert bounds["x"] >= 0
                assert bounds["x"] + bounds["width"] <= width
            assert addresses.bounding_box()["y"] + addresses.bounding_box()["height"] <= page.locator("header").bounding_box()["y"] + page.locator("header").bounding_box()["height"]
        page.screenshot(path=f"output/header-addresses-{theme}.png")
        rotated = ipv6[:-1] + ["2001:db8:1234:abcd:aaaa:bbbb:cccc:dddd"]
        heartbeat["host_addresses"] = {"ipv4":ipv4,"ipv6":rotated}
        page.evaluate("pollBackendStatus()")
        assert addresses.locator("code").all_text_contents() == ipv4 + rotated
        assert page.evaluate("ip => state.ownAddresses.has(ip)", ipv6[-1]) is False
        assert page.evaluate("ip => state.ownAddresses.has(ip)", rotated[-1]) is True
        assert page.evaluate("state.ownAddresses.has('198.51.100.20')") is True
        current_start = 200
        new_addresses = {"ipv4":["10.0.0.20"],"ipv6":["fe80::20","fd00::20","2001:db8:2::20"]}
        heartbeat.update(name="Office",network_id="office",host_ip="10.0.0.20",host_addresses=new_addresses)
        page.evaluate("pollBackendStatus()")
        assert "Office" in page.locator("#run-meta").inner_text()
        assert addresses.locator("code").all_text_contents() == new_addresses["ipv4"] + new_addresses["ipv6"]
        assert page.evaluate("state.activeTab") == "logs"
        assert page.evaluate("state.overview.host_addresses.ipv4") == ipv4
        heartbeat["changed_at"] = 200
        page.evaluate("pollBackendStatus()")
        page.evaluate("""() => {
            state.overview.network_states=[{interface:'en0',connected:true,name:'Newer overview',changed_at:300}];
            renderHeaderNetwork(state.overview);
        }""")
        assert "Newer overview" in page.locator("#run-meta").inner_text()
        page.evaluate("pollBackendStatus()")
        assert "Newer overview" in page.locator("#run-meta").inner_text()
        heartbeat["changed_at"] = 400
        page.evaluate("pollBackendStatus()")
        assert "Office" in page.locator("#run-meta").inner_text()
        page.evaluate("state.overview=null")
        heartbeat.update(name="Guest",network_id="guest")
        page.evaluate("pollBackendStatus()")
        assert "Guest" in page.locator("#run-meta").inner_text()
        assert "Office" not in page.locator("#run-meta").inner_text()
        heartbeat.update(connected=False,host_addresses={"ipv4":[],"ipv6":[]})
        page.evaluate("pollBackendStatus()")
        assert addresses.is_hidden()
        assert addresses.locator("code").count() == 0
        assert errors == []
        browser.close()

@pytest.mark.parametrize("theme", ["light", "dark"])
def test_header_recovers_from_interrupted_network_change_in_chrome(theme: str) -> None:
    """Refresh the Evidence header after a stalled heartbeat and stale overview.

    Parameters:
        theme: Browser color theme.
    """
    _module_factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    heartbeat = {"interface":"en0", "connected":True, "name":"Stratoguest",
                 "network_id":"guest", "host_ip":"192.168.1.247", "changed_at":100,
                 "host_addresses":{"ipv4":["192.168.1.247"], "ipv6":[]}}
    requests = []
    interrupted = []
    hold = False

    def respond(route: Any) -> None:
        """Serve real assets and hold a heartbeat across the simulated change.

        Parameters:
            route: Intercepted browser request.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        elif path == "/api/identity":
            requests.append(path)
            if hold:
                interrupted.append(route)
                return
            route.fulfill(json={"input_type":"interface", "review_actions":True, "network_filter_supported":True,
                "device_view_supported":True, "current_network_start":heartbeat["changed_at"],
                "current_network":heartbeat})
        elif path == "/api/host-names":
            route.fulfill(json={"names":{}})
        else:
            route.fulfill(status=503, json={"error":"Isolated fixture"})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        page = browser.new_page()
        page.route("**/*", respond)
        page.goto("http://slips.test/")
        page.wait_for_function("state.headerNetwork?.name === 'Stratoguest'")
        page.clock.install()
        page.evaluate("""theme => {
            clearTimeout(state.timer); clearTimeout(state.statusTimer); setTheme(theme);
            state.activeTab='evidence'; byId('evidence-range').value='connection';
            document.querySelectorAll('.panel').forEach(node=>node.classList.toggle('active',node.id==='evidence'));
            state.overview={run:{interface:'en0',input_type:'interface'},
                host_addresses:{ipv4:['192.168.1.247'],ipv6:[]},
                network_states:[{interface:'en0',connected:true,name:'Stratoguest',
                    host_ip:'192.168.1.247',changed_at:100,observed_at:900}]};
            renderHeaderNetwork(state.overview);
        }""", theme)
        hold = True
        page.evaluate("void pollBackendStatus()")
        page.wait_for_function("state.requests.has('backendStatus')")
        heartbeat.update(name="Home-Wifi6", network_id="home", host_ip="192.168.1.100",
                         changed_at=200, host_addresses={"ipv4":["192.168.1.100"],"ipv6":["fd00::100"]})
        hold = False
        page.clock.fast_forward(10001)
        page.wait_for_function("!state.requests.has('backendStatus')", timeout=2000)
        page.clock.fast_forward(5001)
        page.wait_for_function("state.headerNetwork?.name === 'Home-Wifi6'")
        assert "Home-Wifi6" in page.locator("#run-meta").inner_text()
        assert page.locator("#run-addresses code").all_text_contents() == ["192.168.1.100", "fd00::100"]
        assert page.evaluate("state.activeTab") == "evidence"
        assert page.locator("#evidence-range").input_value() == "connection"
        page.evaluate("renderHeaderNetwork(state.overview)")
        assert "Home-Wifi6" in page.locator("#run-meta").inner_text()
        heartbeat.update(name="Office", network_id="office", host_ip="10.0.0.20", changed_at=300,
                         host_addresses={"ipv4":["10.0.0.20"],"ipv6":[]})
        page.evaluate("window.dispatchEvent(new Event('online'))")
        page.wait_for_function("state.headerNetwork?.name === 'Office'", timeout=2000)
        assert "Office" in page.locator("#run-meta").inner_text()
        heartbeat.update(name="Guest", network_id="guest", changed_at=350)
        page.evaluate("window.dispatchEvent(new PageTransitionEvent('pageshow', {persisted:true}))")
        page.wait_for_function("state.headerNetwork?.name === 'Guest'", timeout=2000)
        assert "Guest" in page.locator("#run-meta").inner_text()
        heartbeat.update(connected=False, host_addresses={"ipv4":[],"ipv6":[]}, changed_at=400)
        page.clock.fast_forward(5001)
        page.wait_for_function("state.headerNetwork?.connected === false")
        assert "Guest" not in page.locator("#run-meta").inner_text()
        assert page.locator("#run-addresses").is_hidden()
        assert len(requests) >= 4
        assert interrupted
        browser.close()


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_compact_mac_markers_across_views_in_chrome(theme: str) -> None:
    """Keep names legible and MAC markers compact across structured views.

    Parameters:
        theme: Browser color theme, including the daylight theme.
    """
    _module_factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    errors: list[str] = []

    def route_request(route: Any) -> None:
        """Serve the shipped interface without contacting a running analysis.

        Parameters:
            route: Browser request intercepted before network access.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        elif path == "/api/host-names":
            route.fulfill(json={"names": {}})
        else:
            route.fulfill(status=503, json={"error": "Isolated fixture"})

    with playwright.sync_playwright() as engine:
        try:
            browser = engine.chromium.launch(channel="chrome", headless=True)
        except playwright.Error as error:
            pytest.skip(f"Chrome is not available: {error}")
        page = browser.new_page(viewport={"width": 1600, "height": 1000})
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.route("**/*", route_request)
        page.goto("http://slips.test/")
        page.wait_for_function("typeof renderHostsPage === 'function'")
        page.evaluate("""theme => {
            setTheme(theme); state.activeTab='hosts'; state.networkOnly=false;
            document.querySelectorAll('.panel').forEach(panel => panel.classList.toggle('active', panel.id==='hosts'));
            state.pages.hosts.items=[
                {ip:'192.168.1.20', user_name:'Kitchen Pi', mac:'88:a2:9e:5e:93:42', mac_vendor:'Raspberry Pi (Trading) Ltd'},
                {ip:'192.168.1.21', user_name:'Work laptop', mac:'9c:b1:50:d4:c1:82', mac_vendor:'Intel Corporate'},
                {ip:'192.168.1.22', user_name:'Phone', mac:'9e:94:88:be:22:01'}
            ];
            state.pages.hosts.items.forEach(rememberHostRecord); renderHostsPage();
        }""", theme)
        assert "Kitchen Pi" in page.locator("#hosts-table tbody tr").first.inner_text()
        assert page.locator("#hosts-table .mac-badge").all_text_contents() == ["U", "U", "L"]
        assert "Locally administered" not in page.locator("#hosts-table").inner_text()
        local = page.locator("#hosts-table .mac-locally_administered")
        universal = page.locator("#hosts-table .mac-universally_administered").first
        local.hover()
        assert "Locally administered" in local.get_attribute("title")
        assert "Randomization cannot be determined" in local.get_attribute("aria-label")
        assert "Universally administered" in universal.get_attribute("title")
        assert local.evaluate("node => getComputedStyle(node).color") != universal.evaluate("node => getComputedStyle(node).color")
        for width in (1200, 1800):
            page.set_viewport_size({"width": width, "height": 1000})
            cell = page.locator("#hosts-table tbody tr").first.locator("td").nth(1)
            vendor = cell.locator("strong")
            address = cell.locator(".mac-identity")
            assert vendor.inner_text() == "Raspberry Pi (Trading) Ltd"
            assert vendor.bounding_box()["y"] < address.bounding_box()["y"]
            assert address.bounding_box()["height"] < 24
            assert cell.locator(".mac-badge").bounding_box()["width"] < 18
            assert address.bounding_box()["x"] + address.bounding_box()["width"] <= cell.bounding_box()["x"] + cell.bounding_box()["width"]
        page.screenshot(path=f"output/compact-mac-{theme}.png")
        page.evaluate("""() => {
            const profile={ip:'192.168.1.20', network_id:'home', network_label:'Home',
                facts:[{kind:'mac', value:'88:a2:9e:5e:93:42', last_seen:100}]};
            renderHostCards({ip:profile.ip, user_name:'Kitchen Pi', mac:'88:a2:9e:5e:93:42',
                mac_vendor:'Raspberry Pi (Trading) Ltd', permanent_profiles:[profile], annotation_profile:profile});
            renderNetworkStates([{interface:'en0', connected:true, gateway_mac:'d8:58:d7:00:67:11'}]);
            state.whitelists={rules:[{type:'MAC address',value:'A2:D7:7B:FA:6A:55'}],total:1}; renderWhitelists();
            state.arpPoisoning={hosts:[{ip:'192.168.1.20',mac:'88:a2:9e:5e:93:42'}],events:[],evidence:[],counts:{hosts:1}};
            renderArpPoisoning();
            byId('evidence-detail-content').replaceChildren(flowFieldList({
                client_mac:'A2:D7:7B:FA:6A:55',gateway_mac:'d8:58:d7:00:67:11'}));
            byId('evidence-detail-content').append(hostDescription({description:
                'MAC 9e:94:88:be:22:01 and 88:a2:9e:5e:93:42 at 192.168.1.20; fe80:aa:bb:cc:dd:ee:ff:00'}, 'test-mac-description'));
            const indicator=hostOrText('9e:94:88:be:22:01'); indicator.id='test-mac-indicator';
            byId('evidence-detail-content').append(indicator);
            renderLogs({items:[{event_time:100,module:'main',message:'Gateway MAC d8:58:d7:0:67:11'}],total:1});
        }""")
        for selector, expected in [("#host-subtitle", "U"), ("#host-identity", "U"),
            ("#host-permanent-profiles .host-profile-facts", "U"), (".host-name-scope", "U"),
            ("#network-states", "U"), ("#whitelists-table", "L"), ("#arp-poisoning-hosts-table", "U")]:
            assert page.locator(f"{selector} .mac-badge").first.text_content() == expected
        assert "MAC assignment" not in page.locator("#host-identity").inner_text()
        assert page.locator("#evidence-detail-content .evidence-flow-fields .mac-badge").all_text_contents() == ["L", "U"]
        assert page.locator(".test-mac-description .mac-badge").all_text_contents() == ["L", "U"]
        assert page.locator("#test-mac-indicator .mac-badge").text_content() == "L"
        assert page.locator("#logs-table .mac-badge").text_content() == "U"
        assert errors == []
        browser.close()


def test_host_findings_range_and_saved_filters_in_chrome(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Opening a device keeps its range and clears other hosts' narrowing filters.

    Parameters:
        tmp_path: Isolated retained evidence and history databases.
        monkeypatch: Fix the active capture clock.
    """
    _module_factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    now = 2_000_000_000.0
    monkeypatch.setattr("modules.web_interface.server.time.time", lambda: now)
    reader = _network_scope_reader(tmp_path)
    reader._attach_current_host_scores = Mock(side_effect=lambda items: [
        item.update({"alert_score": 0, "alert_threshold": 5, "alert_score_mode": "ratl"}) for item in items
    ])
    ip = "192.168.1.249"
    with connect_history(reader.history_path) as connection:
        connection.execute("INSERT INTO host_snapshots VALUES (?, ?, ?)", (ip, now,
            json.dumps({"ip": ip, "scope": "local", "mac": "d8:3a:dd:bb:1d:6c"})))
        connection.execute("INSERT INTO flow_index(uid, flow_rowid, event_time, src_ip, dst_ip, bytes, packets) "
            "VALUES ('recent-host',1,?,?, '8.8.8.8',1,1)", (now-10, ip))
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.execute("INSERT INTO evidence(evidence_id,evidence_time,profile_ip,threat_level,"
            "evidence_type,source_module,description,accumulated_ratl) VALUES ('medium',?,?,'medium',"
            "'DEVICE_CHANGING_IP','flow_alerts','Device changed its IP',0.49)", (now-7200, ip))
    assets = Path("modules/web_interface")
    errors: list[str] = []

    def route_request(route: Any) -> None:
        """Run the real read APIs against isolated data and serve shipped assets.

        Parameters:
            route: Browser request intercepted before accessing the network.
        """
        url = urlparse(route.request.url)
        query = parse_qs(url.query)
        if url.path == "/api/hosts":
            route.fulfill(json=reader.hosts(query))
        elif url.path.startswith("/api/hosts/"):
            address, *resource = unquote(url.path).removeprefix("/api/hosts/").split("/")
            method = {"traffic-summary": reader.traffic_summary, "score-history": reader.score_history}.get(
                resource[0] if resource else "", reader.host)
            route.fulfill(json=method(address, query))
        elif url.path == "/api/evidence":
            route.fulfill(json=reader.evidence(query))
        elif url.path == "/api/alerts":
            route.fulfill(json=reader.alerts(query))
        elif url.path == "/api/host-names":
            route.fulfill(json={"names": {}})
        elif url.path == "/api/whitelists":
            route.fulfill(json={"rules": [], "counts": {}, "evidence_types": []})
        elif url.path.startswith("/api/"):
            route.fulfill(status=503, json={"error": "Isolated fixture"})
        elif url.path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if url.path == "/" else url.path[1:])))
        else:
            route.fulfill(status=404, body="")

    with playwright.sync_playwright() as engine:
        try:
            browser = engine.chromium.launch(channel="chrome", headless=True)
        except playwright.Error as error:
            pytest.skip(f"Chrome is not available: {error}")
        page = browser.new_page(viewport={"width": 1800, "height": 1100})
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.add_init_script(f"Date.now = () => {int(now * 1000)};")
        page.route("**/*", route_request)
        page.goto("http://slips.test/")
        page.wait_for_function("typeof loadHosts === 'function'")
        page.evaluate("""async ip => {
            state.activeTab='hosts'; state.deviceView=true; state.deviceViewSupported=true;
            state.networkOnly=false; state.hideExcluded=true;
            state.hostActivity='evidence'; state.hostActivityPreferred=true;
            state.hostActivityThreats.evidence='high_or_more'; state.hostActivityGroups.evidence='module';
            state.pages['host-evidence'].sort='type'; state.pages['host-evidence'].order='asc';
            byId('host-evidence-search').value='DEVICE_CHANGING_IP';
            byId('hosts-search').value=ip; byId('hosts-range').value='all'; byId('host-range').value='live';
            document.querySelectorAll('.panel').forEach(panel => panel.classList.toggle('active', panel.id==='hosts'));
            await loadHosts();
        }""", ip)
        row = page.locator("#hosts-table tbody tr").filter(has_text=ip)
        assert "0.49" in row.inner_text()
        assert "medium" in row.inner_text()
        row.click()
        page.wait_for_function("state.host?.ip === '192.168.1.249' && state.pages['host-evidence'].total === 1")
        assert page.locator("#host-evidence-threat").input_value() == ""
        assert page.locator("#host-evidence-search").input_value() == ""
        assert page.locator("#host-range").input_value() == "all"
        assert page.evaluate("state.host.evidence_count") == 1
        assert page.locator("#host-peak-score strong").inner_text() == "0.49 / 5"
        notice = page.locator("#host-activity-filter-notice")
        assert not notice.is_visible()
        page.locator("#host-evidence-threat").evaluate("node => { node.value='high_or_more'; node.dispatchEvent(new Event('change')); }")
        page.wait_for_function("state.pages['host-evidence'].total === 0")
        assert page.locator("#host-evidence-tab-count").count() == 0
        assert "0 matching evidence · 1 in this range" in notice.inner_text()
        assert "High+" in notice.inner_text()
        notice.get_by_role("button", name="Clear activity filters", exact=True).click()
        page.wait_for_function("state.pages['host-evidence'].total === 1")
        assert "Device Changing IP" in page.locator("#host-evidence-table tbody").inner_text()
        assert page.locator("#host-evidence-grouping").input_value() == "module"
        assert page.evaluate("state.pages['host-evidence'].sort") == "type"
        assert page.locator("#host-evidence-search").input_value() == ""
        page.locator("#host-filter-button").click()
        page.locator("#host-filter-popup #host-range").select_option("live")
        page.wait_for_function("state.host.evidence_count === 0 && state.pages['host-evidence'].total === 0")
        assert page.evaluate("state.host.peak_alert_score") is None
        page.locator("#host-filter-popup #host-range").select_option("all")
        page.wait_for_function("state.host.evidence_count === 1 && state.pages['host-evidence'].total === 1")
        page.keyboard.press("Escape")
        page.locator('[data-host-activity="alerts"]').click()
        page.wait_for_function("document.querySelector('#host-alert-count').textContent.includes('0 alerts')")
        assert page.evaluate("state.host.alert_count") == 0
        assert errors == []
        browser.close()


def test_current_network_host_refresh_and_history_in_chrome() -> None:
    """Refreshing loaded pages removes stale hosts and clearly separates saved network history."""
    _module_factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    rows = [
        {
            "ip": f"10.0.0.{index}",
            "scope": "local",
            "load": {"flows": 1},
            "last_seen": 1000,
            "evidence_count": 0,
            "alert_count": 0,
        }
        for index in range(1, 102)
    ]
    ghost = {"ip": "192.168.12.1", "scope": "local", "load": {"flows": 3}}
    requests: list[str] = []
    errors: list[str] = []
    pending_pages: list[tuple[Any, dict]] = []

    def route_request(route: Any) -> None:
        """Supply two fresh host pages and shipped application assets.

        Parameters:
            route: Browser request intercepted before accessing the network.
        """
        url = urlparse(route.request.url)
        if url.path == "/api/hosts":
            requests.append(route.request.url)
            query = parse_qs(url.query)
            items = rows[100:] if "cursor" in query else rows[:100]
            payload = {
                    "items": items,
                    "total": 101,
                    "page_size": len(items),
                    "next_cursor": None if "cursor" in query else "page-two",
                    "sort": "peak_score",
                    "order": "desc",
                    "range": "live",
                }
            if "cursor" in query:
                pending_pages.append((route, payload))
            else:
                route.fulfill(json=payload)
        elif url.path == "/api/host-names":
            route.fulfill(
                json={
                    "names": {
                        "192.168.1.1": {
                            "name": "Router",
                            "source": "Hostname",
                        },
                        "192.168.1.112": {
                            "name": "iPad-Storm",
                            "source": "User name",
                        },
                    }
                }
            )
        elif url.path == "/api/whitelists":
            route.fulfill(
                json={"rules": [], "counts": {}, "evidence_types": []}
            )
        elif url.path.startswith("/api/"):
            route.fulfill(status=503, json={"error": "Isolated fixture"})
        elif url.path in {"/", "/app.js", "/style.css"}:
            route.fulfill(
                path=str(
                    assets
                    / ("index.html" if url.path == "/" else url.path[1:])
                )
            )
        else:
            route.fulfill(status=404, body="")

    with playwright.sync_playwright() as engine:
        try:
            browser = engine.chromium.launch(channel="chrome", headless=True)
        except playwright.Error as error:
            pytest.skip(f"Chrome is not available: {error}")
        page = browser.new_page(viewport={"width": 1600, "height": 1000})
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.route("**/*", route_request)
        page.goto("http://slips.test/")
        page.wait_for_function("typeof loadHosts === 'function'")
        page.evaluate(
            """data => {
            state.activeTab='hosts'; state.networkOnly=true; state.networkFilterSupported=true;
            state.pages.hosts.items=[...data.rows.slice(0,100), data.ghost];
            document.querySelectorAll('.panel').forEach(panel => panel.classList.toggle('active', panel.id === 'hosts'));
            window.hostRefresh=loadHosts();
        }""",
            {"rows": rows, "ghost": ghost},
        )
        page.wait_for_function("state.pages.hosts.items.length === 100 && state.requests.has('hostsRefreshMore')")
        assert page.locator("#hosts-table tbody tr").count() == 100
        assert "192.168.12.1" not in page.locator("#hosts-table").inner_text()
        page.wait_for_timeout(50)
        assert len(pending_pages) == 1
        pending_route, pending_payload = pending_pages.pop()
        pending_route.fulfill(json=pending_payload)
        page.evaluate("window.hostRefresh")
        assert len(requests) == 2
        assert all(
            parse_qs(urlparse(url).query)["network"] == ["current"]
            for url in requests
        )
        assert "192.168.12.1" not in page.locator("#hosts-table").inner_text()
        assert "10.0.0.101" in page.locator("#hosts-table").inner_text()
        assert page.locator("#hosts-table tbody tr").count() == 101
        assert page.locator("#hosts-badge").count() == 0
        page.evaluate("""() => {
            const table=document.querySelector('.hosts-list-table');
            table.style.height='250px'; table.style.flex='none'; table.scrollTop=300;
            window.hostScroll=table.scrollTop; window.hostRefresh=loadHosts();
        }""")
        page.wait_for_function("state.requests.has('hostsRefreshMore')")
        page.wait_for_timeout(50)
        assert page.evaluate("window.hostScroll") > 0
        assert page.locator("#hosts-table tbody tr").count() == 101
        assert page.locator(".hosts-list-table").evaluate("node => node.scrollTop") == page.evaluate("window.hostScroll")
        assert len(pending_pages) == 1
        pending_route, pending_payload = pending_pages.pop()
        pending_route.fulfill(json=pending_payload)
        page.evaluate("window.hostRefresh")
        assert page.locator(".hosts-list-table").evaluate("node => node.scrollTop") == page.evaluate("window.hostScroll")
        profiles = [
            {
                "ip": "192.168.1.20",
                "network_id": "run:old",
                "network_label": "Unidentified network · old run",
                "facts": [
                    {
                        "kind": "mdns_hostname",
                        "value": "past-device.local",
                        "last_seen": 100,
                        "first_seen": 100,
                    }
                ],
                "first_seen": 100,
                "last_seen": 100,
                "user_name": "",
                "user_note": "",
            },
            {
                "ip": "192.168.1.20",
                "network_id": "gateway:home",
                "network_label": "Home-Wifi6",
                "network_name": "Home-Wifi6",
                "facts": [
                    {
                        "kind": "mdns_hostname",
                        "value": "current-device.local",
                        "last_seen": 900,
                        "first_seen": 900,
                    }
                ],
                "first_seen": 900,
                "last_seen": 900,
                "user_name": "",
                "user_note": "",
            },
        ]
        profiles[1]["facts"].append(
            {
                "kind": "mdns_name",
                "value": "storm.local",
                "last_seen": 950,
                "first_seen": 950,
            }
        )
        host = {
            "ip": "192.168.1.20",
            "scope": "local",
            "live": True,
            "last_seen": 900,
            "load": {"flows": 1},
            "permanent_profiles": profiles,
            "current_network_profiles": [profiles[1]],
            "capture_network": {
                "name": "Home-Wifi6",
                "network_id": "gateway:home",
            },
            "seen_on_current_network": True,
        }
        page.evaluate(
            """host => {
            state.host=host; byId('hosts-list-view').hidden=true; byId('host-detail-view').hidden=false;
            renderHostCards(host);
        }""",
            host,
        )
        assert (
            "Observed on Home-Wifi6"
            in page.locator("#host-subtitle").inner_text()
        )
        assert (
            "Unidentified network"
            not in page.locator("#host-subtitle").inner_text()
        )
        assert "Home-Wifi6" in page.locator("#host-networks-seen").inner_text()
        assert (
            "Unidentified"
            not in page.locator("#host-networks-seen").inner_text()
        )
        assert (
            "past-device.local"
            not in page.locator("#host-mdns-names").inner_text()
        )
        page.locator("#host-saved-history-label").click()
        assert (
            "current-device.local"
            in page.locator("#host-mdns-names").inner_text()
        )
        assert (
            "storm.local" not in page.locator("#host-mdns-names").inner_text()
        )
        assert (
            "ownership unverified"
            in page.locator("#host-permanent-profiles").inner_text()
        )
        assert (
            "Unidentified network · old run"
            in page.locator("#host-permanent-profiles").inner_text()
        )
        host.update(
            {
                "seen_on_current_network": False,
                "current_network_profiles": [],
                "load": {"flows": 0},
            }
        )
        page.evaluate("host => {state.host=host; renderHostCards(host)}", host)
        assert (
            "No observed activity on Home-Wifi6"
            in page.locator("#host-subtitle").inner_text()
        )
        assert page.locator("#host-network-scope-note").is_visible()
        historical_subtitle = page.evaluate("""() => {
            state.networkOnly=false;
            renderHostScope({scope:'local',live:true,permanent_profiles:[{network_label:'Eduroam'}]});
            const label=byId('host-subtitle').textContent;
            state.networkOnly=true; renderHostScope(state.host);
            return label;
        }""")
        assert "Saved network: Eduroam · full history" in historical_subtitle
        assert "live metadata" not in historical_subtitle
        assert (
            page.locator("#host-networks-seen").inner_text()
            == "No observations on the current network."
        )
        page.wait_for_function(
            "!state.hostNamesLoading && !state.pendingHostNames.size"
        )
        page.evaluate("""async () => {
            state.hostNames.set('192.168.1.1', {name:'iPad-Storm', source:'User name'});
            state.pendingHostNames.add('192.168.1.1');
            state.pendingHostNames.add('192.168.1.112');
            await loadHostNames();
        }""")
        assert (
            page.evaluate("state.hostNames.get('192.168.1.1').name")
            == "Router"
        )
        assert (
            page.evaluate("state.hostNames.get('192.168.1.112').name")
            == "iPad-Storm"
        )
        page.evaluate("""() => {
            state.hostNames.set('192.168.1.1', {name:'iPad-Storm', source:'User name'});
            rememberHostRecord({ip:'192.168.1.1', user_name:'', hostname:'Router'});
        }""")
        assert (
            page.evaluate("state.hostNames.get('192.168.1.1').name")
            == "Router"
        )
        assert errors == []
        print(
            "Chrome network scope: all loaded pages revalidated; current capture, inactive host and full saved history passed"
        )
        browser.close()


@pytest.mark.parametrize("legacy", [False, True])
def test_large_grouped_record_loads_bounded_flows_in_chrome(tmp_path: Path, legacy: bool) -> None:
    """Opening a grouped device record renders one page and keeps protocol tabs usable.

    Parameters:
        tmp_path: Isolated flows database; no running Slips data is touched.
        legacy: Exercise a web server that still returns an unpaged flow list.
    """
    _module_factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    reader = RunDataReader.__new__(RunDataReader)
    reader.sqlite_path = tmp_path / "flows.sqlite"
    reader.redis = Mock()
    reader.redis.hgetall.return_value = {}
    reader.host_profiles_path = tmp_path / "hosts.sqlite"
    store = HostProfileStore(reader.host_profiles_path, "run", lambda _: {
        "gateway_mac": "aa:bb:cc:dd:ee:01", "local_network": "192.168.1.0/24",
    }, ["en0"])
    store.observe_flow(SimpleNamespace(interface="en0", starttime="100", type_="dhcp",
        saddr="192.168.1.20", daddr="192.168.1.1", host_name="laptop", smac="02:00:00:00:00:20"))
    reader._live_host = Mock(side_effect=lambda ip: {"ip": ip, "live": True})
    reader._attach_current_host_scores = Mock()
    reader._host_ips = Mock(return_value=["192.168.1.20"])
    reader._host_load = Mock(return_value={})
    reader._ti_for_ip = Mock(return_value={})
    reader.alerts = Mock(return_value={"items": [], "total": 0})
    reader._profile_evidence_count = Mock(return_value=0)
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.executescript(
            "CREATE TABLE flows(uid TEXT PRIMARY KEY, flow TEXT);"
            "CREATE TABLE altflows(uid TEXT, flow TEXT, flow_type TEXT);"
            "CREATE INDEX alt_uid ON altflows(uid);"
            "CREATE TABLE evidence_flows(evidence_id TEXT, uid TEXT, PRIMARY KEY(evidence_id,uid));"
        )
        for index in range(1051):
            uid = f"flow-{index:04}"
            connection.execute("INSERT INTO evidence_flows VALUES ('e', ?)", (uid,))
            connection.execute("INSERT INTO flows VALUES (?, ?)", (uid, json.dumps({
                "saddr": "192.168.1.20", "daddr": "8.8.8.8", "sport": 12345,
                "dport": 53, "proto": "udp", "starttime": 100, "bytes": 42,
            })))
            for protocol in range(8):
                connection.execute("INSERT INTO altflows VALUES (?, ?, 'dns')", (uid, json.dumps({
                    "query": f"query-{protocol}.example", "rcode_name": "NOERROR",
                    "answers": ["TXT " + "x" * 500], "uid": uid,
                })))
    record = {"id": "e", "profile_ip": "192.168.1.20", "evidence_type": "HIGH_ENTROPY_DNS_ANSWER",
              "description": "A DNS TXT answer with high entropy", "timestamp": 100,
              "threat_level": "low", "confidence": .8, "module": "flow_alerts", "flow_count": 1051}
    requests: list[dict[str, list[str]]] = []
    errors: list[str] = []
    whitelist_requests: list[dict[str, Any]] = []
    assets = Path("modules/web_interface")

    def route_request(route: Any) -> None:
        """Serve shipped assets and read-only flow pages inside the browser.

        Parameters:
            route: Playwright request route intercepted before network access.
        """
        url = urlparse(route.request.url)
        if url.path == "/api/host-annotation":
            payload = route.request.post_data_json
            route.fulfill(json=reader.save_host_annotation(**payload))
        elif url.path == "/api/whitelists" and route.request.method == "POST":
            payload = route.request.post_data_json
            whitelist_requests.append(payload)
            route.fulfill(json=payload)
        elif url.path == "/api/evidence/e/flows":
            query = parse_qs(url.query)
            requests.append(query)
            payload = reader.flows_for_evidence("e", {"limit": ["100"]} if legacy else query)
            if legacy:
                payload.pop("next_cursor", None)
            route.fulfill(json=payload)
        elif url.path == "/api/host-names":
            route.fulfill(json={"names": {}})
        elif url.path == "/api/whitelists":
            route.fulfill(json={"rules": [], "counts": {}, "evidence_types": []})
        elif url.path.startswith("/api/"):
            route.fulfill(status=503, json={"error": "Isolated browser fixture"})
        elif url.path in {"/", "/app.js", "/style.css"}:
            name = "index.html" if url.path == "/" else url.path[1:]
            route.fulfill(path=str(assets / name))
        else:
            route.fulfill(status=404, body="")

    with playwright.sync_playwright() as engine:
        try:
            browser = engine.chromium.launch(channel="chrome", headless=True)
        except playwright.Error as error:
            pytest.skip(f"Chrome is not available: {error}")
        page = browser.new_page(viewport={"width": 1600, "height": 1000})
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.route("**/*", route_request)
        page.goto("http://slips.test/")
        page.wait_for_function("typeof openEvidence === 'function'")
        page.evaluate("""() => {
            localStorage.setItem(VIEW_PREFERENCES_KEY, JSON.stringify({paneWidths: {
                'evidence-workspace': {'--evidence-left-width':'5%', '--evidence-record-width':'5%'}
            }}));
            restoreViewPreferences();
        }""")
        assert page.evaluate("byId('evidence-workspace').style.getPropertyValue('--evidence-left-width')") == ""
        elapsed = page.evaluate("""async record => {
            state.activeTab = 'evidence'; state.deviceView = true;
            document.querySelectorAll('.panel').forEach(panel => panel.classList.toggle('active', panel.id === 'evidence'));
            state.evidenceWorkspace.group = { id: 'mac:02:00:00:00:00:20', device_ips: ['192.168.1.20', 'fe80::20'] };
            state.evidenceWorkspace.records = [record];
            renderEvidenceGroup();
            const start = performance.now(); await openEvidence(record);
            return performance.now() - start;
        }""", record)
        assert elapsed < 3000
        mac_cases = [f"{value:02x}:d7:7b:fa:6a:55" for value in range(256)] + [
            "A2:D7:7B:FA:6A:55", "a2-d7-7b-fa-6a-55", "a2d7.7bfa.6a55", "a2d77bfa6a55",
            "d8:58:d7:0:67:11", "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00", "bad", None, "",
        ]
        assert page.evaluate("values => values.map(classifyMac)", mac_cases) == [classify_mac(value) for value in mac_cases]
        workspace = page.locator("#evidence-workspace")
        group_pane = workspace.locator(".evidence-left")
        records_pane = page.locator("#evidence-right")
        workspace_width = workspace.bounding_box()["width"]
        assert .24 < group_pane.bounding_box()["width"] / workspace_width < .26
        assert .24 < records_pane.bounding_box()["width"] / workspace_width < .26
        assert page.locator("#evidence-detail").bounding_box()["width"] > .47 * workspace_width
        whitelist = page.locator("#evidence-detail .whitelist-editor")
        assert whitelist.get_attribute("open") is None
        assert not whitelist.locator(".whitelist-form").is_visible()
        whitelist.locator("summary").click()
        assert whitelist.locator(".whitelist-form").is_visible()
        whitelist.locator("summary").click()
        assert page.locator(".evidence-detail-columns").evaluate("element => getComputedStyle(element).gridTemplateColumns.split(' ').length") == 1
        assert page.locator(".evidence-detail-banner").evaluate("element => getComputedStyle(element).flexDirection") == "column"
        page.set_viewport_size({"width": 2400, "height": 1000})
        assert page.locator(".evidence-detail-columns").evaluate("element => getComputedStyle(element).gridTemplateColumns.split(' ').length") == 2
        page.set_viewport_size({"width": 1600, "height": 1000})
        assert records_pane.locator(".evidence-record-list").bounding_box()["height"] > 300
        for divider_id in ("#evidence-group-divider", "#evidence-detail-divider"):
            divider = page.locator(divider_id).bounding_box()
            page.mouse.move(divider["x"] + divider["width"] / 2, divider["y"] + 50)
            page.mouse.down()
            page.mouse.move(divider["x"] + divider["width"] / 2 + 50, divider["y"] + 50, steps=5)
            page.mouse.up()
        resized_widths = [group_pane.bounding_box()["width"], records_pane.bounding_box()["width"]]
        assert all(width > .27 * workspace_width for width in resized_widths)
        assert requests == [{"limit": ["20"]}]
        assert page.locator(".evidence-detail-flow-list .flow-group").count() == 20
        assert page.locator(".evidence-detail-flow-list .protocol-card").count() == 20
        assert page.locator(".evidence-detail-flow-list .json-details pre").count() == 0
        assert page.locator(".evidence-flow-status").inner_text() == "20 of 1.1k linked flows loaded"
        first = page.locator(".flow-group").first
        first.get_by_role("tab", name="Related DNS · 1", exact=True).click()
        assert "query-7.example" in first.inner_text()
        assert first.locator(".protocol-card").count() == 1
        first.get_by_role("tab", name="conn · flow", exact=True).click()
        first.locator("[role=tabpanel]:not([hidden]) summary").click()
        page.wait_for_function("document.querySelector('.flow-group .json-details pre') !== null")
        assert '"dport": 53' in first.locator(".json-details pre").inner_text()
        page.get_by_role("button", name="Load more triggering flows", exact=True).click()
        page.wait_for_function("document.querySelectorAll('.evidence-detail-flow-list .flow-group').length === 40")
        if legacy:
            assert len(requests) == 1
        else:
            assert requests[1]["cursor"] == ["flow-0019"]
        page.evaluate("closeEvidenceDetail()")
        assert page.locator("#evidence-detail-content .flow-group").count() == 0
        page.evaluate("record => openEvidence(record)", record)
        assert page.locator(".evidence-detail-flow-list .flow-group").count() == 20
        assert [group_pane.bounding_box()["width"], records_pane.bounding_box()["width"]] == resized_widths
        page.evaluate("saveViewPreferences()")
        page.reload()
        page.wait_for_function("typeof openEvidence === 'function'")
        page.evaluate("""record => {
            state.activeTab='evidence';
            document.querySelectorAll('.panel').forEach(panel => panel.classList.toggle('active', panel.id==='evidence'));
            state.evidenceWorkspace.records=[record];
            return openEvidence(record);
        }""", record)
        assert [group_pane.bounding_box()["width"], records_pane.bounding_box()["width"]] == resized_widths
        page.evaluate("""() => {
            const container = byId('evidence-detail-content');
            container.replaceChildren(flowCard({uid:'arp-test', network_flow:null, protocol_flows:[{
                flow_type:'arp', flow:{uid:'arp-test', saddr:'192.168.1.20', daddr:'192.168.1.212',
                    operation:'request', src_hw:'02:00:00:00:00:20', dst_hw:'00:00:00:00:00:00',
                    smac:'02:00:00:00:00:20', dmac:'ff:ff:ff:ff:ff:ff', interface:'en0'}
            }]}));
        }""")
        arp = page.locator(".protocol-arp")
        source = arp.locator(".protocol-field").first
        destination = arp.locator(".protocol-field").nth(1)
        assert source.locator(":scope > small").inner_text() == "SOURCE IP"
        assert destination.locator(":scope > small").inner_text() == "DESTINATION IP"
        assert "important" in destination.get_attribute("class")
        assert "192.168.1.212" in destination.inner_text()
        assert destination.locator("button").count() == 1
        assert "192.168.1.20" in source.inner_text()
        assert "DADDR" not in page.locator(".evidence-flow-fields").inner_text()
        assert arp.locator(".mac-locally_administered").count() == 2
        assert arp.locator(".mac-broadcast").inner_text() == "B"
        assert arp.locator(".mac-unspecified").inner_text() == "0"
        assert "Randomization cannot be determined" in arp.locator(".mac-locally_administered").first.get_attribute("title")
        assert errors == []
        page.evaluate("""host => {
            closeEvidenceDetail(); state.activeTab = 'hosts'; state.host = host;
            document.querySelectorAll('.panel').forEach(panel => panel.classList.toggle('active', panel.id === 'hosts'));
            byId('hosts-list-view').hidden = true; byId('host-detail-view').hidden = false;
            renderHostCards(host);
        }""", reader.host("192.168.1.20"))
        page.get_by_role("button", name="Mark or name this host", exact=True).click()
        form = page.locator("#host-annotation-entry .host-annotation-form")
        form.get_by_label("Review mark", exact=True).select_option("to_analyze")
        form.get_by_label("Labels (comma separated)", exact=True).fill("dns, lab")
        form.get_by_label("Custom name", exact=True).fill("My laptop")
        assert "Name and note follow MAC 02:00:00:00:00:20" in form.locator(".host-name-scope").text_content()
        form.get_by_label("Note", exact=True).fill("Inspect tomorrow")
        form.get_by_role("button", name="Save host review", exact=True).click()
        page.wait_for_function("state.host.user_status === 'to_analyze'")
        reopened = reader.host("192.168.1.20")
        assert reopened["user_labels"] == ["dns", "lab"]
        assert reopened["user_note"] == "Inspect tomorrow"
        assert reopened["user_name"] == "My laptop"
        restarted = HostProfileStore(reader.host_profiles_path, "new-run", lambda _: {
            "gateway_mac": "aa:bb:cc:dd:ee:01", "local_network": "192.168.1.0/24",
        }, ["en0"])
        restarted.observe_flow(SimpleNamespace(type_="conn", interface="en0", starttime=200,
            saddr="fe80::20", daddr="ff02::fb", smac="02:00:00:00:00:20"))
        assert HostProfileStore.read(reader.host_profiles_path, "fe80::20")[0]["user_name"] == "My laptop"
        page.evaluate("host => {state.host=host; renderHostCards(host)}", reopened)
        assert "To analyze" in page.locator("#host-identity").inner_text()
        assert "dns, lab" in page.locator("#host-identity").inner_text()
        assert "02:00:00:00:00:20" in page.locator("#host-identity").inner_text()
        identity_marker = page.locator("#host-identity > .detail-row > .mac-identity .mac-locally_administered")
        assert identity_marker.inner_text() == "L"
        assert "Randomization cannot be determined" in identity_marker.get_attribute("title")
        assert "MAC assignment" not in page.locator("#host-identity").inner_text()
        for device in (False, True):
            page.evaluate("""device => {
                state.deviceView=device;
                state.pages.hosts.items=[{ip:'192.168.1.20',mac:'A2:D7:7B:FA:6A:55',
                    device_ips:['192.168.1.20','fe80::20']}];
                renderHostsPage();
            }""", device)
            assert page.locator("#hosts-table .mac-locally_administered").inner_text() == "L"
        page.locator("#host-whitelist-action").click()
        assert page.locator("#drawer .whitelist-form input[list]").input_value() == "192.168.1.20"
        page.locator("#drawer .whitelist-form").get_by_role("button", name="Add rule", exact=True).click()
        page.wait_for_function("document.querySelector('#drawer .whitelist-feedback').textContent.includes('configured whitelist file')")
        assert whitelist_requests == [{"action": "add", "rule_type": "ip", "value": "192.168.1.20",
                                       "direction": "both", "ignore": "alerts", "evidence_type": ""}]
        print(f"Chrome grouped device record: {elapsed:.1f} ms; 20/1051 flows initially; protocol tabs, JSON, more, close/reopen passed")
        print("Chrome host editor: persisted review mark, labels, note, MAC and contextual whitelist passed")
        browser.close()


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_host_filters_follow_next_host_without_old_run_filters(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, theme: str,
) -> None:
    """Clear stale filters once, then carry chosen filters across hosts.

    Parameters:
        tmp_path: Isolated evidence and history databases.
        monkeypatch: Fix the capture clock for stable range queries.
        theme: Browser color theme.
    """
    factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    now = 2_000_000_000.0
    monkeypatch.setattr("modules.web_interface.server.time.time", lambda: now)
    reader = _network_scope_reader(tmp_path)
    original_all = reader.redis.hgetall.side_effect
    original_get = reader.redis.hget.side_effect
    reader.redis.hgetall.side_effect = lambda key: (
        {"input_type": "pcap", "input": "dataset/test14-arp-scan.pcap"}
        if key == "analysis" else original_all(key)
    )
    reader.redis.hget.side_effect = lambda key, field: (
        "pcap" if (key, field) == ("analysis", "input_type") else original_get(key, field)
    )
    first, second = "1.2.3.4", "5.6.7.8"
    with connect_history(reader.history_path) as connection:
        connection.executemany(
            "INSERT INTO host_snapshots VALUES (?, ?, ?)",
            [(ip, now, json.dumps({"ip": ip, "scope": "public"})) for ip in (first, second)],
        )
    with sqlite3.connect(reader.sqlite_path) as connection:
        connection.executemany(
            "INSERT INTO evidence(evidence_id,evidence_time,profile_ip,timewindow,threat_level,"
            "evidence_type,source_module,description,confidence,data,accumulated_ratl) "
            "VALUES (?, ?, ?, 'timewindow1', 'low', 'ARP_SCAN', 'arp', 'ARP scan', 1, '{}', 0.14)",
            [(f"pcap-arp-{i}", now - 100 - i, first) for i in range(93)] + [("second-host", now - 10, second)],
        )
    assert reader.evidence({"profile": [first], "range": ["all"]})["total"] == 93
    assert reader.evidence({"profile": [first], "range": ["all"], "threat": ["medium"]})["total"] == 0
    assets = Path("modules/web_interface")
    errors: list[str] = []
    requests: list[dict[str, list[str]]] = []

    def route_request(route: Any) -> None:
        """Run the real evidence and host APIs against isolated PCAP records.

        Parameters:
            route: Browser request intercepted before network access.
        """
        url = urlparse(route.request.url)
        query = parse_qs(url.query)
        if url.path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if url.path == "/" else url.path[1:])))
        elif url.path == "/api/evidence":
            requests.append(query)
            route.fulfill(json=reader.evidence(query))
        elif url.path == "/api/hosts":
            route.fulfill(json=reader.hosts(query))
        elif url.path.startswith("/api/hosts/"):
            ip, *resource = unquote(url.path).removeprefix("/api/hosts/").split("/")
            method = {"traffic-summary": reader.traffic_summary, "score-history": reader.score_history}.get(
                resource[0] if resource else "", reader.host)
            route.fulfill(json=method(ip, query))
        elif url.path == "/api/alerts":
            route.fulfill(json=reader.alerts(query))
        elif url.path == "/api/host-names":
            route.fulfill(json={"names": {}})
        elif url.path == "/api/whitelists":
            route.fulfill(json={"rules": [], "counts": {}, "evidence_types": []})
        else:
            route.fulfill(status=503, json={"error": "Isolated fixture"})

    with playwright.sync_playwright() as engine:
        try:
            browser = engine.chromium.launch(channel="chrome", headless=True)
        except playwright.Error as error:
            pytest.skip(f"Chrome is unavailable: {error}")
        page = browser.new_page(viewport={"width": 1600, "height": 1100})
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.add_init_script("""localStorage.setItem('slips-view-preferences-v1', JSON.stringify({
            hostActivityThreats:{alerts:'high',evidence:'medium',flows:'medium'},
            controls:{'host-evidence-search':'unrelated old host','host-alert-search':'old','host-flow-search':'old'}
        }));""")
        page.route("**/*", route_request)
        page.goto("http://slips.test/")
        page.wait_for_function("typeof openHost === 'function'")
        page.evaluate("""async ({ip,theme}) => {
            clearTimeout(state.timer); clearTimeout(state.statusTimer); clearInterval(state.titleTimer);
            setTheme(theme); state.activeTab='hosts'; state.deviceView=false;
            state.networkOnly=false; state.hideExcluded=true;
            state.hostActivity='evidence'; state.hostActivityPreferred=true;
            byId('host-range').value='all';
            document.querySelectorAll('.panel').forEach(p => p.classList.toggle('active',p.id==='hosts'));
            await openHost(ip);
        }""", {"ip": first, "theme": theme})
        assert page.evaluate("state.host.evidence_count") == 93
        assert page.evaluate("state.pages['host-evidence'].total") == 93
        assert page.locator("#host-evidence-table tbody tr").count() == 93
        assert page.locator("#host-evidence-tab-count").count() == 0
        assert page.locator("#host-evidence-threat").input_value() == ""
        assert page.locator("#host-evidence-search").input_value() == ""
        assert all(not query.get("threat") and not query.get("search") for query in requests if query.get("profile") == [first])
        page.locator("#host-evidence-threat").evaluate("node => { node.value='medium'; node.dispatchEvent(new Event('change')); }")
        page.wait_for_function("state.pages['host-evidence'].total === 0")
        assert page.locator("#host-evidence-tab-count").count() == 0
        assert "0 matching evidence · 93 in this range" in page.locator("#host-activity-filter-notice").inner_text()
        page.evaluate("async () => { await refreshHostWorkspace(); await showHostActivity('flows'); await showHostActivity('evidence'); }")
        assert page.locator("#host-evidence-threat").input_value() == "medium"
        assert page.locator("#host-evidence-tab-count").count() == 0
        page.evaluate("async ip => await openHost(ip)", first)
        assert page.locator("#host-evidence-threat").input_value() == "medium"
        assert page.evaluate("state.pages['host-evidence'].total") == 0
        page.locator("#host-evidence-filter-button").click()
        page.locator("#host-evidence-threat").select_option("low")
        page.wait_for_function("state.pages['host-evidence'].total === 93")
        page.keyboard.press("Escape")
        page.locator("#host-evidence-search").fill("ARP scan")
        page.wait_for_function("!state.requests.has('hostEvidence')")
        page.locator("#host-filter-button").click()
        page.locator("#host-filter-popup #host-range").select_option("7d")
        page.wait_for_function("!state.requests.has('hostEvidence')")
        page.keyboard.press("Escape")
        page.evaluate("async ip => { closeHost(); await openHost(ip, {ip}); }", second)
        assert page.locator("#host-range").input_value() == "7d"
        assert page.locator("#host-evidence-threat").input_value() == "low"
        assert page.locator("#host-evidence-search").input_value() == "ARP scan"
        assert page.evaluate("state.pages['host-evidence'].total") == 1
        assert any(query.get("range") == ["7d"] and query.get("profile") == [second]
                   and query.get("threat") == ["low"] and query.get("search") == ["ARP scan"]
                   for query in requests)
        page.evaluate("async ip => await openHost(ip)", first)
        assert page.evaluate("state.pages['host-evidence'].total") == 93
        page.evaluate("""async () => {
            state.hostActivityThreats.evidence='medium'; byId('host-evidence-search').value='old run';
            state.runIdentity='old-output:111'; applyRunIdentity({output_dir:'new-pcap',server_pid:222});
        }""")
        assert page.evaluate("state.hostActivityThreats.evidence") == ""
        assert page.locator("#host-evidence-search").input_value() == ""
        page.evaluate("saveViewPreferences()")
        saved = page.evaluate("JSON.parse(localStorage.getItem(VIEW_PREFERENCES_KEY))")
        assert "hostActivityThreats" not in saved
        assert "host-evidence-search" not in saved["controls"]
        assert not errors
        assert factory is not None
        browser.close()


@pytest.mark.parametrize('theme', ['light', 'dark'])
def test_score_missing_zero_and_historical_crossing_are_distinct(theme: str) -> None:
    """Show missing values honestly and retain peak versus current scores.

    Parameters:
        theme: Browser color theme.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip('playwright.sync_api')
    assets = Path('modules/web_interface')
    errors = []

    def route_request(route: Any) -> None:
        """Serve static assets without an active detector.

        Parameters:
            route: Intercepted browser request.
        """
        path = urlparse(route.request.url).path
        if path in {'/', '/app.js', '/style.css'}:
            route.fulfill(path=str(assets / ('index.html' if path == '/' else path[1:])))
        else:
            route.fulfill(status=503, json={'error':'Isolated fixture'})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel='chrome', headless=True)
        page = browser.new_page()
        page.on('pageerror', lambda error: errors.append(str(error)))
        page.route('**/*', route_request)
        page.goto('http://slips.test/')
        page.wait_for_function('() => state.requests.size === 0')
        page.evaluate("""theme => {
            document.documentElement.dataset.theme = theme;
            clearTimeout(state.timer); clearTimeout(state.statusTimer); clearInterval(state.titleTimer);
        }""", theme)
        values = page.evaluate("""() => [null,undefined,'',NaN,0,.32,1.28].map(value => {
            const element=slipsScore({alert_score:value,alert_threshold:1.2});
            return {label:element.textContent, title:element.title};
        })""")
        assert [v['label'] for v in values[:4]] == ['Unavailable'] * 4
        assert [v['label'] for v in values[4:]] == ['0 / 1.2', '0.32 / 1.2', '1.28 / 1.2']
        assert all('Missing does not mean zero' in v['title'] for v in values[:4])
        page.evaluate("""() => renderHostScoreHistory({timeline:[
            {ts:100,score:1.28,peak_score:1.28,threshold:1.2},
            {ts:101,score:.32,peak_score:.32,threshold:1.2,current:true,
                reset_reason:'score decreased (possible reset)'}],
            evidence_total:82,scored_evidence:82,mode:'ATL',peak_score:1.28,threshold:1.2,reset_count:1})""")
        assert 'peak 1.280 / 1.200' in page.locator('#host-score-history-status').inner_text()
        legend = page.locator('.score-chart-legend')
        assert 'new time window or score drop' in legend.text_content()
        assert legend.locator('.chart-key.reset').evaluate(
            'node => getComputedStyle(node).borderLeftStyle') == 'dotted'
        assert page.locator('#host-score-chart .chart-reset-line').count() == 1
        assert 'possible reset' in page.locator('#host-score-chart .chart-reset-line title').text_content()
        page.evaluate("""() => renderHostScoreHistory({timeline:[
            {ts:1794700000,score:1.28,peak_score:1.28,threshold:1.2},
            {ts:1794700060,score:.32,peak_score:.32,threshold:1.2},
            {ts:1794772060,score:.56,peak_score:.56,threshold:1.2}],
            bucket_seconds:60,evidence_total:82,scored_evidence:82,
            mode:'ATL',peak_score:1.28,threshold:1.2,reset_count:1})""")
        score_lines = page.locator('#host-score-chart .chart-line')
        assert score_lines.nth(0).get_attribute('d').count('M') == 2
        assert score_lines.nth(1).get_attribute('d').count('M') == 2
        assert score_lines.nth(2).get_attribute('d').count('M') == 1
        assert 'longest 20:00:00' in page.locator('#host-score-history-status').inner_text()
        page.evaluate("""() => renderHostScoreHistory({timeline:[
            {ts:101,score:.32,peak_score:.32,threshold:1.2,current:true}],
            evidence_total:82,scored_evidence:0,mode:'ATL',peak_score:0,threshold:1.2,reset_count:0})""")
        assert page.locator('#host-score-chart .chart-point').count() == 3
        assert page.locator('#host-score-chart .chart-line').first.get_attribute('d').count('L') == 0
        assert errors == []
        browser.close()


@pytest.mark.parametrize("source,encoded", [
    ("192.0.2.10", "192.0.2.10->*:902"),
    ("2001:db8::10", "[2001:db8::10]->*:902"),
])
def test_source_destination_port_whitelist_editor_in_chrome(source: str, encoded: str) -> None:
    """Save all three conditions and prevent a broader rule on old backends.

    Parameters:
        source: Source address entered by the user.
        encoded: Narrow file-compatible rule submitted to the backend.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    errors: list[str] = []

    def route_request(route: Any) -> None:
        """Serve assets in isolation.

        Parameters:
            route: Browser request.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        else:
            route.fulfill(status=503, json={"error": "Isolated fixture"})

    with playwright.sync_playwright() as engine:
        try:
            browser = engine.chromium.launch(channel="chrome", headless=True)
        except playwright.Error as error:
            pytest.skip(f"Chrome is unavailable: {error}")
        page = browser.new_page()
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.route("**/*", route_request)
        page.goto("http://slips.test/")
        page.wait_for_function("() => state.requests.size === 0")
        page.evaluate("""source => {
            clearTimeout(state.timer); clearTimeout(state.statusTimer); clearInterval(state.titleTimer);
            state.whitelists = {evidence_types:['UNKNOWN_PORT']}; state.deviceView = false;
            const editor = whitelistEditor('port-test', null, {ip:source});
            editor.id = 'port-test'; document.body.append(editor);
        }""", source)
        editor = page.locator("#port-test")
        assert editor.get_attribute("open") is None
        editor.locator("summary").click()
        port = editor.locator(".whitelist-dst-port")
        assert port.is_disabled()
        assert "restart" in editor.locator(".whitelist-dst-port-hint").inner_text().lower()
        blocked = page.evaluate("""async value => {
            try { await saveWhitelistRule({value, dst_port:'902'}); return false; }
            catch (error) { return error.message.includes('Restart'); }
        }""", encoded)
        assert blocked
        page.evaluate("""() => {
            state.whitelists.supports_dst_port_rules = true;
            document.querySelector('#port-test').dispatchEvent(new Event('whitelist-capabilities'));
            saveWhitelistRule = async change => {window.savedWhitelist = change; return change;};
        }""")
        assert not port.is_disabled()
        port.fill("902")
        selects = editor.locator("select")
        assert selects.nth(1).input_value() == "src"
        assert selects.nth(1).is_disabled()
        assert selects.nth(3).locator('option[value="UNKNOWN_PORT"]').inner_text() == "Unknown Port"
        selects.nth(3).select_option("UNKNOWN_PORT")
        editor.get_by_role("button", name="Add rule", exact=True).click()
        page.wait_for_function("() => window.savedWhitelist")
        assert page.evaluate("window.savedWhitelist") == {
            "action": "add", "rule_type": "ip", "value": encoded, "direction": "src",
            "ignore": "alerts", "evidence_type": "UNKNOWN_PORT", "dst_port": "902",
        }
        page.evaluate("""value => {
            state.whitelists = {rules:[{type:'IP address', value, direction:'src', ignore:'alerts',
                evidence_type:'UNKNOWN_PORT', dst_port:'902', effect:'Destination port 902', source:'Added from web'}], total:1};
            renderWhitelists();
        }""", encoded)
        assert "902" in page.locator("#whitelists-table tbody tr").inner_text()
        selects.nth(3).select_option("")
        selects.nth(2).select_option("flows")
        assert port.is_disabled()
        assert port.input_value() == ""
        assert not selects.nth(1).is_disabled()
        assert errors == []
        browser.close()


@pytest.mark.parametrize("theme,width", [("light", 1600), ("dark", 1600), ("light", 768), ("dark", 768)])
def test_configuration_explains_alert_equations_in_chrome(tmp_path: Path, theme: str, width: int) -> None:
    """Show both scoring modes with captured values and no invented defaults.

    Parameters:
        tmp_path: Isolated captured run configuration.
        theme: Interface color theme.
        width: Desktop or narrow viewport width.
    """
    _factory = ModuleFactory()
    metadata = tmp_path / "metadata"
    metadata.mkdir()
    (metadata / "run.yaml").write_text(
        "parameters:\n  time_window_width: 120\n  analysis_direction: all\n"
        "detection:\n  evidence_detection_threshold: 0.6\n"
        "  risk_accumulated_threat_level: 1.2\n  low_risk_weight: 0.4\n"
        "  medium_risk_weight: 0.8\n  high_risk_weight: 1.6\n  popup_alerts: false\n"
    )
    reader = RunDataReader.__new__(RunDataReader)
    reader.output_dir = tmp_path
    payload = reader.configuration()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    errors: list[str] = []

    def route_request(route: Any) -> None:
        """Serve real assets without accessing a live capture.

        Parameters:
            route: Intercepted browser request.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        else:
            route.fulfill(status=503, json={"error": "Isolated fixture"})

    with playwright.sync_playwright() as engine:
        try:
            browser = engine.chromium.launch(channel="chrome", headless=True)
        except playwright.Error as error:
            pytest.skip(f"Chrome is unavailable: {error}")
        page = browser.new_page(viewport={"width": width, "height": 1100})
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.route("**/*", route_request)
        page.goto("http://slips.test/")
        page.wait_for_function("() => state.requests.size === 0")
        page.evaluate("""({payload, theme}) => {
            clearTimeout(state.timer); clearTimeout(state.statusTimer); clearInterval(state.titleTimer);
            setTheme(theme); clearError(); state.activeTab = 'configuration';
            document.body.classList.remove('overview-active');
            document.querySelectorAll('.panel').forEach(p => p.classList.toggle('active', p.id === 'configuration'));
            state.configuration = payload; state.configurationSection = 'detection';
            state.configurationFilter = 'all'; state.configurationSort = {key:null, order:'asc'};
            byId('configuration-search').value = ''; renderConfiguration();
        }""", {"payload": payload, "theme": theme})
        note = page.get_by_role("region", name="How evidence becomes an alert")
        assert note.is_visible()
        content = note.inner_text()
        assert "Evidence contribution = threat value × confidence" in content
        assert "Live score (RATL) = ATL × active risk weight" in content
        assert "RATL ≥ risk_accumulated_threat_level" in content
        assert "ATL ≥ evidence_detection_threshold × interval_seconds / 60" in content
        assert "1.2 / 0.4 = 3" in content
        assert "0.6 × 120 / 60 = 1.2" in content
        assert "separate from evidence threat levels" in content
        assert "resets to zero" in content
        assert "popup_alerts" in content
        table = page.locator(".config-table")
        assert "not just medium-threat evidence" in table.inner_text()
        bounds = note.bounding_box()
        assert bounds and bounds["x"] >= 0 and bounds["x"] + bounds["width"] <= width
        if theme == "light" and width == 1600:
            page.screenshot(path="output/configuration-score-equations/configuration.png", full_page=True)
        page.evaluate("""() => {
            const detection = state.configuration.sections.find(s => s.key === 'detection');
            detection.settings.find(s => s.key === 'risk_accumulated_threat_level').value = 2.4;
            byId('configuration-search').value = 'risk_accumulated_threat_level'; renderConfiguration();
        }""")
        assert "2.4 / 0.4 = 6" in note.inner_text()
        assert table.locator("tbody tr").count() == 1
        page.evaluate("""() => {
            byId('configuration-search').value = '';
            state.configuration.sections.forEach(s => {
                s.settings = s.settings.filter(item => !['low_risk_weight', 'time_window_width'].includes(item.key));
            });
            renderConfiguration();
        }""")
        assert "low_risk_weight = not captured" in note.inner_text()
        assert "interval_seconds = not captured" in note.inner_text()
        assert note.locator(".config-score-example").count() == 0
        page.locator(".config-nav-item", has_text="Parameters").click()
        assert note.count() == 0
        assert errors == []
        browser.close()


@pytest.mark.parametrize("familiar,theme", [(False, "light"), (False, "dark"), (True, "light"), (True, "dark")])
def test_arp_investigation_explains_actual_decision(familiar: bool, theme: str) -> None:
    """Show saved ARP counts and actual rule instead of the old five-target claim.

    Parameters:
        familiar: Broad familiar discovery rather than an unfamiliar scan.
        theme: Interface theme.
    """
    arp = ModuleFactory().create_arp_obj()
    from tests.unit.modules.arp.test_scan_detector import train, burst
    if familiar:
        train(arp.scan_detector, list(range(1, 41)))
    finding = burst(arp.scan_detector, list(range(1, 41)))[0]
    arp.set_evidence_arp_scan(finding)
    evidence = arp.db.set_evidence.call_args.args[0]
    record = {**utils.to_dict(evidence), "profile_ip": evidence.profile.ip, "timestamp": 1000,
              "threat_level": str(evidence.threat_level), "module": Modules.ARP.value,
              "alert_ids": [], "twid": "timewindow1", "flow_count": 40}
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    errors: list[str] = []

    def route_request(route: Any) -> None:
        """Serve local assets and no live capture data.

        Parameters:
            route: Intercepted browser request.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        elif path.endswith("/flows"):
            route.fulfill(json={"items": [], "linked_uid_count": 40})
        elif path == "/api/host-names":
            route.fulfill(json={"names": {}})
        else:
            route.fulfill(status=503, json={"error": "Isolated fixture"})

    with playwright.sync_playwright() as engine:
        try:
            browser = engine.chromium.launch(channel="chrome", headless=True)
        except playwright.Error as error:
            pytest.skip(f"Chrome is unavailable: {error}")
        page = browser.new_page(viewport={"width": 1600, "height": 1100})
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.route("**/*", route_request)
        page.goto("http://slips.test/")
        page.wait_for_function("() => state.requests.size === 0")
        page.evaluate("""({theme}) => {
            clearTimeout(state.timer); clearTimeout(state.statusTimer); clearInterval(state.titleTimer);
            setTheme(theme); state.activeTab='evidence'; state.deviceView=false;
            state.whitelists={evidence_types:[]};
        }""", {"theme": theme})
        page.evaluate("async record => { await openEvidence(record); }", record)
        detail = page.locator("#evidence-detail-content")
        content = detail.inner_text()
        assert "ARP discovery assessment: 40 distinct targets in 30 seconds" in content
        assert f"{40 if familiar else 0} familiar and {0 if familiar else 40} unfamiliar" in content
        assert "requires at least 10 unfamiliar targets and 80% unfamiliar targets" in content
        assert "at least 5 requests" not in content
        assert "Observed replies:" in content
        assert "observed two-way application traffic:" in content
        assert detail.locator(".type-chip").first.inner_text() == ("ARP Discovery" if familiar else "ARP Scan")
        assert ("info" if familiar else "low") in detail.locator(".evidence-detail-stats").inner_text()
        assert detail.locator(".whitelist-dst-port").evaluate("el => el.closest('label').hidden")
        assert errors == []
        legacy = {**record, "detection_details": {}, "flow_count": 7, "evidence_type": "ARP_SCAN"}
        page.evaluate("async record => { await openEvidence(record); }", legacy)
        assert "Legacy ARP scan evidence: no unfamiliar-target assessment was recorded" in detail.inner_text()
        assert "linked flow count is not an unfamiliar-host count" in detail.inner_text()
        assert "at least 5 requests" not in detail.inner_text()
        browser.close()


@pytest.mark.parametrize("theme,width", [("light", 1600), ("dark", 1600), ("light", 900)])
def test_p2p_report_graph_direction_selection_filters_and_refresh(theme: str, width: int) -> None:
    """Trace sender, reported host and recipient without inventing remote traffic.

    Parameters:
        theme: Browser color theme.
        width: Wide or laptop layout.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    errors: list[str] = []
    graph_requests: list[str] = []
    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page(viewport={"width": width, "height": 1050})
            page.on("pageerror", lambda error: errors.append(str(error)))
            now = page.evaluate("Date.now()/1000")
            detection = {"evidence_type": "UNKNOWN_PORT", "module": "conn_analyzer",
                         "description": "Source connected to an unknown destination port", "src_ip": "192.0.2.99",
                         "dst_ip": "192.0.2.3", "dst_port": 8123, "proto": "tcp"}

            def report(peer: str, direction: str, target: str, seconds: int = 0, kind: str = "UNKNOWN_PORT") -> dict[str, Any]:
                """Create one recorded message with explicit delivery direction.

                Parameters:
                    peer: Remote authenticated ID or broadcast marker.
                    direction: Sent or received relative to this Slips.
                    target: Reported host address.
                    seconds: Age of the message in seconds.
                    kind: Original evidence identifier.

                Returns:
                    Retained P2P message snapshot.
                """
                return {"peer": peer, "direction": direction, "target": target, "timestamp": now-seconds,
                        "message_type": "report", "message": {"key": target, "evaluation": {
                            "score": .8, "confidence": 1, "provenance": [{**detection, "evidence_type": kind}]}}}

            payload = {"local_peer_id": "peer-local", "enabled": True,
                       "peers": [{"peer_id": "peer-A", "ip": "192.0.2.2"}, {"peer_id": "peer-B", "ip": "192.0.2.3"}],
                       "activity": [report("peer-A", "received", "192.0.2.99"),
                                    report("peer-A", "received", "192.0.2.99", 10),
                                    report("peer-B", "received", "192.0.2.99", 20),
                                    report("peer-B", "sent", "192.0.2.99", 30),
                                    report("*", "sent", "2001:db8::99", 40, "ARP_SCAN"),
                                    report("peer-A", "received", "192.0.2.98", 172800)],
                       "reports": [{"peer_id": "peer-A", "target": "192.0.2.97", "timestamp": now-50, "score": .8, "confidence": 1}]}

            def respond(route: Any) -> None:
                """Serve real assets, bounded graph telemetry and optional names.

                Parameters:
                    route: Intercepted request.
                """
                path = urlparse(route.request.url).path
                if path in {"/", "/app.js", "/style.css"}:
                    route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])),
                        headers={"Content-Security-Policy": "default-src 'self'; style-src 'self'; script-src 'self'"} if path == "/" else {})
                elif path == "/api/p2p-graph":
                    graph_requests.append(path)
                    route.fulfill(json=payload)
                elif path == "/api/hosts/192.0.2.99":
                    route.fulfill(json={"ip": "192.0.2.99", "all_ips": ["192.0.2.99"], "scope": "local",
                                        "evidence_count": 1, "alert_count": 0, "alert_score": 0,
                                        "alert_threshold": 5, "load": {"flows": 0}})
                elif path == "/api/evidence":
                    route.fulfill(json={"items": [{"id": "local-evidence", "profile_ip": "192.0.2.99",
                        "evidence_type": "UNKNOWN_PORT", "module": "conn_analyzer", "description": "Local test finding",
                        "timestamp": now, "confidence": 1, "threat_level": "low", "alert_ids": []}], "total": 1, "page_size": 1})
                elif path in {"/api/hosts", "/api/alerts"}:
                    route.fulfill(json={"items": [], "total": 0, "page_size": 0})
                elif path == "/api/host-names":
                    route.fulfill(json={"names": {}})
                else:
                    route.fulfill(status=503, json={"error": "Isolated graph fixture"})

            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.wait_for_function("() => typeof loadP2PGraph === 'function'")
            page.evaluate("""theme => {
                clearTimeout(state.timer); clearTimeout(state.statusTimer); clearInterval(state.titleTimer);
                state.networkOnly=false; state.computerName='Cherry'; setTheme(theme);
                state.headerNetwork={host_ip:'192.0.2.99'}; state.ownAddresses.add('192.0.2.99');
                state.hostNames.set('192.0.2.2',{name:'rpi-one',checkedAt:Date.now()});
            }""", theme)
            page.get_by_role("button", name="P2P Graph", exact=True).click()
            page.wait_for_function("() => state.p2pGraph.groups.length===5")
            page.evaluate("clearTimeout(state.timer)")
            assert page.locator("#p2p-graph").is_visible()
            assert page.locator("#p2p-report-graph .p2p-graph-route").count() == 5
            assert page.locator("#p2p-report-graph .p2p-graph-route path").evaluate_all("paths=>paths.every(path=>getComputedStyle(path).stroke!=='none')")
            assert page.locator("#p2p-report-graph .p2p-graph-report rect").evaluate_all("rectangles=>rectangles.every(rect=>getComputedStyle(rect).stroke!=='none')")
            assert "rpi-one" in page.locator("#p2p-report-graph").text_content()
            original_boxes = page.locator("#p2p-report-graph [role='button']").count()
            clear_selection = page.get_by_role("button", name="Clear selection", exact=True)
            assert clear_selection.is_disabled()
            page.locator("#p2p-report-graph .p2p-graph-peer[data-peer='peer-A']").first.click()
            assert page.locator("#p2p-report-graph .p2p-graph-route").count() == 5
            assert page.locator("#p2p-report-graph .p2p-graph-route.related").count() == 2
            assert page.locator("#p2p-graph-peer").input_value() == ""
            assert "All routes remain visible" in page.locator("#p2p-graph-selection").inner_text()
            assert clear_selection.is_enabled()
            page.evaluate("loadP2PGraph()")
            assert page.locator("#p2p-report-graph .p2p-graph-route.related").count() == 2
            assert page.locator("#p2p-report-graph [role='button']").count() == original_boxes
            clear_selection.click()
            assert clear_selection.is_disabled()
            assert page.locator("#p2p-report-graph .p2p-graph-route.related").count() == 0
            assert page.locator("#p2p-report-graph [role='button']").count() == original_boxes
            peer_box = page.locator("#p2p-report-graph .p2p-graph-peer[data-peer='peer-A']").first
            peer_box.click()
            peer_box.click()
            assert clear_selection.is_disabled()
            assert page.locator("#p2p-report-graph [role='button']").count() == original_boxes
            colors = page.locator("#p2p-report-graph .p2p-graph-peer").evaluate_all("nodes => nodes.map(node => [node.dataset.peer, node.style.getPropertyValue('--peer-color')])")
            by_peer = {peer: color for peer, color in colors}
            assert all(by_peer[peer] == color for peer, color in colors)
            assert len(set(by_peer.values())) == len(by_peer)
            assert page.evaluate("""() => {
                const route=state.p2pGraph.groups.find(g=>g.target==='192.0.2.99');
                return [...byId('p2p-report-graph').querySelectorAll('[data-route]')]
                    .find(node=>node.dataset.route===route.key).style.getPropertyValue('--target-color');
            }""") == by_peer["@local"]
            assert page.evaluate("state.p2pGraph.groups.every(g=>g.sender.id==='@local'||g.receiver.id==='@local')")
            assert page.locator("#p2p-graph-detail").get_by_text("Select a report card", exact=False).count() == 1
            selected_key = page.evaluate("state.p2pGraph.groups.find(g=>g.sender.id==='peer-A'&&g.target==='192.0.2.99').key")
            page.locator("#p2p-report-graph [data-route]").evaluate_all("(nodes,key)=>nodes.find(n=>n.dataset.route===key).focus()", selected_key)
            page.keyboard.press("Enter")
            detail = page.locator("#p2p-graph-detail")
            assert page.locator("#p2p-report-graph [role='button']").count() == original_boxes
            assert "Selected report about 192.0.2.99" in page.locator("#p2p-graph-selection").inner_text()
            clear_selection.click()
            assert page.locator("#p2p-report-graph .p2p-graph-route.selected").count() == 0
            assert page.locator("#p2p-report-graph [role='button']").count() == original_boxes
            assert page.locator("#p2p-graph-peer").input_value() == ""
            page.locator("#p2p-report-graph [data-route]").evaluate_all("(nodes,key)=>nodes.find(n=>n.dataset.route===key).focus()", selected_key)
            page.keyboard.press("Enter")
            assert detail.locator("h3").first.inner_text() == "Reports about 192.0.2.99"
            assert detail.locator(".p2p-graph-delivery").inner_text() == "192.0.2.2 → This Slips · Cherry"
            assert detail.locator(".p2p-graph-report-list tbody tr").count() == 2
            assert "Unknown Port" in detail.inner_text()
            assert "192.0.2.99" in detail.locator(".peer-connection").inner_text()
            detail.locator(".p2p-graph-report-select").nth(1).click()
            detail.locator("details.json-details").evaluate("node=>node.open=true")
            page.wait_for_function("() => document.querySelector('#p2p-graph-detail pre')")
            original = json.loads(detail.locator("details pre").inner_text())
            assert original["evaluation"]["provenance"][0]["evidence_type"] == "UNKNOWN_PORT"
            page.evaluate("""() => {
                window.keptGraphNode=byId('p2p-report-graph').lastChild;
                window.keptDetailNode=byId('p2p-graph-detail').lastChild;
                window.keptGraphMessage=state.p2pGraph.message;
                return loadP2PGraph();
            }""")
            assert page.evaluate("window.keptGraphNode===byId('p2p-report-graph').lastChild")
            assert page.evaluate("window.keptDetailNode===byId('p2p-graph-detail').lastChild && window.keptGraphMessage===state.p2pGraph.message")
            assert detail.locator("details.json-details").evaluate("node=>node.open")
            detail.get_by_role("button", name="Open local evidence", exact=True).click()
            page.wait_for_function("() => state.activeTab==='hosts' && state.hostActivity==='evidence' && !state.requests.has('hostEvidence')")
            page.locator("#host-evidence-table").wait_for(state="visible")
            assert page.locator("#host-evidence-table").is_visible()
            assert "Local test finding" in page.locator("#host-evidence-table").inner_text()
            page.get_by_role("button", name="P2P Graph", exact=True).click()
            page.wait_for_function("() => !state.requests.has('p2p-graph')")
            detail.get_by_role("button", name="Open local alerts", exact=True).click()
            page.wait_for_function("() => state.activeTab==='hosts' && state.hostActivity==='alerts' && !state.requests.has('hostAlerts')")
            page.locator("#host-alerts-panel").wait_for(state="visible")
            assert page.locator("#host-alerts-panel").is_visible()
            page.get_by_role("button", name="P2P Graph", exact=True).click()
            page.wait_for_function("() => !state.requests.has('p2p-graph')")
            page.evaluate("clearTimeout(state.timer)")
            before_filters = len(graph_requests)
            page.locator("#p2p-graph-type").select_option("UNKNOWN_PORT")
            assert page.locator("#p2p-report-graph .p2p-graph-route").count() == 3
            page.locator("#p2p-graph-type").select_option("")
            filtered_colors = page.locator("#p2p-report-graph .p2p-graph-peer").evaluate_all("nodes => nodes.map(node => [node.dataset.peer, node.style.getPropertyValue('--peer-color')])")
            assert all(by_peer[peer] == color for peer, color in filtered_colors)
            page.locator("#p2p-graph-peer").select_option("peer-B")
            assert page.locator("#p2p-report-graph .p2p-graph-route").count() == 2
            page.locator("#p2p-graph-peer").select_option("")
            page.locator("#p2p-graph-direction").select_option("sent")
            assert page.locator("#p2p-report-graph .p2p-graph-route").count() == 2
            page.locator("#p2p-graph-search").fill("2001:db8::99")
            page.locator("#p2p-graph-search").press("Enter")
            assert page.locator("#p2p-report-graph .p2p-graph-route").count() == 1
            assert page.locator("#p2p-report-graph").evaluate("graph=>graph.viewBox.baseVal.height") == 200
            assert page.locator("#p2p-graph-scroll").bounding_box()["height"] < 400
            page.locator("#p2p-report-graph .p2p-graph-route").click()
            assert detail.locator(".p2p-graph-delivery").inner_text() == "This Slips · Cherry → All peers"
            assert "Individual recipients are not recorded" in detail.inner_text()
            page.get_by_role("button", name="Reset filters", exact=True).click()
            page.locator("#p2p-graph-range").select_option("all")
            assert page.locator("#p2p-report-graph .p2p-graph-route").count() == 6
            page.locator("#p2p-graph-search").fill("nothingmatches")
            page.locator("#p2p-graph-search").press("Enter")
            assert page.locator("#p2p-graph-empty").is_visible()
            assert not page.locator("#p2p-graph-scroll").is_visible()
            page.get_by_role("button", name="Reset filters", exact=True).click()
            page.get_by_role("button", name="Zoom graph in", exact=True).click()
            assert page.locator("#p2p-report-graph").evaluate("node=>node.style.width") == "125%"
            page.get_by_role("button", name="Fit width", exact=True).click()
            assert page.locator("#p2p-report-graph").evaluate("node=>node.style.width") == "100%"
            assert len(graph_requests) == before_filters
            assert page.evaluate("document.documentElement.scrollWidth<=window.innerWidth")
            output = Path("output/p2p-graph-check")
            output.mkdir(parents=True, exist_ok=True)
            page.locator("#p2p-report-graph .p2p-graph-route").first.click()
            page.screenshot(path=str(output / f"graph-{theme}-{width}.png"))
            counts = page.evaluate("""payload => {
                const graph=state.p2pGraph;
                graph.payload={...payload,reports:[],activity:Array.from({length:1500},(_,i)=>({
                    ...payload.activity[0],peer:'peer-<img src=x onerror=alert(1)>',target:'2001:db8::'+i.toString(16),
                }))};
                renderP2PGraph();
                const first=graph.groups.length;
                byId('p2p-graph-limit').value='48';renderP2PGraph();
                return [first,graph.groups.length,p2pGraphGroups(graph.payload).length,
                    byId('p2p-report-graph').querySelectorAll('img,script').length,
                    byId('p2p-report-graph').querySelectorAll('.p2p-graph-route path').length];
            }""", payload)
            assert counts == [12, 48, 1000, 0, 96]
            color_checks = page.evaluate("""() => {
                const graph=state.p2pGraph;
                graph.colorHues=new Map(Array.from({length:3005},(_,i)=>['stale-'+i,i%3600]));
                const peer={id:'peer-A',ip:'192.0.2.2'}, local={id:'@local',ip:'192.0.2.99'};
                const groups=Array.from({length:48},(_,i)=>({sender:peer,receiver:local,target:'2001:db8::'+i.toString(16)}));
                groups.push({sender:peer,receiver:local,target:'2001:0DB8:0000:0000:0000:0000:0000:0001'});
                const colors=p2pGraphColors(groups), original=[...colors];
                const repeated=p2pGraphColors([...groups].reverse());
                const beforeTheme=document.documentElement.dataset.theme;
                document.documentElement.dataset.theme=beforeTheme==='light'?'dark':'light';
                const otherTheme=p2pGraphColors(groups);
                document.documentElement.dataset.theme=beforeTheme;
                return {size:colors.size,unique:new Set(colors.values()).size,cacheSize:graph.colorHues.size,
                    canonical:p2pGraphColorKey(groups.at(-1).target),
                    stable:original.every(([ip,color])=>repeated.get(ip)===color),
                    themeHues:original.every(([ip,color])=>otherTheme.get(ip).split(' 62%')[0]===color.split(' 62%')[0]),
                    allRetained:original.every(([ip])=>graph.colorHues.has(ip))};
            }""")
            assert color_checks == {"size": 50, "unique": 50, "cacheSize": 3000,
                                    "canonical": "2001:db8::1", "stable": True,
                                    "themeHues": True, "allRetained": True}
            page.evaluate("""() => {state.networkOnly=true; state.currentNetworkStart=Date.now()/1000+5; byId('p2p-graph-range').value='connection'; renderP2PGraph();}""")
            assert page.locator("#p2p-graph-empty").is_visible()
            assert not errors, errors
        finally:
            browser.close()


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_readable_views_omit_internal_scoring_intervals(theme: str) -> None:
    """Keep internal identifiers out of cards, controls and enforcement tables.

    Parameters:
        theme: Browser color theme.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    errors: list[str] = []

    def respond(route: Any) -> None:
        """Serve real assets without reading a running Slips database.

        Parameters:
            route: Browser request to fulfill.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        elif path == "/api/host-names":
            route.fulfill(json={"names": {}})
        else:
            route.fulfill(status=503, json={"error": "Isolated display fixture"})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page(viewport={"width": 1500, "height": 1050})
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.wait_for_function("typeof renderFirewall === 'function'")
            results = page.evaluate("""theme => {
                clearTimeout(state.timer); clearTimeout(state.statusTimer); clearInterval(state.titleTimer);
                setTheme(theme); state.deviceView=false; state.networkOnly=false;
                const host={ip:'192.0.2.10',status:'blocked',blocked_at:1793185200,
                    unblock_at:1793188800,remaining_seconds:3600,remaining_timewindows:7,
                    stopped_packets:11,stopped_flows:12,evidence_while_blocked:13,evidence_count:14,alert_count:15};
                renderFirewall({enabled:true,total:1,page_size:1,items:[host],history:[{
                    timestamp:1793185200,ip:host.ip,action:'unblocked',details:'rules removed in timewindow9'
                }],history_total:1});
                state.arpPoisoning={counts:{hosts:1},hosts:[{...host,status:'poisoned',poisoned_at:1793185200,
                    current_tw:'timewindow1',release_tw:'timewindow7',extra_timewindows:6,mac:'aa:bb:cc:dd:ee:ff'}],
                    events:[{ip:host.ip,action:'released',timestamp:1793188800,current_tw:'timewindow7',
                        release_tw:'timewindow8',extra_timewindows:1,details:'7 timewindows · 0.5 hours'}],evidence:[]};
                renderArpPoisoning();
                const record={id:'unchanged',timestamp:1793185200,evidence_type:'LONG_CONNECTION',
                    description:'Long connection',threat_level:'low',twid:'timewindow1',
                    timewindow:{number:1},flow_count:1,module:'conn_analyzer'};
                const card=evidenceCard(record);
                const dns=renderDnsDetails({'timewindows':['timewindow1'],domains:['example.test'],'resolved-by':['192.0.2.10']});
                const extra=flowFieldList({twid:'timewindow1',current_tw:'timewindow1',release_tw:'timewindow7',
                    time_window:'timewindow1',bytes:123});
                const score=slipsScore({alert_score:1,alert_threshold:5,alert_score_basis:'current host time window'});
                return {
                    card:card.textContent,dns:dns.textContent,extra:extra.textContent,score:score.title,
                    record:JSON.stringify(record),
                    header:byId('p2p-title').textContent,
                    oldSort:byId('alerts-item-sort').querySelector('option[value="tw"]')!==null,
                    firewall:byId('firewall-table').textContent,firewallHistory:byId('firewall-history-table').textContent,
                    arp:byId('arp-poisoning-hosts-table').textContent,arpEvents:byId('arp-poisoning-events-table').textContent,
                    sizes:['firewall-table','arp-poisoning-hosts-table','arp-poisoning-events-table'].map(id=>[
                        byId(id).querySelectorAll('thead th').length,byId(id).querySelector('tbody tr').children.length]),
                };
            }""", theme)
            for key in ["card", "dns", "extra", "score", "header", "firewall", "firewallHistory", "arp", "arpEvents"]:
                assert "timewindow" not in results[key].lower(), (key, results[key])
                assert "time window" not in results[key].lower(), (key, results[key])
            assert results["sizes"] == [[11, 11], [7, 7], [5, 5]]
            assert not results["oldSort"]
            assert "rules removed" in results["firewallHistory"]
            assert "0.5 hours" in results["arpEvents"]
            assert "Est. stopped packets" in results["firewall"]
            assert "MAC" in results["arp"]
            assert "123" in results["extra"]
            assert json.loads(results["record"])["twid"] == "timewindow1"
            assert not errors, errors
        finally:
            browser.close()


def test_p2p_catchup_distinguishes_history_and_shows_original_authors() -> None:
    """Show catch-up provenance, observation times, state, sorting and copyable detail safely."""
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    errors = []

    def respond(route: Any) -> None:
        """Serve local UI assets to route and isolate it from active capture APIs."""
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        else:
            route.fulfill(status=503, json={"error": "Isolated browser fixture"})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page(viewport={"width": 1400, "height": 1100})
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.wait_for_function("typeof renderP2PCatchup === 'function'")
            page.evaluate("""() => {
              clearTimeout(state.timer); clearTimeout(state.statusTimer); clearInterval(state.titleTimer);
              state.activeTab='p2p'; document.querySelectorAll('.panel').forEach(panel => panel.classList.toggle('active',panel.id==='p2p'));
              byId('p2p-stats').hidden=false;
              const base={author:'original-author',via:'forwarding-peer',target:'192.0.2.4',evidence_type:'SMB_SCAN',confidence:.95,threat:3,description:'<img src=x onerror=alert(1)>',first_seen:100,last_seen:200,received:300,expires:250,state:'observed'};
              state.p2p={catch_up:{total:3,transfers:[{peer:'forwarding-peer',state:'partial',bytes:1024,received:3,coverage_start:100}],incidents:[
                {...base,incident:'old',expired:true}, {...base,incident:'fresh',expired:false,last_seen:400}, {...base,incident:'withdrawn',state:'withdrawn',expired:true,last_seen:500}]}};
              renderP2PCatchup(state.p2p.catch_up);
            }""")
            table = page.locator("#p2p-catchup-table")
            assert "Historical · expired" in table.inner_text()
            assert "Recently observed" in table.inner_text()
            assert "Withdrawn" in table.inner_text()
            assert "original-author via forwarding-peer" in " ".join(table.inner_text().split())
            assert "Partial history" in page.locator("#p2p-catchup-status").inner_text()
            assert page.locator("#p2p-catchup-transfers").get_by_role("button", name="Continue catch-up").is_visible()
            table.locator("tbody tr").first.click()
            detail = page.locator("#p2p-catchup-detail")
            assert "Observed by original-author → forwarded by forwarding-peer → this Slips" in " ".join(detail.inner_text().split())
            assert detail.locator("img").count() == 0
            detail.locator("summary").click()
            assert detail.get_by_role("button", name="Copy JSON").is_visible()
            assert '"author": "original-author"' in detail.locator("pre").inner_text()
            table.locator('th[data-sort="last_seen"]').click()
            assert table.locator('th[data-sort="last_seen"]').get_attribute("aria-sort") == "ascending"
            page.evaluate("""() => {
              state.p2p.catch_up={connected_peers:0,total:4,local_total:4,imported_total:0,transfers:[],incidents:[{author:'this-peer',via:'',target:'10.0.0.218',incident:'own',last_seen:100}]};
              renderP2PCatchup(state.p2p.catch_up);
            }""")
            assert "No peers connected" in page.locator("#p2p-catchup-status").inner_text()
            assert "4 local summaries available to share" in page.locator("#p2p-catchup-counts").get_attribute("title")
            assert "0 incident summaries received from peers" in page.locator("#p2p-catchup-counts").get_attribute("title")
            assert "10.0.0.218" not in table.inner_text()
            assert not detail.is_visible()
            exchanges = page.locator("#p2p-catchup-exchanges")
            assert page.locator("#p2p-catchup-exchange-section").get_attribute("open") is None
            page.locator("#p2p-catchup-exchange-section > summary").click()
            assert "No catch-up requests or replies recorded" in exchanges.inner_text()
            page.evaluate("""() => {
              const request={message_type:'catchup_request',peer:'remote-peer',lane:'history',since:100,timestamp:200};
              const reply={...request,message_type:'catchup_page',records:1,incidents:[{target:'192.0.2.40',evidence_type:'SMB_SCAN',author:'original-author',state:'observed',last_seen:150}]};
              state.p2p.catch_up.activity=[{...request,direction:'sent'},{...request,direction:'received'}, {...reply,direction:'sent'}, {...reply,direction:'received'}];
              renderP2PCatchup(state.p2p.catch_up);
            }""")
            assert exchanges.locator("tbody tr").count() == 4
            assert "This Slips → peer" in exchanges.inner_text()
            assert "Peer → this Slips" in exchanges.inner_text()
            exchanges.locator("tbody tr").nth(2).click()
            exchange_detail = page.locator("#p2p-catchup-exchange-detail")
            assert "This Slips queued a reply to remote-peer" in exchange_detail.inner_text()
            assert "192.0.2.40" in exchange_detail.inner_text()
            assert "original-author" in exchange_detail.inner_text()
            exchanges.locator("tbody tr").nth(3).click()
            assert "This Slips received a reply from remote-peer" in exchange_detail.inner_text()
            exchanges.locator('th[data-sort="direction"]').click()
            assert exchanges.locator('th[data-sort="direction"]').get_attribute("aria-sort") == "descending"
            assert exchange_detail.is_visible()
            assert "This Slips received a reply from remote-peer" in exchange_detail.inner_text()
            author = "QmejkJgtcQieUDUUFSnDz1Eup3a9GAd3Lo8y7Heq3GTWQu"
            forwarder = "QmU2Dn5x1yZGdqWxBvSRUiJoXpjH9TGDixeF8dSjHM85xv"
            page.evaluate("""([author, forwarder]) => {
              state.p2p.peers=[{peer_id:author,ip:'192.168.1.170'},{peer_id:forwarder,ip:'192.168.1.196'}];
              state.p2p.catch_up={connected_peers:2,total:1,imported_total:1,
                transfers:[{peer:forwarder,state:'complete'}],
                incidents:[{author,via:forwarder,target:'192.0.2.4',incident:'compact',evidence_type:'SMB_SCAN',last_seen:500,threat:3,confidence:.95}],
                activity:[{peer:forwarder,direction:'received',message_type:'catchup_page',records:1,incidents:[{target:'192.0.2.4',evidence_type:'SMB_SCAN',author,state:'observed',last_seen:500}]}]};
              renderP2PCatchup(state.p2p.catch_up);
            }""", [author, forwarder])
            assert "192.168.1.170" in table.inner_text()
            assert "192.168.1.196" in table.inner_text()
            assert "QmejkJgt…3GTWQu" in table.inner_text()
            assert author not in table.inner_text()
            assert forwarder not in table.inner_text()
            assert table.locator(f'[title="{author}"]').count() > 0
            progress = page.locator("#p2p-catchup-transfers")
            assert "192.168.1.196" in progress.inner_text()
            assert "QmU2Dn5x…HM85xv" in progress.inner_text()
            assert progress.locator(f'[title="{forwarder}"]').count() >= 1
            table.locator("tbody tr").click()
            assert "192.168.1.170" in detail.inner_text()
            assert "192.168.1.196" in detail.inner_text()
            detail.locator("summary").click()
            assert author in detail.locator("pre").inner_text()
            assert forwarder in detail.locator("pre").inner_text()
            exchanges.locator("tbody tr").click()
            assert "192.168.1.196 · QmU2Dn5x…HM85xv" in exchange_detail.locator("h4").inner_text()
            assert "192.168.1.170 · QmejkJgt…3GTWQu" in exchange_detail.locator("li").inner_text()
            assert exchange_detail.locator("h4").get_attribute("title") == forwarder
            assert page.evaluate("p2pPeerLabel('QmUnknownPeerIdentityThatIsLong123456')") == "QmUnknow…123456"
            assert page.evaluate("p2pPeerLabel('192.168.1.170')") == "192.168.1.170"
            assert page.evaluate("p2pPeerLabel('*')") == "* all peers"
            assert page.evaluate("p2pPeerLabel('short-id', '192.168.1.200')") == "192.168.1.200 · short-id"
            assert not errors
        finally:
            browser.close()


@pytest.mark.parametrize("navigation", ["button", "host_link"])
@pytest.mark.parametrize("direction,earlier,expand", [
    ("sent", True, False), ("sent", False, False), ("received", True, False),
])
def test_p2p_graph_opens_original_evidence_across_connection_boundary(
    navigation: str, direction: str, earlier: bool, expand: bool,
) -> None:
    """Open original evidence when a recent report describes an older connection.

    Parameters:
        navigation: Graph action button or reported-host link.
        direction: Delivery direction relative to this Slips.
        earlier: Whether detection predates the current connection.
        expand: Whether navigation must include earlier connection history.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    errors = []
    evidence_queries = []

    def respond(route: Any) -> None:
        """Serve evidence with the same connection filter as the live API.

        Parameters:
            route: Browser request to fulfill.
        """
        parsed = urlparse(route.request.url)
        query = parse_qs(parsed.query)
        if parsed.path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if parsed.path == "/" else parsed.path[1:])))
        elif parsed.path == "/api/hosts/192.168.1.100":
            hidden = query.get("network") == ["connection"]
            route.fulfill(json={"ip": "192.168.1.100", "all_ips": ["192.168.1.100"],
                "scope": "local", "evidence_count": 0 if hidden else 1, "alert_count": 0,
                "alert_score": 0, "alert_threshold": 5, "load": {"flows": 0},
                "seen_on_current_network": not hidden})
        elif parsed.path == "/api/evidence":
            evidence_queries.append(query)
            hidden = query.get("network") == ["connection"]
            items = [] if hidden else [{"id": "original-detection", "profile_ip": "192.168.1.100",
                "evidence_type": "DEVICE_CHANGING_IP", "module": "conn_analyzer", "threat_level": "medium",
                "description": "Original finding retained in SQLite", "timestamp": 100, "confidence": .8, "alert_ids": []}]
            route.fulfill(json={"items": items, "total": len(items), "page_size": len(items)})
        elif parsed.path == "/api/host-names":
            route.fulfill(json={"names": {}})
        else:
            route.fulfill(status=503, json={"error": "Isolated graph fixture"})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page(viewport={"width": 1500, "height": 1000})
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.wait_for_function("typeof renderP2PGraph === 'function'")
            page.evaluate("""({direction,earlier}) => {
              clearTimeout(state.timer); clearTimeout(state.statusTimer); clearInterval(state.titleTimer);
              localStorage.setItem('slips-network-only','1');
              state.networkOnly=true; state.networkFilterSupported=true;
              state.currentNetworkStart=Date.now()/1000-3600;
              byId('network-filter').checked=true;
              state.activeTab='p2p-graph';
              document.querySelectorAll('.panel').forEach(panel=>panel.classList.toggle('active',panel.id==='p2p-graph'));
              const observed_at=Date.now()/1000-(earlier?7200:60);
              state.p2pGraph.payload={local_peer_id:'this-peer',peers:[],reports:[],activity:[{
                peer:'*',target:'192.168.1.100',direction,timestamp:Date.now()/1000,message_type:'report',
                message:{key:'192.168.1.100',evaluation:{score:.5,confidence:.8,provenance:[{
                  evidence_type:'DEVICE_CHANGING_IP',module:'conn_analyzer',observed_at,
                  evidence_id:'original-detection',src_ip:'192.168.1.100',description:'Original finding retained in SQLite'}]}}}]};
              renderP2PGraph(); selectP2PGraphRoute(state.p2pGraph.groups[0].key);
            }""", {"direction": direction, "earlier": earlier})
            detail = page.locator("#p2p-graph-detail")
            assert detail.locator(".p2p-graph-history-note").count() == int(earlier)
            assert "message time" in detail.locator("thead").inner_text().lower()
            assert ("Detected locally at" if direction == "sent" else "Detected by peer at") in detail.inner_text()
            if navigation == "button":
                detail.get_by_role("button", name="Open local evidence", exact=True).click()
            else:
                detail.locator(".peer-connection .ip-link").first.click()
            page.wait_for_function("state.activeTab==='hosts' && state.hostActivity==='evidence' && !state.requests.has('hostEvidence')")
            table = page.locator("#host-evidence-table")
            table.get_by_text("Original finding retained in SQLite", exact=True).wait_for(state="visible")
            assert "Original finding retained in SQLite" in table.inner_text()
            assert page.evaluate("state.networkOnly") is not expand
            assert page.locator("#network-filter").is_checked() is not expand
            assert evidence_queries[-1].get("range") == ["all"]
            assert (evidence_queries[-1].get("network") == ["current"]) is not expand
            assert page.evaluate("localStorage.getItem('slips-network-only')") == "1"
            assert not errors, errors
        finally:
            browser.close()


@pytest.mark.parametrize("input_type,saved,supported,completed,connected,expected", [
    ("interface", False, True, False, True, "connection"),
    ("interface", False, True, False, False, "connection"),
    ("interface", True, False, True, False, "all"),
    ("interface", False, True, True, False, "all"),
    ("pcap", False, False, False, False, "all"),
    ("zeek_folder", True, False, False, False, "all"),
    ("stdin", False, False, False, False, "live"),
    ("interface", False, False, False, True, "live"),
])
def test_history_defaults_are_initialized_from_first_heartbeat(
    input_type: str, saved: bool, supported: bool, completed: bool,
    connected: bool, expected: str,
) -> None:
    """Apply connection defaults on all live history pages before Overview loads.

    Parameters:
        input_type: Live or recorded input source.
        saved: Whether this is a saved-data viewer.
        supported: Whether the server supports network scopes.
        completed: Whether the analysis has finished.
        connected: Whether the interface is currently connected.
        expected: Default range on history selectors supporting that value.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    errors: list[str] = []
    identity = {"input_type":input_type,"analysis_end":"finished" if completed else "",
        "review_actions":True,"network_filter_supported":supported,"device_view_supported":True,
        "current_network_start":100 if connected else None,
        "run_identity":{"output_dir":"output/test-defaults","analysis_start":"test","server_pid":1,"saved_view":saved}}

    def respond(route: Any) -> None:
        """Serve the real UI with a heartbeat and unavailable Overview.

        Parameters:
            route: Isolated browser request.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        elif path == "/api/identity":
            route.fulfill(json=identity)
        else:
            route.fulfill(status=503,json={"error":"Isolated range fixture"})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome",headless=True)
        try:
            page = browser.new_page()
            page.on("pageerror",lambda error:errors.append(str(error)))
            page.route("**/*",respond)
            if expected == "connection" and connected:
                page.add_init_script("""const key='slips-run-view-v2:'+JSON.stringify(['output/test-defaults','test']);
                    if (!localStorage.getItem(key)) localStorage.setItem(key,JSON.stringify({controls:{
                        'alerts-range':'live','evidence-range':'live','hosts-range':'live','host-range':'live',
                        'p2p-range':'all','p2p-graph-range':'24h'}}));""")
            page.goto("http://slips.test/")
            page.wait_for_function("state.rangesInitialized")
            assert page.evaluate("state.overview===null")
            values = page.evaluate("Object.fromEntries(HISTORY_RANGE_IDS.map(id=>[id,byId(id).value]))")
            assert values == {f"{prefix}-range":("all" if prefix=="p2p-graph" and expected=="live" else expected)
                              for prefix in ["alerts","evidence","hosts","host","p2p","p2p-graph"]}
            if expected == "connection":
                page.evaluate("""() => {
                    HISTORY_RANGE_IDS.forEach(id=>{
                        byId(id).value=id==='alerts-range'?'live':'7d';
                        byId(id).dispatchEvent(new Event('change',{bubbles:true}));
                    });
                    saveViewPreferences();
                }""")
                page.reload()
                page.wait_for_function("state.rangesInitialized")
                assert all(page.locator(f"#{prefix}-range").input_value()==("live" if prefix=="alerts" else "7d")
                           for prefix in ["alerts","evidence","hosts","host","p2p","p2p-graph"])
                identity["run_identity"]["server_pid"] = 2
                page.evaluate("pollBackendStatus()")
                assert page.locator("#alerts-range").input_value() == "live"
                page.evaluate("byId('p2p-graph-reset').click()")
                assert page.locator("#p2p-graph-range").input_value() == "connection"
                identity["analysis_end"] = "finished"
                page.evaluate("pollBackendStatus()")
                assert page.locator("#p2p-graph-range").input_value() == "all"
                assert page.locator("#evidence-range").input_value() == "7d"
                page.evaluate("byId('p2p-graph-reset').click()")
                assert page.locator("#p2p-graph-range").input_value() == "all"
            assert not errors, errors
        finally:
            browser.close()


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_connection_range_tracks_reconnections_and_filters_real_history(
    tmp_path: Path, theme: str,
) -> None:
    """Filter persisted activity by the latest connection without the global toggle.

    Parameters:
        tmp_path: Isolated historical evidence and flow databases.
        theme: Browser color theme.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    reader = _network_scope_reader(tmp_path)
    assets = Path("modules/web_interface")
    errors = []

    def respond(route: Any) -> None:
        """Serve real UI assets without accessing an active capture.

        Parameters:
            route: Browser request to fulfill.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        else:
            route.fulfill(status=503, json={"error": "Isolated connection fixture"})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page(viewport={"width": 1500, "height": 1000})
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.wait_for_function("typeof updateConnectionRangeAvailability === 'function'")
            page.evaluate("""theme => {
              clearTimeout(state.timer); clearTimeout(state.statusTimer); clearInterval(state.titleTimer);
              setTheme(theme);state.networkOnly=false;state.deviceView=false;
              window.connectionViews=['alerts','evidence','hosts','host','p2p','p2p-graph'];
            }""", theme)
            for start, expected in [(1_999_999_400, 1), (1_999_999_950, 0), (None, 0)]:
                reader._current_network_start = Mock(return_value=start)
                queries = page.evaluate("""start => {
                  updateNetworkFilterAvailability({input_type:'interface',network_filter_supported:true,current_network_start:start});
                  return Object.fromEntries(window.connectionViews.map(name=>{
                    byId(`${name}-range`).value='connection';
                    return [name,rangeQuery(name).toString()];
                  }));
                }""", start)
                assert page.evaluate("state.networkOnly") is False
                for name, encoded in queries.items():
                    query = parse_qs(encoded)
                    assert query["network"] == ["connection"], name
                    assert query["range"] == ["custom"], name
                    if start is not None:
                        assert float(query["from"][0]) == start
                query = parse_qs(queries["evidence"])
                with patch("modules.web_interface.server.time.time", return_value=2_000_000_000):
                    assert reader.evidence(query)["total"] == expected
                    assert reader.alerts(query)["total"] == expected
                    assert reader.flows_for_host("192.168.1.20", query)["total"] == expected
                    hosts = reader.hosts(query)
                assert "192.168.12.1" not in {host["ip"] for host in hosts["items"]}
                counts = page.evaluate("""start => {
                  const activity=[{timestamp:1999999300,peer:'old-peer',target:'192.0.2.4',direction:'received',message_type:'report'},
                    {timestamp:1999999900,peer:'new-peer',target:'192.0.2.5',direction:'received',message_type:'report'}];
                  state.p2p={activity,reports:[]};renderP2PMessages();
                  return [p2pGraphGroups(state.p2p).length,byId('p2p-activity-table').querySelectorAll('tbody tr[data-clickable]').length];
                }""", start)
                assert counts == [expected, expected]
            page.evaluate("""() => {
              state.networkOnly=false;byId('evidence-range').value='all';
            }""")
            full_query = parse_qs(page.evaluate("rangeQuery('evidence').toString()"))
            with patch("modules.web_interface.server.time.time", return_value=2_000_000_000):
                assert reader.evidence(full_query)["total"] == 2
            for unavailable in ("pcap", "saved", "archive"):
                page.evaluate("""kind => {
                  state.archiveSource=kind==='archive'?'archive.sqlite':'';
                  updateNetworkFilterAvailability({input_type:kind==='pcap'?'pcap':'interface',network_filter_supported:kind!=='saved',current_network_start:100});
                  window.connectionViews.forEach(name=>byId(`${name}-range`).value='connection');
                  updateConnectionRangeAvailability();
                }""", unavailable)
                for name in queries:
                    option = page.locator(f'#{name}-range option[value="connection"]')
                    assert option.get_attribute("disabled") is not None, (unavailable, name)
                    assert option.get_attribute("hidden") is not None, (unavailable, name)
                    assert page.locator(f'#{name}-range').input_value() == "all"
            assert not errors, errors
        finally:
            browser.close()


@pytest.mark.parametrize("theme,width,status", [
    ("light", 1280, 200), ("light", 1920, 200),
    ("dark", 1280, 400), ("dark", 1920, 200),
])
def test_p2p_catchup_continue_posts_and_has_readable_sections(
    theme: str, width: int, status: int,
) -> None:
    """Keep catch-up readable and send one JSON POST when continuing a transfer.

    Parameters:
        theme: Browser color theme.
        width: Laptop or wide desktop viewport.
        status: Successful request or peer validation failure.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    posts = []
    errors = []
    peer = "QmejkJgtcQieUDUUFSnDz1Eup3a9GAd3Lo8y7Heq3GTWQu"
    payload = {"enabled": True, "counts": {"connected": 1, "known": 1},
        "local_peer_id": "QmQCZRaj3FPMxgsDmA8GLSZ4BeoEbERNBGwSUy8g6aNDTx",
        "peers": [{"peer_id": peer, "ip": "192.168.1.170", "connected": True,
            "trust": .386, "reliability": .979, "reports_received": 1}],
        "catch_up": {"connected_peers": 1, "total": 19, "local_total": 99, "imported_total": 18,
            "transfers": [{"peer": peer, "state": "partial", "lane": "fresh", "received": 0, "skipped": 0, "bytes": 0,
                "pause_reason": "No reply after the initial request and 10 retries, 2 seconds apart."}],
            "incidents": [{"author": peer, "via": peer, "target": "192.168.1.196", "last_seen": 1793307160,
                "evidence_type": "DNS_ARPA_SCAN", "confidence": .7, "threat": 2, "state": "observed"}]}}

    def respond(route: Any) -> None:
        """Accept only the documented mutation method and serve local assets.

        Parameters:
            route: Browser request to fulfill.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        elif path == "/api/p2p-catchup/resume":
            posts.append((route.request.method, route.request.post_data_json))
            if route.request.method != "POST":
                route.fulfill(status=404, json={"error": "Not found"})
            elif status == 200:
                payload["catch_up"]["transfers"][0]["state"] = "pending"
                route.fulfill(json={"status": "pending"})
            else:
                route.fulfill(status=status, json={"error": "No transfer for this peer on this network"})
        elif path == "/api/p2p":
            route.fulfill(json=payload)
        elif path == "/api/host-names":
            route.fulfill(json={"names": {}})
        else:
            route.fulfill(status=503, json={"error": "Isolated catch-up fixture"})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page(viewport={"width": width, "height": 1100})
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.wait_for_function("typeof continueP2PCatchup === 'function'")
            page.evaluate("""async theme => {
              clearTimeout(state.timer);clearTimeout(state.statusTimer);clearInterval(state.titleTimer);
              setTheme(theme);state.activeTab='p2p';
              document.querySelectorAll('.panel').forEach(panel=>panel.classList.toggle('active',panel.id==='p2p'));
              await loadP2P();
            }""", theme)
            assert not page.locator("#p2p-messages-section").evaluate("section=>section.open")
            assert not page.locator("#p2p-catchup").evaluate("section=>section.open")
            assert page.evaluate("document.querySelector('.p2p-peer-overview').compareDocumentPosition(byId('p2p-messages-section')) & Node.DOCUMENT_POSITION_FOLLOWING")
            assert page.evaluate("byId('p2p-messages-section').compareDocumentPosition(byId('p2p-catchup')) & Node.DOCUMENT_POSITION_FOLLOWING")
            page.locator("#p2p-catchup > summary").click()
            assert page.locator("#p2p-catchup-transfers-table tbody tr").count() == 1
            assert "10 retries, 2 seconds apart" in page.locator("#p2p-catchup-transfers-table").inner_text()
            page.evaluate("""() => {
              Object.assign(state.p2p.catch_up.transfers[0],{state:'receiving',waiting:true,retries:5,retry_limit:10,retry_interval_seconds:2});
              renderP2PCatchup(state.p2p.catch_up);
            }""")
            assert "Retry 4 of 10 · 2 seconds apart" in page.locator("#p2p-catchup-transfers-table").inner_text()
            page.evaluate("""() => {
              state.p2p.catch_up.transfers[0].state='partial';
              renderP2PCatchup(state.p2p.catch_up);
            }""")
            assert page.locator("#p2p-catchup-exchange-section").get_attribute("open") is None
            assert "18" in page.locator("#p2p-catchup-counts").inner_text()
            assert "99" in page.locator("#p2p-catchup-counts").inner_text()
            assert "DNS ARPA Scan" in page.locator("#p2p-catchup-table").inner_text()
            heading = page.locator("#p2p-transfers-title")
            table_header = page.locator("#p2p-catchup-transfers-table th").first
            assert heading.evaluate("e=>parseFloat(getComputedStyle(e).fontSize)") > table_header.evaluate("e=>parseFloat(getComputedStyle(e).fontSize)")
            assert int(table_header.evaluate("e=>getComputedStyle(e).fontWeight")) >= 700
            assert table_header.evaluate("e=>getComputedStyle(e).backgroundColor") != page.locator("#p2p-catchup-transfers-table td").first.evaluate("e=>getComputedStyle(e).backgroundColor")
            assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
            button = page.locator("#p2p-catchup-transfers").get_by_role("button", name="Continue catch-up")
            assert "bounded transfer" in button.get_attribute("title")
            button.click()
            feedback = page.locator("#p2p-catchup-action-status")
            if status == 200:
                page.wait_for_function("byId('p2p-catchup-action-status').textContent.includes('queued')")
                page.locator("#p2p-catchup-transfers-table").get_by_text("Queued", exact=True).wait_for()
                assert not feedback.evaluate("e=>e.classList.contains('error')")
            else:
                page.wait_for_function("byId('p2p-catchup-action-status').textContent.includes('Could not continue')")
                assert "No transfer for this peer" in feedback.inner_text()
                assert button.is_enabled()
                assert not page.locator("#error-banner").is_visible()
            assert posts == [("POST", {"peer": peer})]
            output = Path("output/p2p-catchup-layout")
            output.mkdir(exist_ok=True, parents=True)
            page.screenshot(path=str(output / f"{theme}-{width}.png"), full_page=True)
            assert not errors, errors
        finally:
            browser.close()


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_seven_day_network_history_and_severity_dropdown_in_browser(
    tmp_path: Path, theme: str,
) -> None:
    """Keep older Home evidence and inclusive severity filters across group modes.

    Parameters:
        tmp_path: Isolated repeated-visit databases.
        theme: Browser theme.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    from tests.unit.modules.web_interface.test_network_scope import repeated_visits

    reader = repeated_visits(tmp_path)
    assets = Path("modules/web_interface")
    queries = []
    errors = []

    def respond(route: Any) -> None:
        """Serve real evidence queries against the repeated-network fixture.

        Parameters:
            route: Browser request.
        """
        parsed = urlparse(route.request.url)
        if parsed.path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if parsed.path == "/" else parsed.path[1:])))
        elif parsed.path == "/api/evidence":
            query = parse_qs(parsed.query)
            queries.append(query)
            with patch("modules.web_interface.server.time.time", return_value=2_000_000_000):
                route.fulfill(json=reader.evidence(query))
        else:
            route.fulfill(status=503, json={"error": "Isolated network fixture"})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page(viewport={"width": 1500, "height": 1000})
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.wait_for_function("typeof loadEvidence === 'function'")
            page.evaluate("""async theme => {
              clearTimeout(state.timer);clearTimeout(state.statusTimer);clearInterval(state.titleTimer);
              setTheme(theme);state.activeTab='evidence';state.networkOnly=true;state.networkFilterSupported=true;
              state.currentNetworkStart=1999999400;state.deviceView=false;state.hideExcluded=true;
              document.querySelectorAll('.panel').forEach(node=>node.classList.toggle('active',node.id==='evidence'));
              byId('evidence-view').value='host';byId('evidence-range').value='7d';
              await loadEvidence();
            }""", theme)
            assert queries[-1]["network"] == ["current"]
            assert queries[-1]["range"] == ["7d"]
            assert "4 records" in page.locator("#evidence-count").inner_text()
            severity = page.get_by_role("combobox", name="Evidence severity", exact=True)
            page.get_by_role("button", name="Evidence filters", exact=True).click()
            assert severity.is_visible()
            assert severity.input_value() == ""
            assert severity.locator("option").all_text_contents() == ["All", "Critical+", "High+", "Medium+", "Low+", "Info+"]
            assert page.locator("#evidence-summary").inner_text() == "1 of 1 groups"
            assert page.locator("#evidence-badge").count() == 0
            assert page.locator("#evidence-count").is_visible()
            page.evaluate("""async () => {
              byId('evidence-range').value='connection';await loadEvidence();
            }""")
            assert queries[-1]["network"] == ["connection"]
            assert "2 records" in page.locator("#evidence-count").inner_text()
            assert page.evaluate("state.networkOnly") is True
            page.evaluate("""async () => {
              byId('evidence-range').value='7d';byId('evidence-view').value='individual';await loadEvidence();
            }""")
            assert severity.locator("option:checked").inner_text() == "All"
            assert page.locator("#evidence-summary").inner_text() == "4 of 4 records"
            assert page.locator("#evidence-table tbody tr").count() == 4
            for level in ("low_or_more", "critical_or_more", "high_or_more",
                          "medium_or_more", "info_or_more", ""):
                with page.expect_response(lambda response: urlparse(response.url).path == "/api/evidence"):
                    severity.select_option(level)
                page.wait_for_function("!state.requests.has('evidence')")
                for mode, label, group in (
                    ("grouped", "Host + type", "host_type"),
                    ("type", "Type", "type"),
                    ("host", "Host", "host"),
                    ("individual", "None", None),
                ):
                    with page.expect_response(lambda response: urlparse(response.url).path == "/api/evidence"):
                        page.locator("#evidence-group-controls").get_by_role("button", name=label, exact=True).click()
                    page.wait_for_function("!state.requests.has('evidence')")
                    assert page.locator("#evidence-threat").input_value() == level
                    assert severity.input_value() == level
                    assert page.locator("#evidence-view").input_value() == mode
                    assert queries[-1].get("threat") == ([level] if level else None)
                    assert queries[-1].get("group") == ([group] if group else None)
                    assert queries[-1]["range"] == ["7d"]
                    assert queries[-1]["network"] == ["current"]
                    assert severity.locator('option[value=""]').inner_text() == "All"
            assert not errors, errors
        finally:
            browser.close()


@pytest.mark.parametrize("timezone,offset,clock", [
    ("Europe/Prague", "GMT+02:00", "09:08:09"),
    ("America/New_York", "GMT-04:00", "03:08:09"),
])
def test_timestamp_hover_exposes_original_date_across_views(
    timezone: str, offset: str, clock: str,
) -> None:
    """Expose dates for compact clocks without inventing dates for relative captures.

    Parameters:
        timezone: Browser timezone used to interpret event timestamps.
        offset: Expected event-time UTC offset.
        clock: Expected compact local clock for the old observation.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    errors = []

    def respond(route: Any) -> None:
        """Serve the real UI without contacting the active capture.

        Parameters:
            route: Request to fulfill with local assets or an isolated response.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        else:
            route.fulfill(status=503, json={"error": "Isolated timestamp fixture"})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page(locale="en-GB", timezone_id=timezone)
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.wait_for_function("typeof timeValue === 'function'")
            result = page.evaluate("""() => {
              clearTimeout(state.timer);clearTimeout(state.statusTimer);clearInterval(state.titleTimer);
              const stamp=Date.parse('2026-10-20T07:08:09Z')/1000;
              const record={id:'old-finding',profile_ip:'192.0.2.1',timestamp:stamp,
                evidence_type:'UNKNOWN_PORT',module:'conn_analyzer',threat_level:'medium',alert_ids:[]};
              state.activeTab='evidence';
              document.querySelectorAll('.panel').forEach(node=>node.classList.toggle('active',node.id==='evidence'));
              byId('evidence-view').value='individual';state.pages.evidence.items=[record];
              updateEvidenceViewportHeight();renderEvidenceTable({items:[record]});
              const evidence=byId('evidence-table').querySelector('tbody time');
              const formats=[formatShortTime,formatP2PTime,formatTime,formatAge];
              const samples=formats.map(formatter=>{
                const node=timeValue(stamp,formatter);document.body.append(node);
                return {label:node.textContent,title:node.title,dateTime:node.dateTime};
              });
              const combined=text('p',['Observed ',timeValue(stamp),' then ',timeValue(stamp+86400)]);
              document.body.append(combined);
              const relative=timeValue(150,formatShortTime),missing=timeValue(null),invalid=timeValue('bad');
              const flow=flowCard({uid:'old-flow',event_time:stamp,flow:{saddr:'192.0.2.1',daddr:'192.0.2.2',proto:'tcp'}});
              document.body.append(flow);
              renderLineChart('cpu-chart',[{ts:stamp,cpu:1},{ts:stamp+60,cpu:2}], [{key:'cpu'}]);
              state.lastSuccessfulRequest=new Date(stamp*1000);renderConnectionState(true);
              return {evidence:{label:evidence.textContent,title:evidence.title,dateTime:evidence.dateTime},samples,
                combined:[...combined.querySelectorAll('time')].map(node=>node.title),
                relative:{label:relative.textContent,title:relative.title,dateTime:relative.dateTime},
                missing:missing.title,invalid:invalid.title,
                observed:flow.querySelector('.flow-metric time').title,
                chart:byId('cpu-chart').querySelector('.chart-time-label title').textContent,
                header:byId('updated-at').title,
                daylight:[timeTitle(Date.parse('2026-10-25T00:30:00Z')/1000),timeTitle(Date.parse('2026-10-25T01:30:00Z')/1000)],
                iso:timeValue('2026-10-20T07:08:09Z').title,milliseconds:timeValue(stamp*1000).title,
                raw:text('span','2026-10-20T07:08:09Z').title};
            }""")
            assert result["evidence"]["label"] == clock
            for title in [result["evidence"]["title"], result["observed"], result["chart"], result["header"], result["iso"], result["milliseconds"], result["raw"], *[sample["title"] for sample in result["samples"]]]:
                assert "20 October 2026" in title
                assert clock in title and offset in title
            assert result["evidence"]["dateTime"] == "2026-10-20T07:08:09.000Z"
            assert "21 October 2026" in result["combined"][1]
            assert result["relative"]["label"] == "T+00:02:30"
            assert "original calendar date unavailable" in result["relative"]["title"]
            assert result["relative"]["dateTime"] == result["missing"] == result["invalid"] == ""
            if timezone == "Europe/Prague":
                assert "GMT+02:00" in result["daylight"][0]
                assert "GMT+01:00" in result["daylight"][1]
            page.locator("#evidence-table tbody time").hover(force=True)
            assert not errors, errors
        finally:
            browser.close()


@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("width", [980, 1600])
def test_alert_identity_hierarchy_and_review_at_bottom(theme: str, width: int) -> None:
    """Keep readable alert identities and reviews after all related evidence.

    Parameters:
        theme: Browser color theme.
        width: Narrow or wide alert workspace.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    errors: list[str] = []

    def respond(route: Any) -> None:
        """Serve static assets and isolate the alert rendering fixture.

        Parameters:
            route: Intercepted browser request.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        else:
            route.fulfill(status=503, json={"error": "Isolated alert fixture"})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page(viewport={"width": width, "height": 1100})
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.wait_for_function("typeof renderAlertDetailPane === 'function'")
            page.evaluate("""theme => {
                clearTimeout(state.timer);clearTimeout(state.statusTimer);clearTimeout(state.titleTimer);
                setTheme(theme);state.activeTab='alerts';state.deviceView=false;
                state.hostNames.set('192.168.1.247',{name:'Cherry',checkedAt:Date.now()});
                document.querySelectorAll('.panel').forEach(node=>node.classList.toggle('active',node.id==='alerts'));
                const evidence={id:'evidence-one',evidence_type:'UNKNOWN_PORT',profile_ip:'192.168.1.247',
                    description:'Unknown destination port',threat_level:'high',confidence:1,timestamp:1793000000};
                window.alertFixture={alert_id:'alert-one',ip_alerted:'192.168.1.247',alert_score:6.15,
                    threat_level:'high',alert_time:1793000000,evidence_count:1,evidence:[evidence]};
                state.alertsWorkspace.grouping='host';state.pages.alerts.items=[{...alertFixture,alert_count:1}];
                renderAlertHostList();renderAlertDetailPane(alertFixture);
            }""", theme)
            for grouping in ("host", "individual"):
                page.evaluate("""grouping => {
                    state.alertsWorkspace.grouping=grouping;
                    state.pages.alerts.items=[{...alertFixture,alert_count:1}];renderAlertHostList();
                }""", grouping)
                identity = page.locator("#alerts-host-list .host-label")
                sizes = identity.evaluate("""node => ({
                    ip:parseFloat(getComputedStyle(node.querySelector('code')).fontSize),
                    name:parseFloat(getComputedStyle(node.querySelector('.host-name')).fontSize),
                    color:getComputedStyle(node.querySelector('code')).color,
                    nameColor:getComputedStyle(node.querySelector('.host-name')).color})""")
                assert sizes["ip"] >= sizes["name"] * 1.25
                assert sizes["color"] != sizes["nameColor"]
                assert "Cherry" in identity.inner_text()
                assert page.locator("#alerts-host-list .alerts-row-score").inner_text() == "6.15"
                if grouping == "host":
                    assert "1 alert" in page.locator(".alerts-host-meta").inner_text()
            page.evaluate("""() => {
                state.alertsWorkspace.grouping='host';
                state.pages.alerts.items=[{...alertFixture,ip_alerted:'2001:db8:1234:5678:9012:3456:7890:abcd',alert_count:7}];
                renderAlertHostList();
            }""")
            assert "7 alerts" in page.locator(".alerts-host-meta").inner_text()
            assert page.locator("#alerts-host-list").evaluate("node => node.scrollWidth <= node.clientWidth")
            assert page.locator("#alerts-detail").evaluate("node => node.lastElementChild.classList.contains('review-editor')")
            assert page.locator("#alerts-detail .investigation-list").inner_text()
            whitelist = page.locator("#alerts-detail .whitelist-editor")
            assert whitelist.is_hidden()
            page.evaluate("byId('alerts-detail-pane').hidden = false")
            page.locator("#alerts-detail").get_by_role("button", name="Whitelist", exact=True).click()
            assert whitelist.get_attribute("open") is not None
            assert whitelist.locator(".whitelist-form").is_visible()
            page.evaluate("() => openAlert(alertFixture)")
            assert page.locator("#drawer-body").evaluate("node => node.lastElementChild.classList.contains('review-editor')")
            assert not errors, errors
        finally:
            browser.close()


@pytest.mark.parametrize("theme,width", [("light", 1600), ("dark", 900)])
def test_http_host_and_all_whitelist_kinds_in_chrome(theme: str, width: int) -> None:
    """Offer the actual HTTP host and save/remove every supported rule kind.

    Parameters:
        theme: Browser color theme.
        width: Wide or narrow investigation workspace.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    errors: list[str] = []

    def route_request(route: Any) -> None:
        """Serve isolated local web assets.

        Parameters:
            route: Intercepted browser request.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        else:
            route.fulfill(status=503, json={"error": "Isolated fixture"})

    with playwright.sync_playwright() as engine:
        try:
            browser = engine.chromium.launch(channel="chrome", headless=True)
        except playwright.Error as error:
            pytest.skip(f"Chrome is unavailable: {error}")
        page = browser.new_page(viewport={"width": width, "height": 1100})
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.on("dialog", lambda dialog: dialog.accept())
        page.route("**/*", route_request)
        page.goto("http://slips.test/")
        page.wait_for_function("() => state.requests.size === 0")
        page.evaluate("""theme => {
            clearTimeout(state.timer); clearTimeout(state.statusTimer); clearInterval(state.titleTimer);
            setTheme(theme); state.deviceView = false;
            state.whitelists = {evidence_types:['HTTP_TRAFFIC'], supports_dst_port_rules:true,
                organizations:['google','microsoft','apple','facebook','twitter']};
            window.whitelistChanges = [];
            saveWhitelistRule = async change => {window.whitelistChanges.push(change); return change;};
            const record = {evidence_type:'HTTP_TRAFFIC', profile_ip:'192.168.1.100',
                attacker:{ioc_type:'IP',value:'192.168.1.100',direction:'SRC',
                    queries:['chatgpt.com','ab.chatgpt.com','codex-cloud-backend.chatgpt.com']},
                victim:{ioc_type:'IP',value:'104.16.184.241',direction:'DST',
                    DNS_resolution:['192.0.2.1','192.0.2.2','192.0.2.3','192.0.2.4','192.0.2.5']}};
            const editor = whitelistEditor('host-test',record); editor.id = 'host-test';
            editor.style.width = '420px'; editor.style.maxWidth = '100%';
            const side = document.createElement('div'); side.className = 'evidence-detail-side';
            side.style.width = '420px'; side.style.maxWidth = '100%';
            side.append(editor); document.body.append(side);
            updateWhitelistSuggestions(editor, record, [{network_flow:{flow:{proto:'tcp',
                saddr:'192.168.1.100',daddr:'104.16.184.241',sport:65059,dport:80}},
                protocol_flows:[{flow:{host:'icanhazip.com:80',uri:'/',smac:'aa:bb:cc:dd:ee:ff'}}]}]);
        }""", theme)
        editor = page.locator("#host-test")
        assert editor.get_attribute("open") is None
        assert page.locator("#whitelists-editor .whitelist-editor").get_attribute("open") is None
        editor.locator("summary").click()
        selects = editor.locator("select")
        assert selects.nth(0).locator("option").evaluate_all("options => options.map(o=>o.value)") == [
            "ip", "domain", "organization", "mac", "uri"
        ]
        assert editor.locator(".whitelist-quick-value").first.inner_text() == "icanhazip.com"
        port = editor.locator(".whitelist-dst-port")
        port.fill("80")
        editor.get_by_role("button", name="icanhazip.com", exact=True).click()
        assert selects.nth(0).input_value() == "domain"
        assert selects.nth(1).input_value() == "dst"
        assert selects.nth(2).input_value() == "alerts"
        assert selects.nth(3).input_value() == "HTTP_TRAFFIC"
        assert selects.nth(3).is_visible()
        assert not selects.nth(3).is_disabled()
        for address in ("192.168.1.100", "104.16.184.241"):
            assert editor.get_by_role("button", name=address, exact=True).is_visible()
        assert editor.locator(".whitelist-quick-value").count() <= 8
        editor.get_by_role("button", name="192.168.1.100", exact=True).click()
        assert selects.nth(0).input_value() == "ip"
        assert selects.nth(3).input_value() == "HTTP_TRAFFIC"
        editor.get_by_role("button", name="icanhazip.com", exact=True).click()
        assert selects.nth(0).input_value() == "domain"
        assert selects.nth(3).input_value() == "HTTP_TRAFFIC"
        selects.nth(3).select_option("")
        assert not selects.nth(2).is_disabled()
        selects.nth(3).select_option("HTTP_TRAFFIC")
        assert selects.nth(2).is_disabled()
        assert page.evaluate("""() => [...whitelistSuggestions({
            victim:{ioc_type:'DOMAIN',value:'ab.chatgpt.com',direction:'DST',
                DNS_resolution:['104.18.32.7','2001:db8::7']}
        }).keys()].filter(value => peerAddress(value))""") == ["104.18.32.7", "2001:db8::7"]
        assert port.input_value() == "" and not port.is_visible()
        assert "subdomains" in editor.locator(".whitelist-rule-hint").inner_text()
        assert editor.evaluate("section => section.scrollWidth <= section.clientWidth")
        assert editor.locator(".whitelist-form label:visible").evaluate_all("""labels => labels.every(label => {
            const control = label.querySelector('input,select');
            return !control || control.getBoundingClientRect().right <= label.getBoundingClientRect().right + 1;
        })""")
        artifact = Path('output/whitelist-panel-validation')
        artifact.mkdir(parents=True, exist_ok=True)
        editor.screenshot(path=str(artifact / f'{theme}-host.png'))
        editor.get_by_role("button", name="Add rule", exact=True).click()
        page.wait_for_function("() => window.whitelistChanges.length === 1")
        assert page.evaluate("window.whitelistChanges[0]") == {
            "action":"add", "rule_type":"domain", "value":"icanhazip.com",
            "direction":"dst", "ignore":"alerts", "evidence_type":"HTTP_TRAFFIC",
        }
        for index, (kind, value, label) in enumerate([
            ("organization", "google", "Organization"),
            ("mac", "aa:bb:cc:dd:ee:ff", "MAC address"),
            ("uri", "/", "Request URI"),
        ]):
            selects.nth(0).select_option(kind)
            editor.locator("input[list]").fill(value)
            if kind == "uri":
                assert "ALL hosts" in editor.locator(".whitelist-rule-hint").inner_text()
            editor.get_by_role("button", name="Add rule", exact=True).click()
            page.wait_for_function("count => window.whitelistChanges.length === count", arg=index * 2 + 2)
            saved = page.evaluate("window.whitelistChanges.at(-1)")
            assert saved["rule_type"] == kind and saved["evidence_type"] == ""
            page.evaluate("""({saved,label}) => {
                byId('whitelists').classList.add('active');
                state.whitelists.rules = [{...saved, type:label, managed:true}];
                state.whitelists.total = 1; renderWhitelists();
            }""", {"saved":saved, "label":label})
            page.locator("#whitelists-table").get_by_role("button", name="Remove", exact=True).click()
            page.wait_for_function("count => window.whitelistChanges.length === count", arg=index * 2 + 3)
            removed = page.evaluate("window.whitelistChanges.at(-1)")
            assert removed["action"] == "remove" and removed["rule_type"] == kind
        selects.nth(0).select_option("domain")
        assert selects.nth(2).input_value() == "alerts"
        assert errors == []
        browser.close()


@pytest.mark.parametrize("theme,width", [("light", 1600), ("dark", 900)])
def test_compact_history_and_shared_network_scope_in_tab_filters(theme: str, width: int) -> None:
    """Keep history quiet and move the same network controls between tab menus.

    Parameters:
        theme: Browser color theme.
        width: Desktop or compact viewport.
    """
    _factory = ModuleFactory()
    playwright = pytest.importorskip("playwright.sync_api")
    assets = Path("modules/web_interface")
    errors: list[str] = []

    def respond(route: Any) -> None:
        """Serve local assets and an isolated archive catalog.

        Parameters:
            route: Intercepted browser request.
        """
        path = urlparse(route.request.url).path
        if path in {"/", "/app.js", "/style.css"}:
            route.fulfill(path=str(assets / ("index.html" if path == "/" else path[1:])))
        elif path == "/api/archives":
            route.fulfill(json={"items":[{"id":"detections-2026-10.sqlite", "size_bytes":1048576,
                "start_time":1790812800, "end_time":1793491199}]})
        else:
            route.fulfill(status=503, json={"error":"Isolated header fixture"})

    with playwright.sync_playwright() as engine:
        browser = engine.chromium.launch(channel="chrome", headless=True)
        try:
            page = browser.new_page(viewport={"width":width,"height":1100})
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", respond)
            page.goto("http://slips.test/")
            page.wait_for_function("() => state.requests.size === 0")
            page.evaluate("""async theme => {
                clearTimeout(state.timer); clearTimeout(state.statusTimer); clearInterval(state.titleTimer);
                setTheme(theme); await loadArchiveCatalog();
                updateNetworkFilterAvailability({input_type:'interface', network_filter_supported:true,
                    current_network_start:100, network_scope_version:3});
                updateDeviceViewAvailability({device_view_supported:true});
                byId('evidence-range').value='7d'; byId('evidence-threat').value='low_or_more';
                byId('evidence-view').value='host';
            }""", theme)
            assert page.locator("#device-view").count() == 0
            assert page.locator(".topbar #network-filter").count() == 0
            history = page.get_by_role("combobox", name="Detection history source")
            bounds = history.bounding_box()
            assert bounds and bounds["width"] <= 180 and bounds["height"] <= 28
            assert history.locator("option").first.inner_text() == "History · Active"
            assert page.locator(".topbar-actions > :last-child").get_attribute("class") == "run-state"
            assert page.locator(".run-state > :last-child").get_attribute("class") == "run-state-meta"
            status = page.locator("#overview-status").bounding_box()
            overview_filter = page.locator("#overview-filter-button").bounding_box()
            assert status and overview_filter
            assert status["x"] + status["width"] - overview_filter["x"] - overview_filter["width"] < 40
            assert page.locator("#overview-filter-button").evaluate(
                "node => node.parentElement.classList.contains('overview-status-actions')"
            )
            checked = True
            for tab in ("overview", "alerts", "evidence", "hosts", "p2p", "p2p-graph", "firewall", "arp-poisoning"):
                page.evaluate("tab => {switchTab(tab); clearTimeout(state.timer);}", tab)
                if tab in {"firewall", "arp-poisoning"}:
                    page.locator(f"#{tab}-stats").evaluate("node => node.hidden=false")
                button = page.locator(f"#{tab}-filter-button")
                button.click()
                popup = page.locator(f"#{tab}-filter-popup")
                assert popup.is_visible()
                checkbox = popup.get_by_label("Current network only", exact=True)
                assert checkbox.is_checked() is checked
                checkbox.set_checked(not checked)
                checked = not checked
                assert page.evaluate("state.networkOnly") is checked
                assert page.evaluate("rangeQuery('evidence').has('network')") is checked
                assert page.locator("#evidence-range").input_value() == "7d"
                assert page.locator("#evidence-threat").input_value() == "low_or_more"
                assert page.locator("#evidence-view").input_value() == "host"
                page.keyboard.press("Escape")
            page.evaluate("""() => {
                switchTab('hosts'); byId('host-detail-view').hidden=false;
                byId('hosts-list-view').hidden=true; syncFilterPopups();
            }""")
            page.locator("#host-filter-button").click()
            host_filters = page.locator("#host-filter-popup")
            assert host_filters.locator("#network-filter").is_visible()
            assert host_filters.locator("#host-range").is_visible()
            assert host_filters.locator(".excluded-visibility-toggle").is_visible()
            assert page.locator("#host-detail-view .compact-toolbar > #host-range").count() == 0
            assert page.locator("#host-detail-view .compact-toolbar > .excluded-visibility-toggle").count() == 0
            host_filters.locator("#host-range").select_option("7d")
            assert page.locator("#host-filter-summary").inner_text().startswith("7 days")
            host_filters.locator(".excluded-visibility-toggle").click()
            assert page.evaluate("state.hideExcluded") is False
            page.keyboard.press("Escape")
            page.evaluate("() => {closeHost(); switchTab('overview');}")
            page.locator("#overview-filter-button").click()
            assert page.locator("#overview-filter-popup #network-filter").is_visible()
            page.keyboard.press("Escape")
            page.evaluate("""() => updateNetworkFilterAvailability({input_type:'interface',
                network_filter_supported:true, current_network_start:100, current_networks:[
                {interface:'eth0',network_id:'uplink',name:'Stratoguest',connected:true,host_ip:'192.168.1.170'},
                {interface:'wlan0',network_id:'ap',name:'slips_wifi',connected:true,host_ip:'192.168.12.1'}]})""")
            page.locator("#overview-filter-button").click()
            page.locator("#network-selection").select_option("ap")
            page.locator("#interface-selection").select_option("wlan0")
            assert page.evaluate("state.networkSelection") == "ap"
            page.keyboard.press("Escape")
            page.evaluate("() => switchTab('evidence')")
            page.locator("#evidence-filter-button").click()
            assert page.locator("#network-selection").input_value() == "ap"
            assert page.locator("#interface-selection").input_value() == "wlan0"
            artifact = Path("output/compact-header-validation")
            artifact.mkdir(parents=True, exist_ok=True)
            page.screenshot(path=str(artifact / f"{theme}-{width}-filters.png"))
            page.keyboard.press("Escape")
            page.screenshot(path=str(artifact / f"{theme}-{width}.png"))
            page.evaluate("""() => {
                byId('evidence-scored-only').checked=true;
                byId('evidence-link').value='linked';
                state.rangeChoices.add('evidence-range');
                state.hideExcluded=false;
                saveViewPreferences();
            }""")
            page.reload()
            page.wait_for_function("() => state.requests.size === 0")
            page.evaluate("""() => updateNetworkFilterAvailability({input_type:'interface',
                network_filter_supported:true, current_network_start:100, current_networks:[
                {interface:'eth0',network_id:'uplink',name:'Stratoguest',connected:true,host_ip:'192.168.1.170'},
                {interface:'wlan0',network_id:'ap',name:'slips_wifi',connected:true,host_ip:'192.168.12.1'}]})""")
            assert page.locator("#evidence-range").input_value() == "7d"
            assert page.locator("#evidence-threat").input_value() == "low_or_more"
            assert page.locator("#evidence-view").input_value() == "host"
            assert page.locator("#evidence-scored-only").is_checked()
            assert page.locator("#evidence-link").input_value() == "linked"
            assert page.evaluate("state.hideExcluded") is False
            assert page.locator("#network-selection").input_value() == "ap"
            assert page.locator("#interface-selection").input_value() == "wlan0"
            assert not errors, errors
        finally:
            browser.close()
