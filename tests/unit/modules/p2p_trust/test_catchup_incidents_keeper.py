"""Unit tests of CatchupIncidentsKeeper, the sqlite db of the p2p catch-up."""

import time
from dataclasses import replace
from pathlib import Path

import pytest

from modules.p2p_trust.catchup_incidents_keeper import CatchupIncidentsKeeper
from modules.p2p_trust.catchup_settings import CatchupSettings
from tests.module_factory import ModuleFactory
from tests.unit.modules.p2p_trust.catchup_test_helpers import (
    NETWORK_ID,
    build_incident,
    create_incidents_keeper,
)


def test_web_counts_own_incidents_separately_and_lists_imported_first(
    tmp_path: Path,
) -> None:
    """Our own incidents don't push imported ones out of the web page."""
    _factory = ModuleFactory()
    keeper = create_incidents_keeper(tmp_path)
    for index in range(4):
        assert keeper.store_incident(
            build_incident("me", incident=f"own-{index}", threat=4)
        )
    assert keeper.store_incident(
        build_incident("other", incident="remote", threat=1), "signed", "relay"
    )

    web_data = CatchupIncidentsKeeper.read_incidents_for_web(
        keeper.path, NETWORK_ID, limit=1
    )
    assert web_data["local_total"] == 4
    assert web_data["imported_total"] == 1
    assert web_data["incidents"][0]["incident"] == "remote"
    assert not web_data["transfers"]

    # our own incidents are still sent to the peers that ask for them
    request = {
        "network": NETWORK_ID,
        "nonce": "a" * 32,
        "lane": "fresh",
        "since": time.time() - 3600,
    }
    page = keeper.get_page_of_incidents(request, "me", "requester")
    own_incidents_in_page = [
        item for item in page["items"] if item["record"]["author"] == "me"
    ]
    assert len(own_incidents_in_page) == 4


@pytest.mark.parametrize(
    "bad_fields",
    [
        pytest.param({"last_seen": float("nan")}, id="nan_timestamp"),
        pytest.param({"last_seen": time.time() + 900}, id="seen_in_future"),
        pytest.param({"target": "224.0.0.251"}, id="multicast_target"),
        pytest.param({"target": "255.255.255.255"}, id="broadcast_target"),
        pytest.param({"expires": time.time() + 86400}, id="fresh_too_long"),
        pytest.param({"confidence": 2}, id="confidence_above_1"),
        pytest.param({"revision": -1}, id="negative_revision"),
        pytest.param({"state": "resolved"}, id="unknown_state"),
        pytest.param({"description": "x" * 9000}, id="record_too_big"),
    ],
)
def test_store_incident_rejects_invalid_records(
    tmp_path: Path, bad_fields: dict
) -> None:
    """A record with a wrong or oversized field is never stored."""
    _factory = ModuleFactory()
    keeper = create_incidents_keeper(tmp_path)

    assert not keeper.store_incident(build_incident(**bad_fields))

    web_data = CatchupIncidentsKeeper.read_incidents_for_web(
        keeper.path, NETWORK_ID
    )
    assert web_data["total"] == 0


@pytest.mark.parametrize("proto", ["icmp", 58])
def test_long_icmp_connections_are_not_stored(
    tmp_path: Path, proto: str | int
) -> None:
    """Long ICMP "connections" of peers and of ours are skipped."""
    _factory = ModuleFactory()
    keeper = create_incidents_keeper(tmp_path)

    assert not keeper.store_incident(
        build_incident(evidence_type="LONG_CONNECTION", proto=proto),
        "signed",
        "peer",
    )
    keeper.store_own_evidence_as_incident(
        {
            "evidence_type": "LONG_CONNECTION",
            "proto": proto,
            "threat_level": "low",
            "confidence": 0.02,
            "timestamp": time.time(),
            "attacker": {"value": "192.0.2.50"},
            "id": "icmp-duration",
        },
        NETWORK_ID,
        "me",
    )
    web_data = CatchupIncidentsKeeper.read_incidents_for_web(
        keeper.path, NETWORK_ID
    )
    assert web_data["total"] == 0

    # other ICMP evidence is fine
    assert keeper.store_incident(
        build_incident(evidence_type="ICMP_SWEEP", proto=proto),
        "signed",
        "peer",
    )


def test_withdrawal_survives_restart_and_old_revision_is_rejected(
    tmp_path: Path,
) -> None:
    """Sending the old revision again can't bring back a withdrawn incident."""
    _factory = ModuleFactory()
    keeper = create_incidents_keeper(tmp_path)
    original = build_incident()
    assert keeper.store_incident(original, "signed", "relay-a")
    assert not keeper.store_incident(original, "signed", "relay-b")
    withdrawn = {**original, "state": "withdrawn", "revision": 2}
    assert keeper.store_incident(withdrawn, "withdrawal", "relay-b")

    keeper_after_restart = CatchupIncidentsKeeper(keeper.path, keeper.settings)

    assert not keeper_after_restart.store_incident(
        original, "signed", "relay-a"
    )
    web_data = CatchupIncidentsKeeper.read_incidents_for_web(
        keeper_after_restart.path, NETWORK_ID
    )
    assert web_data["total"] == 1
    stored_incident = web_data["incidents"][0]
    assert stored_incident["state"] == "withdrawn"
    assert stored_incident["author"] == "origin"
    assert stored_incident["via"] == "relay-b"


def test_pages_send_highest_threat_first_and_skip_incidents_added_later(
    tmp_path: Path,
) -> None:
    """An incident stored between 2 pages doesn't change the second page."""
    _factory = ModuleFactory()
    keeper = create_incidents_keeper(
        tmp_path, replace(CatchupSettings(), page_records=1)
    )
    assert keeper.store_incident(build_incident(incident="low", threat=1))
    assert keeper.store_incident(build_incident(incident="critical", threat=4))
    request = {
        "network": NETWORK_ID,
        "nonce": "a" * 32,
        "lane": "fresh",
        "since": time.time() - 3600,
    }

    first_page = keeper.get_page_of_incidents(request, "origin", "receiver")
    assert first_page["items"][0]["record"]["incident"] == "critical"
    assert first_page["more"]

    assert keeper.store_incident(build_incident(incident="new", threat=4))
    second_page = keeper.get_page_of_incidents(
        {**request, "after": first_page["cursor"]}, "origin", "receiver"
    )
    assert second_page["items"][0]["record"]["incident"] == "low"
    assert not second_page["more"]


def test_expired_incidents_are_sent_only_in_history_pages(
    tmp_path: Path,
) -> None:
    """A 2 days old incident is kept as history, never as a fresh warning."""
    _factory = ModuleFactory()
    keeper = create_incidents_keeper(tmp_path)
    two_days_ago = time.time() - 2 * 86400
    old_incident = build_incident(
        first_seen=two_days_ago - 86400,
        last_seen=two_days_ago,
        expires=two_days_ago + 900,
    )
    assert keeper.store_incident(old_incident, "signature", "peer")
    request = {
        "network": NETWORK_ID,
        "nonce": "b" * 32,
        "since": time.time() - 7 * 86400,
        "lane": "fresh",
    }

    fresh_page = keeper.get_page_of_incidents(request, "peer")
    history_page = keeper.get_page_of_incidents(
        {**request, "lane": "history"}, "peer"
    )

    assert fresh_page["items"] == []
    assert (
        history_page["items"][0]["record"]["last_seen"]
        == old_incident["last_seen"]
    )
    web_data = CatchupIncidentsKeeper.read_incidents_for_web(
        keeper.path, NETWORK_ID
    )
    assert web_data["incidents"][0]["expired"]


def test_full_db_rejects_new_incidents_but_accepts_newer_revisions(
    tmp_path: Path,
) -> None:
    """A full db keeps what it has, so a withdrawal of it still gets in."""
    _factory = ModuleFactory()
    keeper = create_incidents_keeper(
        tmp_path, replace(CatchupSettings(), max_records=1)
    )
    first_incident = build_incident()
    assert keeper.store_incident(first_incident)

    assert not keeper.store_incident(build_incident(incident="another"))
    assert keeper.store_incident(
        {**first_incident, "state": "withdrawn", "revision": 2}
    )
    assert not keeper.store_incident(first_incident)


def test_own_evidence_is_grouped_in_one_incident_that_only_we_can_withdraw(
    tmp_path: Path,
) -> None:
    """Evidence that came from a peer is never stored as our own incident."""
    _factory = ModuleFactory()
    keeper = create_incidents_keeper(tmp_path)
    evidence = {
        "id": "e1",
        "timestamp": time.time() - 10,
        "attacker": {"value": "192.0.2.50"},
        "evidence_type": "UNKNOWN_PORT",
        "threat_level": "high",
        "confidence": 1,
    }

    def read_stored_incidents() -> dict:
        return CatchupIncidentsKeeper.read_incidents_for_web(
            keeper.path, NETWORK_ID
        )

    keeper.store_own_evidence_as_incident(
        {**evidence, "peer_report": {"peer_id": "other"}}, NETWORK_ID, "me"
    )
    assert read_stored_incidents()["total"] == 0

    # the same behaviour seen twice is 1 incident with count 2
    keeper.store_own_evidence_as_incident(evidence, NETWORK_ID, "me")
    keeper.store_own_evidence_as_incident(
        {**evidence, "id": "e2", "timestamp": time.time() - 5},
        NETWORK_ID,
        "me",
    )
    web_data = read_stored_incidents()
    assert web_data["total"] == 1
    assert web_data["incidents"][0]["count"] == 2

    keeper.withdraw_own_incidents("other", {"e2"})
    assert read_stored_incidents()["incidents"][0]["state"] == "observed"
    keeper.withdraw_own_incidents("me", {"e2"})
    assert read_stored_incidents()["incidents"][0]["state"] == "withdrawn"
