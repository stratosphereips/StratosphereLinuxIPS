"""Unit tests of CatchupExchanger, which asks peers for missed incidents."""

import json
import sqlite3
import time
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from modules.p2p_trust.catchup_exchanger import (
    CatchupExchanger,
    build_network_id_from_gateway,
    summarize_catchup_message,
)
from modules.p2p_trust.catchup_incidents_keeper import CatchupIncidentsKeeper
from tests.module_factory import ModuleFactory
from tests.unit.modules.p2p_trust.catchup_test_helpers import (
    NETWORK_ID,
    build_incident,
    create_incidents_keeper,
)


@pytest.mark.parametrize(
    "message_type, expected_incidents",
    [("catchup_request", 0), ("catchup_page", 50)],
)
def test_message_summary_has_no_signatures_or_descriptions(
    message_type: str, expected_incidents: int
) -> None:
    """The summary we log keeps the header and at most 50 short incidents."""
    _factory = ModuleFactory()
    message = {
        "message_type": message_type,
        "network": NETWORK_ID,
        "lane": "history",
        "nonce": "a" * 32,
        "since": 123,
    }
    if message_type == "catchup_page":
        message["items"] = [
            {
                "record": build_incident(description="private packet body"),
                "seal": "signature-envelope",
            }
            for _ in range(60)
        ]

    summary = summarize_catchup_message(message)

    assert summary["nonce"] == "a" * 32
    assert summary["since"] == 123
    assert len(summary["incidents"]) == expected_incidents
    assert "signature-envelope" not in json.dumps(summary)
    assert "private packet body" not in json.dumps(summary)
    if expected_incidents:
        assert (
            summary["incidents"][0]["evidence_type"] == "HORIZONTAL_PORT_SCAN"
        )


def test_page_is_imported_only_when_verified_and_from_the_asked_peer(
    tmp_path: Path,
) -> None:
    """
    Unverified pages, pages of another network or of a peer we didn't ask are
    dropped.
    """
    _factory = ModuleFactory()
    keeper = create_incidents_keeper(tmp_path)
    send_to_peer = Mock()
    exchanger = CatchupExchanger(
        keeper, lambda: NETWORK_ID, lambda: "me", send_to_peer
    )
    exchanger.update_peer_connection("other", True, True)
    exchanger.run_one_transfer_step()
    our_request = send_to_peer.call_args.args[1]
    page = {
        **our_request,
        "message_type": "catchup_page",
        "items": [
            {
                "record": build_incident(),
                "seal": "signed",
                "verified_author": "origin",
            }
        ],
        "cursor": 1,
        "upto": 1,
        "more": False,
        "generation": "source",
    }

    def count_stored_incidents() -> int:
        return CatchupIncidentsKeeper.read_incidents_for_web(
            keeper.path, NETWORK_ID
        )["total"]

    exchanger.handle_catchup_message("other", page)
    exchanger.handle_catchup_message(
        "other", {**page, "verified": True, "network": "gateway:bb"}
    )
    exchanger.handle_catchup_message("attacker", {**page, "verified": True})
    assert count_stored_incidents() == 0

    exchanger.handle_catchup_message("other", {**page, "verified": True})
    assert count_stored_incidents() == 1
    assert keeper.get_transfer_state(NETWORK_ID, "other")["lane"] == "history"
    # the only msg we sent is our request, the pages got no answer
    assert send_to_peer.call_count == 1


def test_network_id_differs_per_subnet_and_is_empty_without_gateway() -> None:
    """
    2 subnets behind the same router are 2 networks, no router means no
    network.
    """
    _factory = ModuleFactory()
    network_state = {
        "connected": True,
        "gateway_mac": "a2:b:c:d:e:f",
        "local_network": "192.168.1.1/24",
    }

    assert (
        build_network_id_from_gateway(network_state)
        == "gateway:a2:0b:0c:0d:0e:0f|192.168.1.0/24"
    )
    assert build_network_id_from_gateway(
        {**network_state, "local_network": "192.168.2.0/24"}
    ) != build_network_id_from_gateway(network_state)
    assert (
        build_network_id_from_gateway({**network_state, "connected": False})
        == ""
    )
    assert (
        build_network_id_from_gateway({**network_state, "gateway_mac": ""})
        == ""
    )


def test_changing_network_forgets_peers_and_reports_the_network_we_left(
    tmp_path: Path,
) -> None:
    """Peers of the old network are not asked for incidents in the new one."""
    _factory = ModuleFactory()
    current_network = ["gateway:aa"]
    on_network_left = Mock()
    exchanger = CatchupExchanger(
        create_incidents_keeper(tmp_path),
        lambda: current_network[0],
        lambda: "me",
        Mock(),
        on_network_left=on_network_left,
    )
    exchanger.run_one_transfer_step()
    exchanger.update_peer_connection("old-peer", True, True)

    current_network[0] = "gateway:bb"
    exchanger.next_step_time = 0
    exchanger.run_one_transfer_step()

    on_network_left.assert_called_once_with("gateway:aa")
    assert exchanger.connected_peers == {}


def test_reconnected_peer_is_asked_again_only_after_cooldown(
    tmp_path: Path,
) -> None:
    """
    A peer that reconnects fast waits 60s, then we continue from where we
    stopped.
    """
    _factory = ModuleFactory()
    keeper = create_incidents_keeper(tmp_path)
    now = time.time()
    keeper.store_transfer_state(
        NETWORK_ID,
        "peer",
        {
            "state": "complete",
            "started": now,
            "history_cursor": 17,
            "generation": "g",
        },
    )
    send_to_peer = Mock()
    exchanger = CatchupExchanger(
        keeper, lambda: NETWORK_ID, lambda: "me", send_to_peer
    )
    exchanger.update_peer_connection("peer", True, True)

    exchanger.run_one_transfer_step()
    send_to_peer.assert_not_called()

    with patch(
        "modules.p2p_trust.catchup_exchanger.time.time", return_value=now + 61
    ):
        exchanger.next_step_time = 0
        exchanger.run_one_transfer_step()
    request = send_to_peer.call_args.args[1]
    assert request["message_type"] == "catchup_request"
    assert request["lane"] == "fresh"
    assert request["since_seq"] == 17


def test_stored_observation_missing_a_field_is_skipped(tmp_path: Path) -> None:
    """A broken row in the validator db must not stop the import."""
    _factory = ModuleFactory()
    keeper = create_incidents_keeper(tmp_path)
    exchanger = CatchupExchanger(
        keeper, lambda: NETWORK_ID, lambda: "me", Mock()
    )
    validator_db = sqlite3.connect(":memory:")
    validator_db.row_factory = sqlite3.Row
    validator_db.execute(
        "CREATE TABLE observations (record_id, observed_at, data)"
    )
    # no id, target or score
    validator_db.execute(
        "INSERT INTO observations VALUES (?, ?, ?)",
        ("broken", time.time(), json.dumps({"network_id": NETWORK_ID})),
    )
    validator = Mock()
    validator.connect.return_value = validator_db

    exchanger.import_own_past_observations(validator)

    stored = CatchupIncidentsKeeper.read_incidents_for_web(
        keeper.path, NETWORK_ID
    )
    assert stored["total"] == 0


def test_page_item_whose_record_is_not_a_dict_is_skipped(
    tmp_path: Path,
) -> None:
    """A peer can send anything as a record, it must not raise."""
    _factory = ModuleFactory()
    exchanger = CatchupExchanger(
        create_incidents_keeper(tmp_path),
        lambda: NETWORK_ID,
        lambda: "me",
        Mock(),
    )
    valid_item = {
        "record": build_incident(),
        "seal": "signed",
        "verified_author": "origin",
    }

    accepted, skipped = exchanger._store_incidents_of_page(
        "other", [{"record": "x"}, valid_item]
    )

    assert (accepted, skipped) == (1, 1)


def _freeze_exchanger_clocks(
    monkeypatch: pytest.MonkeyPatch, seconds_passed: list[float]
) -> None:
    """Makes the exchanger see seconds_passed[0] seconds since the test began,
    so we can move time forward without sleeping."""
    start = time.time()
    monkeypatch.setattr(
        "modules.p2p_trust.catchup_exchanger.time.time",
        lambda: start + seconds_passed[0],
    )
    monkeypatch.setattr(
        "modules.p2p_trust.catchup_exchanger.time.monotonic",
        lambda: seconds_passed[0],
    )


def test_unanswered_page_is_asked_again_ten_times_two_seconds_apart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A peer that never answers gets the same request 11 times in total,
    then the transfer pauses and we stop asking."""
    _factory = ModuleFactory()
    seconds_passed = [0.0]
    _freeze_exchanger_clocks(monkeypatch, seconds_passed)
    keeper = create_incidents_keeper(tmp_path)
    send_to_peer = Mock()
    exchanger = CatchupExchanger(
        keeper, lambda: NETWORK_ID, lambda: "me", send_to_peer
    )
    exchanger.update_peer_connection("other", True, True)
    exchanger.run_one_transfer_step()
    assert send_to_peer.call_count == 1

    for retry_number in range(1, 11):
        seconds_passed[0] = retry_number * 2 - 0.25
        exchanger.run_one_transfer_step()
        assert send_to_peer.call_count == retry_number
        seconds_passed[0] = retry_number * 2
        exchanger.run_one_transfer_step()
        assert send_to_peer.call_count == retry_number + 1
        transfer = keeper.get_transfer_state(NETWORK_ID, "other")
        assert transfer["state"] == "receiving"

    sent_requests = [call.args[1] for call in send_to_peer.call_args_list]
    assert sent_requests == [sent_requests[0]] * 11

    seconds_passed[0] = 22
    exchanger.run_one_transfer_step()
    paused_transfer = keeper.get_transfer_state(NETWORK_ID, "other")
    assert paused_transfer["state"] == "partial"
    assert not paused_transfer["waiting"]
    assert "10 retries, 2 seconds apart" in paused_transfer["pause_reason"]

    seconds_passed[0] = 100
    exchanger.run_one_transfer_step()
    assert send_to_peer.call_count == 11


@pytest.mark.parametrize("unanswered_requests", [1, 4, 10])
def test_late_answer_continues_the_transfer_and_resets_the_retries(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    unanswered_requests: int,
) -> None:
    """A page that arrives after some retries is imported once, and the next
    page starts with a fresh retry count."""
    _factory = ModuleFactory()
    seconds_passed = [0.0]
    _freeze_exchanger_clocks(monkeypatch, seconds_passed)
    keeper = create_incidents_keeper(tmp_path)
    send_to_peer, on_incident_imported = Mock(), Mock()
    exchanger = CatchupExchanger(
        keeper,
        lambda: NETWORK_ID,
        lambda: "me",
        send_to_peer,
        on_incident_imported,
    )
    exchanger.update_peer_connection("other", True, True)
    exchanger.run_one_transfer_step()
    for retry_number in range(1, unanswered_requests + 1):
        seconds_passed[0] = retry_number * 2
        exchanger.run_one_transfer_step()

    our_request = send_to_peer.call_args.args[1]
    page = {
        **our_request,
        "message_type": "catchup_page",
        "verified": True,
        "items": [
            {
                "record": build_incident(),
                "seal": "signed",
                "verified_author": "origin",
            }
        ],
        "cursor": 1,
        "upto": 1,
        "more": False,
        "generation": "source",
    }
    exchanger.handle_catchup_message("other", page)
    exchanger.handle_catchup_message("other", page)
    on_incident_imported.assert_called_once()
    assert keeper.get_transfer_state(NETWORK_ID, "other")["retries"] == 0

    seconds_passed[0] += 0.5
    exchanger.run_one_transfer_step()
    history_request = send_to_peer.call_args.args[1]
    assert history_request["lane"] == "history"
    assert keeper.get_transfer_state(NETWORK_ID, "other")["retries"] == 1

    exchanger.handle_catchup_message(
        "other",
        {
            **page,
            **history_request,
            "message_type": "catchup_page",
            "items": [],
        },
    )
    assert keeper.get_transfer_state(NETWORK_ID, "other")["state"] == (
        "complete"
    )
    stored_incidents = CatchupIncidentsKeeper.read_incidents_for_web(
        keeper.path, NETWORK_ID
    )
    assert stored_incidents["total"] == 1


def test_transfer_pauses_when_it_reaches_the_download_limit(
    tmp_path: Path,
) -> None:
    """Retries never let a transfer download more than
    initial_transfer_mib."""
    _factory = ModuleFactory()
    keeper = create_incidents_keeper(tmp_path)
    send_to_peer = Mock()
    exchanger = CatchupExchanger(
        keeper, lambda: NETWORK_ID, lambda: "me", send_to_peer
    )
    exchanger.update_peer_connection("other", True, True)
    exchanger.run_one_transfer_step()
    transfer = keeper.get_transfer_state(NETWORK_ID, "other")
    transfer["bytes"] = 2 * 1048576 - 1
    keeper.store_transfer_state(NETWORK_ID, "other", transfer)

    exchanger.handle_catchup_message(
        "other",
        {
            **send_to_peer.call_args.args[1],
            "message_type": "catchup_page",
            "verified": True,
            "items": [],
            "cursor": 1,
            "upto": 1,
            "more": True,
            "generation": "source",
        },
    )
    paused_transfer = keeper.get_transfer_state(NETWORK_ID, "other")
    assert paused_transfer["state"] == "partial"
    assert "download budget" in paused_transfer["pause_reason"]
