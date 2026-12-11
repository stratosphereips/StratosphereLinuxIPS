"""Asks the peers of the local network for the incidents we missed while
we were offline, and answers the peers that ask us."""

import ipaddress
import json
import secrets
import time
from typing import Any, Callable

from modules.p2p_trust.catchup_incidents_keeper import (
    BYTES_PER_MIB,
    SECONDS_PER_DAY,
    CatchupIncidentsKeeper,
)
from modules.p2p_trust.trust.detector_info_validator import (
    is_unsupported_long_connection,
)
from slips_files.common.mac import classify_mac, normalize_mac

MAX_KNOWN_PEERS = 128
MAX_PENDING_REQUESTS = 32
# a peer that asks more often than this is ignored
MIN_SECONDS_BETWEEN_REQUESTS_OF_A_PEER = 0.25
# how often run_one_transfer_step() really does something
SECONDS_BETWEEN_STEPS = 0.25
SECONDS_BETWEEN_STEPS_WHEN_IDLE = 2
SECONDS_BETWEEN_DB_CLEANUPS = 60
# we wait this long for a page before asking for it again
SECONDS_TO_WAIT_FOR_A_PAGE = 2
MAX_RETRIES_OF_THE_SAME_PAGE = 10
# the first request plus its retries
MAX_REQUESTS_OF_THE_SAME_PAGE = MAX_RETRIES_OF_THE_SAME_PAGE + 1
# pause after each received page
SECONDS_BETWEEN_PAGES_OF_A_PEER = 0.35
# what sending 1 request costs from the bytes allowance
REQUEST_COST_BYTES = 1024
NONCE_LENGTH = 32
LANES = {"fresh", "history"}
# the fields of a request or a page that are safe to show in the web
# interface. the records and their signatures are not copied.
SUMMARIZED_MESSAGE_FIELDS = (
    "message_type",
    "network",
    "lane",
    "nonce",
    "since",
    "after",
    "cursor",
    "more",
    "requested_since",
)
SUMMARIZED_INCIDENT_FIELDS = (
    "target",
    "evidence_type",
    "author",
    "state",
    "last_seen",
)
MAX_SUMMARIZED_INCIDENTS = 50
# verdicts of the validator that mean our evidence was wrong
REJECTING_VERDICTS_SQL = "SELECT DISTINCT record_id FROM reviews WHERE verdict IN ('false_positive','expected_behavior','true_negative','conflict') LIMIT 10000"


def summarize_catchup_message(message: dict[str, Any]) -> dict[str, Any]:
    """
    Returns a small copy of a catchup_request or catchup_page for the logs
    and the web interface: the header fields, the number of records and a
    few fields of the first 50 incidents. signatures are left out.
    """
    items = message.get("items", [])
    items = items if isinstance(items, list) else []
    summary = {key: message.get(key) for key in SUMMARIZED_MESSAGE_FIELDS}
    summary["records"] = len(items)
    summary["incidents"] = [
        {
            key: str(item["record"].get(key, ""))[:256]
            for key in SUMMARIZED_INCIDENT_FIELDS
        }
        for item in items[:MAX_SUMMARIZED_INCIDENTS]
        if isinstance(item, dict) and isinstance(item.get("record"), dict)
    ]
    return summary


def build_network_id_from_gateway(state: dict[str, Any]) -> str:
    """
    Returns "gateway:<mac of the router>|<subnet>" which is how catch-up
    tells networks apart, so incidents of the office are not mixed with
    the ones of home. state is the network state dict stored in the db.
    Returns "" when we are not connected, or the gateway mac or the subnet
    is unknown.
    """
    gateway_mac = normalize_mac(state.get("gateway_mac"))
    if not state.get("connected") or not _is_real_mac(gateway_mac):
        return ""
    try:
        subnet = str(
            ipaddress.ip_network(state["local_network"], strict=False)
        )
    except (KeyError, TypeError, ValueError):
        return ""
    return f"gateway:{gateway_mac}|{subnet}"


def _is_real_mac(mac: str) -> bool:
    return classify_mac(mac) in {
        "locally_administered",
        "universally_administered",
    }


class CatchupExchanger:
    """
    Exchanges catchup_request and catchup_page messages with the peers of
    the network we are connected to. It asks each peer for the incidents
    it has, page by page, and answers the requests of the other peers.

    A transfer with a peer has 2 parts ("lanes"): first "fresh", the
    incidents that are still valid warnings, then "history", the older
    ones of the last history_days.

    Why we need it:
        - reports are only sent to the peers that are online. a laptop
          that joins the network later would never hear about an attacker
          that was reported 10 minutes ago.
        - what we receive is old, so it is only stored in the
          CatchupIncidentsKeeper. it is not replayed as new evidence and
          it does not change the trust of the peer that delivered it.
        - 1 peer should not be able to use all our bandwidth or disk, so
          every step here is limited (pages, bytes per second, retries).

    How we use it:
        - P2PTrust creates it in _configure() when local_p2p.catch_up is
          enabled, and calls run_one_transfer_step() in every loop of
          main(). each call sends at most 1 page and 1 request per peer.
        - GoDirector calls update_peer_connection() when a peer connects
          or leaves, and handle_catchup_message() for every catchup_request
          and catchup_page that pigeon receives.
        - it never talks to pigeon itself. it uses the send_to_peer
          callback, and get_network / get_own_id to ask P2PTrust where and
          who we are.
        - on_incident_imported(peer, record) is called for each accepted
          incident of a peer. on_network_left(network) is called when we
          move to another network.
    """

    def __init__(
        self,
        incidents_keeper: CatchupIncidentsKeeper,
        get_network: Callable[[], str],
        get_own_id: Callable[[], str],
        send_to_peer: Callable[[str, dict[str, Any]], None],
        on_incident_imported: (
            Callable[[str, dict[str, Any]], None] | None
        ) = None,
        on_network_left: Callable[[str], None] | None = None,
    ) -> None:
        self.incidents_keeper = incidents_keeper
        self.settings = incidents_keeper.settings
        self.get_network = get_network
        self.get_own_id = get_own_id
        self.send_to_peer = send_to_peer
        self.on_incident_imported = on_incident_imported
        self.on_network_left = on_network_left
        # peer id -> True if the peer supports catch-up
        self.connected_peers: dict[str, bool] = {}
        # peer id -> the last catchup_request it sent that we didn't
        # answer yet
        self.pending_requests: dict[str, dict[str, Any]] = {}
        # the network we were in during the last step
        self.current_network = ""
        # how many bytes we can send right now. it is refilled with
        # transfer_kib_per_second and never goes above the max.
        self.max_bytes_allowance = max(
            self.settings.transfer_kib_per_second * 1024.0,
            self.settings.page_bytes * 3.0,
        )
        self.bytes_allowance = self.max_bytes_allowance
        # these 3 use time.monotonic()
        self.last_allowance_refill = time.monotonic()
        self.last_db_cleanup = 0.0
        self.next_step_time = 0.0
        # peer id -> time.monotonic() of its last accepted request
        self.last_request_times: dict[str, float] = {}
        # (observed_at, record_id) of the last observation of the
        # validator that import_own_past_observations() went through
        self.own_observations_cursor = (
            time.time() - self.settings.history_days * SECONDS_PER_DAY,
            "",
        )

    def update_peer_connection(
        self, peer: str, connected: bool, supported: bool
    ) -> None:
        """
        Called when a peer connects, leaves, or tells us again what it
        supports. supported is True when the peer knows the catch-up
        protocol. we remember at most 128 peers.
        """
        if not connected:
            self.connected_peers.pop(peer, None)
            self.pending_requests.pop(peer, None)
        elif (
            len(self.connected_peers) < MAX_KNOWN_PEERS
            or peer in self.connected_peers
        ):
            is_new_connection = peer not in self.connected_peers
            self.connected_peers[peer] = supported
            if is_new_connection:
                self.last_request_times.pop(peer, None)
                self._prepare_transfer_of_reconnected_peer(peer)
        self.next_step_time = 0

    def _prepare_transfer_of_reconnected_peer(self, peer: str) -> None:
        """
        Forgets the old transfer with this peer so a new one starts, but
        keeps the position we reached in its history. if the last transfer
        started less than reconnect_cooldown_seconds ago and is done, the
        peer has to wait for the rest of the cooldown first.
        """
        network = self.get_network()
        transfer = self.incidents_keeper.get_transfer_state(network, peer)
        seconds_since_start = time.time() - transfer.get("started", 0)
        if seconds_since_start >= self.settings.reconnect_cooldown_seconds:
            self.incidents_keeper.store_transfer_state(
                self.get_network(),
                peer,
                {
                    "history_cursor": transfer.get("history_cursor", 0),
                    "generation": transfer.get("generation", ""),
                },
            )
        elif transfer.get("state") in {"complete", "partial"}:
            transfer.update(
                state="cooldown",
                not_before=transfer.get("started", 0)
                + self.settings.reconnect_cooldown_seconds,
            )
            self.incidents_keeper.store_transfer_state(
                self.get_network(), peer, transfer
            )

    def import_own_past_observations(self, validator: Any) -> None:
        """
        Copies our own observations that the validator (ReportValidation)
        already has into the incidents keeper, 50 per call, oldest first.
        this way evidence from before catch-up was enabled can be shared.
        """
        author, network = self.get_own_id(), self.get_network()
        if not author or not self.settings.enabled:
            return
        with validator.connect() as conn:
            rows = conn.execute(
                "SELECT record_id,observed_at,data FROM observations WHERE observed_at>=? AND (observed_at>? OR record_id>?) ORDER BY observed_at,record_id LIMIT 50",
                (
                    self.own_observations_cursor[0],
                    *self.own_observations_cursor,
                ),
            ).fetchall()
        for row in rows:
            self.own_observations_cursor = (
                row["observed_at"],
                row["record_id"],
            )
            observation = json.loads(row["data"])
            if not isinstance(observation, dict):
                continue
            if not self._is_own_observation_of_network(observation, network):
                continue
            try:
                evidence = self._convert_observation_to_evidence(observation)
            except (KeyError, TypeError):
                # a stored observation that misses a field, skip it
                continue
            self.incidents_keeper.store_own_evidence_as_incident(
                evidence, network, author
            )

    @staticmethod
    def _is_own_observation_of_network(
        observation: dict[str, Any], network: str
    ) -> bool:
        """
        False when the observation came from a peer, was made in another
        network, or is a long connection that we don't share.
        """
        return not (
            observation.get("peer_id")
            or observation.get("network_id") != network
            or is_unsupported_long_connection(
                observation.get("provenance", {})
            )
        )

    def _convert_observation_to_evidence(
        self, observation: dict[str, Any]
    ) -> dict[str, Any]:
        """Returns the observation of the validator as an evidence dict."""
        details = observation.get("provenance", {})
        return {
            "id": observation["id"],
            "attacker": {"value": observation["target"]},
            "timestamp": observation["observed_at"],
            "confidence": observation["confidence"],
            "evidence_type": observation["evidence_type"],
            "threat_level": self._get_threat_level_of_score(
                observation["score"]
            ),
            "source_module": details.get("module", ""),
            "description": details.get("description", ""),
        }

    @staticmethod
    def _get_threat_level_of_score(score: float) -> str:
        if score >= 1:
            return "critical"
        if score >= 0.8:
            return "high"
        if score >= 0.5:
            return "medium"
        return "low"

    def apply_reviews(self, validator: Any) -> None:
        """
        Withdraws our incidents whose evidence was reviewed by the
        validator as a false positive, expected behavior, true negative
        or conflict.
        """
        with validator.connect() as conn:
            rows = conn.execute(REJECTING_VERDICTS_SQL).fetchall()
        self.incidents_keeper.withdraw_own_incidents(
            self.get_own_id(), {row[0] for row in rows}
        )

    def handle_catchup_message(
        self, peer: str, message: dict[str, Any]
    ) -> None:
        """
        Handles a catchup_request or a catchup_page that peer sent.
        a request is only queued here, run_one_transfer_step() answers it.
        a page is stored if it is the one we asked this peer for.
        messages about another network are ignored.
        """
        if (
            not self.settings.enabled
            or message.get("network") != self.get_network()
        ):
            return
        self.next_step_time = 0
        if message.get("message_type") == "catchup_request":
            self._queue_request_of_peer(peer, message)
            return
        if message.get("message_type") != "catchup_page" or not message.get(
            "verified"
        ):
            return
        self._import_page_of_peer(peer, message)

    def _queue_request_of_peer(
        self, peer: str, request: dict[str, Any]
    ) -> None:
        """
        Keeps the request to be answered later. a newer request of the
        same peer replaces the one that is waiting.
        """
        now = time.monotonic()
        if (
            self._is_peer_asking_too_often(peer, now)
            or len(self.pending_requests) >= MAX_PENDING_REQUESTS
        ):
            return
        if not self._is_valid_request(request):
            return
        self.last_request_times[peer] = now
        if len(self.last_request_times) > MAX_KNOWN_PEERS:
            # forget the oldest one
            self.last_request_times.pop(next(iter(self.last_request_times)))
        self.pending_requests[peer] = request

    def _is_peer_asking_too_often(self, peer: str, now: float) -> bool:
        seconds_since_last_request = now - self.last_request_times.get(
            peer, -10
        )
        return (
            seconds_since_last_request < MIN_SECONDS_BETWEEN_REQUESTS_OF_A_PEER
        )

    @staticmethod
    def _is_valid_request(request: dict[str, Any]) -> bool:
        nonce = request.get("nonce")
        return (
            isinstance(nonce, str)
            and len(nonce) == NONCE_LENGTH
            and request.get("lane") in LANES
        )

    def _import_page_of_peer(self, peer: str, page: dict[str, Any]) -> None:
        """
        Stores the incidents of a page and updates the transfer with this
        peer, so the next step knows what to ask for.
        """
        try:
            cursor, highest_seq = int(page["cursor"]), int(page["upto"])
            if cursor < 0 or highest_seq < 0:
                return
        except (KeyError, TypeError, ValueError, OverflowError):
            return
        transfer = self.incidents_keeper.get_transfer_state(
            self.get_network(), peer
        )
        if not self._is_reply_to_our_last_request(transfer, page):
            return
        items = page.get("items")
        if (
            not isinstance(items, list)
            or len(items) > self.settings.page_records
        ):
            return
        if page.get("reset"):
            self._restart_transfer(peer, transfer)
            return
        if transfer.get("generation") != page.get("generation"):
            # the peer has a new db, our position in the old one means
            # nothing now
            transfer["history_cursor"] = 0
        transfer["generation"] = page.get("generation")
        accepted, skipped = self._store_incidents_of_page(peer, items)
        self._add_page_to_transfer_counters(transfer, page, accepted, skipped)
        self._set_next_step_of_transfer(transfer, page, cursor, highest_seq)
        self.incidents_keeper.store_transfer_state(
            self.get_network(), peer, transfer
        )

    @staticmethod
    def _is_reply_to_our_last_request(
        transfer: dict[str, Any], page: dict[str, Any]
    ) -> bool:
        return (
            transfer.get("nonce") == page.get("nonce")
            and transfer.get("lane") == page.get("lane")
            and transfer.get("after", 0) == page.get("after")
            and transfer.get("state") == "receiving"
        )

    def _restart_transfer(self, peer: str, transfer: dict[str, Any]) -> None:
        """
        The peer forgot the list of incidents it was sending us. ask for
        the same lane again from the first page, with a new nonce.
        """
        transfer.update(
            after=0,
            upto=0,
            waiting=False,
            retries=0,
            nonce=secrets.token_hex(16),
        )
        self.incidents_keeper.store_transfer_state(
            self.get_network(), peer, transfer
        )

    def _store_incidents_of_page(
        self, peer: str, items: list[Any]
    ) -> tuple[int, int]:
        """
        Returns (accepted, skipped). an incident is skipped when it is
        about another network, when pigeon did not verify the signature
        of its author, or when the keeper refuses it.
        """
        accepted, skipped = 0, 0
        for item in items:
            if not isinstance(item, dict):
                continue
            record = item.get("record", {})
            if not isinstance(record, dict):
                skipped += 1
                continue
            if record.get("network") != self.get_network() or record.get(
                "author"
            ) != item.get("verified_author"):
                skipped += 1
                continue
            if self.incidents_keeper.store_incident(
                record, item.get("seal", ""), peer
            ):
                accepted += 1
                if self.on_incident_imported:
                    self.on_incident_imported(peer, record)
            else:
                skipped += 1
        return accepted, skipped

    @staticmethod
    def _add_page_to_transfer_counters(
        transfer: dict[str, Any],
        page: dict[str, Any],
        accepted: int,
        skipped: int,
    ) -> None:
        transfer["received"] = transfer.get("received", 0) + accepted
        transfer["skipped"] = transfer.get("skipped", 0) + skipped
        transfer["bytes"] = transfer.get("bytes", 0) + len(
            json.dumps(page).encode()
        )
        transfer["coverage_start"] = page.get("coverage_start")
        transfer["missing"] = transfer.get("missing", 0) + int(
            page.get("missing", 0)
        )
        transfer["waiting"] = False
        transfer["retries"] = 0
        transfer["not_before"] = time.time() + SECONDS_BETWEEN_PAGES_OF_A_PEER

    def _set_next_step_of_transfer(
        self,
        transfer: dict[str, Any],
        page: dict[str, Any],
        cursor: int,
        highest_seq: int,
    ) -> None:
        """
        Decides what to ask this peer next: the next page, the history
        lane after the fresh one, or nothing more. "partial" means we
        stopped before getting everything, "complete" that we got it all.
        """
        max_transfer_bytes = self.settings.initial_transfer_mib * BYTES_PER_MIB
        if self._is_peer_stuck_on_same_page(transfer, page, cursor):
            transfer.update(
                state="partial",
                pause_reason="The peer returned a page that did not advance.",
            )
        elif transfer["bytes"] >= max_transfer_bytes:
            transfer.update(
                state="partial",
                pause_reason="The transfer reached its download budget.",
            )
        elif page.get("more"):
            transfer.update(after=cursor, upto=highest_seq)
        elif transfer["lane"] == "fresh":
            transfer.update(lane="history", after=0, upto=0)
        else:
            transfer.update(
                state="partial" if transfer.get("missing") else "complete",
                history_cursor=highest_seq,
                after=0,
            )
            if transfer.get("missing"):
                transfer["pause_reason"] = (
                    "Some requested history was unavailable on the peer."
                )

    @staticmethod
    def _is_peer_stuck_on_same_page(
        transfer: dict[str, Any], page: dict[str, Any], cursor: int
    ) -> bool:
        """
        True when the page goes backwards, or says there is more without
        moving forward. asking again would loop forever.
        """
        asked_from = transfer.get("after", 0)
        return cursor < asked_from or (
            bool(page.get("more")) and cursor == asked_from
        )

    def run_one_transfer_step(self) -> None:
        """
        Called in every loop of P2PTrust.main(). does nothing if the last
        step was less than 0.25s ago. otherwise it answers 1 waiting
        request and asks each peer for its next page, as long as the
        bytes allowance is enough.
        """
        if not self.settings.enabled:
            return
        now = time.monotonic()
        if now < self.next_step_time:
            return
        self.next_step_time = now + SECONDS_BETWEEN_STEPS
        network = self.get_network()
        self._handle_network_change(network)
        if not network or network.startswith("run:"):
            return
        self._refill_bytes_allowance(now)
        if now - self.last_db_cleanup > SECONDS_BETWEEN_DB_CLEANUPS:
            self.incidents_keeper.delete_old_rows()
            self.last_db_cleanup = now
        if self.pending_requests and not self._answer_oldest_request():
            return
        active_transfers = self._ask_peers_for_next_pages(network)
        if not active_transfers:
            self.next_step_time = now + SECONDS_BETWEEN_STEPS_WHEN_IDLE

    def _handle_network_change(self, network: str) -> None:
        """
        The requests and peers of the network we left are useless in the
        new one. also tells P2PTrust which network we left.
        """
        if network == self.current_network:
            return
        self.pending_requests.clear()
        if self.current_network:
            if self.on_network_left:
                self.on_network_left(self.current_network)
            self.connected_peers.clear()
        self.current_network = network

    def _refill_bytes_allowance(self, now: float) -> None:
        bytes_per_second = self.settings.transfer_kib_per_second * 1024
        seconds_since_refill = now - self.last_allowance_refill
        self.bytes_allowance = min(
            self.max_bytes_allowance,
            self.bytes_allowance + seconds_since_refill * bytes_per_second,
        )
        self.last_allowance_refill = now

    def _answer_oldest_request(self) -> bool:
        """
        Sends a page to the peer that is waiting the longest.
        Returns False when this step should stop here: the request was
        wrong and is dropped, or the page costs more than the allowance
        and is tried again in the next step.
        """
        peer, request = next(iter(self.pending_requests.items()))
        try:
            page = self.incidents_keeper.get_page_of_incidents(
                request, self.get_own_id(), peer
            )
        except (KeyError, TypeError, ValueError, OverflowError):
            self.pending_requests.pop(peer, None)
            return False
        # a page is counted as 3 times its json size
        page_cost_bytes = len(json.dumps(page).encode()) * 3
        if page_cost_bytes > self.bytes_allowance:
            return False
        self.pending_requests.pop(peer, None)
        self.bytes_allowance -= page_cost_bytes
        self.send_to_peer(peer, page)
        return True

    def _ask_peers_for_next_pages(self, network: str) -> int:
        """
        Sends a catchup_request to the peers we are receiving from and
        starts new transfers, up to parallel_pages at the same time.
        Returns the number of transfers that are going on.
        """
        active_transfers = 0
        for peer, supported in self._get_peers_to_ask():
            transfer = self.incidents_keeper.get_transfer_state(network, peer)
            if not supported:
                self._mark_peer_as_unsupported(network, peer, transfer)
                continue
            if transfer.get("state") == "receiving":
                active_transfers += 1
                if self._is_waiting_for_page(transfer):
                    continue
                if self._did_peer_stop_answering(transfer):
                    transfer.update(
                        state="partial",
                        waiting=False,
                        pause_reason=(
                            "No reply after the initial request and "
                            f"{MAX_RETRIES_OF_THE_SAME_PAGE} retries, "
                            f"{SECONDS_TO_WAIT_FOR_A_PAGE} seconds apart."
                        ),
                    )
                    self.incidents_keeper.store_transfer_state(
                        network, peer, transfer
                    )
                    continue
            else:
                if not self._can_start_transfer(transfer, active_transfers):
                    continue
                transfer = self._build_new_transfer(transfer)
                active_transfers += 1
            if self.bytes_allowance < REQUEST_COST_BYTES:
                break
            self.bytes_allowance -= REQUEST_COST_BYTES
            self._send_request_for_next_page(network, peer, transfer)
        return active_transfers

    def _get_peers_to_ask(self) -> list[tuple[str, bool]]:
        """Returns max_peers of the connected peers, the ones that
        support catch-up first."""
        return sorted(
            self.connected_peers.items(),
            key=lambda peer_and_support: not peer_and_support[1],
        )[: self.settings.max_peers]

    def _mark_peer_as_unsupported(
        self, network: str, peer: str, transfer: dict[str, Any]
    ) -> None:
        if transfer.get("state") != "unsupported":
            self.incidents_keeper.store_transfer_state(
                network, peer, {"state": "unsupported"}
            )

    @staticmethod
    def _is_waiting_for_page(transfer: dict[str, Any]) -> bool:
        """
        True while we pause between 2 pages, or when the request was sent
        less than SECONDS_TO_WAIT_FOR_A_PAGE ago and the page may still
        arrive.
        """
        if time.time() < transfer.get("not_before", 0):
            return True
        return bool(
            transfer.get("waiting")
            and time.time() - transfer.get("sent_at", 0)
            < SECONDS_TO_WAIT_FOR_A_PAGE
        )

    @staticmethod
    def _did_peer_stop_answering(transfer: dict[str, Any]) -> bool:
        """True when we asked for the same page and all its retries got
        no answer."""
        return bool(
            transfer.get("waiting")
            and transfer.get("retries", 0) >= MAX_REQUESTS_OF_THE_SAME_PAGE
        )

    def _can_start_transfer(
        self, transfer: dict[str, Any], active_transfers: int
    ) -> bool:
        """
        False when the peer is still in its reconnect cooldown, when we
        are already done with it, or when enough transfers are going on.
        """
        is_in_cooldown = transfer.get(
            "state"
        ) == "cooldown" and time.time() < transfer.get("not_before", 0)
        return not (
            is_in_cooldown
            or transfer.get("state") in {"complete", "partial"}
            or active_transfers >= self.settings.parallel_pages
        )

    def _build_new_transfer(
        self, old_transfer: dict[str, Any]
    ) -> dict[str, Any]:
        """
        A new transfer starts with the fresh lane. it keeps the position
        that the last transfer reached in the history of the peer, so we
        only ask for what is new.
        """
        return {
            "state": "receiving",
            "lane": "fresh",
            "after": 0,
            "history_cursor": old_transfer.get("history_cursor", 0),
            "generation": old_transfer.get("generation", ""),
            "upto": 0,
            "nonce": secrets.token_hex(16),
            "started": time.time(),
            "since": time.time()
            - self.settings.history_days * SECONDS_PER_DAY,
            # shown in the web interface next to the retry progress
            "retry_limit": MAX_RETRIES_OF_THE_SAME_PAGE,
            "retry_interval_seconds": SECONDS_TO_WAIT_FOR_A_PAGE,
        }

    def _send_request_for_next_page(
        self, network: str, peer: str, transfer: dict[str, Any]
    ) -> None:
        request = {
            "message_type": "catchup_request",
            "network": network,
            **{
                key: transfer[key]
                for key in ("lane", "after", "upto", "nonce", "since")
            },
            "since_seq": transfer.get("history_cursor", 0),
            "generation": transfer.get("generation", ""),
        }
        transfer.update(
            waiting=True,
            sent_at=time.time(),
            retries=transfer.get("retries", 0) + 1,
        )
        self.incidents_keeper.store_transfer_state(network, peer, transfer)
        self.send_to_peer(peer, request)
