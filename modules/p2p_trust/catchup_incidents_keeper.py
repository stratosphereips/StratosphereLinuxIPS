"""Keeps the incidents that slips and its peers saw in an SQLite file, so a
peer that was offline can ask for what it missed."""

import hashlib
import ipaddress
import json
import math
import secrets
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any, Iterator

from modules.p2p_trust.catchup_settings import CatchupSettings
from modules.p2p_trust.trust.detector_info_validator import (
    is_unsupported_long_connection,
)
from slips_files.common.slips_utils import utils

SECONDS_PER_DAY = 86400
BYTES_PER_MIB = 1048576
# clocks of peers are never exactly the same. we accept timestamps that
# are up to this far in the future.
ALLOWED_CLOCK_DIFFERENCE_SECONDS = 120
# a snapshot is the list of incidents picked for 1 request. it is kept for
# this long so the next pages of the same request see the same list.
SNAPSHOT_LIFETIME_SECONDS = 120
MAX_SNAPSHOTS = 64
# max length of the signature (seal) that comes with a record
MAX_SEAL_LENGTH = 16384
MAX_ID_LENGTH = 256
# evidence younger than this can ask the firewall to protect us
PROTECTION_FRESHNESS_SECONDS = 300
INCIDENT_STATES = {"observed", "withdrawn"}
THREAT_LEVEL_NUMBERS = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
# evidence that only repeats what a peer told us, it is never shared again
EVIDENCE_TYPES_MADE_FROM_PEER_REPORTS = {
    "P2P_REPORT",
    "MALICIOUS_IP_FROM_P2P_NETWORK",
}

CREATE_TABLES_SQL = (
    "CREATE TABLE IF NOT EXISTS incidents (seq INTEGER PRIMARY KEY AUTOINCREMENT,"
    "network TEXT NOT NULL,author TEXT NOT NULL,incident TEXT NOT NULL,revision INTEGER NOT NULL,"
    "state TEXT NOT NULL,first_seen REAL NOT NULL,last_seen REAL NOT NULL,expires REAL NOT NULL,"
    "threat INTEGER NOT NULL,confidence REAL NOT NULL,received REAL NOT NULL,via TEXT NOT NULL,"
    "data TEXT NOT NULL,seal TEXT NOT NULL,UNIQUE(network,author,incident));"
    "CREATE INDEX IF NOT EXISTS catchup_network_seq ON incidents(network,seq);"
    "CREATE INDEX IF NOT EXISTS catchup_age ON incidents(last_seen);"
    "CREATE TABLE IF NOT EXISTS transfers (network TEXT NOT NULL,peer TEXT NOT NULL,"
    "updated REAL NOT NULL,data TEXT NOT NULL,PRIMARY KEY(network,peer));"
    "CREATE TABLE IF NOT EXISTS coverage (network TEXT PRIMARY KEY,started REAL NOT NULL);"
    "CREATE TABLE IF NOT EXISTS journal (key TEXT PRIMARY KEY,value TEXT NOT NULL);"
    "CREATE TABLE IF NOT EXISTS snapshots (token TEXT PRIMARY KEY,network TEXT NOT NULL,created REAL NOT NULL,data TEXT NOT NULL);"
    "CREATE TABLE IF NOT EXISTS actions (network TEXT NOT NULL,target TEXT NOT NULL,owner TEXT NOT NULL,expires REAL NOT NULL,state TEXT NOT NULL,PRIMARY KEY(network,target));"
)


class CatchupIncidentsKeeper:
    """
    Keeps 1 short summary (an "incident") per attacker, evidence type and
    network in an SQLite db, for our own evidence and for the incidents
    that peers sent us. It also remembers how far the catch-up with each
    peer went.

    Path of the db (see P2PTrust._configure):
        <permanent_dir>/p2p_trust_runtime/catchup.sqlite
        permanent_dir is "permanent" by default in slips.yaml. it is kept
        between runs and does not depend on the output dir.

    Tables:
        - incidents: the summaries. "seal" is the signature of the author,
          "via" is the peer that gave it to us ('' for our own).
        - transfers: where we stopped with each peer in each network.
        - snapshots: the list of incidents picked for a request, so the
          pages of 1 request don't change while new incidents arrive.
        - coverage: when we started storing incidents of each network.
        - journal: a random id of this db file ("generation"). a peer uses
          it to know that our db was recreated and its position is useless.
        - actions: the firewall protection we asked for because of fresh
          incidents, so we can release it later.

    Why we need it:
        - a peer that was offline missed the reports sent while it was
          away. it has to get them from somewhere when it comes back.
        - it has to be remembered after slips restarts, and redis is
          flushed when slips starts.
        - old incidents must stay out of the live evidence, otherwise
          every catch-up would raise old alerts again.

    How we use it:
        - P2PTrust creates it once and gives it to CatchupExchanger.
        - store_own_evidence_as_incident() is called for every evidence
          slips generates. store_incident() is called for every record a
          peer sends.
        - get_page_of_incidents() builds the reply to a peer that asks.
        - every method opens its own short connection and never waits
          long for a busy db, so the callers should expect sqlite3.Error.
        - delete_old_rows() is called every minute by CatchupExchanger.
    """

    def __init__(self, path: Path, settings: CatchupSettings) -> None:
        """Creates the db file, its dir and its tables if they are missing."""
        self.path, self.settings = path, settings
        path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA auto_vacuum=INCREMENTAL")
            conn.executescript(CREATE_TABLES_SQL)
            self._add_target_column_to_old_dbs(conn)
            conn.execute(
                "CREATE INDEX IF NOT EXISTS catchup_target ON incidents(network,target,last_seen)"
            )
            # only set the first time the db is created
            conn.execute(
                "INSERT OR IGNORE INTO journal VALUES ('generation',?)",
                (secrets.token_hex(16),),
            )

    @staticmethod
    def _add_target_column_to_old_dbs(conn: sqlite3.Connection) -> None:
        """
        target is not stored, sqlite reads it from the json in the data
        column. it is here so we can search incidents by target fast.
        """
        columns = {
            row[1] for row in conn.execute("PRAGMA table_xinfo(incidents)")
        }
        if "target" not in columns:
            conn.execute(
                "ALTER TABLE incidents ADD COLUMN target TEXT GENERATED ALWAYS AS (json_extract(data,'$.target')) VIRTUAL"
            )

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """
        Opens a connection for 1 short job. commits if nothing failed and
        always closes it. waits only 0.2s for a locked db.
        """
        conn = sqlite3.connect(self.path, timeout=0.2)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def store_incident(
        self, record: dict[str, Any], seal: str = "", via: str = ""
    ) -> bool:
        """
        Stores the record if it is valid and newer than the revision we
        have. seal is the signature of the author and via is the peer that
        delivered it, both are empty for our own incidents.
        Returns False when the record was not stored.
        """
        now = time.time()
        if not isinstance(record, dict):
            return False
        if record.get(
            "state"
        ) != "withdrawn" and is_unsupported_long_connection(record):
            return False
        try:
            encoded_record = json.dumps(
                record, separators=(",", ":"), allow_nan=False
            )
            if self._is_record_too_big(encoded_record, seal):
                return False
            columns = self._read_incident_columns(record)
            if not self._is_valid_incident(columns, now):
                return False
        except (KeyError, TypeError, ValueError, OverflowError):
            return False
        columns.update(received=now, via=via, data=encoded_record, seal=seal)
        with self.connect() as conn:
            if not self._is_newer_and_fits_in_db(conn, columns):
                return False
            conn.execute(
                "INSERT OR IGNORE INTO coverage VALUES (?,?)",
                (columns["network"], now),
            )
            self._insert_incident(conn, columns)
        return True

    def _is_record_too_big(self, encoded_record: str, seal: str) -> bool:
        return (
            len(encoded_record.encode()) > self.settings.record_bytes
            or len(seal) > MAX_SEAL_LENGTH
        )

    @staticmethod
    def _read_incident_columns(record: dict[str, Any]) -> dict[str, Any]:
        """
        Converts the fields of the record to the types of the db columns.
        Raises KeyError, TypeError, ValueError or OverflowError when a
        field is missing or wrong.
        """
        return {
            "network": record["network"],
            "author": record["author"],
            "incident": record["incident"],
            "revision": int(record["revision"]),
            "state": record["state"],
            "first_seen": float(record["first_seen"]),
            "last_seen": float(record["last_seen"]),
            "expires": float(record["expires"]),
            "threat": int(record["threat"]),
            "confidence": float(record["confidence"]),
            "target": ipaddress.ip_address(record["target"]),
        }

    def _is_valid_incident(self, columns: dict[str, Any], now: float) -> bool:
        return (
            self._are_incident_ids_valid(columns)
            and self._is_target_a_single_host(columns["target"])
            and columns["state"] in INCIDENT_STATES
            and self._are_incident_times_valid(columns, now)
            and math.isfinite(columns["confidence"])
            and 0 <= columns["confidence"] <= 1
            and 0 <= columns["threat"] <= 4
            and 0 < columns["revision"] < 2**63
        )

    @staticmethod
    def _are_incident_ids_valid(columns: dict[str, Any]) -> bool:
        """network, author and incident should be short non empty strings"""
        return all(
            isinstance(value, str) and 0 < len(value) <= MAX_ID_LENGTH
            for value in (
                columns["network"],
                columns["author"],
                columns["incident"],
            )
        )

    @staticmethod
    def _is_target_a_single_host(target) -> bool:
        """False for multicast, broadcast, loopback and 0.0.0.0 or ::"""
        return not (
            target.is_multicast
            or target.is_unspecified
            or target.is_loopback
            or str(target) == "255.255.255.255"
        )

    def _are_incident_times_valid(
        self, columns: dict[str, Any], now: float
    ) -> bool:
        """
        False when a timestamp is nan or inf, in the future, older than
        history_days, or when the incident wants to stay fresh for longer
        than fresh_minutes after it was last seen.
        """
        first_seen, last_seen = columns["first_seen"], columns["last_seen"]
        expires = columns["expires"]
        if not all(
            math.isfinite(value) for value in (first_seen, last_seen, expires)
        ):
            return False
        oldest_allowed = now - self.settings.history_days * SECONDS_PER_DAY
        latest_expiry = last_seen + self.settings.fresh_minutes * 60 + 0.001
        return (
            0
            <= first_seen
            <= last_seen
            <= now + ALLOWED_CLOCK_DIFFERENCE_SECONDS
            and last_seen >= oldest_allowed
            and 0 <= expires <= latest_expiry
        )

    def _is_newer_and_fits_in_db(
        self, conn: sqlite3.Connection, columns: dict[str, Any]
    ) -> bool:
        """
        A newer revision of an incident we already have always fits, it
        replaces the old row. a new incident is refused when the db is full.
        """
        stored = conn.execute(
            "SELECT revision FROM incidents WHERE network=? AND author=? AND incident=?",
            (columns["network"], columns["author"], columns["incident"]),
        ).fetchone()
        if stored and stored[0] >= columns["revision"]:
            return False
        if not stored and self._is_db_full(conn, columns["author"]):
            return False
        return True

    def _is_db_full(self, conn: sqlite3.Connection, author: str) -> bool:
        """
        True when the db reached max_records or max_store_mib, or when
        this author alone already has a third of max_records (min 100).
        """
        total_incidents = conn.execute(
            "SELECT COUNT(*) FROM incidents"
        ).fetchone()[0]
        incidents_of_author = conn.execute(
            "SELECT COUNT(*) FROM incidents WHERE author=?", (author,)
        ).fetchone()[0]
        db_size_bytes = (
            conn.execute("PRAGMA page_count").fetchone()[0]
            * conn.execute("PRAGMA page_size").fetchone()[0]
        )
        return (
            total_incidents >= self.settings.max_records
            or incidents_of_author >= max(100, self.settings.max_records // 3)
            or db_size_bytes >= self.settings.max_store_mib * BYTES_PER_MIB
        )

    @staticmethod
    def _insert_incident(
        conn: sqlite3.Connection, columns: dict[str, Any]
    ) -> None:
        conn.execute(
            "INSERT OR REPLACE INTO incidents(network,author,incident,revision,state,first_seen,last_seen,expires,threat,confidence,received,via,data,seal) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                columns["network"],
                columns["author"],
                columns["incident"],
                columns["revision"],
                columns["state"],
                columns["first_seen"],
                columns["last_seen"],
                columns["expires"],
                columns["threat"],
                columns["confidence"],
                columns["received"],
                columns["via"],
                columns["data"],
                columns["seal"],
            ),
        )

    def store_own_evidence_as_incident(
        self, evidence: dict[str, Any], network: str, author: str
    ) -> None:
        """
        Adds an evidence that slips generated to the incident of the same
        attacker, evidence type, proto and port. author is our peer id.
        evidence that came from a peer report is ignored, we only share
        what we saw ourselves.
        """
        if not self._is_own_shareable_evidence(evidence, network, author):
            return
        evidence_type = str(evidence.get("evidence_type", ""))
        threat = THREAT_LEVEL_NUMBERS.get(
            str(evidence.get("threat_level", "")).lower(), 0
        )
        if (
            not threat
            or evidence_type in EVIDENCE_TYPES_MADE_FROM_PEER_REPORTS
        ):
            return
        try:
            seen_at = float(
                utils.convert_ts_format(evidence["timestamp"], "unixtimestamp")
            )
            target = str(evidence["attacker"]["value"])
        except (KeyError, TypeError, ValueError):
            return
        incident_id = self._get_incident_id(
            network, target, evidence_type, evidence
        )
        stored_record, stored_revision = self._get_stored_incident(
            network, author, incident_id
        )
        if seen_at <= stored_record.get("last_seen", 0):
            return
        record = {
            "network": network,
            "author": author,
            "incident": incident_id,
            "revision": stored_revision + 1,
            "state": "observed",
            "target": target,
            "first_seen": stored_record.get("first_seen", seen_at),
            "last_seen": seen_at,
            "expires": seen_at + self.settings.fresh_minutes * 60,
            "threat": threat,
            **self._copy_evidence_details(evidence, evidence_type),
            # how many evidence are summarized in this incident
            "count": stored_record.get("count", 0) + 1,
            "method": evidence.get("method", "HEURISTIC"),
            "target_mac": evidence.get("target_mac", ""),
        }
        self.store_incident(record)

    @staticmethod
    def _is_own_shareable_evidence(
        evidence: dict[str, Any], network: str, author: str
    ) -> bool:
        """
        False when the evidence came from a peer, when we don't know our
        network or peer id yet, or for long connections we don't share.
        """
        return not (
            evidence.get("peer_report")
            or not network
            or not author
            or is_unsupported_long_connection(evidence)
        )

    @staticmethod
    def _get_incident_id(
        network: str, target: str, evidence_type: str, evidence: dict[str, Any]
    ) -> str:
        """
        Evidence with the same network, attacker, type, proto, port and
        mac get the same id, so they end up in 1 incident.
        """
        fields_of_the_id = json.dumps(
            [
                network,
                target,
                evidence_type,
                evidence.get("proto"),
                evidence.get("dst_port"),
                evidence.get("target_mac", ""),
            ],
            sort_keys=True,
        )
        return hashlib.sha256(fields_of_the_id.encode()).hexdigest()

    def _get_stored_incident(
        self, network: str, author: str, incident_id: str
    ) -> tuple[dict[str, Any], int]:
        """Returns (record, revision), or ({}, 0) when it is a new incident."""
        with self.connect() as conn:
            row = conn.execute(
                "SELECT data,revision FROM incidents WHERE network=? AND author=? AND incident=?",
                (network, author, incident_id),
            ).fetchone()
        if not row:
            return {}, 0
        return json.loads(row[0]), int(row[1])

    @staticmethod
    def _copy_evidence_details(
        evidence: dict[str, Any], evidence_type: str
    ) -> dict[str, Any]:
        """Returns the fields of the incident that are copied as they are
        from the last evidence."""
        return {
            "confidence": evidence.get("confidence", 0),
            "evidence_type": evidence_type,
            "description": str(evidence.get("description", ""))[:1000],
            "module": evidence.get("source_module", ""),
            "proto": evidence.get("proto"),
            "dst_port": evidence.get("dst_port"),
            "victim": evidence.get("victim") or {},
            "evidence_id": evidence.get("id", ""),
        }

    def withdraw_own_incidents(
        self, author: str, evidence_ids: set[str]
    ) -> None:
        """
        Marks our incidents whose last evidence is in evidence_ids as
        withdrawn, so peers learn that we no longer stand behind them.
        author is our peer id, incidents of other authors are not touched.
        """
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT data FROM incidents WHERE author=? AND state='observed'",
                (author,),
            ).fetchall()
        for row in rows:
            record = json.loads(row[0])
            if record.get("evidence_id") not in evidence_ids:
                continue
            latest_expiry = (
                record["last_seen"] + self.settings.fresh_minutes * 60
            )
            record.update(
                state="withdrawn",
                revision=record["revision"] + 1,
                expires=min(time.time(), latest_expiry),
            )
            self.store_incident(record)

    def get_transfer_state(self, network: str, peer: str) -> dict[str, Any]:
        """
        Returns how far the catch-up with this peer went in this network,
        {} when we never exchanged anything with it.
        """
        with self.connect() as conn:
            row = conn.execute(
                "SELECT data FROM transfers WHERE network=? AND peer=?",
                (network, peer),
            ).fetchone()
        return json.loads(row[0]) if row else {}

    def store_transfer_state(
        self, network: str, peer: str, transfer: dict[str, Any]
    ) -> None:
        """Replaces what we remember about the catch-up with this peer."""
        with self.connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO transfers VALUES (?,?,?,?)",
                (network, peer, time.time(), json.dumps(transfer)),
            )

    def get_page_of_incidents(
        self, request: dict[str, Any], author: str, recipient: str = ""
    ) -> dict[str, Any]:
        """
        Builds the catchup_page reply to a catchup_request of the peer
        "recipient". author is our peer id.

        The first request of a nonce picks the list of incidents to send
        (most important first) and saves it as a snapshot. the next
        requests of the same nonce continue from request["after"] in that
        list.

        Raises KeyError, TypeError, ValueError or OverflowError when the
        request is wrong or we can't keep more snapshots.
        """
        now = time.time()
        network, lane = request["network"], request.get("lane", "fresh")
        after = max(0, int(request.get("after", 0)))
        history_start = self._get_requested_history_start(request, now)
        snapshot_token = recipient + ":" + request["nonce"] + ":" + lane
        with self.connect() as conn:
            generation = conn.execute(
                "SELECT value FROM journal WHERE key='generation'"
            ).fetchone()[0]
            snapshot = self._get_stored_snapshot(
                conn, snapshot_token, network, now
            )
            # the peer continues a request that we forgot. tell it to
            # start again from the first page.
            should_peer_restart = snapshot is None and after > 0
            if snapshot is None:
                snapshot = self._pick_incidents_to_send(
                    conn, request, history_start, generation, now
                )
                self._store_snapshot(
                    conn, snapshot_token, network, snapshot, now
                )
                after = 0
            coverage = conn.execute(
                "SELECT started FROM coverage WHERE network=?", (network,)
            ).fetchone()
            items, cursor, missing = self._read_page_items(
                conn, snapshot["ids"], after, author
            )
        return {
            "message_type": "catchup_page",
            "network": network,
            "nonce": request["nonce"],
            "lane": lane,
            "after": int(request.get("after", 0)),
            "cursor": cursor,
            "upto": snapshot["upto"],
            "more": cursor < len(snapshot["ids"]),
            "total": len(snapshot["ids"]),
            "reset": should_peer_restart,
            "missing": missing,
            "generation": generation,
            "coverage_start": float(coverage[0]) if coverage else now,
            "requested_since": history_start,
            "items": items,
        }

    def _get_requested_history_start(
        self, request: dict[str, Any], now: float
    ) -> float:
        """
        Returns the timestamp the peer wants incidents from, never older
        than history_days. raises ValueError when it is nan, inf or in
        the future.
        """
        history_start = max(
            now - self.settings.history_days * SECONDS_PER_DAY,
            float(request.get("since", now)),
        )
        if (
            not math.isfinite(history_start)
            or history_start > now + ALLOWED_CLOCK_DIFFERENCE_SECONDS
        ):
            raise ValueError("invalid history start")
        return history_start

    @staticmethod
    def _get_stored_snapshot(
        conn: sqlite3.Connection, snapshot_token: str, network: str, now: float
    ) -> dict[str, Any] | None:
        """Returns None when there is no snapshot or it is too old."""
        row = conn.execute(
            "SELECT data FROM snapshots WHERE token=? AND network=? AND created>?",
            (snapshot_token, network, now - SNAPSHOT_LIFETIME_SECONDS),
        ).fetchone()
        return json.loads(row[0]) if row else None

    def _pick_incidents_to_send(
        self,
        conn: sqlite3.Connection,
        request: dict[str, Any],
        history_start: float,
        generation: str,
        now: float,
    ) -> dict[str, Any]:
        """
        Returns {"ids": [...], "upto": ...}. ids are the seq of the
        incidents to send, in sending order: withdrawn first, then the
        ones seen in the last recent_hours, then by threat and by age.
        upto is the highest seq of the network right now.

        The "fresh" lane only has incidents that are still valid and
        withdrawals. the "history" lane has everything after
        request["since_seq"], which is only trusted when the peer knows
        the generation of this db.
        """
        network, lane = request["network"], request.get("lane", "fresh")
        lowest_seq = (
            max(0, int(request.get("since_seq", 0)))
            if lane == "history" and request.get("generation") == generation
            else 0
        )
        highest_seq = conn.execute(
            "SELECT COALESCE(MAX(seq),0) FROM incidents WHERE network=?",
            (network,),
        ).fetchone()[0]
        fresh_only_condition = (
            " AND (state='withdrawn' OR (expires>? AND last_seen>=?))"
            if lane == "fresh"
            else ""
        )
        query_args = [network, lowest_seq, highest_seq, history_start]
        if lane == "fresh":
            query_args.extend([now, now - self.settings.fresh_minutes * 60])
        incident_ids = [
            row[0]
            for row in conn.execute(
                "SELECT seq FROM incidents WHERE network=? AND seq>? AND seq<=? AND last_seen>=?"
                + fresh_only_condition
                + " ORDER BY (state='withdrawn') DESC,(last_seen>=?) DESC,threat DESC,last_seen DESC,seq DESC LIMIT ?",
                [
                    *query_args,
                    now - self.settings.recent_hours * 3600,
                    self.settings.max_records,
                ],
            )
        ]
        return {"ids": incident_ids, "upto": highest_seq}

    @staticmethod
    def _store_snapshot(
        conn: sqlite3.Connection,
        snapshot_token: str,
        network: str,
        snapshot: dict[str, Any],
        now: float,
    ) -> None:
        """
        Deletes the old snapshots first. raises ValueError when there are
        already MAX_SNAPSHOTS young ones.
        """
        conn.execute(
            "DELETE FROM snapshots WHERE created<?",
            (now - SNAPSHOT_LIFETIME_SECONDS,),
        )
        stored_snapshots = conn.execute(
            "SELECT COUNT(*) FROM snapshots"
        ).fetchone()[0]
        if stored_snapshots >= MAX_SNAPSHOTS:
            raise ValueError("snapshot capacity reached")
        conn.execute(
            "INSERT OR REPLACE INTO snapshots VALUES (?,?,?,?)",
            (snapshot_token, network, now, json.dumps(snapshot)),
        )

    def _read_page_items(
        self,
        conn: sqlite3.Connection,
        snapshot_ids: list[int],
        after: int,
        author: str,
    ) -> tuple[list[dict[str, Any]], int, int]:
        """
        Reads the next page_records incidents of the snapshot, starting
        at index "after", and stops early when the page is full.

        Returns (items, cursor, missing):
            cursor is the index the peer should ask from next time.
            missing is how many incidents were skipped, because they were
            deleted or because we can't prove who wrote them.
        """
        items, cursor, used_bytes, missing = [], after, 0, 0
        ids_of_this_page = snapshot_ids[
            after : after + self.settings.page_records
        ]
        for index, seq in enumerate(ids_of_this_page, after):
            row = conn.execute(
                "SELECT data,seal,author FROM incidents WHERE seq=?",
                (seq,),
            ).fetchone()
            if not row or not self._can_send_incident(row, author):
                cursor = index + 1
                missing += 1
                continue
            item = {"record": json.loads(row["data"]), "seal": row["seal"]}
            # an estimate of the size of this item in the final message
            item_bytes = len(json.dumps(item).encode()) * 3 + 1024
            if (
                items
                and used_bytes + item_bytes > self.settings.page_bytes - 2048
            ):
                break
            items.append(item)
            used_bytes += item_bytes
            cursor = index + 1
        return items, cursor, missing

    @staticmethod
    def _can_send_incident(row: sqlite3.Row, own_id: str) -> bool:
        """
        Our own incidents can always be sent. an incident of another peer
        is only passed on when we have the signature (seal) of that peer.
        """
        return row["author"] == own_id or bool(row["seal"])

    def delete_old_rows(self) -> None:
        """
        Deletes incidents older than history_days (1000 per call), old
        snapshots and protection requests, and keeps only the last 128
        transfers. also gives free pages of the file back to the disk.
        """
        with self.connect() as conn:
            conn.execute(
                "DELETE FROM incidents WHERE seq IN (SELECT seq FROM incidents WHERE last_seen<? LIMIT 1000)",
                (
                    time.time()
                    - self.settings.history_days * SECONDS_PER_DAY
                    - ALLOWED_CLOCK_DIFFERENCE_SECONDS,
                ),
            )
            conn.execute(
                "DELETE FROM transfers WHERE rowid NOT IN (SELECT rowid FROM transfers ORDER BY updated DESC LIMIT 128)"
            )
            conn.execute(
                "DELETE FROM coverage WHERE network NOT IN (SELECT DISTINCT network FROM incidents) AND network NOT IN (SELECT network FROM transfers)"
            )
            conn.execute(
                "DELETE FROM snapshots WHERE created<?",
                (time.time() - SNAPSHOT_LIFETIME_SECONDS,),
            )
            conn.execute("PRAGMA incremental_vacuum(32)")
            conn.execute(
                "DELETE FROM actions WHERE expires<?",
                (time.time() - SECONDS_PER_DAY,),
            )
            conn.execute(
                "DELETE FROM actions WHERE expires<? AND rowid NOT IN (SELECT rowid FROM actions ORDER BY expires DESC LIMIT 256)",
                (time.time(),),
            )

    def get_fresh_incidents_of_target(
        self, network: str, target: str, authors: list[str] | None = None
    ) -> list[dict[str, Any]]:
        """
        Returns up to 100 incidents about target that are strong enough
        to ask for protection: not expired, seen in the last 5 minutes,
        confidence >= 0.9 and threat high or critical.

        authors: only return incidents written by these peer ids (the
        first 64 are used). None means any author, [] returns nothing.
        """
        now = time.time()
        if authors == []:
            return []
        authors_filter, wanted_authors = "", []
        if authors is not None:
            wanted_authors = authors[:64]
            authors_filter = (
                " AND author IN ("
                + ",".join("?" for _ in wanted_authors)
                + ")"
            )
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT data FROM incidents WHERE network=? AND last_seen>=? AND target=? AND expires>? AND state='observed' AND confidence>=0.9 AND threat>=3"
                + authors_filter
                + " ORDER BY last_seen DESC LIMIT 100",
                [
                    network,
                    now - PROTECTION_FRESHNESS_SECONDS,
                    target,
                    now,
                    *wanted_authors,
                ],
            ).fetchall()
        return [json.loads(row[0]) for row in rows]

    def get_protection_request(
        self, network: str, target: str
    ) -> dict[str, Any]:
        """
        Returns the owner, expires and state of the last firewall
        protection we asked for against target, {} when there is none.
        """
        with self.connect() as conn:
            row = conn.execute(
                "SELECT owner,expires,state FROM actions WHERE network=? AND target=?",
                (network, target),
            ).fetchone()
        return dict(row) if row else {}

    def store_protection_request(
        self,
        network: str,
        target: str,
        owner: str,
        expires: float,
        state: str,
    ) -> None:
        """
        Remembers that we asked the blocking module to block target, or
        to release it. owner is the lease owner given to the blocking
        module, state is "requested" or "release requested".
        """
        with self.connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO actions VALUES (?,?,?,?,?)",
                (network, target, owner, expires, state),
            )

    def get_active_protection_requests(
        self, network: str
    ) -> list[dict[str, Any]]:
        """Returns at most 32 protection requests that did not expire yet."""
        with self.connect() as conn:
            return [
                dict(row)
                for row in conn.execute(
                    "SELECT target,owner,expires FROM actions WHERE network=? AND state='requested' AND expires>? LIMIT 32",
                    (network, time.time()),
                )
            ]

    @staticmethod
    def read_incidents_for_web(
        path: Path, network: str, limit: int = 100
    ) -> dict[str, Any]:
        """
        Reads what the web interface shows about the catch-up of 1
        network: the incidents (the ones from peers first), the transfers
        and the totals. path is the db file, it is opened read only and
        can be missing.
        """
        if not path.exists():
            return {"transfers": [], "incidents": [], "total": 0}
        with closing(
            sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=0.2)
        ) as conn:
            conn.row_factory = sqlite3.Row
            incident_rows = conn.execute(
                "SELECT data,via,received,expires,state FROM incidents WHERE network=? ORDER BY (via<>'') DESC,(state='withdrawn') DESC,(expires>?) DESC,threat DESC,last_seen DESC LIMIT ?",
                (network, time.time(), limit),
            ).fetchall()
            transfer_rows = conn.execute(
                "SELECT peer,updated,data FROM transfers WHERE network=? ORDER BY updated DESC LIMIT 16",
                (network,),
            ).fetchall()
            total = conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE network=?", (network,)
            ).fetchone()[0]
            # incidents with an empty via are our own
            local_total = conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE network=? AND via=''",
                (network,),
            ).fetchone()[0]
            protection_of_targets = {
                row["target"]: dict(row)
                for row in conn.execute(
                    "SELECT target,expires,state FROM actions WHERE network=? LIMIT 10000",
                    (network,),
                )
            }
        return {
            "transfers": [
                {
                    "peer": row["peer"],
                    "updated": row["updated"],
                    **json.loads(row["data"]),
                }
                for row in transfer_rows
            ],
            "incidents": [
                CatchupIncidentsKeeper._format_incident_for_web(
                    row, protection_of_targets
                )
                for row in incident_rows
            ],
            "total": total,
            "local_total": local_total,
            "imported_total": total - local_total,
            "limit": limit,
        }

    @staticmethod
    def _format_incident_for_web(
        row: sqlite3.Row, protection_of_targets: dict[str, dict[str, Any]]
    ) -> dict[str, Any]:
        record = json.loads(row["data"])
        return {
            **record,
            "via": row["via"],
            "received": row["received"],
            "expired": row["expires"] <= time.time(),
            "protection": protection_of_targets.get(
                record.get("target", ""), {}
            ),
        }
