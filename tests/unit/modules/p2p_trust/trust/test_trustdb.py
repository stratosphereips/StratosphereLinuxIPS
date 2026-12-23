# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import sqlite3
import time
import pytest
from pathlib import Path
from contextlib import nullcontext
from unittest.mock import (
    patch,
    MagicMock,
    Mock,
)
from tests.module_factory import ModuleFactory
from modules.p2p_trust.trust.trustdb import TrustDB


def open_trust_db(db_path: Path) -> TrustDB:
    """
    Opens the trust db in the given sqlite file the same way slips does
    when it starts, so the migrations of old dbs run. Only the lock file
    is faked.
    """
    with patch(
        "slips_files.common.abstracts.isqlite.ISQLite._init_flock",
        autospec=True,
        side_effect=lambda instance, *_: setattr(
            instance,
            "sqlite_flock",
            Mock(acquire=Mock(return_value=nullcontext())),
        ),
    ):
        return TrustDB(Mock(), str(db_path), 1)


def test_delete_tables_leaves_no_table_behind(tmp_path):
    trust_db = open_trust_db(tmp_path / "trust.db")
    assert trust_db.get_number_of_tables() > 0

    trust_db.delete_tables()

    assert trust_db.get_number_of_tables() == 0


def test_cached_network_opinion_is_read_back_after_an_update(tmp_path):
    """The newest opinion on an ip replaces the one cached before it."""
    trust_db = open_trust_db(tmp_path / "trust.db")
    assert trust_db.get_cached_network_opinion("ip", "192.168.1.1") == (
        None,
        None,
        None,
        None,
    )

    trust_db.update_cached_network_opinion("ip", "192.168.1.1", 0.8, 0.9, 0.7)
    trust_db.update_cached_network_opinion("ip", "192.168.1.1", 0.5, 0.6, 0.4)

    score, confidence, network_score, _update_time = (
        trust_db.get_cached_network_opinion("ip", "192.168.1.1")
    )
    assert (score, confidence, network_score) == (0.5, 0.6, 0.4)
    assert trust_db.get_count("opinion_cache") == 1


def test_get_recent_peer_ips_returns_newest_ip_of_each_peer(tmp_path):
    """An old ip of a peer is never returned once we saw a newer one."""
    trust_db = open_trust_db(tmp_path / "trust.db")
    trust_db.insert_go_ip_pairing("peer-1", "192.0.2.1", 1)
    trust_db.insert_go_ip_pairing("peer-1", "192.0.2.2", 3)
    trust_db.insert_go_ip_pairing("peer-2", "192.0.2.3", 2)

    assert trust_db.get_recent_peer_ips() == [
        ("peer-1", "192.0.2.2", 3),
        ("peer-2", "192.0.2.3", 2),
    ]


def test_get_recent_peer_addresses_returns_newest_address_first(tmp_path):
    trust_db = open_trust_db(tmp_path / "trust.db")
    assert trust_db.get_recent_peer_addresses() == []
    trust_db.insert_go_peer_address("peer-1", "192.0.2.1", 6668, 1)
    trust_db.insert_go_peer_address("peer-2", "192.0.2.3", 6668, 3)
    trust_db.insert_go_peer_address("peer-1", "192.0.2.2", 6669, 2)

    assert trust_db.get_recent_peer_addresses() == [
        ("peer-2", "192.0.2.3", 6668, 3),
        ("peer-1", "192.0.2.2", 6669, 2),
    ]


def test_old_zero_scores_are_not_used_as_benign_after_migration(
    tmp_path: Path,
) -> None:
    """
    A score of 0 saved by an older slips doesn't say if the ip was benign
    or just unknown, so it is ignored until slips scores the ip again.
    """
    trust_db = open_trust_db(tmp_path / "trust.db")
    trust_db.insert_slips_score("192.0.2.10", 0, 1, 1)
    trust_db.insert_slips_score("192.0.2.11", 0.8, 0.9, 1)
    # pretend this db was made by an older slips version
    trust_db.execute("PRAGMA user_version = 1")

    trust_db.create_tables()

    assert trust_db.get_reporter_reputation("192.0.2.10") == (None, None)
    assert trust_db.get_reporter_reputation("192.0.2.11") == (0.8, 0.9)
    # the old row is kept, it's just not used
    old_zero_score = trust_db.select(
        "slips_reputation",
        columns="score, confidence, source",
        condition="ipaddress = ?",
        params=("192.0.2.10",),
    )
    assert old_zero_score == [(0, 1, "informational")]
    trust_db.insert_slips_score("192.0.2.10", 0.8, 0.9, 2)
    assert trust_db.get_reporter_reputation("192.0.2.10") == (0.8, 0.9)


def test_reputation_migration_keeps_latest_score_of_each_ip(tmp_path):
    """
    Older slips versions saved many scores per ip. Only the latest one is
    kept, and after that an older score never replaces a newer one.
    """
    db_path = tmp_path / "trust.db"
    connection = sqlite3.connect(db_path)
    connection.execute(
        "CREATE TABLE slips_reputation (id INTEGER PRIMARY KEY NOT NULL, "
        "ipaddress TEXT NOT NULL, score REAL NOT NULL, confidence REAL NOT NULL, "
        "update_time REAL NOT NULL)"
    )
    connection.executemany(
        "INSERT INTO slips_reputation "
        "(ipaddress, score, confidence, update_time) VALUES (?, ?, ?, ?)",
        [
            ("203.0.113.1", 0.2, 0.3, 1),
            ("203.0.113.1", 0.8, 0.9, 3),
            ("203.0.113.1", 0.5, 0.6, 2),
            ("203.0.113.2", 0.4, 0.5, 4),
        ],
    )
    connection.commit()
    connection.close()

    trust_db = open_trust_db(db_path)

    assert trust_db.select(
        "slips_reputation",
        columns="score, confidence, update_time",
        condition="ipaddress = ?",
        params=("203.0.113.1",),
    ) == [(0.8, 0.9, 3)]
    assert trust_db.get_count("slips_reputation") == 2
    # a score older than the stored one is ignored
    trust_db.insert_slips_score("203.0.113.1", 0.1, 0.2, 2)
    assert trust_db.get_reporter_reputation("203.0.113.1") == (None, None)
    trust_db.insert_slips_score("203.0.113.1", 0.7, 0.8, 5)
    assert trust_db.get_reporter_reputation("203.0.113.1") == (0.7, 0.8)


def test_scores_and_opinions_of_old_db_are_not_reused_after_migration(
    tmp_path,
) -> None:
    """
    The scores and the cached opinions saved by an older slips can't be
    trusted, they are only used again once slips computes new ones.
    """
    db_path = tmp_path / "trust.db"
    with sqlite3.connect(db_path) as connection:
        connection.execute(
            "CREATE TABLE slips_reputation (id INTEGER PRIMARY KEY, "
            "ipaddress TEXT NOT NULL, score REAL NOT NULL, "
            "confidence REAL NOT NULL, update_time REAL NOT NULL)"
        )
        connection.execute(
            "INSERT INTO slips_reputation "
            "(ipaddress, score, confidence, update_time) "
            "VALUES ('192.0.2.10', 1, 1, 1)"
        )
        connection.execute(
            "CREATE TABLE opinion_cache (key_type TEXT NOT NULL, "
            "reported_key TEXT NOT NULL PRIMARY KEY, score REAL NOT NULL, "
            "confidence REAL NOT NULL, network_score REAL NOT NULL, "
            "update_time DATE NOT NULL)"
        )
        connection.execute(
            "INSERT INTO opinion_cache VALUES ('ip', '192.0.2.11', "
            "1, 1, 0, 1)"
        )

    trust_db = open_trust_db(db_path)

    assert trust_db.get_reporter_reputation("192.0.2.10") == (None, None)
    assert trust_db.get_cached_network_opinion("ip", "192.0.2.11") == (
        None,
        None,
        None,
        None,
    )
    trust_db.insert_slips_score("192.0.2.10", 0.2, 0.8, 2)
    assert trust_db.get_reporter_reputation("192.0.2.10") == (0.2, 0.8)


def test_get_reporter_reliability_returns_latest_sample(tmp_path) -> None:
    trust_db = open_trust_db(tmp_path / "trust.db")
    assert trust_db.get_reporter_reliability("peer-1") is None
    trust_db.insert_go_reliability("peer-1", 0.2, 1)
    trust_db.insert_go_reliability("peer-1", 0.8, 2)

    assert trust_db.get_reporter_reliability("peer-1") == 0.8


@pytest.mark.parametrize(
    "older_time,newer_time",
    [(1, 2), (2, 2)],
    ids=["different_times", "same_time_keeps_last_inserted"],
)
def test_peer_address_migration_keeps_latest_address_of_each_peer(
    tmp_path, older_time: int, newer_time: int
) -> None:
    """
    Older dbs have many addresses per peer. Only the latest one is kept,
    and after that an older address never replaces a newer one.
    """
    db_path = tmp_path / "trust.db"
    connection = sqlite3.connect(db_path)
    connection.execute(
        "CREATE TABLE peer_addresses (id INTEGER PRIMARY KEY NOT NULL, "
        "peerid TEXT NOT NULL, ipaddress TEXT NOT NULL, "
        "port INTEGER NOT NULL, update_time REAL NOT NULL)"
    )
    connection.executemany(
        "INSERT INTO peer_addresses "
        "(peerid, ipaddress, port, update_time) VALUES (?, ?, ?, ?)",
        [
            ("peer-1", "192.0.2.1", 6668, older_time),
            ("peer-1", "192.0.2.2", 6669, newer_time),
            ("peer-2", "192.0.2.3", 6668, 3),
        ],
    )
    connection.commit()
    connection.close()

    trust_db = open_trust_db(db_path)

    def get_address_of_peer_1() -> list[tuple]:
        return trust_db.select(
            "peer_addresses",
            columns="ipaddress, port, update_time",
            condition="peerid = ?",
            params=("peer-1",),
        )

    assert get_address_of_peer_1() == [("192.0.2.2", 6669, newer_time)]
    assert trust_db.get_count("peer_addresses") == 2
    # an address older than the stored one is ignored
    trust_db.insert_go_peer_address("peer-1", "192.0.2.1", 6668, 1)
    assert get_address_of_peer_1() == [("192.0.2.2", 6669, newer_time)]
    trust_db.insert_go_peer_address("peer-1", "192.0.2.4", 6670, 4)
    assert get_address_of_peer_1() == [("192.0.2.4", 6670, 4)]
    assert trust_db.get_count("peer_addresses") == 2
    assert trust_db.conn.execute("PRAGMA integrity_check").fetchone() == (
        "ok",
    )


@pytest.mark.parametrize(
    "peerid, row_in_db, expected_result",
    [
        (
            "peer_123",
            (1678887000, "192.168.1.20"),
            (1678887000, "192.168.1.20"),
        ),
        ("unknown_peer", None, (False, False)),
    ],
    ids=["known_peer", "unknown_peer"],
)
def test_get_ip_of_peer(peerid, row_in_db, expected_result):
    trust_db = ModuleFactory().create_trust_db_obj()
    trust_db.select = Mock(return_value=row_in_db)

    assert trust_db.get_ip_of_peer(peerid) == expected_result


def test_compact_reports_keeps_the_opinion_and_reports_of_unknown_ips(
    tmp_path,
):
    """
    Summing up old reports doesn't change the opinion on the reported ip.
    Reports of a peer whose ip we don't know stay in the reports table.
    """
    trust_db = open_trust_db(tmp_path / "trust.db")
    trust_db.insert_go_ip_pairing("peer_1", "203.0.113.10", 1)
    trust_db.insert_go_reliability("peer_1", 0.8, 1)
    trust_db.insert_slips_score("203.0.113.10", 0.6, 0.9, 1)
    trust_db.insert_new_go_report("peer_1", "ip", "8.8.8.8", 0.4, 0.8, 2)
    trust_db.insert_new_go_report("peer_1", "ip", "8.8.8.8", 0.8, 0.2, 3)
    trust_db.insert_new_go_report(
        "peer_without_known_ip", "ip", "8.8.8.8", 0.9, 0.9, 3
    )

    # 3 reports, 2 are checked per call
    assert trust_db.compact_reports(batch_size=2) is False
    assert trust_db.compact_reports(batch_size=2) is False
    assert trust_db.compact_reports(batch_size=2) is True

    aggregates = trust_db.select(
        "report_aggregates",
        columns=(
            "reporter_peerid, reporter_ip, report_count, score_sum, "
            "confidence_sum"
        ),
        condition="reported_key = ?",
        params=("8.8.8.8",),
    )
    remaining_reports = trust_db.get_reports_for_ip("8.8.8.8")
    opinion = trust_db.get_opinion_on_ip("8.8.8.8")

    assert aggregates[0][:3] == ("peer_1", "203.0.113.10", 2)
    assert aggregates[0][3:] == pytest.approx((1.2, 1.0))
    assert len(remaining_reports) == 1
    assert remaining_reports[0][0] == "peer_without_known_ip"
    assert len(opinion) == 1
    assert opinion[0][0:2] == pytest.approx((1.2, 1.0))
    assert opinion[0][-1] == 2


def test_get_opinion_on_ip_after_id_only_uses_newer_reports(
    tmp_path,
) -> None:
    """
    When we ask the peers about an ip, only their replies count, not the
    older reports about that ip (summed up by compact_reports() or not).
    """
    trust_db = open_trust_db(tmp_path / "trust.db")
    now = time.time()
    for peer_id, peer_ip in (
        ("old-peer", "192.0.2.10"),
        ("new-peer", "192.0.2.20"),
    ):
        trust_db.insert_go_ip_pairing(peer_id, peer_ip, now - 100)
        trust_db.insert_go_reliability(peer_id, 0.8, now - 100)
        trust_db.insert_slips_score(peer_ip, 0.6, 0.9, now - 100)
    trust_db.insert_new_go_report(
        "old-peer", "ip", "8.8.8.8", 0.9, 0.9, now - 90
    )
    trust_db.compact_reports()
    id_of_last_old_report = trust_db.get_latest_report_id()
    trust_db.insert_new_go_report("new-peer", "ip", "8.8.8.8", 0.2, 0.8, now)

    # the id of a compacted (deleted) report is never used again
    assert trust_db.get_latest_report_id() > id_of_last_old_report
    assert trust_db.get_reporter_peerids_for_ip(
        "8.8.8.8", id_of_last_old_report
    ) == {"new-peer"}
    assert (
        len(trust_db.get_reports_for_ip("8.8.8.8", id_of_last_old_report)) == 1
    )
    opinion = trust_db.get_opinion_on_ip("8.8.8.8", id_of_last_old_report)
    assert len(opinion) == 1
    assert opinion[0][0] == pytest.approx(0.2)
    # a report that just arrived is not compacted yet
    trust_db.compact_reports()
    assert (
        len(trust_db.get_reports_for_ip("8.8.8.8", id_of_last_old_report)) == 1
    )


@pytest.mark.parametrize(
    "row_in_db,expected_reliability",
    [(None, None), ([], None), ((0.0,), 0.0), ((0.8,), 0.8)],
)
def test_get_reporter_reliability_is_none_until_measured(
    row_in_db: tuple | list | None, expected_reliability: float | None
) -> None:
    """A measured reliability of 0 is not the same as no reliability yet."""
    trust_db = ModuleFactory().create_trust_db_obj()
    trust_db.select = Mock(return_value=row_in_db)

    assert (
        trust_db.get_reporter_reliability("new-peer") == expected_reliability
    )


@pytest.mark.parametrize(
    "ipaddress, reports, expected_result",
    [
        ("192.168.1.1", [], []),
        (
            "192.168.1.1",
            # peerid, ts, score, conf, reported_ip
            [("reporter_1", 1678886400, 0.5, 0.8, "192.168.1.1")],
            [],
        ),
        (
            "192.168.1.7",
            [
                ("reporter_1", 1678886400, 0.5, 0.8, "192.168.1.3"),
                ("reporter_2", 1678886500, 0.3, 0.6, "192.168.1.4"),
            ],
            [
                (0.5, 0.8, 0.7, 0.6, 0.9, "192.168.1.1", 1),
                (0.3, 0.6, 0.8, 0.4, 0.7, "192.168.1.2", 1),
            ],
        ),
    ],
    ids=[
        "no_reports",
        "reporter_reports_its_own_ip",
        "reports_from_two_peers",
    ],
)
def test_get_opinion_on_ip(ipaddress, reports, expected_result):
    trust_db = ModuleFactory().create_trust_db_obj()

    trust_db.select = MagicMock(return_value=[])
    trust_db.get_reports_for_ip = MagicMock(return_value=reports)
    # the ips of reporter_1 and reporter_2
    trust_db.get_reporter_ip = MagicMock(
        side_effect=["192.168.1.1", "192.168.1.2"]
    )
    trust_db.get_reporter_reliability = MagicMock(side_effect=[0.7, 0.8, 0.7])
    trust_db.get_reporter_reputation = MagicMock(
        side_effect=[(0.6, 0.9), (0.4, 0.7), (0.6, 0.9)]
    )

    result = trust_db.get_opinion_on_ip(ipaddress)
    assert result == expected_result


def test_get_opinion_on_ip_when_slips_never_saw_the_reporter() -> None:
    """
    The reporter gets a neutral score with confidence 0, so only its
    reliability counts in the trust we have in it.
    """
    trust_db = ModuleFactory().create_trust_db_obj()
    trust_db.select = MagicMock(return_value=[])
    trust_db.get_reports_for_ip = MagicMock(
        return_value=[("peer-1", 1, 0.8, 0.9, "192.0.2.11")]
    )
    trust_db.get_reporter_ip = MagicMock(return_value="192.0.2.10")
    trust_db.get_reporter_reliability = MagicMock(return_value=0.7)
    trust_db.get_reporter_reputation = MagicMock(return_value=(None, None))

    assert trust_db.get_opinion_on_ip("192.0.2.11") == [
        (0.8, 0.9, 0.7, 0.5, 0.0, "192.0.2.10", 1)
    ]


@pytest.mark.parametrize("retention_days", [1, 30, 90])
def test_peer_trust_samples_are_kept_on_disk_and_old_ones_deleted(
    tmp_path: Path, retention_days: int
) -> None:
    """
    Samples older than retention_days are deleted, at most 1000 of them
    each time new samples are stored.
    """
    db_path = tmp_path / "trust.db"
    trust_db = open_trust_db(db_path)
    now = 10000000.0
    expired_time = now - retention_days * 86400 - 1
    samples = [("peer", "192.0.2.1", "network", -0.15, 1.0)]
    trust_db.store_peer_trust_samples(samples, expired_time, retention_days)
    trust_db.store_peer_trust_samples(samples, now, retention_days)

    with sqlite3.connect(db_path) as reopened_db:
        stored_samples = reopened_db.execute(
            "SELECT peerid, trust, update_time FROM peer_trust_history"
        ).fetchall()
    assert stored_samples == [("peer", -0.15, now)]

    with trust_db.conn:
        trust_db.conn.executemany(
            "INSERT INTO peer_trust_history VALUES (?, ?, ?, ?, ?, ?)",
            [
                (
                    f"old-{number}",
                    "192.0.2.1",
                    "network",
                    0.35,
                    1,
                    expired_time,
                )
                for number in range(1001)
            ],
        )
    trust_db.store_peer_trust_samples([], now, retention_days)
    number_of_expired_samples = trust_db.conn.execute(
        "SELECT COUNT(*) FROM peer_trust_history WHERE update_time < ?",
        (now,),
    ).fetchone()[0]
    assert number_of_expired_samples == 1


@pytest.mark.parametrize(
    "peerid, expected",
    [("peer", 0.85), ("other peer", -0.15), ("unknown peer", None)],
)
def test_the_newest_trust_of_a_peer_is_read(
    tmp_path: Path, peerid: str, expected: float | None
) -> None:
    """The trust measured last wins, also when an older measurement was
    saved after it."""
    trust_db = open_trust_db(tmp_path / "trust.db")
    trust_db.store_peer_trust_samples(
        [
            ("peer", "192.0.2.1", "network", 0.85, 1.0),
            ("other peer", "192.0.2.2", "network", 0.35, 1.0),
        ],
        200.0,
    )
    trust_db.store_peer_trust_samples(
        [
            ("peer", "192.0.2.1", "network", -0.5, 1.0),
            ("other peer", "192.0.2.2", "network", -0.15, 1.0),
        ],
        100.0,
    )
    trust_db.store_peer_trust_samples(
        [("other peer", "192.0.2.2", "network", -0.15, 1.0)], 300.0
    )

    assert trust_db.get_latest_peer_trust(peerid) == expected


def test_ip_stored_without_a_timestamp_does_not_hide_newer_ips(tmp_path):
    """The default timestamp is unix seconds, like the ones pigeon sends."""
    trust_db = open_trust_db(tmp_path / "trust.db")
    trust_db.insert_go_ip_pairing("peer", "192.0.2.1")
    trust_db.insert_go_ip_pairing(
        "peer", "192.0.2.2", timestamp=time.time() + 60
    )

    assert trust_db.get_ip_of_peer("peer")[1] == "192.0.2.2"


@pytest.mark.parametrize(
    "limit, expected_peers", [(1, ["c"]), (2, ["c", "b"])]
)
def test_get_recent_peer_ips_returns_at_most_limit_peers(
    tmp_path, limit, expected_peers
):
    trust_db = open_trust_db(tmp_path / "trust.db")
    for timestamp, peer in enumerate(["a", "b", "c"], start=1):
        trust_db.insert_go_ip_pairing(peer, f"192.0.2.{timestamp}", timestamp)

    peers = [row[0] for row in trust_db.get_recent_peer_ips(limit)]

    assert peers == expected_peers
