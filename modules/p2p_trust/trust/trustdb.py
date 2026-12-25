# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import sqlite3
import time

from slips_files.common.abstracts.isqlite import ISQLite
from slips_files.common.printer import Printer
from slips_files.core.output import Output

# compact_reports() doesn't touch reports that are newer than this
SECONDS_TO_KEEP_NEW_REPORTS = 30


class TrustDB(ISQLite):
    name = "p2p_trust_db"

    def __init__(
        self,
        logger: Output,
        db_file: str,
        main_pid: int,
        drop_tables_on_startup: bool = False,
    ):
        """create a database connection to a SQLite database"""
        self.printer = Printer(logger, self.name)
        # connects to the db
        super().__init__(
            self.name.replace(" ", "_").lower(), main_pid, db_file
        )
        if drop_tables_on_startup:
            self.print("Dropping tables")
            self.delete_tables()

        self.create_tables()

    def __del__(self):
        self.conn.close()

    def create_tables(self):
        table_schema = {
            "slips_reputation": (
                "id INTEGER PRIMARY KEY NOT NULL, "
                "ipaddress TEXT NOT NULL, "
                "score REAL NOT NULL, "
                "confidence REAL NOT NULL, "
                "update_time REAL NOT NULL, "
                "source TEXT NOT NULL DEFAULT 'legacy'"
            ),
            "go_reliability": (
                "id INTEGER PRIMARY KEY NOT NULL, "
                "peerid TEXT NOT NULL, "
                "reliability REAL NOT NULL, "
                "update_time REAL NOT NULL"
            ),
            "peer_trust_history": (
                "peerid TEXT NOT NULL, ipaddress TEXT NOT NULL, "
                "network_id TEXT NOT NULL, trust REAL NOT NULL, "
                "reliability REAL NOT NULL, update_time REAL NOT NULL, "
                "PRIMARY KEY(peerid, update_time)"
            ),
            "peer_ips": (
                "id INTEGER PRIMARY KEY NOT NULL, "
                "ipaddress TEXT NOT NULL, "
                "peerid TEXT NOT NULL, "
                "update_time REAL NOT NULL"
            ),
            "peer_addresses": (
                "id INTEGER PRIMARY KEY NOT NULL, "
                "peerid TEXT NOT NULL UNIQUE, "
                "ipaddress TEXT NOT NULL, "
                "port INTEGER NOT NULL, "
                "update_time REAL NOT NULL"
            ),
            "reports": (
                "id INTEGER PRIMARY KEY NOT NULL, "
                "reporter_peerid TEXT NOT NULL, "
                "key_type TEXT NOT NULL, "
                "reported_key TEXT NOT NULL, "
                "score REAL NOT NULL, "
                "confidence REAL NOT NULL, "
                "update_time REAL NOT NULL"
            ),
            "opinion_cache": (
                "key_type TEXT NOT NULL, "
                "reported_key TEXT NOT NULL PRIMARY KEY, "
                "score REAL NOT NULL, "
                "confidence REAL NOT NULL, "
                "network_score REAL NOT NULL, "
                "update_time DATE NOT NULL"
            ),
            "report_aggregates": (
                "key_type TEXT NOT NULL, "
                "reported_key TEXT NOT NULL, "
                "reporter_peerid TEXT NOT NULL, "
                "reporter_ip TEXT NOT NULL, "
                "report_count INTEGER NOT NULL, "
                "score_sum REAL NOT NULL, "
                "confidence_sum REAL NOT NULL, "
                "PRIMARY KEY (key_type, reported_key, reporter_peerid, "
                "reporter_ip)"
            ),
            "report_compaction_state": (
                "id INTEGER PRIMARY KEY CHECK (id = 1), "
                "last_report_id INTEGER NOT NULL, "
                "database_vacuumed INTEGER NOT NULL DEFAULT 0"
            ),
        }

        for table, schema in table_schema.items():
            self.create_table(table, schema)

        self._migrate_old_scores_to_db_version_2()

        self._keep_one_address_per_peer()
        self._compact_slips_reputation_history()
        self._create_indexes()
        self.execute(
            "INSERT OR IGNORE INTO report_compaction_state "
            "(id, last_report_id, database_vacuumed) VALUES (1, 0, 0)"
        )

    def _create_indexes(self):
        """
        This db is kept between slips runs, so its tables keep growing.
        To compute an opinion on an ip we look up its reports and the
        info of each reporter, these indexes keep that fast.
        """
        indexes = (
            "CREATE INDEX IF NOT EXISTS go_reliability_peer_time_idx "
            "ON go_reliability(peerid, update_time DESC, reliability)",
            "CREATE INDEX IF NOT EXISTS reports_time_idx "
            "ON reports(update_time DESC)",
            "CREATE INDEX IF NOT EXISTS peer_trust_history_time_idx "
            "ON peer_trust_history(update_time)",
            "CREATE INDEX IF NOT EXISTS reports_key_type_idx "
            "ON reports(reported_key, key_type)",
            "CREATE INDEX IF NOT EXISTS peer_ips_peer_time_idx "
            "ON peer_ips(peerid, update_time DESC)",
            "CREATE INDEX IF NOT EXISTS peer_addresses_peer_time_idx "
            "ON peer_addresses(peerid, update_time DESC)",
            "CREATE INDEX IF NOT EXISTS go_reliability_peer_idx "
            "ON go_reliability(peerid)",
            "CREATE UNIQUE INDEX IF NOT EXISTS slips_reputation_ip_idx "
            "ON slips_reputation(ipaddress)",
        )
        for index in indexes:
            self.execute(index)
        self.execute(
            "CREATE INDEX IF NOT EXISTS report_aggregates_key_idx "
            "ON report_aggregates(reported_key, key_type)"
        )

    def _migrate_old_scores_to_db_version_2(self) -> None:
        """
        Updates a db made by an older slips version, all in one
        transaction:
        - adds the "source" column to slips_reputation if it's not there.
          rows saved before this column existed get the source "legacy".
        - a score of 0 in the old rows doesn't tell if slips saw the ip
          as benign or just knew nothing about it. so these rows are
          marked "informational" and are not used as slips' opinion.
        - deletes the cached opinions because they were computed from
          the old scores.
        The db version (PRAGMA user_version) is set to 2 after that, so
        this is done once only.
        """
        with self.conn_lock:
            with self._acquire_flock():
                cursor = self.conn.cursor()
                try:
                    cursor.execute("BEGIN IMMEDIATE")
                    columns = cursor.execute(
                        "PRAGMA table_info(slips_reputation)"
                    ).fetchall()
                    if isinstance(columns, (list, tuple)) and columns:
                        self._add_source_column_if_missing(cursor, columns)
                        db_version = cursor.execute(
                            "PRAGMA user_version"
                        ).fetchone()
                        if self._is_older_than_db_version_2(db_version):
                            cursor.execute(
                                "UPDATE slips_reputation SET "
                                "source = 'informational' "
                                "WHERE source = 'local' AND score = 0"
                            )
                            cursor.execute("DELETE FROM opinion_cache")
                            cursor.execute("PRAGMA user_version = 2")
                    self.conn.commit()
                except Exception:
                    self.conn.rollback()
                    raise
                finally:
                    cursor.close()

    @staticmethod
    def _add_source_column_if_missing(cursor, columns: list) -> None:
        """
        :param columns: rows returned by PRAGMA table_info(slips_reputation)
         the name of the column is the second value of each row
        """
        if "source" not in {column[1] for column in columns}:
            cursor.execute(
                "ALTER TABLE slips_reputation ADD COLUMN "
                "source TEXT NOT NULL DEFAULT 'legacy'"
            )

    @staticmethod
    def _is_older_than_db_version_2(db_version) -> bool:
        """
        :param db_version: the row returned by PRAGMA user_version
        """
        return bool(
            db_version and isinstance(db_version[0], int) and db_version[0] < 2
        )

    @staticmethod
    def _has_unique_index_on_peerid(cursor) -> bool:
        """
        True when peer_addresses already has a unique index on the
        peerid column only, that covers all rows.
        """
        indexes = cursor.execute(
            "PRAGMA index_list(peer_addresses)"
        ).fetchall()
        for index in indexes:
            index_name, is_unique, is_partial = index[1], index[2], index[4]
            if not is_unique or is_partial:
                continue
            columns = cursor.execute(
                "SELECT name FROM pragma_index_info(?)",
                (index_name,),
            ).fetchall()
            if columns == [("peerid",)]:
                return True
        return False

    def _keep_one_address_per_peer(self) -> None:
        """
        Older dbs can have many rows for the same peer in peer_addresses.
        This deletes all of them except the newest one of each peer, then
        adds a unique index on peerid. insert_go_peer_address() needs
        that index to update the row of a peer instead of adding a new
        one.
        Does nothing when the index is already there.
        """
        with self.conn_lock:
            with self._acquire_flock():
                cursor = self.conn.cursor()
                try:
                    cursor.execute("BEGIN IMMEDIATE")
                    if self._has_unique_index_on_peerid(cursor):
                        self.conn.commit()
                        return

                    cursor.execute(
                        "DELETE FROM peer_addresses WHERE EXISTS ("
                        "SELECT 1 FROM peer_addresses AS newer "
                        "WHERE newer.peerid = peer_addresses.peerid AND "
                        "(newer.update_time > peer_addresses.update_time OR "
                        "(newer.update_time = peer_addresses.update_time "
                        "AND newer.id > peer_addresses.id)))"
                    )
                    cursor.execute(
                        "CREATE UNIQUE INDEX peer_addresses_peerid_unique_idx "
                        "ON peer_addresses(peerid)"
                    )
                    self.conn.commit()
                except sqlite3.Error:
                    self.conn.rollback()
                    raise

    def _compact_slips_reputation_history(self):
        """
        Older slips versions added a new row to slips_reputation every
        time the score of an ip changed, but only the latest row of each
        ip is ever used. This deletes the older rows and adds a unique
        index on the ip, so from now on there is 1 row per ip.
        Does nothing when the index is already there.
        """
        index = self.select(
            "sqlite_master",
            columns="name",
            condition="type = ? AND name = ?",
            params=("index", "slips_reputation_ip_idx"),
            limit=1,
        )
        if index:
            return

        deleted_rows = 0
        self.print(
            "Deleting old P2P reputation rows, keeping the latest "
            "score of each IP."
        )
        with self.conn_lock:
            with self._acquire_flock():
                cursor = self.conn.cursor()
                cursor.execute("BEGIN")
                try:
                    deleted_rows += self._delete_old_slips_reputation_rows(
                        cursor
                    )
                    cursor.execute(
                        "CREATE UNIQUE INDEX slips_reputation_ip_idx "
                        "ON slips_reputation(ipaddress)"
                    )
                    self.conn.commit()
                except Exception:
                    self.conn.rollback()
                    raise

        if deleted_rows:
            self.shrink_compacted_database(mark_reports_compacted=False)
        self.print(
            "Done deleting old P2P reputation rows, removed "
            f"{deleted_rows} rows."
        )

    @staticmethod
    def _delete_old_slips_reputation_rows(cursor) -> int:
        """
        Deletes all rows of slips_reputation except the latest row of
        each ip. If an ip has several rows with the same latest time, the
        one with the highest id is kept.
        Returns the number of deleted rows.
        """
        cursor.execute(
            "CREATE TEMP TABLE latest_slips_reputation ("
            "ipaddress TEXT PRIMARY KEY, update_time REAL NOT NULL)"
        )
        cursor.execute(
            "INSERT INTO latest_slips_reputation "
            "SELECT ipaddress, MAX(update_time) "
            "FROM slips_reputation GROUP BY ipaddress"
        )
        cursor.execute(
            "CREATE TEMP TABLE keep_slips_reputation ("
            "id INTEGER PRIMARY KEY)"
        )
        cursor.execute(
            "INSERT INTO keep_slips_reputation "
            "SELECT MAX(reputation.id) "
            "FROM slips_reputation AS reputation "
            "JOIN latest_slips_reputation AS latest "
            "ON reputation.ipaddress = latest.ipaddress "
            "AND reputation.update_time = latest.update_time "
            "GROUP BY reputation.ipaddress"
        )
        cursor.execute(
            "DELETE FROM slips_reputation WHERE id NOT IN "
            "(SELECT id FROM keep_slips_reputation)"
        )
        deleted_rows = cursor.rowcount
        cursor.execute("DROP TABLE keep_slips_reputation")
        cursor.execute("DROP TABLE latest_slips_reputation")
        return deleted_rows

    def delete_tables(self):
        tables = [
            "opinion_cache",
            "slips_reputation",
            "go_reliability",
            "peer_trust_history",
            "peer_ips",
            "peer_addresses",
            "reports",
            "report_aggregates",
            "report_compaction_state",
        ]
        for table in tables:
            self.execute(f"DROP TABLE IF EXISTS {table};")

    def insert_slips_score(
        self, ip: str, score: float, confidence: float, timestamp: int = None
    ):
        if timestamp is None:
            timestamp = time.time()

        query = """
            INSERT INTO slips_reputation
            (ipaddress, score, confidence, update_time, source)
            VALUES (?, ?, ?, ?, 'local')
            ON CONFLICT(ipaddress) DO UPDATE SET
                score = excluded.score,
                confidence = excluded.confidence,
                update_time = excluded.update_time,
                source = excluded.source
            WHERE excluded.update_time >= slips_reputation.update_time
        """
        self.execute(query, (ip, score, confidence, timestamp))

    def store_peer_trust_samples(
        self,
        samples: list[tuple[str, str, str, float, float]],
        timestamp: float,
        retention_days: int = 90,
    ) -> None:
        """
        Saves the trust we currently have in each peer, to keep a history
        of it. Also deletes samples older than retention_days, at most
        1000 of them per call so the db is not locked for long.

        :param samples: tuples of (peer id, ip, network id, trust,
         reliability)
        :param timestamp: when the trust was measured, unix seconds
        """
        with self.conn_lock, self._acquire_flock(), self.conn:
            self.conn.executemany(
                "INSERT OR REPLACE INTO peer_trust_history "
                "(peerid, ipaddress, network_id, trust, reliability, update_time) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                [(*sample, timestamp) for sample in samples],
            )
            self.conn.execute(
                "DELETE FROM peer_trust_history WHERE rowid IN "
                "(SELECT rowid FROM peer_trust_history WHERE update_time < ? "
                "ORDER BY update_time LIMIT 1000)",
                (timestamp - max(1, retention_days) * 86400,),
            )

    def get_latest_peer_trust(self, peerid: str) -> float | None:
        """
        Returns the newest trust in the given peer, the sample with the
        latest update_time, or None when no trust was saved for it.

        :param peerid: the peer's id
        """
        res = self.select(
            table_name="peer_trust_history",
            columns="trust",
            condition="peerid = ?",
            params=(peerid,),
            order_by="update_time DESC",
            limit=1,
        )
        return res[0] if res else None

    def insert_go_reliability(
        self, peerid: str, reliability: float, timestamp: int = None
    ):
        if timestamp is None:
            timestamp = time.time()

        values = (peerid, reliability, timestamp)
        self.insert(
            "go_reliability", values, "peerid, reliability, update_time"
        )

    def insert_go_ip_pairing(
        self, peerid: str, ip: str, timestamp: int = None
    ):
        if timestamp is None:
            timestamp = time.time()

        values = (ip, peerid, timestamp)
        self.insert("peer_ips", values, "ipaddress, peerid, update_time")

    def insert_go_peer_address(
        self, peerid: str, ip: str, port: int, timestamp: float = None
    ) -> None:
        """
        Saves the ip and the p2p port a peer connected to us from. There
        is 1 row per peer, an older timestamp never replaces a newer one.

        :param timestamp: when we saw this address, unix seconds.
         defaults to now
        """
        if timestamp is None:
            timestamp = time.time()
        self.execute(
            "INSERT INTO peer_addresses "
            "(peerid, ipaddress, port, update_time) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(peerid) DO UPDATE SET "
            "ipaddress = excluded.ipaddress, port = excluded.port, "
            "update_time = excluded.update_time "
            "WHERE excluded.update_time >= peer_addresses.update_time",
            (peerid, ip, port, timestamp),
        )

    def get_recent_peer_addresses(self, limit: int = 100) -> list[tuple]:
        """
        Returns the latest known address of each peer, newest first, as
        tuples of (peer id, ip, port, time we saw it).

        :param limit: max number of peers to return
        """
        condition = (
            "NOT EXISTS (SELECT 1 FROM peer_addresses AS newer "
            "WHERE newer.peerid = peer_addresses.peerid AND "
            "(newer.update_time > peer_addresses.update_time OR "
            "(newer.update_time = peer_addresses.update_time "
            "AND newer.id > peer_addresses.id)))"
        )
        return self._select_newest_rows(
            "peer_addresses",
            "peerid, ipaddress, port, update_time",
            condition,
            limit,
        )

    def _select_newest_rows(
        self, table: str, columns: str, condition: str, limit: int
    ) -> list[tuple]:
        """
        Returns at most limit rows of the table, newest update_time first.
        always a list, select() returns 1 bare row when the limit is 1.
        """
        limit = max(1, int(limit))
        rows = self.select(
            table,
            columns=columns,
            condition=condition,
            order_by="update_time DESC",
            limit=limit,
        )
        if not rows:
            return []
        return [rows] if limit == 1 else rows

    def get_recent_peer_ips(self, limit: int = 100) -> list[tuple]:
        """
        Returns the latest known ip of each peer, newest first, as tuples
        of (peer id, ip, time we saw it).
        Used for peers that were saved by an older slips version, they
        have a row in peer_ips but no port in peer_addresses.

        :param limit: max number of peers to return
        """
        condition = (
            "NOT EXISTS (SELECT 1 FROM peer_ips AS newer "
            "WHERE newer.peerid = peer_ips.peerid AND "
            "(newer.update_time > peer_ips.update_time OR "
            "(newer.update_time = peer_ips.update_time "
            "AND newer.id > peer_ips.id)))"
        )
        return self._select_newest_rows(
            "peer_ips", "peerid, ipaddress, update_time", condition, limit
        )

    def insert_new_go_report(
        self,
        reporter_peerid: str,
        key_type: str,
        reported_key: str,
        score: float,
        confidence: float,
        timestamp: int = None,
    ):
        # print(f"*** [debugging p2p] ***  [insert_new_go_report] is called. receieved "
        #       f"from {reporter_peerid} a report about {reported_key} "
        #       f"score: {score} confidence: {confidence} timestamp: {timestamp} ")

        if timestamp is None:
            timestamp = time.time()

        parameters = (
            reporter_peerid,
            key_type,
            reported_key,
            score,
            confidence,
            timestamp,
        )
        # compact_reports() deletes rows of this table, so we can't let
        # sqlite pick the id, it may reuse the id of a deleted report.
        # the new id is always higher than every id used before.
        self.execute(
            "INSERT INTO reports (id, reporter_peerid, key_type, "
            "reported_key, score, confidence, update_time) "
            "SELECT MAX(COALESCE((SELECT MAX(id) FROM reports), 0), "
            "(SELECT last_report_id FROM report_compaction_state WHERE id = 1)) "
            "+ 1, ?, ?, ?, ?, ?, ?",
            parameters,
        )

    def update_cached_network_opinion(
        self,
        key_type: str,
        reported_key: str,
        score: float,
        confidence: float,
        network_score: float,
    ):
        self.execute(
            "REPLACE INTO"
            " opinion_cache (key_type, reported_key, "
            "score, confidence, network_score, update_time)"
            "VALUES (?, ?, ?, ?, ?, strftime('%s','now'));",
            (key_type, reported_key, score, confidence, network_score),
        )

    def get_cached_network_opinion(self, key_type: str, reported_key: str):
        res = self.select(
            table_name="opinion_cache",
            columns="score, confidence, network_score, update_time",
            condition="key_type = ? AND reported_key = ?",
            params=(key_type, reported_key),
            order_by="update_time",
            limit=1,
        )

        if res is None:
            return None, None, None, None
        return res

    def get_ip_of_peer(self, peerid):
        """
        Returns the latest IP seen associated with the given peerid
        :param peerid: the id of the peer we want the ip of
        returns a tuple with  (last_update_time, ip)
        """
        res = self.select(
            table_name="peer_ips",
            columns="MAX(update_time) AS ip_update_time, ipaddress",
            condition="peerid = ?",
            params=(peerid,),
            limit=1,
        )
        return res if res else (False, False)

    def get_latest_report_id(self) -> int:
        """
        Returns the highest report id used so far, 0 if we never got a
        report. Call it before asking the peers about an ip, every report
        with a higher id is then a reply to that request.
        """
        cursor = self.execute(
            "SELECT MAX(COALESCE((SELECT MAX(id) FROM reports), 0), "
            "(SELECT last_report_id FROM report_compaction_state WHERE id = 1))"
        )
        row = self.fetchone(cursor) if cursor else None
        return int(row[0]) if row else 0

    def get_reports_for_ip(
        self, ipaddress: str, after_id: int | None = None
    ) -> list[tuple]:
        """
        Returns the reports about the given ip that are still in the
        reports table (the ones compact_reports() didn't sum up yet).

        :param after_id: when given, only reports with a higher id than
         this are returned
        """
        condition = "reported_key = ? AND key_type = ?"
        params: tuple = (ipaddress, "ip")
        if after_id is not None:
            condition += " AND id > ?"
            params += (after_id,)
        return self.select(
            table_name="reports",
            columns="reporter_peerid, update_time, score, confidence, reported_key",
            condition=condition,
            params=params,
        )

    def get_reporter_peerids_for_ip(
        self, ipaddress: str, after_id: int | None = None
    ) -> set[str]:
        """
        Returns the ids of the peers that reported the given ip.

        :param after_id: when given, only peers that sent a report with
         a higher id than this are returned. the reports summed up by
         compact_reports() are older than that, so they are not checked.
        """
        condition = "reported_key = ? AND key_type = ?"
        params: tuple = (ipaddress, "ip")
        if after_id is not None:
            condition += " AND id > ?"
            params += (after_id,)
        raw_reporters = (
            self.select(
                table_name="reports",
                columns="DISTINCT reporter_peerid",
                condition=condition,
                params=params,
            )
            or []
        )
        if after_id is not None:
            return {row[0] for row in raw_reporters if row[0]}
        compact_reporters = (
            self.select(
                table_name="report_aggregates",
                columns="DISTINCT reporter_peerid",
                condition="reported_key = ? AND key_type = ?",
                params=(ipaddress, "ip"),
            )
            or []
        )
        return {row[0] for row in raw_reporters + compact_reporters if row[0]}

    def compact_reports(self, batch_size: int = 500) -> bool:
        """
        Sums up old reports so the reports table doesn't grow forever.
        Each report about an ip is added to the totals of its reporter in
        report_aggregates (number of reports, sum of the scores, sum of
        the confidences) and then deleted from reports.

        Checks at most batch_size reports per call, and remembers the
        last checked report id in report_compaction_state.
        A report stays in the reports table when we don't know which ip
        its reporter had at that time, so it can still be used if we
        learn the ip later.
        When there is nothing left to check, the db file is shrunk once.

        :return: True when there are no more reports to check
        """
        if batch_size <= 0:
            raise ValueError("batch_size must be positive")

        is_compaction_done = False
        should_vacuum = False
        with self.conn_lock:
            with self._acquire_flock():
                cursor = self.conn.cursor()
                cursor.execute("BEGIN")
                try:
                    last_checked_id, database_vacuumed = cursor.execute(
                        "SELECT last_report_id, database_vacuumed "
                        "FROM report_compaction_state WHERE id = 1"
                    ).fetchone()
                    reports = cursor.execute(
                        "SELECT id, reporter_peerid, key_type, reported_key, "
                        "score, confidence, update_time FROM reports "
                        "WHERE id > ? ORDER BY id LIMIT ?",
                        (last_checked_id, batch_size),
                    ).fetchall()
                    if not reports:
                        is_compaction_done = True
                        should_vacuum = database_vacuumed == 0
                    else:
                        self._compact_batch_of_reports(
                            cursor, reports, last_checked_id
                        )
                    self.conn.commit()
                except Exception:
                    self.conn.rollback()
                    raise
        if should_vacuum:
            self.shrink_compacted_database()
        return is_compaction_done

    def _compact_batch_of_reports(
        self, cursor, reports: list[tuple], last_checked_id: int
    ) -> None:
        """
        Moves the given reports to report_aggregates, and saves the id of
        the last report we checked.
        Stops at the first report that is newer than
        SECONDS_TO_KEEP_NEW_REPORTS, a request to the peers that is still
        running may need it.

        :param reports: rows of the reports table, sorted by id
        """
        new_last_checked_id = last_checked_id
        newest_time_to_compact = time.time() - SECONDS_TO_KEEP_NEW_REPORTS
        for report in reports:
            (
                report_id,
                reporter_peerid,
                key_type,
                _reported_key,
                _score,
                _confidence,
                report_time,
            ) = report
            if report_time >= newest_time_to_compact:
                break
            new_last_checked_id = report_id
            if key_type != "ip":
                continue
            # the ip the reporter had when it sent this report
            reporter_ip_row = cursor.execute(
                "SELECT MAX(update_time), ipaddress "
                "FROM peer_ips WHERE update_time <= ? "
                "AND peerid = ?",
                (report_time, reporter_peerid),
            ).fetchone()
            if not reporter_ip_row or not reporter_ip_row[1]:
                continue
            self._move_report_to_aggregates(cursor, report, reporter_ip_row[1])

        if new_last_checked_id != last_checked_id:
            cursor.execute(
                "UPDATE report_compaction_state "
                "SET last_report_id = ? WHERE id = 1",
                (new_last_checked_id,),
            )

    @staticmethod
    def _move_report_to_aggregates(
        cursor, report: tuple, reporter_ip: str
    ) -> None:
        """
        Adds the score and the confidence of the report to the totals of
        (reported ip, reporter peer, reporter ip) in report_aggregates,
        then deletes the report from the reports table.

        :param report: a row of the reports table
        """
        (
            report_id,
            reporter_peerid,
            key_type,
            reported_key,
            score,
            confidence,
            _report_time,
        ) = report
        cursor.execute(
            "INSERT INTO report_aggregates "
            "(key_type, reported_key, reporter_peerid, "
            "reporter_ip, report_count, score_sum, "
            "confidence_sum) VALUES (?, ?, ?, ?, 1, ?, ?) "
            "ON CONFLICT (key_type, reported_key, "
            "reporter_peerid, reporter_ip) DO UPDATE SET "
            "report_count = report_count + 1, "
            "score_sum = score_sum + excluded.score_sum, "
            "confidence_sum = confidence_sum + "
            "excluded.confidence_sum",
            (
                key_type,
                reported_key,
                reporter_peerid,
                reporter_ip,
                score,
                confidence,
            ),
        )
        cursor.execute(
            "DELETE FROM reports WHERE id = ?",
            (report_id,),
        )

    def shrink_compacted_database(
        self, mark_reports_compacted: bool = True
    ) -> bool:
        """
        Deleting rows doesn't make the sqlite file smaller, this runs
        VACUUM to give the free space back to the disk.

        :param mark_reports_compacted: saves the result in
         report_compaction_state.database_vacuumed (1 = done, 2 = failed)
         so compact_reports() doesn't try to shrink the db again.
        :return: True if the db was shrunk
        """
        try:
            with self.conn_lock:
                with self._acquire_flock():
                    self.conn.execute("VACUUM")
                    checkpoint = self.conn.execute(
                        "PRAGMA wal_checkpoint(TRUNCATE)"
                    ).fetchone()
                    if checkpoint and checkpoint[0]:
                        return False
            if mark_reports_compacted:
                self.execute(
                    "UPDATE report_compaction_state SET database_vacuumed = 1 "
                    "WHERE id = 1"
                )
            return True
        except sqlite3.Error as error:
            self.print(
                f"Could not shrink the P2P database file: {error}",
                0,
                1,
            )
            if mark_reports_compacted:
                self.execute(
                    "UPDATE report_compaction_state SET database_vacuumed = 2 "
                    "WHERE id = 1"
                )
            return False

    def get_reporter_ip(self, reporter_peerid, report_timestamp) -> str:
        """
        Returns the IP address of the reporter at the time of the report.
        """
        res = self.select(
            table_name="peer_ips",
            columns="MAX(update_time), ipaddress",
            condition="update_time <= ? AND peerid = ?",
            params=(report_timestamp, reporter_peerid),
            limit=1,
        )

        if res:
            return res[1]  # Return the IP address
        return None

    def get_reporter_reliability(self, reporter_peerid: str) -> float | None:
        """
        Returns the latest reliability of the given peer, or None when
        the go pigeon didn't send us a reliability for it yet.
        """
        res = self.select(
            table_name="go_reliability",
            columns="reliability",
            condition="peerid = ?",
            params=(reporter_peerid,),
            order_by="update_time DESC, id DESC",
            limit=1,
        )

        return res[0] if res else None

    def get_reporter_reputation(self, reporter_ipaddress):
        """
        returns the latest reputation score and confidence for the given IP address.
        """
        res = self.select(
            table_name="slips_reputation",
            columns="score, confidence",
            condition="ipaddress = ? AND source = 'local'",
            params=(reporter_ipaddress,),
            order_by="update_time DESC",
            limit=1,
        )

        return res or (None, None)

    def get_opinion_on_ip(
        self, ipaddress: str, after_id: int | None = None
    ) -> list[tuple]:
        """
        Returns a list of tuples, where each tuple contains the report score, report confidence,
        reporter reliability, reporter score, and reporter confidence for a given IP address.

        :param after_id: when given, only the reports with a higher id
         than this are used, aka the replies to the request we just sent.
        :return: one tuple for each (reporter peer, reporter ip):
         (sum of report scores, sum of report confidences,
         reporter reliability, reporter score, reporter confidence,
         reporter ip, number of reports)
        """
        report_totals = {}
        if after_id is None:
            report_totals = self._get_compacted_report_totals(ipaddress)
        self._add_raw_reports_to_totals(report_totals, ipaddress, after_id)

        reporters_scores = []
        for (reporter_peerid, reporter_ip), (
            report_count,
            report_score_sum,
            report_confidence_sum,
        ) in report_totals.items():
            if reporter_ip == ipaddress:
                continue
            reporter_reliability = self.get_reporter_reliability(
                reporter_peerid
            )
            if reporter_reliability is None:
                continue
            reporter_score, reporter_confidence = self.get_reporter_reputation(
                reporter_ip
            )
            if reporter_score is None or reporter_confidence is None:
                # slips never saw the ip of this reporter. a confidence
                # of 0 makes the score add nothing to the trust, the
                # reliability of the peer still counts.
                reporter_score, reporter_confidence = 0.5, 0.0
            reporters_scores.append(
                (
                    report_score_sum,
                    report_confidence_sum,
                    reporter_reliability,
                    reporter_score,
                    reporter_confidence,
                    reporter_ip,
                    report_count,
                )
            )
        return reporters_scores

    def _get_compacted_report_totals(self, ipaddress: str) -> dict:
        """
        Returns the totals of the reports about the given ip that
        compact_reports() already summed up, as
        {(reporter peer id, reporter ip):
        [number of reports, sum of scores, sum of confidences]}
        """
        report_totals = {}
        compacted_reports = (
            self.select(
                table_name="report_aggregates",
                columns=(
                    "reporter_peerid, reporter_ip, report_count, score_sum, "
                    "confidence_sum"
                ),
                condition="reported_key = ? AND key_type = ?",
                params=(ipaddress, "ip"),
            )
            or []
        )
        for (
            reporter_peerid,
            reporter_ip,
            report_count,
            score_sum,
            confidence_sum,
        ) in compacted_reports:
            report_totals[(reporter_peerid, reporter_ip)] = [
                report_count,
                score_sum,
                confidence_sum,
            ]
        return report_totals

    def _add_raw_reports_to_totals(
        self, report_totals: dict, ipaddress: str, after_id: int | None
    ) -> None:
        """
        Adds the reports that are still in the reports table to the
        given totals. Reports from a reporter with an unknown ip, or from
        the reported ip itself, are skipped.

        :param report_totals: the dict returned by
         _get_compacted_report_totals(), changed in place
        """
        for (
            reporter_peerid,
            report_timestamp,
            report_score,
            report_confidence,
            _reported_ip,
        ) in (
            self.get_reports_for_ip(ipaddress, after_id) or []
        ):
            reporter_ip = self.get_reporter_ip(
                reporter_peerid, report_timestamp
            )
            if not reporter_ip or reporter_ip == ipaddress:
                continue
            totals_of_reporter = report_totals.setdefault(
                (reporter_peerid, reporter_ip), [0, 0.0, 0.0]
            )
            totals_of_reporter[0] += 1
            totals_of_reporter[1] += report_score
            totals_of_reporter[2] += report_confidence


if __name__ == "__main__":
    trustDB = TrustDB("trustdb.db")
