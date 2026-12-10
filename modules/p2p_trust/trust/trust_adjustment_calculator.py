# SPDX-License-Identifier: GPL-2.0-only
"""
Computes how much more or less to trust a peer, from the credits and
rejections its reports got.
"""

import json
import sqlite3
import time
from typing import Any

from modules.p2p_trust.trust.report_validation_settings import (
    TRUST_CREDIT_HALF_LIFE_SECONDS,
)

# the most trust a peer can gain from reports that turned out right
MAX_TRUST_CREDIT = 0.20


class TrustAdjustmentCalculator:
    """
    The part of ReportValidator that turns the stored credits and
    rejections of a peer into a number to add to its trust.

    Why we need it:
        - the reputation model needs 1 number per peer, not a list of
          right and wrong reports.
        - old credits and rejections have to weigh less, and a peer can't
          gain more than MAX_TRUST_CREDIT, however many reports it got
          right.

    How we use it:
        - it is only used as a parent class of ReportValidator. it uses
          self.connect(), self.agreement and a few small helpers of
          ReportValidator (_get_first_positive_reward(), _get_target_ip(),
          _is_positive_reward_allowed(),
          _was_reported_before_local_detection()).
        - the reputation model calls
          get_detector_trust_adjustment_of_peer() and
          get_agreement_trust_adjustment_of_peer().
        - get_detector_adjustments_of_peer() is for showing a peer in the
          web interface.
        - it only reads the "credits" and "rejections" tables, it never
          changes them.
    """

    @staticmethod
    def _get_share_left_after_decay(earned_at: float, now: float) -> float:
        """
        Credits and rejections weigh less as they get older. Returns the
        share of the weight that is left: 1 when just earned, 0.5 after
        TRUST_CREDIT_HALF_LIFE_SECONDS seconds (30 days), 0.25 after twice that, and so on.
        """
        return 2 ** (-max(0, now - earned_at) / TRUST_CREDIT_HALF_LIFE_SECONDS)

    @staticmethod
    def _is_first_credit_for_target_ip(
        first_credit: sqlite3.Row | None,
        target_key: str,
        evidence_type: str,
        rule_version: str,
    ) -> bool:
        """
        A peer is rewarded only once for the same target IP, even if it
        reports that IP in several networks or with several detectors.

        first_credit is the stored row of the first credit the peer got for
        the IP (None if it never got one). Returns True if the given
        target, evidence type and rule version are the ones of that credit.
        """
        return first_credit is not None and tuple(first_credit)[:3] == (
            target_key,
            evidence_type,
            rule_version,
        )

    def get_detector_trust_adjustment_of_peer(
        self, peer_id: str, evidence_type: str, rule_version: str
    ) -> dict[str, Any]:
        """
        Computes how much to raise or lower the trust in what this peer
        reports with one detector (evidence type + rule version), based on
        how its past reports turned out.

        - each confirmed report (true positive) adds 0.05
        - each target with a false positive report takes away 0.10
        - both weigh half as much every TRUST_CREDIT_HALF_LIFE_SECONDS seconds (30 days)
        - the result is kept between -0.30 and MAX_TRUST_CREDIT

        Returns {"adjustment": the value above,
                 "confirmed": number of true positives counted,
                 "false_positive": number of targets with a false positive}
        The reliability of the peer is not changed here.
        """
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT target_key, verdict, earned_at, report_data, 1 AS reward_allowed FROM credits WHERE peer_id=? AND evidence_type=? AND rule_version=? UNION ALL SELECT target_key, verdict, earned_at, report_data, 0 AS reward_allowed FROM rejections WHERE peer_id=? AND evidence_type=? AND rule_version=?",
                (
                    peer_id,
                    evidence_type,
                    rule_version,
                    peer_id,
                    evidence_type,
                    rule_version,
                ),
            ).fetchall()
            credit_times = self._get_times_of_counted_true_positives(
                connection, peer_id, evidence_type, rule_version, rows
            )
        first_false_positive_per_target = (
            self._get_first_false_positive_per_target(rows)
        )
        adjustment = 0.0
        for earned_at in credit_times:
            adjustment += 0.05 * self._get_share_left_after_decay(
                earned_at, time.time()
            )
        for earned_at in first_false_positive_per_target.values():
            adjustment -= 0.10 * self._get_share_left_after_decay(
                earned_at, time.time()
            )
        return {
            "adjustment": max(-0.30, min(MAX_TRUST_CREDIT, adjustment)),
            "confirmed": len(credit_times),
            "false_positive": len(first_false_positive_per_target),
        }

    def _get_times_of_counted_true_positives(
        self,
        connection: sqlite3.Connection,
        peer_id: str,
        evidence_type: str,
        rule_version: str,
        rows: list[sqlite3.Row],
    ) -> list[float]:
        """
        Returns the earned_at time of each credit in rows that counts as a
        confirmed report for this detector.

        rows are the credits and rejections of the peer for this detector.
        A credit counts when it is a true positive, the peer reported the
        target before we saw it ourselves (or an analyst reviewed that very
        report), and it is the first credit of the peer for that target IP.
        """
        earned_times = []
        for row in rows:
            # rows that come from the rejections table have reward_allowed=0
            if not row["reward_allowed"] or row["verdict"] != "true_positive":
                continue
            if not self._is_positive_reward_allowed(
                connection, json.loads(row["report_data"])
            ):
                continue
            first_credit = self._get_first_positive_reward(
                connection, peer_id, self._get_target_ip(row["target_key"])
            )
            if self._is_first_credit_for_target_ip(
                first_credit, row["target_key"], evidence_type, rule_version
            ):
                earned_times.append(row["earned_at"])
        return earned_times

    @staticmethod
    def _get_first_false_positive_per_target(
        rows: list[sqlite3.Row],
    ) -> dict[str, float]:
        """
        Returns {target_key: time of its oldest false positive} for the
        given credits and rejections. Several false positives about the
        same target count as one.
        """
        first_false_positive_per_target: dict[str, float] = {}
        for row in rows:
            if row["verdict"] != "false_positive":
                continue
            target_key = row["target_key"]
            first_false_positive_per_target[target_key] = min(
                first_false_positive_per_target.get(
                    target_key, row["earned_at"]
                ),
                row["earned_at"],
            )
        return first_false_positive_per_target

    def get_agreement_trust_adjustment_of_peer(
        self, peer_id: str
    ) -> dict[str, float | int]:
        """
        Computes the extra trust this peer earned by reporting targets
        before we detected them ourselves, when our own detection and other
        peers agreed with it later.

        Each of these targets adds agreement.trust_credit, which weighs
        half as much every TRUST_CREDIT_HALF_LIFE_SECONDS seconds (30 days). The sum is never
        more than MAX_TRUST_CREDIT.

        Returns {"adjustment": the extra trust,
                 "targets": number of targets counted}
        Both are 0 when report agreement is disabled in the config.
        """
        if not self.agreement.enabled:
            return {"adjustment": 0.0, "targets": 0}
        adjustment = 0.0
        counted_targets = 0
        now = time.time()
        with self.connect() as connection:
            for credit in connection.execute(
                "SELECT * FROM credits WHERE peer_id=? AND verdict IN ('corroborated', 'true_positive')",
                (peer_id,),
            ).fetchall():
                if not self._is_credit_earned_by_agreement(
                    connection, peer_id, credit
                ):
                    continue
                counted_targets += 1
                adjustment += (
                    self.agreement.trust_credit
                    * self._get_share_left_after_decay(
                        credit["earned_at"], now
                    )
                )
        return {
            "adjustment": min(MAX_TRUST_CREDIT, adjustment),
            "targets": counted_targets,
        }

    def _is_credit_earned_by_agreement(
        self,
        connection: sqlite3.Connection,
        peer_id: str,
        credit: sqlite3.Row,
    ) -> bool:
        """
        Returns True if this row of the credits table should count as an
        agreement credit: our detection and other peers agreed with the
        report, the peer reported the target before we saw it ourselves,
        and it is the first credit of the peer for that target IP.
        """
        report = json.loads(credit["report_data"])
        # a credit that was earned by agreement and later reviewed as a
        # true positive by an analyst still counts, agreement_earned
        # remembers how it started
        was_earned_by_agreement = bool(
            credit["verdict"] == "corroborated"
            or report.get("agreement_earned")
        )
        if not was_earned_by_agreement:
            return False
        if not self._was_reported_before_local_detection(connection, report):
            return False
        first_credit = self._get_first_positive_reward(
            connection, peer_id, self._get_target_ip(credit["target_key"])
        )
        return self._is_first_credit_for_target_ip(
            first_credit,
            credit["target_key"],
            credit["evidence_type"],
            credit["rule_version"],
        )

    def get_detector_adjustments_of_peer(
        self, peer_id: str
    ) -> list[dict[str, Any]]:
        """
        Returns the trust adjustment of every detector this peer has a
        credit or a rejection for, 100 detectors at most. Meant for showing
        the peer in the web interface.

        Each item has evidence_type, rule_version and the fields returned
        by get_detector_trust_adjustment_of_peer().
        """
        with self.connect() as connection:
            detectors = connection.execute(
                "SELECT evidence_type, rule_version FROM credits WHERE peer_id=? UNION SELECT evidence_type, rule_version FROM rejections WHERE peer_id=? LIMIT 100",
                (peer_id, peer_id),
            ).fetchall()
        return [
            {
                "evidence_type": evidence_type,
                "rule_version": rule_version,
                **self.get_detector_trust_adjustment_of_peer(
                    peer_id, evidence_type, rule_version
                ),
            }
            for evidence_type, rule_version in detectors
        ]
