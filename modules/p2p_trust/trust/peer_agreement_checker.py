# SPDX-License-Identifier: GPL-2.0-only
"""
Checks if enough other peers, and our own detection, said the same thing
as a peer report, close enough in time.
"""

import json
import sqlite3
from typing import Any


class PeerAgreementChecker:
    """
    The part of ReportValidator that decides if a peer report is backed by
    our own evidence and by enough other peers.

    Why we need it:
        - most reports are never reviewed by an analyst. when a peer told
          us about an IP before we detected it ourselves, and enough other
          peers said the same within a short time, we can still count the
          report as right.
        - peers can lie or repeat each other, so every peer and every
          local evidence that is counted has to pass the same checks.

    How we use it:
        - it is only used as a parent class of ReportValidator. it uses
          self.agreement (PeerAgreementSettings) and a few small helpers
          of ReportValidator (_get_review_verdict(), _is_same_detection(),
          _did_arrive_before(), _get_first_local_arrival_order()).
        - ReportValidator calls _get_agreement_proof_ids() with a stored
          report. an empty list means there is no agreement.
        - it only reads the db through the connection it is given.
    """

    def _get_agreement_proof_ids(
        self, connection: sqlite3.Connection, report: dict[str, Any]
    ) -> list[str]:
        """
        Checks if we can believe a peer report that no analyst reviewed.
        We believe it when all of these happened close in time (see
        local_p2p.report_agreement in slips.yaml):
        - the peer told us about the IP before we detected it ourselves,
        - then one of our own detectors saw the same thing,
        - and enough other peers also reported the same thing before we
          detected it.

        Returns the ids of the records that prove it: our evidence, the
        report, and 1 report of each peer that agrees. returns an empty
        list when there is not enough agreement.
        """
        if not self._can_report_earn_agreement(report):
            return []
        first_local_arrival_order = self._get_first_local_arrival_order(
            connection, report["target_key"]
        )
        if first_local_arrival_order is None or not self._did_arrive_before(
            report, first_local_arrival_order
        ):
            return []
        local_records = self._get_local_evidence_near_report(
            connection, report
        )
        if not local_records:
            return []
        peer_reports = self._get_peer_reports_near_report(connection, report)
        for local in local_records:
            if not self._can_local_evidence_confirm_report(
                connection, local, report
            ):
                continue
            witnesses = [
                peer_report
                for peer_report in peer_reports
                if self._is_valid_witness(
                    connection,
                    peer_report,
                    report,
                    local,
                    first_local_arrival_order,
                )
            ]
            witnesses.sort(key=lambda witness: witness["observed_at"])
            proof_ids = self._find_enough_peers_in_one_window(
                local, report, witnesses
            )
            if proof_ids:
                return proof_ids
        return []

    def _is_too_weak_for_agreement(self, record: dict[str, Any]) -> bool:
        """
        True when the evidence or report doesn't say the IP is malicious
        (score of 0 or less) or its confidence is under the configured
        minimum.
        """
        return (
            record.get("score", 0) <= 0
            or record.get("confidence", 0) < self.agreement.min_confidence
        )

    def _can_report_earn_agreement(self, report: dict[str, Any]) -> bool:
        if not self.agreement.enabled:
            return False
        if report["detector"].get("rule_version") == "legacy":
            return False
        return not self._is_too_weak_for_agreement(report)

    def _get_local_evidence_near_report(
        self, connection: sqlite3.Connection, report: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """
        Returns our own evidence about the reported IP that is at most
        window_seconds before or after the report, newest first (max 256).
        """
        window_seconds = self.agreement.window_seconds
        return [
            json.loads(row[0])
            for row in connection.execute(
                "SELECT data FROM observations WHERE target_key=? AND observed_at BETWEEN ? AND ? "
                "AND json_extract(data, '$.peer_id')='' ORDER BY observed_at DESC LIMIT 256",
                (
                    report["target_key"],
                    report["observed_at"] - window_seconds,
                    report["observed_at"] + window_seconds,
                ),
            )
        ]

    def _get_peer_reports_near_report(
        self, connection: sqlite3.Connection, report: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """
        Returns the peer reports about the same IP and evidence type that
        are at most window_seconds before or after the given report,
        newest first (max 512). they come from the reports table and from
        the copies of peer reports kept in the observations table, so the
        same report can be there twice, and the given report is there too.
        """
        window_seconds = self.agreement.window_seconds
        query_values = (
            report["target_key"],
            report["detector"]["evidence_type"],
            report["observed_at"] - window_seconds,
            report["observed_at"] + window_seconds,
        )
        return [
            json.loads(row[0])
            for row in connection.execute(
                "SELECT data, observed_at FROM reports WHERE target_key=? AND evidence_type=? AND observed_at BETWEEN ? AND ? "
                "UNION ALL SELECT data, observed_at FROM observations WHERE target_key=? "
                "AND json_extract(data, '$.peer_id')<>'' "
                "AND json_extract(data, '$.detector.evidence_type')=? AND observed_at BETWEEN ? AND ? "
                "ORDER BY observed_at DESC LIMIT 512",
                query_values * 2,
            )
        ]

    def _can_local_evidence_confirm_report(
        self,
        connection: sqlite3.Connection,
        local: dict[str, Any],
        report: dict[str, Any],
    ) -> bool:
        """
        True when our own evidence is strong enough, is the same detection
        as the report, and no analyst said it is a false positive.
        """
        if self._is_too_weak_for_agreement(local):
            return False
        if not self._is_same_detection(
            local.get("provenance", {}), report["detector"]
        ):
            return False
        return self._get_review_verdict(connection, local["id"]) not in {
            "false_positive",
            "conflict",
        }

    def _is_valid_witness(
        self,
        connection: sqlite3.Connection,
        witness: dict[str, Any],
        report: dict[str, Any],
        local: dict[str, Any],
        first_local_arrival_order: int,
    ) -> bool:
        """
        A witness is a report from another peer that backs the given report.
        It only counts when it also reached us before our own detection, is
        strong enough, is the same detection as the report and as our
        evidence, is close in time to both, and no analyst said it is a
        false positive.
        """
        peer_id = witness.get("peer_id")
        detection_times = (
            local["observed_at"],
            report["observed_at"],
            witness["observed_at"],
        )
        if not peer_id or not self._did_arrive_before(
            witness, first_local_arrival_order
        ):
            return False
        if peer_id == report["peer_id"] or self._is_too_weak_for_agreement(
            witness
        ):
            return False
        witness_detector = witness.get("detector", {})
        if witness_detector.get("rule_version") == "legacy":
            return False
        if not self._is_same_detection(witness_detector, report["detector"]):
            return False
        if not self._is_same_detection(
            witness_detector, local.get("provenance", {})
        ):
            return False
        seconds_apart = max(detection_times) - min(detection_times)
        if seconds_apart > self.agreement.window_seconds:
            return False
        return self._get_review_verdict(connection, witness["id"]) not in {
            "false_positive",
            "conflict",
        }

    def _find_enough_peers_in_one_window(
        self,
        local: dict[str, Any],
        report: dict[str, Any],
        witnesses: list[dict[str, Any]],
    ) -> list[str]:
        """
        Looks for a stretch of window_seconds that has our evidence, the
        report and witnesses from enough different peers. min_peers counts
        the peer that sent the report too.

        We slide a window over the witnesses, which must be sorted by
        observed_at, and count how many witnesses each peer has inside it.

        Returns the proof ids of the first window that has enough peers,
        or an empty list.
        """
        window_seconds = self.agreement.window_seconds
        first_in_window = 0
        # index of the first witness that is after the window
        end_of_window = 0
        witnesses_per_peer = {}
        for window_start in self._get_possible_window_starts(
            local, report, witnesses
        ):
            # take in the witnesses up to the end of this window
            while (
                end_of_window < len(witnesses)
                and witnesses[end_of_window]["observed_at"]
                <= window_start + window_seconds
            ):
                peer_id = witnesses[end_of_window]["peer_id"]
                witnesses_per_peer[peer_id] = (
                    witnesses_per_peer.get(peer_id, 0) + 1
                )
                end_of_window += 1
            # drop the witnesses that are now before the window
            while (
                first_in_window < end_of_window
                and witnesses[first_in_window]["observed_at"] < window_start
            ):
                peer_id = witnesses[first_in_window]["peer_id"]
                witnesses_per_peer[peer_id] -= 1
                if not witnesses_per_peer[peer_id]:
                    del witnesses_per_peer[peer_id]
                first_in_window += 1
            if len(witnesses_per_peer) >= self.agreement.min_peers - 1:
                proof_ids = self._get_proof_ids_of_window(
                    local, report, witnesses[first_in_window:end_of_window]
                )
                if proof_ids:
                    return proof_ids
        return []

    def _get_possible_window_starts(
        self,
        local: dict[str, Any],
        report: dict[str, Any],
        witnesses: list[dict[str, Any]],
    ) -> list[float]:
        """
        Returns the start times worth trying, sorted. a window that has
        both our evidence and the report has to start between
        (the later of the 2) - window_seconds and the earlier of the 2.
        we try these 2 limits and the time of each witness between them.
        """
        earlier_of_the_two = min(local["observed_at"], report["observed_at"])
        earliest_start = (
            max(local["observed_at"], report["observed_at"])
            - self.agreement.window_seconds
        )
        return sorted(
            {
                earliest_start,
                earlier_of_the_two,
                *(
                    witness["observed_at"]
                    for witness in witnesses
                    if earliest_start
                    <= witness["observed_at"]
                    <= earlier_of_the_two
                ),
            }
        )

    def _get_proof_ids_of_window(
        self,
        local: dict[str, Any],
        report: dict[str, Any],
        witnesses_in_window: list[dict[str, Any]],
    ) -> list[str]:
        """
        Returns the id of our evidence, of the report, and of the first
        witness of each other peer, until we have min_peers peers.
        returns an empty list if the window does not have enough peers.
        """
        proof_ids = [local["id"], report["id"]]
        agreeing_peers = {report["peer_id"]}
        for witness in witnesses_in_window:
            if witness["peer_id"] not in agreeing_peers:
                agreeing_peers.add(witness["peer_id"])
                proof_ids.append(witness["id"])
            if len(agreeing_peers) >= self.agreement.min_peers:
                return proof_ids
        return []
