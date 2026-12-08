# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
from typing_extensions import List
from typing import Callable
import time

from slips_files.common.printer import Printer
from slips_files.core.database.database_manager import DBManager
from slips_files.core.output import Output
from modules.p2p_trust.trust.report_validation_settings import (
    LOCAL_REPUTATION_HALF_LIFE_SECONDS,
)
from modules.p2p_trust.trust.report_validator import (
    REPORT_MATCH_WINDOW_SECONDS,
    ReportValidator,
)
from modules.p2p_trust.trust.trust_adjustment_calculator import (
    MAX_TRUST_CREDIT,
)

RELIABILITY_WEIGHT = 0.7
# the trust we have in a peer always stays between these two values
MIN_PEER_TRUST = -0.5
MAX_PEER_TRUST = 0.85
# when slips itself sees the reporter's ip as malicious with a score and a
# confidence of at least this much, the reporter can't earn extra trust
MALICIOUS_REPORTER_THRESHOLD = 0.8


def convert_slips_score_to_peer_behavior_score(maliciousness: float) -> float:
    """
    slips scores an ip from 0 (nothing detected) to 1 (malicious).
    the trust formula of the p2p thesis (see docs/P2P.md) wants the
    behavior of a peer from 1 (benign) to -1 (malicious) instead.
    this converts the first to the second.
    """
    return 1 - 2 * maliciousness


def is_reporter_seen_as_malicious(score: float, confidence: float) -> bool:
    """
    True when slips itself is sure that the ip of the reporter is malicious
    """
    return (
        score >= MALICIOUS_REPORTER_THRESHOLD
        and confidence >= MALICIOUS_REPORTER_THRESHOLD
    )


def limit_peer_trust(trust: float) -> float:
    """keeps the trust between MIN_PEER_TRUST and MAX_PEER_TRUST"""
    return max(MIN_PEER_TRUST, min(MAX_PEER_TRUST, trust))


def compute_peer_trust_details(
    reliability: float,
    score: float | None,
    confidence: float | None,
    reliability_weight: float = RELIABILITY_WEIGHT,
    agreement_credit: float = 0.0,
) -> dict[str, float | bool | None]:
    """
    Computes how much we trust a peer, and returns the trust together
    with how much each input added to it, so it can be shown to the user.

    :param reliability: how reliable the peer is in communication, from
     0 to 1. measured by the go pigeon
    :param score: what slips thinks of the peer's ip, from 0 to 1
     (malicious). None means slips never saw it
    :param confidence: how sure slips is of that score. None or 0 means
     the score is not used
    :param reliability_weight: how much the reliability counts
    :param agreement_credit: extra trust the peer earned because its past
     reports matched what slips detected locally
    """
    is_ip_scored_by_slips = (
        score is not None and confidence is not None and confidence > 0
    )
    local_behavior = (
        convert_slips_score_to_peer_behavior_score(score) * confidence
        if is_ip_scored_by_slips
        else 0.0
    )
    communication = reliability * reliability_weight
    base_trust = (communication + local_behavior) / 2
    earned_credit = min(MAX_TRUST_CREDIT, max(0.0, agreement_credit))
    if is_ip_scored_by_slips and is_reporter_seen_as_malicious(
        score, confidence
    ):
        earned_credit = 0.0
    return {
        "trust": limit_peer_trust(base_trust + earned_credit),
        "base_trust": base_trust,
        "agreement": earned_credit,
        "communication": communication / 2,
        "local_behavior": local_behavior / 2,
        "local_assessed": is_ip_scored_by_slips,
        "local_maliciousness": score if is_ip_scored_by_slips else None,
        "local_confidence": confidence if is_ip_scored_by_slips else 0.0,
        "communication_limit": reliability_weight / 2,
    }


class BaseModel:
    """
    This class implements a set of methods that get data from the database
    and compute a reputation based on that. Methods
    from this class are requested by the main module process on behalf on
     SLIPS, when SLIPS wants to know the network's
    opinion on peer or IP address.
    This class only uses data that is already inserted in the database. It
    doesn't issue any requests to other peers.
    """

    name = "p2p_base_model"

    def __init__(
        self,
        logger: Output,
        trustdb,
        main_slips_db: DBManager,
        report_validator: ReportValidator | None = None,
        get_network_id: Callable[[], str] | None = None,
        local_reputation_half_life: float = LOCAL_REPUTATION_HALF_LIFE_SECONDS,
    ):
        self.trustdb = trustdb
        self.main_slips_db = main_slips_db
        self.printer = Printer(logger, self.name)
        self.reliability_weight = RELIABILITY_WEIGHT
        self.report_validator = report_validator
        self.get_network_id = get_network_id
        self.local_reputation_half_life = local_reputation_half_life
        # filled by the last get_opinion_on_ip() call that used validated
        # reports. says how much the peers backed up the reported ip
        # ("support"), which peers did, and the opinion of each detector
        # family.
        self.last_corroboration = {"target": "", "support": 0, "peers": []}

    def print(self, *args, **kwargs):
        return self.printer.print(*args, **kwargs)

    def get_opinion_on_ip(
        self, ipaddr: str, after_id: int | None = None
    ) -> tuple[float | None, float | None]:
        """
        Compute the network's opinion for a given IP

        Reports about the IP and the reporter's credentials are fetched from
        the database. An opinion for that IP is
        computed and cached in the database for later use.

        :param ipaddr: The IP address for which the opinion is computed
        :param after_id: only use the reports stored after the report with
         this id, aka the replies to the request we just sent
        :return: average peer reputation, final score and final confidence
        """

        if getattr(self, "report_validator", None) is not None:
            opinion = self._get_opinion_from_validated_reports(
                ipaddr, after_id
            )
            if opinion[0] is not None:
                self.trustdb.update_cached_network_opinion(
                    "ip", ipaddr, *opinion, 0
                )
            return opinion

        # get report on that ip that is at most max_age old
        # if no such report is found:
        # reports_on_ip looks like this:
        # [(report_score, report_confidence, reporter_reliability,
        # reporter_score, reporter_confidence, reporter_ipaddress), ...]
        reports_on_ip: List[tuple] = (
            self.trustdb.get_opinion_on_ip(ipaddr, after_id)
            if after_id is not None
            else self.trustdb.get_opinion_on_ip(ipaddr)
        )
        if len(reports_on_ip) == 0:
            return None, None
        combined_score, combined_confidence = self.assemble_peer_opinion(
            reports_on_ip
        )

        self.trustdb.update_cached_network_opinion(
            "ip", ipaddr, combined_score, combined_confidence, 0
        )
        return combined_score, combined_confidence

    def _get_opinion_from_validated_reports(
        self, ipaddr: str, after_id: int | None
    ) -> tuple[float | None, float | None]:
        """
        Computes the network's opinion on the given ip from the reports
        kept by the ReportValidator.

        Detectors that tend to be wrong together are in the same
        "family". All reports of the same family are merged into one
        opinion first, then the opinions of all families are averaged.
        This way 5 peers repeating the same detection don't count as 5
        separate confirmations.

        Also fills self.last_corroboration.

        :param after_id: only use the reports stored after the report with
         this id, aka the replies to the request we just sent
        :return: (score, confidence), or (None, None) when no report can
         be used
        """
        target = f"{self.get_network_id()}|{ipaddr}"
        reports = self.report_validator.get_recent_reports_about_target(target)
        # {detector family: {peer id: (score, confidence, trust)}}
        opinions_per_family = {}
        # families that have a report the user reviewed as true positive
        confirmed_families = set()
        # tuples of (support value, peer id, detector family)
        support_candidates = []
        # filled while going through the reports, so we read the credit
        # of each peer and the weight of each detector once only
        agreement_credits = {}
        detector_weights = {}
        for report in reports:
            if self._is_report_from_before_request(report, after_id):
                continue
            weighed_report = self._weigh_report(
                report, ipaddr, agreement_credits, detector_weights
            )
            if weighed_report is None:
                continue
            peer_id = weighed_report["peer_id"]
            family = weighed_report["family"]
            confidence = weighed_report["confidence"]
            trust = weighed_report["trust"]
            if weighed_report["verdict"] == "true_positive":
                confirmed_families.add(family)
            # each peer counts once in each family. we keep its report
            # with the highest confidence.
            opinions_of_family = opinions_per_family.setdefault(family, {})
            previous_opinion = opinions_of_family.get(peer_id)
            if previous_opinion is None or confidence > previous_opinion[1]:
                opinions_of_family[peer_id] = (
                    report["score"],
                    confidence,
                    trust,
                )
            if self._is_recent_report_with_known_detector(report):
                support_candidates.append(
                    (
                        max(0, trust) * confidence * report["score"],
                        peer_id,
                        family,
                    )
                )

        support, supporting_peers = self._sum_independent_support(
            support_candidates
        )
        self.last_corroboration = {
            "target": target,
            "support": support,
            "peers": supporting_peers,
        }
        family_opinions = self._merge_opinions_of_each_family(
            opinions_per_family, confirmed_families
        )
        self.last_corroboration["families"] = family_opinions
        if not family_opinions:
            return None, None
        number_of_families = len(family_opinions)
        return (
            sum(opinion["score"] for opinion in family_opinions.values())
            / number_of_families,
            sum(opinion["confidence"] for opinion in family_opinions.values())
            / number_of_families,
        )

    @staticmethod
    def _is_report_from_before_request(
        report: dict, after_id: int | None
    ) -> bool:
        """
        True when the report was already stored before we sent the
        current request to the peers, so it is not a reply to it.
        when after_id is None all reports are used.
        """
        return (
            after_id is not None and report.get("raw_report_id", 0) <= after_id
        )

    @staticmethod
    def _is_reporter_usable(
        reporter_ip, reported_ip: str, reliability: float | None
    ) -> bool:
        """
        we can't use a report when we don't know the ip of the reporter,
        when the reporter reports itself, or when the go pigeon didn't
        measure the reliability of the reporter yet.
        """
        if not reporter_ip or reporter_ip == reported_ip:
            return False
        return reliability is not None

    @staticmethod
    def _is_recent_report_with_known_detector(report: dict) -> bool:
        """
        only these reports count as support for the reported ip: the peer
        blamed the ip in the last REPORT_MATCH_WINDOW_SECONDS, and it told us
        which detector made the detection ("legacy" reports come from
        old slips versions that don't say that).
        """
        return (
            report["detector"]["evidence_type"] != "legacy"
            and report.get("blame_at", 0)
            >= time.time() - REPORT_MATCH_WINDOW_SECONDS
        )

    def _weigh_report(
        self,
        report: dict,
        reported_ip: str,
        agreement_credits: dict,
        detector_weights: dict,
    ) -> dict | None:
        """
        Works out how much the given report counts: how much we trust the
        peer for this kind of detection, and the confidence left after
        we take into account how often this detector was right before.

        Also saves the trust of the reporter in the slips db.

        :param agreement_credits: {peer id: credit}, filled here
        :param detector_weights: {(evidence type, rule version,
         network id): weight}, filled here
        :return: None when the report can't be used
        """
        peer_id = report["peer_id"]
        _, reporter_ip = self.trustdb.get_ip_of_peer(peer_id)
        reliability = self.trustdb.get_reporter_reliability(peer_id)
        if not self._is_reporter_usable(reporter_ip, reported_ip, reliability):
            return None

        local_score, local_confidence = self._get_local_opinion_on_reporter(
            reporter_ip
        )
        if peer_id not in agreement_credits:
            agreement_credits[peer_id] = (
                self.report_validator.get_agreement_trust_adjustment_of_peer(
                    peer_id
                )["adjustment"]
            )
        trust = self._compute_trust_in_report(
            report,
            reliability,
            local_score,
            local_confidence,
            agreement_credits[peer_id],
        )
        confidence = self._get_weighted_report_confidence(
            report, detector_weights
        )
        verdict = self.report_validator.get_report_verdict(report)
        if verdict in {"false_positive", "conflict"}:
            confidence = 0
        family = report["detector"]["family"]
        self.main_slips_db.set_peer_trust(
            reporter_ip,
            self.compute_peer_trust(
                reliability, local_score, local_confidence
            ),
        )
        return {
            "peer_id": peer_id,
            "family": family,
            "confidence": confidence,
            "trust": trust,
            "verdict": verdict,
        }

    def _get_local_opinion_on_reporter(
        self, reporter_ip: str
    ) -> tuple[float, float]:
        """
        Returns the (score, confidence) slips has for the ip of the
        reporter. when slips never saw that ip, returns (0.5, 0.0) so
        the score doesn't change the trust.
        """
        local_score, local_confidence, _ = (
            self.report_validator.get_local_opinion_of_target(
                f"{self.get_network_id()}|{reporter_ip}",
                max_age=None,
                decay_half_life=self.local_reputation_half_life,
            )
        )
        if local_score is None or local_confidence is None:
            return 0.5, 0.0
        return local_score, local_confidence

    def _compute_trust_in_report(
        self,
        report: dict,
        reliability: float,
        local_score: float,
        local_confidence: float,
        agreement_credit: float,
    ) -> float:
        """
        Returns the trust we have in the reporter for this kind of
        detection. this is the trust in the peer, plus or minus what the
        user's reviews (true/false positive) of the peer's earlier
        reports of the same detector say.

        the agreement credit and the review bonus together never add
        more than MAX_TRUST_CREDIT, and a reporter that slips sees as malicious
        gets no bonus at all.
        """
        trust = self.compute_peer_trust(
            reliability,
            local_score,
            local_confidence,
            agreement_credit=agreement_credit,
        )
        detector = report["detector"]
        review_adjustment = (
            self.report_validator.get_detector_trust_adjustment_of_peer(
                report["peer_id"],
                detector["evidence_type"],
                detector["rule_version"],
            )
        )
        review_bonus = min(
            MAX_TRUST_CREDIT - agreement_credit,
            review_adjustment["adjustment"],
        )
        if is_reporter_seen_as_malicious(local_score, local_confidence):
            review_bonus = min(0, review_bonus)
        return limit_peer_trust(trust + review_bonus)

    def _get_weighted_report_confidence(
        self, report: dict, detector_weights: dict
    ) -> float:
        """
        Returns the confidence of the report multiplied by the weight of
        its detector. the weight goes down when the reports of this
        detector were reviewed as wrong before.
        """
        detector = report["detector"]
        evidence_type = detector["evidence_type"]
        rule_version = detector["rule_version"]
        detector_in_network = (
            evidence_type,
            rule_version,
            report["network_id"],
        )
        if detector_in_network not in detector_weights:
            detector_weights[detector_in_network] = (
                self.report_validator.get_detector_weight(
                    evidence_type, rule_version, report["network_id"] + "|"
                )
            )
        return report["confidence"] * detector_weights[detector_in_network]

    @staticmethod
    def _sum_independent_support(
        support_candidates: list[tuple],
    ) -> tuple[float, list]:
        """
        Sums the support of the reports that don't depend on each other.
        each peer and each detector family is counted once only, the
        strongest report first. reports of an unknown family are skipped.

        :param support_candidates: (support value, peer id, family) tuples
        :return: the total support and the sorted ids of the counted peers
        """
        counted_peers, counted_families = set(), set()
        support = 0.0
        for value, peer_id, family in sorted(support_candidates, reverse=True):
            is_independent = (
                peer_id not in counted_peers
                and family not in counted_families
                and family != "unknown"
            )
            if is_independent:
                support += value
                counted_peers.add(peer_id)
                counted_families.add(family)
        return support, sorted(counted_peers)

    @staticmethod
    def _merge_opinions_of_each_family(
        opinions_per_family: dict, confirmed_families: set
    ) -> dict:
        """
        Merges the reports of each detector family into one opinion.
        peers we trust more count more in the score.

        :param opinions_per_family: {family: {peer id: (score, confidence,
         trust)}}
        :return: {family: {"score": .., "confidence": .., "validated": ..}}
         "validated" is True when the user reviewed a report of this
         family as true positive
        """
        family_opinions = {}
        for family, opinions_of_peers in opinions_per_family.items():
            opinions = list(opinions_of_peers.values())
            # move the trust from [-1, 1] to [0, 1]
            total_trust = sum((trust + 1) / 2 for _, _, trust in opinions)
            score = (
                sum(score * (trust + 1) / 2 for score, _, trust in opinions)
                / total_trust
            )
            confidence = sum(
                max(0, trust * confidence) for _, confidence, trust in opinions
            ) / len(opinions)
            family_opinions[family] = {
                "score": score,
                "confidence": confidence,
                "validated": family in confirmed_families,
            }
        return family_opinions

    def compute_peer_trust(
        self,
        reliability: float,
        score: float,
        confidence: float,
        agreement_credit: float = 0.0,
    ) -> float:
        """
        Computes the trust we have in a peer, using equation 3.1 of the
        p2p thesis (see docs/P2P.md).

        :param reliability: how reliable the peer is in communication,
         measured by the go pigeon
        :param score: what slips thinks of the reporter's ip, from 0 to 1
         (malicious)
        :param confidence: how sure slips is of that score, from 0 to 1
        :param agreement_credit: extra trust the peer earned because its
         past reports matched what slips detected locally
        :return: the trust in this peer, before the changes that depend
         on the reported detection are applied
        """
        return compute_peer_trust_details(
            reliability,
            score,
            confidence,
            self.reliability_weight,
            agreement_credit,
        )["trust"]

    def normalize_peer_reputations(self, peers: list) -> (float, float, list):
        """
        Normalize peer reputation

        A list of peer reputations is scaled so that the reputations sum to
         one, while keeping the hierarchy.

        :param peers: a list of peer reputations
        :return: weighted trust value
        """

        # move trust values from [-1, 1] to [0, 1]
        normalized_trust = [(t + 1) / 2 for t in peers]

        normalize_net_trust_sum = sum(normalized_trust)

        weighted_trust = [
            nt / normalize_net_trust_sum for nt in normalized_trust
        ]
        return weighted_trust

    def assemble_peer_opinion(self, data: list) -> (float, float, float):
        """
        Assemble reports given by all peers and compute the overall
        network opinion.

        The opinion is computed by using data from the database, which is a
        list of values: [report_score,
        report_confidence, reporter_reliability, reporter_score,
        reporter_confidence]. The reputation value for a peer
        is computed, then normalized across all peers, and the reports are
         multiplied by this value. The average peer
        reputation, final score and final confidence is returned

        :param data: a list of peers and their reports, in the format given
         by TrustDB.get_opinion_on_ip()
         (
            report_score,
            report_confidence,
            reporter_reliability,
            reporter_score, # what does slips think about the reporter's ip
            # how confident slips is about the reporter's ip's score
            reporter_confidence,
            reporter_ipaddress,
        )
        :return: average peer reputation, final score and final confidence
        """
        report_groups = []

        for peer_report in data:
            # each tuple holds the summed score and confidence of all the
            # reports a peer sent about this ip. tuples of 6 values don't
            # have the number of reports at the end, they are 1 report.
            if len(peer_report) == 6:
                (
                    report_score_sum,
                    report_confidence_sum,
                    reporter_reliability,
                    reporter_score,
                    reporter_confidence,
                    reporter_ipaddress,
                ) = peer_report
                report_count = 1
            else:
                (
                    report_score_sum,
                    report_confidence_sum,
                    reporter_reliability,
                    reporter_score,
                    reporter_confidence,
                    reporter_ipaddress,
                    report_count,
                ) = peer_report

            peer_trust = self.compute_peer_trust(
                reporter_reliability, reporter_score, reporter_confidence
            )
            report_groups.append(
                (
                    report_score_sum,
                    report_confidence_sum,
                    peer_trust,
                    report_count,
                )
            )
            self.main_slips_db.set_peer_trust(reporter_ipaddress, peer_trust)

        normalized_trust_sum = sum(
            ((peer_trust + 1) / 2) * count
            for _, _, peer_trust, count in report_groups
        )
        combined_score = sum(
            report_score_sum * ((peer_trust + 1) / 2) / normalized_trust_sum
            for report_score_sum, _, peer_trust, _ in report_groups
        )
        combined_confidence = sum(
            max(0, report_confidence_sum * peer_trust)
            for _, report_confidence_sum, peer_trust, _ in report_groups
        ) / sum(count for _, _, _, count in report_groups)

        # to ensure the score and confidence are within the range [0, 1]
        # this avoids python issues with negative values or values
        # slightly above 1.0
        combined_score = min(1.0, max(0.0, combined_score))
        combined_confidence = min(1.0, max(0.0, combined_confidence))

        return combined_score, combined_confidence
