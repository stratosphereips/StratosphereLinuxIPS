# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import time
import json
from typing import (
    List,
    Tuple,
    Optional,
    Dict,
    Union,
    Any,
    Callable,
)
from slips_files.common.slips_utils import utils
from slips_files.core.structures.alerts import (
    Alert,
    alert_to_dict,
)
from slips_files.core.structures.evidence import (
    Evidence,
    EvidenceSignal,
    EvidenceType,
    Victim,
    IoCType,
    Attacker,
    TimeWindow,
)
from slips_files.core.structures.risk_weights import (
    RiskWeight,
    convert_weight_to_risk_weight_enum_member,
)

# these 2 scripts run inside redis, so storing or deleting an evidence and
# updating the number of evidence happen together. the number can't go wrong
# when the same evidence is stored or deleted twice.
# KEYS: the evidence hash of the profile and timewindow, the evidence counter.
# ARGV: the evidence id, and the evidence itself when storing.
STORE_EVIDENCE_AND_COUNT_IT = """
if redis.call('HSETNX', KEYS[1], ARGV[1], ARGV[2]) == 0 then
    return 0
end
redis.call('INCR', KEYS[2])
return 1
"""

DELETE_EVIDENCE_AND_UNCOUNT_IT = """
if redis.call('HDEL', KEYS[1], ARGV[1]) == 0 then
    return 0
end
redis.call('DECR', KEYS[2])
return 1
"""


class AlertHandler:
    """
    Helper class for the Redis class in database.py
    Contains all the logic related to setting and retrieving evidence and alerts in the db
    """

    r: Any
    # stored in the alerted-evidence set to mark that it was fully built
    ALERTED_EVIDENCE_MARKER = "__indexed__"
    constants: Any
    channels: Any
    default_ttl: int
    width: float
    conf: Any
    default_evidence_signal: str
    evidence_signal_overrides: Dict[str, str]
    publish: Callable[..., Any]
    zadd_but_keep_n_entries: Callable[..., Any]
    get_tw_start_time: Callable[..., Any]
    get_first_flow_time: Callable[..., Any]
    get_domain_data: Callable[..., Any]
    get_asn_info: Callable[..., Any]
    get_ip_identification: Callable[..., Any]
    is_blacklisted_domain: Callable[..., Any]
    is_blacklisted_ip: Callable[..., Any]
    set_ip_info: Callable[..., Any]
    set_profileid_field: Callable[..., Any]
    add_profile: Callable[..., Any]

    name = "alert_handler_db"

    def try_claim_alert_generation(self, profileid: str, twid: str) -> bool:
        """
        Atomically claim the right to generate an alert for one profile
        and time window.

        Multiple evidence-handler processes can independently observe
        the same profile/tw crossing the detection threshold at
        essentially the same time. this uses Redis's
        atomic SET...NX so exactly one caller wins the claim; everyone
        else gets False immediately and simply skips alert generation
        for this evidence - no waiting involved.

        Parameters:
            profileid: Profile whose alert is being claimed.
            twid: Time window whose alert is being claimed.

        Returns:
            True when this call won the claim, False when another
            process already holds it.
        """
        claim_key = f"alert_claim:{profileid}:{twid}"
        # expires after 0.3s
        alert_claim_ttl_ms = 300_000
        return bool(self.r.set(claim_key, 1, nx=True, px=alert_claim_ttl_ms))

    def release_alert_claim(self, profileid: str, twid: str) -> None:
        """
        Release a previously won alert-generation claim.

        set_alert() resets the profile/tw's accumulated threat level to
        0, so evidence can legitimately re-cross the threshold and earn
        a new alert before the claim's TTL would otherwise expire. Call
        this right after persisting the alert so that next claim isn't
        stuck waiting out the TTL.

        Parameters:
            profileid: Profile whose alert claim is being released.
            twid: Time window whose alert claim is being released.
        """
        self.r.delete(f"alert_claim:{profileid}:{twid}")

    def set_evidence_causing_alert(self, alert: Alert):
        """
        When we have a bunch of evidence causing an alert,
        we associate all evidence IDs with the alert ID in our database
        """
        old_profileid_twid_alerts: Dict[str, List[str]]

        old_profileid_twid_alerts = self.get_profileid_twid_alerts(
            str(alert.profile), str(alert.timewindow)
        )

        alert_dict = {alert.id: json.dumps(alert.correl_id)}

        if old_profileid_twid_alerts:
            # update previous alerts for this profileid twid
            # add the alert we have to the old alerts of this profileid_twid
            old_profileid_twid_alerts.update(alert_dict)
            profileid_twid_alerts = json.dumps(old_profileid_twid_alerts)
        else:
            # no previous alerts for this profileid twid
            profileid_twid_alerts = json.dumps(alert_dict)

        index_key = self._get_alerted_evidence_key(
            str(alert.profile), str(alert.timewindow)
        )
        evidence_ids = list(alert.correl_id)
        if not self.r.sismember(index_key, self.ALERTED_EVIDENCE_MARKER):
            # the index doesn't exist yet, so it must include the evidence
            # of the older alerts too, not just this one.
            evidence_ids += self._extract_evidence_ids_from_alerts(
                old_profileid_twid_alerts
            )

        # store the alert and update the index atomically so they never
        # disagree about which evidence is already part of an alert
        pipe = self.r.pipeline()
        pipe.hset(
            f"{alert.profile}_{alert.timewindow}",
            self.constants.ALERTS,
            profileid_twid_alerts,
        )
        pipe.sadd(index_key, self.ALERTED_EVIDENCE_MARKER, *evidence_ids)
        pipe.expire(index_key, self.default_ttl)
        pipe.execute()

    @staticmethod
    def _get_alerted_evidence_key(profileid: str, twid: str) -> str:
        """
        Return the name of the redis set that holds the IDs of all evidence
        that are already part of an alert in the given profile and tw.

        Besides the evidence IDs, this set contains
        ALERTED_EVIDENCE_MARKER, which means the set was fully built.
        """
        return f"{profileid}_{twid}:alerted_evidence"

    @staticmethod
    def _extract_evidence_ids_from_alerts(
        alerts: Dict[str, str],
    ) -> List[str]:
        """
        Flatten the evidence IDs of all the given alerts into one list.

        :param alerts: {alert_id: json list of evidence IDs}, the format
            returned by get_profileid_twid_alerts()
        """
        return [
            evidence_id
            for serialized_ids in alerts.values()
            for evidence_id in json.loads(serialized_ids)
        ]

    def _build_alerted_evidence_index_if_missing(
        self, profileid: str, twid: str
    ) -> str:
        """
        Make sure the alerted-evidence set of the given profile and tw
        exists, and build it from the stored alerts if it doesn't.

        The set may be missing when it expired or when slips is
        continuing a run that was stored before this set existed.

        :param profileid: profile whose alerts are indexed
        :param twid: time window whose alerts are indexed
        :return: the name of the alerted-evidence set
        """
        key = self._get_alerted_evidence_key(profileid, twid)
        if self.r.sismember(key, self.ALERTED_EVIDENCE_MARKER):
            return key

        alerts = self.get_profileid_twid_alerts(profileid, twid)
        evidence_ids = self._extract_evidence_ids_from_alerts(alerts)
        pipe = self.r.pipeline()
        pipe.sadd(key, self.ALERTED_EVIDENCE_MARKER, *evidence_ids)
        pipe.expire(key, self.default_ttl)
        pipe.execute()
        return key

    def is_evidence_in_past_alert(
        self, profileid: str, twid: str, evidence_id: str
    ) -> bool:
        """
        Check if the given evidence is already part of an alert in the
        given profile and tw.

        Uses the alerted-evidence set instead of loading and decoding
        all the past alerts of this tw.

        :param profileid: profile the evidence belongs to
        :param twid: time window the evidence belongs to
        :param evidence_id: ID of the evidence to check
        :return: True if any past alert of this tw contains this evidence
        """
        key = self._get_alerted_evidence_key(profileid, twid)
        # one round trip to check the set is built and has the evidence
        is_index_built, is_alerted = self.r.smismember(
            key, [self.ALERTED_EVIDENCE_MARKER, evidence_id]
        )
        if is_index_built:
            return bool(is_alerted)

        key = self._build_alerted_evidence_index_if_missing(profileid, twid)
        return bool(self.r.sismember(key, evidence_id))

    def get_unalerted_processed_evidence(
        self, profileid: str, twid: str
    ) -> Dict[str, str]:
        """
        Get the evidence of the given profile and tw that was processed by
        the evidence handler but isn't part of any alert yet.

        Evidence IDs that are processed but were deleted from the
        evidence hash are skipped.

        :param profileid: profile the evidence belongs to
        :param twid: time window the evidence belongs to
        :return: {evidence_id: serialized evidence}
        """
        alerted_key = self._build_alerted_evidence_index_if_missing(
            profileid, twid
        )
        processed_key = (
            f"{self.constants.PROCESSED_EVIDENCE}_{profileid}_{twid}"
        )
        # returns IDs that are in the processed set but not in the alerted
        # set.
        unalerted_ids = list(self.r.sdiff(processed_key, alerted_key))
        if not unalerted_ids:
            return {}

        serialized_evidence = self.r.hmget(
            f"{profileid}_{twid}_evidence", unalerted_ids
        )
        return {
            evidence_id: evidence
            for evidence_id, evidence in zip(
                unalerted_ids, serialized_evidence
            )
            if evidence
        }

    def get_number_of_alerts_so_far(self):
        return self.r.get(self.constants.NUMBER_OF_ALERTS)

    def get_evidence_causing_alert(
        self, profileid, twid, alert_id: str
    ) -> list:
        """
        Returns all the IDs of evidence causing this alert
        :param alert_ID: ID of alert to export to warden server
        for example profile_10.0.2.15_timewindow1_4e4e4774-cdd7-4e10-93a3-e764f73af621
        """
        if alerts := self.r.hget(f"{profileid}_{twid}", self.constants.ALERTS):
            alerts = json.loads(alerts)
            return alerts.get(alert_id, False)
        return False

    def get_evidence_by_id(self, profileid: str, twid: str, evidence_id: str):
        evidence: Dict[str, dict] = self.get_twid_evidence(profileid, twid)
        if not evidence:
            return False

        # loop through each evidence in this tw
        for evidence_details in evidence.values():
            evidence_details = json.loads(evidence_details)
            if evidence_details.get("ID") == evidence_id:
                # found an evidence that has a matching ID
                return evidence_details

    def _classify_evidence_signal(
        self, evidence_type: EvidenceType
    ) -> EvidenceSignal:
        evidence_type_name = str(evidence_type).upper()
        signal = self.evidence_signal_overrides.get(
            evidence_type_name,
            self.default_evidence_signal,
        )
        try:
            return EvidenceSignal[str(signal).upper()]
        except KeyError:
            return EvidenceSignal.PAMP

    def set_flow_causing_evidence(self, uids: list, evidence_id):
        """
        Used to be able to add the "malicious" tag to the flows that caused
        an evidence in the sqlite db once an alert is generated
        """
        self.r.hset(
            self.constants.FLOWS_CAUSING_EVIDENCE,
            evidence_id,
            json.dumps(uids),
        )
        # expire if no TTL
        self.r.expire(
            self.constants.FLOWS_CAUSING_EVIDENCE, self.default_ttl, nx=True
        )

    def get_flows_causing_evidence(self, evidence_id) -> list:
        uids = self.r.hget(self.constants.FLOWS_CAUSING_EVIDENCE, evidence_id)
        return json.loads(uids) if uids else []

    def set_blocked_ip(
        self, ip: str, blocked_at: Optional[float] = None
    ) -> None:
        """Track an active firewall block and its original start time.

        Parameters:
            ip: Address currently enforced by the Slips firewall chain.
            blocked_at: Original Unix block timestamp, or now for a new rule.
        """
        timestamp = time.time() if blocked_at is None else float(blocked_at)
        self.zadd_but_keep_n_entries(
            self.constants.BLOCKED_IPS, {ip: timestamp}, max_entries=200
        )

    def is_ip_blocked(self, ip: str) -> Optional[float]:
        ts = self.r.zscore(self.constants.BLOCKED_IPS, ip)
        if ts is not None:
            return ts
        return None

    def del_blocked_ip(self, ip: str):
        # remove ip from the blocked_ips sorted set
        self.r.zrem(self.constants.BLOCKED_IPS, ip)

    def set_firewall_block_state(self, ip: str, state: Dict[str, Any]) -> None:
        """Store the current firewall block schedule for an IP."""
        self.r.hset(self.constants.FIREWALL_BLOCKS, ip, json.dumps(state))

    def get_firewall_block_states(self) -> Dict[str, Dict[str, Any]]:
        """Return current firewall block schedules indexed by IP."""
        states: Dict[str, Dict[str, Any]] = {}
        for ip, raw in self.r.hgetall(self.constants.FIREWALL_BLOCKS).items():
            try:
                state = json.loads(raw)
            except (TypeError, ValueError):
                continue
            if isinstance(state, dict):
                states[ip] = state
        return states

    def del_firewall_block_state(self, ip: str) -> None:
        """Remove the firewall block schedule for an unblocked IP."""
        self.r.hdel(self.constants.FIREWALL_BLOCKS, ip)

    def get_tw_limits(
        self,
        profileid: str,
        twid: str,
        fallback_time: Any = None,
    ) -> Tuple[float, float]:
        """
        Return the start and end timestamps of a time window.

        Parameters:
            profileid: Profile that owns the time window.
            twid: Canonical time-window identifier.
            fallback_time: Evidence timestamp used when Redis anchors expired.

        Returns:
            Start and end Unix timestamps.
        """
        twid_start_time = self.get_tw_start_time(profileid, twid)
        if twid_start_time is not None:
            return float(twid_start_time), float(twid_start_time) + self.width

        given_twid = int(twid.replace("timewindow", ""))
        known_windows = self.r.zrange(f"tws{profileid}", 0, 0, withscores=True)
        if known_windows:
            known_twid, known_start = known_windows[0]
            if isinstance(known_twid, bytes):
                known_twid = known_twid.decode()
            known_number = int(str(known_twid).replace("timewindow", ""))
            twid_start_time = float(known_start) + self.width * (
                given_twid - known_number
            )
        elif (first_twid_start_time := self.get_first_flow_time()) is not None:
            twid_start_time = float(first_twid_start_time) + self.width * (
                given_twid - 1
            )
        else:
            try:
                twid_start_time = float(fallback_time)
            except (TypeError, ValueError):
                try:
                    twid_start_time = float(
                        utils.convert_ts_format(fallback_time, "unixtimestamp")
                    )
                except (TypeError, ValueError):
                    twid_start_time = time.time()

        return twid_start_time, twid_start_time + self.width

    def _get_more_info_about_evidence(self, evidence) -> Evidence:
        """
        sets the SNI, rDNS, TI, AS of the given evidence's attacker and
        victim IPs
        """
        for entity_type in ("victim", "attacker"):
            entity: Union[Attacker, Victim]
            entity = getattr(evidence, entity_type, None)
            if not entity:
                # some evidence may not have a victim
                continue

            if entity.ioc_type == IoCType.IP:
                ip_identification: Dict[str, str]
                ip_identification = self.get_ip_identification(entity.value)
                entity.AS = ip_identification.get("AS")
                entity.TI = ip_identification.get("TI")
                entity.rDNS = ip_identification.get("rDNS")
                # the domains seen in the flow itself are more accurate
                # than the ones cached for this ip, so only fall back to
                # the cached ones when the evidence has none.
                if not entity.queries:
                    entity.SNI = entity.SNI or ip_identification.get("SNI")
                    entity.queries = ip_identification.get("queries")

            elif entity.ioc_type == IoCType.DOMAIN:
                domain_info: Any
                domain_info = self.get_domain_data(entity.value)
                # older runs may have stored the domain info serialized
                if isinstance(domain_info, str):
                    try:
                        domain_info = json.loads(domain_info)
                    except (TypeError, ValueError):
                        continue
                if not isinstance(domain_info, dict):
                    continue
                if not domain_info:
                    continue

                entity.CNAME = domain_info.get("CNAME", [])
                entity.DNS_resolution = domain_info.get("IPs", [])
                # can be a dict, a serialized dict, or a plain source name
                ti_info = domain_info.get("threatintelligence", {})
                if isinstance(ti_info, str):
                    # the TI info may be stored as a str, see #1873
                    try:
                        ti_info = json.loads(ti_info)
                    except json.JSONDecodeError:
                        ti_info = {"source": ti_info}
                entity.TI = (
                    ti_info.get("source")
                    if isinstance(ti_info, dict)
                    else None
                )
                # if any of the domain's ips have an asn, set it here to
                # check if it's whitelisted later
                for ip in entity.DNS_resolution:
                    entity.AS = self.get_asn_info(ip)
                    break

            setattr(evidence, entity_type, entity)
        return evidence

    def publish_evidence_added(self, evidence: Evidence) -> None:
        """
        Publish the given evidence in the evidence_added channel.

        Call this only after the evidence is stored in both redis and
        sqlite, so subscribers never receive evidence they can't
        find in the db yet.

        :param evidence: the evidence that was just stored
        """
        self.publish(
            self.channels.EVIDENCE_ADDED,
            json.dumps(utils.to_dict(evidence)),
        )

    def set_evidence(self, evidence: Evidence, notify: bool = True) -> bool:
        """
        Set the evidence for this Profile and Timewindow.
        :param evidence: an Evidence obj (defined in
        slips_files/core/structures/evidence.py) with all the
        evidence details,
        :param notify: if True, publish the evidence in the evidence_added
            channel right after storing it in redis. Pass False when the
            caller still has to store it in sqlite, and let the caller
            call publish_evidence_added() after that.
        :return: True if the evidence was stored, False if it's disabled
            in the config or was already stored.
        """
        # create the profile if it doesn't exist
        self.add_profile(str(evidence.profile), evidence.timestamp)
        # normalize confidence, should range from 0 to 1
        evidence.confidence = min(evidence.confidence, 1)
        evidence.evidence_signal = self._classify_evidence_signal(
            evidence.evidence_type
        )

        # Ignore evidence if it's disabled in the configuration file
        if evidence.evidence_type in self.conf.disabled_detections():
            return False

        self.set_flow_causing_evidence(evidence.uid, evidence.id)
        evidence = self._get_more_info_about_evidence(evidence)

        evidence_to_send: dict = utils.to_dict(evidence)
        evidence_to_send: str = json.dumps(evidence_to_send)

        evidence_hash = f"{evidence.profile}_{evidence.timewindow}_evidence"
        # This is done to ignore repetition.
        was_evidence_stored = self.r.eval(
            STORE_EVIDENCE_AND_COUNT_IT,
            2,
            evidence_hash,
            self.constants.NUMBER_OF_EVIDENCE,
            evidence.id,
            evidence_to_send,
        )
        if not was_evidence_stored:
            return False

        if notify:
            self.publish(self.channels.EVIDENCE_ADDED, evidence_to_send)
        return True

    def set_alert(self, alert: Alert):
        self.set_evidence_causing_alert(alert)
        # reset the accumulated threat level now that an alert is generated
        self._set_accumulated_threat_level(alert, 0)
        self.publish(self.channels.NEW_ALERT, json.dumps(alert_to_dict(alert)))
        self.r.incr(self.constants.NUMBER_OF_ALERTS, 1)

    def init_evidence_number(self) -> None:
        """
        Used when the db starts. Sets the number of evidence generated by
        slips to 0 if it isn't there yet, and keeps the number we already
        have, so restarting the evidence handler doesn't reset it.
        Older slips versions could leave a negative number there, in that
        case we count the stored evidence again.
        """
        counter_key = self.constants.NUMBER_OF_EVIDENCE
        is_new_counter = self.r.setnx(counter_key, 0)
        if is_new_counter or int(self.r.get(counter_key) or 0) >= 0:
            return
        self.r.set(counter_key, self._count_stored_evidence())

    def _count_stored_evidence(self) -> int:
        """
        Returns the number of evidence stored in redis right now, in all
        profiles and timewindows.
        """
        return sum(
            self.r.hlen(evidence_hash)
            for evidence_hash in self.r.scan_iter(
                match="profile_*_timewindow*_evidence", count=1000
            )
        )

    def get_evidence_number(self):
        return self.r.get(self.constants.NUMBER_OF_EVIDENCE)

    def mark_evidence_as_processed(
        self, evidence_id: str, profileid: str, twid: str
    ):
        """
        If an evidence was processed by the evidenceprocess, mark it in the db
        """
        key = f"{self.constants.PROCESSED_EVIDENCE}_{profileid}_{twid}"
        self.r.sadd(key, evidence_id)

    def is_evidence_processed(
        self, evidence_id: str, profileid: str, twid: str
    ) -> bool:
        key = f"{self.constants.PROCESSED_EVIDENCE}_{profileid}_{twid}"
        return self.r.sismember(key, evidence_id)

    def delete_evidence(
        self, profileid: str, twid: str, evidence_id: str
    ) -> bool:
        """
        Deletes an evidence from the database. The number of evidence only
        goes down if the evidence was really there, so deleting the same
        evidence twice doesn't make the number wrong.

        Returns:
            True if the evidence was there and is now deleted.
        """
        # this is only called by evidencehandler,
        # which means that any evidence passed to this function
        # can never be a part of a past alert
        return bool(
            self.r.eval(
                DELETE_EVIDENCE_AND_UNCOUNT_IT,
                2,
                f"{profileid}_{twid}_evidence",
                self.constants.NUMBER_OF_EVIDENCE,
                evidence_id,
            )
        )

    def get_profileid_twid_alerts(
        self, profileid, twid
    ) -> Dict[str, List[str]]:
        """
        The format for the returned dict is
            {<alert_uuid>: [ev_uuid1, ev_uuid2, ev_uuid3]}
        """
        alerts: str = self.r.hget(f"{profileid}_{twid}", self.constants.ALERTS)
        if not alerts:
            return {}
        alerts: dict = json.loads(alerts)
        return alerts

    def get_twid_evidence(self, profileid: str, twid: str) -> Dict[str, dict]:
        """Get the evidence for this TW for this Profile"""
        evidence: Dict[str, dict] = self.r.hgetall(
            f"{profileid}_{twid}_evidence"
        )
        return evidence or {}

    def set_max_threat_level(self, profileid: str, threat_level: str):
        self.set_profileid_field(
            profileid, self.constants.MAX_THREAT_LEVEL, threat_level
        )

    def get_accumulated_threat_level(self, profileid: str, twid: str) -> float:
        """
        returns the accumulated_threat_lvl or 0 if it's not there
        """
        accumulated_threat_lvl = self.r.zscore(
            self.constants.ACCUMULATED_THREAT_LEVELS, f"{profileid}_{twid}"
        )
        return accumulated_threat_lvl or 0

    def _set_max_seen_risk_weight(
        self, profileid: str | None, risk_weight: RiskWeight
    ) -> None:
        """
        Store the given max seen risk weight across all profiles.
        """
        self.r.hset(
            self.constants.MAX_RISK_WEIGHT_OF_ALL_PROFILES,
            mapping={
                "risk_weight": risk_weight.weight,
                "profile": profileid or "",
            },
        )

    def get_max_seen_risk_weight(self) -> Dict[str, Union[RiskWeight, str]]:
        """
        Return the max seen risk weight across all profiles.

        Return value:
            Dictionary with risk_weight as a RiskWeight enum member and
            profile as string.
        """
        current_risk_weight = self.r.hgetall(
            self.constants.MAX_RISK_WEIGHT_OF_ALL_PROFILES
        )
        if not current_risk_weight:
            return {
                "risk_weight": RiskWeight.LOW,
                "profile": "",
            }
        current_weight = float(current_risk_weight.get("risk_weight"))
        return {
            "risk_weight": convert_weight_to_risk_weight_enum_member(
                current_weight
            ),
            "profile": current_risk_weight.get("profile", ""),
        }

    def update_max_seen_risk_weight(
        self, profileid: str, candidate_risk_weight: RiskWeight
    ) -> RiskWeight:
        """
        Compare trhe given candidate_risk_weight to the max risk weight in
        the db, update the db if the candid is  grater than what was there.
        Parameters:
            profileid: Profile that owns the candidate risk weight.
            candidate_risk_weight: Candidate risk weight.

        Return value:
            Max seen risk weight across all profiles.
        """
        max_seen_risk_weight = self.get_max_seen_risk_weight()
        previous_risk_weight = max_seen_risk_weight["risk_weight"].weight

        if previous_risk_weight < candidate_risk_weight.weight:
            self._set_max_seen_risk_weight(profileid, candidate_risk_weight)
            return candidate_risk_weight

        return max_seen_risk_weight["risk_weight"]

    def get_risk_weight_of_last_alert(
        self, timewindow: TimeWindow
    ) -> RiskWeight:
        risk_weight: float = self.r.hget(
            self.constants.RISK_WEIGHT_OF_LAST_ALERT, timewindow.number
        )
        if not risk_weight:
            return {}

        # risk levels are shared accross all profiles in the current
        # timewindow.
        return convert_weight_to_risk_weight_enum_member(risk_weight)

    def set_risk_weight_of_last_alert(
        self, risk_weight: RiskWeight, timewindow: TimeWindow
    ):
        self.r.hset(
            self.constants.RISK_WEIGHT_OF_LAST_ALERT,
            timewindow.number,
            risk_weight.weight,
        )

        self.r.hexpire(
            self.constants.RISK_WEIGHT_OF_LAST_ALERT,
            self.default_ttl,
            timewindow.number,
        )

    def update_accumulated_threat_level(
        self, profileid: str, twid: str, update_val: float
    ):
        """
        increments or decrements the accumulated threat level of the given
        profileid and
        twid by the given update_val
        :param update_val: can be +ve to increase the threat level or -ve
        to decrease
        """
        return self.r.zincrby(
            self.constants.ACCUMULATED_THREAT_LEVELS,
            update_val,
            f"{profileid}_{twid}",
        )

    def _set_accumulated_threat_level(
        self,
        alert: Alert,
        accumulated_threat_lvl: float,
    ):
        profile_twid = f"{alert.profile}_{alert.timewindow}"
        self.r.zadd(
            self.constants.ACCUMULATED_THREAT_LEVELS,
            {profile_twid: accumulated_threat_lvl},
        )

    def update_max_threat_level(
        self, profileid: str, threat_level: str
    ) -> float:
        """
        given the current threat level of a profileid, this method sets the
        max_threat_level value to the given val if that max is less than
        the given
        :returns: the numerical val of the max threat level
        """
        threat_level_float = utils.threat_levels[threat_level]

        old_max_threat_level: str = self.r.hget(
            profileid, self.constants.MAX_THREAT_LEVEL
        )

        if not old_max_threat_level:
            # first time setting max tl
            self.set_max_threat_level(profileid, threat_level)
            return threat_level_float

        old_max_threat_level_float = utils.threat_levels[old_max_threat_level]

        if old_max_threat_level_float < threat_level_float:
            self.set_max_threat_level(profileid, threat_level)
            return threat_level_float

        return old_max_threat_level_float

    def update_threat_level(
        self, profileid: str, threat_level: str, confidence: float
    ):
        """
        1. Update the threat level of a certain profile
        2. Updates the profileid key and the IPsInfo key with the
         new score and confidence of this profile
        2. Stores the max threat level of the given profile as the score
        in IPsInfo
        :param threat_level: available options are 'low',
         'medium' 'critical' etc
        Do not call this function directy from this class, always call it
        from dbmanager.update_threat_level() to update the trustdb too:D
        """
        self.set_profileid_field(
            profileid, self.constants.THREAT_LEVEL, threat_level
        )

        max_threat_lvl: float = self.update_max_threat_level(
            profileid, threat_level
        )

        ip = profileid.split("_")[-1]
        score_confidence = {"score": max_threat_lvl, "confidence": confidence}

        self.set_ip_info(ip, score_confidence)
