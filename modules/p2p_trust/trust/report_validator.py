# SPDX-License-Identifier: GPL-2.0-only
"""
Checks how right the reports of each peer were, and stores the result.
2 detectors agreeing is not treated as proof that a report is true.
"""

import hashlib
import ipaddress
import json
import math
import sqlite3
import time
from dataclasses import dataclass
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable, Iterator

from modules.supported_module_names import Modules
from slips_files.core.structures.evidence import (
    EvidenceType,
    is_icmp_protocol,
    normalize_icmp_evidence,
)
from slips_files.common.slips_utils import utils

# analyst verdicts that settle whether a detection was right or wrong
DEFINITIVE_VERDICTS = {"true_positive", "false_positive", "expected_behavior"}
# analyst verdicts that mean the detection was not an attack
FALSE_ALARM_VERDICTS = {"false_positive", "expected_behavior"}
# evidence slips makes from what peers reported, not from its own detectors
EVIDENCE_TYPES_MADE_FROM_PEER_REPORTS = {
    "P2P_REPORT",
    "MALICIOUS_IP_FROM_P2P_NETWORK",
}
# the only protocols we store or accept in the detector info of a report
SUPPORTED_PROTOCOLS = {"tcp", "udp", "icmp", "icmp6", "arp"}
# the most trust a peer can gain from reports that turned out right
MAX_TRUST_CREDIT = 0.20
# earned trust counts half as much after 30 days
TRUST_CREDIT_HALF_LIFE_SECONDS = 30 * 86400
# a report and our own detection are about the same thing only if they are
# at most 1 hour apart
REPORT_MATCH_WINDOW_SECONDS = 3600
# default of local_p2p.local_reputation_half_life_hours (24 hours)
LOCAL_REPUTATION_HALF_LIFE_SECONDS = 86400


def is_unsupported_long_connection(detection: dict[str, Any]) -> bool:
    """
    True for a long connection detection about ICMP, multicast or broadcast
    traffic. how long such a "connection" lasted means nothing, so we don't
    use these reports.
    detection is the detector info of a report (evidence_type, proto,
    src_ip, dst_ip).
    """
    if detection.get("evidence_type") != EvidenceType.LONG_CONNECTION.name:
        return False
    if is_icmp_protocol(detection.get("proto")):
        return True
    for field in ("src_ip", "dst_ip"):
        try:
            address = ipaddress.ip_address(detection.get(field))
        except (TypeError, ValueError):
            continue
        if address.is_multicast or str(address) == "255.255.255.255":
            return True
    return False


def read_number_between(
    raw: object, lowest: float, highest: float
) -> float | None:
    """
    Returns raw as a float when it is a number in [lowest, highest].
    returns None for anything else (bools, text that is not a number, nan,
    inf, out of range).
    """
    if isinstance(raw, bool):
        return None
    try:
        number = float(raw)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(number) or not lowest <= number <= highest:
        return None
    return number


@dataclass(frozen=True)
class PeerAgreementSettings:
    """
    The local_p2p.report_agreement settings of slips.yaml, checked and with
    defaults filled in.

    Why we need it:
        - when our own detection and enough peers say the same thing about
          an IP, we raise the trust of those peers a little. these settings
          say how many peers are enough, how sure everyone has to be, how
          close in time the detections have to be, and how much trust a
          peer gains.
        - the config is written by the user, so a wrong value (text, nan,
          out of range) must fall back to the default instead of crashing
          the p2p module or giving peers too much trust.

    How we use it:
        - ReportValidator builds 1 in __init__() with from_config()
          and keeps it in self.agreement.
        - it is frozen, nothing changes it while slips is running.
        - the fields have the same names as the config keys. min_peers
          counts the reporter too and is never below 2, trust_credit is
          never above 0.05.
    """

    enabled: bool = True
    min_peers: int = 2
    min_confidence: float = 0.8
    window_seconds: float = 3600
    trust_credit: float = 0.025

    @classmethod
    def from_config(cls, value: object) -> "PeerAgreementSettings":
        """
        value is whatever the user put in local_p2p.report_agreement.
        every setting that is missing, of the wrong type or out of its
        allowed range keeps its default.
        """
        if not isinstance(value, dict):
            return cls()
        fields = {}
        if isinstance(value.get("enabled"), bool):
            fields["enabled"] = value["enabled"]
        for name, lowest, highest in (
            ("min_peers", 2, 50),
            ("min_confidence", 0, 1),
            ("window_seconds", 1, 86400),
            ("trust_credit", 0, 0.05),
        ):
            number = read_number_between(value.get(name), lowest, highest)
            if number is None:
                continue
            if name == "min_peers":
                # 2.5 peers makes no sense
                if not number.is_integer():
                    continue
                number = int(number)
            fields[name] = number
        return cls(**fields)


def get_local_reputation_half_life_seconds(hours: object) -> float:
    """
    hours is local_p2p.local_reputation_half_life_hours from the config.
    returns it in seconds. after this long, what we think of a reporting
    peer counts half as much.
    falls back to 24 hours when hours is not a positive number.
    """
    try:
        value = float(hours) * 3600
        if not isinstance(hours, bool) and math.isfinite(value) and value > 0:
            return value
    except (TypeError, ValueError, OverflowError):
        pass
    return LOCAL_REPUTATION_HALF_LIFE_SECONDS


def is_info_or_made_from_peer_report(record: dict[str, Any]) -> bool:
    """
    True for evidence that we don't validate or tell peers about: info
    evidence, and evidence that slips made from peer reports instead of
    from its own detectors.
    """
    return (
        str(record.get("evidence_type", ""))
        in EVIDENCE_TYPES_MADE_FROM_PEER_REPORTS
        or str(record.get("threat_level", "info")).lower() == "info"
    )


def is_number_between_0_and_1(number: float) -> bool:
    return math.isfinite(number) and 0 <= number <= 1


def get_score_of_evidence(record: dict[str, Any], peer: dict) -> float:
    """
    Returns the score the peer reported. evidence of our own detectors has
    no peer score, so its threat level is used as the score (0 to 1).
    """
    return float(
        peer.get(
            "score",
            utils.threat_levels.get(
                str(record.get("threat_level")).lower(), 0
            ),
        )
    )


def build_detector_info_of_old_evidence(
    record: dict[str, Any],
) -> dict[str, Any]:
    """
    Evidence stored before slips started saving "detection_provenance" has
    no detector info, so we make a small one from what the evidence has.
    "legacy" means we don't know the version of the detector.
    """
    evidence_type = str(record.get("evidence_type", ""))
    detector_info = {
        "evidence_type": evidence_type,
        "module": str(record.get("source_module", "")),
        "rule_version": "legacy",
        "method": str(record.get("method", "HEURISTIC")).upper(),
    }
    detector_info["family"] = get_detector_family(
        evidence_type, detector_info["module"]
    )
    return detector_info


def build_observation_record(
    record: dict[str, Any], network_id: str
) -> dict[str, Any]:
    """
    Turns a stored evidence into the small record that ReportValidator
    keeps to compare detections with each other.
    works for evidence of our own detectors, and for evidence that was made
    from a peer report (it has a "peer_report" dict).

    network_id is the network slips is in now. it is used only when the
    evidence doesn't say which network it was seen in.
    returns {} for info evidence and for evidence with missing or bad
    fields.
    """
    evidence_type = str(record.get("evidence_type", ""))
    peer = record.get("peer_report") or {}
    detector_info = record.get("detection_provenance") or {}
    if not isinstance(peer, dict) or not isinstance(detector_info, dict):
        return {}
    try:
        observed_at = float(
            record.get("observed_at")
            or utils.convert_ts_format(record["timestamp"], "unixtimestamp")
        )
        target = str(ipaddress.ip_address(record["attacker"]["value"]))
        evidence_id = str(record["id"])
        score = get_score_of_evidence(record, peer)
        confidence = float(peer.get("confidence", record.get("confidence", 0)))
    except (KeyError, TypeError, ValueError, OverflowError):
        return {}
    if (
        not evidence_id
        or not math.isfinite(observed_at)
        or not is_number_between_0_and_1(score)
        or not is_number_between_0_and_1(confidence)
    ):
        return {}
    if not peer and is_info_or_made_from_peer_report(record):
        return {}
    if not detector_info and not peer:
        detector_info = build_detector_info_of_old_evidence(record)
    network_id = str(
        peer.get("network_id") or detector_info.get("network_id") or network_id
    )
    return {
        "id": evidence_id,
        "target": target,
        "target_key": f"{network_id}|{target}",
        "network_id": network_id,
        "evidence_type": evidence_type,
        "observed_at": observed_at,
        "score": score,
        "confidence": confidence,
        "provenance": peer.get("provenance", []) if peer else detector_info,
        "peer_id": str(peer.get("peer_id", "")),
        "message_type": str(peer.get("message_type", "")),
    }


def queue_review_event(
    connection: sqlite3.Connection,
    source: str,
    verdict: str,
    records: list[dict[str, Any]],
    withdrawn: list[str] | None = None,
) -> None:
    """
    Saves an analyst review in the p2p_review_outbox table so the p2p module
    picks it up later. uses the connection of the web review, so the review
    and this row are committed together or not at all.

    - source: id of the reviewed alert/evidence. a new review of the same
      source replaces the old row.
    - verdict: the analyst verdict, "" takes back an earlier one.
    - records: copies of the reviewed detections, kept here because the
      evidence itself may be deleted before the p2p module reads the row.
    - withdrawn: ids of deleted evidence, any feedback about them is taken
      back.
    """
    connection.execute(
        "CREATE TABLE IF NOT EXISTS p2p_review_outbox (source TEXT PRIMARY KEY, revision INTEGER NOT NULL, payload TEXT NOT NULL)"
    )
    connection.execute(
        "CREATE TABLE IF NOT EXISTS p2p_review_clock (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL)"
    )
    previous = connection.execute(
        "SELECT revision FROM p2p_review_clock WHERE id=1"
    ).fetchone()
    revision = max(time.time_ns(), previous[0] + 1 if previous else 0)
    connection.execute(
        "INSERT INTO p2p_review_clock VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET revision=excluded.revision",
        (revision,),
    )
    event = {
        "source": source,
        "revision": revision,
        "verdict": verdict,
        "records": records,
        "withdrawn": withdrawn or [],
    }
    connection.execute(
        "INSERT INTO p2p_review_outbox VALUES (?, ?, ?) ON CONFLICT(source) DO UPDATE SET revision=excluded.revision, payload=excluded.payload",
        (source, revision, json.dumps(event)),
    )


@lru_cache(maxsize=128)
def get_detector_version(module: str, version: str) -> str:
    """
    Returns a short hash of the slips version and the .py files in
    modules/<module>/, so 2 peers can tell if they run the same detector
    code without sending the code itself.
    returns "legacy" when a file of the module can't be read.
    """
    digest = hashlib.sha256(version.encode())
    if module in {item.value for item in Modules}:
        directory = Path("modules") / module
        for path in sorted(directory.glob("*.py")):
            digest.update(path.name.encode())
            try:
                digest.update(path.read_bytes())
            except OSError:
                return "legacy"
    return digest.hexdigest()[:24]


def get_detector_family(evidence_type: str, module: str) -> str:
    """
    Returns the name of the group of detectors this evidence belongs to.
    detectors of the same group look at the same kind of traffic or use the
    same feeds, so they are likely to be wrong together. 2 detections of the
    same family don't count as 2 independent confirmations, even when the
    detector versions differ.
    """
    if module in {
        Modules.THREAT_INTELLIGENCE,
        Modules.IP_INFO,
        Modules.VIRUSTOTAL,
    }:
        return "threat_intelligence"
    if any(token in evidence_type for token in ("DNS", "DGA", "NXDOMAIN")):
        return "dns_analysis"
    if any(token in evidence_type for token in ("SCAN", "ARP", "DHCP")):
        return "network_discovery"
    if module == Modules.CONN_ANALYZER:
        return "connection_policy"
    if "PASSWORD" in evidence_type or "SSH" in evidence_type:
        return "ssh_analysis"
    return module or "unknown"


def is_int_between(value: Any, lowest: int, highest: int) -> bool:
    """True for a real int (bools don't count) in [lowest, highest]."""
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and lowest <= value <= highest
    )


def get_ip_of_attacker_or_victim(entity: Any) -> tuple[str, str] | None:
    """
    entity is the attacker or the victim dict of an evidence.
    returns ("src_ip" or "dst_ip", the IP), or None when the entity is not
    an IP with a known direction.
    """
    if not isinstance(entity, dict) or entity.get("ioc_type") != "IP":
        return None
    direction = entity.get("direction")
    if direction not in {"SRC", "DST"}:
        return None
    if not isinstance(entity.get("value"), str):
        return None
    try:
        address = str(ipaddress.ip_address(entity.get("value")))
    except (TypeError, ValueError):
        return None
    return ("src_ip" if direction == "SRC" else "dst_ip"), address


def add_ips_to_detector_info(
    detector_info: dict[str, Any], record: dict[str, Any]
) -> None:
    """
    Adds src_ip and dst_ip from the attacker and the victim of the evidence.
    if the attacker and the victim claim the same side with different IPs,
    we can't tell which is right, so that side is left out.
    """
    for role in ("attacker", "victim"):
        side_and_ip = get_ip_of_attacker_or_victim(record.get(role))
        if not side_and_ip:
            continue
        side, address = side_and_ip
        if side in detector_info and detector_info[side] != address:
            detector_info.pop(side)
        else:
            detector_info[side] = address


def add_ports_and_icmp_to_detector_info(
    detector_info: dict[str, Any], record: dict[str, Any], proto: str
) -> None:
    """Adds the ports, and for ICMP the type and code, when they are valid."""
    for key in ("src_port", "dst_port"):
        if is_int_between(record.get(key), 1, 65535):
            detector_info[key] = record.get(key)
    if not is_icmp_protocol(proto):
        return
    for key in ("icmp_type", "icmp_code"):
        if is_int_between(record.get(key), 0, 255):
            detector_info[key] = record.get(key)


def build_detector_info(
    record: dict[str, Any], version: str
) -> dict[str, Any]:
    """
    Builds the dict that says which detector made this evidence and when.
    it is stored with the evidence as "detection_provenance" and sent to
    peers with our reports, so it only has small fields that are safe to
    share (no flow contents).

    record is the evidence as a dict, version is the slips version.
    returns {} for info evidence, for evidence that was made from peer
    reports, and for evidence of a module we don't know.
    """
    if is_info_or_made_from_peer_report(record):
        return {}
    module = str(record.get("source_module", ""))
    if module not in {item.value for item in Modules}:
        return {}
    evidence_type = str(record.get("evidence_type", ""))
    detector_info = {
        "evidence_type": evidence_type,
        "module": module,
        "rule_version": get_detector_version(module, version),
        "family": get_detector_family(evidence_type, module),
        "method": str(record.get("method", "HEURISTIC")).upper(),
        "observed_at": record.get("observed_at", 0),
        "evidence_id": str(record.get("id", "")),
    }
    # work on a copy, normalize_icmp_evidence() changes the dict it is given
    record = dict(record)
    normalize_icmp_evidence(record)
    description = record.get("description")
    if isinstance(description, str) and description:
        # 1 line, max 1024 chars
        detector_info["description"] = " ".join(description.split())[:1024]
    proto = str(record.get("proto") or "").lower()
    if proto == "icmpv6":
        proto = "icmp6"
    if proto in SUPPORTED_PROTOCOLS:
        detector_info["proto"] = proto
    add_ips_to_detector_info(detector_info, record)
    add_ports_and_icmp_to_detector_info(detector_info, record, proto)
    return detector_info


def is_short_printable_text(text: Any, max_length: int) -> bool:
    """True for a str of at most max_length chars with no control chars."""
    return (
        isinstance(text, str)
        and len(text) <= max_length
        and not any(ord(char) < 32 for char in text)
    )


def validate_detector_names_from_peer(item: dict[str, Any]) -> dict[str, Any]:
    """
    Checks the text fields a peer sent about one detection (evidence type,
    module, detector version, method, evidence id) and returns them.
    raises ValueError if any of them is not something slips could have sent.
    """
    fields = {}
    for key in (
        "evidence_type",
        "module",
        "rule_version",
        "method",
        "evidence_id",
    ):
        text = item.get(key, "")
        if not is_short_printable_text(text, 160):
            raise ValueError("Invalid report provenance field")
        fields[key] = text
    if (
        fields["evidence_type"] not in EvidenceType.__members__
        or fields["evidence_type"] in EVIDENCE_TYPES_MADE_FROM_PEER_REPORTS
    ):
        raise ValueError("Invalid reported evidence type")
    if fields["module"] not in {module.value for module in Modules}:
        raise ValueError("Unknown reported detector module")
    return fields


def validate_observation_time_from_peer(item: dict[str, Any]) -> float:
    """
    Returns the unix time the peer says it saw the detection.
    raises ValueError if it is missing, or more than 5 mins in the future.
    """
    observed_at = float(item.get("observed_at", 0))
    if (
        not math.isfinite(observed_at)
        or observed_at <= 0
        or observed_at > time.time() + 300
    ):
        raise ValueError("Invalid observation time")
    return observed_at


def validate_flow_details_from_peer(
    item: dict[str, Any], fields: dict[str, Any]
) -> None:
    """
    Checks the optional flow details a peer sent about one detection
    (description, proto, IPs, ports, ICMP type and code) and copies the ones
    that are there into fields.
    raises ValueError on the first bad value.
    """
    description = item.get("description", "")
    if not is_short_printable_text(description, 1024):
        raise ValueError("Invalid reported detection description")
    if description:
        fields["description"] = description

    proto = item.get("proto", "")
    if not isinstance(proto, str) or (
        proto and proto not in SUPPORTED_PROTOCOLS
    ):
        raise ValueError("Invalid reported detection protocol")
    if proto:
        fields["proto"] = proto

    for key in ("src_ip", "dst_ip"):
        if key not in item:
            continue
        address = item[key]
        # 45 is the longest an IPv6 address can be as text
        if not isinstance(address, str) or len(address) > 45:
            raise ValueError("Invalid reported detection address")
        try:
            fields[key] = str(ipaddress.ip_address(address))
        except ValueError as error:
            raise ValueError("Invalid reported detection address") from error

    for key in ("src_port", "dst_port"):
        if key not in item:
            continue
        if not is_int_between(item[key], 1, 65535):
            raise ValueError("Invalid reported detection port")
        fields[key] = item[key]

    for key in ("icmp_type", "icmp_code"):
        if key not in item:
            continue
        if not is_icmp_protocol(proto) or not is_int_between(
            item[key], 0, 255
        ):
            raise ValueError("Invalid reported ICMP type/code")
        fields[key] = item[key]


def validate_detector_info_from_peer(value: Any) -> list[dict[str, Any]]:
    """
    Checks the "provenance" list of a peer report. each item says which
    detector of the peer made a detection and when. we don't trust any of it,
    so every field is checked, and "family" is always computed here instead of
    taken from the peer.

    returns the cleaned list. reports from old slips versions don't have the
    list (None), for them we return [].
    raises ValueError when the list has more than 16 detections or any field
    is bad.
    """
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > 16:
        raise ValueError(
            "Report provenance must contain at most 16 detections"
        )
    detections = []
    for item in value:
        if not isinstance(item, dict):
            raise ValueError("Invalid report provenance")
        fields = validate_detector_names_from_peer(item)
        fields["observed_at"] = validate_observation_time_from_peer(item)
        validate_flow_details_from_peer(item, fields)
        normalize_icmp_evidence(fields)
        fields["family"] = get_detector_family(
            fields["evidence_type"], fields["module"]
        )
        detections.append(fields)
    return detections


def combine_review_verdicts(verdicts: list[str]) -> str:
    """
    Merges all the analyst verdicts about one evidence into one verdict.
    returns "true_positive", "false_positive", "conflict" when the analysts
    disagree (so we don't learn from it), or "" when nobody decided yet.
    """
    if "conflict" in verdicts:
        return "conflict"
    is_true_positive = "true_positive" in verdicts
    is_false_alarm = bool(FALSE_ALARM_VERDICTS.intersection(verdicts))
    if is_true_positive and is_false_alarm:
        return "conflict"
    if is_true_positive:
        return "true_positive"
    if is_false_alarm:
        return "false_positive"
    return ""


class ReportValidator:
    """
    Checks if the reports that peers sent us about an IP were right, and
    remembers the answer for each peer in an SQLite db.

    Path of the db (see P2PTrust, where this class is created):
        <permanent_dir>/p2p_trust_runtime/report_validation.sqlite
        permanent_dir is "permanent" by default in slips.yaml. it is kept
        between runs.

    Why we need it:
        - any peer can report any IP as malicious. before slips listens more
          (or less) to a peer, it has to know if the earlier reports of that
          peer were right or wrong.
        - a report is right when an analyst marks it, or our own evidence
          about the same IP, as a true positive in the web interface, when
          one of our strong detections saw the same thing, or when the peer
          told us before we detected the IP ourselves and enough other
          peers said the same.
        - analysts change their mind, so everything a peer earned here can
          be taken back later.
        - redis is flushed when slips starts, and a peer needs many runs to
          earn trust, so this can't be kept in redis.

    How we use it:
        - P2PTrust creates one and gives it to the reputation model and to
          GoDirector.
        - our own evidence comes in through store_local_observation(), the
          reports of peers through store_peer_report(), and the verdicts
          that analysts set in the web interface through apply_review().
        - after each of them we check the reports about that IP again. a
          peer gets at most 1 credit per IP, kept in the "credits" table,
          and each wrong report is kept in the "rejections" table.
        - the reputation model then reads how much to trust the reports of
          each peer from these 2 tables.
    """

    def __init__(self, path: str | Path, agreement: object = None) -> None:
        """
        Creates the db file and its tables if they are not there yet.

        Parameters:
            path: the SQLite file.
            agreement: the local_p2p.report_agreement section of slips.yaml.
                None means use the defaults.
        """
        self.path = Path(path)
        self.agreement = PeerAgreementSettings.from_config(agreement)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as connection:
            self._create_tables(connection)
            self._start_arrival_clock(connection)
            connection.execute(
                "INSERT OR IGNORE INTO feedback_state VALUES (1, 0)"
            )
            self._create_indexes(connection)

    @staticmethod
    def _create_tables(connection: sqlite3.Connection) -> None:
        """
        Creates the tables that are missing:
        - observations: our own evidence, plus copies of the peer reports
          that an analyst reviewed or that earned a credit.
        - reports: the latest report of each peer about each IP, 1 row per
          evidence type and detector version.
        - reviews, review_events, review_imports: the verdicts analysts set
          in the web interface and which of them we already read.
        - credits, credit_sources, positive_targets: what each peer earned
          for reports that were right, and the records that prove it.
        - rejections: the reports that were wrong.
        - feedback_state: a counter that goes up when a credit or rejection
          changes, so cached opinions know they are old.
        - arrival_clock, local_targets: the order things arrived in, to know
          if a peer reported an IP before we detected it ourselves.
        """
        schemas = {
            "observations": "record_id TEXT PRIMARY KEY, target_key TEXT NOT NULL, data TEXT NOT NULL, observed_at REAL NOT NULL",
            "reviews": "source TEXT NOT NULL, record_id TEXT NOT NULL, verdict TEXT NOT NULL, PRIMARY KEY(source, record_id)",
            "review_events": "source TEXT PRIMARY KEY, revision INTEGER NOT NULL",
            "reports": "peer_id TEXT NOT NULL, target_key TEXT NOT NULL, evidence_type TEXT NOT NULL, rule_version TEXT NOT NULL, record_id TEXT NOT NULL, data TEXT NOT NULL, observed_at REAL NOT NULL, PRIMARY KEY(peer_id, target_key, evidence_type, rule_version)",
            "credits": "peer_id TEXT NOT NULL, target_key TEXT NOT NULL, evidence_type TEXT NOT NULL, rule_version TEXT NOT NULL, verdict TEXT NOT NULL, reason TEXT NOT NULL, report_data TEXT NOT NULL, earned_at REAL NOT NULL, changed_at REAL NOT NULL, PRIMARY KEY(peer_id, target_key)",
            "credit_sources": "peer_id TEXT NOT NULL, target_key TEXT NOT NULL, record_id TEXT NOT NULL, PRIMARY KEY(peer_id, target_key, record_id)",
            "positive_targets": "peer_id TEXT NOT NULL, target_ip TEXT NOT NULL, target_key TEXT NOT NULL, evidence_type TEXT NOT NULL, rule_version TEXT NOT NULL, earned_at REAL NOT NULL, PRIMARY KEY(peer_id, target_ip)",
            "rejections": "peer_id TEXT NOT NULL, target_key TEXT NOT NULL, evidence_type TEXT NOT NULL, rule_version TEXT NOT NULL, verdict TEXT NOT NULL, reason TEXT NOT NULL, report_data TEXT NOT NULL, earned_at REAL NOT NULL, changed_at REAL NOT NULL, PRIMARY KEY(peer_id, target_key, evidence_type, rule_version)",
            "review_imports": "run_path TEXT PRIMARY KEY, updated_at REAL NOT NULL, source TEXT NOT NULL",
            "feedback_state": "id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL",
            "arrival_clock": "id INTEGER PRIMARY KEY CHECK(id=1), sequence INTEGER NOT NULL",
            "local_targets": "target_ip TEXT PRIMARY KEY, first_order INTEGER NOT NULL",
        }
        for table, schema in schemas.items():
            connection.execute(
                f"CREATE TABLE IF NOT EXISTS {table} ({schema})"
            )

    @staticmethod
    def _start_arrival_clock(connection: sqlite3.Connection) -> None:
        """
        Creates the arrival counter if this db does not have one yet.

        A db made by an older slips has local evidence but no counter, so we
        can't tell anymore what arrived first. we give all the IPs we
        already detected the order 0, which means no peer report can count
        as "reported before we detected it" for them.
        """
        is_new_clock = connection.execute(
            "INSERT OR IGNORE INTO arrival_clock VALUES (1, 0)"
        ).rowcount
        if not is_new_clock:
            return
        connection.executemany(
            "INSERT OR IGNORE INTO local_targets VALUES (?, 0)",
            [
                (ReportValidator._get_target_ip(row[0]),)
                for row in connection.execute(
                    "SELECT DISTINCT target_key FROM observations "
                    "WHERE json_extract(data, '$.peer_id')='' LIMIT 100000"
                ).fetchall()
            ],
        )

    @staticmethod
    def _create_indexes(connection: sqlite3.Connection) -> None:
        connection.execute(
            "CREATE INDEX IF NOT EXISTS observation_target ON observations(target_key)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS reviews_record ON reviews(record_id)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS reports_target ON reports(target_key)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS observation_time ON observations(observed_at)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS credit_detector ON credits(peer_id, evidence_type, rule_version)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS credit_target ON credits(target_key)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS rejection_target ON rejections(target_key)"
        )

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """
        Opens the db for one transaction: commits when the block ends,
        rolls back if it raised, and always closes the connection.
        Rows can be read by column name.
        """
        connection = sqlite3.connect(str(self.path), timeout=2)
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    @staticmethod
    def _store_observation(
        connection: sqlite3.Connection,
        record: dict[str, Any],
        keep_only_latest: bool = True,
    ) -> None:
        """
        Saves one record in the observations table. the record is either
        our own evidence (empty peer_id) or a copy of a peer report.

        Parameters:
            keep_only_latest: for our own evidence, delete the older records
                of the same IP, evidence type and detector version. records
                that an analyst reviewed or that prove a credit are never
                deleted. reviews pass False because they need all of their
                records.
        """
        is_local_evidence = not record.get("peer_id")
        if is_local_evidence:
            ReportValidator._remember_first_local_detection(
                connection, record["target_key"]
            )
        ReportValidator._insert_observation(connection, record)
        if keep_only_latest and is_local_evidence:
            ReportValidator._delete_older_local_observations(
                connection, record
            )

    @staticmethod
    def _remember_first_local_detection(
        connection: sqlite3.Connection, target_key: str
    ) -> None:
        """
        Saves the arrival order of the first time we detected this IP
        ourselves. later detections of the same IP don't change it.
        We stop adding new IPs after 100000 rows.
        """
        arrival_order = ReportValidator._get_next_arrival_order(connection)
        target_ip = ReportValidator._get_target_ip(target_key)
        is_known_target = connection.execute(
            "SELECT 1 FROM local_targets WHERE target_ip=?", (target_ip,)
        ).fetchone()
        if is_known_target:
            return
        connection.execute(
            "INSERT OR IGNORE INTO local_targets SELECT ?, ? "
            "WHERE (SELECT COUNT(*) FROM local_targets)<100000",
            (target_ip, arrival_order),
        )

    @staticmethod
    def _insert_observation(
        connection: sqlite3.Connection, record: dict[str, Any]
    ) -> None:
        """Adds the record, or replaces its data if the id is already there."""
        connection.execute(
            "INSERT INTO observations VALUES (?, ?, ?, ?) ON CONFLICT(record_id) "
            "DO UPDATE SET data=excluded.data",
            (
                record["id"],
                record["target_key"],
                json.dumps(record),
                record["observed_at"],
            ),
        )

    @staticmethod
    def _delete_older_local_observations(
        connection: sqlite3.Connection, record: dict[str, Any]
    ) -> None:
        """
        Deletes our older evidence of the same IP, evidence type and
        detector version as the given record, except the records that an
        analyst reviewed or that prove a credit.
        """
        connection.execute(
            "DELETE FROM observations WHERE target_key=? AND record_id<>? "
            "AND json_extract(data, '$.evidence_type')=? "
            "AND json_extract(data, '$.provenance.rule_version')=? "
            "AND json_extract(data, '$.peer_id')='' "
            "AND NOT EXISTS (SELECT 1 FROM reviews r WHERE r.record_id=observations.record_id) "
            "AND NOT EXISTS (SELECT 1 FROM credit_sources s WHERE s.record_id=observations.record_id)",
            (
                record["target_key"],
                record["id"],
                record["evidence_type"],
                record.get("provenance", {}).get("rule_version", ""),
            ),
        )

    @staticmethod
    def _get_next_arrival_order(connection: sqlite3.Connection) -> int:
        """
        Returns a number that grows by 1 on every call. we give it to the
        local evidence and peer reports as they arrive, to know later which
        of them came first. timestamps written by peers can be faked, this
        counter can't.
        """
        connection.execute(
            "UPDATE arrival_clock SET sequence=sequence+1 WHERE id=1"
        )
        return connection.execute(
            "SELECT sequence FROM arrival_clock WHERE id=1"
        ).fetchone()[0]

    def store_local_observation(self, record: dict[str, Any]) -> None:
        """
        Saves one of our own evidence, then checks the peer reports about
        the same IP again, because this evidence may prove one of them.

        Parameters:
            record: made by the function that turns an evidence into an
                observation record. has the id, target_key, evidence_type,
                provenance and observed_at.
        """
        with self.connect() as connection:
            self._store_observation(connection, record)
            self._update_peer_credits_of_target(
                connection, record["target_key"]
            )

    def store_peer_report(
        self, record: dict[str, Any], update_peer_credits: bool = True
    ) -> None:
        """
        Saves a report we received from a peer. a report that lists several
        detectors is saved as 1 row per detector, and only the latest row
        of each peer, IP, evidence type and detector version is kept.

        Parameters:
            record: the report, with the peer_id, target_key, score,
                confidence and provenance (the detectors behind it).
            update_peer_credits: check right away if this report earns or
                loses credit for the peer. the caller passes False when it
                does that check itself later.
        """
        with self.connect() as connection:
            arrival_order = self._get_next_arrival_order(connection)
            detectors = record["provenance"] or [
                self._build_legacy_detector(record)
            ]
            for detector in detectors:
                self._store_report_of_detector(
                    connection, record, detector, arrival_order
                )
            if update_peer_credits:
                self._update_peer_credits_of_target(
                    connection, record["target_key"]
                )

    @staticmethod
    def _build_legacy_detector(record: dict[str, Any]) -> dict[str, Any]:
        """
        Returns the detector info we use for reports that came without any,
        like the ones sent by peers running an older slips. "legacy"
        reports are stored but never earn credit.
        """
        return {
            "evidence_type": "legacy",
            "rule_version": "legacy",
            "family": "unknown",
            "method": "",
            "observed_at": record["observed_at"],
        }

    def _store_report_of_detector(
        self,
        connection: sqlite3.Connection,
        record: dict[str, Any],
        detector: dict[str, Any],
        arrival_order: int,
    ) -> None:
        """
        Saves the part of a peer report that comes from one detector.
        An older report (smaller observed_at) never replaces a newer one.
        """
        observed_at = detector.get("observed_at") or record["observed_at"]
        report = {
            **record,
            "detector": detector,
            "observed_at": observed_at,
            "received_order": arrival_order,
        }
        stored_report = self._get_stored_report(connection, record, detector)
        if stored_report is not None and self._is_same_report(
            stored_report, report
        ):
            # the peer sent the exact same report again. keep the order of
            # the first time so resending doesn't change who reported first.
            report["received_order"] = stored_report.get(
                "received_order", arrival_order
            )
        if record.get("message_type") == "blame":
            report["blame_at"] = observed_at
        elif (
            stored_report is not None
            and record["score"] > 0
            and record["confidence"] > 0
        ):
            # not a blame, but still says the IP is bad. keep the time of
            # the earlier blame.
            report["blame_at"] = stored_report.get("blame_at", 0)
        connection.execute(
            "INSERT INTO reports VALUES (?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(peer_id, target_key, evidence_type, rule_version) "
            "DO UPDATE SET record_id=excluded.record_id, data=excluded.data, "
            "observed_at=excluded.observed_at WHERE excluded.observed_at >= reports.observed_at",
            (
                record["peer_id"],
                record["target_key"],
                detector["evidence_type"],
                detector["rule_version"],
                record["id"],
                json.dumps(report),
                observed_at,
            ),
        )

    @staticmethod
    def _get_stored_report(
        connection: sqlite3.Connection,
        record: dict[str, Any],
        detector: dict[str, Any],
    ) -> dict[str, Any] | None:
        """
        Returns the report we already have from this peer about this IP,
        evidence type and detector version. None if this is the first one.
        """
        row = connection.execute(
            "SELECT data FROM reports WHERE peer_id=? AND target_key=? AND evidence_type=? AND rule_version=?",
            (
                record["peer_id"],
                record["target_key"],
                detector["evidence_type"],
                detector["rule_version"],
            ),
        ).fetchone()
        return json.loads(row[0]) if row else None

    @staticmethod
    def _is_same_report(
        stored_report: dict[str, Any], new_report: dict[str, Any]
    ) -> bool:
        """True when the peer just sent again a report we already have."""
        if stored_report.get("id") != new_report["id"]:
            return False
        return all(
            stored_report.get(key) == new_report.get(key)
            for key in (
                "detector",
                "observed_at",
                "score",
                "confidence",
                "message_type",
            )
        )

    def apply_review(self, event: dict[str, Any]) -> None:
        """
        Applies a verdict that an analyst set in the web interface (true
        positive, false positive, ...) on an alert or an evidence, then
        checks again what each peer earned for the IPs of that review.

        The new verdict replaces the older verdict from the same source.
        An event we already applied (same or older revision) is skipped, so
        reading the same event twice does nothing.

        Parameters:
            event: has the source (what was reviewed), revision, verdict,
                records (the evidence it covers) and withdrawn (ids of
                records that are not part of the review anymore).
        """
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if self._is_review_already_applied(connection, event):
                return
            targets_to_recheck = self._delete_old_verdicts_of_review(
                connection, event
            )
            for record in event["records"]:
                self._store_observation(
                    connection, record, keep_only_latest=False
                )
                targets_to_recheck.add(record["target_key"])
                if event["verdict"] in DEFINITIVE_VERDICTS:
                    connection.execute(
                        "INSERT INTO reviews VALUES (?, ?, ?)",
                        (event["source"], record["id"], event["verdict"]),
                    )
                self._store_reviewed_peer_report(connection, record)
            connection.execute(
                "INSERT INTO review_events VALUES (?, ?) ON CONFLICT(source) DO UPDATE SET revision=excluded.revision",
                (event["source"], event["revision"]),
            )
            for target in targets_to_recheck:
                self._update_peer_credits_of_target(
                    connection, target, notify=False
                )
            connection.execute(
                "UPDATE feedback_state SET revision=revision+1 WHERE id=1"
            )

    @staticmethod
    def _is_review_already_applied(
        connection: sqlite3.Connection, event: dict[str, Any]
    ) -> bool:
        applied = connection.execute(
            "SELECT revision FROM review_events WHERE source=?",
            (event["source"],),
        ).fetchone()
        return bool(applied and applied[0] >= event["revision"])

    @staticmethod
    def _delete_old_verdicts_of_review(
        connection: sqlite3.Connection, event: dict[str, Any]
    ) -> set[str]:
        """
        Deletes the verdicts this source set before, and every verdict of
        the records the event withdraws.
        Returns the target keys that lost a verdict, their peer reports
        need to be checked again.
        """
        targets_to_recheck = {
            row[0]
            for row in connection.execute(
                "SELECT o.target_key FROM reviews r JOIN observations o ON o.record_id=r.record_id WHERE r.source=?",
                (event["source"],),
            )
        }
        connection.execute(
            "DELETE FROM reviews WHERE source=?", (event["source"],)
        )
        for record_id in event.get("withdrawn", []):
            withdrawn_record = connection.execute(
                "SELECT target_key FROM observations WHERE record_id=?",
                (record_id,),
            ).fetchone()
            if withdrawn_record:
                targets_to_recheck.add(withdrawn_record[0])
            connection.execute(
                "DELETE FROM reviews WHERE record_id=?", (record_id,)
            )
        return targets_to_recheck

    @staticmethod
    def _store_reviewed_peer_report(
        connection: sqlite3.Connection, record: dict[str, Any]
    ) -> None:
        """
        If the reviewed record is a report from a peer, adds it to the
        reports table (1 row per detector) so the peer can earn or lose
        credit for it. a report that is already stored is left as it is.
        """
        if not (record.get("peer_id") and record.get("provenance")):
            return
        for detector in record["provenance"]:
            observed_at = detector.get("observed_at") or record["observed_at"]
            report = {
                **record,
                "detector": detector,
                "observed_at": observed_at,
            }
            connection.execute(
                "INSERT OR IGNORE INTO reports VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    record["peer_id"],
                    record["target_key"],
                    detector["evidence_type"],
                    detector["rule_version"],
                    record["id"],
                    json.dumps(report),
                    observed_at,
                ),
            )

    @staticmethod
    def _get_review_verdict(
        connection: sqlite3.Connection, record_id: str
    ) -> str:
        """
        Returns what the analysts said about this evidence or peer report:
        "true_positive", "false_positive", "conflict" when their verdicts
        disagree, or "" when nobody reviewed it.
        """
        return combine_review_verdicts(
            [
                row[0]
                for row in connection.execute(
                    "SELECT verdict FROM reviews WHERE record_id=?",
                    (record_id,),
                )
            ]
        )

    @staticmethod
    def _is_same_detection(
        detector: dict[str, Any], other_detector: dict[str, Any]
    ) -> bool:
        """
        True when both are the same evidence type on the same protocol and
        destination port. a protocol or port that one side doesn't know is
        not compared.
        """
        if detector.get("evidence_type") != other_detector.get(
            "evidence_type"
        ):
            return False
        return all(
            detector.get(key) is None
            or other_detector.get(key) is None
            or str(detector[key]).lower() == str(other_detector[key]).lower()
            for key in ("proto", "dst_port")
        )

    @staticmethod
    def _get_first_local_arrival_order(
        connection: sqlite3.Connection, target_key: str
    ) -> int | None:
        """
        Returns the arrival order of the first time we detected this IP
        ourselves. None if we never detected it.
        """
        row = connection.execute(
            "SELECT first_order FROM local_targets WHERE target_ip=?",
            (ReportValidator._get_target_ip(target_key),),
        ).fetchone()
        return row[0] if row else None

    @staticmethod
    def _did_arrive_before(
        report: dict[str, Any], first_local_arrival_order: int
    ) -> bool:
        """
        True when the peer report reached us before our first detection of
        the IP. reports stored without an arrival order (0) never count.
        """
        return 0 < report.get("received_order", 0) < first_local_arrival_order

    def _was_reported_before_local_detection(
        self, connection: sqlite3.Connection, report: dict[str, Any]
    ) -> bool:
        """
        True when the peer told us about the IP before we detected it
        ourselves. we compare our own arrival counter, not the timestamps
        the peer wrote, so a peer can't claim it was first.
        False when we never detected the IP.
        """
        first_local_arrival_order = self._get_first_local_arrival_order(
            connection, report["target_key"]
        )
        if first_local_arrival_order is None:
            return False
        return self._did_arrive_before(report, first_local_arrival_order)

    @staticmethod
    def _count_reported_evidence_types(report: dict[str, Any]) -> int:
        """Returns how many different evidence types are behind the report."""
        return len(
            {item["evidence_type"] for item in report.get("provenance", [])}
        )

    def _is_positive_reward_allowed(
        self, connection: sqlite3.Connection, report: dict[str, Any]
    ) -> bool:
        """
        A peer can only be rewarded for a report that reached us before we
        detected the IP ourselves, or that an analyst marked as a true
        positive. the analyst verdict only counts when the report has
        exactly 1 evidence type, otherwise we can't tell which of them the
        analyst confirmed.
        """
        return self._was_reported_before_local_detection(
            connection, report
        ) or (
            self._get_review_verdict(connection, report["id"])
            == "true_positive"
            and self._count_reported_evidence_types(report) == 1
        )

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

    @staticmethod
    def _get_target_ip(target_key: str) -> str:
        """
        Returns the IP part of a target key ("<network>|<ip>") in its
        standard text form, so the same IP written in 2 ways is counted
        once. if that part is not a valid IP (older records) it is returned
        as it is.
        """
        ip_part = target_key.rsplit("|", 1)[-1]
        try:
            return str(ipaddress.ip_address(ip_part))
        except ValueError:
            return ip_part

    @staticmethod
    def _get_first_positive_reward(
        connection: sqlite3.Connection, peer_id: str, target_ip: str
    ) -> sqlite3.Row | None:
        """
        Returns the first reward this peer got for reporting this IP, as
        (target_key, evidence_type, rule_version, earned_at). None if the
        peer was never rewarded for it.

        Dbs made by an older slips don't have the positive_targets table
        filled, so we fall back to the oldest row in credits.
        """
        return (
            connection.execute(
                "SELECT target_key, evidence_type, rule_version, earned_at FROM positive_targets "
                "WHERE peer_id=? AND target_ip=?",
                (peer_id, target_ip),
            ).fetchone()
            or connection.execute(
                "SELECT target_key, evidence_type, rule_version, earned_at FROM credits "
                "WHERE peer_id=? AND substr(target_key, instr(target_key, '|')+1)=? "
                "ORDER BY earned_at, target_key LIMIT 1",
                (peer_id, target_ip),
            ).fetchone()
        )

    def _reserve_positive_target(
        self,
        connection: sqlite3.Connection,
        report: dict[str, Any],
        earned_at: float,
    ) -> bool:
        """
        A peer is rewarded only once for each IP, no matter how many times,
        from how many networks or with how many detectors it reports it.
        The first report that is rewarded takes the IP for good.

        Parameters:
            earned_at: when the reward was earned. only saved the first
                time, reporting again doesn't make the reward newer.

        Returns True when this report (its network, evidence type and
        detector version) is the one that has the reward of this IP.
        """
        if not self._is_positive_reward_allowed(connection, report):
            return False
        target_ip = self._get_target_ip(report["target_key"])
        detector = report["detector"]
        first_reward = self._get_first_positive_reward(
            connection, report["peer_id"], target_ip
        )
        reward_to_store = (
            tuple(first_reward)
            if first_reward
            else (
                report["target_key"],
                detector["evidence_type"],
                detector["rule_version"],
                earned_at,
            )
        )
        connection.execute(
            "INSERT OR IGNORE INTO positive_targets VALUES (?, ?, ?, ?, ?, ?)",
            (report["peer_id"], target_ip, *reward_to_store),
        )
        first_reward = self._get_first_positive_reward(
            connection, report["peer_id"], target_ip
        )
        return tuple(first_reward)[:3] == (
            report["target_key"],
            detector["evidence_type"],
            detector["rule_version"],
        )

    def _validate_report(
        self, connection: sqlite3.Connection, report: dict[str, Any]
    ) -> tuple[str, str, list[str]]:
        """
        Decides if one peer report was right.

        Returns (verdict, reason, proof ids):
        - verdict: "true_positive" or "false_positive" when an analyst or
          one of our strong detections settles it, "conflict" when the
          analysts disagree, "corroborated" when nobody reviewed it but
          our detection and other peers agree with it, and "" when we
          can't tell yet.
        - reason: a sentence shown in the web interface.
        - proof ids: ids of the records the verdict is based on.
        """
        report_verdict = self._get_verdict_of_report_itself(connection, report)
        if report_verdict == "conflict":
            return (
                report_verdict,
                "Analyst review of this received report",
                [report["id"]],
            )
        has_strong_local_detection = False
        verdicts = [report_verdict] if report_verdict else []
        proof_ids = [report["id"]] if report_verdict else []
        for local in self._get_local_evidence_of_same_type(connection, report):
            local_verdict = self._get_review_verdict(connection, local["id"])
            if local_verdict == "conflict":
                return (
                    "conflict",
                    "Conflicting analyst verdicts",
                    [local["id"]],
                )
            if local_verdict:
                verdicts.append(local_verdict)
                proof_ids.append(local["id"])
            if self._is_strong_independent_detection(
                local, report["detector"]
            ):
                has_strong_local_detection = True
                proof_ids.append(local["id"])
        verdict = combine_review_verdicts(verdicts)
        if verdict:
            reason = (
                "Analyst review of this received report"
                if report_verdict
                else "Analyst review of matching local evidence"
            )
            return verdict, reason, proof_ids
        if has_strong_local_detection:
            return (
                "true_positive",
                "Independent local verification method",
                proof_ids,
            )
        return self._validate_report_by_agreement(connection, report)

    def _get_verdict_of_report_itself(
        self, connection: sqlite3.Connection, report: dict[str, Any]
    ) -> str:
        """
        Returns the verdict an analyst set on this exact report, "" if
        there is none.

        A true positive on a report that has several evidence types is
        ignored ("" is returned): the analyst confirmed the report as a
        whole, that doesn't tell us that each of its detectors was right.
        """
        verdict = self._get_review_verdict(connection, report["id"])
        if (
            verdict == "true_positive"
            and self._count_reported_evidence_types(report) > 1
        ):
            return ""
        return verdict

    @staticmethod
    def _get_local_evidence_of_same_type(
        connection: sqlite3.Connection, report: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """
        Returns our own evidence about the reported IP that has the same
        evidence type as the report and is at most
        REPORT_MATCH_WINDOW_SECONDS before or after it.
        """
        rows = connection.execute(
            "SELECT data FROM observations WHERE target_key=? AND observed_at BETWEEN ? AND ?",
            (
                report["target_key"],
                report["observed_at"] - REPORT_MATCH_WINDOW_SECONDS,
                report["observed_at"] + REPORT_MATCH_WINDOW_SECONDS,
            ),
        ).fetchall()
        local_records = []
        for row in rows:
            record = json.loads(row[0])
            if record.get("peer_id"):
                continue
            if (
                record.get("evidence_type")
                != report["detector"]["evidence_type"]
            ):
                continue
            local_records.append(record)
        return local_records

    @staticmethod
    def _is_strong_independent_detection(
        local: dict[str, Any], reported_detector: dict[str, Any]
    ) -> bool:
        """
        True when our own evidence proves the report without an analyst:
        it comes from another family of detectors than the reported one
        (so the 2 don't repeat the same mistake), it was made by a
        signature, an integrity check or a honeypot, and it has a high
        confidence (0.9 or more) and score (0.8 or more).
        """
        local_detector = local.get("provenance", {})
        return (
            local_detector.get("family")
            not in {None, "unknown", reported_detector["family"]}
            and local_detector.get("method")
            in {"SIGNATURE", "INTEGRITY", "HONEYPOT"}
            and local.get("confidence", 0) >= 0.9
            and local.get("score", 0) >= 0.8
        )

    def _validate_report_by_agreement(
        self, connection: sqlite3.Connection, report: dict[str, Any]
    ) -> tuple[str, str, list[str]]:
        """
        Used when no analyst and no strong detection settled the report.
        returns "corroborated" when our detection and enough peers agree
        with it, and an empty verdict otherwise.
        """
        agreement_proof_ids = self._get_agreement_proof_ids(connection, report)
        if agreement_proof_ids:
            return (
                "corroborated",
                "Peer reported first; local detection and distinct peers agree",
                agreement_proof_ids,
            )
        return "", "Awaiting local agreement or analyst verdict", []

    def _update_peer_credits_of_target(
        self, connection: sqlite3.Connection, target: str, notify: bool = True
    ) -> None:
        """
        Decides which peers were right and which were wrong about this
        target, and stores that in the credits and rejections tables.

        - a credit goes to a peer whose report was confirmed (by an analyst,
          or by our own detection plus other peers). A peer gets at most one
          credit per target, no matter how many times it reports it.
        - a rejection goes to a peer whose report was reviewed as a false
          positive. One per peer and detector.
        - credits and rejections given before are checked again, because a
          new review or new evidence can change their verdict.

        target is "<network id>|<ip>" of the reported host.
        notify: increase the feedback revision when something changed, so
        cached opinions are computed again. Reviews increase it themselves,
        so they pass False.
        """
        rewarded_peers: set[str] = set()
        # (peer id, evidence type, rule version) of each rejection
        rejected_detectors: set[tuple[str, str, str]] = set()
        # peer id -> ids of the records that back its credit or rejection
        proof_ids_per_peer: dict[str, set[str]] = {}

        changed, rejected_reports = (
            self._recheck_stored_credits_and_rejections(
                connection,
                target,
                rewarded_peers,
                rejected_detectors,
                proof_ids_per_peer,
            )
        )
        reports_to_check = rejected_reports + [
            json.loads(row[0])
            for row in connection.execute(
                "SELECT data FROM reports WHERE target_key=? ORDER BY observed_at",
                (target,),
            )
        ]
        for report in reports_to_check:
            if self._give_credit_or_rejection_for_report(
                connection,
                target,
                report,
                rewarded_peers,
                rejected_detectors,
                proof_ids_per_peer,
            ):
                changed = True

        self._store_proof_ids(connection, target, proof_ids_per_peer)
        if changed and notify:
            connection.execute(
                "UPDATE feedback_state SET revision=revision+1 WHERE id=1"
            )

    def _recheck_stored_credits_and_rejections(
        self,
        connection: sqlite3.Connection,
        target: str,
        rewarded_peers: set[str],
        rejected_detectors: set[tuple[str, str, str]],
        proof_ids_per_peer: dict[str, set[str]],
    ) -> tuple[bool, list[dict[str, Any]]]:
        """
        Computes the verdict again for every credit and rejection stored
        for this target, and updates the rows whose verdict or reason is
        different now.

        Adds what is already stored to rewarded_peers, rejected_detectors
        and proof_ids_per_peer, so the caller doesn't give the same credit
        or rejection twice.

        Returns (True if any row was updated, the reports of the stored
        rejections). The caller checks these reports again together with
        the latest reports about the target.
        """
        changed = False
        rejected_reports = []
        for table in ("credits", "rejections"):
            for stored in connection.execute(
                f"SELECT * FROM {table} WHERE target_key=?", (target,)
            ).fetchall():
                peer_id = stored["peer_id"]
                report = json.loads(stored["report_data"])
                verdict, reason, sources = self._validate_report(
                    connection, report
                )
                proof_ids_per_peer.setdefault(peer_id, set()).update(sources)
                if table == "credits":
                    rewarded_peers.add(peer_id)
                else:
                    rejected_detectors.add(
                        (
                            peer_id,
                            stored["evidence_type"],
                            stored["rule_version"],
                        )
                    )
                    rejected_reports.append(report)
                if verdict == stored["verdict"] and reason == stored["reason"]:
                    continue
                self._update_stored_verdict(
                    connection, table, stored, verdict, reason
                )
                changed = True
        return changed, rejected_reports

    @staticmethod
    def _update_stored_verdict(
        connection: sqlite3.Connection,
        table: str,
        stored: sqlite3.Row,
        verdict: str,
        reason: str,
    ) -> None:
        """
        Writes the new verdict and reason of one row of the credits or
        rejections table. stored is the row as it is now in that table.
        """
        parameters = [
            verdict,
            reason,
            time.time(),
            stored["peer_id"],
            stored["target_key"],
        ]
        condition = "peer_id=? AND target_key=?"
        if table == "rejections":
            # a peer can have several rejections for the same target, one
            # per detector
            condition += " AND evidence_type=? AND rule_version=?"
            parameters.extend(
                [stored["evidence_type"], stored["rule_version"]]
            )
        connection.execute(
            f"UPDATE {table} SET verdict=?, reason=?, changed_at=? WHERE {condition}",
            parameters,
        )

    def _give_credit_or_rejection_for_report(
        self,
        connection: sqlite3.Connection,
        target: str,
        report: dict[str, Any],
        rewarded_peers: set[str],
        rejected_detectors: set[tuple[str, str, str]],
        proof_ids_per_peer: dict[str, set[str]],
    ) -> bool:
        """
        Gives the reporting peer a credit if this report was confirmed, or
        a rejection if it was reviewed as a false positive.
        Does nothing when the report has no verdict yet, when the peer
        already has a credit for this target, or when this detector of the
        peer was already rejected for this target.

        Returns True if a credit or a rejection was stored.
        """
        peer_id = report["peer_id"]
        detector = report["detector"]
        if detector["evidence_type"] == "legacy":
            # reports from old peers don't say which detector made them
            return False
        verdict, reason, sources = self._validate_report(connection, report)
        rejection_key = (
            peer_id,
            detector["evidence_type"],
            detector["rule_version"],
        )
        now = time.time()
        # an agreement credit starts aging from the time of the report,
        # the rest start aging now
        earned_at = (
            min(now, report["observed_at"])
            if verdict == "corroborated"
            else now
        )
        can_get_credit = (
            verdict in {"true_positive", "corroborated"}
            and peer_id not in rewarded_peers
        )
        if can_get_credit and self._reserve_positive_target(
            connection, report, earned_at
        ):
            table = "credits"
            rewarded_peers.add(peer_id)
        elif (
            verdict == "false_positive"
            and rejection_key not in rejected_detectors
        ):
            table = "rejections"
            rejected_detectors.add(rejection_key)
        else:
            return False

        self._insert_credit_or_rejection(
            connection, table, target, report, verdict, reason, earned_at, now
        )
        proof_ids_per_peer.setdefault(peer_id, set()).update(sources)
        if verdict == "corroborated" and sources:
            self._keep_copies_of_agreeing_reports(connection, target, sources)
        return True

    @staticmethod
    def _insert_credit_or_rejection(
        connection: sqlite3.Connection,
        table: str,
        target: str,
        report: dict[str, Any],
        verdict: str,
        reason: str,
        earned_at: float,
        now: float,
    ) -> None:
        """
        Adds one row to the credits or the rejections table (they have the
        same columns). Does nothing if the row is already there.
        A report credited by agreement is stored with agreement_earned=True
        so we still know how the credit started if an analyst reviews it
        later.
        """
        detector = report["detector"]
        connection.execute(
            f"INSERT OR IGNORE INTO {table} VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                report["peer_id"],
                target,
                detector["evidence_type"],
                detector["rule_version"],
                verdict,
                reason,
                json.dumps(
                    {**report, "agreement_earned": True}
                    if verdict == "corroborated"
                    else report
                ),
                earned_at,
                now,
            ),
        )

    def _keep_copies_of_agreeing_reports(
        self,
        connection: sqlite3.Connection,
        target: str,
        record_ids: list[str],
    ) -> None:
        """
        Copies the peer reports that agreed with a credited report to the
        observations table. The reports table only keeps the latest report
        of each peer, so without the copy we would lose what backs the
        credit.
        """
        placeholders = ",".join("?" for _ in record_ids)
        for row in connection.execute(
            f"SELECT data FROM reports WHERE target_key=? AND record_id IN ({placeholders})",
            (target, *record_ids),
        ).fetchall():
            self._store_observation(
                connection, json.loads(row[0]), keep_only_latest=False
            )

    @staticmethod
    def _store_proof_ids(
        connection: sqlite3.Connection,
        target: str,
        proof_ids_per_peer: dict[str, set[str]],
    ) -> None:
        """
        Replaces the rows of credit_sources of each given peer for this
        target. A record listed there is never deleted by
        delete_old_unreviewed_observations().
        """
        for peer_id, proof_ids in proof_ids_per_peer.items():
            connection.execute(
                "DELETE FROM credit_sources WHERE peer_id=? AND target_key=?",
                (peer_id, target),
            )
            connection.executemany(
                "INSERT OR IGNORE INTO credit_sources VALUES (?, ?, ?)",
                [(peer_id, target, proof_id) for proof_id in proof_ids],
            )

    def update_peer_credits_of_target(self, target: str) -> None:
        """
        Call this after deciding what to do with a received report, so a
        report can't earn the trust that is used to judge itself.

        target is "<network id>|<ip>" of the reported host.
        """
        with self.connect() as connection:
            self._update_peer_credits_of_target(connection, target)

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

    def get_detector_weight(
        self, evidence_type: str, rule_version: str, target_prefix: str = ""
    ) -> float:
        """
        Returns how much we trust one of our own detectors, from 0 to 1,
        based on what analysts said about its evidence.

        It is (true positives + 1) / (true positives + false positives + 1)
        so it starts at 1 when nothing was reviewed. Reviews are counted
        per target, not per evidence. This is not a probability.

        target_prefix: only count targets whose key starts with this, e.g.
        "<network id>|" to only use the reviews of one network.
        """
        # record id -> (the local observation, the verdicts given to it)
        reviewed_records: dict[str, tuple[dict[str, Any], list[str]]] = {}
        with self.connect() as connection:
            for row in connection.execute(
                "SELECT o.record_id, o.target_key, o.data, r.verdict FROM observations o JOIN reviews r ON r.record_id=o.record_id"
            ):
                record = json.loads(row["data"])
                if not self._is_local_evidence_of_detector(
                    record, evidence_type, rule_version
                ) or not row["target_key"].startswith(target_prefix):
                    continue
                reviewed_records.setdefault(row["record_id"], (record, []))[
                    1
                ].append(row["verdict"])

        verdicts_per_target: dict[str, list[str]] = {}
        for record, record_verdicts in reviewed_records.values():
            verdict = combine_review_verdicts(record_verdicts)
            if (
                record["provenance"].get("rule_version") == "legacy"
                and verdict == "true_positive"
            ):
                # evidence stored without a rule version may be from an
                # older version of the detector. it can count against
                # this version but not in favor of it
                continue
            verdicts_per_target.setdefault(record["target_key"], []).append(
                verdict
            )
        target_verdicts = [
            combine_review_verdicts(verdicts)
            for verdicts in verdicts_per_target.values()
        ]
        true_positives = target_verdicts.count("true_positive")
        false_positives = target_verdicts.count("false_positive")
        return (true_positives + 1) / (true_positives + false_positives + 1)

    @staticmethod
    def _is_local_evidence_of_detector(
        record: dict[str, Any], evidence_type: str, rule_version: str
    ) -> bool:
        """
        Returns True if this observation was made by us (not received from
        a peer) with the given evidence type and rule version. Old records
        that have "legacy" as rule version match any rule version.
        """
        if record.get("peer_id"):
            return False
        detector = record.get("provenance", {})
        if not isinstance(detector, dict):
            return False
        return record.get("evidence_type") == evidence_type and detector.get(
            "rule_version"
        ) in {rule_version, "legacy"}

    def apply_queued_web_reviews(
        self, run_path: str | Path, limit: int = 100
    ) -> int:
        """
        The web interface puts every analyst review in the
        p2p_review_outbox table of the flows sqlite db of the run. This
        applies up to `limit` of them, oldest first, and removes each one
        from that table.

        If one of them fails, nothing is removed from the table in this
        call, so all of them are tried again next time (the ones that were
        already applied are skipped then).

        run_path is the path of that flows sqlite db.
        Returns the number of reviews handled.
        """
        applied = 0
        with sqlite3.connect(str(run_path), timeout=2) as connection:
            if not connection.execute(
                "SELECT 1 FROM sqlite_master WHERE name='p2p_review_outbox'"
            ).fetchone():
                return 0
            queued_reviews = connection.execute(
                "SELECT source, revision, payload FROM p2p_review_outbox ORDER BY revision LIMIT ?",
                (limit,),
            ).fetchall()
            for source, revision, payload in queued_reviews:
                self.apply_review(json.loads(payload))
                connection.execute(
                    "DELETE FROM p2p_review_outbox WHERE source=? AND revision=?",
                    (source, revision),
                )
                applied += 1
        return applied

    def get_recent_reports_about_target(
        self, target_key: str
    ) -> list[dict[str, Any]]:
        """
        Returns what peers reported about this target in the last
        REPORT_MATCH_WINDOW_SECONDS seconds (1 hour). We only keep the latest report of
        each peer and detector, so that is what you get.

        target_key is "<network id>|<ip>" of the reported host.
        """
        with self.connect() as connection:
            return [
                json.loads(row[0])
                for row in connection.execute(
                    "SELECT data FROM reports WHERE target_key=? AND observed_at >= ?",
                    (target_key, time.time() - REPORT_MATCH_WINDOW_SECONDS),
                )
            ]

    def get_feedback_revision(self) -> int:
        """
        Returns a counter that goes up every time a review is applied or a
        credit or rejection changes. Callers compare it with the last value
        they saw to know that their cached opinions are out of date.
        """
        with self.connect() as connection:
            return int(
                connection.execute(
                    "SELECT revision FROM feedback_state WHERE id=1"
                ).fetchone()[0]
            )

    def import_saved_web_reviews(
        self,
        run_path: str | Path,
        record_builder: Callable[[dict[str, Any]], dict[str, Any]],
        limit: int = 100,
    ) -> int:
        """
        Applies the reviews that analysts already saved in the flows sqlite
        db of a run (evidence_reviews and alert_reviews tables), up to
        `limit` per call.

        The last review imported from each db is remembered in the
        review_imports table, so every call continues where the last one
        stopped and doesn't read all the reviews again.

        record_builder gets one evidence dict as stored in the run db and
        returns the observation record to store for it, or something empty
        to skip that evidence.
        Returns the number of reviews handled in this call, 0 when there is
        nothing new.
        """
        last_updated_at, last_source = self._get_last_imported_review(run_path)
        connection = sqlite3.connect(str(run_path), timeout=2)
        connection.row_factory = sqlite3.Row
        try:
            saved_reviews_query = self._build_saved_reviews_query(connection)
            if not saved_reviews_query:
                return 0
            reviews = connection.execute(
                "SELECT * FROM ("
                + saved_reviews_query
                + ") WHERE updated_at>? OR (updated_at=? AND source>?) ORDER BY updated_at, source LIMIT ?",
                (last_updated_at, last_updated_at, last_source, limit),
            ).fetchall()
            for review in reviews:
                records = self._build_records_of_reviewed_evidence(
                    connection, review, record_builder
                )
                self.apply_review(
                    {
                        "source": review["source"],
                        "revision": int(review["updated_at"] * 1e9),
                        "verdict": self._get_verdict_to_apply(review, records),
                        "records": records,
                    }
                )
                self._store_last_imported_review(run_path, review)
            return len(reviews)
        finally:
            connection.close()

    def _get_last_imported_review(
        self, run_path: str | Path
    ) -> tuple[float, str]:
        """
        Returns (updated_at, source) of the last review we imported from
        this run db, or (0.0, "") if we never imported from it.
        """
        with self.connect() as connection:
            last_imported = connection.execute(
                "SELECT updated_at, source FROM review_imports WHERE run_path=?",
                (str(run_path),),
            ).fetchone()
        return tuple(last_imported) if last_imported else (0.0, "")

    def _store_last_imported_review(
        self, run_path: str | Path, review: sqlite3.Row
    ) -> None:
        """Remembers that every review up to this one was imported."""
        with self.connect() as connection:
            connection.execute(
                "INSERT INTO review_imports VALUES (?, ?, ?) ON CONFLICT(run_path) DO UPDATE SET updated_at=excluded.updated_at, source=excluded.source",
                (str(run_path), review["updated_at"], review["source"]),
            )

    @staticmethod
    def _get_column_names(
        connection: sqlite3.Connection, table: str
    ) -> set[str]:
        """Returns the names of the columns of a table of the run db."""
        return {
            row[1] for row in connection.execute(f"PRAGMA table_info({table})")
        }

    def _build_saved_reviews_query(
        self, connection: sqlite3.Connection
    ) -> str:
        """
        Builds the SELECT that reads the saved evidence reviews and alert
        reviews of a run db as rows of (source, id, verdict, updated_at).

        Returns "" when there is nothing we can import: the db has no
        evidence table with a data column, or it has no review tables.
        Run dbs made by older slips versions can miss these.
        """
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        if "evidence" not in tables or "data" not in self._get_column_names(
            connection, "evidence"
        ):
            return ""
        queries = []
        if "evidence_reviews" in tables:
            queries.append(
                "SELECT 'evidence:'||evidence_id AS source, evidence_id AS id, status AS verdict, updated_at FROM evidence_reviews"
            )
        if "alert_reviews" in tables and "verdict" in self._get_column_names(
            connection, "alert_reviews"
        ):
            queries.append(
                "SELECT 'alert:'||alert_id AS source, alert_id AS id, verdict, updated_at FROM alert_reviews"
            )
        return " UNION ALL ".join(queries)

    @staticmethod
    def _build_records_of_reviewed_evidence(
        connection: sqlite3.Connection,
        review: sqlite3.Row,
        record_builder: Callable[[dict[str, Any]], dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """
        Returns the observation records of the evidence that this review
        is about: one evidence for an evidence review, all the evidence of
        the alert for an alert review.
        """
        is_alert_review = review["source"].startswith("alert:")
        condition = (
            "evidence_id IN (SELECT evidence_id FROM alert_evidence WHERE alert_id=?)"
            if is_alert_review
            else "evidence_id=?"
        )
        records = []
        for evidence_row in connection.execute(
            f"SELECT evidence_id, data FROM evidence WHERE {condition}",
            (review["id"],),
        ):
            evidence = json.loads(evidence_row["data"])
            evidence.setdefault("id", evidence_row["evidence_id"])
            record = record_builder(evidence)
            if record:
                records.append(record)
        return records

    @staticmethod
    def _get_verdict_to_apply(
        review: sqlite3.Row, records: list[dict[str, Any]]
    ) -> str:
        """
        Returns the verdict of the review, except for an alert reviewed as
        true positive that has more than one evidence type. That review
        doesn't say which of the detectors was right, so it becomes
        "inconclusive" and no detector gets the true positive.
        """
        is_alert_review = review["source"].startswith("alert:")
        evidence_types = {record["evidence_type"] for record in records}
        if (
            is_alert_review
            and review["verdict"] == "true_positive"
            and len(evidence_types) > 1
        ):
            return "inconclusive"
        return review["verdict"]

    def get_report_verdict(self, report: dict[str, Any]) -> str:
        """
        Returns what we know about a stored peer report, without giving
        the peer any credit for it:
        "true_positive", "false_positive", "corroborated" (our detection
        and other peers agree with it), "conflict" (analysts disagree), or
        "" when we don't know yet.
        """
        with self.connect() as connection:
            return self._validate_report(connection, report)[0]

    def get_local_opinion_of_target(
        self,
        target: str,
        max_age: float | None = REPORT_MATCH_WINDOW_SECONDS,
        decay_half_life: float | None = None,
    ) -> tuple[float | None, float | None, list[dict[str, Any]]]:
        """
        Returns what our own detectors say about this target as
        (score, confidence, provenance). Of all the usable local evidence,
        the one with the highest score * confidence is used.
        Returns (None, None, []) when we have no usable local evidence.

        Evidence reviewed as a false positive, or with reviews that
        disagree, is not used.

        target: "<network id>|<ip>" of the host.
        max_age: in seconds. Evidence older than this is not used. None
            means use everything we have about the target.
        decay_half_life: in seconds. When given, evidence older than
            REPORT_MATCH_WINDOW_SECONDS (1 hour) loses half of its confidence every
            decay_half_life seconds. Used when judging how a peer behaves.
        provenance: a list with the detector info of the evidence used. It
            is empty when that evidence was not made by a slips module.
        """
        now = time.time()
        oldest_allowed_time = now - max_age if max_age is not None else 0
        records = self._get_usable_local_observations(
            target, oldest_allowed_time
        )
        if not records:
            return None, None, []
        opinions = [
            (
                record["score"],
                self._get_adjusted_confidence(record, now, decay_half_life),
                record["provenance"],
            )
            for record in records
        ]
        score, confidence, provenance = max(
            opinions, key=lambda opinion: opinion[0] * opinion[1]
        )
        is_made_by_slips_module = provenance.get("module") in {
            module.value for module in Modules
        }
        return (
            score,
            confidence,
            [provenance] if is_made_by_slips_module else [],
        )

    def _get_usable_local_observations(
        self, target: str, oldest_allowed_time: float
    ) -> list[dict[str, Any]]:
        """
        Returns the observations our own detectors made about the target
        since oldest_allowed_time, newest first, without the ones we
        should not build an opinion on.
        """
        with self.connect() as connection:
            records = [
                json.loads(row[0])
                for row in connection.execute(
                    "SELECT data FROM observations WHERE target_key=? AND observed_at>=? ORDER BY observed_at DESC",
                    (target, oldest_allowed_time),
                )
            ]
            return [
                record
                for record in records
                if self._is_usable_local_observation(connection, record)
            ]

    def _is_usable_local_observation(
        self, connection: sqlite3.Connection, record: dict[str, Any]
    ) -> bool:
        """
        Returns False for an observation that came from a peer, for a long
        connection we don't support (ICMP, multicast, broadcast), and for
        evidence reviewed as a false positive or with reviews that
        disagree.
        """
        if record.get("peer_id"):
            return False
        if is_unsupported_long_connection(record.get("provenance", {})):
            return False
        return self._get_review_verdict(connection, record["id"]) not in {
            "false_positive",
            "conflict",
        }

    def _get_adjusted_confidence(
        self,
        record: dict[str, Any],
        now: float,
        decay_half_life: float | None,
    ) -> float:
        """
        Returns the confidence of a local observation after lowering it
        for its age (only when decay_half_life is given, and only for the
        time after the first REPORT_MATCH_WINDOW_SECONDS seconds) and for the false
        positives of the detector that made it.
        """
        age_factor = 1
        if decay_half_life:
            age_factor = 2 ** (
                -max(
                    0,
                    now - record["observed_at"] - REPORT_MATCH_WINDOW_SECONDS,
                )
                / decay_half_life
            )
        return (
            record["confidence"]
            * age_factor
            * self.get_detector_weight(
                record["evidence_type"],
                record["provenance"]["rule_version"],
                record["network_id"] + "|",
            )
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

    def delete_old_unreviewed_observations(self) -> None:
        """
        Deletes observations older than TRUST_CREDIT_HALF_LIFE_SECONDS seconds (30 days), 1000
        per call at most, so the db doesn't grow forever. Observations that
        have a review or that back a credit are kept.
        """
        with self.connect() as connection:
            connection.execute(
                "DELETE FROM observations WHERE record_id IN (SELECT o.record_id FROM observations o WHERE o.observed_at < ? AND NOT EXISTS (SELECT 1 FROM reviews r WHERE r.record_id=o.record_id) AND NOT EXISTS (SELECT 1 FROM credit_sources c WHERE c.record_id=o.record_id) LIMIT 1000)",
                (time.time() - TRUST_CREDIT_HALF_LIFE_SECONDS,),
            )
