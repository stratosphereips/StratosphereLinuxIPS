"""
Runs the beaconing finder on saved captures and writes what it found
to a json report, which is used to train and check the C2 model.
"""

import argparse
import hashlib
import json
import sqlite3
import time
from collections import Counter
from dataclasses import asdict
from pathlib import Path
from typing import Any, Iterator

from modules.beacon_detector.c2_pattern_scorer import C2PatternScorer
from modules.beacon_detector.detection_settings_reader import (
    RepeatingConnectionSettings,
)
from modules.beacon_detector.repeating_connection_finder import (
    ConnectionMeasurements,
    RepeatingConnectionFinder,
)
from modules.beacon_detector.tools import MIN_ANSWERED_FRACTION


def parse_zeek_number(zeek_conn: dict[str, Any], field: str) -> float:
    """
    Returns the given field of a conn.log line as a number. Zeek writes
    "-" or "(empty)" when a field has no value, those are returned as 0.
    """
    field_value = zeek_conn.get(field)
    if field_value in (None, "-", "(empty)"):
        return 0.0
    return float(field_value)


def convert_zeek_conn_to_slips_flow(
    zeek_conn: dict[str, Any],
) -> dict[str, Any]:
    """
    Renames the fields of one conn.log line to the names slips uses for
    a conn flow, which is what the beaconing finder reads.
    """
    return {
        "type_": "conn",
        "uid": zeek_conn["uid"],
        "starttime": parse_zeek_number(zeek_conn, "ts"),
        "saddr": zeek_conn["id.orig_h"],
        "daddr": zeek_conn["id.resp_h"],
        "sport": zeek_conn["id.orig_p"],
        "dport": zeek_conn["id.resp_p"],
        "proto": zeek_conn["proto"],
        "dur": parse_zeek_number(zeek_conn, "duration"),
        "sbytes": parse_zeek_number(zeek_conn, "orig_bytes"),
        "dbytes": parse_zeek_number(zeek_conn, "resp_bytes"),
        "spkts": parse_zeek_number(zeek_conn, "orig_pkts"),
        "dpkts": parse_zeek_number(zeek_conn, "resp_pkts"),
        "state": zeek_conn.get("conn_state", ""),
    }


def read_flows_from_slips_db(db_path: Path) -> Iterator[dict[str, Any]]:
    """
    Reads the flows slips stored in a flows.sqlite file, in the order
    slips stored them. The file is opened read-only.
    """
    connection = sqlite3.connect(
        db_path.resolve().as_uri() + "?mode=ro", uri=True
    )
    try:
        for (flow_json,) in connection.execute(
            "SELECT flow FROM flows ORDER BY rowid"
        ):
            yield json.loads(flow_json)
    finally:
        connection.close()


def read_flows_from_conn_log(conn_log_path: Path) -> Iterator[dict[str, Any]]:
    """
    Reads a zeek conn.log, either tab separated or with one json per
    line, and returns each line as a slips conn flow.
    """
    # column names of a tab separated log, taken from its #fields line
    fields: list[str] = []
    with conn_log_path.open() as conn_log:
        for line in conn_log:
            if line.startswith("#fields\t"):
                fields = line.rstrip().split("\t")[1:]
                continue
            if line.startswith("#") or not line.strip():
                continue
            if line.startswith("{"):
                zeek_conn = json.loads(line)
            else:
                zeek_conn = dict(zip(fields, line.rstrip().split("\t")))
            if "type_" in zeek_conn:
                # this line is already a slips flow
                yield zeek_conn
                continue
            yield convert_zeek_conn_to_slips_flow(zeek_conn)


def read_flows(path: Path) -> Iterator[dict[str, Any]]:
    """
    Reads the conn flows of one capture, one at a time so big captures
    do not have to fit in memory.

    Parameters:
        path: a zeek conn.log, or the flows.sqlite of a slips run.
    """
    if path.suffix == ".sqlite":
        yield from read_flows_from_slips_db(path)
        return
    yield from read_flows_from_conn_log(path)


def score_with_model(
    c2_scorer: C2PatternScorer | None,
    settings: RepeatingConnectionSettings,
    protocol: str,
    timing_features: dict[str, Any],
) -> tuple[float, bool]:
    """
    Asks the trained model how much the timing of a repeating connection
    looks like C2.

    Returns:
        (score, is_suspected_c2). the score is 0 when no model is given
        or the model was not trained on this protocol.
    """
    if c2_scorer and protocol in c2_scorer.protocols:
        score = c2_scorer.score(timing_features)
    else:
        score = 0.0
    is_suspected_c2 = bool(
        c2_scorer
        and protocol in c2_scorer.protocols
        and score
        >= max(c2_scorer.minimum_threshold, settings.c2_score_threshold)
        and timing_features["answered"] >= MIN_ANSWERED_FRACTION
    )
    return score, is_suspected_c2


def get_evidence_kind_to_report(
    finder: RepeatingConnectionFinder,
    history_key: str,
    is_suspected_c2: bool,
    timing_features: dict[str, Any],
) -> str | None:
    """
    Returns "c2" or "periodic" if slips would set an evidence for this
    repeating connection now, or None if slips would stay quiet, for
    example because it reported the same thing a moment ago.
    """
    if is_suspected_c2:
        evidence_kind = "c2"
    else:
        evidence_kind = "periodic"
    latest_connection = finder.checked_histories[history_key].connections[-1]
    if finder.should_alert(
        history_key,
        evidence_kind,
        latest_connection.timestamp,
        timing_features,
    ):
        return evidence_kind
    return None


def replay_capture(
    path: Path,
    settings: RepeatingConnectionSettings,
    c2_scorer: C2PatternScorer | None = None,
) -> dict[str, Any]:
    """
    Gives every flow of a capture to the beaconing finder, the same
    way the beaconing module does when slips runs. The flows are kept in
    the order they are in the file and not sorted by time, because zeek
    writes a connection when it ends and slips gets them in that order.

    Parameters:
        path: a zeek conn.log, or the flows.sqlite of a slips run.
        settings: the beaconing settings to run the finder with.
        c2_scorer: trained C2 model to score what the finder finds. when
            not given, every score is 0.

    Returns:
        dict with what was found in the capture. "windows" has one entry
        for every time the finder found a repeating connection, with
        its timing features and score. the rest are counters and how
        long the run took.
    """
    finder = RepeatingConnectionFinder(settings)
    flows_count = accepted_flows_count = 0
    windows = []
    recurring_history_keys: set[str] = set()
    evidence_count_per_kind: Counter[str] = Counter()
    latest_flow_time = 0.0
    # hash of all the flows, so the training tool can tell when the same
    # capture is given twice
    capture_hash = hashlib.sha256()
    wall_clock_at_start = time.perf_counter()
    cpu_time_at_start = time.process_time()
    for flow in read_flows(path):
        flows_count += 1
        capture_hash.update(
            json.dumps(flow, sort_keys=True, separators=(",", ":")).encode()
        )
        capture_hash.update(b"\n")
        connection_summary = ConnectionMeasurements.from_flow(flow)
        if connection_summary is None:
            continue
        accepted_flows_count += 1
        latest_flow_time = max(latest_flow_time, connection_summary.timestamp)
        repeating_connection = finder.add_connection(
            connection_summary, "offline", latest_flow_time
        )
        if not repeating_connection:
            continue
        history_key, timing_features = repeating_connection
        recurring_history_keys.add(history_key)
        score, is_suspected_c2 = score_with_model(
            c2_scorer, settings, connection_summary.proto, timing_features
        )
        evidence_kind = get_evidence_kind_to_report(
            finder, history_key, is_suspected_c2, timing_features
        )
        if evidence_kind:
            evidence_count_per_kind[evidence_kind] += 1
        windows.append(
            {
                "history": history_key,
                "timestamp": connection_summary.timestamp,
                "features": timing_features,
                "score": score,
                "suspected": is_suspected_c2,
            }
        )
    return {
        "sha256": capture_hash.hexdigest(),
        "flows": flows_count,
        "accepted": accepted_flows_count,
        "checked_histories_kept": len(finder.checked_histories),
        "short_histories_kept": len(finder.short_histories),
        "recurring_history_keys": len(recurring_history_keys),
        "findings": dict(evidence_count_per_kind),
        "dropped_checked_histories": finder.dropped_checked_histories,
        "dropped_short_histories": finder.dropped_short_histories,
        "out_of_order": finder.late_flows,
        "wall_seconds": time.perf_counter() - wall_clock_at_start,
        "cpu_seconds": time.process_time() - cpu_time_at_start,
        "windows": windows,
    }


def main() -> None:
    """
    Replays every capture listed in the manifest file and writes one
    json report with the results of all of them. The report is written
    again after each capture, so a long run that is stopped still leaves
    the captures that finished.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "manifest",
        type=Path,
        help="JSON list with name, path, split, label and optional c2_endpoints",
    )
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument(
        "--model", default="", help="Optional reviewed c2_pattern_model.json"
    )
    args = parser.parse_args()
    settings = RepeatingConnectionSettings()
    c2_scorer = C2PatternScorer(args.model) if args.model else None
    full_report = {"settings": asdict(settings), "captures": []}
    for capture in json.loads(args.manifest.read_text()):
        capture_path = Path(capture["path"])
        print(f"Replaying {capture['name']}", flush=True)
        capture_report = replay_capture(capture_path, settings, c2_scorer)
        # copy the name, split, label... of the capture to its report
        capture_report.update(
            {key: value for key, value in capture.items() if key != "path"}
        )
        full_report["captures"].append(capture_report)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(
            json.dumps(full_report, indent=2, allow_nan=False) + "\n"
        )
        print(
            {
                key: value
                for key, value in capture_report.items()
                if key != "windows"
            },
            flush=True,
        )


if __name__ == "__main__":
    main()
