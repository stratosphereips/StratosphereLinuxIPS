# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import json
import random
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from modules.flow_labeler.flow_labeler import FlowLabeler
from slips_files.core.database.sqlite_db.database import SQLiteDB
from slips_files.core.flows.zeek import ARP, HTTP, Conn
from tests.module_factory import ModuleFactory

WINDOW_START = 1000.0
WINDOW_SECONDS = 300.0
TIME = "modules.flow_labeler.flow_labeler.time.time"
IGNORED_MODULE = "ignored_module"
GROUND_TRUTHS = ["Malicious", "malicious", "Benign", "normal", "Background", ""]


def start_labeler(
    tmp_path: Path, wait_windows: int = 1, lookback_windows: int = 1
) -> FlowLabeler:
    """Create a labeler whose first window starts at WINDOW_START."""
    labeler = ModuleFactory().create_flow_labeler_obj()
    labeler.quality_log_path = str(tmp_path / "quality.log")
    labeler.window_seconds = WINDOW_SECONDS
    labeler.wait_windows = wait_windows
    labeler.lookback_windows = lookback_windows
    labeler.ignored_modules = []
    labeler.window_start = WINDOW_START
    labeler.window_start_rowids = {"flows": 0, "altflows": 0}
    return labeler


def connect_to_real_database(labeler: FlowLabeler, tmp_path: Path) -> SQLiteDB:
    """Make the labeler's database calls go to a real flows database."""
    sqlite = SQLiteDB(MagicMock(), str(tmp_path), 12345)
    for name in (
        "get_last_flow_rowids",
        "label_flows_from_alerts",
        "count_alert_labels_by_ground_truth",
    ):
        getattr(labeler.db, name).side_effect = getattr(sqlite, name)
    return sqlite


def store_conn_flow(sqlite: SQLiteDB, uid: str, ground_truth: str) -> None:
    """Store a conn flow the way Slips stores it."""
    sqlite.add_flow(
        Conn(
            starttime="1.0",
            uid=uid,
            saddr="192.168.1.2",
            daddr="192.168.1.3",
            dur=1,
            proto="tcp",
            appproto="http",
            sport="40000",
            dport="80",
            spkts=1,
            dpkts=1,
            sbytes=10,
            dbytes=10,
            state="SF",
            history="ShADadf",
            ground_truth_label=ground_truth,
        ),
        "profile_192.168.1.2",
        "timewindow1",
    )


def store_arp_record(sqlite: SQLiteDB, uid: str, ground_truth: str) -> None:
    """Store an ARP record the way Slips stores it."""
    sqlite.add_altflow(
        ARP(
            starttime="1.0",
            uid=uid,
            saddr="192.168.1.2",
            daddr="192.168.1.3",
            smac="",
            dmac="",
            src_hw="",
            dst_hw="",
            operation="request",
            ground_truth_label=ground_truth,
        ),
        "profile_192.168.1.2",
        "timewindow1",
    )


def store_http_record(sqlite: SQLiteDB, uid: str) -> None:
    """Store an http record that shares the uid of a conn flow."""
    sqlite.add_altflow(
        HTTP(
            starttime="1.0",
            uid=uid,
            saddr="192.168.1.2",
            daddr="192.168.1.3",
            method="GET",
            host="example.com",
            uri="/",
            version=1,
            user_agent="agent",
            request_body_len=0,
            response_body_len=0,
            status_code="200",
            status_msg="OK",
            resp_mime_types="",
            resp_fuids="",
        ),
        "profile_192.168.1.2",
        "timewindow1",
    )


def raise_alert(
    sqlite: SQLiteDB,
    alert_id: str,
    alert_time: float,
    evidence: list[tuple[str, list[str]]],
) -> None:
    """Store an alert whose evidence is (source module, cited uids)."""
    sqlite.execute(
        "INSERT INTO alerts (alert_id, alert_time) VALUES (?, ?)",
        (alert_id, alert_time),
    )
    for number, (source_module, uids) in enumerate(evidence):
        evidence_id = f"{alert_id}_evidence{number}"
        sqlite.execute(
            "INSERT INTO evidence (evidence_id, evidence_time, "
            "source_module) VALUES (?, ?, ?)",
            (evidence_id, alert_time, source_module),
        )
        sqlite.execute(
            "INSERT INTO alert_evidence (alert_id, evidence_id) "
            "VALUES (?, ?)",
            (alert_id, evidence_id),
        )
        for uid in uids:
            sqlite.execute(
                "INSERT OR IGNORE INTO evidence_flows (evidence_id, uid) "
                "VALUES (?, ?)",
                (evidence_id, uid),
            )


def create_traffic(
    seed: int, windows: int
) -> tuple[list[list[tuple]], list[tuple]]:
    """Make random flows for each window and random alerts citing them.

    Returns:
        The flows of each window as (kind, uid, ground truth), and the
        alerts as (alert time, [(source module, cited uids)]).
    """
    rng = random.Random(seed)
    flows_per_window = []
    for window in range(windows):
        flows = []
        for number in range(rng.randint(0, 6)):
            uid = f"C{window}_{number}"
            flows.append(("conn", uid, rng.choice(GROUND_TRUTHS)))
            if rng.random() < 0.3:
                flows.append(("http", uid, ""))
        for number in range(rng.randint(0, 3)):
            flows.append(("arp", f"A{window}_{number}", rng.choice(GROUND_TRUTHS)))
        rng.shuffle(flows)
        flows_per_window.append(flows)

    uids = [uid for flows in flows_per_window for kind, uid, _ in flows]
    uids += ["C_stored_before_the_labeler_started", "C_never_stored"]
    alerts = []
    for window in range(windows):
        for _ in range(rng.randint(0, 2)):
            alert_time = WINDOW_START + (window + rng.random()) * WINDOW_SECONDS
            evidence = [
                (
                    rng.choice(["conn_analyzer", "arp", IGNORED_MODULE]),
                    rng.sample(uids, rng.randint(0, 4)),
                )
                for _ in range(rng.randint(1, 2))
            ]
            alerts.append((alert_time, evidence))
    alerts.sort(key=lambda alert: alert[0])
    return flows_per_window, alerts


def label_by_hand(
    flows_per_window: list[list[tuple]],
    alerts: list[tuple],
    wait_windows: int,
    lookback_windows: int,
) -> dict[int, dict[str, str]]:
    """The labels docs/flow_labeler.md describes, per labeled window.

    Window w is labeled when window w + wait_windows closes, from the
    alerts raised since lookback_windows windows before window w began.
    """
    labels = {}
    for window, flows in enumerate(flows_per_window):
        closing_window = window + wait_windows
        if closing_window >= len(flows_per_window):
            continue
        since = WINDOW_START + (window - lookback_windows) * WINDOW_SECONDS
        until = WINDOW_START + (closing_window + 1) * WINDOW_SECONDS
        cited = {
            uid
            for alert_time, evidence in alerts
            if since <= alert_time <= until
            for source_module, uids in evidence
            if source_module != IGNORED_MODULE
            for uid in uids
        }
        labels[window] = {
            uid: "malicious" if uid in cited else "benign"
            for kind, uid, _ in flows
            if kind != "http"
        }
    return labels


def compare_with_ground_truth(labels: dict[str, str], truths: dict) -> str:
    """Count the outcomes of a window's labels the way the log shows them."""
    counts = {"TP": 0, "FP": 0, "TN": 0, "FN": 0}
    for uid, label in labels.items():
        truth = truths[uid].lower()
        if truth not in ("malicious", "benign", "normal"):
            continue
        is_malicious = truth == "malicious"
        if label == "malicious":
            counts["TP" if is_malicious else "FP"] += 1
        else:
            counts["FN" if is_malicious else "TN"] += 1
    compared = sum(counts.values())
    text = (
        f"malicious {list(labels.values()).count('malicious')} | "
        f"benign {list(labels.values()).count('benign')} | "
        f"with ground truth {compared}"
    )
    if compared:
        text += " | TP {TP} FP {FP} TN {TN} FN {FN} |".format(**counts)
    return text


@pytest.mark.parametrize("seed", [1, 2, 3])
@pytest.mark.parametrize(
    "wait_windows, lookback_windows", [(0, 0), (1, 1), (2, 1), (1, 3)]
)
def test_labels_of_random_traffic_match_the_documented_rule(
    tmp_path: Path, seed: int, wait_windows: int, lookback_windows: int
) -> None:
    """The real labeler and database label every conn flow and ARP record
    of random traffic exactly as the docs say, announce and log every
    labeled window, and drop a label when retention deletes its flow."""
    labeler = start_labeler(tmp_path, wait_windows, lookback_windows)
    labeler.ignored_modules = [IGNORED_MODULE]
    sqlite = connect_to_real_database(labeler, tmp_path)
    windows = 8
    flows_per_window, alerts = create_traffic(seed, windows)
    truths = {
        uid: truth
        for flows in flows_per_window
        for kind, uid, truth in flows
        if kind != "http"
    }
    store_conn_flow(sqlite, "C_stored_before_the_labeler_started", "Malicious")
    with patch(TIME, return_value=WINDOW_START), patch(
        "modules.flow_labeler.flow_labeler.utils.drop_root_privs_permanently"
    ):
        labeler.pre_main()

    for window, flows in enumerate(flows_per_window):
        for kind, uid, truth in flows:
            if kind == "conn":
                store_conn_flow(sqlite, uid, truth)
            elif kind == "arp":
                store_arp_record(sqlite, uid, truth)
            else:
                store_http_record(sqlite, uid)
        window_end = WINDOW_START + (window + 1) * WINDOW_SECONDS
        for number, (alert_time, evidence) in enumerate(alerts):
            if window_end - WINDOW_SECONDS <= alert_time < window_end:
                raise_alert(sqlite, f"alert{number}", alert_time, evidence)
        with patch(TIME, return_value=window_end):
            labeler.main()

    expected = label_by_hand(
        flows_per_window, alerts, wait_windows, lookback_windows
    )
    stored_labels = {
        uid: (label, window_end)
        for uid, label, window_end in sqlite.execute(
            "SELECT uid, label, window_end FROM alert_labels"
        ).fetchall()
    }
    assert stored_labels == {
        uid: (label, WINDOW_START + (window + 1) * WINDOW_SECONDS)
        for window, labels in expected.items()
        for uid, label in labels.items()
    }
    announced = [
        json.loads(call.args[1]) for call in labeler.db.publish.call_args_list
    ]
    assert announced == [
        {
            "window_start": WINDOW_START + window * WINDOW_SECONDS,
            "window_end": WINDOW_START + (window + 1) * WINDOW_SECONDS,
            "malicious": list(labels.values()).count("malicious"),
            "benign": list(labels.values()).count("benign"),
        }
        for window, labels in expected.items()
    ]
    log_lines = Path(labeler.quality_log_path).read_text().splitlines()
    assert len(log_lines) == len(expected)
    for line, labels in zip(log_lines, expected.values()):
        assert compare_with_ground_truth(labels, truths) in line + " |"

    deleted = [uid for uid in expected.get(0, {}) if uid.startswith("C")]
    sqlite.execute(
        f"DELETE FROM flows WHERE uid IN ({','.join('?' * len(deleted))})",
        deleted,
    )
    remaining = {uid for (uid,) in sqlite.execute("SELECT uid FROM alert_labels")}
    assert remaining == set(stored_labels) - set(deleted)


@pytest.mark.parametrize("wait_windows", [0, 1, 2])
def test_a_window_is_labeled_after_waiting_for_late_alerts(
    tmp_path: Path, wait_windows: int
) -> None:
    """The first window is labeled at the close of window
    wait_windows + 1, from the alerts of one window before it until then.
    """
    labeler = start_labeler(tmp_path, wait_windows=wait_windows)
    labeler.db.get_last_flow_rowids.side_effect = [
        {"flows": 10 * close, "altflows": close}
        for close in range(1, wait_windows + 2)
    ]
    labeling_time = 5000.0

    for _ in range(wait_windows):
        labeler.close_window()
    labeler.db.label_flows_from_alerts.assert_not_called()

    with patch(TIME, return_value=labeling_time):
        labeler.close_window()

    labeler.db.label_flows_from_alerts.assert_called_once_with(
        window_end=WINDOW_START + WINDOW_SECONDS,
        after_rowids={"flows": 0, "altflows": 0},
        last_rowids={"flows": 10, "altflows": 1},
        alerts_since=WINDOW_START - WINDOW_SECONDS,
        alerts_until=labeling_time,
        ignored_modules=[],
    )
    assert len(labeler.waiting_windows) == wait_windows


def test_flows_stored_after_retention_emptied_a_table_are_labeled(
    tmp_path: Path,
) -> None:
    """When flow retention empties a table, sqlite gives the next flows
    rowids from 1 again, and the labeler still labels them."""
    labeler = start_labeler(tmp_path, wait_windows=0)
    sqlite = connect_to_real_database(labeler, tmp_path)
    for uid in ("C1", "C2", "C3"):
        store_conn_flow(sqlite, uid, "")
    labeler.close_window()
    sqlite.execute("DELETE FROM flows")

    store_conn_flow(sqlite, "C4", "")
    labeler.close_window()

    labels = sqlite.execute("SELECT uid FROM alert_labels").fetchall()
    assert labels == [("C4",)]


@pytest.mark.parametrize(
    "seconds_since_start, closes_the_window",
    [(WINDOW_SECONDS - 10, False), (WINDOW_SECONDS, True)],
)
def test_main_closes_the_window_only_when_it_ends(
    tmp_path: Path, seconds_since_start: float, closes_the_window: bool
) -> None:
    labeler = start_labeler(tmp_path)
    with patch(TIME, return_value=WINDOW_START + seconds_since_start), patch.object(
        labeler, "close_window"
    ) as close_window:
        labeler.main()

    assert close_window.called is closes_the_window
    assert labeler.termination_event.wait.called is not closes_the_window


def test_windows_keep_their_boundaries_when_slips_falls_behind(
    tmp_path: Path,
) -> None:
    """After a long stall every missed window is closed in turn, and the
    windows still end every window_seconds from the first one."""
    labeler = start_labeler(tmp_path, wait_windows=0)
    labeler.db.get_last_flow_rowids.return_value = {"flows": 0, "altflows": 0}

    with patch(TIME, return_value=WINDOW_START + 3.5 * WINDOW_SECONDS):
        for _ in range(4):
            labeler.main()

    announced = [
        json.loads(call.args[1])["window_end"]
        for call in labeler.db.publish.call_args_list
    ]
    assert announced == [WINDOW_START + n * WINDOW_SECONDS for n in (1, 2, 3)]
    assert labeler.window_start == WINDOW_START + 3 * WINDOW_SECONDS
