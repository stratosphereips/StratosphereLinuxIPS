# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
"""
The flow labeler and federated_nn_detector of two Slips peers working
together. A scanner scans both peers, but only one of them alerts on it.
Each peer labels its flows from its own alerts and learns from them, and
the modules send each other their models through p2p_trust's channels.
The peer that raised no alerts then finds the scan with the merged model.

Each peer has a real flows database, flow labeler, federated NN detector
and the p2p_trust part that reads the pigeon's messages. Redis and the pigeon
are in-memory queues, and the time is a number the test moves forward.
"""

import json
from collections import defaultdict, deque
from collections.abc import Iterator
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import numpy as np
import pytest

from modules.p2p_trust.trust.trustdb import TrustDB
from modules.p2p_trust.utils.go_director import GoDirector
from modules.supported_module_names import Modules
from slips_files.common.slips_utils import utils
from slips_files.core.database.database_manager import DBManager
from slips_files.core.database.sqlite_db.database import SQLiteDB
from slips_files.core.flows.zeek import Conn
from slips_files.core.structures.alerts import Alert
from slips_files.core.structures.evidence import (
    Attacker,
    Direction,
    Evidence,
    EvidenceType,
    IoCType,
    ProfileID,
    ThreatLevel,
    TimeWindow,
)
from tests.module_factory import ModuleFactory

START = 1_700_000_000.0
WINDOWS = 8
SCANNER = "192.168.1.66"
BROWSING_FLOWS = 60
SCAN_FLOWS = 20


class Peer:
    """
    One Slips instance. What its modules publish waits in a queue until a
    module reads it, like in Redis, and what they send to the other peers
    is delivered like the pigeon delivers it.
    """

    def __init__(
        self,
        tmp_path: Path,
        name: str,
        merge_rule: str,
        clock: SimpleNamespace,
        main_pid: int,
    ) -> None:
        """
        Create the peer's databases and modules.

        Parameters:
            tmp_path: where the peer keeps its databases and logs.
            name: the peer's id in the P2P network.
            merge_rule: the module's merge_rule setting.
            clock: the test's time.
            main_pid: the pid of slips.py, which names the database lock
                files, so each peer has its own, like two Slips runs.
        """
        self.name = name
        self.clock = clock
        self.other_peers: list[Peer] = []
        self.queues: dict[str, deque] = defaultdict(deque)
        self.module_evidence: list[Evidence] = []
        output_dir = tmp_path / name
        output_dir.mkdir()
        self.sqlite = SQLiteDB(Mock(), str(output_dir), main_pid)
        self.trust_db = TrustDB(Mock(), str(output_dir / "trust.db"), main_pid)
        self.p2p_trust = GoDirector(
            logger=Mock(),
            trustdb=self.trust_db,
            db=Mock(),
            storage_name="IPsInfo",
            p2p_reports_logfile=str(output_dir / "p2p_reports.log"),
        )

        # the labeler uses the settings of config/slips.yaml
        self.labeler = ModuleFactory().create_flow_labeler_obj()
        self.labeler.quality_log_path = str(output_dir / "labels.log")
        for method_name in (
            "get_last_flow_rowids",
            "label_flows_from_alerts",
            "count_alert_labels_by_ground_truth",
        ):
            getattr(self.labeler.db, method_name).side_effect = getattr(
                self.sqlite, method_name
            )
        self.labeler.db.publish.side_effect = self.publish
        self.labeler.pre_main()

        self.module = ModuleFactory().create_federated_nn_detector_obj()
        self.module.quality_log_path = str(output_dir / "models.log")
        self.module.merge_rule = merge_rule
        self.module.db.subscribe.side_effect = lambda channel: channel
        self.module.db.get_message.side_effect = self.read_message
        self.module.db.publish.side_effect = self.publish
        self.module.db.get_alert_labeled_flows.side_effect = (
            self.sqlite.get_alert_labeled_flows
        )
        trust_reader = object.__new__(DBManager)
        trust_reader.trust_db = self.trust_db
        self.module.db.get_latest_peer_trust.side_effect = (
            trust_reader.get_latest_peer_trust
        )
        self.module.db.set_evidence.side_effect = self.set_evidence
        self.module._pre_main()

    def publish(self, channel: str, message: str) -> None:
        """Publish a message with Slips' version in it, like Redis does."""
        message = json.dumps(
            {**json.loads(message), "version": self.module.slips_version}
        )
        if channel == "p2p_pygo":
            self.send_to_other_peers(json.loads(message)["message"])
        else:
            self.queues[channel].append(
                {"type": "message", "channel": channel, "data": message}
            )

    def send_to_other_peers(self, message: str) -> None:
        """
        Put the message in the p2p_gopy channel of every other peer, where
        both p2p_trust and the module read it, like the pigeon does.
        """
        pigeon_message = json.dumps(
            {
                "message_type": "go_data",
                "message_contents": {
                    "reporter": self.name,
                    "report_time": int(self.clock.now),
                    "message": message,
                },
            }
        )
        for peer in self.other_peers:
            peer.p2p_trust.handle_gopy_data(json.loads(pigeon_message))
            peer.queues["p2p_gopy"].append(
                {
                    "type": "message",
                    "channel": "p2p_gopy",
                    "data": pigeon_message,
                }
            )

    def read_message(self, channel: str) -> dict | None:
        """Take the oldest message waiting in a channel."""
        if self.queues[channel]:
            return self.queues[channel].popleft()
        return None

    def set_evidence(self, evidence: Evidence) -> None:
        """Store the module's evidence, like DBManager.set_evidence()."""
        evidence.source_module = self.module.name
        self.sqlite.add_evidence(evidence)
        self.module_evidence.append(evidence)

    def store_flows(self, flows: list[Conn]) -> None:
        """Store the flows Slips read, and publish them to the module."""
        for flow in flows:
            profileid = f"profile_{flow.saddr}"
            self.sqlite.add_flow(flow, profileid, "timewindow1")
            message = {
                "profileid": profileid,
                "twid": "timewindow1",
                "flow": asdict(flow),
            }
            self.publish("new_flow", json.dumps(message))

    def raise_alert(self, evidence_of_alert: list[Evidence]) -> None:
        """Store an alert about the scanner made of the given evidence."""
        for evidence in evidence_of_alert:
            self.sqlite.add_evidence(evidence)
        self.sqlite.add_alert(
            Alert(
                profile=ProfileID(ip=SCANNER),
                timewindow=TimeWindow(
                    1,
                    utils.convert_ts_format(START, "iso"),
                    utils.convert_ts_format(START + 3600, "iso"),
                ),
                last_evidence=evidence_of_alert[-1],
                accumulated_threat_level=len(evidence_of_alert),
                correl_id=[evidence.id for evidence in evidence_of_alert],
            )
        )

    def run_module(self) -> None:
        """Let the module read its channels until they are empty."""
        while any(self.queues[channel] for channel in self.module.channels):
            self.module.main()

    def read_labels(self) -> dict[str, str]:
        """Read the labels the labeler stored, by flow uid."""
        cursor = self.sqlite.execute("SELECT uid, label FROM alert_labels")
        return dict(self.sqlite.fetchall(cursor))

    def close(self) -> None:
        """Close the files the peer opened."""
        self.p2p_trust.reports_logfile.close()
        self.sqlite.close()


def create_traffic(
    rng: np.random.Generator, window: int, when: float
) -> tuple[list[Conn], list[Conn]]:
    """
    Create one window of traffic: hosts browsing the web, and the scanner
    scanning the SSH port of the network.

    Returns:
        The browsing flows and the scan flows.
    """
    browsing = [
        Conn(
            starttime=str(when),
            uid=f"Cweb{window}_{number}",
            saddr=f"192.168.1.{rng.integers(10, 40)}",
            daddr=f"93.184.216.{rng.integers(1, 250)}",
            dur=float(rng.uniform(1, 60)),
            proto="tcp",
            appproto="ssl",
            sport=str(rng.integers(32768, 60999)),
            dport="443",
            spkts=int(rng.integers(10, 80)),
            dpkts=int(rng.integers(10, 90)),
            sbytes=int(rng.integers(1000, 5000)),
            dbytes=int(rng.integers(10000, 200000)),
            state="SF",
            history="ShADadFf",
            ground_truth_label="Benign",
        )
        for number in range(BROWSING_FLOWS)
    ]
    scan = [
        Conn(
            starttime=str(when),
            uid=f"Cscan{window}_{number}",
            saddr=SCANNER,
            daddr=f"192.168.1.{100 + number}",
            dur=0.0,
            proto="tcp",
            appproto="",
            sport=str(rng.integers(32768, 60999)),
            dport="22",
            spkts=1,
            dpkts=1,
            sbytes=0,
            dbytes=0,
            state="REJ",
            history="Sr",
            ground_truth_label="Malicious",
        )
        for number in range(SCAN_FLOWS)
    ]
    return browsing, scan


def create_port_scan_evidence(scan: list[Conn], when: float) -> Evidence:
    """Create the evidence Slips' port scan detection sets for the scan."""
    return Evidence(
        evidence_type=EvidenceType.HORIZONTAL_PORT_SCAN,
        description=f"Horizontal port scan to port 22/TCP by {SCANNER}",
        attacker=Attacker(
            direction=Direction.SRC, ioc_type=IoCType.IP, value=SCANNER
        ),
        threat_level=ThreatLevel.HIGH,
        profile=ProfileID(ip=SCANNER),
        timewindow=TimeWindow(1),
        uid=[flow.uid for flow in scan],
        timestamp=str(when),
        source_module=Modules.NETWORK_DISCOVERY.value,
    )


@pytest.fixture
def clock() -> Iterator[SimpleNamespace]:
    """Make the labeler and the stored alerts use the test's time."""
    clock = SimpleNamespace(now=START)
    with (
        patch(
            "modules.flow_labeler.flow_labeler.time",
            Mock(time=lambda: clock.now),
        ),
        patch(
            "slips_files.core.database.sqlite_db.database.datetime",
            Mock(now=lambda: datetime.fromtimestamp(clock.now)),
        ),
        patch.object(utils, "drop_root_privs_permanently"),
    ):
        yield clock


# the peer without alerts never trains, so every merge rule gives it the
# alerting peer's model; trust_weighted also needs the peer's trust from
# p2p_trust. The unit tests cover the merge rules themselves
@pytest.mark.parametrize("merge_rule", ["average", "trust_weighted"])
def test_a_peer_that_raises_no_alerts_finds_the_scan_with_the_merged_model(
    tmp_path: Path, clock: SimpleNamespace, merge_rule: str
) -> None:
    """Only one peer alerts on a scan, yet the other peer finds the scan
    with the merged model."""
    alerting = Peer(tmp_path, "alerting-peer", merge_rule, clock, 1)
    silent = Peer(tmp_path, "silent-peer", merge_rule, clock, 2)
    alerting.other_peers = [silent]
    silent.other_peers = [alerting]
    alerting.trust_db.store_peer_trust_samples(
        [("silent-peer", "192.168.1.3", "network", 0.85, 1.0)], START
    )
    silent.trust_db.store_peer_trust_samples(
        [("alerting-peer", "192.168.1.2", "network", 0.85, 1.0)], START
    )
    window_seconds = alerting.labeler.window_seconds
    rng = np.random.default_rng(1)
    scans = {}
    windows_with_a_merged_model = []
    for window in range(WINDOWS):
        window_start = START + window * window_seconds
        clock.now = window_start + window_seconds / 3
        if silent.module.merged_model is not None:
            windows_with_a_merged_model.append(window)
        evidence_before = len(silent.module_evidence)
        for peer in (alerting, silent):
            browsing, scans[peer.name, window] = create_traffic(
                rng, window, clock.now
            )
            peer.store_flows(browsing + scans[peer.name, window])
            peer.run_module()
        clock.now = window_start + 2 * window_seconds / 3
        alerting.raise_alert(
            [
                create_port_scan_evidence(
                    scans["alerting-peer", window], clock.now
                )
            ]
        )
        # Slips alerts on the module's evidence too
        if new_evidence := silent.module_evidence[evidence_before:]:
            silent.raise_alert(new_evidence)
        clock.now = window_start + window_seconds
        for peer in (alerting, silent):
            peer.labeler.main()
        for peer in (alerting, silent):
            peer.run_module()

    # the alerting peer's labels match the ground truth
    labeled_windows = range(WINDOWS - alerting.labeler.wait_windows)
    labels = alerting.read_labels()
    assert len(labels) == (BROWSING_FLOWS + SCAN_FLOWS) * len(labeled_windows)
    assert {uid for uid, label in labels.items() if label == "malicious"} == {
        flow.uid
        for window in labeled_windows
        for flow in scans["alerting-peer", window]
    }
    # the module's own evidence never labels a flow
    assert set(silent.read_labels().values()) == {"benign"}

    # the alerting peer trains on every window and the silent one never
    # does, so only the silent peer has a model that trained to merge
    alerting_log = Path(alerting.module.quality_log_path).read_text()
    silent_log = Path(silent.module.quality_log_path).read_text()
    assert len(alerting_log.splitlines()) == len(labeled_windows)
    assert len(silent_log.splitlines()) == len(labeled_windows)
    for line in alerting_log.splitlines():
        assert "| trained on 40 flows | merged with 0 peers |" in line
    # the silent peer learns the first window before the model arrives
    for line in silent_log.splitlines()[1:]:
        assert "| not trained, one label | merged with 1 peers |" in line
        # a model that never trained isn't scored
        assert "| local none |" in line
    assert silent.module.read_peer_trusts() == {"alerting-peer": 0.85}

    # p2p_trust reads the models too, and leaves them alone
    for peer in (alerting, silent):
        received_message_types = {
            call.args[1]["message_type"]
            for call in peer.p2p_trust.db.record_p2p_message.call_args_list
        }
        assert received_message_types == {"federated_nn_model"}
        assert peer.trust_db.get_count("reports") == 0
        peer.p2p_trust.db.set_evidence.assert_not_called()

    # once merged, the silent peer finds the scan, and only the scan. It
    # first merges when it learns window 1, at the end of window 2.
    assert len(windows_with_a_merged_model) >= WINDOWS - 3
    flagged_uids = {
        uid for evidence in silent.module_evidence for uid in evidence.uid
    }
    for window in windows_with_a_merged_model:
        scan_uids = {flow.uid for flow in scans["silent-peer", window]}
        assert len(flagged_uids & scan_uids) >= 0.9 * len(scan_uids)
    for evidence in silent.module_evidence:
        assert evidence.attacker.value == SCANNER

    alerting.close()
    silent.close()
