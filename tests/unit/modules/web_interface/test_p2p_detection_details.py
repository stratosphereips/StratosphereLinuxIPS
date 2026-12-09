"""Tests of how the web interface shows the evidence that P2P peers report."""

import time
from pathlib import Path
from unittest.mock import Mock, patch

from modules.p2p_trust.trust.detector_info_builder import (
    build_detector_info,
)
from modules.web_interface.server import RunDataReader
from slips_files.core.database.sqlite_db.database import SQLiteDB
from tests.module_factory import ModuleFactory


def build_reported_detection() -> dict:
    """
    Returns the detector info that a peer sends with its report: what the
    UNKNOWN_PORT evidence of that peer was about.
    """
    return build_detector_info(
        {
            "id": "original-evidence",
            "evidence_type": "UNKNOWN_PORT",
            "source_module": "conn_analyzer",
            "threat_level": "low",
            "observed_at": time.time() - 1,
            "description": "Connection to unknown TCP port 8123",
            "proto": "tcp",
            "src_port": 45000,
            "dst_port": 8123,
        },
        "test-version",
    )


def test_peer_report_is_listed_under_the_evidence_type_that_the_peer_reported(
    tmp_path: Path,
) -> None:
    """
    A peer reports its UNKNOWN_PORT evidence about an IP. The web interface
    lists the report under the UNKNOWN_PORT type, so it is found and grouped
    with the same detections of this Slips. It is still marked as a P2P
    report of that peer, with the details that the peer sent.
    """
    go_director = ModuleFactory().create_go_director_obj()
    go_director.trustdb.get_ip_of_peer.return_value = (
        time.time(),
        "192.0.2.2",
    )
    go_director.db.get_tw_of_ts.return_value = ["timewindow1"]
    go_director.set_evidence_p2p_report(
        "192.0.2.10",
        "peer-A",
        0.6,
        0.8,
        time.time(),
        "profile_192.0.2.10",
        [build_reported_detection()],
    )
    peer_report_evidence = go_director.db.set_evidence.call_args.args[0]
    database = SQLiteDB(ModuleFactory().logger, str(tmp_path), 12345)
    database.add_evidence(peer_report_evidence)
    redis_client = Mock()
    redis_client.hgetall.return_value = {}
    redis_client.hget.return_value = None
    redis_client.get.return_value = None
    redis_client.smembers.return_value = set()
    redis_client.zrange.return_value = []
    with patch(
        "modules.web_interface.server.try_connect_with_and_without_password",
        return_value=redis_client,
    ):
        reader = RunDataReader(
            6379, str(tmp_path), str(tmp_path / "hosts.sqlite")
        )

    evidence_groups = reader.evidence(
        {
            "group": ["host_type"],
            "type": ["UNKNOWN_PORT"],
            "range": ["all"],
            "compact": ["1"],
        }
    )
    assert len(evidence_groups["items"]) == 1
    assert evidence_groups["items"][0]["evidence_type"] == "UNKNOWN_PORT"
    assert evidence_groups["items"][0]["module"] == "p2p_trust"

    evidence_of_host = reader.evidence(
        {"profile": ["192.0.2.10"], "type": ["UNKNOWN_PORT"], "range": ["all"]}
    )
    assert evidence_of_host["total"] == 1
    shown_evidence = evidence_of_host["items"][0]
    assert shown_evidence["evidence_type"] == "UNKNOWN_PORT"
    assert shown_evidence["record_type"] == "P2P_REPORT"
    assert shown_evidence["origin"] == "p2p"
    assert shown_evidence["reporting_peers"] == ["peer-A"]
    assert shown_evidence["reported_detections"][0]["dst_port"] == 8123
    database.close()
