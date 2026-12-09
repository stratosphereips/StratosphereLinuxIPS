# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
"""The web interface shows SMB and packet timing lines under their connection."""

import json
import sqlite3
from pathlib import Path

from modules.web_interface.server import RunDataReader
from slips_files.core.database.sqlite_db.database import SQLiteDB
from slips_files.core.flows.zeek import (
    PacketTiming,
    SMBFileAction,
    SMBShareMapping,
)
from tests.module_factory import ModuleFactory
from tests.unit.modules.beacon_detector.test_repeating_packet_finder import (
    summary,
)


def open_flows_db(path: Path) -> sqlite3.Connection:
    """
    Opens the flows db the same way the web interface does, with rows that
    can be read by column name.

    Parameters:
        path: path of the flows db of the test.
    """
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    return connection


def create_reader_of(database: SQLiteDB, output_dir: Path) -> RunDataReader:
    """
    Returns a web interface reader that only knows about the given flows db.

    Parameters:
        database: flows db that the test filled.
        output_dir: output dir of the test.
    """
    reader = object.__new__(RunDataReader)
    reader.sqlite_path = Path(database._flows_db)
    reader.output_dir = output_dir
    reader._columns_cache = {}
    reader._tables_cache = {}
    reader._connect_sqlite = lambda: open_flows_db(reader.sqlite_path)
    return reader


def add_connection(database: SQLiteDB, uid: str, saddr: str) -> None:
    """
    Stores the conn.log flow that the SMB or packet timing lines belong to.

    Parameters:
        database: flows db of the test.
        uid: zeek uid of the connection.
        saddr: source IP of the connection.
    """
    flow = {"uid": uid, "saddr": saddr, "daddr": "8.8.8.8", "type_": "conn"}
    database.execute(
        "INSERT INTO flows(uid,flow,profileid,twid) VALUES(?,?,?,?)",
        (uid, json.dumps(flow), f"profile_{saddr}", "timewindow1"),
    )


def test_smb_operations_are_kept_and_linked_to_their_connection(
    tmp_path: Path,
) -> None:
    """
    Each SMB operation of a connection is stored once, and the web interface
    shows all of them under that connection.
    """
    factory = ModuleFactory()
    database = SQLiteDB(factory.logger, str(tmp_path), 12345)
    connection_fields = dict(
        starttime=1700000000.0,
        uid="Csmb",
        saddr="192.168.1.120",
        daddr="8.8.8.8",
        sport=50000,
        dport=445,
    )
    share = SMBShareMapping(**connection_fields, path=r"\\server\data")
    written_file = SMBFileAction(
        **connection_fields,
        action="SMB::FILE_WRITE",
        name="document.txt",
        path=r"\\server\data",
    )
    renamed_file = SMBFileAction(
        **connection_fields,
        action="SMB::FILE_RENAME",
        name="document.enc",
        path=r"\\server\data",
    )
    # the same write is added twice, it should be stored once
    for flow in (share, written_file, renamed_file, written_file):
        database.add_altflow(flow, "profile_192.168.1.120", "timewindow1")
    stored_operations = database.conn.execute(
        "SELECT count(*) FROM altflows"
    ).fetchone()[0]
    assert stored_operations == 3

    add_connection(database, "Csmb", "192.168.1.120")
    reader = create_reader_of(database, tmp_path)

    flow_details = reader.get_flow_details("Csmb", {})
    assert flow_details["network_flow"]["uid"] == "Csmb"
    assert flow_details["protocol_flow_total"] == 3
    shown_types = {
        row["flow"]["type_"] for row in flow_details["protocol_flows"]
    }
    assert shown_types == {"smb_mapping", "smb_files"}

    for uid in (
        "Csmb",
        share.record_id,
        written_file.record_id,
        renamed_file.record_id,
    ):
        database.execute(
            "INSERT INTO evidence_flows(evidence_id,uid) VALUES(?,?)",
            ("E_smb", uid),
        )
    evidence_flows = reader.flows_for_evidence("E_smb", {})
    assert len(evidence_flows["items"]) == 1
    assert evidence_flows["items"][0]["uid"] == "Csmb"
    assert evidence_flows["network_flow_total"] == 1
    assert evidence_flows["protocol_flow_total"] == 3
    assert evidence_flows["unavailable_flow_count"] == 0
    database.close()


def test_packet_timing_lines_are_kept_and_linked_to_their_connection(
    tmp_path: Path,
) -> None:
    """
    Two packet timing lines of the same connection don't replace each other
    or the connection, and the web interface links them to it.
    """
    factory = ModuleFactory()
    database = SQLiteDB(factory.logger, str(tmp_path), 12345)
    first_line = PacketTiming(**summary(record_id=""))
    second_line = PacketTiming(
        **summary(record_id="", starttime=4600, event_count=20)
    )
    for flow in (first_line, second_line):
        database.add_altflow(flow, "profile_10.0.0.1", "timewindow1")
    add_connection(database, "Cpacket", "10.0.0.1")
    reader = create_reader_of(database, tmp_path)

    flow_details = reader.get_flow_details("Cpacket", {})
    assert flow_details["network_flow"]["uid"] == "Cpacket"
    assert flow_details["protocol_flow_total"] == 2
    shown_lines = {row["uid"] for row in flow_details["protocol_flows"]}
    assert shown_lines == {first_line.record_id, second_line.record_id}

    database.execute(
        "INSERT INTO evidence_flows(evidence_id,uid) VALUES(?,?)",
        ("Epacket", first_line.record_id),
    )
    evidence_flows = reader.flows_for_evidence("Epacket", {})
    assert len(evidence_flows["items"]) == 1
    linked_flow = evidence_flows["items"][0]
    assert linked_flow["network_flow"]["uid"] == "Cpacket"
    assert linked_flow["protocol_flows"][0]["uid"] == first_line.record_id
    database.close()
