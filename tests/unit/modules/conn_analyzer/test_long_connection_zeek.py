"""tests long connections using real zeek logs of icmp and udp."""

import json
import shutil
import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest

from slips_files.core.input_profilers.zeek import ZeekJSON
from tests.module_factory import ModuleFactory


def test_zeek_icmp_aggregation_does_not_trigger_long_connection(
    tmp_path: Path,
) -> None:
    """
    zeek groups icmp pings and neighbour discovery into long flows, only the
    long udp flow should be reported.

    Parameters:
        tmp_path: where the pcap and the zeek logs are written.
    """
    factory = ModuleFactory()
    conn = factory.create_conn_analyzer_obj()
    zeek = shutil.which("zeek") or shutil.which("bro")
    if not zeek:
        pytest.skip("Zeek is required")
    scapy = pytest.importorskip("scapy.all")
    source, destination = (
        "fe80::cb3:f31f:f5d6:209a",
        "fe80::44f:cfe7:e270:b19d",
    )
    outgoing = scapy.Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    incoming = scapy.Ether(src=outgoing.dst, dst=outgoing.src)
    packets = []
    for sequence, seconds_after_start in enumerate(
        [index * 30 for index in range(63)] + [1865.942]
    ):
        exchanges = [
            (
                outgoing
                / scapy.IP(src="192.0.2.1", dst="192.0.2.2")
                / scapy.ICMP(type=8, id=42, seq=sequence),
                incoming
                / scapy.IP(src="192.0.2.2", dst="192.0.2.1")
                / scapy.ICMP(type=0, id=42, seq=sequence),
            ),
            (
                outgoing
                / scapy.IPv6(src=source, dst=destination, hlim=255)
                / scapy.ICMPv6ND_NS(tgt=destination),
                incoming
                / scapy.IPv6(src=destination, dst=source, hlim=255)
                / scapy.ICMPv6ND_NA(tgt=destination),
            ),
            (
                outgoing
                / scapy.IP(src="192.0.2.1", dst="192.0.2.2")
                / scapy.UDP(sport=45000, dport=45001)
                / scapy.Raw(b"timing"),
                incoming
                / scapy.IP(src="192.0.2.2", dst="192.0.2.1")
                / scapy.UDP(sport=45001, dport=45000)
                / scapy.Raw(b"reply"),
            ),
        ]
        for request, response in exchanges:
            request.time = 1700000000 + seconds_after_start
            response.time = request.time + 0.001
            packets.extend((request, response))
    capture = tmp_path / "icmp-duration.pcap"
    scapy.wrpcap(str(capture), packets)
    result = subprocess.run(
        [
            zeek,
            "-C",
            "-r",
            str(capture),
            "LogAscii::use_json=T",
            "-e",
            f"redef Log::default_logdir={json.dumps(str(tmp_path))};",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    zeek_records = [
        json.loads(line)
        for line in (tmp_path / "conn.log").read_text().splitlines()
    ]
    assert len(zeek_records) == 3, zeek_records
    conn.long_connection_threshold = 1500
    conn.set_evidence.long_connection = Mock()
    conn.db.get_network_state.return_value = None
    conn.db.get_local_network.return_value = "192.0.2.0/24"
    udp_uid = ""
    for zeek_record in zeek_records:
        assert zeek_record["duration"] > 1865
        flow, error = ZeekJSON(factory.logger).process_line(
            {
                "type": "conn.log",
                "interface": "en0",
                "data": zeek_record,
            }
        )
        assert not error
        detected = conn.check_long_connection("timewindow1", flow)
        assert detected is (True if zeek_record["proto"] == "udp" else None)
        if zeek_record["proto"] == "udp":
            udp_uid = flow.uid
    conn.set_evidence.long_connection.assert_called_once()
    assert conn.set_evidence.long_connection.call_args.args[1].uid == udp_uid
