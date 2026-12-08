"""http header evidence is only set for headers zeek really saw."""

from dataclasses import asdict

import pytest

from slips_files.common.flow_classifier import FlowClassifier
from slips_files.core.flows.zeek import HTTP
from slips_files.core.input_profilers.zeek import ZeekJSON, ZeekTabs
from slips_files.core.structures.evidence import (
    EvidenceType,
    Direction,
    ThreatLevel,
)
from tests.module_factory import ModuleFactory


def http_flow(**changes: object) -> HTTP:
    """builds a zeek http flow.

    :param changes: fields to replace in the default flow.
    :return: the http flow.
    """
    flow_fields = dict(
        starttime=1635765895.037696,
        uid="Cheader1",
        saddr="10.0.2.102",
        daddr="195.219.57.34",
        sport=49167,
        dport=8080,
        trans_depth=1,
        method="POST",
        host="example.test",
        uri="/upload",
        version="1.1",
        user_agent="test",
        request_body_len=197,
        response_body_len=7434,
        status_code="200",
        status_msg="OK",
        resp_mime_types="",
        resp_fuids="",
    )
    flow_fields.update(changes)
    return HTTP(**flow_fields)


@pytest.mark.parametrize(
    "host,expected",
    [
        ("195.219.57.34:8080", True),
        ("195.219.57.34", True),
        ("[2001:db8::1]:8080", True),
        ("[2001:db8::1]", True),
        ("example.test:8080", False),
        ("195.219.57.34.example.test", False),
        ("", False),
        ("example.test@195.219.57.34", False),
        ("195.219.57.34/path", False),
        ("195.219.57.34:bad", False),
        ("195.219.57.34:99999", False),
        ("999.219.57.34", False),
    ],
)
def test_literal_ip_host(host: str, expected: bool) -> None:
    """only a Host header that is an IP address (with or without a port) is
    reported.

    :param host: Host header to check.
    :param expected: whether informational evidence should be set.
    """
    http_analyzer = ModuleFactory().create_http_analyzer_obj()
    http_analyzer.check_http_header_anomalies(
        "timewindow1", http_flow(host=host)
    )
    assert http_analyzer.db.set_evidence.call_count == int(expected)
    if expected:
        evidence = http_analyzer.db.set_evidence.call_args.args[0]
        assert evidence.evidence_type == EvidenceType.HTTP_IP_HOST
        assert evidence.threat_level == ThreatLevel.INFO
        assert evidence.profile.ip == "10.0.2.102"
        assert host in evidence.description


@pytest.mark.parametrize(
    "changes,expected",
    [
        ({}, True),
        ({"request_headers_complete": "T"}, True),
        ({"orig_mime_types": "application/x-dosexec,image/png"}, True),
        ({"request_headers_complete": False}, False),
        ({"request_headers_complete": "F"}, False),
        ({"request_headers_complete": ""}, False),
        ({"orig_mime_types": ""}, False),
        ({"orig_mime_types": ["text/plain"]}, False),
        ({"orig_mime_types": ["image/svg+xml"]}, False),
        ({"request_content_type": "application/octet-stream"}, False),
        ({"request_content_encoding": "gzip"}, False),
        ({"request_body_len": 0}, False),
        ({"method": "GET"}, False),
    ],
)
def test_binary_post_needs_all_conditions(
    changes: dict, expected: bool
) -> None:
    """a POST is only reported when zeek saw all the headers, found no
    Content-Type or encoding, and the body is a binary file.

    :param changes: fields changed in a request that would be reported.
    :param expected: whether evidence should be set.
    """
    http_analyzer = ModuleFactory().create_http_analyzer_obj()
    flow_fields = dict(
        request_headers_complete=True,
        orig_mime_types=["application/x-dosexec"],
    )
    flow_fields.update(changes)
    http_analyzer.check_http_header_anomalies(
        "timewindow1", http_flow(**flow_fields)
    )
    assert http_analyzer.db.set_evidence.call_count == int(expected)
    if expected:
        evidence = http_analyzer.db.set_evidence.call_args.args[0]
        assert (
            evidence.evidence_type
            == EvidenceType.HTTP_BINARY_POST_WITHOUT_CONTENT_TYPE
        )
        assert evidence.profile.ip == "10.0.2.102"
        assert evidence.attacker.direction == Direction.SRC
        assert evidence.victim.value == "195.219.57.34"
        assert evidence.src_port == 49167 and evidence.dst_port == 8080


@pytest.mark.parametrize(
    "changes,expected",
    [
        ({}, True),
        ({"response_content_type": "Text/HTML; charset=utf-8"}, True),
        ({"response_headers_complete": "T"}, True),
        ({"response_headers_complete": "F"}, False),
        ({"response_headers_complete": False}, False),
        ({"response_content_type": "image/png"}, False),
        ({"response_content_type": ""}, False),
        ({"resp_mime_types": []}, False),
        ({"resp_mime_types": ["text/html"]}, False),
        ({"response_content_encoding": "br"}, False),
        ({"response_content_encoding": "gzip"}, False),
        ({"response_body_len": 0}, False),
    ],
)
def test_binary_html_response_scores_server(
    changes: dict, expected: bool
) -> None:
    """a binary body sent as html is blamed on the server, not the client.

    :param changes: fields changed in a response that would be reported.
    :param expected: whether evidence should be set.
    """
    http_analyzer = ModuleFactory().create_http_analyzer_obj()
    flow_fields = dict(
        response_headers_complete=True,
        response_content_type="text/html",
        resp_mime_types=["image/png"],
    )
    flow_fields.update(changes)
    http_analyzer.check_http_header_anomalies(
        "timewindow1", http_flow(**flow_fields)
    )
    assert http_analyzer.db.set_evidence.call_count == int(expected)
    if expected:
        evidence = http_analyzer.db.set_evidence.call_args.args[0]
        assert (
            evidence.evidence_type == EvidenceType.HTTP_BINARY_RESPONSE_AS_HTML
        )
        assert evidence.profile.ip == "195.219.57.34"
        assert evidence.attacker.direction == Direction.DST
        assert evidence.victim.direction == Direction.SRC
        assert evidence.victim.value == "10.0.2.102"
        assert evidence.threat_level == ThreatLevel.MEDIUM


def test_checks_are_independent_and_keep_transaction_identity() -> None:
    """one request can get all three evidence, each with its uid, ports and
    request number."""
    http_analyzer = ModuleFactory().create_http_analyzer_obj()
    flow = http_flow(
        host="195.219.57.34:8080",
        orig_mime_types=["image/png"],
        resp_mime_types=["image/png"],
        request_headers_complete=True,
        response_headers_complete=True,
        response_content_type="text/html",
        trans_depth=3,
    )
    http_analyzer.check_http_header_anomalies("timewindow1", flow)
    all_evidence = [
        call.args[0] for call in http_analyzer.db.set_evidence.call_args_list
    ]
    assert {evidence.evidence_type for evidence in all_evidence} == {
        EvidenceType.HTTP_IP_HOST,
        EvidenceType.HTTP_BINARY_POST_WITHOUT_CONTENT_TYPE,
        EvidenceType.HTTP_BINARY_RESPONSE_AS_HTML,
    }
    assert all(
        evidence.detection_details["http_transaction"] == 3
        for evidence in all_evidence
    )
    assert all(evidence.uid == [flow.uid] for evidence in all_evidence)
    assert all(
        evidence.src_port == 49167 and evidence.dst_port == 8080
        for evidence in all_evidence
    )


@pytest.mark.parametrize("has_header_fields", [False, True])
def test_zeek_parser_and_flow_roundtrip(has_header_fields: bool) -> None:
    """the header fields survive parsing. logs without them are never
    treated as if the headers were missing.

    :param has_header_fields: whether our zeek script logged the headers.
    """
    http_analyzer = ModuleFactory().create_http_analyzer_obj()
    parser = ZeekJSON(http_analyzer.db)
    http_log_line = {
        "ts": 1635765895.037696,
        "uid": "Cheader1",
        "id.orig_h": "10.0.2.102",
        "id.orig_p": 49167,
        "id.resp_h": "195.219.57.34",
        "id.resp_p": 8080,
        "method": "POST",
        "host": "example.test",
        "uri": "/upload",
        "request_body_len": 197,
        "response_body_len": 7434,
        "trans_depth": 2,
        "orig_mime_types": ["image/png"],
        "resp_mime_types": ["image/png"],
    }
    if has_header_fields:
        http_log_line.update(
            slips_request_headers_complete=True,
            slips_request_content_type="",
            slips_response_headers_complete=True,
            slips_response_content_type="text/html",
        )
    flow, error = parser.process_line(
        {"type": "http.log", "interface": "test", "data": http_log_line}
    )
    assert not error
    restored_flow = FlowClassifier().convert_to_flow_obj(asdict(flow))
    assert restored_flow.trans_depth == 2
    assert restored_flow.orig_mime_types == ["image/png"]
    assert restored_flow.sport == 49167 and restored_flow.dport == 8080
    http_analyzer.check_http_header_anomalies("timewindow1", restored_flow)
    assert http_analyzer.db.set_evidence.call_count == (
        2 if has_header_fields else 0
    )


def test_tsv_empty_header_is_not_a_content_type() -> None:
    """in tab separated logs, "(empty)" means an empty header and "T" means
    true."""
    http_analyzer = ModuleFactory().create_http_analyzer_obj()
    parser = ZeekTabs(http_analyzer.db)
    http_log_line = {
        "ts": "1635765895.037696",
        "uid": "Cheader1",
        "id.orig_h": "10.0.2.102",
        "id.orig_p": "49167",
        "id.resp_h": "195.219.57.34",
        "id.resp_p": "8080",
        "method": "POST",
        "host": "example.test",
        "uri": "/upload",
        "request_body_len": "197",
        "response_body_len": "7434",
        "trans_depth": "2",
        "orig_mime_types": "image/png",
        "resp_mime_types": "image/png",
        "slips_request_headers_complete": "T",
        "slips_request_content_type": "(empty)",
        "slips_request_content_encoding": "(empty)",
        "slips_response_headers_complete": "T",
        "slips_response_content_type": "text/html",
        "slips_response_content_encoding": "(empty)",
    }
    header_line_message = {
        "type": "http.log",
        "interface": "test",
        "data": "#fields\t" + "\t".join(http_log_line),
    }
    parser.process_line(header_line_message)
    # the db is mocked, so give it the column positions the parser stored
    http_analyzer.db.get_lines_processors.return_value = (
        parser.line_processor_cache
    )
    flow, error = parser.process_line(
        {
            "type": "http.log",
            "interface": "test",
            "data": "\t".join(http_log_line.values()),
        }
    )
    assert not error
    assert flow.request_content_type == ""
    http_analyzer.check_http_header_anomalies("timewindow1", flow)
    assert http_analyzer.db.set_evidence.call_count == 2
