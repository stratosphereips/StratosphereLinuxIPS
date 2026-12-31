# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
"""Unit test for modules/http_analyzer/http_analyzer.py"""

import json
from dataclasses import asdict
from types import SimpleNamespace
from typing import Any
import pytest
from unittest.mock import (
    patch,
    MagicMock,
    Mock,
)
import requests

from slips_files.core.flows.zeek import (
    HTTP,
    Weird,
    Conn,
)
from tests.unit.common_test_utils import get_mock_coro
from tests.module_factory import ModuleFactory
from modules.http_analyzer.http_analyzer import utils
from slips_files.core.structures.evidence import EvidenceType, ThreatLevel

# dummy params used for testing
profileid = "profile_192.168.1.1"
twid = "timewindow1"
uid = "CAeDWs37BipkfP21u8"
timestamp = 1635765895.037696
SAFARI_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 12_3_1) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) "
    "Version/15.3 Safari/605.1.15"
)


def test_check_suspicious_user_agents():
    http_analyzer = ModuleFactory().create_http_analyzer_obj()
    flow = HTTP(
        starttime="1726593782.8840969",
        uid=uid,
        saddr="192.168.1.5",
        daddr="147.32.80.7",
        method="",
        host="147.32.80.7",
        uri="/wpad.dat",
        version=0,
        user_agent="CHM_MSDN",
        request_body_len=10,
        response_body_len=10,
        status_code="",
        status_msg="",
        resp_mime_types="",
        resp_fuids="",
    )
    # create a flow with suspicious user agent
    assert (
        http_analyzer.check_suspicious_user_agents(profileid, twid, flow)
        is True
    )


def test_check_multiple_google_connections():
    http_analyzer = ModuleFactory().create_http_analyzer_obj()
    # {"ts":1635765765.435485,"uid":"C7mv0u4M1zqJBHydgj",
    # "id.orig_h":"192.168.1.28","id.orig_p":52102,"id.resp_h":"216.58.198.78",
    # "id.resp_p":80,"trans_depth":1,"method":"GET","host":"google.com","uri":"/",
    # "version":"1.1","user_agent":"Wget/1.20.3 (linux-gnu)",
    # "request_body_len":0,"response_body_len":219,
    # "status_code":301,"status_msg":"Moved Permanently","tags":[],
    # "resp_fuids":["FGhwTU1OdvlfLrzBKc"],
    # "resp_mime_types":["text/html"]}
    for _ in range(4):
        flow = HTTP(
            starttime="1726593782.8840969",
            uid=uid,
            saddr="192.168.1.5",
            daddr="147.32.80.7",
            method="",
            host="google.com",
            uri="/",
            version=0,
            user_agent="CHM_MSDN",
            request_body_len=0,
            response_body_len=10,
            status_code="",
            status_msg="",
            resp_mime_types="",
            resp_fuids="",
        )
        found_detection = http_analyzer.check_multiple_empty_connections(
            "timewindow1", flow
        )
    assert found_detection is True


def test_get_user_agent_info(mocker):
    http_analyzer = ModuleFactory().create_http_analyzer_obj()
    # mock the function that gets info about the
    # given ua from an online db: get_ua_info_online()
    mock_requests = mocker.patch("requests.get")
    mock_requests.return_value.status_code = 200
    mock_requests.return_value.text = """{
        "agent_name":"Safari",
        "os_type":"Macintosh",
        "os_name":"OS X"
    }"""

    http_analyzer.db.add_all_user_agent_to_profile.return_value = True
    http_analyzer.db.get_user_agent_from_profile.return_value = None

    expected_ret_value = {
        "browser": "Safari",
        "os_name": "OS X",
        "os_type": "Macintosh",
        "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 12_3_1) AppleWebKit/605.1.15 (KHTML, like Gecko) "
        "Version/15.3 Safari/605.1.15",
    }
    assert (
        http_analyzer.get_user_agent_info(SAFARI_UA, profileid)
        == expected_ret_value
    )


@pytest.mark.parametrize(
    "mac_vendor, user_agent, expected_result",
    [
        # User agent is compatible with MAC vendor
        ("Intel Corp", {"browser": "firefox"}, None),
        (
            "Apple, Inc.",
            {"browser": "Chrome", "os_name": "OS X", "os_type": "Macintosh"},
            None,
        ),
        (
            "Apple, Inc.",
            {
                "browser": "HeadlessChrome",
                "os_name": "OS X",
                "os_type": "Macintosh",
            },
            None,
        ),
        (
            "Apple, Inc.",
            {"browser": "Safari", "os_name": "macOS", "os_type": "Macintosh"},
            None,
        ),
        (
            "Microsoft Corporation",
            {
                "browser": "Chrome",
                "os_name": "Windows 11",
                "os_type": "Windows NT",
            },
            None,
        ),
        (
            "Google Inc.",
            {"browser": "Chrome", "os_name": "Android", "os_type": "Linux"},
            None,
        ),
        (
            "Apple, Inc.",
            {
                "browser": "Chrome",
                "os_name": "Windows 11",
                "os_type": "Windows NT",
            },
            True,
        ),
        (
            "Apple, Inc.",
            {"browser": "Chrome", "os_name": "Android", "os_type": "Linux"},
            True,
        ),
        (
            "Microsoft Corporation",
            {"browser": "Chrome", "os_name": "OS X", "os_type": "Macintosh"},
            True,
        ),
        # Missing user agent information
        ("Apple Inc.", None, False),
        # Missing information
        (None, None, False),
    ],
)
def test_check_incompatible_user_agent(
    mac_vendor, user_agent, expected_result
):
    http_analyzer = ModuleFactory().create_http_analyzer_obj()
    # Use a different profile for this unit test
    profileid = "profile_192.168.77.254"

    http_analyzer.db.get_mac_vendor_from_profile.return_value = mac_vendor
    http_analyzer.db.get_user_agent_from_profile.return_value = user_agent
    flow = HTTP(
        starttime="1726593782.8840969",
        uid=uid,
        saddr="192.168.1.5",
        daddr="147.32.80.7",
        method="",
        host="google.com",
        uri="/",
        version=0,
        user_agent="CHM_MSDN",
        request_body_len=0,
        response_body_len=10,
        status_code="",
        status_msg="",
        resp_mime_types="",
        resp_fuids="",
    )

    result = http_analyzer.check_incompatible_user_agent(profileid, twid, flow)

    assert result is expected_result
    if expected_result:
        evidence = http_analyzer.db.set_evidence.call_args.args[0]
        assert f"OS: {user_agent['os_name']} " in evidence.description
        assert f"browser: {user_agent['browser']}." in evidence.description
    else:
        http_analyzer.db.set_evidence.assert_not_called()


def test_extract_info_from_ua():
    http_analyzer = ModuleFactory().create_http_analyzer_obj()
    # use another profile, because the default
    # one already has a ua in the db
    http_analyzer.db.get_user_agent_from_profile.return_value = None
    profileid = "profile_192.168.1.2"
    server_bag_ua = "server-bag[macOS,11.5.1,20G80,MacBookAir10,1]"
    expected_output = {
        "user_agent": "macOS,11.5.1,20G80,MacBookAir10,1",
        "os_name": "macOS",
        "os_type": "macOS11.5.1",
        "browser": "",
    }
    expected_output = json.dumps(expected_output)
    assert (
        http_analyzer.extract_info_from_ua(server_bag_ua, profileid)
        == expected_output
    )


@pytest.mark.parametrize(
    "cached_ua, new_ua, expected_result",
    [
        (
            # User agents belong to the same OS
            {"os_type": "Windows", "os_name": "Windows 10"},
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/58.0.3029.110 "
            "Safari/537.3",
            False,
        ),
        (
            # Missing cached user agent
            None,
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 12_3_1) "
            "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.3 "
            "Safari/605.1.15",
            False,
        ),
        (
            # User agents belongs to different OS
            {"os_type": "Linux", "os_name": "Ubuntu"},
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 12_3_1) "
            "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.3 "
            "Safari/605.1.15",
            True,
        ),
    ],
)
def test_check_multiple_user_agents_in_a_row(
    cached_ua, new_ua, expected_result
):
    http_analyzer = ModuleFactory().create_http_analyzer_obj()
    flow = HTTP(
        starttime="1726593782.8840969",
        uid=uid,
        saddr="192.168.1.5",
        daddr="147.32.80.7",
        method="",
        host="google.com",
        uri="/",
        version=0,
        user_agent=new_ua,
        request_body_len=0,
        response_body_len=10,
        status_code="",
        status_msg="",
        resp_mime_types="",
        resp_fuids="",
    )
    result = http_analyzer.check_multiple_user_agents_in_a_row(
        flow, twid, cached_ua
    )
    assert result is expected_result


@pytest.mark.parametrize(
    "mime_types, expected",
    [
        ([], False),  # Empty list
        (["text/html"], False),  # Non-executable MIME type
        (["application/x-msdownload"], True),  # Executable MIME type
        (["text/html", "application/x-msdownload"], True),  # Mixed MIME types
        (
            ["APPLICATION/X-MSDOWNLOAD"],
            False,
        ),  # MIME types are matched case-sensitively
    ],
)
def test_detect_executable_mime_types(mime_types, expected):
    http_analyzer = ModuleFactory().create_http_analyzer_obj()
    flow = HTTP(
        starttime="1726593782.8840969",
        uid=uid,
        saddr="192.168.1.5",
        daddr="147.32.80.7",
        method="",
        host="google.com",
        uri="/",
        version=0,
        user_agent="",
        request_body_len=0,
        response_body_len=10,
        status_code="",
        status_msg="",
        resp_mime_types=mime_types,
        resp_fuids="",
    )
    assert http_analyzer.detect_executable_mime_types(twid, flow) is expected


@pytest.mark.parametrize(
    "host, expected_suffix",
    [
        ("google.com", " HTTP host: google.com."),
        ("example.org:8080", " HTTP host: example.org:8080."),
        ("", ""),
        (None, ""),
        ("-", ""),
        ("(empty)", ""),
        ("bücher.example", " HTTP host: bücher.example."),
        (
            "example.com\x1b[2J",
            r" HTTP host: example.com\x1b[2J.",
        ),
        (
            "example.com\r\n\tfake\x00\x7f\x9b",
            r" HTTP host: example.com\r\n\tfake\x00\x7f\x9b.",
        ),
        (
            "example.com\u2028\u202e",
            r" HTTP host: example.com\u2028\u202e.",
        ),
    ],
)
def test_set_evidence_http_traffic(mocker, host, expected_suffix):
    http_analyzer = ModuleFactory().create_http_analyzer_obj()
    mocker.spy(http_analyzer.db, "set_evidence")
    flow = HTTP(
        starttime="1726593782.8840969",
        uid=uid,
        saddr="192.168.1.5",
        daddr="147.32.80.7",
        method="",
        host=host,
        uri="/",
        version=0,
        user_agent="",
        request_body_len=0,
        response_body_len=10,
        status_code="",
        status_msg="",
        resp_mime_types="",
        resp_fuids="",
    )
    http_analyzer.set_evidence.http_traffic(twid, flow)

    http_analyzer.db.set_evidence.assert_called_once()
    evidence = http_analyzer.db.set_evidence.call_args.args[0]
    assert evidence.victim.queries == ([host] if host else [])
    assert evidence.description == (
        "Unencrypted HTTP traffic from 192.168.1.5 to 147.32.80.7."
        + expected_suffix
    )


def test_set_evidence_weird_http_method(mocker):
    http_analyzer = ModuleFactory().create_http_analyzer_obj()
    http_analyzer.db.get_ip_identification.return_value = (
        "Some IP identification"
    )
    mocker.spy(http_analyzer.db, "set_evidence")
    weird_flow = Weird(
        starttime="1726593782.8840969",
        uid="123",
        saddr="192.168.1.5",
        daddr="1.1.1.1",
        name="",
        addl="weird_method_here",
    )
    conn_flow = Conn(
        starttime="1726249372.312124",
        uid="123",
        saddr="192.168.1.1",
        daddr="1.1.1.1",
        dur=1,
        proto="tcp",
        appproto="",
        sport="0",
        dport="12345",
        spkts=0,
        dpkts=0,
        sbytes=0,
        dbytes=0,
        smac="",
        dmac="",
        state="Established",
        history="",
    )
    http_analyzer.set_evidence.weird_http_method(
        twid, weird_flow, asdict(conn_flow)
    )
    http_analyzer.db.set_evidence.assert_called_once()


@pytest.mark.parametrize(
    "mime_type", ["application/x-msdownload", "application/x-dosexec"]
)
def test_set_evidence_executable_mime_type(
    mocker: Any, mime_type: str
) -> None:
    """an executable download sets linked evidence for both hosts.

    Parameters:
        mocker: used to mock storing the evidence.
        mime_type: executable file type zeek identified.
    """
    http_analyzer = ModuleFactory().create_http_analyzer_obj()
    flow = HTTP(
        starttime="1726593782.8840969",
        uid=uid,
        saddr="192.168.1.5",
        daddr="147.32.80.7",
        method="WEIRD_METHOD",
        host="google.com",
        uri="/",
        version=0,
        user_agent="",
        request_body_len=0,
        response_body_len=10,
        status_code="",
        status_msg="",
        resp_mime_types=[mime_type],
        resp_fuids="",
    )
    mocker.patch.object(http_analyzer.db, "set_evidence")
    http_analyzer.set_evidence.executable_mime_type(twid, flow)

    assert http_analyzer.db.set_evidence.call_count == 2
    source_evidence, destination_evidence = [
        call.args[0] for call in http_analyzer.db.set_evidence.call_args_list
    ]
    for evidence, host in [
        (source_evidence, flow.saddr),
        (destination_evidence, flow.daddr),
    ]:
        assert evidence.evidence_type == EvidenceType.EXECUTABLE_MIME_TYPE
        assert evidence.threat_level == ThreatLevel.MEDIUM
        assert evidence.confidence == 1
        assert evidence.attacker.value == host
        assert evidence.uid == [flow.uid]
    assert source_evidence.rel_id == [destination_evidence.id]
    assert destination_evidence.rel_id == [source_evidence.id]


@pytest.mark.parametrize(
    "flow_name, evidence_expected",
    [
        # Flow name contains "unknown_HTTP_method"
        (
            "unknown_HTTP_method",
            True,
        ),
        # Flow name does not contain "unknown_HTTP_method"
        (
            "some_other_event",
            False,
        ),
    ],
)
async def test_check_weird_http_method(mocker, flow_name, evidence_expected):
    http_analyzer = ModuleFactory().create_http_analyzer_obj()
    http_analyzer.set_evidence.weird_http_method = Mock()
    mocker.spy(http_analyzer.set_evidence, "weird_http_method")

    msg = {
        "flow": asdict(
            Weird(
                starttime="1726593782.8840969",
                uid="123",
                saddr="192.168.1.5",
                daddr="1.1.1.1",
                name=flow_name,
                addl=flow_name,
            )
        ),
        "twid": twid,
    }

    with patch(
        "slips_files.common.slips_utils.utils.get_original_conn_flow"
    ) as mock_get_original_conn_flow:
        mock_get_original_conn_flow.side_effect = [None, {"flow": {}}]
        await http_analyzer.check_weird_http_method(msg)

    if evidence_expected:
        http_analyzer.set_evidence.weird_http_method.assert_called_once()
    else:
        http_analyzer.set_evidence.weird_http_method.assert_not_called()


def test_pre_main(mocker):
    http_analyzer = ModuleFactory().create_http_analyzer_obj()
    mocker.patch(
        "slips_files.common.slips_utils.Utils.drop_root_privs_permanently"
    )
    http_analyzer.pre_main()
    utils.drop_root_privs_permanently.assert_called_once()


@pytest.mark.parametrize(
    "uri, request_body_len, expected_result",
    [
        ("/path/to/file", 0, False),  # Non-empty URI
        ("/", 100, False),  # Non-zero request body length
        ("/", "invalid_length", False),  # Invalid request body length
    ],
)
def test_check_multiple_empty_connections(
    uri, request_body_len, expected_result
):
    http_analyzer = ModuleFactory().create_http_analyzer_obj()
    flow = HTTP(
        starttime="1726593782.8840969",
        uid=str("uid_55"),
        saddr="192.168.1.5",
        daddr="147.32.80.7",
        method="WEIRD_METHOD",
        host="google.com",
        uri=uri,
        version=0,
        user_agent="",
        request_body_len=request_body_len,
        response_body_len=10,
        status_code="",
        status_msg="",
        resp_mime_types="",
        resp_fuids="",
    )
    result = http_analyzer.check_multiple_empty_connections(twid, flow)
    assert result is expected_result


@pytest.mark.parametrize(
    "host, response_body_len, method, expected_result",
    [
        ("pastebin.com", "invalid_length", "GET", False),
        ("8.8.8.8", "1024", "GET", False),
        ("pastebin.com", "512", "GET", False),
        ("pastebin.com", "2048", "POST", False),
        ("pastebin.com", "2048", "GET", True),  # Large download from Pastebin
    ],
)
def test_check_pastebin_downloads(
    host, response_body_len, method, expected_result
):
    http_analyzer = ModuleFactory().create_http_analyzer_obj()
    flow = HTTP(
        starttime="1726593782.8840969",
        uid=str("uid_1"),
        saddr="192.168.1.5",
        daddr="147.32.80.7",
        method=method,
        host="google.com",
        uri=host,
        version=0,
        user_agent="",
        request_body_len=5,
        response_body_len=response_body_len,
        status_code="",
        status_msg="",
        resp_mime_types="",
        resp_fuids="",
    )
    if host != "pastebin.com":
        http_analyzer.db.get_ip_identification.return_value = {}
    else:
        http_analyzer.db.get_ip_identification.return_value = {
            "SNI": "pastebin.com"
        }
        http_analyzer.pastebin_downloads_threshold = 1024
    result = http_analyzer.check_pastebin_downloads(twid, flow)
    assert result == expected_result


@pytest.mark.parametrize(
    "mocked_get",
    [
        # Unexpected response format
        {"return_value": MagicMock(status_code=200, text="Unexpected format")},
        # Timeout
        {"side_effect": requests.exceptions.ReadTimeout},
        # Server error
        {"return_value": MagicMock(status_code=500, text="")},
    ],
)
def test_get_ua_info_online_error_cases(mocked_get):
    http_analyzer = ModuleFactory().create_http_analyzer_obj()
    with patch("requests.get", **mocked_get):
        assert http_analyzer.get_ua_info_online(SAFARI_UA) is False


####################################################


# tests for check_non_http_port_80_conns
@pytest.mark.parametrize(
    "services,expected",
    [
        ("http", True),
        ("HTTP", True),
        ("http,ssl", True),
        ("ssl, http ", True),
        ("", False),
        (None, False),
        ("ssl", False),
        ("not-http", False),
    ],
)
def test_http_service_labels(services: str | None, expected: bool) -> None:
    """http is found in a list of services, but not as part of another word.

    Parameters:
        services: zeek's service field.
        expected: whether it names http.
    """
    http_analyzer = ModuleFactory().create_http_analyzer_obj()
    assert (
        http_analyzer.is_http_proto_recognized_by_zeek(
            SimpleNamespace(appproto=services)
        )
        is expected
    )


@pytest.mark.parametrize(
    "uid,stored_altflow,expected",
    [
        ("same", {"uid": "same", "type_": "http", "method": "Get"}, True),
        ("same", {"uid": "different", "type_": "http"}, False),
        ("same", {"uid": "same", "type_": "dns"}, False),
        ("same", False, False),
        ("same", None, False),
        ("", {"uid": "", "type_": "http"}, False),
        (None, {"type_": "http"}, False),
    ],
)
def test_connection_has_http_record(
    uid: str | None, stored_altflow: Any, expected: bool
) -> None:
    """only an http flow with the same uid counts for a connection.

    Parameters:
        uid: connection uid, if it has one.
        stored_altflow: altflow the db returns for this uid.
        expected: whether the connection has an http flow.
    """
    http_analyzer = ModuleFactory().create_http_analyzer_obj()
    http_analyzer.db.get_altflow_from_uid.return_value = stored_altflow
    assert (
        http_analyzer.connection_has_http_record(SimpleNamespace(uid=uid))
        is expected
    )
    if uid:
        http_analyzer.db.get_altflow_from_uid.assert_called_once_with(uid)
    else:
        http_analyzer.db.get_altflow_from_uid.assert_not_called()


@pytest.mark.parametrize("timeout_reached", [False, True])
async def test_same_connection_http_record_prevents_non_http_evidence(
    timeout_reached: bool,
) -> None:
    """no evidence if http.log has the request, even when conn.log doesn't
    name http as the service.

    Parameters:
        timeout_reached: whether this is the first or the last check.
    """
    http_analyzer = ModuleFactory().create_http_analyzer_obj()
    http_analyzer.db.get_final_state_from_flags.return_value = "Established"
    http_analyzer.db.get_altflow_from_uid.return_value = {
        "uid": "http-with-unusual-method",
        "type_": "http",
        "method": "Get",
        "saddr": "10.0.2.102",
        "daddr": "77.55.48.40",
    }
    http_analyzer.set_evidence.non_http_port_80_conn = Mock()
    http_analyzer.wait_for_new_flows_or_timeout = get_mock_coro(None)
    flow = SimpleNamespace(
        uid="http-with-unusual-method",
        appproto="",
        saddr="10.0.2.102",
        daddr="77.55.48.40",
        sport=49209,
        dport=80,
        state="SF",
        pkts=10,
        proto="tcp",
        sbytes=222,
        dbytes=172,
        starttime=25483.064872,
    )
    assert (
        await http_analyzer.check_non_http_port_80_conns(
            twid,
            flow,
            timeout_reached=timeout_reached,
        )
        is False
    )
    http_analyzer.set_evidence.non_http_port_80_conn.assert_not_called()
    http_analyzer.wait_for_new_flows_or_timeout.assert_not_called()
    http_analyzer.db.get_altflow_from_uid.assert_called_once_with(flow.uid)


@pytest.mark.parametrize(
    "later_uid,expected", [("checked-uid", False), ("other-uid", True)]
)
async def test_non_http_final_check_rechecks_the_exact_connection(
    later_uid: str,
    expected: bool,
) -> None:
    """an http flow that arrives while waiting only clears its own connection.

    Parameters:
        later_uid: uid of the http flow found after waiting.
        expected: whether evidence should still be set.
    """
    http_analyzer = ModuleFactory().create_http_analyzer_obj()
    http_analyzer.db.get_final_state_from_flags.return_value = "Established"
    http_analyzer.db.get_altflow_from_uid.side_effect = [
        False,
        {"uid": later_uid, "type_": "http", "method": "Get"},
    ]
    http_analyzer.wait_for_new_flows_or_timeout = get_mock_coro(None)
    http_analyzer.set_evidence.non_http_port_80_conn = Mock()
    flow = SimpleNamespace(
        uid="checked-uid",
        appproto="",
        saddr="10.0.2.102",
        daddr="77.55.48.40",
        sport=49209,
        dport=80,
        proto="tcp",
        state="SF",
        pkts=10,
        sbytes=222,
        dbytes=172,
        starttime=25483.064872,
    )
    await http_analyzer.check_non_http_port_80_conns(twid, flow)
    assert http_analyzer.set_evidence.non_http_port_80_conn.call_count == int(
        expected
    )
    assert http_analyzer.db.get_altflow_from_uid.call_count == 2
    http_analyzer.wait_for_new_flows_or_timeout.assert_called_once()


async def test_check_non_http_port_80_conns_not_interested():
    # mock a flow that we're not interested in (e.g. not an established tcp
    # connection on port 80 with non-zero bytes)
    analyzer = ModuleFactory().create_http_analyzer_obj()
    analyzer.is_tcp_established_port_80_non_empty_flow = Mock(
        return_value=False
    )
    result = await analyzer.check_non_http_port_80_conns(None, None)
    assert result is False


async def test_check_non_http_port_80_conns_is_http():
    # when the flow is a recognized http flow, we keep track of it
    # and return false
    analyzer = ModuleFactory().create_http_analyzer_obj()
    analyzer.is_tcp_established_port_80_non_empty_flow = Mock(
        return_value=True
    )
    analyzer.is_http_proto_recognized_by_zeek = Mock(return_value=True)
    analyzer.keep_track_of_http_flow = Mock()
    flow = MagicMock(starttime=100, saddr="192.168.1.1", daddr="1.1.1.1")
    result = await analyzer.check_non_http_port_80_conns(None, flow)
    assert result is False
    analyzer.keep_track_of_http_flow.assert_called_once_with(
        flow, (flow.saddr, flow.daddr)
    )


@pytest.mark.parametrize("timeout_reached", [False, True])
async def test_check_non_http_port_80_conns_matching_http(timeout_reached):
    # a matching http flow within 5 minutes before (timeout_reached False)
    # or after (timeout_reached True) the flow means no evidence
    analyzer = ModuleFactory().create_http_analyzer_obj()
    analyzer.is_tcp_established_port_80_non_empty_flow = Mock(
        return_value=True
    )
    analyzer.is_http_proto_recognized_by_zeek = Mock(return_value=False)
    analyzer.search_http_recognized_flows_for_ts_range = Mock(
        return_value=[1.0]
    )
    analyzer.set_evidence.non_http_port_80_conn = Mock()
    flow = MagicMock(starttime=100, saddr="192.168.1.1", daddr="1.1.1.1")
    result = await analyzer.check_non_http_port_80_conns(
        None, flow, timeout_reached=timeout_reached
    )
    assert result is False
    analyzer.set_evidence.non_http_port_80_conn.assert_not_called()


@pytest.mark.parametrize(
    "timeout_reached, expected_result, expected_waits",
    [
        # we already waited, so set the evidence now
        (True, True, 0),
        # wait 5 mins, then call itself with timeout_reached True, which sets
        # the evidence. the first call still returns False
        (False, False, 1),
    ],
)
async def test_check_non_http_port_80_conns_no_matching_http(
    timeout_reached, expected_result, expected_waits
):
    analyzer = ModuleFactory().create_http_analyzer_obj()
    analyzer.is_tcp_established_port_80_non_empty_flow = Mock(
        return_value=True
    )
    analyzer.is_http_proto_recognized_by_zeek = Mock(return_value=False)
    analyzer.search_http_recognized_flows_for_ts_range = Mock(return_value=[])
    analyzer.set_evidence.non_http_port_80_conn = MagicMock()
    analyzer.wait_for_new_flows_or_timeout = get_mock_coro(True)
    flow = MagicMock(starttime=100, saddr="192.168.1.1", daddr="1.1.1.1")

    result = await analyzer.check_non_http_port_80_conns(
        None, flow, timeout_reached=timeout_reached
    )

    assert result is expected_result
    assert analyzer.wait_for_new_flows_or_timeout.call_count == expected_waits
    analyzer.set_evidence.non_http_port_80_conn.assert_called_once_with(
        None, flow
    )


# parameterized tests for helper functions


@pytest.mark.parametrize(
    "dport, proto, sbytes, dbytes, final_state, expected",
    [
        # case: established tcp connection on port 80 with non-zero
        # bytes should be considered valid
        ("80", "tcp", 100, 200, "Established", True),
        # case: connection with zero bytes is not interesting
        ("80", "tcp", 0, 0, "Established", False),
        # case: non-tcp protocol should not be considered
        ("80", "udp", 100, 200, "Established", False),
        # case: not in an established state should not be considered
        ("80", "tcp", 100, 200, "NotEstablished", False),
    ],
)
def test_is_tcp_established_port_80_non_empty_flow(
    dport, proto, sbytes, dbytes, final_state, expected
):
    # create a mock flow with the given parameters and check
    # the function's output
    analyzer = ModuleFactory().create_http_analyzer_obj()
    flow = Mock(
        dport=dport,
        cert_chain_fuids="",
        client_cert_chain_fuids="",
        pkts=80,
        proto=proto,
        sbytes=sbytes,
        dbytes=dbytes,
    )
    analyzer.db.get_final_state_from_flags.return_value = final_state
    result = analyzer.is_tcp_established_port_80_non_empty_flow(flow)
    assert result == expected


@pytest.mark.parametrize(
    "http_recognized_flows, flow_info, start, end, expected",
    [
        # case: matching timestamps within the range
        (
            {("192.168.1.1", "10.0.0.1"): [1.0, 2.0, 3.0, 4.0, 5.0]},
            {"saddr": "192.168.1.1", "daddr": "10.0.0.1"},
            2.0,
            4.0,
            [2.0, 3.0, 4.0],
        ),
        # case: no matching timestamps (empty result)
        (
            {("192.168.1.1", "10.0.0.1"): [1.0, 2.0, 3.0]},
            {"saddr": "192.168.1.1", "daddr": "10.0.0.1"},
            4.0,
            5.0,
            [],
        ),
        # case: flow does not exist in http_recognized_flows
        (
            {("192.168.1.2", "10.0.0.2"): [1.0, 2.0, 3.0]},
            {"saddr": "192.168.1.1", "daddr": "10.0.0.1"},
            1.0,
            3.0,
            [],
        ),
    ],
)
def test_search_http_recognized_flows_for_ts_range(
    http_recognized_flows, flow_info, start, end, expected
):
    # set up the http_recognized_flows and verify the search function
    # returns the correct timestamps
    analyzer = ModuleFactory().create_http_analyzer_obj()
    analyzer.http_recognized_flows = http_recognized_flows
    flow = Mock(saddr=flow_info["saddr"], daddr=flow_info["daddr"])
    result = analyzer.search_http_recognized_flows_for_ts_range(
        flow, start, end
    )
    assert result == expected
