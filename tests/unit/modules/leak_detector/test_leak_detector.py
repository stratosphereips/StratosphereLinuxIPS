# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
"""Unit test for modules/leak_detector/leak_detector.py"""

from modules.leak_detector.ip_geolocation_parser import (
    IPGeolocationReplyParser,
)
from tests.module_factory import ModuleFactory
from unittest import mock
import pytest
from unittest.mock import patch, mock_open
import json
from unittest.mock import MagicMock


@pytest.mark.parametrize(
    "return_code, expected_result",
    [  # Testcase1: Yara is installed
        (0, True),
        # Testcase2: Yara is not installed (command not found)
        (32512, False),
    ],
)
@patch("os.system")
def test_is_yara_installed(
    mock_os_system, mock_db, return_code, expected_result
):
    """Test that the is_yara_installed method correctly identifies
    if Yara is installed."""

    mock_os_system.return_value = return_code
    leak_detector = ModuleFactory().create_leak_detector_obj()
    assert leak_detector.is_yara_installed() == expected_result


@patch("os.mkdir")
@patch("shutil.rmtree")
def test_delete_compiled_rules(mock_rmtree, mock_mkdir, mock_db):
    leak_detector = ModuleFactory().create_leak_detector_obj()
    mock_mkdir.reset_mock()
    leak_detector.delete_compiled_rules()
    mock_rmtree.assert_called_once_with(leak_detector.compiled_yara_rules_path)
    mock_mkdir.assert_called_once_with(leak_detector.compiled_yara_rules_path)


@pytest.mark.parametrize(
    "yara_installed, compile_rules_success, "
    "expected_return_value, expected_find_matches_call",
    [  # Testcase1:yara is not installed
        (False, False, 1, 0),
        # Testcase2:yara installed, compile success
        (True, True, None, 1),
        # Testcase3: yara installed, compile fails
        (True, False, None, 0),
    ],
)
@patch("subprocess.Popen")
def test_pre_main(
    mock_db,
    yara_installed,
    compile_rules_success,
    expected_return_value,
    expected_find_matches_call,
):
    """Tests the pre_main method."""
    leak_detector = ModuleFactory().create_leak_detector_obj()
    leak_detector.bin_found = yara_installed
    leak_detector.compile_and_save_rules = MagicMock(
        return_value=compile_rules_success
    )
    leak_detector.find_matches = MagicMock()

    assert leak_detector.pre_main() == expected_return_value
    assert leak_detector.find_matches.call_count == expected_find_matches_call


@pytest.mark.parametrize(
    "input_json, expected_output",
    [
        # Testcase1: Truncated JSON with extra characters from tshark
        ('[{"some": "data"Killed', [{"some": "data"}]),
        # Testcase2: Truncated JSON without extra characters
        ('[{"some": "data"', [{"some": "data"}]),
        # Testcase3: Invalid JSON, JSONDecodeError raised
        ("Invalid JSON", False),
    ],
)
def test_fix_json_packet(mock_db, input_json, expected_output):
    """Tests the fix_json_packet method of LeakDetector."""
    leak_detector = ModuleFactory().create_leak_detector_obj()

    assert leak_detector.fix_json_packet(input_json) == expected_output


@pytest.mark.parametrize(
    "listdir_return, popen_communicate_return, " "evidence_set_call_count",
    [
        (
            # Test case 1: Matches found, evidence set
            ["test_rule_compiled"],
            (b"test_rule\n0x4e15c:$rgx_gps_loc: 37.7749,-122.4194", None),
            True,
        ),
        (
            # Test case 2: No matches found, no evidence set
            ["test_rule_compiled"],
            (b"", None),
            False,
        ),
        (
            # Test case 3: Error during YARA execution, no action taken
            ["test_rule_compiled"],
            (b"", b"Error during YARA execution"),
            False,
        ),
    ],
)
@mock.patch("subprocess.Popen")
@mock.patch("os.listdir")
def test_find_matches(
    mock_listdir,
    mock_popen,
    listdir_return,
    popen_communicate_return,
    evidence_set_call_count,
    mock_db,
):
    """Tests the find_matches method of LeakDetector."""

    leak_detector = ModuleFactory().create_leak_detector_obj()

    mock_listdir.return_value = listdir_return
    mock_popen.return_value.communicate.return_value = popen_communicate_return
    leak_detector.set_evidence_yara_match = MagicMock()
    leak_detector.delete_compiled_rules = MagicMock()

    leak_detector.find_matches()

    mock_popen.assert_called_once()
    assert (
        leak_detector.set_evidence_yara_match.call_count
        == evidence_set_call_count
    )


@pytest.mark.parametrize(
    "pcap_data, offset, tshark_output, expected_result",
    [
        (
            # Testcase1: Packet found successfully
            b"\x00" * 24 + b"\x00" * 16 + b"\x00\x00\x00\x14" + b"\x00" * 20,
            25,
            json.dumps(
                [
                    {
                        "_source": {
                            "layers": {
                                "frame": {
                                    "frame.protocols": "ip:ipv4:ip:tcp",
                                    "frame.time_epoch": 1669852800,
                                },
                                "ip": {
                                    "ip.src": "10.0.0.1",
                                    "ip.dst": "10.0.0.2",
                                },
                                "tcp": {
                                    "tcp.srcport": "80",
                                    "tcp.dstport": "443",
                                },
                            }
                        }
                    }
                ]
            ).encode(),
            ("10.0.0.1", "10.0.0.2", "tcp", "80", "443", 1669852800),
        ),
        (
            # Testcase3: Error during tshark execution
            b"\x00" * 24 + b"\x00" * 16 + b"\x00\x00\x00\x14" + b"\x00" * 20,
            25,
            b"",
            None,
        ),
    ],
)
def test_get_packet_info(
    mock_db,
    pcap_data,
    offset,
    tshark_output,
    expected_result,
):
    """Tests the get_packet_info method of LeakDetector."""

    leak_detector = ModuleFactory().create_leak_detector_obj()
    leak_detector.fix_json_packet = MagicMock()
    with patch(
        "builtins.open", mock_open(read_data=pcap_data)
    ) as mock_file, patch("subprocess.Popen") as mock_popen:
        mock_file.return_value.tell.side_effect = [
            24,
            100,
        ]

        mock_popen.return_value.communicate.return_value = (
            tshark_output,
            None,
        )

        result = leak_detector.get_packet_info(offset)
        assert result == expected_result


@pytest.mark.parametrize(
    "get_packet_info_return, "
    "db_get_port_info_return, "
    "db_get_ip_identification_return, "
    "db_get_tw_of_ts_return, expected_call_count",
    [
        # Testcase 1: All data is available, evidence is set correctly
        (
            ("10.0.0.1", "10.0.0.2", "tcp", "80", "443", 1669852800),
            "HTTP",
            "(Example.com)",
            ["timewindow1"],
            2,
        ),
        # Testcase 2: get_packet_info returns None, evidence is not set
        (
            None,
            "HTTP",
            "(Example.com)",
            ["timewindow1"],
            0,
        ),
        # Testcase 3: db_get_port_info returns None, evidence is set with default info
        (
            ("10.0.0.1", "10.0.0.2", "tcp", "80", "443", 1669852800),
            None,
            "(Example.com)",
            ["timewindow1"],
            2,  # Expect two calls to 'set_evidence'
        ),
        # Testcase 4: db_get_ip_identification returns None, evidence is set with default info
        (
            ("10.0.0.1", "10.0.0.2", "tcp", "80", "443", 1669852800),
            "HTTP",
            None,
            ["timewindow1"],
            2,
        ),
        # Testcase 5: db_get_tw_of_ts returns None, evidence is not set
        (
            ("10.0.0.1", "10.0.0.2", "tcp", "80", "443", 1669852800),
            "HTTP",
            "(Example.com)",
            None,
            0,
        ),
    ],
)
def test_set_evidence_yara_match(
    mock_db,
    get_packet_info_return,
    db_get_port_info_return,
    db_get_ip_identification_return,
    db_get_tw_of_ts_return,
    expected_call_count,
):
    leak_detector = ModuleFactory().create_leak_detector_obj()
    leak_detector.get_packet_info = MagicMock(
        return_value=get_packet_info_return
    )
    leak_detector.db.get_port_info = MagicMock(
        return_value=db_get_port_info_return
    )
    leak_detector.db.get_ip_identification = MagicMock(
        return_value=db_get_ip_identification_return
    )
    leak_detector.db.get_tw_of_ts = MagicMock(
        return_value=db_get_tw_of_ts_return
    )
    mock_set_evidence = MagicMock()
    leak_detector.db.set_evidence = mock_set_evidence
    leak_detector.set_evidence_yara_match(
        {
            "rule": "GPS Leak",
            "offset": 25,
            "strings_matched": "37.7749,-122.4194",
        }
    )

    assert mock_set_evidence.call_count == expected_call_count


@pytest.mark.parametrize(
    "reply_case",
    [
        "valid",
        "request",
        "wrong_host",
        "wrong_path",
        "bad_json",
        "bad_lat",
        "bad_ip",
        "unsuccessful",
    ],
)
def test_parse_reply_accepts_only_geolocation_replies(reply_case: str) -> None:
    """only a real reply from an IP geolocation service counts, never
    coordinates that are being sent out.

    Parameters:
        reply_case: a valid reply, or what is wrong with it.
    """
    reply_body = {
        "status": "success",
        "query": "147.32.80.44",
        "lat": 50.0802,
        "lon": 14.4652,
    }
    http_layer = {
        "http.response": "1",
        "http.response_for.uri": "http://ip-api.com/json",
    }
    if reply_case == "request":
        http_layer["http.response"] = "0"
    elif reply_case == "wrong_host":
        http_layer["http.response_for.uri"] = (
            "http://ip-api.com.evil.test/json"
        )
    elif reply_case == "wrong_path":
        http_layer["http.response_for.uri"] = "http://ip-api.com/upload"
    elif reply_case == "bad_lat":
        reply_body["lat"] = 95
    elif reply_case == "bad_ip":
        reply_body["query"] = "not an IP"
    elif reply_case == "unsuccessful":
        reply_body["status"] = "fail"
    http_layer["http.file_data"] = (
        "garbage"
        if reply_case == "bad_json"
        else json.dumps(reply_body).encode().hex(":")
    )
    parsed_reply = IPGeolocationReplyParser.parse_reply({"http": http_layer})
    if reply_case == "valid":
        assert parsed_reply == {
            "host": "ip-api.com",
            "query_ip": "147.32.80.44",
            "latitude": 50.0802,
            "longitude": 14.4652,
        }
    else:
        assert parsed_reply is None


@pytest.mark.parametrize("connection_is_stored", [False, True])
@pytest.mark.parametrize("is_geolocation_reply", [False, True])
def test_packet_evidence_uses_real_uid_and_classifies_lookup(
    is_geolocation_reply: bool, connection_is_stored: bool
) -> None:
    """evidence uses the uid of the real connection, and a geolocation reply
    is reported once even if both latitude and longitude match.

    Parameters:
        is_geolocation_reply: a geolocation reply instead of a GPS leak.
        connection_is_stored: whether slips already saved the connection.
    """
    leak_detector = ModuleFactory().create_leak_detector_obj()
    leak_detector.get_packet_info = MagicMock(
        return_value=(
            "208.95.112.1",
            "147.32.80.44",
            "tcp",
            "80",
            "53400",
            1769172999.880398,
        )
    )
    leak_detector.matched_frame_number = 514
    leak_detector.matched_packet_geolocation = (
        {
            "host": "ip-api.com",
            "query_ip": "147.32.80.44",
            "latitude": 50.0802,
            "longitude": 14.4652,
        }
        if is_geolocation_reply
        else None
    )
    leak_detector.db.get_flow_for_packet.return_value = (
        {"uid": "real-zeek-uid", "flow": {"interface": "capture.pcap"}}
        if connection_is_stored
        else None
    )
    leak_detector.db.get_tw_of_ts.return_value = ["timewindow1"]
    yara_match = {
        "rule": "NETWORK_gps_location_leaked",
        "offset": 100,
        "strings_matched": "lat 50.0802",
    }
    leak_detector.set_evidence_yara_match(yara_match)
    if is_geolocation_reply:
        leak_detector.set_evidence_yara_match(
            {**yara_match, "strings_matched": "lon 14.4652", "offset": 110}
        )
    evidence_calls = leak_detector.db.set_evidence.call_args_list
    assert len(evidence_calls) == (1 if is_geolocation_reply else 2)
    for evidence_call in evidence_calls:
        evidence = evidence_call.args[0]
        assert evidence.uid == (
            ["real-zeek-uid"] if connection_is_stored else []
        )
        assert evidence.detection_details["packet"]["sport"] == 80
        assert evidence.detection_details["frame_number"] == 514
        if is_geolocation_reply:
            assert evidence.evidence_type.name == "IP_GEOLOCATION_RESPONSE"
            assert evidence.threat_level.name == "INFO"
            assert evidence.evidence_signal.name == "DAMP"
            assert evidence.profile.ip == "147.32.80.44"
            assert evidence.src_port == 53400 and evidence.dst_port == 80
            assert "IP geolocation response" in evidence.description
        else:
            assert evidence.evidence_type.name == "NETWORK_GPS_LOCATION_LEAKED"
            assert evidence.src_port == 80 and evidence.dst_port == 53400


@pytest.mark.parametrize(
    "timewindow_is_late, is_shutting_down",
    [(False, False), (True, False), (True, True)],
)
def test_wait_for_timewindow_of_packet_only_waits_if_missing(
    timewindow_is_late: bool, is_shutting_down: bool
) -> None:
    """we only wait when the time window of the packet doesn't exist yet, and
    stop waiting when slips is shutting down.

    Parameters:
        timewindow_is_late: the time window shows up on the second lookup.
        is_shutting_down: slips stops while we wait.
    """
    leak_detector = ModuleFactory().create_leak_detector_obj()
    leak_detector.db.get_tw_of_ts.side_effect = (
        [None, ("timewindow2", 100)]
        if timewindow_is_late
        else [("timewindow2", 100)]
    )
    leak_detector.termination_event.wait.return_value = is_shutting_down
    timewindow = leak_detector.wait_for_timewindow_of_packet(
        "192.0.2.1", 100.5
    )
    assert (timewindow is None) == (timewindow_is_late and is_shutting_down)
    if timewindow is not None:
        assert timewindow.number == 2
    assert leak_detector.db.get_tw_of_ts.call_args.args == (
        "profile_192.0.2.1",
        100.5,
    )
