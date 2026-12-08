"""Tests how SMB-related zeek logs reach the SMB analyzer."""

import json
from collections.abc import Iterable
from dataclasses import asdict
from typing import Any
from unittest.mock import Mock

import pytest

from modules.smb_analyzer.smb_analyzer import SMBAnalyzer
from slips_files.common.flow_classifier import FlowClassifier
from slips_files.core.flows.zeek import BaseSMBFlow
from slips_files.core.input_profilers.zeek import ZeekJSON, ZeekTabs
from tests.module_factory import ModuleFactory


def parse_zeek_record(
    log_file: str, log_format: str, zeek_record: dict[str, Any]
) -> tuple[BaseSMBFlow, str]:
    """
    Reads one zeek log record the same way slips does.

    Parameters:
        log_file: name of the zeek log, e.g. ntlm.log
        log_format: "json" or "tsv".
        zeek_record: zeek field names and their values.

    Return:
        the parsed flow and the parser's error message.
    """
    line = {"type": log_file, "interface": "eth0"}
    if log_format == "json":
        return ZeekJSON(Mock()).process_line({**line, "data": zeek_record})

    parser = ZeekTabs(Mock())
    # tab logs name their columns in a header line before the values
    header = "#fields\t" + "\t".join(zeek_record)
    parser.process_line({**line, "data": header})
    values = "\t".join(
        "F" if value is False else str(value) for value in zeek_record.values()
    )
    return parser.process_line({**line, "data": values})


def queue_fake_messages(
    module: SMBAnalyzer, start_times_per_channel: dict[str, Iterable[float]]
) -> list[float]:
    """
    Replaces the module's redis messages with fake ones and records which
    of them get handled, so tests can check the reading order.

    Parameters:
        module: the SMB analyzer that will read the messages.
        start_times_per_channel: start times of the flows waiting in each
            channel.

    Return:
        a list that fills up with the start time of each handled flow.
    """
    waiting_messages = {
        channel: iter(
            [
                {"data": json.dumps({"flow": {"starttime": start_time}})}
                for start_time in start_times
            ]
        )
        for channel, start_times in start_times_per_channel.items()
    }
    handled_start_times: list[float] = []
    module.get_msg = lambda channel: next(waiting_messages[channel], None)
    module.check_smb_flow = lambda message: handled_start_times.append(
        message["flow"]["starttime"]
    )
    return handled_start_times


@pytest.mark.parametrize(
    "log_name", ["smb_mapping", "smb_files", "smb_cmd", "ntlm", "dce_rpc"]
)
@pytest.mark.parametrize("log_format", ["json", "tsv"])
def test_smb_log_record_is_parsed_and_published_unchanged(
    log_name: str, log_format: str
) -> None:
    """
    Every SMB-related log must be parsed, stored and sent to the new_smb
    channel in a form that can be turned back into the same flow.

    Parameters:
        log_name: the zeek log type.
        log_format: "json" or "tsv".
    """
    factory = ModuleFactory()
    zeek_record = {
        "ts": 1700000000.0,
        "uid": "Csmb",
        "id.orig_h": "192.168.1.120",
        "id.resp_h": "8.8.8.8",
        "id.orig_p": 50000,
        "id.resp_p": 445,
        "path": r"\\server\IPC$",
        "name": "document.txt",
        "action": "SMB::FILE_WRITE",
        "status": "LOGON_FAILURE",
        "success": False,
        "username": "alice",
        # added by our zeek script, it replaces ts as the flow's start time
        "slips_event_ts": 1700000010.0,
    }

    flow, error = parse_zeek_record(f"{log_name}.log", log_format, zeek_record)

    assert not error
    assert flow.type_ == log_name
    assert flow.uid == "Csmb"
    assert flow.saddr == "192.168.1.120"
    assert flow.daddr == "8.8.8.8"
    assert flow.status == "LOGON_FAILURE"
    assert float(flow.starttime) == 1700000010
    # many records can share a connection uid, so each one gets its own id
    assert flow.record_id.startswith("Csmb:smb:")

    flow_handler = factory.create_flow_handler_obj(flow)
    flow_handler.handle_smb()

    channel, message = flow_handler.db.publish.call_args.args
    assert channel == "new_smb"
    published_flow = json.loads(message)["flow"]
    rebuilt_flow = FlowClassifier().convert_to_flow_obj(published_flow)
    assert asdict(rebuilt_flow) == asdict(flow)
    flow_handler.db.add_altflow.assert_called_once()


def test_checked_flows_blame_the_client_and_uses_the_configured_rating() -> (
    None
):
    """
    A scan found in incoming flows is reported against the host that started
    the connections, with the threat level and confidence set by the user.
    """
    module = ModuleFactory().create_smb_analyzer_obj(
        threat_level_and_confidence_per_evidence={
            "SMB_SCAN": {"threat_level": "low", "confidence": 0.6}
        }
    )
    for host_number in range(1, 21):
        module.check_smb_flow(
            {
                "profileid": "profile_192.168.1.120",
                "twid": "timewindow1",
                "flow": {
                    "type_": "conn",
                    "uid": f"C{host_number}",
                    "starttime": 1700000000 + host_number / 10,
                    "saddr": "192.168.1.120",
                    "daddr": f"10.0.0.{host_number}",
                    "dport": 445,
                    "proto": "tcp",
                    "history": "S",
                    "state": "S0",
                },
            }
        )

    saved_evidence = [
        call.args[0] for call in module.db.set_evidence.call_args_list
    ]
    assert saved_evidence
    for evidence in saved_evidence:
        assert evidence.profile.ip == "192.168.1.120"
        assert evidence.confidence == 0.6
        assert evidence.threat_level.name == "LOW"


def test_main_reads_both_channels_in_flow_time_order() -> None:
    """
    SMB records are rare compared to connections. They must not be handled
    long before the connections that happened earlier.
    """
    module = ModuleFactory().create_smb_analyzer_obj()
    handled_start_times = queue_fake_messages(
        module, {"new_flow": range(100), "new_smb": [30.5, 60.5, 90.5]}
    )

    module.main()
    # one call stops after 64 flows
    assert handled_start_times == sorted([*range(62), 30.5, 60.5])

    module.main()
    assert handled_start_times == sorted([*range(100), 30.5, 60.5, 90.5])


def test_shutdown_handles_the_flow_that_was_read_but_not_handled_yet() -> None:
    """
    main() reads one flow ahead to compare times, that flow must not be
    lost when slips stops.
    """
    module = ModuleFactory().create_smb_analyzer_obj()
    handled_start_times = queue_fake_messages(
        module, {"new_flow": range(64), "new_smb": [105]}
    )
    module.main()
    assert handled_start_times == list(range(64))

    module.shutdown_gracefully()

    assert handled_start_times == [*range(64), 105]


def test_connections_to_non_smb_ports_are_skipped() -> None:
    """
    Most traffic isn't SMB, so it should be dropped before the module looks
    up any network info.
    """
    module = ModuleFactory().create_smb_analyzer_obj()
    module._get_network_id = Mock()

    module.check_smb_flow(
        {
            "profileid": "profile_192.168.1.120",
            "twid": "timewindow1",
            "flow": {
                "type_": "conn",
                "uid": "Cweb",
                "starttime": 1700000000.0,
                "saddr": "192.168.1.120",
                "daddr": "8.8.8.8",
                "dport": 443,
                "proto": "tcp",
            },
        }
    )

    module._get_network_id.assert_not_called()


@pytest.mark.parametrize(
    "is_running_non_stop, are_networks_separated",
    [(True, True), (False, False)],
)
def test_hosts_are_separated_by_network_only_when_running_non_stop(
    is_running_non_stop: bool, are_networks_separated: bool
) -> None:
    """
    An interface or a growing zeek dir can move between networks. An old
    file can't use the network the machine is in now.
    """
    module = ModuleFactory().create_smb_analyzer_obj()
    module.is_running_non_stop = is_running_non_stop
    module.db.get_network_state.return_value = {
        "gateway_mac": "aa:bb:cc:dd:ee:ff",
        "local_network": "192.168.1.0/24",
        "changed_at": 100,
    }

    network_id = module._get_network_id({"starttime": 200.0})

    assert ("aa:bb:cc:dd:ee:ff" in network_id) is are_networks_separated
