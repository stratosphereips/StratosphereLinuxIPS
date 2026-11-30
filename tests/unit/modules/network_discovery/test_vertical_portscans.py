# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import pytest
import random
import binascii
import base64
import os
from unittest.mock import Mock

from slips_files.common.slips_utils import utils
from slips_files.core.structures.evidence import (
    EvidenceType,
    ProfileID,
    TimeWindow,
)
from tests.module_factory import ModuleFactory
from tests.unit.modules.network_discovery.test_horizontal_portscans import (
    conn,
    send,
)


def test_check_includes_contributing_flow_uids():
    """Attach the connection UIDs accumulated for each vertical scan."""
    module_factory = ModuleFactory()
    vertical_ps = module_factory.create_vertical_portscan_obj()
    profileid = ProfileID(ip="10.0.0.1")
    twid = TimeWindow(number=0)
    vertical_ps.db.get_dstips_with_not_established_flows.return_value = [
        ("8.8.8.8", 1234.5)
    ]
    vertical_ps.db.get_info_about_not_established_flows.return_value = (10, 20)
    vertical_ps.db.get_uids_for_vertical_portscan.return_value = [
        "scan-flow-1",
        "scan-flow-2",
    ]
    vertical_ps.should_set_evidence = Mock(return_value=True)
    vertical_ps.set_evidence_vertical_portscan = Mock()

    vertical_ps.check(profileid, twid)

    assert vertical_ps.set_evidence_vertical_portscan.call_count == 2
    for call_args in vertical_ps.set_evidence_vertical_portscan.call_args_list:
        assert call_args.args[0]["uid"] == ["scan-flow-1", "scan-flow-2"]


def test_check_excludes_p2p_related_uids_from_evidence():
    """Drop P2P-related flow uids before they reach scan evidence."""
    module_factory = ModuleFactory()
    vertical_ps = module_factory.create_vertical_portscan_obj()
    profileid = ProfileID(ip="10.0.0.1")
    twid = TimeWindow(number=0)
    vertical_ps.db.get_dstips_with_not_established_flows.return_value = [
        ("8.8.8.8", 1234.5)
    ]
    vertical_ps.db.get_info_about_not_established_flows.return_value = (10, 20)
    vertical_ps.db.get_uids_for_vertical_portscan.return_value = [
        "p2p-flow",
        "scan-flow-2",
    ]
    vertical_ps.db.get_flow.side_effect = lambda uid: {
        uid: (
            '{"saddr": "1.1.1.1", "sport": "6668", "daddr": "2.2.2.2", '
            '"dport": "51000", "proto": "tcp"}'
            if uid == "p2p-flow"
            else '{"saddr": "3.3.3.3", "sport": "1", "daddr": "4.4.4.4", '
            '"dport": "2", "proto": "tcp"}'
        )
    }
    vertical_ps.db.is_p2p_related_flow_batch.side_effect = lambda flows: [
        saddr == "1.1.1.1" for saddr, sport, daddr, dport, proto in flows
    ]
    vertical_ps.should_set_evidence = Mock(return_value=True)
    vertical_ps.set_evidence_vertical_portscan = Mock()

    vertical_ps.check(profileid, twid)

    assert vertical_ps.set_evidence_vertical_portscan.call_count == 2
    for call_args in vertical_ps.set_evidence_vertical_portscan.call_args_list:
        assert call_args.args[0]["uid"] == ["scan-flow-2"]


def get_random_uid():
    return base64.b64encode(binascii.b2a_hex(os.urandom(9))).decode("utf-8")


def not_enough_dports_to_reach_the_threshold():
    """
    returns a dict with conns to dport that are not enough
    to reach the minimum dports to trigger the first scan
    """
    module = ModuleFactory().create_vertical_portscan_obj()

    # get a random list of ints(ports) that are below the threshold
    # Generate a random number between 0 and threshold
    amount_of_dports: int = random.randint(
        0, module.minimum_dports_to_set_evidence - 1
    )

    ip: str = "8.8.8.8"
    res = {ip: {"stime": "1700828217.314165", "uid": [], "dstports": {}}}

    # Generate x random integers and append them to the list
    for _ in range(amount_of_dports):
        random_port = random.randint(0, 65535)
        res[ip]["dstports"].update({random_port: 1})

    # Return the list of random integers
    return res


def enough_dports_to_reach_the_threshold():
    """
    returns conns to dport that are not enough
    to reach the minimum dports to trigger the first scan
    """
    module = ModuleFactory().create_vertical_portscan_obj()

    # get a random list of ints(ports) that are below the threshold
    # Generate a random number between 0 and threshold
    amount_of_dports: int = random.randint(
        module.minimum_dports_to_set_evidence, 100
    )

    ip: str = "8.8.8.8"
    res = {ip: {"stime": "1700828217.314165", "uid": [], "dstports": {}}}

    # Generate x random integers and append them to the list
    for _ in range(amount_of_dports):
        random_port = random.randint(0, 65535)
        res[ip]["dstports"].update({random_port: 1})

    # Return the list of random integers
    return res


def not_enough_dports_to_combine_1_evidence():
    """
    returns dports that are not enough to combine an evidence
    any number of dports within the range threshold -> threshold +15 is ok
    here, aka won't be enough
    :param key:
    """
    module = ModuleFactory().create_vertical_portscan_obj()

    # get a random list of ints(ports) that are below the threshold
    # Generate a random number between 0 and threshold
    amount_of_dports: int = random.randint(
        module.minimum_dports_to_set_evidence, 100
    )

    ip: str = "8.8.8.8"
    res = {ip: {"stime": "1700828217.314165", "uid": [], "dstports": {}}}

    # Generate x random integers and append them to the list
    for _ in range(amount_of_dports):
        random_port = random.randint(0, 65535)
        res[ip]["dstports"].update({random_port: 1})

    # Return the list of random integers
    return res


@pytest.mark.parametrize(
    "last_logged_ports, current_dports, expected",
    [
        (0, 1, False),
        (1, 9, False),
        (1, 10, True),
        (10, 99, False),
        (10, 100, True),
        (100, 999, False),
        (100, 1000, True),
    ],
)
def test_check_if_enough_dports_to_trigger_an_evidence(
    mock_db,
    last_logged_ports,
    current_dports,
    expected,
):
    profileid = "profile_1.1.1.1"
    twid = "timewindow0"
    dstip = "8.8.8.8"

    vertical_ps = ModuleFactory().create_vertical_portscan_obj()

    twid_identifier = f"{profileid}:{twid}:dstip:{dstip}"

    if last_logged_ports > 0:
        vertical_ps.cached_thresholds_per_tw[twid_identifier] = utils.log10(
            last_logged_ports
        )

    result = vertical_ps.check_if_enough_dports_to_trigger_an_evidence(
        profileid=profileid,
        twid=twid,
        dstip=dstip,
        amount_of_dports=current_dports,
    )

    assert result is expected


@pytest.mark.parametrize(
    "proto,history,confidence",
    [("tcp", "S", 0.85), ("udp", "D", 0.65)],
)
def test_failed_ports_of_one_host_set_one_evidence(
    proto: str, history: str, confidence: float
) -> None:
    """10 ports of the same host that don't answer are a vertical scan."""
    module = ModuleFactory().create_vertical_portscan_obj()
    for i in range(10):
        send(
            module,
            conn(
                i,
                daddr="8.8.8.8",
                dport=1000 + i,
                proto=proto,
                history=history,
            ),
        )

    module.db.set_evidence.assert_called_once()
    evidence = module.db.set_evidence.call_args.args[0]
    assert evidence.evidence_type == EvidenceType.VERTICAL_PORT_SCAN
    assert evidence.attacker.value == "192.168.1.2"
    assert evidence.victim.value == "8.8.8.8"
    assert evidence.proto.value == proto
    assert evidence.confidence == confidence
    assert len(evidence.uid) == 10
    assert (
        f"10 distinct {proto.upper()} destination ports"
        in evidence.description
    )


@pytest.mark.parametrize(
    "profile_ip,proto",
    [
        # the flows are given in the profile of their destination
        ("8.8.8.8", "tcp"),
        # port scans are only looked for in TCP and UDP
        ("192.168.1.2", "icmp"),
    ],
)
def test_flows_that_are_not_counted_set_no_evidence(
    profile_ip: str, proto: str
) -> None:
    """A flow is only counted in the profile of its source, if TCP or UDP."""
    module = ModuleFactory().create_vertical_portscan_obj()
    for i in range(10):
        flow = conn(i, daddr="8.8.8.8", dport=1000 + i, proto=proto)
        module.check(ProfileID(ip=profile_ip), TimeWindow(number=0), flow)
    module.db.set_evidence.assert_not_called()
