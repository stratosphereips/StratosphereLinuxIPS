# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
"""Unit test for modules/flow_alerts/dns.py"""

import asyncio
from dataclasses import asdict

from slips_files.core.flows.zeek import DNS
from slips_files.core.input_profilers.zeek import ZeekJSON
from tests.unit.common_test_utils import get_mock_coro
from tests.module_factory import ModuleFactory

from numpy import arange
from unittest.mock import (
    patch,
    Mock,
)
import pytest
import json

# dummy params used for testing
profileid = "profile_192.168.1.1"
twid = "timewindow1"
uid = "CAeDWs37BipkfP21u8"
timestamp = 1635765895.037696
daddr = "192.168.1.2"
dst_profileid = f"profile_{daddr}"


@pytest.mark.parametrize("bindings", [None, [], ["storm.local|192.168.1.112"]])
async def test_parsed_dns_reconstructs_in_analyzer_and_timeout_queue(bindings: list[str] | None) -> None:
    """Exercise DNS parsing, serialized module delivery and timer reconstruction.

    Parameters:
        bindings: Optional Zeek mDNS ownership metadata, including old logs.
    """
    module_factory = ModuleFactory()
    dns = module_factory.create_dns_analyzer_obj()
    data = {"ts": 100, "uid": "dns-roundtrip", "id.orig_h": "192.168.1.1",
            "id.resp_h": "224.0.0.251", "id.orig_p": 5353, "id.resp_p": 5353,
            "proto": "udp", "query": "storm.local", "qclass_name": "C_INTERNET",
            "qtype_name": "A", "rcode_name": "NOERROR", "answers": ["192.168.1.112"], "TTLs": [120]}
    if bindings is not None:
        data["slips_mdns_bindings"] = bindings
    flow, error = ZeekJSON(module_factory.logger).process_line({"type": "dns.log", "interface": "en0", "data": data})
    assert not error
    dns.flowalerts.create_task = Mock()
    detectors = ["check_high_entropy_dns_answers", "check_invalid_dns_answers", "detect_dga",
                 "check_different_localnet_usage", "detect_young_domains", "check_dns_arpa_scan"]
    for name in detectors:
        setattr(dns, name, Mock())
    await dns.analyze({"channel": "new_dns", "data": json.dumps({"profileid": "profile_192.168.1.1",
        "twid": "timewindow1", "flow": asdict(flow)})})
    queued = dns.get_dns_flow_from_queue()
    assert isinstance(queued, DNS)
    assert asdict(queued) == asdict(flow)
    assert queued.mdns_bindings == (bindings or [])
    dns.check_high_entropy_dns_answers.assert_called_once_with("timewindow1", queued)
    dns.check_different_localnet_usage.assert_called_once_with("timewindow1", queued)
    assert dns.flowalerts.create_task.call_args.args[-1] == queued


def test_dns_timeout_logs_error_and_processes_the_next_message() -> None:
    """
    a broken dns message shouldn't stop the timeout thread, we print the
    error and move on to the next message.
    """
    dns = ModuleFactory().create_dns_analyzer_obj()
    next_dns_flow = Mock()
    dns.flowalerts.should_stop = Mock(side_effect=[False, False, True])
    dns.get_dns_flow_from_queue = Mock(
        side_effect=[ValueError("Malformed DNS message"), next_dns_flow]
    )
    dns.check_pending_flows_timeout = Mock(return_value=[])
    dns.flowalerts.print_traceback = Mock()

    dns.check_dns_without_connection_timeout()

    dns.flowalerts.print_traceback.assert_called_once_with()
    dns.check_pending_flows_timeout.assert_called_once_with(next_dns_flow)


@pytest.mark.parametrize(
    "domain, rcode_name, expected_result",
    [
        ("example.com", "NOERROR", True),
        ("example.arpa", "NOERROR", False),
        ("example.local", "NOERROR", False),
        ("*", "NOERROR", False),
        ("example.cymru.com", "NOERROR", False),
        ("example.com", "NXDOMAIN", False),
    ],
)
def test_should_detect_dns_without_conn(domain, rcode_name, expected_result):
    dns = ModuleFactory().create_dns_analyzer_obj()
    dns.is_running_non_stop = False
    flow = DNS(
        starttime="1726568479.5997488",
        uid="1234",
        saddr="",
        daddr="",
        dport="",
        sport="",
        proto="",
        query=domain,
        qclass_name="",
        qtype_name="AAAA",
        rcode_name=rcode_name,
        answers="",
        TTLs="",
    )
    assert dns.should_detect_dns_without_conn(flow) == expected_result


@pytest.mark.parametrize(
    "answers, cname_resolution, contacted_ips, expected_result",
    [
        # Testcase1: CNAME resolves to a contacted IP
        (
            ["192.168.1.1", "google.com"],
            ["192.168.1.2"],
            ["192.168.1.1", "192.168.1.2"],
            True,
        ),
        # Testcase2: CNAME does not resolve to a contacted IP
        (
            ["192.168.1.1", "google.com"],
            ["10.0.0.1"],
            ["192.168.1.1", "192.168.1.2"],
            False,
        ),
        # Testcase3: No CNAMEs in answers
        (
            ["192.168.1.1", "192.168.1.3"],
            [],
            ["192.168.1.1", "192.168.1.2"],
            False,
        ),
    ],
)
def test_is_cname_contacted(answers, cname_resolution, contacted_ips, expected_result):
    dns = ModuleFactory().create_dns_analyzer_obj()
    dns.db.get_domain_resolution.return_value = cname_resolution

    assert dns.is_cname_contacted(answers, contacted_ips) is expected_result


@pytest.mark.parametrize(
    "domain, domain_data, expected_result",
    [
        # young domain
        ("example.com", {"Age": 50}, True),
        # old domain
        ("example.com", {"Age": 1000}, False),
        # local and reverse dns names are never checked
        ("example.local", {"Age": 10}, False),
        ("example.arpa", {"Age": 20}, False),
        # we know the domain but not its age
        ("noage.com", {"Org": "Example"}, False),
        # nothing known about the domain
        ("empty.com", None, False),
    ],
)
def test_detect_young_domains(domain, domain_data, expected_result):
    dns = ModuleFactory().create_dns_analyzer_obj()
    dns.db.get_domain_data.return_value = domain_data
    dns.set_evidence.young_domain = Mock()
    flow = DNS(
        starttime="1726568479.5997488",
        uid="1234",
        saddr="192.168.1.5",
        daddr="1.1.1.1",
        dport="",
        sport="",
        proto="",
        query=domain,
        qclass_name="",
        qtype_name="",
        rcode_name="",
        answers=["192.168.1.1"],
        TTLs="",
    )

    assert dns.detect_young_domains(twid, flow) is expected_result
    assert dns.set_evidence.young_domain.called is expected_result


def test_extract_ips_from_dns_answers():
    dns = ModuleFactory().create_dns_analyzer_obj()
    answers = [
        "192.168.1.1",
        "2001:db8::1",
        "CNAME_example.com",
        "MX=mail.example.com",
    ]
    extracted_ips = dns.extract_ips_from_dns_answers(answers)
    assert extracted_ips == ["192.168.1.1", "2001:db8::1"]


def test_dns_misconfiguration_detection_tracks_private_ipv6_dns_server():
    dns = ModuleFactory().create_dns_analyzer_obj()
    dns.db.is_official_dns_server.return_value = True
    flow = DNS(
        starttime="1726568479.5997488",
        uid="1234",
        saddr="fd00:1::10",
        daddr="fd00:2::53",
        dport="53",
        sport="53000",
        proto="udp",
        query="example.com",
        qclass_name="",
        qtype_name="AAAA",
        rcode_name="NOERROR",
        answers=["2001:db8::1"],
        TTLs="",
    )

    assert dns.is_possible_dns_misconfiguration(flow.daddr, flow) is True

    dns.db.is_official_dns_server.assert_called_once_with("fd00:2::53")


@pytest.mark.parametrize(
    "saddr, daddr",
    [
        ("fd00:2::53", "fd00:3::53"),
        ("fd00:1::10", "fd00:3::53"),
    ],
)
def test_check_different_localnet_usage_ignores_official_dns_server(saddr, daddr):
    dns = ModuleFactory().create_dns_analyzer_obj()
    dns.set_evidence.different_localnet_usage = Mock()
    dns.db.get_local_network.return_value = "fd00:1::/64"
    dns.db.is_official_dns_server.return_value = True
    flow = DNS(
        starttime="1726568479.5997488",
        uid="1234",
        saddr=saddr,
        daddr=daddr,
        dport="53",
        sport="53",
        proto="udp",
        query="example.com",
        qclass_name="",
        qtype_name="AAAA",
        rcode_name="NOERROR",
        answers=["2001:db8::1"],
        TTLs="",
    )

    dns.check_different_localnet_usage(twid, flow)

    dns.set_evidence.different_localnet_usage.assert_not_called()


@pytest.mark.parametrize(
    "contacted_ips, other_ip, expected_result",
    [  # Testcase1: Connection exists from other IP version
        (["8.8.8.8"], ["192.168.1.2"], True),
        # Testcase2: No connection from other IP version
        (["1.1.1.1"], ["192.168.1.2"], None),
        # Testcase3: No contacted IPs from other IP version
        ([], ["192.168.1.2"], False),
        # Testcase4: No other IP version found
        (["8.8.8.8"], [], False),
    ],
)
def test_is_connection_made_by_different_version(
    contacted_ips, other_ip, expected_result
):
    dns = ModuleFactory().create_dns_analyzer_obj()
    dns.db.get_all_contacted_ips_in_profileid_twid.return_value = contacted_ips
    dns.db.get_the_other_ip_version.return_value = other_ip

    assert (
        dns.is_connection_made_by_different_version(profileid, twid, "8.8.8.8")
        is expected_result
    )


@pytest.mark.parametrize(
    "string, expected_result",
    [  # Testcase1: High entropy string
        ("qwerty123!@#$%^&*()_+", True),
        # Testcase2: Low entropy string
        ("aaaaaaaaaaaaaaaaaaaa", False),
        # Testcase3: String with spaces and special characters
        ("Hello world!", False),
    ],
)
def test_estimate_shannon_entropy(string, expected_result):
    dns = ModuleFactory().create_dns_analyzer_obj()
    dns.shannon_entropy_threshold = 4.0

    entropy = dns.estimate_shannon_entropy(string)
    assert (entropy >= dns.shannon_entropy_threshold) == expected_result


@pytest.mark.parametrize(
    "domain, answer, is_invalid",
    [
        ("example.com", "8.8.8.8", False),
        ("localhost", "127.0.0.1", False),
        ("example.com", "127.0.0.1", True),
    ],
)
def test_check_invalid_dns_answers(domain, answer, is_invalid):
    dns = ModuleFactory().create_dns_analyzer_obj()
    flow = DNS(
        starttime="1726568479.5997488",
        uid="1234",
        saddr="192.168.1.5",
        daddr="1.1.1.1",
        dport="",
        sport="",
        proto="",
        query=domain,
        qclass_name="",
        qtype_name="",
        rcode_name="",
        answers=[answer],
        TTLs="",
    )
    dns.set_evidence.invalid_dns_answer = Mock()
    dns.db.delete_dns_resolution = Mock()

    dns.check_invalid_dns_answers(twid, flow)

    if is_invalid:
        dns.set_evidence.invalid_dns_answer.assert_called_once_with(twid, flow, answer)
        dns.db.delete_dns_resolution.assert_called_once_with(answer)
    else:
        dns.set_evidence.invalid_dns_answer.assert_not_called()
        dns.db.delete_dns_resolution.assert_not_called()


@pytest.mark.parametrize(
    "domains, timestamps, expected_result",
    [
        # Testcase 1: Less than threshold, no scan
        (
            [f"{i}example.in-addr.arpa" for i in range(5)],
            arange(0, 1, 1 / 5),
            False,
        ),
        # Testcase 2: Reach threshold, scan detected within 2 seconds
        (
            [f"{i}example.in-addr.arpa" for i in range(10)],
            arange(0, 1, 1 / 10),
            True,
        ),
        # Testcase 3: Reach threshold, but scan takes longer than 2 seconds
        (
            [f"{i}example.in-addr.arpa" for i in range(10)],
            arange(0, 3, 3 / 10),
            False,
        ),
    ],
)
def test_check_dns_arpa_scan(domains, timestamps, expected_result):
    dns = ModuleFactory().create_dns_analyzer_obj()
    dns.arpa_scan_threshold = 10

    for i, (domain, ts) in enumerate(zip(domains, timestamps)):
        flow = DNS(
            starttime=ts,
            uid=f"uid_{i}",
            saddr="1.1.1.1",
            daddr="192.168.1.5",
            query=domain,
            dport="",
            sport="",
            proto="",
            qclass_name="",
            qtype_name="",
            rcode_name="",
            answers=["127.0.0.1"],
            TTLs="",
        )
        is_arpa_scan = dns.check_dns_arpa_scan(profileid, twid, flow)

    assert is_arpa_scan == expected_result


def test_check_high_entropy_dns_answers_with_call():
    dns = ModuleFactory().create_dns_analyzer_obj()
    dns.shannon_entropy_threshold = 4.0
    flow = DNS(
        starttime="1726568479.5997488",
        uid="1243",
        saddr="1.1.1.1",
        daddr="192.168.1.5",
        query="example.com",
        qclass_name="",
        qtype_name="",
        rcode_name="",
        dport="",
        sport="",
        proto="",
        answers=["A 1.2.3.4", "TXT abcdefghijklmnopqrstuvwxyz1234567890"],
        TTLs="",
    )
    expected_entropy = 4.5
    dns.estimate_shannon_entropy = Mock()
    dns.estimate_shannon_entropy.return_value = expected_entropy

    dns.set_evidence.suspicious_dns_answer = Mock()

    dns.check_high_entropy_dns_answers(twid, flow)
    dns.set_evidence.suspicious_dns_answer.assert_called_once_with(
        twid,
        flow,
        expected_entropy,
        flow.answers[1],
    )
    assert dns.estimate_shannon_entropy.call_count == 1


@pytest.mark.parametrize(
    "entropy, expected_evidence_count",
    [(5.56, 0), (5.79, 0), (5.8, 1), (6.1, 1)],
)
def test_arpa_txt_answers_need_higher_entropy(
    entropy: float, expected_evidence_count: int
) -> None:
    """
    reverse dns TXT answers often hold long device info, so they need a
    higher entropy than other answers before we set an evidence.
    """
    dns = ModuleFactory().create_dns_analyzer_obj()
    dns.shannon_entropy_threshold = 4.0
    dns.estimate_shannon_entropy = Mock(return_value=entropy)
    dns.set_evidence.suspicious_dns_answer = Mock()
    flow = DNS(
        starttime="1726568479.5997488",
        uid="arpa-txt",
        saddr="1.1.1.1",
        daddr="192.168.1.5",
        query="8.e.f.ip6.arpa",
        qclass_name="",
        qtype_name="TXT",
        rcode_name="",
        dport="53",
        sport="5353",
        proto="udp",
        answers=["TXT deviceid=483409358cca14c37ab1"],
        TTLs="",
    )

    dns.check_high_entropy_dns_answers(twid, flow)

    assert dns.set_evidence.suspicious_dns_answer.call_count == expected_evidence_count


@pytest.mark.parametrize(
    "query",
    [
        "encoded._slips._udp.local",
        "encoded._rpi-isolated-a._udp.LOCAL.",
    ],
)
def test_mdns_txt_does_not_raise_high_entropy_evidence(
    query: str,
) -> None:
    """
    .local names are used by mDNS to announce services, their TXT answers
    are encoded even when the sender isn't a multicast IP.
    """
    dns = ModuleFactory().create_dns_analyzer_obj()
    dns.shannon_entropy_threshold = 4.0
    dns.estimate_shannon_entropy = Mock(return_value=6.0)
    dns.set_evidence.suspicious_dns_answer = Mock()
    flow = DNS(
        starttime="1726568479.5997488",
        uid="mdns-flow",
        saddr="fe80::8aa2:9eff:fe5e:9342",
        daddr="ff02::fb",
        query=query,
        qclass_name="",
        qtype_name="TXT",
        rcode_name="NOERROR",
        dport="5353",
        sport="5353",
        proto="udp",
        answers=["TXT dnsaddr=/ip4/127.0.0.1/tcp/6668/p2p/QmExample"],
        TTLs="",
    )

    dns.check_high_entropy_dns_answers(twid, flow)

    dns.estimate_shannon_entropy.assert_not_called()
    dns.set_evidence.suspicious_dns_answer.assert_not_called()


@pytest.mark.parametrize(
    "saddr, answers, expected_entropy_checks",
    [
        # no TXT answer
        ("1.1.1.1", ["A 1.2.3.4", "AAAA 2001:db8::1"], 0),
        # multicast source
        ("224.0.0.251", ["TXT abcdefghijklmnopqrstuvwxyz1234567890"], 0),
        # TXT answer below the threshold
        ("1.1.1.1", ["A 1.2.3.4", "TXT aaaa"], 1),
    ],
)
def test_check_high_entropy_dns_answers_no_call(
    saddr, answers, expected_entropy_checks
):
    dns = ModuleFactory().create_dns_analyzer_obj()
    dns.shannon_entropy_threshold = 4.0
    dns.estimate_shannon_entropy = Mock(return_value=2.0)
    dns.set_evidence.suspicious_dns_answer = Mock()
    flow = DNS(
        starttime="1726568479.5997488",
        uid="1234",
        saddr=saddr,
        daddr="1.1.1.1",
        dport="",
        sport="",
        proto="",
        query="example.com",
        qclass_name="",
        qtype_name="",
        rcode_name="",
        answers=answers,
        TTLs="",
    )

    dns.check_high_entropy_dns_answers(twid, flow)

    dns.set_evidence.suspicious_dns_answer.assert_not_called()
    assert dns.estimate_shannon_entropy.call_count == expected_entropy_checks


async def test_analyze_new_flow_msg():
    dns = ModuleFactory().create_dns_analyzer_obj()
    dns.check_dns_without_connection = get_mock_coro(True)
    dns.check_high_entropy_dns_answers = Mock()
    dns.check_invalid_dns_answers = Mock()
    dns.detect_dga = Mock()
    dns.detect_young_domains = Mock()
    dns.check_dns_arpa_scan = Mock()
    flow = DNS(
        starttime="1726568479.5997488",
        uid="1234",
        saddr="192.168.1.5",
        daddr="1.1.1.1",
        dport="",
        sport="",
        proto="",
        query="example.com",
        qclass_name="",
        qtype_name="",
        rcode_name="NOERROR",
        answers=["192.168.1.1"],
        TTLs="",
    )
    message_data = {
        "flow": asdict(flow),
        "profileid": profileid,
        "twid": twid,
    }

    await dns.analyze({"channel": "new_dns", "data": json.dumps(message_data)})

    dns.check_dns_without_connection.assert_called_once()
    dns.check_high_entropy_dns_answers.assert_called_once()
    dns.check_invalid_dns_answers.assert_called_once()
    dns.detect_dga.assert_called_once()
    dns.detect_young_domains.assert_called_once()
    dns.check_dns_arpa_scan.assert_called_once()


@pytest.mark.parametrize(
    "query, rcode_name, is_whitelisted",
    [
        ("example.com", "NOERROR", False),
        ("example.com", "NXDOMAIN", True),
        ("example.in-addr.arpa", "NXDOMAIN", False),
        ("example.local", "NXDOMAIN", False),
        ("probe.invalid", "NXDOMAIN", False),
        ("_dns-sd._udp.lan", "NXDOMAIN", False),
    ],
)
def test_detect_dga_skips_lookups(query, rcode_name, is_whitelisted):
    dns = ModuleFactory().create_dns_analyzer_obj()
    dns.flowalerts.whitelist.domain_analyzer.is_whitelisted = Mock(
        return_value=is_whitelisted
    )
    dns.set_evidence.dga = Mock()
    flow = DNS(
        starttime="1726568479.5997488",
        uid=uid,
        saddr="192.168.1.5",
        daddr="1.1.1.1",
        dport="",
        sport="",
        proto="",
        query=query,
        qclass_name="",
        qtype_name="",
        rcode_name=rcode_name,
        answers=["192.168.1.1"],
        TTLs="",
    )

    assert dns.detect_dga(profileid, twid, flow) is False
    assert dns.nxdomains == {}
    dns.set_evidence.dga.assert_not_called()


@pytest.mark.parametrize(
    "queries",
    [
        ["example.com"] * 12,
        ["EXAMPLE.COM.", "example.com.lan"] * 6,
    ],
)
def test_detect_dga_counts_a_repeated_name_once(queries: list[str]) -> None:
    """
    asking for the same name again, also with other casing or with the .lan
    suffix of the local network, doesn't get us closer to a DGA evidence.
    """
    dns = ModuleFactory().create_dns_analyzer_obj()
    dns.flowalerts.whitelist.domain_analyzer.is_whitelisted = Mock(return_value=False)
    dns.set_evidence.dga = Mock()

    for index, query in enumerate(queries):
        flow = DNS(
            starttime="1726568479.5997488",
            uid=f"{uid}{index}",
            saddr="192.168.1.5",
            daddr="1.1.1.1",
            dport="",
            sport="",
            proto="",
            query=query,
            qclass_name="",
            qtype_name="",
            rcode_name="NXDOMAIN",
            answers=["192.168.1.1"],
            TTLs="",
        )
        assert dns.detect_dga(profileid, twid, flow) is False

    counted_names = dns.nxdomains[f"{profileid}_{twid}"][0]
    assert counted_names == ["example.com"]
    dns.set_evidence.dga.assert_not_called()


def test_detect_dga_realerts_only_for_new_distinct_names() -> None:
    """
    the first evidence needs 10 different names, the next one needs 5 more
    in the same timewindow.
    """
    dns = ModuleFactory().create_dns_analyzer_obj()
    dns.flowalerts.whitelist.domain_analyzer.is_whitelisted = Mock(return_value=False)
    dns.set_evidence.dga = Mock()
    uids = [f"{uid}{index}" for index in range(15)]

    for index, flow_uid in enumerate(uids):
        flow = DNS(
            starttime="1726568479.5997488",
            uid=flow_uid,
            saddr="1.1.1.1",
            daddr="192.168.1.5",
            query=f"new{index}.example.com",
            qclass_name="",
            qtype_name="A",
            rcode_name="NXDOMAIN",
            dport="53",
            sport="12345",
            proto="udp",
            answers=[""],
            TTLs="",
        )
        assert dns.detect_dga(profileid, twid, flow) is (index in (9, 14))

    evidence_calls = dns.set_evidence.dga.call_args_list
    assert [call.args[2] for call in evidence_calls] == [10, 15]
    assert [call.args[3] for call in evidence_calls] == [uids[:10], uids]

    # asking for a reported name again doesn't count
    assert dns.detect_dga(profileid, twid, flow) is False
    assert len(dns.nxdomains[f"{profileid}_{twid}"][0]) == 15


def test_closing_a_timewindow_forgets_only_its_failed_names() -> None:
    """
    the msg goes through flow_alerts, the same way slips sends it when a
    timewindow closes.
    """
    dns = ModuleFactory().create_dns_analyzer_obj()
    dns.pre_analyze = Mock()
    flowalerts = dns.flowalerts
    flowalerts.dns = dns
    dns.nxdomains = {
        "profile_192.168.1.5_timewindow1": (["a.com"], ["uid1"]),
        "profile_192.168.1.5_timewindow2": (["b.com"], ["uid2"]),
    }
    closed_tw_msg = {
        "channel": "tw_closed",
        "data": json.dumps(
            {"text": "profile_192.168.1.5_timewindow1", "version": "1"}
        ),
    }
    flowalerts.get_msg = lambda channel: (
        closed_tw_msg if channel == "tw_closed" else None
    )

    async def run_one_loop() -> None:
        with patch(
            "modules.flow_alerts.flow_alerts.utils.drop_root_privs_permanently"
        ):
            flowalerts.pre_main()
        await flowalerts.main()
        await asyncio.gather(*flowalerts.tasks)

    asyncio.run(run_one_loop())

    assert list(dns.nxdomains) == ["profile_192.168.1.5_timewindow2"]


def get_dns_obj():
    dns = ModuleFactory().create_dns_analyzer_obj()
    dns.should_detect_dns_without_conn = Mock(return_value=True)
    dns.is_any_flow_answer_contacted = Mock(return_value=False)
    dns.pending_dns_without_conn = Mock()
    dns.set_evidence = Mock()
    return dns


@pytest.mark.parametrize(
    "should_detect, is_timeout_reached, is_answer_contacted",
    [
        # the flow is excluded
        (False, True, False),
        # slips just started on an interface
        (True, False, False),
        # one of the answers was contacted
        (True, True, True),
    ],
)
async def test_check_dns_without_connection_no_evidence(
    should_detect, is_timeout_reached, is_answer_contacted
):
    dns = get_dns_obj()
    dns.should_detect_dns_without_conn.return_value = should_detect
    dns.is_any_flow_answer_contacted.return_value = is_answer_contacted

    with patch(
        "modules.flow_alerts.dns.has_interface_timeout_reached",
        return_value=is_timeout_reached,
    ):
        result = await dns.check_dns_without_connection(
            "profileid", "twid", "flow", waited_for_the_conn=True
        )

    assert result is False
    dns.set_evidence.dns_without_conn.assert_not_called()


async def test_check_dns_without_connection_waited_for_the_conn_false():
    dns = get_dns_obj()

    with patch(
        "modules.flow_alerts.dns.has_interface_timeout_reached",
        return_value=True,
    ):
        result = await dns.check_dns_without_connection(
            "profileid", "twid", "flow", waited_for_the_conn=False
        )

    assert result is False
    dns.pending_dns_without_conn.put.assert_called_once_with(
        ("profileid", "twid", "flow")
    )


async def test_check_dns_without_connection_waited_for_the_conn_true():
    dns = get_dns_obj()

    with patch(
        "modules.flow_alerts.dns.has_interface_timeout_reached",
        return_value=True,
    ):
        result = await dns.check_dns_without_connection(
            "profileid", "twid", "flow", waited_for_the_conn=True
        )

    assert result is True
    dns.set_evidence.dns_without_conn.assert_called_once_with("twid", "flow")


def test_check_dns_without_connection_timeout_empty_queue():
    """Test that the method does nothing when the queue is empty."""
    dns = ModuleFactory().create_dns_analyzer_obj()
    # to loop once only
    dns.flowalerts.should_stop = Mock(side_effect=[False, True])
    dns.stop_event.is_set = Mock(side_effect=[False, True])

    dns.pending_dns_without_conn.empty = Mock(return_value=True)
    dns.check_pending_flows_timeout = Mock()
    dns.check_dns_without_connection_timeout()
    dns.check_pending_flows_timeout.assert_not_called()


def test_check_dns_without_connection_timeout_flow_processing():
    """Test that the method processes flows correctly."""
    dns = ModuleFactory().create_dns_analyzer_obj()
    dns.flowalerts.should_stop = Mock(side_effect=[False, True])  # to loop
    # once
    mock_flow = DNS(
        starttime="1726568479.5997488",
        uid="1234",
        saddr="",
        daddr="",
        query="",
        qclass_name="",
        qtype_name="",
        dport="",
        sport="",
        proto="",
        rcode_name="",
        answers="",
        TTLs="",
    )
    dns_flow_to_check = DNS(
        starttime="1726570879.5997488",
        uid="1234",
        saddr="",
        daddr="",
        query="",
        qclass_name="",
        dport="",
        sport="",
        proto="",
        qtype_name="",
        rcode_name="",
        answers="",
        TTLs="",
    )
    flow_info_to_check = ("profileid", "twid", dns_flow_to_check)

    dns.pending_dns_without_conn.put(flow_info_to_check)
    dns.get_dns_flow_from_queue = Mock(return_value=mock_flow)

    dns.check_dns_without_connection_timeout()
    # since it didnt pass, the flow should be put back to queue
    assert dns.pending_dns_without_conn.qsize() == 1
    assert dns.pending_dns_without_conn.get() == flow_info_to_check


def test_check_dns_without_connection_timeout_keyboard_interrupt():
    """Test that the method handles KeyboardInterrupt gracefully."""
    dns = ModuleFactory().create_dns_analyzer_obj()
    # Simulate a KeyboardInterrupt
    dns.get_dns_flow_from_queue = Mock(side_effect=KeyboardInterrupt)
    dns.check_dns_without_connection_timeout()
    # just checking that it doesnt raise an exception
    assert True


def test_check_pending_flows_timeout():
    reference_flow = DNS(
        starttime="1726568479.5997488",
        uid="1234",
        saddr="",
        daddr="",
        query="",
        qclass_name="",
        dport="",
        sport="",
        proto="",
        qtype_name="",
        rcode_name="",
        answers="",
        TTLs="",
    )

    # This will be 10 mins after the reference_flow
    dns_flow_to_check = DNS(
        starttime="1726570879.5997488",
        uid="5678",
        saddr="",
        daddr="",
        query="",
        qclass_name="",
        dport="",
        sport="",
        proto="",
        qtype_name="",
        rcode_name="",
        answers="",
        TTLs="",
    )
    dns = ModuleFactory().create_dns_analyzer_obj()
    dns.check_dns_without_connection = Mock()
    dns.pending_dns_without_conn.put(("profile5678", "twid_123", dns_flow_to_check))

    with patch(
        "slips_files.common.slips_utils.utils.get_time_diff", return_value=10
    ) as mock_time_diff:
        back_to_queue = dns.check_pending_flows_timeout(reference_flow)
        mock_time_diff.assert_called_once_with(
            dns_flow_to_check.starttime, reference_flow.starttime, "minutes"
        )

    dns.check_dns_without_connection.assert_called_once_with(
        "profile5678", "twid_123", dns_flow_to_check, waited_for_the_conn=False
    )
    assert back_to_queue == []


def test_shutdown_drains_thread_queue() -> None:
    """
    dns lookups still waiting for their connection are checked before we
    shut down.
    """
    dns = ModuleFactory().create_dns_analyzer_obj()
    dns.dns_without_connection_timeout_checker_thread = Mock()
    dns.dns_without_connection_timeout_checker_thread.is_alive.return_value = False
    dns.check_dns_without_connection = Mock()
    flow = Mock()
    dns.pending_dns_without_conn.put(("profile_1", "timewindow1", flow))

    dns.shutdown_gracefully()

    assert dns.stop_event.is_set()
    assert dns.pending_dns_without_conn.empty()
    dns.check_dns_without_connection.assert_called_once_with(
        "profile_1", "timewindow1", flow, waited_for_the_conn=True
    )
