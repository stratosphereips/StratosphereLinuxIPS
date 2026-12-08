# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only

import pytest
from slips_files.core.structures.evidence import (
    ThreatLevel,
    EvidenceType,
    Direction,
    Evidence,
)
from slips_files.core.flows.zeek import (
    DNS,
    Software,
    Conn,
    SSL,
    Notice,
    Tunnel,
    SMTP,
)
from tests.module_factory import ModuleFactory


@pytest.mark.parametrize(
    "answers, expected_evidence_count",
    [
        # one for each answer and one for the source
        (["192.168.0.2", "192.168.0.3"], 3),
        # no answers, only the source
        ([], 1),
    ],
)
def test_young_domain(answers, expected_evidence_count):
    set_ev = ModuleFactory().create_set_evidence_helper()
    flow = DNS(
        starttime="1726655400.0",
        uid="1234",
        saddr="192.168.1.2",
        daddr="1.1.1.1",
        query="example.com",
        qclass_name="",
        qtype_name="",
        dport="",
        sport="",
        proto="",
        rcode_name="",
        answers=answers,
        TTLs="",
    )
    set_ev.young_domain("timewindow1", flow, 10, answers)
    assert set_ev.db.set_evidence.call_count == expected_evidence_count


@pytest.mark.parametrize(
    "role, expected_description",
    [
        ("SSH::CLIENT", "SSH client version changing from 7.2 to 8.0"),
        ("SSH::SERVER", "SSH server version changing from 7.2 to 8.0"),
    ],
)
def test_multiple_ssh_versions(role, expected_description):
    set_ev = ModuleFactory().create_set_evidence_helper()
    flow = Software(
        starttime="2023-05-06T12:00:00Z",
        uid="",
        saddr="192.168.0.1",
        sport=22,
        software="",
        unparsed_version="",
        version_major="8",
        version_minor="0",
    )
    set_ev.multiple_ssh_versions(
        flow,
        cached_versions="7.2",
        current_versions="8.0",
        twid="timewindow2",
        uids=["unique_id1", "unique_id2"],
        role=role,
    )

    assert set_ev.db.set_evidence.call_count == 1
    args, _ = set_ev.db.set_evidence.call_args
    evidence = args[0]
    assert evidence.evidence_type == EvidenceType.MULTIPLE_SSH_VERSIONS
    assert evidence.attacker.value == flow.saddr
    assert evidence.threat_level == ThreatLevel.MEDIUM
    assert evidence.profile.ip == flow.saddr
    assert evidence.timewindow.number == 2
    assert sorted(evidence.uid) == sorted(["unique_id1", "unique_id2"])
    assert evidence.description == expected_description


@pytest.mark.parametrize(
    "saddr, daddr, dport, proto, outside",
    [
        ("10.0.0.1", "192.168.0.1", "80", "udp", "srcip"),
        ("192.168.0.1", "10.0.0.1", "0", "arp", "dstip"),
        ("192.168.0.1", "10.0.0.1", "443", "tcp", "dstip"),
        ("10.0.0.1", "10.0.0.2", "0", "icmp", "both"),
    ],
)
def test_different_localnet_usage(
    saddr: str,
    daddr: str,
    dport: str,
    proto: str,
    outside: str,
) -> None:
    """
    both hosts get an evidence linked to the other one. the source is always
    high and the destination info, whichever of them is outside the network.

    Parameters:
        saddr: IP that started the connection.
        daddr: IP that received it.
        dport: destination port, or the ICMP code.
        proto: protocol of the flow.
        outside: which IPs are outside the local network.
    """
    set_ev = ModuleFactory().create_set_evidence_helper()
    set_ev.db.get_local_network.return_value = "192.168.0.0/16"
    flow = Conn(
        starttime="1726249372.312124",
        uid="123",
        saddr=saddr,
        daddr=daddr,
        dur=1,
        proto=proto,
        appproto="",
        sport="0",
        dport=dport,
        spkts=0,
        dpkts=0,
        sbytes=0,
        dbytes=0,
        smac="",
        dmac="",
        state="Established",
        history="",
    )

    set_ev.different_localnet_usage("timewindow3", flow, ip_outside_localnet=outside)

    evidence_list = [call.args[0] for call in set_ev.db.set_evidence.call_args_list]
    assert len(evidence_list) == 2
    for evidence, host, direction, other, other_direction, level in (
        (
            evidence_list[0],
            saddr,
            Direction.SRC,
            daddr,
            Direction.DST,
            ThreatLevel.HIGH,
        ),
        (
            evidence_list[1],
            daddr,
            Direction.DST,
            saddr,
            Direction.SRC,
            ThreatLevel.INFO,
        ),
    ):
        assert evidence.evidence_type == EvidenceType.DIFFERENT_LOCALNET
        assert evidence.profile.ip == evidence.attacker.value == host
        assert evidence.attacker.direction == direction
        assert evidence.victim.value == other
        assert evidence.victim.direction == other_direction
        assert evidence.threat_level == level
        assert evidence.timewindow.number == 3
        assert evidence.uid == [flow.uid]
        assert "outside the local network 192.168.0.0/16" in evidence.description
    assert evidence_list[0].rel_id == [evidence_list[1].id]
    assert evidence_list[1].rel_id == [evidence_list[0].id]


def test_set_tls_provider_impersonation_evidence() -> None:
    """
    the server that sent the certificate is the attacker, and the old
    INCOMPATIBLE_CN name still points to this evidence type.
    """
    set_ev = ModuleFactory().create_set_evidence_helper()
    flow = SSL(
        starttime="1726593782.8840969",
        uid="123",
        saddr="192.168.1.5",
        daddr="8.8.8.8",
        version="",
        sport="",
        dport="",
        cipher="",
        resumed="",
        established="",
        cert_chain_fuids="",
        client_cert_chain_fuids="",
        subject="",
        issuer="",
        validation_status="",
        curve="",
        server_name="x.com",
        ja3="",
        ja3s="",
        is_DoH="",
    )
    set_ev.set_tls_provider_impersonation_evidence("timewindow1", flow, "google")

    assert set_ev.db.set_evidence.call_count == 1
    args, _ = set_ev.db.set_evidence.call_args
    evidence = args[0]
    assert evidence.evidence_type.name == "TLS_PROVIDER_IMPERSONATION"
    assert evidence.attacker.value == flow.daddr
    assert evidence.attacker.direction == Direction.DST
    assert evidence.victim.value == flow.saddr
    assert evidence.victim.direction == Direction.SRC
    assert evidence.threat_level == ThreatLevel.HIGH
    assert evidence.profile.ip == flow.daddr
    assert evidence.timewindow.number == 1
    assert evidence.uid == [flow.uid]
    assert evidence.confidence == 0.9
    assert "Suspected TLS provider impersonation" in evidence.description
    assert "Google" in evidence.description
    assert flow.daddr in evidence.description
    assert flow.saddr in evidence.description
    assert evidence.detection_details["claimed_provider"] == "google"
    assert EvidenceType["INCOMPATIBLE_CN"] is EvidenceType.TLS_PROVIDER_IMPERSONATION


@pytest.mark.parametrize(
    "nxdomains, expected_confidence",
    [  # Testcase 1: Exactly at the threshold
        (100, 1.00),
        # Testcase 2: Above the threshold
        (150, 1.00),
        # Testcase 3: Below the threshold
        (50, 0.5),
    ],
)
def test_dga(nxdomains, expected_confidence):
    """Testing the DGA method with different nxdomains values."""
    set_ev = ModuleFactory().create_set_evidence_helper()
    flow = DNS(
        starttime="1726568479.5997488",
        uid="1234",
        saddr="192.168.1.5",
        daddr="1.1.1.1",
        query="google.com",
        qclass_name="",
        dport="",
        sport="",
        proto="",
        qtype_name="",
        rcode_name="",
        answers=["1.1.11.1"],
        TTLs="",
    )
    set_ev.dga("timewindow2", flow, nxdomains, ["1234"])

    assert set_ev.db.set_evidence.call_count == 1
    args, _ = set_ev.db.set_evidence.call_args
    evidence = args[0]
    assert evidence.evidence_type == EvidenceType.DGA_NXDOMAINS
    assert evidence.attacker.value == flow.saddr
    assert evidence.threat_level == ThreatLevel.HIGH
    assert evidence.profile.ip == flow.saddr
    assert evidence.timewindow.number == 2
    assert evidence.uid == ["1234"]
    assert evidence.confidence == expected_confidence
    assert evidence.description.endswith("Possible DGA or domain scanning.")


def test_pastebin_download():
    set_ev = ModuleFactory().create_set_evidence_helper()
    flow = SSL(
        starttime="1726593782.8840969",
        uid="123",
        saddr="192.168.1.5",
        daddr="1.1.1.1",
        version="",
        sport="",
        dport="",
        cipher="",
        resumed="",
        established="",
        cert_chain_fuids="",
        client_cert_chain_fuids="",
        subject="",
        issuer="",
        validation_status="",
        curve="",
        server_name="",
        ja3="",
        ja3s="",
        is_DoH="",
    )
    result = set_ev.pastebin_download("timewindow2", flow, 1024 * 1024)
    assert result is True

    assert set_ev.db.set_evidence.call_count == 1
    args, _ = set_ev.db.set_evidence.call_args
    evidence = args[0]
    assert evidence.evidence_type == EvidenceType.PASTEBIN_DOWNLOAD
    assert evidence.attacker.value == flow.saddr
    assert evidence.threat_level == ThreatLevel.INFO
    assert evidence.profile.ip == flow.saddr
    assert evidence.timewindow.number == 2
    assert evidence.uid == [flow.uid]
    assert evidence.confidence == 1.0
    assert evidence.description == (
        "A downloaded file from pastebin.com. size: 1.048576 MBs"
    )


def test_dns_without_conn():
    set_ev = ModuleFactory().create_set_evidence_helper()
    flow = DNS(
        starttime="1726655400.0",
        uid="1234",
        saddr="192.168.0.1",
        daddr="1.1.1.1",
        query="example.com",
        qclass_name="",
        qtype_name="",
        dport="",
        sport="",
        proto="",
        rcode_name="",
        answers="",
        TTLs="",
    )
    set_ev.dns_without_conn("timewindow1", flow)

    assert set_ev.db.set_evidence.call_count == 1
    args, _ = set_ev.db.set_evidence.call_args
    evidence = args[0]
    assert evidence.evidence_type == EvidenceType.DNS_WITHOUT_CONNECTION
    assert evidence.attacker.value == flow.saddr
    assert evidence.victim.value == flow.query
    assert evidence.threat_level == ThreatLevel.INFO
    assert evidence.profile.ip == flow.saddr
    assert evidence.timewindow.number == 1
    assert evidence.uid == [flow.uid]
    assert evidence.confidence == 0.8


def test_dns_arpa_scan():
    """Testing the dns_arpa_scan method."""
    set_ev = ModuleFactory().create_set_evidence_helper()
    flow = DNS(
        starttime="1726568479.5997488",
        uid="1234",
        saddr="192.168.0.1",
        daddr="192.168.5.70",
        dport="",
        sport="",
        proto="",
        query="",
        qclass_name="",
        qtype_name="",
        rcode_name="",
        answers="",
        TTLs="",
    )
    result = set_ev.dns_arpa_scan(
        "timewindow2",
        flow,
        150,
        [flow.uid],
    )
    assert result is True
    assert set_ev.db.set_evidence.call_count == 1
    args, _ = set_ev.db.set_evidence.call_args
    evidence = args[0]
    assert evidence.evidence_type == EvidenceType.DNS_ARPA_SCAN
    assert evidence.attacker.value == flow.saddr
    assert evidence.threat_level == ThreatLevel.MEDIUM
    assert evidence.profile.ip == flow.saddr
    assert evidence.timewindow.number == 2
    assert evidence.uid == [flow.uid]
    assert evidence.confidence == 0.7


def test_pw_guessing():
    """Testing the pw_guessing method."""
    set_ev = ModuleFactory().create_set_evidence_helper()
    flow = Notice(
        starttime="1726655400.0",
        saddr="192.168.0.1",
        daddr="1.1.1.1",
        sport="",
        dport="",
        note="",
        msg="192.168.0.1 appears to be guessing "
        "SSH passwords (seen in 30 connections)",
        scanned_port="",
        dst="",
        scanning_ip="",
        uid="",
    )
    set_ev.pw_guessing("timewindow2", flow)

    assert set_ev.db.set_evidence.call_count == 1
    args, _ = set_ev.db.set_evidence.call_args
    evidence = args[0]
    assert evidence.evidence_type == EvidenceType.PASSWORD_GUESSING
    assert evidence.attacker.value == flow.saddr
    assert evidence.threat_level == ThreatLevel.HIGH
    assert evidence.profile.ip == flow.saddr
    assert evidence.timewindow.number == 2
    assert evidence.uid == [flow.uid]


def test_horizontal_portscan():
    """Testing the horizontal_portscan method."""
    msg = "Seen at least 10 unique hosts scanned on 80/tcp"
    set_ev = ModuleFactory().create_set_evidence_helper()
    flow = Notice(
        starttime="1726655400.0",
        saddr="192.168.0.1",
        daddr="1.1.1.1",
        sport="",
        dport="",
        note="",
        msg=msg,
        scanned_port="",
        dst="",
        scanning_ip="",
        uid="",
    )
    set_ev.horizontal_portscan(f"profile_{flow.saddr}", "timewindow3", flow)
    assert set_ev.db.set_evidence.call_count == 1
    args, _ = set_ev.db.set_evidence.call_args
    evidence = args[0]
    assert evidence.evidence_type == EvidenceType.HORIZONTAL_PORT_SCAN
    assert evidence.attacker.value == flow.saddr
    assert evidence.threat_level == ThreatLevel.HIGH
    assert evidence.profile.ip == flow.saddr
    assert evidence.timewindow.number == 3
    assert evidence.uid == [flow.uid]


def test_gre_tunnel():
    """Testing the GRE_tunnel method."""
    set_evidence_helper = ModuleFactory().create_set_evidence_helper()
    flow = Tunnel(
        starttime="",
        uid="",
        saddr="192.168.0.1",
        daddr="10.0.0.1",
        sport="",
        dport="",
        tunnel_type="",
        action="TUNNEL",
    )
    set_evidence_helper.gre_tunnel("timewindow1", flow)

    assert set_evidence_helper.db.set_evidence.call_count == 1
    args, _ = set_evidence_helper.db.set_evidence.call_args
    evidence = args[0]
    assert evidence.evidence_type == EvidenceType.GRE_TUNNEL
    assert evidence.attacker.value == flow.saddr
    assert evidence.victim.value == "10.0.0.1"
    assert evidence.threat_level == ThreatLevel.LOW
    assert evidence.profile.ip == flow.saddr
    assert evidence.timewindow.number == 1
    assert evidence.uid == [flow.uid]


def test_ssh_successful():
    set_ev = ModuleFactory().create_set_evidence_helper()
    set_ev.ssh_successful(
        twid="timewindow7",
        saddr="192.168.0.1",
        daddr="10.0.0.1",
        size=1024,
        uid="unique_id_1",
        timestamp="2023-05-06T12:00:00Z",
        by="Zeek",
    )

    assert set_ev.db.set_evidence.call_count == 1
    args, _ = set_ev.db.set_evidence.call_args
    evidence = args[0]
    assert evidence.evidence_type == EvidenceType.SSH_SUCCESSFUL
    assert evidence.attacker.value == "192.168.0.1"
    assert evidence.victim.value == "10.0.0.1"
    assert evidence.threat_level == ThreatLevel.INFO
    assert evidence.confidence == 0.8
    assert evidence.profile.ip == "192.168.0.1"
    assert evidence.timewindow.number == 7
    assert evidence.uid == ["unique_id_1"]
    assert evidence.description == (
        "SSH successful to IP 10.0.0.1. From IP 192.168.0.1. "
        "Sent bytes: 1024. Detection model Zeek. Confidence 0.8"
    )


@pytest.mark.parametrize(
    "daddr, uid, server_name, saddr, ",
    [
        # Testcase 1: Basic case with server name
        (
            "10.0.0.1",
            "unique_id_1",
            "example.com",
            "192.168.0.1",
        ),
        # Testcase 2: Empty server name
        (
            "10.0.0.3",
            "unique_id_3",
            "",
            "192.168.0.3",
        ),
    ],
)
def test_self_signed_certificates(
    daddr,
    uid,
    server_name,
    saddr,
):
    """Testing the self_signed_certificates method."""
    set_ev = ModuleFactory().create_set_evidence_helper()
    flow = SSL(
        starttime="1726655400.0",
        uid="1234",
        saddr=saddr,
        daddr=daddr,
        version="",
        sport="",
        dport="",
        cipher="",
        resumed="",
        established="",
        cert_chain_fuids="",
        client_cert_chain_fuids="",
        subject="",
        issuer="",
        validation_status="",
        curve="",
        server_name=server_name,
        ja3="",
        ja3s="",
        is_DoH="",
    )
    set_ev.self_signed_certificates("timewindow1", flow)
    assert set_ev.db.set_evidence.call_count == 2
    call_args, _ = set_ev.db.set_evidence.call_args_list[0]
    evidence = call_args[0]
    assert evidence.evidence_type == EvidenceType.SELF_SIGNED_CERTIFICATE
    assert evidence.attacker.value == flow.saddr
    assert evidence.threat_level == ThreatLevel.LOW
    assert evidence.confidence == 0.5
    assert evidence.profile.ip == flow.saddr
    assert evidence.timewindow.number == 1


def test_suspicious_dns_answer():
    set_ev = ModuleFactory().create_set_evidence_helper()
    flow = DNS(
        starttime="1726655400.0",
        uid="1234",
        saddr="192.168.0.1",
        daddr="10.0.0.1",
        query="example.com",
        qclass_name="",
        qtype_name="",
        dport="",
        sport="",
        proto="",
        rcode_name="",
        answers="aBcDeFgHiJkLmNoPqRsTuVwXyZ",
        TTLs="",
    )
    set_ev.suspicious_dns_answer(
        twid="timewindow4",
        flow=flow,
        entropy=4.5,
        sus_answer=flow.answers,
    )

    assert set_ev.db.set_evidence.call_count == 2
    expected_attackers = (
        (flow.daddr, ThreatLevel.MEDIUM),
        (flow.saddr, ThreatLevel.LOW),
    )
    for call, (attacker_ip, threat_level) in zip(
        set_ev.db.set_evidence.call_args_list, expected_attackers
    ):
        evidence = call.args[0]
        assert evidence.evidence_type == EvidenceType.HIGH_ENTROPY_DNS_ANSWER
        assert evidence.attacker.value == attacker_ip
        assert evidence.threat_level == threat_level
        assert evidence.confidence == 0.6
        assert evidence.profile.ip == attacker_ip
        assert evidence.timewindow.number == 4
        assert evidence.uid == [flow.uid]


def test_invalid_dns_answer():
    set_ev = ModuleFactory().create_set_evidence_helper()
    flow = DNS(
        starttime="1726655400.0",
        uid="1234",
        saddr="192.168.1.2",
        daddr="1.1.1.1",
        query="example.com",
        qclass_name="",
        qtype_name="",
        dport="",
        sport="",
        proto="",
        rcode_name="",
        answers="127.0.0.1",
        TTLs="",
    )
    set_ev.invalid_dns_answer(
        twid="timewindow5",
        flow=flow,
        invalid_answer="127.0.0.1",
    )

    assert set_ev.db.set_evidence.call_count == 1
    args, _ = set_ev.db.set_evidence.call_args
    evidence = args[0]
    assert evidence.evidence_type == EvidenceType.INVALID_DNS_RESOLUTION
    assert evidence.attacker.value == flow.saddr
    assert evidence.threat_level == ThreatLevel.INFO
    assert evidence.confidence == 0.8
    assert evidence.profile.ip == flow.saddr
    assert evidence.timewindow.number == 5
    assert evidence.uid == [flow.uid]
    assert evidence.description == (
        "Invalid DNS answer. The DNS query example.com was resolved to the "
        "private IP: 127.0.0.1"
    )


def test_malicious_ja3s():
    malicious_ja3_dict = {
        "e7d705a3286e19ea42f587b344ee6865": '{"threat_level": "high", '
        '"description": "Potential malware", "tags": "malware"}',
    }
    flow = SSL(
        starttime="1726593782.8840969",
        uid="123",
        saddr="192.168.1.5",
        daddr="1.1.1.1",
        version="",
        sport="",
        dport="",
        cipher="",
        resumed="",
        established="",
        cert_chain_fuids="",
        client_cert_chain_fuids="",
        subject="",
        issuer="",
        validation_status="",
        curve="",
        server_name="",
        ja3="",
        ja3s="e7d705a3286e19ea42f587b344ee6865",
        is_DoH="",
    )
    set_ev = ModuleFactory().create_set_evidence_helper()
    set_ev.malicious_ja3s(
        twid="timewindow9",
        flow=flow,
        malicious_ja3_dict=malicious_ja3_dict,
    )

    assert set_ev.db.set_evidence.call_count == 2
    call_args_list = set_ev.db.set_evidence.call_args_list
    server_evidence: Evidence = call_args_list[0][0][0]
    client_evidence: Evidence = call_args_list[1][0][0]
    assert server_evidence.attacker.value == flow.daddr
    assert server_evidence.threat_level == ThreatLevel.HIGH
    assert client_evidence.attacker.value == flow.saddr
    assert client_evidence.threat_level == ThreatLevel.LOW


@pytest.mark.parametrize(
    "attacker_ip, threat_level, description, tags, ja3",
    [
        (  # Test case 1: High threat level with description and tags
            "192.168.0.1",
            ThreatLevel.HIGH,
            "Potential malware",
            "malware",
            "e7d705a3286e19ea42f587b344ee6865",
        ),
        (  # Test case 2: Medium threat level with description and no tags
            "192.168.0.1",
            ThreatLevel.MEDIUM,
            "Suspicious activity",
            "",
            "6734f37431670b3ab4292b8f60f29984",
        ),
    ],
)
def test_malicious_ja3(attacker_ip, threat_level, description, tags, ja3):
    """Testing the malicious_ja3 method."""
    malicious_ja3_dict = {
        "e7d705a3286e19ea42f587b344ee6865": '{"threat_level": "high", '
        '"description": "Potential malware", '
        '"tags": "malware"}',
        "6734f37431670b3ab4292b8f60f29984": '{"threat_level": "medium", '
        '"description": "Suspicious activity", '
        '"tags": ""}',
    }
    flow = SSL(
        starttime="1726593782.8840969",
        uid="123",
        saddr=attacker_ip,
        daddr="1.1.1.1",
        version="",
        sport="",
        dport="",
        cipher="",
        resumed="",
        established="",
        cert_chain_fuids="",
        client_cert_chain_fuids="",
        subject="",
        issuer="",
        validation_status="",
        curve="",
        server_name="",
        ja3=ja3,
        ja3s="",
        is_DoH="",
    )
    set_ev = ModuleFactory().create_set_evidence_helper()
    set_ev.db.get_ip_identification.return_value = ""
    set_ev.malicious_ja3(
        twid="timewindow10",
        flow=flow,
        malicious_ja3_dict=malicious_ja3_dict,
    )

    assert set_ev.db.set_evidence.call_count == 1
    args, _ = set_ev.db.set_evidence.call_args
    evidence = args[0]
    assert evidence.evidence_type == EvidenceType.MALICIOUS_JA3
    assert evidence.attacker.value == attacker_ip
    assert evidence.victim.value == flow.daddr
    assert evidence.threat_level == threat_level
    assert evidence.profile.ip == attacker_ip
    assert evidence.timewindow.number == 10
    assert evidence.uid == [flow.uid]
    expected_description = (
        f"Malicious JA3: {ja3} "
        f"from source address {attacker_ip} to {flow.daddr}. "
        f"description: {description}."
    )
    if tags:
        expected_description += f" tags: {tags}"

    assert evidence.description == expected_description


def test_bad_smtp_login():
    set_ev = ModuleFactory().create_set_evidence_helper()
    flow = SMTP(
        starttime="1726655400.0",
        uid="unique_id1",
        saddr="192.168.0.1",
        daddr="10.0.0.1",
        sport="2525",
        dport="25",
        last_reply="",
    )
    set_ev.bad_smtp_login(twid="timewindow12", flow=flow)
    assert set_ev.db.set_evidence.call_count == 1
    args, _ = set_ev.db.set_evidence.call_args
    evidence = args[0]
    assert evidence.evidence_type == EvidenceType.BAD_SMTP_LOGIN
    assert evidence.attacker.value == flow.saddr
    assert evidence.victim.value == flow.daddr
    assert evidence.threat_level == ThreatLevel.HIGH
    assert evidence.profile.ip == flow.saddr
    assert evidence.timewindow.number == 12
    assert evidence.uid == [flow.uid]


def test_smtp_bruteforce():
    set_ev = ModuleFactory().create_set_evidence_helper()
    uids = ["uid1", "uid2", "uid3"]
    flow = SMTP(
        starttime="1726655400.0",
        uid=uids,
        saddr="192.168.0.1",
        daddr="10.0.0.1",
        sport="2525",
        dport="25",
        last_reply="",
    )
    set_ev.smtp_bruteforce(
        flow=flow,
        twid="timewindow14",
        smtp_bruteforce_threshold=15,
        uids=uids,
    )
    assert set_ev.db.set_evidence.call_count == 1
    args, _ = set_ev.db.set_evidence.call_args
    evidence = args[0]
    assert evidence.evidence_type == EvidenceType.SMTP_LOGIN_BRUTEFORCE
    assert evidence.attacker.value == flow.saddr
    assert evidence.victim.value == flow.daddr
    assert evidence.threat_level == ThreatLevel.HIGH
    assert evidence.profile.ip == flow.saddr
    assert evidence.timewindow.number == 14
    assert sorted(evidence.uid) == sorted(uids)


@pytest.mark.parametrize(
    "ssl_flow, ssl_info_from_db, " "expected_threat_levels, expected_descriptions",
    [
        (
            {  # Test case 1: Basic malicious SSL with high threat level
                "daddr": "10.0.0.1",
                "saddr": "192.168.0.1",
            },
            '{"tags": "malware", "description": "Potential malware",'
            ' "threat_level": "high"}',
            [ThreatLevel.HIGH, ThreatLevel.LOW],
            [
                "Malicious SSL certificate to server 10.0.0.1. "
                "description: Potential malware malware",
                "Malicious SSL certificate to server 10.0.0.1. "
                "description: Potential malware malware",
            ],
        ),
        (
            {  # Test case 2: Malicious SSL with no tags
                "daddr": "10.0.0.3",
                "saddr": "192.168.0.3",
            },
            '{"tags": "", "description": "No information available", '
            '"threat_level": "low"}',
            [ThreatLevel.LOW, ThreatLevel.LOW],
            [
                "Malicious SSL certificate to server 10.0.0.3. "
                "description: No information available ",
                "Malicious SSL certificate to server 10.0.0.3. "
                "description: No information available ",
            ],
        ),
    ],
)
def test_malicious_ssl(
    ssl_flow,
    ssl_info_from_db,
    expected_threat_levels,
    expected_descriptions,
):
    """Testing the malicious_ssl method with parametrization
    and mocking for get_ip_identification."""
    set_ev = ModuleFactory().create_set_evidence_helper()
    flow = SSL(
        starttime="1726593782.8840969",
        uid="1234",
        saddr=ssl_flow["saddr"],
        daddr=ssl_flow["daddr"],
        version="",
        sport="",
        dport="",
        cipher="",
        resumed="",
        established="",
        cert_chain_fuids="",
        client_cert_chain_fuids="",
        subject="",
        issuer="",
        validation_status="",
        curve="",
        server_name="",
        ja3="",
        ja3s="",
        is_DoH="",
    )
    set_ev.db.get_ip_identification.return_value = ""
    set_ev.malicious_ssl(
        twid="timewindow1", flow=flow, ssl_info_from_db=ssl_info_from_db
    )

    assert set_ev.db.set_evidence.call_count == 2
    for i, (args, _) in enumerate(set_ev.db.set_evidence.call_args_list):
        evidence = args[0]
        assert evidence.threat_level == expected_threat_levels[i]
        assert evidence.description == expected_descriptions[i]


def test_doh():
    set_ev = ModuleFactory().create_set_evidence_helper()
    flow = SSL(
        starttime="1726593782.8840969",
        uid="1234",
        saddr="192.168.0.1",
        daddr="8.8.8.8",
        version="",
        sport="",
        dport="",
        cipher="",
        resumed="",
        established="",
        cert_chain_fuids="",
        client_cert_chain_fuids="",
        subject="",
        issuer="",
        validation_status="",
        curve="",
        server_name="",
        ja3="",
        ja3s="",
        is_DoH="",
    )
    set_ev.doh(twid="timewindow1", flow=flow)
    assert set_ev.db.set_evidence.call_count == 1
    args, _ = set_ev.db.set_evidence.call_args
    evidence = args[0]
    assert evidence.evidence_type == EvidenceType.DIFFERENT_LOCALNET
    assert evidence.attacker.value == flow.daddr
    assert evidence.victim.value == flow.saddr
    assert evidence.threat_level == ThreatLevel.INFO
    assert evidence.profile.ip == flow.daddr
    assert evidence.timewindow.number == 1
    assert evidence.uid == [flow.uid]


def test_non_http_port_80_conn():
    """Testing the non_http_port_80_conn method."""
    http_analyzer = ModuleFactory().create_http_analyzer_obj()
    set_evidence = http_analyzer.set_evidence
    flow = Conn(
        starttime="1726249372.312124",
        uid="123",
        saddr="192.168.0.1",
        daddr="10.0.0.1",
        dur=1,
        proto="",
        appproto="",
        sport="0",
        dport="80",
        spkts=0,
        dpkts=0,
        sbytes=0,
        dbytes=0,
        smac="",
        dmac="",
        state="Established",
        history="",
    )
    set_evidence.non_http_port_80_conn(twid="timewindow2", flow=flow)

    assert set_evidence.db.set_evidence.call_count == 2
    args, _ = set_evidence.db.set_evidence.call_args_list[0]
    evidence = args[0]
    assert evidence.evidence_type == EvidenceType.NON_HTTP_PORT_80_CONNECTION
    assert evidence.attacker.value == flow.saddr
    assert evidence.victim.value == "10.0.0.1"
    assert evidence.threat_level == ThreatLevel.LOW
    assert evidence.profile.ip == flow.saddr
    assert evidence.timewindow.number == 2
    assert evidence.uid == [flow.uid]

    args, _ = set_evidence.db.set_evidence.call_args_list[1]
    evidence = args[0]
    assert evidence.evidence_type == EvidenceType.NON_HTTP_PORT_80_CONNECTION
    assert evidence.attacker.value == "10.0.0.1"
    assert evidence.victim.value == "192.168.0.1"
    assert evidence.threat_level == ThreatLevel.MEDIUM
    assert evidence.profile.ip == "10.0.0.1"
    assert evidence.timewindow.number == 2
    assert evidence.uid == [flow.uid]


def test_vertical_portscan():
    """Testing the vertical_portscan method."""
    set_ev = ModuleFactory().create_set_evidence_helper()
    flow = Notice(
        starttime="1726655400.0",
        saddr="192.168.0.1",
        daddr="192.168.0.2",
        sport="",
        dport="",
        note="",
        msg="192.168.0.1 has scanned at least 60 unique ports of host "
        "192.168.0.2 in",
        scanned_port="",
        dst="",
        scanning_ip="192.168.0.1",
        uid="",
    )
    set_ev.vertical_portscan(
        twid="timewindow1",
        flow=flow,
    )

    assert set_ev.db.set_evidence.call_count == 1
    args, _ = set_ev.db.set_evidence.call_args
    evidence = args[0]
    assert evidence.evidence_type == EvidenceType.VERTICAL_PORT_SCAN
    assert evidence.attacker.value == flow.saddr
    assert evidence.victim.value == flow.daddr
    assert evidence.threat_level == ThreatLevel.HIGH
    assert evidence.profile.ip == flow.saddr
    assert evidence.timewindow.number == 1
    assert evidence.uid == [flow.uid]
