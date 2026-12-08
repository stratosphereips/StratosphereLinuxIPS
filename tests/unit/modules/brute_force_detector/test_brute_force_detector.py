# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only

from slips_files.core.flows.zeek import Notice, SSH, Software
from slips_files.core.structures.evidence import ThreatLevel
from tests.module_factory import ModuleFactory
from slips_files.core.input_profilers.zeek import ZeekJSON

import pytest

PROFILEID = "profile_147.32.80.40"
TWID = "timewindow1"
SRCIP = "147.32.80.40"
DSTIP = "147.32.80.37"
DPORT = "902"


def make_ssh_flow(
    uid: str,
    client: str = "SSH-2.0-OpenSSH_9.6p1",
    auth_success="F",
    auth_attempts=1,
):
    return SSH(
        starttime="1726655400.0",
        uid=uid,
        saddr=SRCIP,
        daddr=DSTIP,
        version=2,
        auth_success=auth_success,
        auth_attempts=auth_attempts,
        client=client,
        server="SSH-2.0-OpenSSH_9.6p1",
        cipher_alg="",
        mac_alg="",
        compression_alg="",
        kex_alg="",
        host_key_alg="",
        host_key="",
        sport="40422",
        dport=DPORT,
    )


def make_software_flow():
    return Software(
        starttime="1726655400.0",
        uid="software-uid",
        saddr=SRCIP,
        sport=40422,
        software="SSH::CLIENT",
        software_name="libssh",
        unparsed_version="libssh2_1.11.0",
        version_major="2",
        version_minor="1",
    )


def make_notice_flow():
    return Notice(
        starttime="1726655400.0",
        saddr=SRCIP,
        daddr="",
        sport="",
        dport="",
        note="SSH::Password_Guessing",
        msg=(
            f"{SRCIP} appears to be guessing SSH passwords "
            f"(seen in 30 connections)."
        ),
        scanned_port="",
        dst="",
        scanning_ip=SRCIP,
        uid="notice-uid",
    )


def drive_threshold(module, client_banner="SSH-2.0-OpenSSH_9.6p1"):
    module.db.get_port_info.return_value = "SSH"
    for i in range(module.ssh_attempt_threshold):
        module._handle_ssh(
            PROFILEID,
            TWID,
            make_ssh_flow(uid=f"uid-{i}", client=client_banner),
        )
    return module.db.set_evidence.call_args[0][0]


def test_software_banner_increases_brute_force_detector_confidence():
    plain_module = ModuleFactory().create_brute_force_detector_obj()
    plain_evidence = drive_threshold(plain_module)

    banner_module = ModuleFactory().create_brute_force_detector_obj()
    banner_module._handle_software(make_software_flow())
    banner_evidence = drive_threshold(
        banner_module, client_banner="SSH-2.0-libssh2_1.11.0"
    )

    assert banner_evidence.confidence > plain_evidence.confidence
    assert plain_evidence.threat_level == ThreatLevel.MEDIUM
    assert "libssh" in banner_evidence.description
    assert banner_evidence.dst_port == 902


def test_brute_force_detector_uses_sparse_bucketed_reporting():
    brute_force_detector = ModuleFactory().create_brute_force_detector_obj()
    brute_force_detector.db.get_port_info.return_value = "SSH"

    for attempt in range(1, 25):
        brute_force_detector._handle_ssh(
            PROFILEID,
            TWID,
            make_ssh_flow(uid=f"uid-{attempt}"),
        )

    assert brute_force_detector.db.set_evidence.call_count == 5
    observed_attempt_counts = [
        len(call_args[0][0].uid)
        for call_args in brute_force_detector.db.set_evidence.call_args_list
    ]
    assert observed_attempt_counts == [9, 10, 12, 16, 24]


def test_confidence_reaches_full_at_30_attempts():
    brute_force_detector = ModuleFactory().create_brute_force_detector_obj()
    threshold_confidence = brute_force_detector._calculate_confidence(
        brute_force_detector.ssh_attempt_threshold,
        "SSH-2.0-OpenSSH_9.6p1",
        "ssh.log",
    )
    full_confidence = brute_force_detector._calculate_confidence(
        brute_force_detector.ssh_full_confidence_attempts,
        "SSH-2.0-OpenSSH_9.6p1",
        "ssh.log",
    )

    assert threshold_confidence < 1.0
    assert full_confidence == 1.0

    evidence = drive_threshold(brute_force_detector)
    assert evidence.threat_level == ThreatLevel.MEDIUM


def test_notice_confirmation_emits_zeek_evidence_and_confirms_future_alerts():
    brute_force_detector = ModuleFactory().create_brute_force_detector_obj()
    drive_threshold(brute_force_detector)
    brute_force_detector.db.set_evidence.reset_mock()

    brute_force_detector._handle_notice(PROFILEID, TWID, make_notice_flow())
    zeek_evidence = brute_force_detector.db.set_evidence.call_args[0][0]
    assert zeek_evidence.confidence == 1.0
    assert zeek_evidence.threat_level == ThreatLevel.MEDIUM
    assert "Confirmed by Zeek notice.log." in zeek_evidence.description

    brute_force_detector.db.set_evidence.reset_mock()
    brute_force_detector._handle_ssh(
        PROFILEID, TWID, make_ssh_flow(uid="uid-10")
    )
    confirmed_evidence = brute_force_detector.db.set_evidence.call_args[0][0]
    assert confirmed_evidence.confidence == 1.0
    assert "Confirmed by Zeek notice.log." in confirmed_evidence.description


def test_notice_without_zeek_uid_keeps_a_retrievable_record() -> None:
    """a notice with no zeek uid gets one, so its evidence can link to it."""
    brute_force_detector = ModuleFactory().create_brute_force_detector_obj()
    notice = make_notice_flow()
    notice.uid = ""
    notice.__post_init__()

    brute_force_detector._handle_notice(PROFILEID, TWID, notice)

    assert notice.uid
    evidence = brute_force_detector.db.set_evidence.call_args[0][0]
    assert evidence.uid == [notice.uid]


@pytest.mark.parametrize(
    "auth_success, auth_attempts",
    [
        ("", 0),
        (None, None),
        ("-", ""),
        ("unknown", 30),
        (True, 1),
        ("T", 30),
        ("true", 30),
    ],
)
def test_successful_and_unknown_sessions_do_not_count_as_password_guesses(
    auth_success: object,
    auth_attempts: object,
) -> None:
    """only sessions that zeek marked as failed count, whatever the number of
    attempts says.

    Parameters:
        auth_success: successful or unknown zeek login result.
        auth_attempts: attempts zeek reported for the session.
    """
    brute_force_detector = ModuleFactory().create_brute_force_detector_obj()
    brute_force_detector.db.get_port_info.return_value = "SSH"

    for session_number in range(20):
        brute_force_detector._handle_ssh(
            PROFILEID,
            TWID,
            make_ssh_flow(
                uid=f"uid-{session_number}",
                auth_success=auth_success,
                auth_attempts=auth_attempts,
            ),
        )

    brute_force_detector.db.set_evidence.assert_not_called()
    assert not brute_force_detector.campaigns


def test_maintenance_ssh_json_without_auth_result_does_not_trigger() -> None:
    """real maintenance ssh sessions have no login result in zeek, so they
    must not be reported."""
    module_factory = ModuleFactory()
    brute_force_detector = module_factory.create_brute_force_detector_obj()
    parser = ZeekJSON(module_factory.logger)
    for session_number in range(40):
        ssh_log_line = {
            "ts": 1793701998.695367 + session_number,
            "uid": f"maintenance-{session_number}",
            "id.orig_h": SRCIP,
            "id.orig_p": 64788 + session_number,
            "id.resp_h": DSTIP,
            "id.resp_p": 902,
            "version": 2,
            "auth_attempts": 0,
            "client": "SSH-2.0-OpenSSH_10.3",
            "server": "SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u2",
            "cipher_alg": "chacha20-poly1305@openssh.com",
            "mac_alg": "umac-64-etm@openssh.com",
            "compression_alg": "none",
            "kex_alg": "mlkem768x25519-sha256",
            "host_key_alg": "ssh-ed25519",
        }
        flow, error = parser.process_line(
            {"type": "ssh.log", "interface": "en0", "data": ssh_log_line}
        )
        assert not error
        brute_force_detector._handle_ssh(PROFILEID, TWID, flow)
    brute_force_detector.db.set_evidence.assert_not_called()
    assert not brute_force_detector.campaigns


@pytest.mark.parametrize("auth_success", [False, "F", "false"])
def test_explicit_failures_still_set_evidence(auth_success: object) -> None:
    """sessions that zeek marked as failed are still reported.

    Parameters:
        auth_success: one of the ways zeek writes a failed login.
    """
    brute_force_detector = ModuleFactory().create_brute_force_detector_obj()
    for session_number in range(3):
        brute_force_detector._handle_ssh(
            PROFILEID,
            TWID,
            make_ssh_flow(
                uid=f"failed-{session_number}",
                auth_success=auth_success,
                auth_attempts=3,
            ),
        )
    evidence = brute_force_detector.db.set_evidence.call_args.args[0]
    assert (
        "Authentication attempts in failed sessions: 9."
        in evidence.description
    )
    assert set(evidence.uid) == {"failed-0", "failed-1", "failed-2"}


@pytest.mark.parametrize("auth_attempts", [0, None, "", "invalid"])
def test_explicit_failure_without_attempt_count_counts_one_session(
    auth_attempts: object,
) -> None:
    """a failed session with no usable attempt count counts as one attempt.

    Parameters:
        auth_attempts: missing or unusable attempt count.
    """
    brute_force_detector = ModuleFactory().create_brute_force_detector_obj()
    for session_number in range(brute_force_detector.ssh_attempt_threshold):
        brute_force_detector._handle_ssh(
            PROFILEID,
            TWID,
            make_ssh_flow(
                uid=f"failed-{session_number}",
                auth_success=False,
                auth_attempts=auth_attempts,
            ),
        )
    assert brute_force_detector.db.set_evidence.call_count == 1
    assert len(brute_force_detector.db.set_evidence.call_args.args[0].uid) == 9


def test_normal_sessions_do_not_add_to_or_reset_failed_logins() -> None:
    """successful and unknown sessions between failures change nothing."""
    brute_force_detector = ModuleFactory().create_brute_force_detector_obj()
    for session_number in range(8):
        brute_force_detector._handle_ssh(
            PROFILEID, TWID, make_ssh_flow(uid=f"failed-{session_number}")
        )
    for session_number in range(40):
        brute_force_detector._handle_ssh(
            PROFILEID,
            TWID,
            make_ssh_flow(
                uid=f"normal-{session_number}",
                auth_success="" if session_number % 2 else True,
                auth_attempts=30,
            ),
        )
    brute_force_detector.db.set_evidence.assert_not_called()
    brute_force_detector._handle_ssh(
        PROFILEID, TWID, make_ssh_flow(uid="failed-8")
    )
    evidence = brute_force_detector.db.set_evidence.call_args.args[0]
    assert set(evidence.uid) == {
        f"failed-{session_number}" for session_number in range(9)
    }


def test_zeek_notice_still_sets_evidence_after_unknown_sessions() -> None:
    """zeek's password guessing notice is reported even when the sessions
    themselves had no login result."""
    brute_force_detector = ModuleFactory().create_brute_force_detector_obj()
    for session_number in range(30):
        brute_force_detector._handle_ssh(
            PROFILEID,
            TWID,
            make_ssh_flow(
                uid=f"unknown-{session_number}",
                auth_success="",
                auth_attempts=0,
            ),
        )
    brute_force_detector.db.set_evidence.assert_not_called()
    brute_force_detector._handle_notice(PROFILEID, TWID, make_notice_flow())
    assert brute_force_detector.db.set_evidence.call_count == 1
    assert (
        brute_force_detector.db.set_evidence.call_args.args[0].confidence
        == 1.0
    )
