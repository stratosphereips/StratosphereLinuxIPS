"""Tests for what the SMB analyzer reports, ignores and keeps in memory."""

import pytest

from modules.smb_analyzer.detection_settings_reader import (
    DEFAULT_RULE_OPTIONS,
)
from modules.smb_analyzer.smb_analyzer import SMBAnalyzer
from modules.smb_analyzer.smb_finding_reporter import SMBFinding
from tests.module_factory import ModuleFactory

FIRST_TIMESTAMP = 1700000000.0
# a server IP written in a share path that no test connects to
WRONG_SERVER_PATH = r"\\192.168.56.20\IPC$"


def build_zeek_record(
    number: int = 0, record_type: str = "conn", **overrides: object
) -> dict:
    """
    Builds one Zeek record. By default it is an unanswered connection
    attempt from one client to TCP port 445.

    Parameters:
        number: makes the uid, time and destination differ between records.
        record_type: the Zeek log the record comes from.
        overrides: record fields to replace.

    Returns:
        the record as a dict.
    """
    record_id = ""
    if record_type != "conn":
        record_id = f"R{record_type}{number}"
    record = dict(
        starttime=FIRST_TIMESTAMP + number / 10,
        uid=f"C{number}",
        record_id=record_id,
        saddr="192.168.1.120",
        daddr=f"10.0.0.{number % 250 + 1}",
        sport=50000,
        dport=445,
        interface="eth0",
        type_=record_type,
        proto="tcp",
        state="S0",
        history="S",
        appproto="",
        sbytes=0,
        dbytes=0,
        dur=1,
        path="",
        action="",
        name="",
        username="",
        success="",
    )
    record.update(overrides)
    return record


def analyze_records(
    analyzer: SMBAnalyzer, records: list[dict], network: str = "capture"
) -> list[SMBFinding]:
    """
    Gives the records to the behavior finder one by one.

    Parameters:
        analyzer: the SMB analyzer under test.
        records: Zeek records, in the order they arrive.
        network: the network the records were captured on.

    Returns:
        everything it found.
    """
    findings = []
    for record in records:
        findings += analyzer.behavior_finder.check_flow(record, network)
    return findings


def get_rule_names(findings: list[SMBFinding]) -> set[str]:
    """
    Parameters:
        findings: what was found.

    Returns:
        the names of the rules that matched.
    """
    return {finding.evidence_type_name for finding in findings}


@pytest.mark.parametrize(
    "history, state, is_scan",
    [
        # no answer
        ("S", "S0", True),
        # rejected
        ("Sr", "REJ", True),
        # the server answered
        ("ShADadfF", "SF", False),
        # middle of an older connection
        ("DdAa", "OTH", False),
        # Zeek flipped the direction, so this host may not be the client
        ("^S", "S0", False),
    ],
)
def test_only_failed_new_connections_count_as_scan(
    history: str, state: str, is_scan: bool
) -> None:
    """
    Normal and half-captured connections to many hosts are not a scan.

    Parameters:
        history: Zeek packet history of every connection.
        state: Zeek connection state of every connection.
        is_scan: whether a scan should be reported.
    """
    analyzer = ModuleFactory().create_smb_analyzer_obj()
    records = [
        build_zeek_record(number, history=history, state=state)
        for number in range(20)
    ]
    findings = analyze_records(analyzer, records)
    assert ("SMB_SCAN" in get_rule_names(findings)) is is_scan


@pytest.mark.parametrize(
    "destination_count, seconds_between_attempts",
    [
        # many retries to the same host
        (1, 0.1),
        # many hosts, but only a few within each time window
        (100, 10),
    ],
)
def test_retries_and_slow_attempts_are_not_a_scan(
    destination_count: int, seconds_between_attempts: float
) -> None:
    """
    A scan needs many different hosts in a short time.

    Parameters:
        destination_count: how many different hosts are tried.
        seconds_between_attempts: time between two attempts.
    """
    analyzer = ModuleFactory().create_smb_analyzer_obj()
    records = [
        build_zeek_record(
            number,
            daddr=f"10.0.0.{number % destination_count + 1}",
            starttime=FIRST_TIMESTAMP + number * seconds_between_attempts,
        )
        for number in range(100)
    ]
    assert not analyze_records(analyzer, records)


def test_probes_arriving_out_of_order_are_still_a_scan() -> None:
    """Records are timed by the capture, not by when they reach the module."""
    analyzer = ModuleFactory().create_smb_analyzer_obj()
    records = [build_zeek_record(number) for number in reversed(range(20))]
    findings = analyze_records(analyzer, records)
    assert "SMB_SCAN" in get_rule_names(findings)


@pytest.mark.parametrize(
    "second_network, is_scan", [("home", True), ("office", False)]
)
def test_probes_from_different_networks_are_not_added_up(
    second_network: str, is_scan: bool
) -> None:
    """
    The same private IP on another network may be another machine.

    Parameters:
        second_network: network of the second half of the probes.
        is_scan: whether a scan should be reported.
    """
    analyzer = ModuleFactory().create_smb_analyzer_obj()
    first_half = [build_zeek_record(number) for number in range(10)]
    second_half = [build_zeek_record(number) for number in range(10, 20)]
    findings = analyze_records(analyzer, first_half, "home")
    findings += analyze_records(analyzer, second_half, second_network)
    assert ("SMB_SCAN" in get_rule_names(findings)) is is_scan


def test_long_scan_reports_growth_without_keeping_every_probe() -> None:
    """
    A big scan raises its confidence, is reported only now and then, stops
    using more memory, and still makes a later large upload suspicious.
    """
    analyzer = ModuleFactory().create_smb_analyzer_obj()
    probes = [
        build_zeek_record(
            number,
            daddr=f"198.18.{number // 256}.{number % 256}",
            starttime=FIRST_TIMESTAMP + number / 10000,
        )
        for number in range(12000)
    ]
    scans = [
        finding
        for finding in analyze_records(analyzer, probes)
        if finding.evidence_type_name == "SMB_SCAN"
    ]
    for scan in scans:
        analyzer.set_smb_evidence(scan, 1)

    evidence_confidences = [
        call.args[0].confidence
        for call in analyzer.db.set_evidence.call_args_list
    ]
    assert evidence_confidences == [0.85, 0.95, 1, 1, 1]
    # the last two are the "about 1000" and "about 10000" hosts updates
    assert [bool(scan.details.get("approximate")) for scan in scans] == [
        False,
        False,
        False,
        True,
        True,
    ]
    assert all(len(scan.uids) <= 20 for scan in scans)
    # no probe is stored once the scan is confirmed, at 200 hosts
    assert analyzer.behavior_finder.history_keeper.total_observation_count == 0
    assert (
        len(analyzer.behavior_finder.history_keeper.checked_record_ids) == 200
    )

    upload = build_zeek_record(
        13000,
        starttime=FIRST_TIMESTAMP + 2,
        daddr="198.18.99.1",
        appproto="smb",
        state="SF",
        history="ShADadFf",
        sbytes=5000000,
        dbytes=100,
    )
    findings = analyze_records(analyzer, [upload])
    assert "SMB_SUSPICIOUS_UPLOAD" in get_rule_names(findings)


def test_scan_without_packet_history_never_gains_confidence() -> None:
    """Without seeing the SYNs, more hosts do not make Slips more sure."""
    analyzer = ModuleFactory().create_smb_analyzer_obj()
    probes = [
        build_zeek_record(
            number, history="", starttime=FIRST_TIMESTAMP + number / 10000
        )
        for number in range(200)
    ]
    findings = analyze_records(analyzer, probes)
    assert [finding.details["scan_confidence"] for finding in findings] == [
        0.85
    ]


def test_quiet_period_restarts_scan_tracking() -> None:
    """A scan that resumes after a long pause has to be proven again."""
    analyzer = ModuleFactory().create_smb_analyzer_obj()
    first_scan = [
        build_zeek_record(
            number,
            daddr=f"198.18.0.{number + 1}",
            starttime=FIRST_TIMESTAMP + number / 10000,
        )
        for number in range(200)
    ]
    findings = analyze_records(analyzer, first_scan)
    assert findings[-1].details["scan_confidence"] == 1

    second_scan = [
        build_zeek_record(
            number, starttime=FIRST_TIMESTAMP + 500 + number / 10000
        )
        for number in range(1000, 1020)
    ]
    findings = analyze_records(analyzer, second_scan)
    assert len(findings) == 1
    assert findings[0].details["distinct_hosts"] == 20
    assert findings[0].details["scan_confidence"] == 0.85


@pytest.mark.parametrize("counted", ["hosts", "share names"])
def test_broad_share_access_is_reported_without_keeping_every_share(
    counted: str,
) -> None:
    """
    Touching many servers, or many shares on one server, is reported with
    growing confidence and without storing each access.

    Parameters:
        counted: what the client goes through, servers or share names.
    """
    analyzer = ModuleFactory().create_smb_analyzer_obj()
    mappings = []
    for number in range(1200):
        if counted == "hosts":
            destination = f"198.18.{number // 256}.{number % 256}"
            share_path = r"\\server.example\IPC$"
        else:
            destination = "10.0.0.1"
            share_path = rf"\\server.example\share{number}"
        mappings.append(
            build_zeek_record(
                number,
                "smb_mapping",
                daddr=destination,
                path=share_path,
                starttime=FIRST_TIMESTAMP + number / 10000,
            )
        )
    sweeps = [
        finding
        for finding in analyze_records(analyzer, mappings)
        if finding.evidence_type_name == "SMB_SHARE_SWEEP"
    ]
    assert [sweep.details["scan_confidence"] for sweep in sweeps] == [
        0.8,
        0.95,
        1,
        1,
    ]
    assert sweeps[-1].details["approximate"]
    assert analyzer.behavior_finder.history_keeper.total_observation_count == 0


def test_wrong_share_path_on_many_servers_is_reported_as_propagation() -> None:
    """
    Reusing one wrong server IP in share paths while probing many hosts
    looks like something spreading, whatever the malware is.
    """
    analyzer = ModuleFactory().create_smb_analyzer_obj()
    records = []
    for number in range(25):
        records.append(build_zeek_record(number))
        records.append(
            build_zeek_record(
                number,
                "smb_mapping",
                path=r"\\10.123.45.67\IPC$",
                starttime=FIRST_TIMESTAMP + number / 10 + 0.01,
            )
        )
    findings = analyze_records(analyzer, records)
    assert {
        "SMB_SCAN",
        "SMB_SHARE_SWEEP",
        "SMB_SHARE_PATH_MISMATCH",
        "SMB_SUSPECTED_PROPAGATION",
    } <= get_rule_names(findings)


@pytest.mark.parametrize(
    "destination, share_path, is_mismatch",
    [
        ("192.168.1.135", WRONG_SERVER_PATH, True),
        ("192.168.1.135", r"\\192.168.1.135\IPC$", False),
        # a hostname may well point to the connected IP
        ("192.168.1.135", r"\\server.example\IPC$", False),
        # no share was named
        ("192.168.1.135", r"\\192.168.56.20", False),
        ("192.168.1.135", "", False),
        ("fd00::1", r"\\fd00::2\data", True),
        # the same IPv6 address written in its long form
        ("fd00::1", r"\\fd00:0:0:0:0:0:0:1\data", False),
    ],
)
def test_share_path_ip_is_compared_with_connected_server(
    destination: str, share_path: str, is_mismatch: bool
) -> None:
    """
    The first share path naming another server IP is reported, with enough
    information to check it.

    Parameters:
        destination: the server the client connected to.
        share_path: the share the client asked for.
        is_mismatch: whether a mismatch should be reported.
    """
    analyzer = ModuleFactory().create_smb_analyzer_obj()
    mapping = build_zeek_record(
        0, "smb_mapping", daddr=destination, path=share_path
    )
    findings = analyze_records(analyzer, [mapping])
    if not is_mismatch:
        assert not findings
        return

    assert get_rule_names(findings) == {"SMB_SHARE_IP_MISMATCH"}
    mismatch = findings[0]
    assert mismatch.details["actual_server"] == destination
    assert mismatch.details["requested_path"] == share_path
    assert destination in mismatch.description
    assert share_path in mismatch.description
    assert mismatch.uids == ["Rsmb_mapping0", "C0"]


def test_share_ip_mismatch_evidence_blames_the_client() -> None:
    """The evidence goes to the client, as a low threat but a clear fact."""
    analyzer = ModuleFactory().create_smb_analyzer_obj()
    mapping = build_zeek_record(0, "smb_mapping", path=WRONG_SERVER_PATH)
    analyzer.set_smb_evidence(analyze_records(analyzer, [mapping])[0], 1)

    evidence = analyzer.db.set_evidence.call_args.args[0]
    assert evidence.profile.ip == "192.168.1.120"
    assert evidence.threat_level.name == "LOW"
    assert evidence.confidence == 0.9


def test_share_ip_mismatch_repeats_for_new_server_or_after_cooldown() -> None:
    """Retries do not repeat the alert, but new servers are still shown."""
    analyzer = ModuleFactory().create_smb_analyzer_obj()
    destinations = ["10.0.0.1"] * 3 + ["10.0.0.2", "10.0.0.3"]
    mappings = [
        build_zeek_record(
            number, "smb_mapping", daddr=destination, path=WRONG_SERVER_PATH
        )
        for number, destination in enumerate(destinations)
    ]
    findings = analyze_records(analyzer, mappings)
    reported_servers = [
        finding.flow["daddr"]
        for finding in findings
        if finding.evidence_type_name == "SMB_SHARE_IP_MISMATCH"
    ]
    assert reported_servers == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    # three different servers also match the repeated path rule, once
    assert [finding.evidence_type_name for finding in findings].count(
        "SMB_SHARE_PATH_MISMATCH"
    ) == 1

    after_cooldown = build_zeek_record(
        8,
        "smb_mapping",
        daddr="10.0.0.1",
        path=WRONG_SERVER_PATH,
        starttime=FIRST_TIMESTAMP + 301,
    )
    findings = analyze_records(analyzer, [after_cooldown])
    assert get_rule_names(findings) == {"SMB_SHARE_IP_MISMATCH"}


def test_turning_off_share_ip_mismatch_keeps_repeated_path_rule() -> None:
    """The single server rule and the many servers rule are separate."""
    analyzer = ModuleFactory().create_smb_analyzer_obj(
        rules={"SMB_SHARE_IP_MISMATCH": {"enabled": False}}
    )
    mappings = [
        build_zeek_record(number, "smb_mapping", path=WRONG_SERVER_PATH)
        for number in range(3)
    ]
    findings = analyze_records(analyzer, mappings)
    assert get_rule_names(findings) == {"SMB_SHARE_PATH_MISMATCH"}


@pytest.mark.parametrize(
    "allowed_networks, is_reported",
    [([], True), (["8.8.8.0/24"], False)],
)
def test_public_smb_server_is_reported_unless_allowed(
    allowed_networks: list[str], is_reported: bool
) -> None:
    """
    Users can list the public SMB servers they trust.

    Parameters:
        allowed_networks: public networks the user allows SMB with.
        is_reported: whether the connection should be reported.
    """
    analyzer = ModuleFactory().create_smb_analyzer_obj(
        external_allowed_networks=allowed_networks
    )
    mapping = build_zeek_record(
        0, "smb_mapping", daddr="8.8.8.8", path=r"\\server\IPC$"
    )
    rule_names = get_rule_names(analyze_records(analyzer, [mapping]))
    assert ("SMB_EXTERNAL_CONNECTION" in rule_names) is is_reported


@pytest.mark.parametrize("first_record", ["conn", "smb_mapping"])
def test_large_upload_after_scanning_is_suspicious(first_record: str) -> None:
    """
    The connection summary and the share access of one upload may arrive in
    either order.

    Parameters:
        first_record: which of the two records arrives first.
    """
    analyzer = ModuleFactory().create_smb_analyzer_obj()
    analyze_records(
        analyzer, [build_zeek_record(number) for number in range(20)]
    )
    connection = build_zeek_record(
        100,
        uid="Cbig",
        daddr="36.239.158.54",
        sbytes=5410965,
        dbytes=50910,
        history="ShADdaFr",
        state="RSTR",
        dur=435,
    )
    mapping = build_zeek_record(
        100,
        "smb_mapping",
        uid="Cbig",
        daddr="36.239.158.54",
        path=r"\\server\IPC$",
    )
    upload_records = [connection, mapping]
    if first_record == "smb_mapping":
        upload_records.reverse()
    findings = analyze_records(analyzer, upload_records)

    assert {"SMB_LARGE_CONNECTION", "SMB_SUSPICIOUS_UPLOAD"} <= (
        get_rule_names(findings)
    )
    suspicious = next(
        finding
        for finding in findings
        if finding.evidence_type_name == "SMB_SUSPICIOUS_UPLOAD"
    )
    assert suspicious.details["sent_bytes"] == 5410965
    assert "the client sent 5,410,965 bytes" in suspicious.description
    assert "recent SMB scan" in suspicious.description


@pytest.mark.parametrize(
    "share_path, expected_rules",
    [
        (r"\\server\data", {"SMB_LARGE_CONNECTION"}),
        # one wrong server IP is not enough to call the copy suspicious
        (
            r"\\10.8.8.8\data",
            {"SMB_LARGE_CONNECTION", "SMB_SHARE_IP_MISMATCH"},
        ),
    ],
)
def test_large_copy_alone_is_only_informational(
    share_path: str, expected_rules: set[str]
) -> None:
    """
    Big file copies are normal. Port 445 alone does not even prove the
    traffic is SMB, so nothing is said until a share access is seen.

    Parameters:
        share_path: the share used for the copy.
        expected_rules: everything that should be reported.
    """
    analyzer = ModuleFactory().create_smb_analyzer_obj()
    copy = build_zeek_record(
        1, state="SF", history="ShADadfF", sbytes=10**7, dbytes=1000
    )
    assert not analyze_records(analyzer, [copy])

    mapping = build_zeek_record(1, "smb_mapping", path=share_path)
    findings = analyze_records(analyzer, [mapping])
    assert get_rule_names(findings) == expected_rules

    large_connection = next(
        finding
        for finding in findings
        if finding.evidence_type_name == "SMB_LARGE_CONNECTION"
    )
    analyzer.set_smb_evidence(large_connection, 1)
    evidence = analyzer.db.set_evidence.call_args.args[0]
    assert evidence.threat_level.name == "INFO"


def test_large_file_is_reported_by_its_size() -> None:
    """A file's size is reported as its size, not as bytes sent."""
    analyzer = ModuleFactory().create_smb_analyzer_obj()
    file_close = build_zeek_record(
        1,
        "smb_files",
        action="SMB::FILE_CLOSE",
        path=r"\\server\data",
        name="backup.zip",
        size=200000000,
    )
    findings = analyze_records(analyzer, [file_close])
    assert get_rule_names(findings) == {"SMB_LARGE_FILE"}
    assert "reported size 200,000,000 bytes" in findings[0].description


@pytest.mark.parametrize(
    "record_type, login_result, is_failure",
    [
        ("ntlm", {"success": False}, True),
        ("ntlm", {"success": "F"}, True),
        ("ntlm", {"success": True}, False),
        ("ntlm", {"success": "T"}, False),
        ("ntlm", {"success": ""}, False),
        ("ntlm", {"success": None}, False),
        ("smb_cmd", {"status": "LOGON_FAILURE"}, True),
        ("smb_cmd", {"status": "SUCCESS"}, False),
        ("smb_cmd", {"status": "MORE_PROCESSING_REQUIRED"}, False),
        ("smb_cmd", {"status": "PENDING"}, False),
        ("smb_cmd", {"status": "ACCESS_DENIED"}, False),
        ("smb_cmd", {"status": ""}, False),
    ],
)
def test_only_clear_login_failures_count_as_password_attacks(
    record_type: str, login_result: dict, is_failure: bool
) -> None:
    """
    Unknown, unfinished and successful logins, and denied access, are not
    wrong passwords.

    Parameters:
        record_type: the Zeek log that reports the login.
        login_result: the fields that say how the login ended.
        is_failure: whether guessing and spraying should be reported.
    """
    analyzer = ModuleFactory().create_smb_analyzer_obj()
    logins = [
        build_zeek_record(
            number,
            record_type,
            username=f"account{number}",
            command="SESSION_SETUP",
            **login_result,
        )
        for number in range(10)
    ]
    rule_names = get_rule_names(analyze_records(analyzer, logins))
    assert ("SMB_PASSWORD_GUESSING" in rule_names) is is_failure
    assert ("SMB_PASSWORD_SPRAYING" in rule_names) is is_failure


def test_one_failed_login_seen_in_two_logs_counts_once() -> None:
    """ntlm.log and smb_cmd.log can both describe the same failed login."""
    analyzer = ModuleFactory().create_smb_analyzer_obj()
    records = []
    for number in range(5):
        records.append(
            build_zeek_record(number, "ntlm", username="user", success=False)
        )
        records.append(
            build_zeek_record(
                number,
                "smb_cmd",
                username="user",
                command="SESSION_SETUP_ANDX",
                status="LOGON_FAILURE",
            )
        )
    # counted twice, these would reach the limit of 10 failures
    assert not analyze_records(analyzer, records)


@pytest.mark.parametrize(
    "file_action, service_operation, is_reported",
    [
        ("SMB::FILE_WRITE", "StartServiceW", True),
        ("SMB::FILE_OPEN", "StartServiceW", False),
        ("SMB::FILE_WRITE", "OpenSCManagerW", False),
    ],
)
def test_remote_execution_needs_executable_write_and_service_start(
    file_action: str, service_operation: str, is_reported: bool
) -> None:
    """
    Opening a program, or only talking to the service manager, is not
    remote execution.

    Parameters:
        file_action: what was done to the program on the admin share.
        service_operation: what was then asked of the service manager.
        is_reported: whether remote execution should be reported.
    """
    analyzer = ModuleFactory().create_smb_analyzer_obj()
    program_access = build_zeek_record(
        1,
        "smb_files",
        path=r"\\server\ADMIN$",
        name="agent.exe",
        action=file_action,
    )
    service_request = build_zeek_record(
        2,
        "dce_rpc",
        daddr="10.0.0.2",
        dport=49155,
        endpoint="svcctl",
        operation=service_operation,
    )
    findings = analyze_records(analyzer, [program_access, service_request])
    assert ("SMB_REMOTE_EXECUTION" in get_rule_names(findings)) is is_reported


@pytest.mark.parametrize("write_number, is_reported", [(1, True), (11, False)])
def test_late_file_record_must_still_describe_an_earlier_write(
    write_number: int, is_reported: bool
) -> None:
    """
    The file record may arrive after the service request, but the program
    must have been written before the request was made.

    Parameters:
        write_number: sets when the write happened. The request is at 10.
        is_reported: whether remote execution should be reported.
    """
    analyzer = ModuleFactory().create_smb_analyzer_obj()
    service_request = build_zeek_record(
        10,
        "dce_rpc",
        daddr="10.0.0.2",
        dport=49155,
        endpoint="svcctl",
        operation="StartServiceW",
    )
    assert not analyze_records(analyzer, [service_request])

    program_write = build_zeek_record(
        write_number,
        "smb_files",
        daddr="10.0.0.2",
        path=r"\\server\ADMIN$",
        name="agent.exe",
        action="SMB::FILE_WRITE",
    )
    findings = analyze_records(analyzer, [program_write])
    assert ("SMB_REMOTE_EXECUTION" in get_rule_names(findings)) is is_reported


@pytest.mark.parametrize(
    "file_count, actions, expected_rules",
    [
        (
            30,
            ["FILE_RENAME", "FILE_WRITE"],
            {"SMB_RAPID_FILE_CHANGES", "SMB_RANSOMWARE_BEHAVIOR"},
        ),
        # writing alone, however many files, is not called ransomware
        (30, ["FILE_WRITE"], {"SMB_RAPID_FILE_CHANGES"}),
        # the same file over and over
        (1, ["FILE_RENAME", "FILE_WRITE"], set()),
    ],
)
def test_ransomware_needs_many_renamed_and_changed_files(
    file_count: int, actions: list[str], expected_rules: set[str]
) -> None:
    """
    Fast changes to many files are reported. Renames are also needed to
    suspect ransomware.

    Parameters:
        file_count: how many different files are changed.
        actions: what is done to each file.
        expected_rules: everything that should be reported.
    """
    analyzer = ModuleFactory().create_smb_analyzer_obj()
    file_changes = [
        build_zeek_record(
            number,
            "smb_files",
            daddr="10.0.0.1",
            record_id=f"{action}{number}",
            path=r"\\server\data",
            name=f"document{number % file_count}.doc",
            action=f"SMB::{action}",
        )
        for number in range(30)
        for action in actions
    ]
    findings = analyze_records(analyzer, file_changes)
    assert get_rule_names(findings) == expected_rules


@pytest.mark.parametrize(
    "actions, file_id_template, is_renamed",
    [
        # renamed again and again through one open handle
        (["FILE_RENAME", "FILE_WRITE"], "one-handle", True),
        # renamed again and again, Zeek gave no handle
        (["FILE_RENAME", "FILE_WRITE"], "", True),
        # one name, opened again for every write
        (["FILE_WRITE"], "handle{}", False),
    ],
)
def test_changing_one_file_many_times_is_not_many_files(
    actions: list[str], file_id_template: str, is_renamed: bool
) -> None:
    """
    A file keeps its identity when it is renamed or opened again.

    Parameters:
        actions: what is done to the file each time.
        file_id_template: builds the handle id of each change.
        is_renamed: whether the file gets a new name each time.
    """
    analyzer = ModuleFactory().create_smb_analyzer_obj()
    file_changes = []
    for number in range(30):
        file_name = "one-file.doc"
        previous_name = ""
        if is_renamed:
            file_name = f"name{number + 1}"
            previous_name = f"name{number}"
        for action in actions:
            file_changes.append(
                build_zeek_record(
                    number,
                    "smb_files",
                    daddr="10.0.0.1",
                    record_id=f"{action}{number}",
                    file_id=file_id_template.format(number),
                    path=r"\\server\data",
                    name=file_name,
                    prev_name=previous_name,
                    action=f"SMB::{action}",
                )
            )
    assert not analyze_records(analyzer, file_changes)


def test_memory_use_stays_within_configured_limits() -> None:
    """Busy clients and floods of new clients cannot grow memory forever."""
    analyzer = ModuleFactory().create_smb_analyzer_obj(
        max_sources=4,
        max_events_per_source=40,
        max_total_events=80,
        max_sessions=16,
        max_cooldowns=8,
    )
    finder = analyzer.behavior_finder
    history_keeper = finder.history_keeper
    # first one busy client, then a few busy ones, then many clients
    client_numbers = (
        [1] * 100
        + [number % 3 + 1 for number in range(200)]
        + [number % 20 + 1 for number in range(200)]
    )
    for number, client_number in enumerate(client_numbers):
        mapping = build_zeek_record(
            number,
            "smb_mapping",
            saddr=f"192.168.1.{client_number}",
            path=WRONG_SERVER_PATH,
        )
        analyze_records(analyzer, [mapping])
        assert len(history_keeper.history_per_client) <= 4
        assert history_keeper.total_observation_count <= 80
        assert all(
            len(client.observations) <= 40
            for client in history_keeper.history_per_client.values()
        )

    assert len(history_keeper.smb_connections) == 16
    assert len(history_keeper.checked_record_ids) == 80
    assert len(finder.reporter.last_report_per_evidence) == 8
    # the module warns the user when old data had to be dropped
    assert history_keeper.dropped_context_count > 0


@pytest.mark.parametrize(
    "bad_settings",
    [
        {"window_seconds": 0},
        {"scan_min_hosts": 1},
        {"ports": [0]},
        {"max_sources": True},
        {"scan_min_failure_ratio": 2},
        {"external_allowed_networks": ["bad"]},
        {"rules": {"BAD": {}}},
        {"rules": {"SMB_SCAN": {"confidence": 2}}},
    ],
)
def test_invalid_configuration_is_rejected_at_startup(
    bad_settings: dict[str, object],
) -> None:
    """
    A typo in the config must not leave the detector running with unsafe
    values.

    Parameters:
        bad_settings: config options with a value that is not allowed.
    """
    factory = ModuleFactory()
    with pytest.raises(ValueError):
        factory.create_smb_analyzer_obj(**bad_settings)


def test_every_rule_can_be_turned_off_and_reconfigured() -> None:
    """Users choose which rules run, how serious they are and how sure."""
    analyzer = ModuleFactory().create_smb_analyzer_obj(
        rules={
            rule_name: {
                "enabled": False,
                "threat_level": "info",
                "confidence": 0.3,
            }
            for rule_name in DEFAULT_RULE_OPTIONS
        }
    )
    records = [build_zeek_record(number) for number in range(50)]
    assert not analyze_records(analyzer, records)
    assert all(
        analyzer.settings.get_rule_options(rule_name) == (False, "info", 0.3)
        for rule_name in DEFAULT_RULE_OPTIONS
    )
