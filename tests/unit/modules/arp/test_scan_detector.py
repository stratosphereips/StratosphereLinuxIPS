"""Tests for what the ARP scan detector reports for each kind of traffic."""

from dataclasses import asdict
from types import SimpleNamespace
import random

import pytest

from modules.arp.scan_helpers import get_unicast_ip, get_unicast_mac
from slips_files.common.flow_classifier import FlowClassifier
from slips_files.core.flows.argus import ArgusConn
from slips_files.core.flows.nfdump import NfdumpConn
from slips_files.core.flows.suricata import SuricataFlow
from slips_files.core.flows.zeek import Conn
from tests.module_factory import ModuleFactory

SOURCE = "192.168.1.100"
MAC = "02:00:00:00:00:64"
NETWORK_ID = "gateway:02:00:00:00:00:01:192.168.1.0/24"
SUBNET = "192.168.1.0/24"
PROFILE = f"profile_{SOURCE}"


def request(target: int, timestamp: float, **changes: object) -> SimpleNamespace:
    """
    Builds an ARP request from SOURCE asking for 192.168.1.<target>.

    Parameters:
        target: last octet of the requested IP.
        timestamp: time of the packet.
        changes: flow fields to override.
    """
    fields = dict(
        saddr=SOURCE,
        daddr=f"192.168.1.{target}",
        smac=MAC,
        src_hw=MAC,
        dmac="ff:ff:ff:ff:ff:ff",
        dst_hw="00:00:00:00:00:00",
        starttime=timestamp,
        uid=f"arp-{target}-{timestamp}",
        operation="request",
        interface="eth0",
    )
    return SimpleNamespace(**{**fields, **changes})


def reply(target: int, timestamp: float) -> SimpleNamespace:
    """
    Builds the ARP reply that 192.168.1.<target> sends back to SOURCE.

    Parameters:
        target: last octet of the IP that answers.
        timestamp: time of the packet.
    """
    return request(
        100,
        timestamp,
        saddr=f"192.168.1.{target}",
        daddr=SOURCE,
        operation="reply",
        src_hw=f"02:00:00:00:01:{target:02x}",
        dst_hw=MAC,
    )


def connection(target: int, timestamp: float, **changes: object) -> Conn:
    """
    Builds a finished TCP connection from SOURCE to 192.168.1.<target>
    with data sent in both directions.

    Parameters:
        target: last octet of the destination IP.
        timestamp: start time of the connection.
        changes: flow fields to override.
    """
    fields = dict(
        proto="tcp",
        appproto="",
        saddr=SOURCE,
        daddr=f"192.168.1.{target}",
        sport="50000",
        dport="443",
        smac=MAC,
        dmac=f"02:00:00:00:01:{target:02x}",
        starttime=timestamp,
        dur=1,
        spkts=10,
        dpkts=10,
        sbytes=500,
        dbytes=1000,
        state="SF",
        history="ShADadFf",
        uid=f"conn-{target}-{timestamp}",
    )
    return Conn(**{**fields, **changes})


def train(detector: object, targets: list[int], network_id: str = NETWORK_ID) -> None:
    """
    Makes the given targets familiar to SOURCE: two connections to each
    of them, far enough apart.

    Parameters:
        detector: the detector to teach.
        targets: last octets of the IPs that SOURCE talks to.
        network_id: the network these connections happen in.
    """
    for target in targets:
        for timestamp in (100.0, 500.0):
            detector.observe_connection(
                connection(target, timestamp), network_id, SUBNET
            )


def burst(
    detector: object,
    targets: list[int],
    start: float = 1000,
    network_id: str = NETWORK_ID,
    **changes: object,
) -> list:
    """
    Sends one ARP request per target, 10ms apart, then gives the detector
    enough quiet time to decide.

    Parameters:
        detector: the detector to send the requests to.
        targets: last octets of the requested IPs, in order.
        start: time of the first request.
        network_id: the network the requests are sent in.
        changes: flow fields to override in every request.

    Returns:
        all the findings the detector reported.
    """
    profileid = f"profile_{changes.get('saddr', SOURCE)}"
    findings = []
    for offset, target in enumerate(targets):
        flow = request(target, start + offset * 0.01, **changes)
        findings.extend(
            detector.process_request(flow, network_id, profileid, "timewindow1")
        )
    return findings + detector.flush(start + 4)


def get_neighbours(count: int) -> list[int]:
    """Returns the last octets of `count` IPs, skipping SOURCE itself."""
    return [octet for octet in range(1, count + 2) if octet != 100][:count]


def is_scan_reported(findings: list) -> bool:
    """Returns True if any of the findings is a scan."""
    return any(finding.scan for finding in findings)


def test_few_requests_with_retries_are_not_a_scan() -> None:
    """
    7 requests to 4 different IPs used to be reported as a scan by the
    old "5 requests" rule. They shouldn't be.
    """
    detector = ModuleFactory().create_arp_scan_detector()
    # 100 is the source asking for its own IP
    assert burst(detector, [1, 120, 100, 163, 230, 120, 163]) == []


@pytest.mark.parametrize("count", [5, 15, 40, 149])
def test_asking_for_familiar_neighbours_is_not_a_scan(count: int) -> None:
    """
    A device that asks for IPs it already talks to is never a scan. From
    32 IPs on, it is only reported once as an info-only discovery.
    """
    detector = ModuleFactory().create_arp_scan_detector()
    targets = get_neighbours(count)
    train(detector, targets)

    findings = burst(detector, targets)

    assert not is_scan_reported(findings)
    assert len(findings) == int(count >= 32)
    if findings:
        assert findings[0].facts["familiar_targets"] == count


@pytest.mark.parametrize(
    "shuffled,count,expected",
    [
        # few new IPs asked for in order
        (False, 12, True),
        # few new IPs in a random order
        (True, 12, False),
        # many new IPs in a random order
        (True, 40, True),
    ],
)
def test_scans_of_new_ips(shuffled: bool, count: int, expected: bool) -> None:
    """
    A few new IPs are a scan only when they are asked for in order.
    Many new IPs are a scan in any order.
    """
    detector = ModuleFactory().create_arp_scan_detector()
    targets = list(range(1, count + 1))
    if shuffled:
        random.Random(49).shuffle(targets)

    findings = burst(detector, targets)

    assert is_scan_reported(findings) is expected
    if expected:
        assert len(findings) == 1
        # an evidence never links more than 20 flows
        assert len(set(findings[0].uids)) == min(count, 20)
        assert f"{count} distinct target IPs" in findings[0].description
        assert "unfamiliar targets" in findings[0].description


@pytest.mark.parametrize(
    "network_id,source_mac,expected",
    [
        # same device, same network: the neighbours are familiar
        (NETWORK_ID, MAC, False),
        # same device in another network
        ("other-network", MAC, True),
        # another device in the same network
        (NETWORK_ID, "02:00:00:00:02:01", True),
    ],
)
def test_familiar_neighbours_are_per_device_and_network(
    network_id: str, source_mac: str, expected: bool
) -> None:
    """What one device knows doesn't count for other devices or networks."""
    detector = ModuleFactory().create_arp_scan_detector()
    train(detector, list(range(1, 16)))
    if source_mac != MAC:
        # the other device talked to someone before, but not to these IPs
        for timestamp in (100, 500):
            detector.observe_connection(
                connection(90, timestamp, smac=source_mac), NETWORK_ID, SUBNET
            )

    findings = burst(
        detector,
        list(range(1, 16)),
        network_id=network_id,
        src_hw=source_mac,
        smac=source_mac,
    )

    assert is_scan_reported(findings) is expected


@pytest.mark.parametrize("count", [40, 149])
def test_asking_for_ips_seen_on_the_network_is_not_a_scan(count: int) -> None:
    """
    When Slips never saw the device talk to anyone, asking for IPs that
    are known to be alive is only an info-only discovery, however many
    IPs there are.
    """
    detector = ModuleFactory().create_arp_scan_detector()
    targets = get_neighbours(count)
    for target in targets:
        detector.note_that_a_requested_ip_was_answered(
            reply(target, 100), NETWORK_ID
        )

    findings = burst(detector, targets)

    assert len(findings) == 1
    assert not findings[0].scan
    assert findings[0].confidence == 0.3
    assert findings[0].facts["known_on_network"] == count
    assert not findings[0].facts["source_has_prior_contacts"]


@pytest.mark.parametrize("spacing,expected", [(1, True), (10, False)])
def test_only_requests_within_the_window_are_counted(
    spacing: float, expected: bool
) -> None:
    """
    12 IPs asked for 1 second apart fit in the 30 seconds window and are
    a scan. 10 seconds apart they don't, even if the first IP is asked
    for again at the end.
    """
    detector = ModuleFactory().create_arp_scan_detector()
    findings = []
    for index in range(12):
        flow = request(index + 1, 1000 + index * spacing)
        findings += detector.process_request(
            flow, NETWORK_ID, PROFILE, "timewindow1"
        )
    end = 1000 + 12 * spacing
    findings += detector.process_request(
        request(1, end), NETWORK_ID, PROFILE, "timewindow2"
    )
    findings += detector.flush(end + 4)

    assert is_scan_reported(findings) is expected


def test_retries_and_late_packets_are_not_counted() -> None:
    """
    Asking for the same IP 200 times is one target, and requests that
    arrive with a timestamp older than the window are ignored.
    """
    detector = ModuleFactory().create_arp_scan_detector()
    assert burst(detector, [1] * 200) == []

    for target in range(2, 15):
        late_request = request(target, 900)
        assert (
            detector.process_request(
                late_request, NETWORK_ID, PROFILE, "timewindow1"
            )
            == []
        )
    assert detector.flush(1010) == []


@pytest.mark.parametrize(
    "changes",
    [
        {"saddr": "0.0.0.0"},
        # the device asks for its own IP
        {"daddr": SOURCE},
        {"daddr": "224.0.0.1"},
        {"daddr": "255.255.255.255"},
        {"starttime": float("nan")},
        {"starttime": -1},
        {"operation": "reply"},
    ],
)
def test_invalid_requests_are_ignored(changes: dict) -> None:
    """
    Address checks, address announcements, replies and broken flows are
    not counted, however many of them there are.
    """
    detector = ModuleFactory().create_arp_scan_detector()
    assert burst(detector, list(range(1, 41)), **changes) == []


@pytest.mark.parametrize(
    "changes",
    [
        # nothing came back from the neighbour
        {"dbytes": 0},
        {"dpkts": 0},
        # the device sent no data
        {"sbytes": 0},
        {"proto": "icmp"},
        {"type_": "dns"},
        # the neighbour is not in the local network
        {"daddr": "8.8.8.8"},
        {"smac": "ff:ff:ff:ff:ff:ff"},
        {"dur": float("nan")},
    ],
)
def test_failed_or_empty_connections_are_not_learned(changes: dict) -> None:
    """
    Only local TCP/UDP connections with data in both directions can make
    a neighbour familiar. Nothing is remembered from the rest.
    """
    detector = ModuleFactory().create_arp_scan_detector()
    for timestamp in (100, 500):
        detector.observe_connection(
            connection(1, timestamp, **changes), NETWORK_ID, SUBNET
        )
    assert not detector.contacts


def build_connection_without_macs(
    flow_class: type, target: int, timestamp: float
) -> object:
    """
    Builds a connection from SOURCE to 192.168.1.<target> the way argus,
    nfdump or suricata would report it, so without MAC addresses.

    Parameters:
        flow_class: ArgusConn, NfdumpConn or SuricataFlow.
        target: last octet of the destination IP.
        timestamp: start time of the connection.
    """
    fields = dict(
        starttime=timestamp,
        endtime=str(timestamp + 1),
        proto="tcp",
        saddr=SOURCE,
        sport="50000",
        daddr=f"192.168.1.{target}",
        dport="443",
        state="CON",
        spkts=10,
        dpkts=10,
        sbytes=500,
        dbytes=1000,
        uid=f"{flow_class.__name__}-{target}-{timestamp}",
    )
    if flow_class is SuricataFlow:
        fields.update(appproto=False)
    else:
        fields.update(dur="1", dir_="->")
    if flow_class is ArgusConn:
        fields.update(appproto="", pkts=20, bytes=1500)
    return flow_class(**fields)


@pytest.mark.parametrize("flow_class", [ArgusConn, NfdumpConn, SuricataFlow])
def test_connections_of_other_input_types_are_learned(
    flow_class: type,
) -> None:
    """
    Argus, nfdump and suricata connections make neighbours familiar too.
    They have no MACs, so the MACs seen in ARP are used. The flows go
    through the same dict conversion they get in the new_flow channel.
    """
    detector = ModuleFactory().create_arp_scan_detector()
    targets = list(range(1, 16))
    for target in targets:
        detector.process_request(request(target, 50), NETWORK_ID, PROFILE, "tw")
        detector.note_that_a_requested_ip_was_answered(
            reply(target, 51), NETWORK_ID
        )
    detector.flush(2000)

    for target in targets:
        for timestamp in (2100.0, 2500.0):
            flow = build_connection_without_macs(flow_class, target, timestamp)
            flow = FlowClassifier().convert_to_flow_obj(asdict(flow))
            detector.observe_connection(flow, NETWORK_ID, SUBNET)

    assert len(detector.contacts) == 2 * len(targets)
    assert burst(detector, targets, start=3000) == []


def test_same_connection_seen_twice_counts_once() -> None:
    """
    A neighbour needs two different connections to become familiar. The
    same connection (same uid) received again doesn't count as the second.
    """
    detector = ModuleFactory().create_arp_scan_detector()
    for target in range(1, 16):
        for timestamp in (100, 500):
            flow = connection(target, timestamp, uid=f"same-flow-{target}")
            detector.observe_connection(flow, NETWORK_ID, SUBNET)
    # the device really talks to someone else, so it has a history
    train(detector, [90])

    assert is_scan_reported(burst(detector, list(range(1, 16))))


def test_requests_cant_make_their_own_targets_familiar() -> None:
    """
    Replies and connections that come after the requests are shown in
    the evidence, but they don't stop the requests from being a scan.
    """
    detector = ModuleFactory().create_arp_scan_detector()
    for target in range(1, 16):
        detector.process_request(
            request(target, 1000), NETWORK_ID, PROFILE, "timewindow1"
        )
        detector.note_that_a_requested_ip_was_answered(
            reply(target, 1001), NETWORK_ID
        )
        detector.observe_connection(connection(target, 1001), NETWORK_ID, SUBNET)

    findings = detector.flush(1004)

    assert len(findings) == 1 and findings[0].scan
    assert findings[0].facts["familiar_targets"] == 0
    assert findings[0].facts["replied_targets"] == 15
    assert findings[0].facts["used_targets"] == 15


def test_neighbour_that_changed_its_mac_is_not_familiar_anymore() -> None:
    """
    If another MAC now answers for a familiar IP, the device has to get to
    know it again. Contacts are also forgotten after the retention time.
    """
    detector = ModuleFactory().create_arp_scan_detector(
        scan_familiar_retention_days=1
    )
    train(detector, list(range(1, 16)))
    for target in range(1, 16):
        new_mac = f"02:00:00:00:02:{target:02x}"
        detector.note_that_a_requested_ip_was_answered(
            request(
                100,
                900,
                saddr=f"192.168.1.{target}",
                operation="reply",
                src_hw=new_mac,
            ),
            NETWORK_ID,
        )
    # the device still talks to someone else, so it has a history
    train(detector, [90])

    assert is_scan_reported(burst(detector, list(range(1, 16))))
    # more than one day later nothing is left to save
    assert detector.export_contacts(90000) == []


def test_cooldown_holds_back_repeats_but_not_a_new_scan() -> None:
    """
    The same discovery isn't reported again during the cooldown, but a
    scan that starts in that time is. The scan isn't repeated either.
    """
    detector = ModuleFactory().create_arp_scan_detector()
    train(detector, list(range(1, 41)))

    discovery = burst(detector, list(range(1, 41)))
    assert len(discovery) == 1 and not discovery[0].scan
    assert burst(detector, list(range(1, 41)), start=1040) == []

    scan = burst(detector, list(range(110, 151)), start=1080)
    assert len(scan) == 1 and scan[0].scan
    assert burst(detector, list(range(110, 151)), start=1120) == []


def test_memory_limits_are_respected() -> None:
    """
    4 devices each asking for 40 IPs never make the detector keep more
    devices, targets or contacts than its settings allow.
    """
    detector = ModuleFactory().create_arp_scan_detector(
        scan_max_sources=2,
        scan_max_targets=32,
        scan_broad_targets=32,
        scan_max_relationships=8,
    )
    train(detector, list(range(1, 16)))
    for source in range(100, 104):
        burst(
            detector,
            list(range(1, 41)),
            saddr=f"192.168.1.{source}",
            src_hw=f"02:00:00:00:00:{source:02x}",
        )

    assert len(detector.recent_requests_by_sender) <= 2
    assert len(detector.pending) <= 2
    assert all(
        len(recent_requests.targets) <= 32
        for recent_requests in detector.recent_requests_by_sender.values()
    )
    for cache in (
        detector.contacts,
        detector.nodes,
        detector.flow_uids,
        detector.source_history,
    ):
        assert len(cache) <= 8
    assert detector.evictions


def test_quiet_devices_are_forgotten() -> None:
    """A device that stops sending requests doesn't stay in memory."""
    detector = ModuleFactory().create_arp_scan_detector()
    burst(detector, list(range(1, 16)))
    detector.flush(2000)
    assert not detector.recent_requests_by_sender and not detector.pending


def test_restored_contacts_keep_neighbours_familiar() -> None:
    """
    Contacts exported from one detector make the same neighbours familiar
    in another one. Broken records are skipped.
    """
    detector = ModuleFactory().create_arp_scan_detector()
    train(detector, list(range(1, 16)))
    records = detector.export_contacts(1000)
    broken_records = [
        {"invalid": True},
        {**records[0], "seen": float("nan")},
        {**records[0], "source_mac": "ff:ff:ff:ff:ff:ff"},
    ]

    restored = ModuleFactory().create_arp_scan_detector()
    restored.restore_contacts(records + broken_records, 1000)

    assert len(restored.contacts) == len(detector.contacts)
    assert burst(restored, list(range(1, 16))) == []


@pytest.mark.parametrize(
    "value,expected",
    [
        ("02:00:00:00:00:01", "02:00:00:00:00:01"),
        ("ff:ff:ff:ff:ff:ff", ""),
        ("00:00:00:00:00:00", ""),
        (None, ""),
    ],
)
def test_get_unicast_mac(value: object, expected: str) -> None:
    """Only the MAC of a single device is accepted."""
    assert get_unicast_mac(value) == expected


@pytest.mark.parametrize(
    "value,expected",
    [
        ("192.168.1.1", "192.168.1.1"),
        ("0.0.0.0", ""),
        ("255.255.255.255", ""),
        ("::1", ""),
        (None, ""),
    ],
)
def test_get_unicast_ip(value: object, expected: str) -> None:
    """Only the IPv4 address of a single device is accepted."""
    assert get_unicast_ip(value) == expected


def test_neighbours_learned_during_requests_become_familiar_later() -> None:
    """
    A device that keeps sending requests is first reported as a scan.
    Once it had real connections with these neighbours, its later
    requests are not reported anymore.
    """
    detector = ModuleFactory().create_arp_scan_detector()
    targets = list(range(1, 16))
    assert is_scan_reported(burst(detector, targets))

    for timestamp in (1100, 1500):
        for target in targets:
            detector.observe_connection(
                connection(target, timestamp), NETWORK_ID, SUBNET
            )
    for timestamp in range(1020, 2020, 20):
        burst(detector, targets, start=timestamp)

    assert burst(detector, targets, start=2020) == []


def test_old_replies_are_not_counted_in_later_evidence() -> None:
    """
    A reply is only counted for the requests it answered, not for the
    requests the device sends to the same IPs later.
    """
    detector = ModuleFactory().create_arp_scan_detector(
        scan_alert_cooldown_seconds=30
    )
    for target in range(1, 41):
        detector.process_request(
            request(target, 1000), NETWORK_ID, PROFILE, "timewindow1"
        )
        detector.note_that_a_requested_ip_was_answered(
            reply(target, 1001), NETWORK_ID
        )
    first = detector.flush(1004)
    assert first[0].facts["replied_targets"] == 40

    for timestamp in (1020, 1040):
        findings = burst(detector, list(range(1, 41)), start=timestamp)
    assert findings[0].facts["replied_targets"] == 0


def test_long_scan_is_reported_again_each_time_it_grows_10_times() -> None:
    """
    12000 new IPs: the scan is confirmed once with full confidence, then
    reported again around 1000 and 10000 IPs. After it's confirmed the
    detector stops keeping every IP.
    """
    detector = ModuleFactory().create_arp_scan_detector()
    findings = []
    for i in range(1, 12001):
        flow = request(
            1,
            1000 + i * 0.1,
            saddr="10.0.0.10",
            daddr=f"10.0.{i // 256}.{i % 256}",
            uid=f"arp-{i}",
        )
        findings += detector.process_request(
            flow, "large-lan", "profile_10.0.0.10", "timewindow1", "10.0.0.0/16"
        )

    confirmed = [
        finding
        for finding in findings
        if finding.confidence == 1 and not finding.facts.get("continuation")
    ]
    still_going = [
        finding for finding in findings if finding.facts.get("continuation")
    ]
    assert confirmed
    assert len(still_going) == 2
    for finding in still_going:
        assert finding.scan
        assert finding.confidence == 1
        assert len(finding.uids) <= 20
    recent_requests = next(iter(detector.recent_requests_by_sender.values()))
    assert not recent_requests.targets
    assert detector.evictions == 0
