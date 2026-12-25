# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
from concurrent.futures import ThreadPoolExecutor
from typing import Dict
from types import SimpleNamespace
import shutil
import socket
import subprocess
import time

import pytest
import redis
from unittest.mock import MagicMock, Mock
import json
from unittest.mock import ANY

from slips_files.common.slips_utils import utils
from slips_files.core.structures.evidence import (
    ProfileID,
    TimeWindow,
    Evidence,
    EvidenceSignal,
    EvidenceType,
    Attacker,
    Direction,
    IoCType,
    ThreatLevel,
    Victim,
)
from tests.module_factory import ModuleFactory
from slips_files.core.structures.alerts import Alert
from slips_files.core.structures.risk_weights import RiskWeight


@pytest.mark.parametrize("member", [False, True])
def test_alert_membership_does_not_read_historical_lists(member: bool) -> None:
    """Use one indexed lookup regardless of the number of old alerts.

    Parameters:
        member: Whether the indexed evidence was already correlated.
    """
    handler = ModuleFactory().create_alert_handler_obj()
    handler.r = MagicMock()
    handler.r.smismember.return_value = [1, int(member)]
    handler.get_profileid_twid_alerts = Mock(side_effect=AssertionError("Historical scan"))
    assert handler.is_evidence_in_past_alert("profile_1", "timewindow1", "evidence") is member
    handler.r.smismember.assert_called_once_with(
        "profile_1_timewindow1:alerted_evidence", ["__indexed__", "evidence"])
    handler.r.hget.assert_not_called()


def test_alert_membership_upgrades_retained_alerts_with_expiry() -> None:
    """Build a complete expiring index when a retained run predates the new index."""
    handler = ModuleFactory().create_alert_handler_obj()
    handler.r = MagicMock()
    handler.r.smismember.return_value = [0, 0]
    handler.r.sismember.side_effect = [False, True]
    handler.get_profileid_twid_alerts = Mock(return_value={"old-alert": '["old-1","old-2"]'})
    handler.default_ttl = 600
    assert handler.is_evidence_in_past_alert("profile_1", "timewindow1", "old-2") is True
    pipeline = handler.r.pipeline.return_value
    pipeline.sadd.assert_called_once_with("profile_1_timewindow1:alerted_evidence", "__indexed__", "old-1", "old-2")
    pipeline.expire.assert_called_once_with("profile_1_timewindow1:alerted_evidence", 600)
    pipeline.execute.assert_called_once_with()


def test_unalerted_processed_evidence_fetches_only_uncorrelated_records() -> None:
    """Exclude past alerts, unprocessed findings and deleted records before decoding."""
    handler = ModuleFactory().create_alert_handler_obj()
    handler.r = MagicMock()
    handler.r.sismember.return_value = True
    handler.r.sdiff.return_value = ["pending", "deleted"]
    handler.r.hmget.return_value = ['{"id":"pending"}', None]
    assert handler.get_unalerted_processed_evidence("profile_1", "timewindow1") == {"pending": '{"id":"pending"}'}
    handler.r.sdiff.assert_called_once_with(
        f"{handler.constants.PROCESSED_EVIDENCE}_profile_1_timewindow1",
        "profile_1_timewindow1:alerted_evidence")
    handler.r.hgetall.assert_not_called()


@pytest.mark.parametrize(
    "threat_info, expected",
    [
        ({"source": "feed-one"}, "feed-one"),
        ('{"source": "feed-two"}', "feed-two"),
        ("legacy-feed", "legacy-feed"),
    ],
)
def test_domain_evidence_accepts_legacy_threat_intelligence_values(
    threat_info: object, expected: str
) -> None:
    """Malformed cached TI must not crash evidence generation.

    Parameters:
        threat_info: Cached domain intelligence in a legacy representation.
        expected: Source shown on the evidence entity.
    """
    handler = ModuleFactory().create_alert_handler_obj()
    handler.get_domain_data = Mock(
        return_value={"threatintelligence": threat_info}
    )
    attacker = SimpleNamespace(ioc_type=IoCType.DOMAIN, value="example.test")
    evidence = SimpleNamespace(attacker=attacker, victim=None)

    result = handler._get_more_info_about_evidence(evidence)

    assert result.attacker.TI == expected


@pytest.mark.parametrize(
    "set_return_value, expected_result",
    [
        (True, True),
        (None, False),
    ],
)
def test_try_claim_alert_generation_is_scoped_to_profile_and_timewindow(
    set_return_value: object,
    expected_result: bool,
) -> None:
    """Verify the claim key is scoped per profile/tw and reflects SET NX."""
    alert_handler = ModuleFactory().create_alert_handler_obj()
    alert_handler.r = MagicMock()
    alert_handler.r.set.return_value = set_return_value

    result = alert_handler.try_claim_alert_generation(
        "profile_192.168.1.20",
        "timewindow4",
    )

    assert result is expected_result
    alert_handler.r.set.assert_called_once_with(
        "alert_claim:profile_192.168.1.20:timewindow4",
        1,
        nx=True,
        px=300_000,
    )


@pytest.mark.parametrize(
    "profile_ip, twid, alert_id, evidence_ids, "
    "expected_old_alerts, expected_new_alerts",
    [
        # Testcase 1: No previous alerts
        (
            "192.168.1.20",
            1,
            "1234",
            ["ev1", "ev2", "ev3"],
            {},
            {"1234": ["ev3", "ev2", "ev1"]},
        ),
        # Testcase 2: Update previous alerts
        (
            "192.168.1.40",
            2,
            "5678",
            ["ev4", "ev5"],
            {"old_alert_id_8987": '["ev1", "ev2"]'},
            {
                "old_alert_id_8987": ["ev1", "ev2"],
                "5678": ["ev5", "ev4"],
            },
        ),
    ],
)
def test_set_evidence_causing_alert(
    profile_ip,
    twid,
    alert_id,
    evidence_ids,
    expected_old_alerts,
    expected_new_alerts,
):
    alert_handler = ModuleFactory().create_alert_handler_obj()
    alert_handler.r = MagicMock()
    alert_handler.r.hget.return_value = json.dumps(expected_old_alerts)
    alert = Alert(
        id=alert_id,
        profile=ProfileID(profile_ip),
        timewindow=TimeWindow(
            twid,
            start_time="2024-10-04T18:46:50+03:00",
            end_time="2024-10-04T19:46:50+03:00",
        ),
        last_evidence=Evidence(
            evidence_type=EvidenceType.ARP_SCAN,
            description="ARP scan detected",
            attacker=Attacker(
                direction=Direction.SRC,
                ioc_type=IoCType.IP,
                value="192.168.1.20",
            ),
            threat_level=ThreatLevel.INFO,
            profile=ProfileID(profile_ip),
            timewindow=TimeWindow(twid),
            uid=[],
            timestamp="1728417813.8868346",
        ),
        accumulated_threat_level=30,
        last_flow_datetime="2024/10/04 15:45:30.123456+0000",
        correl_id=evidence_ids,
    )
    alert_handler.set_evidence_causing_alert(alert)

    alert_handler.r.incr.assert_not_called()
    pipeline = alert_handler.r.pipeline.return_value
    pipeline.hset.assert_called_once_with(
        f"profile_{profile_ip}_timewindow{twid}", "alerts", ANY
    )
    called_args, _ = pipeline.hset.call_args
    pipeline.sadd.assert_called_once()
    assert pipeline.sadd.call_args.args[:2] == (
        f"profile_{profile_ip}_timewindow{twid}:alerted_evidence", "__indexed__")
    assert set(pipeline.sadd.call_args.args[2:]) == set(evidence_ids)
    pipeline.execute.assert_called_once_with()
    alerts_added: Dict[str, str] = json.loads(called_args[2])
    for alert_id, expected_evidence_list in expected_new_alerts.items():
        assert alert_id in alerts_added
        added_evidence_list = json.loads(alerts_added[alert_id])
        assert sorted(expected_evidence_list) == sorted(added_evidence_list)


def test_set_alert_increments_number_of_alerts_once_published():
    """set_alert() must only count the alert after it's published."""
    alert_handler = ModuleFactory().create_alert_handler_obj()
    alert_handler.r = MagicMock()
    alert_handler.r.hget.return_value = None
    alert_handler.set_evidence_causing_alert = Mock()
    alert_handler._set_accumulated_threat_level = Mock()
    alert_handler.publish = Mock()
    alert_handler.channels = Mock()
    alert_handler.channels.NEW_ALERT = "new_alert"
    alert = Alert(
        id="1234",
        profile=ProfileID("192.168.1.20"),
        timewindow=TimeWindow(
            1,
            start_time="2024-10-04T18:46:50+03:00",
            end_time="2024-10-04T19:46:50+03:00",
        ),
        last_evidence=Evidence(
            evidence_type=EvidenceType.ARP_SCAN,
            description="ARP scan detected",
            attacker=Attacker(
                direction=Direction.SRC,
                ioc_type=IoCType.IP,
                value="192.168.1.20",
            ),
            threat_level=ThreatLevel.INFO,
            profile=ProfileID("192.168.1.20"),
            timewindow=TimeWindow(1),
            uid=[],
            timestamp="1728417813.8868346",
        ),
        accumulated_threat_level=30,
        last_flow_datetime="2024/10/04 15:45:30.123456+0000",
        correl_id=["ev1"],
    )

    alert_handler.set_alert(alert)

    alert_handler.set_evidence_causing_alert.assert_called_once_with(alert)
    alert_handler.publish.assert_called_once()
    alert_handler.r.incr.assert_called_once_with("number_of_alerts", 1)


@pytest.fixture
def redis_of_this_test():
    """A client of a redis server that is started only for one test, on a
    free port, so the redis of a running Slips is never touched. Storing,
    deleting and counting evidence is done by scripts that run inside redis,
    so these tests need a real one.
    """
    redis_server_path = shutil.which("redis-server")
    if not redis_server_path:
        pytest.skip("redis-server is not installed")
    with socket.socket() as free_port_finder:
        free_port_finder.bind(("127.0.0.1", 0))
        redis_port = free_port_finder.getsockname()[1]
    redis_server = subprocess.Popen(
        [redis_server_path, "--bind", "127.0.0.1", "--port", str(redis_port),
         "--save", "", "--appendonly", "no", "--loglevel", "warning"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    redis_client = redis.Redis(host="127.0.0.1", port=redis_port, decode_responses=True)
    try:
        for _ in range(100):
            try:
                redis_client.ping()
                break
            except redis.ConnectionError:
                time.sleep(0.05)
        else:
            pytest.fail("the redis server of this test did not start")
        yield redis_client
    finally:
        redis_client.close()
        redis_server.terminate()
        redis_server.wait(timeout=5)


def test_evidence_is_counted_once_when_stored_or_deleted_many_times_at_once(
    redis_of_this_test: redis.Redis,
) -> None:
    """The number of evidence stays equal to the evidence stored in redis
    when the same evidence is stored, and later deleted, many times at the
    same moment. Deleting an evidence that is already gone doesn't lower it.

    Parameters:
        redis_of_this_test: Client of the redis server of this test.
    """
    alert_handler = ModuleFactory().create_alert_handler_obj()
    alert_handler.r = redis_of_this_test
    alert_handler.add_profile = Mock()
    alert_handler.set_flow_causing_evidence = Mock()
    alert_handler._get_more_info_about_evidence = Mock(side_effect=lambda evidence: evidence)
    evidence = Evidence(
        evidence_type=EvidenceType.SSH_SUCCESSFUL,
        description="Observed SSH login",
        attacker=Attacker(Direction.SRC, IoCType.IP, "10.0.0.1"),
        threat_level=ThreatLevel.INFO,
        profile=ProfileID("10.0.0.1"),
        timewindow=TimeWindow(1),
        uid=["connection-1"],
        timestamp="1233242354.3",
    )
    evidence_hash = "profile_10.0.0.1_timewindow1_evidence"
    evidence_counter = alert_handler.constants.NUMBER_OF_EVIDENCE
    alert_handler.init_evidence_number()

    with ThreadPoolExecutor(max_workers=8) as threads:
        store_calls = [threads.submit(alert_handler.set_evidence, evidence, False)
                       for _ in range(40)]
        was_stored = [store_call.result() for store_call in store_calls]
    assert was_stored.count(True) == 1
    assert redis_of_this_test.hlen(evidence_hash) == 1
    assert int(redis_of_this_test.get(evidence_counter)) == 1

    with ThreadPoolExecutor(max_workers=8) as threads:
        delete_calls = [threads.submit(alert_handler.delete_evidence,
                                       "profile_10.0.0.1", "timewindow1", evidence.id)
                        for _ in range(40)]
        was_deleted = [delete_call.result() for delete_call in delete_calls]
    assert was_deleted.count(True) == 1
    assert redis_of_this_test.hlen(evidence_hash) == 0
    assert int(redis_of_this_test.get(evidence_counter)) == 0

    assert not alert_handler.delete_evidence("profile_10.0.0.1", "timewindow1", evidence.id)
    assert int(redis_of_this_test.get(evidence_counter)) == 0


@pytest.mark.parametrize(
    "number_before_start, expected_number",
    [
        # redis was never used by slips
        (None, 0),
        # slips is restarted: the number it has is kept, not counted again
        (10, 10),
        # older slips versions could leave a negative number
        (-7174, 3),
    ],
)
def test_init_evidence_number_keeps_a_valid_number_and_recounts_a_negative_one(
    redis_of_this_test: redis.Redis,
    number_before_start: int | None,
    expected_number: int,
) -> None:
    """Starting the evidence handler doesn't reset the number of evidence
    that redis already has. Only a negative number is replaced, by the
    number of evidence stored in all profiles and timewindows.

    Parameters:
        redis_of_this_test: Client of the redis server of this test.
        number_before_start: The number of evidence in redis before the
            start. None when it was never set.
        expected_number: The number of evidence after the start.
    """
    alert_handler = ModuleFactory().create_alert_handler_obj()
    alert_handler.r = redis_of_this_test
    evidence_counter = alert_handler.constants.NUMBER_OF_EVIDENCE
    if number_before_start is not None:
        # slips used this redis before: it has 3 evidence in 2 profiles
        redis_of_this_test.hset(
            "profile_10.0.0.1_timewindow1_evidence",
            mapping={"evidence-1": "{}", "evidence-2": "{}"},
        )
        redis_of_this_test.hset("profile_10.0.0.2_timewindow4_evidence", "evidence-3", "{}")
        redis_of_this_test.set(evidence_counter, number_before_start)

    alert_handler.init_evidence_number()

    assert int(redis_of_this_test.get(evidence_counter)) == expected_number


@pytest.mark.parametrize(
    "evidence_exists, expected",
    [
        (None, True),  # new evidence → added
        ("{}", False),  # already exists → ignored
    ],
)
@pytest.mark.parametrize(
    "evidence_type, expected_signal",
    [
        (EvidenceType.ANOMALOUS_FLOW, EvidenceSignal.DAMP),
        (EvidenceType.SSH_SUCCESSFUL, EvidenceSignal.PAMP),
        (EvidenceType.MALICIOUS_FLOW, EvidenceSignal.DAMP),
    ],
)
@pytest.mark.parametrize("notify", [True, False])
def test_set_evidence(
    evidence_exists,
    expected,
    evidence_type,
    expected_signal,
    notify,
):
    db = ModuleFactory().create_alert_handler_obj()

    db.add_profile = Mock()
    db.conf.disabled_detections = Mock(return_value=[])
    db.publish = Mock()
    db.set_flow_causing_evidence = Mock()
    db._get_more_info_about_evidence = Mock(side_effect=lambda e: e)

    db.constants = Mock()
    db.constants.NUMBER_OF_EVIDENCE = "num_evidence"

    db.channels = Mock()
    db.channels.EVIDENCE_ADDED = "evidence_added"

    db.r = Mock()
    # the redis script that stores the evidence returns 0 when the evidence
    # is already stored
    db.r.eval = Mock(return_value=0 if evidence_exists else 1)

    test_ip = "192.168.1.1"

    attacker = Attacker(
        direction=Direction.SRC,
        ioc_type=IoCType.IP,
        value=test_ip,
    )
    victim = Victim(
        direction=Direction.DST,
        ioc_type=IoCType.IP,
        value="8.8.8.8",
    )

    evidence = Evidence(
        evidence_type=evidence_type,
        attacker=attacker,
        victim=victim,
        threat_level=ThreatLevel.INFO,
        confidence=0.8,
        description=f"SSH Successful to IP : 8.8.8.8 . From IP {test_ip}",
        profile=ProfileID(ip=test_ip),
        timewindow=TimeWindow(number=1),
        uid=["123"],
        timestamp="1233242354.3",
    )

    result = db.set_evidence(evidence, notify=notify)

    assert result is expected
    assert evidence.evidence_signal == expected_signal

    if expected:
        if notify:
            db.publish.assert_called_once()
        else:
            db.publish.assert_not_called()
        # the evidence is the last thing given to the redis script
        stored_evidence = json.loads(db.r.eval.call_args.args[-1])
        assert stored_evidence["evidence_signal"] == expected_signal.name
        if notify:
            published_evidence = json.loads(db.publish.call_args.args[1])
            assert published_evidence == stored_evidence
        else:
            db.publish_evidence_added(evidence)
            published_evidence = json.loads(db.publish.call_args.args[1])
            assert published_evidence == stored_evidence
    else:
        db.publish.assert_not_called()


@pytest.mark.parametrize(
    "max_threat_level, cur_threat_level, expected_max",
    [
        ("info", "info", utils.threat_levels["info"]),
        ("critical", "info", utils.threat_levels["critical"]),
        ("high", "critical", utils.threat_levels["critical"]),
    ],
)
def test_update_max_threat_level(
    max_threat_level, cur_threat_level, expected_max
):
    alert_handler = ModuleFactory().create_alert_handler_obj()
    profileid = "profile_192.168.1.1"
    alert_handler.r = MagicMock()
    alert_handler.r.hget.return_value = max_threat_level
    alert_handler.set_max_threat_level = MagicMock()

    assert (
        alert_handler.update_max_threat_level(profileid, cur_threat_level)
        == expected_max
    )

    old_level = utils.threat_levels[max_threat_level]
    cur_level = utils.threat_levels[cur_threat_level]
    if old_level < cur_level:
        alert_handler.set_max_threat_level.assert_called_once_with(
            profileid, cur_threat_level
        )
    else:
        alert_handler.set_max_threat_level.assert_not_called()


@pytest.mark.parametrize(
    "profileid, twid, expected_result",
    [
        # Testcase 1: Accumulated threat level is present
        ("profile1", "twid1", 2.5),
        # Testcase 2: Accumulated threat level is not present
        ("profile2", "twid2", 0.0),
    ],
)
def test_get_accumulated_threat_level(profileid, twid, expected_result):
    alert_handler = ModuleFactory().create_alert_handler_obj()
    alert_handler.r = MagicMock()
    alert_handler.r.zscore.return_value = expected_result

    result = alert_handler.get_accumulated_threat_level(profileid, twid)

    assert result == expected_result
    alert_handler.r.zscore.assert_called_once_with(
        "accumulated_threat_levels", f"{profileid}_{twid}"
    )


@pytest.mark.parametrize(
    "profileid, twid, stored_alerts, expected_result",
    [
        # Testcase 1: Alerts exist for the given profileid and twid
        (
            "profile123",
            "twid456",
            '{"profile123_twid456_alert1": ["ev1", "ev2", "ev3"], '
            '"profile123_twid456_alert2": ["ev4", "ev5"]}',
            {
                "profile123_twid456_alert1": ["ev1", "ev2", "ev3"],
                "profile123_twid456_alert2": ["ev4", "ev5"],
            },
        ),
        # Testcase 2: No alerts exist for the given profileid and twid
        ("profile123", "twid456", None, {}),
        # Testcase 3: Empty alerts string
        ("profile123", "twid456", "", {}),
    ],
)
def test_get_profileid_twid_alerts(
    profileid, twid, stored_alerts, expected_result
):
    alert_handler = ModuleFactory().create_alert_handler_obj()
    alert_handler.r = MagicMock()
    alert_handler.r.hget.return_value = stored_alerts

    result = alert_handler.get_profileid_twid_alerts(profileid, twid)
    assert result == expected_result
    alert_handler.r.hget.assert_called_once_with(
        f"{profileid}_{twid}", "alerts"
    )


@pytest.mark.parametrize(
    "evidence_ID, returned_uids, expected_result",
    [
        # Testcase 1: Flows causing evidence exist
        (
            "evidence1",
            '["flow1", "flow2", "flow3"]',
            ["flow1", "flow2", "flow3"],
        ),
        # Testcase 2: No flows causing evidence
        ("evidence2", None, []),
    ],
)
def test_get_flows_causing_evidence(
    evidence_ID, returned_uids, expected_result
):
    alert_handler = ModuleFactory().create_alert_handler_obj()
    alert_handler.r = MagicMock()
    alert_handler.r.hget.return_value = returned_uids

    result = alert_handler.get_flows_causing_evidence(evidence_ID)

    alert_handler.r.hget.assert_called_once_with(
        "flows_causing_evidence", evidence_ID
    )
    assert result == expected_result


@pytest.mark.parametrize(
    "stored_value, candidate_risk_weight, expected_result, should_update",
    [
        (
            {
                "risk_weight": RiskWeight.MEDIUM.weight,
                "profile": "profile_10.0.0.1",
            },
            RiskWeight.HIGH,
            RiskWeight.HIGH,
            True,
        ),
        (
            {
                "risk_weight": RiskWeight.HIGH.weight,
                "profile": "profile_10.0.0.1",
            },
            RiskWeight.MEDIUM,
            RiskWeight.HIGH,
            False,
        ),
        ({}, RiskWeight.LOW, RiskWeight.LOW, False),
    ],
)
def test_update_max_seen_risk_weight(
    stored_value: dict,
    candidate_risk_weight: RiskWeight,
    expected_result: RiskWeight,
    should_update: bool,
) -> None:
    alert_handler = ModuleFactory().create_alert_handler_obj()
    alert_handler.r = MagicMock()
    alert_handler.r.hgetall.return_value = stored_value
    alert_handler._set_max_seen_risk_weight = MagicMock()

    result = alert_handler.update_max_seen_risk_weight(
        "profile_192.168.1.1", candidate_risk_weight
    )

    assert result == expected_result
    if should_update:
        alert_handler._set_max_seen_risk_weight.assert_called_once_with(
            "profile_192.168.1.1", candidate_risk_weight
        )
    else:
        alert_handler._set_max_seen_risk_weight.assert_not_called()


@pytest.mark.parametrize(
    "stored_value, expected_result",
    [
        (
            {
                "risk_weight": RiskWeight.MEDIUM.weight,
                "profile": "profile_10.0.0.1",
            },
            {
                "risk_weight": RiskWeight.MEDIUM,
                "profile": "profile_10.0.0.1",
            },
        ),
        ({}, {"risk_weight": RiskWeight.LOW, "profile": ""}),
    ],
)
def test_get_max_seen_risk_weight_defaults(
    stored_value: dict, expected_result: dict
) -> None:
    alert_handler = ModuleFactory().create_alert_handler_obj()
    alert_handler.r = MagicMock()
    alert_handler.r.hgetall.return_value = stored_value

    result = alert_handler.get_max_seen_risk_weight()

    assert result == expected_result


@pytest.mark.parametrize(
    "profileid, twid, alert_id, expected_alert",
    [
        # Testcase 1: Alert exists in the database
        ("profile1", "twid1", "profile1_twid1_alert1", ["ev1", "ev2", "ev3"]),
        # Testcase 2: No alert exists in the database
        ("profile2", "twid2", "profile2_twid2_alert2", False),
    ],
)
def test_get_evidence_causing_alert(profileid, twid, alert_id, expected_alert):
    alert_handler = ModuleFactory().create_alert_handler_obj()
    alert_handler.r = MagicMock()
    alert_handler.r.hget.return_value = (
        '{"profile1_twid1_alert1": ["ev1", "ev2", "ev3"]}'
    )

    result = alert_handler.get_evidence_causing_alert(
        profileid, twid, alert_id
    )

    alert_handler.r.hget.assert_called_once_with(
        f"{profileid}_{twid}", "alerts"
    )
    assert result == expected_alert


@pytest.mark.parametrize(
    "existing_start, known_windows, first_start, fallback_time, expected_start",
    [
        (0.0, [], None, None, 0.0),
        (None, [(b"timewindow5", 500.0)], None, None, 380.0),
        (None, [], 100.0, None, 220.0),
        (None, [], None, "350.5", 350.5),
        (
            None,
            [],
            None,
            "2024/10/04 15:45:30.123456+0000",
            1728056730.123456,
        ),
    ],
)
def test_get_tw_limits_recovers_when_redis_anchor_is_missing(
    existing_start: float | None,
    known_windows: list[tuple[bytes, float]],
    first_start: float | None,
    fallback_time: object,
    expected_start: float,
) -> None:
    """Test time-window limits survive expired Redis window metadata."""
    alert_handler = ModuleFactory().create_alert_handler_obj()
    alert_handler.r = MagicMock()
    alert_handler.width = 60.0
    alert_handler.get_tw_start_time = Mock(return_value=existing_start)
    alert_handler.r.zrange.return_value = known_windows
    alert_handler.get_first_flow_time = Mock(return_value=first_start)

    start, end = alert_handler.get_tw_limits(
        "profile_10.0.0.1",
        "timewindow3",
        fallback_time,
    )

    assert start == expected_start
    assert end == expected_start + alert_handler.width



@pytest.mark.parametrize(
    "ti_value, expected_ti",
    [
        # normal case: the TI info is a dict
        ({"source": "feed.csv"}, "feed.csv"),
        # TI info stored as a json str
        ('{"source": "feed.csv"}', "feed.csv"),
        # TI info stored as a plain str (issue #1873)
        ("feed.csv", "feed.csv"),
    ],
)
def test_get_more_info_about_evidence_with_str_ti(
    ti_value: object, expected_ti: str
) -> None:
    db = ModuleFactory().create_alert_handler_obj()
    db.get_domain_data = Mock(return_value={"threatintelligence": ti_value})
    db.get_ip_identification = Mock(return_value={})
    db.get_asn_info = Mock(return_value=None)
    evidence = Evidence(
        evidence_type=EvidenceType.ANOMALOUS_FLOW,
        description="https anomaly",
        attacker=Attacker(
            direction=Direction.SRC, ioc_type=IoCType.IP, value="192.168.1.2"
        ),
        victim=Victim(
            direction=Direction.DST, ioc_type=IoCType.DOMAIN, value="evil.com"
        ),
        threat_level=ThreatLevel.LOW,
        profile=ProfileID("192.168.1.2"),
        timewindow=TimeWindow(1),
        uid=[],
        timestamp="1728417813.8868346",
    )

    evidence = db._get_more_info_about_evidence(evidence)

    assert evidence.victim.TI == expected_ti
    
    
@pytest.mark.parametrize("cached", [[], ["icanhazip.com", "shared.example.com"]])
@pytest.mark.parametrize("observed", ["icanhazip.com", "unrelated.example.com"])
def test_enrichment_preserves_observed_http_host(cached: list[str], observed: str) -> None:
    """Retain the actual request host when DNS enrichment is absent or shared.

    Parameters:
        cached: Names previously resolved to this destination IP.
        observed: Actual HTTP Host, independent of other CDN names.
    """
    handler = ModuleFactory().create_alert_handler_obj()
    handler.get_ip_identification = Mock(return_value={"queries": cached, "SNI": "icanhazip.com"})
    victim = Victim(direction=Direction.DST, ioc_type=IoCType.IP,
                    value="104.16.184.241", queries=[observed])
    evidence = SimpleNamespace(attacker=None, victim=victim)
    result = handler._get_more_info_about_evidence(evidence)
    assert result.victim.queries == [observed]
    assert result.victim.SNI is None
