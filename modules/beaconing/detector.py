"""Keeps the latest connections of each source/destination pair and checks
if they repeat on a regular schedule (beaconing)."""

import ipaddress
import json
import math
from collections import OrderedDict, deque
from dataclasses import dataclass, field, replace
from statistics import median
from typing import Any

from modules.anomaly_detection_services.utils import get_median_and_spread
from slips_files.common.flow_direction import is_tcp_initiator_known
from .settings import BeaconingSettings

# a time so far in the past that it means "this never happened"
NEVER = -1e30
# we remember the uids of at most this many flows to skip repeated ones
MAX_SEEN_UIDS = 32768
# 9999-12-31 23:59:59 UTC. flows that claim to start later are ignored.
MAX_TIMESTAMP = 253402300799
# durations, bytes and packet counts above this are ignored as broken
MAX_FLOW_NUMBER = 1e16
# zeek connection states where the destination replied to the source
ANSWERED_TCP_STATES = {"sf", "s1", "s2", "s3", "rsto", "rstr", "established"}
# the evidence kinds that channels remember their last alert time for
EVIDENCE_KINDS = {"periodic", "c2"}


def _is_special_address(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    """
    Returns True for addresses that do not belong to one single host
    (multicast, broadcast, loopback, unspecified and reserved addresses).
    """
    return (
        ip.is_multicast
        or ip.is_loopback
        or ip.is_unspecified
        or ip.is_reserved
        or str(ip) == "255.255.255.255"
    )


def _is_multicast_mac(mac: Any) -> bool:
    """
    Returns True if this MAC address is a multicast or broadcast one.
    Those have the lowest bit of their first byte set to 1.
    """
    mac = str(mac or "").replace(":", "").replace("-", "")
    return bool(len(mac) == 12 and int(mac[:2], 16) & 1)


@dataclass(frozen=True, slots=True)
class ConnectionSummary:
    """
    The few numbers of one connection that are needed to look for
    beaconing. src is the IP that started the connection.
    The packet timing detector also uses this class to describe one
    packet, so that it can use the same math.
    """

    uid: str
    # when the connection started, as a unix timestamp
    timestamp: float
    duration: float
    src: str
    dst: str
    port: int
    proto: str
    # bytes and packets sent by src, and the ones it received back
    sent: float
    received: float
    packets_sent: float
    packets_received: float
    # True if the destination replied
    answered: bool
    interface: str = "default"
    # number of the slips time window the connection belongs to
    timewindow: int = 0

    @classmethod
    def from_flow(cls, flow: dict[str, Any]) -> "ConnectionSummary | None":
        """
        Builds a ConnectionSummary from a conn flow.

        Parameters:
            flow: a slips conn flow as a dict.

        Returns:
            None for flows we can not or should not look at: flows that
            are not TCP or UDP, TCP connections that we did not see the
            start of, broadcast and multicast traffic, and flows with
            missing or broken values.
        """
        try:
            proto = str(flow.get("proto", "")).lower()
            if flow.get("type_") != "conn" or proto not in {"tcp", "udp"}:
                return None
            if not is_tcp_initiator_known(
                str(flow["proto"]), flow.get("history")
            ):
                return None
            src_ip = ipaddress.ip_address(flow["saddr"])
            dst_ip = ipaddress.ip_address(flow["daddr"])
            if (
                src_ip == dst_ip
                or _is_special_address(src_ip)
                or _is_special_address(dst_ip)
            ):
                return None
            if _is_multicast_mac(flow.get("smac")) or _is_multicast_mac(
                flow.get("dmac")
            ):
                return None
            port = int(flow["dport"])
            if not 0 < port <= 65535:
                return None
            uid = flow["uid"]
            if not isinstance(uid, str) or not 0 < len(uid) <= 256:
                return None
            flow_numbers = [
                float(flow.get(field_name) or 0)
                for field_name in (
                    "starttime",
                    "dur",
                    "sbytes",
                    "dbytes",
                    "spkts",
                    "dpkts",
                )
            ]
            if (
                not all(
                    math.isfinite(number) and 0 <= number < MAX_FLOW_NUMBER
                    for number in flow_numbers
                )
                or flow_numbers[0] > MAX_TIMESTAMP
            ):
                return None
            (
                timestamp,
                duration,
                sent,
                received,
                packets_sent,
                packets_received,
            ) = flow_numbers
            # udp has no handshake, so any packet coming back is an answer
            conn_state = str(flow.get("state", "")).replace(" ", "").lower()
            answered = packets_received > 0 and (
                proto == "udp" or conn_state in ANSWERED_TCP_STATES
            )
            return cls(
                uid=uid,
                timestamp=timestamp,
                duration=duration,
                src=str(src_ip),
                dst=str(dst_ip),
                port=port,
                proto=proto,
                sent=sent,
                received=received,
                packets_sent=packets_sent,
                packets_received=packets_received,
                answered=answered,
                interface=str(flow.get("interface") or "default"),
            )
        except (KeyError, ValueError, TypeError, OverflowError):
            return None


def get_fit_quality(fit: dict[str, float]) -> tuple[float, float]:
    """
    Returns a value used to compare two results of
    find_repeating_interval(). The bigger one is the better fit: more gaps
    follow the schedule, fewer beacons are missing, and when those are
    equal, the one with less jitter wins.
    """
    return fit["support"] - 0.1 * fit["missed"], -fit["jitter"]


def get_next_report_count(count: int, growth_factor: int) -> int:
    """
    Returns the number of connections (or packets) at which a pattern that
    keeps going should be reported again. With a growth factor of 10 this
    is the next of 10, 100, 1000, ... that is bigger than count.
    """
    next_count = growth_factor
    while next_count <= count:
        next_count *= growth_factor
    return next_count


def _pick_periods_to_try(sorted_gaps: list[float]) -> set[float]:
    """
    Returns a few of the gaps to try as the period: the median and the
    10%, 25%, 75% and 90% points of the sorted gaps.
    The median alone is not enough, because when beacons are missed many
    gaps are 2 or 3 times the real period, which moves the median.
    """
    periods_to_try = {median(sorted_gaps)}
    for fraction in (0.1, 0.25, 0.75, 0.9):
        index = min(len(sorted_gaps) - 1, int(fraction * len(sorted_gaps)))
        periods_to_try.add(sorted_gaps[index])
    return periods_to_try


def _measure_fit_to_period(
    gaps: list[float], period: float, settings: BeaconingSettings
) -> dict[str, float]:
    """
    Checks how well the gaps follow the given period.
    A gap follows the period when it is close to 1x the period, or close
    to 2x, 3x, ... of it, which happens when beacons in between are missed.

    Returns:
        an empty dict when too few gaps follow the period. otherwise the
        same dict find_repeating_interval() returns.
    """
    # how many periods fit in each gap. 1 means no beacon was missed.
    periods_per_gap = [max(1, round(gap / period)) for gap in gaps]
    indexes_of_matching_gaps = [
        index
        for index, (gap, periods_in_gap) in enumerate(
            zip(gaps, periods_per_gap)
        )
        if periods_in_gap <= settings.max_missed + 1
        and abs(gap - periods_in_gap * period)
        <= settings.jitter_tolerance * period
    ]
    fraction_without_missed_beacons = sum(
        periods_per_gap[index] == 1 for index in indexes_of_matching_gaps
    ) / len(gaps)
    support = len(indexes_of_matching_gaps) / len(gaps)
    # at least half of the gaps must be exactly one period long, otherwise
    # the real period is probably a different one
    if fraction_without_missed_beacons < 0.5 or support < settings.min_support:
        return {}
    # divide the longer gaps by the number of periods in them, so every
    # matching gap gives one measurement of the period
    measured_periods = [
        gaps[index] / periods_per_gap[index]
        for index in indexes_of_matching_gaps
    ]
    typical_period, spread = get_median_and_spread(measured_periods, 0)
    missed = sum(
        periods_per_gap[index] > 1 for index in indexes_of_matching_gaps
    ) / len(gaps)
    return {
        "period": typical_period,
        "support": support,
        "jitter": spread / max(typical_period, 1e-9),
        "missed": missed,
    }


def find_repeating_interval(
    gaps: list[float], settings: BeaconingSettings
) -> dict[str, float]:
    """
    Looks for one period (in seconds) that most of the gaps follow.

    Parameters:
        gaps: seconds between each event and the next one, in time order.
        settings: the limits to use: shortest and longest period, allowed
            jitter, and how many beacons in a row may be missing.

    Returns:
        an empty dict if the gaps do not follow any period. otherwise a
        dict with:
        - period: the period in seconds.
        - support: fraction of the gaps that follow the period.
        - jitter: how much the gaps differ from the period, as a fraction
          of the period.
        - missed: fraction of the gaps that are 2 or more periods long.
    """
    if len(gaps) < settings.min_connections - 1:
        return {}
    usable_gaps = sorted(
        gap for gap in gaps if gap >= settings.min_period_seconds
    )
    if not usable_gaps:
        return {}
    best_fit: dict[str, float] = {}
    for period in _pick_periods_to_try(usable_gaps):
        if (
            not settings.min_period_seconds
            <= period
            <= settings.max_period_seconds
        ):
            continue
        fit = _measure_fit_to_period(gaps, period, settings)
        if not fit:
            continue
        if not best_fit or get_fit_quality(fit) > get_fit_quality(best_fit):
            best_fit = fit
    return best_fit


def _find_burst_start_times(
    start_times: list[float], gaps: list[float], settings: BeaconingSettings
) -> list[float]:
    """
    Some beacons open a few connections quickly one after the other, then
    stay quiet until the next beacon. The gaps of these are a mix of very
    short and long ones, so they do not look regular, but the starts of
    the bursts do.
    This splits the gaps into "short" and "long" at the biggest jump in
    the sorted gaps, and takes every connection that comes after a long
    gap as the start of a burst.

    Returns:
        the start time of each burst, or an empty list when the gaps do
        not clearly split into short and long ones.
    """
    sorted_gaps = sorted(gap for gap in gaps if gap > 0)
    if len(sorted_gaps) < settings.min_connections:
        return []
    index_of_biggest_jump = max(
        range(1, len(sorted_gaps)),
        key=lambda i: sorted_gaps[i] / max(sorted_gaps[i - 1], 1e-9),
    )
    shortest_long_gap = sorted_gaps[index_of_biggest_jump]
    longest_short_gap = sorted_gaps[index_of_biggest_jump - 1]
    # only call it bursts when long gaps are over 4 times the short ones
    if not shortest_long_gap > 4 * longest_short_gap:
        return []
    short_long_boundary = math.sqrt(shortest_long_gap * longest_short_gap)
    return [start_times[0]] + [
        start_times[index + 1]
        for index, gap in enumerate(gaps)
        if gap > short_long_boundary
    ]


def _summarise_sizes_and_durations(
    connections: list[ConnectionSummary],
) -> dict[str, float]:
    """
    Returns, for the bytes, packets and duration of the connections:
    - <name>: the median.
    - <name>_variation: how much the values differ from the median, as a
      fraction of it. capped at 100.
    - <name>_peak_ratio: the biggest value divided by the median.
    Beacons usually send almost the same amount of data every time.
    """
    summary: dict[str, float] = {}
    for name, values in (
        ("sent", [c.sent for c in connections]),
        ("received", [c.received for c in connections]),
        ("duration", [c.duration for c in connections]),
        ("packets_sent", [c.packets_sent for c in connections]),
        ("packets_received", [c.packets_received for c in connections]),
    ):
        typical_value, spread = get_median_and_spread(values, 0)
        summary[name] = typical_value
        summary[name + "_variation"] = min(
            100.0, spread / max(typical_value, 1e-6)
        )
        summary[name + "_peak_ratio"] = max(values) / max(typical_value, 1.0)
    return summary


def extract_timing_features(
    connections: list[ConnectionSummary], settings: BeaconingSettings
) -> dict[str, Any]:
    """
    Checks if the given connections repeat on a regular schedule, and
    describes the schedule if they do.
    The period is looked for in 3 ways, and the best one is used:
    - start-to-start: time between the starts of the connections.
    - after-reply: time between the end of a connection and the start of
      the next one, for malware that sleeps after each answer.
    - burst-to-burst: time between groups of connections.

    Parameters:
        connections: connections of one channel, oldest first.
        settings: the limits to use.

    Returns:
        an empty dict if there are too few connections or they are not
        regular. otherwise a dict with the period, support, jitter and
        missed of find_repeating_interval(), which way was used ("mode"),
        and a summary of the sizes and durations of the connections.
    """
    if (
        len(connections) < settings.min_connections
        or connections[-1].timestamp - connections[0].timestamp
        < settings.min_span_seconds
    ):
        return {}
    start_times = [c.timestamp for c in connections]
    gaps_between_starts = [
        later - earlier for earlier, later in zip(start_times, start_times[1:])
    ]
    # 0 when the next connection started before this one ended
    idle_gaps = [
        max(0.0, later.timestamp - earlier.timestamp - earlier.duration)
        for earlier, later in zip(connections, connections[1:])
    ]
    fits = [
        (
            find_repeating_interval(gaps_between_starts, settings),
            "start-to-start",
        ),
        (find_repeating_interval(idle_gaps, settings), "after-reply"),
    ]
    burst_start_times = _find_burst_start_times(
        start_times, gaps_between_starts, settings
    )
    if burst_start_times:
        gaps_between_bursts = [
            later - earlier
            for earlier, later in zip(burst_start_times, burst_start_times[1:])
        ]
        fits.append(
            (
                find_repeating_interval(gaps_between_bursts, settings),
                "burst-to-burst",
            )
        )
    fits = [(fit, mode) for fit, mode in fits if fit]
    if not fits:
        return {}
    best_fit, mode = max(
        fits, key=lambda fit_and_mode: get_fit_quality(fit_and_mode[0])
    )
    stats: dict[str, Any] = {
        **best_fit,
        "mode": mode,
        "count": len(connections),
        "span": start_times[-1] - start_times[0],
        "answered": sum(c.answered for c in connections) / len(connections),
        "overlap": sum(gap == 0 for gap in idle_gaps) / len(idle_gaps),
    }
    stats.update(_summarise_sizes_and_durations(connections))
    return stats


@dataclass
class Channel:
    """
    The latest connections from one source IP to one destination IP, port
    and protocol, plus what we already reported about them.
    A channel is not tied to a slips time window, because a slow beacon
    needs connections from many time windows to be seen.
    """

    # oldest first. the deque drops the oldest when it is full.
    connections: deque[ConnectionSummary]
    # start time of the newest connection
    last_seen: float
    # connections added since the last time we checked this channel
    new_connections_since_check: int = 0
    last_check_time: float = NEVER
    # evidence kind ("periodic" or "c2") -> time of the last evidence
    last_alert: dict[str, float] = field(default_factory=dict)
    # all the connections ever added, including the ones already dropped
    total_connections: int = 0
    # True if the last check found a regular schedule
    is_beaconing: bool = False
    # evidence kind -> what was last reported, see should_alert()
    reports: dict[str, dict[str, Any]] = field(default_factory=dict)


class BeaconingDetector:
    """
    Groups connections into channels and checks each channel for beaconing
    every few new connections.
    To never use too much memory, it keeps a limited number of channels
    and a limited number of connections in each. When full, the channels
    that were not used for the longest time are dropped.
    """

    def __init__(self, settings: BeaconingSettings) -> None:
        settings.validate()
        self.settings = settings
        # channels with at least min_connections connections. these are
        # the ones we check for beaconing.
        # both dicts are ordered from the least to the most recently used
        self.channels: OrderedDict[str, Channel] = OrderedDict()
        # channels that do not have min_connections connections yet. kept
        # in their own dict so that a scan to thousands of IPs can not
        # push the real channels out of memory.
        self.candidates: OrderedDict[str, Channel] = OrderedDict()
        # uids of the flows we already added, to skip repeated ones
        self.seen_uids: OrderedDict[str, None] = OrderedDict()
        # keys of the channels that changed, or were removed, since the
        # last save to disk
        self.changed_channel_keys: set[str] = set()
        self.deleted_channel_keys: set[str] = set()
        # start time of the newest flow seen so far. used as "now" when
        # deciding what is too old, so that old PCAPs work too.
        self.newest_flow_time = 0.0
        # how many channels and candidates were dropped for lack of space
        self.evictions = 0
        self.candidate_evictions = 0
        # flows that arrived out of order or were too old to use
        self.late_flows = 0

    def add_connection(
        self, connection: ConnectionSummary, network_id: str, now: float
    ) -> tuple[str, dict[str, Any]] | None:
        """
        Adds a connection to its channel, and checks the channel for
        beaconing if enough new connections were added since the last
        check. Checking on every single flow would cost too much CPU.

        Parameters:
            connection: the connection to add.
            network_id: tells apart the same IPs seen in different
                networks or different runs of slips.
            now: the current time. it is only used to space out the
                checks.

        Returns:
            (key of the channel, dict of extract_timing_features()) when
            the channel was checked and is beaconing. otherwise None.
        """
        settings = self.settings
        channel_key = json.dumps(
            [
                network_id,
                connection.src,
                connection.dst,
                connection.port,
                connection.proto,
            ],
            separators=(",", ":"),
        )
        if not self._remember_uid(network_id, connection.uid):
            return None
        self.newest_flow_time = max(
            self.newest_flow_time, connection.timestamp
        )
        oldest_time_to_keep = (
            self.newest_flow_time - settings.retention_hours * 3600
        )
        if connection.timestamp < oldest_time_to_keep:
            self.late_flows += 1
            return None
        channel = self._get_or_create_channel(
            channel_key, connection, oldest_time_to_keep
        )
        if channel_key in self.channels:
            self.channels.move_to_end(channel_key)
        else:
            self.candidates.move_to_end(channel_key)
        self._drop_old_connections(channel, connection, oldest_time_to_keep)
        if any(c.uid == connection.uid for c in channel.connections):
            return None
        self._insert_connection(channel, connection)
        self.changed_channel_keys.add(channel_key)
        if (
            channel_key in self.candidates
            and len(channel.connections) >= settings.min_connections
        ):
            self._promote_candidate(channel_key, channel, oldest_time_to_keep)
        if not self._is_check_due(channel, now):
            return None
        channel.new_connections_since_check = 0
        channel.last_check_time = now
        stats = extract_timing_features(list(channel.connections), settings)
        channel.is_beaconing = bool(stats)
        if not stats:
            # the beaconing stopped. if it comes back it is reported as a
            # new pattern, not as the old one continuing.
            for report in channel.reports.values():
                report["interrupted"] = True
            return None
        return channel_key, stats

    @staticmethod
    def _get_uid_key(network_id: str, uid: str) -> str:
        """Returns the key used for a flow in self.seen_uids."""
        return json.dumps([network_id, uid], separators=(",", ":"))

    def _trim_seen_uids(self) -> None:
        """Forgets the oldest uids when we remember too many."""
        max_uids = min(
            MAX_SEEN_UIDS,
            self.settings.max_channels * self.settings.window_connections,
        )
        while len(self.seen_uids) > max_uids:
            self.seen_uids.popitem(last=False)

    def _remember_uid(self, network_id: str, uid: str) -> bool:
        """
        Remembers that we got this flow.

        Returns:
            False if the flow was already seen, so the caller skips it.
        """
        uid_key = self._get_uid_key(network_id, uid)
        if uid_key in self.seen_uids:
            return False
        self.seen_uids[uid_key] = None
        self._trim_seen_uids()
        return True

    def _get_or_create_channel(
        self,
        channel_key: str,
        connection: ConnectionSummary,
        oldest_time_to_keep: float,
    ) -> Channel:
        """
        Returns the channel with this key. A new channel starts as a
        candidate. If there is no space for it, the candidate that was not
        used for the longest time is dropped.
        """
        channel = self.channels.get(channel_key) or self.candidates.get(
            channel_key
        )
        if channel is not None:
            return channel
        if len(self.candidates) >= self.settings.max_candidates:
            dropped_key, dropped_channel = self.candidates.popitem(last=False)
            self.mark_channel_deleted(dropped_key)
            # dropping a channel that expired anyway is not worth counting
            if dropped_channel.last_seen >= oldest_time_to_keep:
                self.candidate_evictions += 1
        channel = Channel(
            deque(maxlen=self.settings.min_connections), connection.timestamp
        )
        self.candidates[channel_key] = channel
        self.deleted_channel_keys.discard(channel_key)
        return channel

    def _drop_old_connections(
        self,
        channel: Channel,
        new_connection: ConnectionSummary,
        oldest_time_to_keep: float,
    ) -> None:
        """
        Removes the connections of the channel that should not be mixed
        with the new connection:
        - all of them, if the channel was beaconing and then went quiet
          for much longer than its period. what comes now is a new
          pattern.
        - the ones older than the retention time.
        A channel left with no connections starts from zero again.
        """
        settings = self.settings
        reported_period = max(
            (report["period"] for report in channel.reports.values()),
            default=0,
        )
        if (
            channel.connections
            and reported_period
            and new_connection.timestamp - channel.last_seen
            > max(
                settings.alert_cooldown_seconds,
                reported_period * (settings.max_missed + 2),
            )
        ):
            channel.connections.clear()
        while (
            channel.connections
            and channel.connections[0].timestamp < oldest_time_to_keep
        ):
            channel.connections.popleft()
        if not channel.connections:
            channel.total_connections = 0
            channel.new_connections_since_check = 0
            channel.is_beaconing = False
            channel.reports.clear()
            channel.last_alert.clear()
            channel.last_check_time = NEVER

    def _insert_connection(
        self, channel: Channel, connection: ConnectionSummary
    ) -> None:
        """
        Adds the connection to the channel, keeping the connections sorted
        by start time even when flows arrive out of order.
        """
        if (
            channel.connections
            and connection.timestamp < channel.connections[-1].timestamp
        ):
            self.late_flows += 1
            sorted_connections = sorted(
                [*channel.connections, connection],
                key=lambda c: c.timestamp,
            )
            max_connections = channel.connections.maxlen
            channel.connections = deque(
                sorted_connections[-max_connections:],
                maxlen=max_connections,
            )
        else:
            channel.connections.append(connection)
        channel.last_seen = max(channel.last_seen, connection.timestamp)
        channel.total_connections += 1
        channel.new_connections_since_check += 1

    def _promote_candidate(
        self, channel_key: str, channel: Channel, oldest_time_to_keep: float
    ) -> None:
        """
        Moves a candidate that now has enough connections to
        self.channels, and lets it keep up to window_connections
        connections. If self.channels is full, the channel that was not
        used for the longest time is dropped.
        """
        if len(self.channels) >= self.settings.max_channels:
            dropped_key, dropped_channel = self.channels.popitem(last=False)
            self.mark_channel_deleted(dropped_key)
            if dropped_channel.last_seen >= oldest_time_to_keep:
                self.evictions += 1
        self.candidates.pop(channel_key)
        channel.connections = deque(
            channel.connections, maxlen=self.settings.window_connections
        )
        self.channels[channel_key] = channel

    def _is_check_due(self, channel: Channel, now: float) -> bool:
        """
        Returns True if the channel has enough connections, and enough new
        connections and time passed since it was last checked.
        Channels that are already beaconing are checked less often.
        """
        settings = self.settings
        min_new_connections = settings.evaluate_every
        min_seconds_between_checks = settings.evaluate_interval_seconds
        if channel.is_beaconing:
            min_new_connections = max(
                min_new_connections, settings.stable_evaluate_every
            )
            min_seconds_between_checks = max(
                min_seconds_between_checks,
                settings.stable_evaluate_interval_seconds,
            )
        return not (
            len(channel.connections) < settings.min_connections
            or channel.new_connections_since_check < min_new_connections
            or now - channel.last_check_time < min_seconds_between_checks
        )

    def mark_channel_deleted(self, channel_key: str) -> None:
        """
        Remembers that this channel was dropped from memory, so that the
        next save also deletes it from disk.
        """
        self.changed_channel_keys.discard(channel_key)
        self.deleted_channel_keys.add(channel_key)
        # keep this set small too. it is fine to lose one, because saving
        # also deletes every saved channel that is no longer in memory.
        if (
            len(self.deleted_channel_keys)
            > self.settings.max_channels + self.settings.max_candidates
        ):
            self.deleted_channel_keys.pop()

    @staticmethod
    def _has_pattern_changed(
        previous_report: dict[str, Any] | None, period: float, mode: str
    ) -> bool:
        """
        Returns True if the channel now beacons in a different way than
        what we last reported: the period at least doubled or halved, or
        the period is now measured in another way (mode).
        """
        return bool(
            previous_report
            and period
            and previous_report["period"]
            and (
                max(
                    period / previous_report["period"],
                    previous_report["period"] / period,
                )
                >= 2
                or mode != previous_report["mode"]
            )
        )

    def should_alert(
        self,
        channel_key: str,
        evidence_kind: str,
        timestamp: float,
        stats: dict[str, Any] | None = None,
    ) -> bool:
        """
        Decides if a beaconing channel should be reported now, so that
        the same beacon does not set an evidence on every check.
        A channel is reported when:
        - it is the first time, or the pattern changed, or it stopped and
          came back (after alert_cooldown_seconds).
        - it keeps beaconing and its number of connections reached the
          next step (10, 100, 1000, ... with the default growth factor).
        When the answer is True, this also remembers what is being
        reported in channel.reports, so call it only when the evidence
        is really going to be set.

        Parameters:
            channel_key: key of a channel in self.channels.
            evidence_kind: "periodic" or "c2". each kind is tracked on
                its own.
            timestamp: start time of the newest connection.
            stats: the dict of extract_timing_features() for the channel.
        """
        channel = self.channels[channel_key]
        previous_report = channel.reports.get(evidence_kind)
        period = float((stats or {}).get("period", 0))
        mode = str((stats or {}).get("mode", ""))
        has_changed = self._has_pattern_changed(previous_report, period, mode)
        is_continuation = bool(
            previous_report
            and not has_changed
            and not previous_report.get("interrupted")
        )
        if is_continuation:
            # count from where the reported pattern started
            count = channel.total_connections - previous_report["origin"]
            if count < previous_report["next_count"]:
                return False
        else:
            if (
                not has_changed
                and timestamp - channel.last_alert.get(evidence_kind, NEVER)
                < self.settings.alert_cooldown_seconds
            ):
                return False
            count = len(channel.connections)
            previous_report = {
                # connections the channel had before this pattern started
                "origin": channel.total_connections - count,
                "started": channel.connections[0].timestamp,
                "period": period,
                "mode": mode,
            }
        channel.reports[evidence_kind] = {
            **previous_report,
            "next_count": get_next_report_count(
                count, self.settings.report_growth_factor
            ),
            "count": count,
            "continuation": is_continuation,
            "interrupted": False,
        }
        channel.last_alert[evidence_kind] = timestamp
        self.changed_channel_keys.add(channel_key)
        return True

    def get_channel_snapshot(self, channel_key: str) -> dict[str, Any]:
        """
        Returns everything needed to save one channel to disk, as a dict
        that can be turned into json. restore() reads the same format.
        The IPs, port, protocol and interface are the same for all the
        connections of a channel, so they are stored once in "endpoint".
        """
        channel = (
            self.channels.get(channel_key) or self.candidates[channel_key]
        )
        newest_connection = channel.connections[-1]
        return {
            "endpoint": [
                newest_connection.src,
                newest_connection.dst,
                newest_connection.port,
                newest_connection.proto,
                newest_connection.interface,
            ],
            "events": [
                [
                    c.uid,
                    c.timestamp,
                    c.duration,
                    c.sent,
                    c.received,
                    c.packets_sent,
                    c.packets_received,
                    c.answered,
                    c.timewindow,
                ]
                for c in channel.connections
            ],
            "last_alert": channel.last_alert,
            "count": channel.total_connections,
            "reports": channel.reports,
        }

    def _rebuild_connections(
        self, saved_channel: dict[str, Any]
    ) -> list[ConnectionSummary | None]:
        """
        Turns the connections of a saved channel back into
        ConnectionSummary objects. They go through from_flow() again so
        that broken values in the file are refused the same way broken
        flows are. A connection that is refused is returned as None.
        """
        src, dst, port, proto, interface = saved_channel["endpoint"]
        connections = []
        for (
            uid,
            timestamp,
            duration,
            sent,
            received,
            packets_sent,
            packets_received,
            answered,
            timewindow,
        ) in saved_channel["events"][-self.settings.window_connections :]:
            connection = ConnectionSummary.from_flow(
                {
                    "type_": "conn",
                    "uid": uid,
                    "starttime": timestamp,
                    "dur": duration,
                    "saddr": src,
                    "daddr": dst,
                    "dport": port,
                    "proto": proto,
                    "sbytes": sent,
                    "dbytes": received,
                    "spkts": packets_sent,
                    "dpkts": packets_received,
                    "state": "SF" if answered else "S0",
                    "interface": interface,
                }
            )
            if connection is not None:
                connection = replace(connection, timewindow=int(timewindow))
            connections.append(connection)
        return connections

    def restore(
        self, saved_channels: list[tuple[str, dict[str, Any]]]
    ) -> None:
        """
        Fills the detector with channels that were saved to disk by an
        earlier run. The time of the last check is not saved, so every
        restored channel is checked again soon.

        Parameters:
            saved_channels: list of (channel key, dict made by
                get_channel_snapshot()), newest channel first.
        """
        settings = self.settings
        max_channels_to_restore = (
            settings.max_channels + settings.max_candidates
        )
        # go from the oldest to the newest, so that the newest channels
        # end up as the most recently used ones
        for channel_key, saved_channel in reversed(
            saved_channels[:max_channels_to_restore]
        ):
            connections = self._rebuild_connections(saved_channel)
            if not connections or any(c is None for c in connections):
                continue
            connections.sort(key=lambda c: c.timestamp)
            has_enough_connections = (
                len(connections) >= settings.min_connections
            )
            if has_enough_connections:
                max_connections = settings.window_connections
            else:
                max_connections = settings.min_connections
            channel = Channel(
                deque(connections, maxlen=max_connections),
                connections[-1].timestamp,
                last_alert={
                    evidence_kind: float(alert_time)
                    for evidence_kind, alert_time in saved_channel.get(
                        "last_alert", {}
                    ).items()
                    if evidence_kind in EVIDENCE_KINDS
                    and math.isfinite(float(alert_time))
                },
                # files saved by older versions have no count or reports
                total_connections=max(
                    len(connections),
                    int(saved_channel.get("count", len(connections))),
                ),
                reports=saved_channel.get("reports", {}),
            )
            if has_enough_connections:
                channels_or_candidates = self.channels
                capacity = settings.max_channels
            else:
                channels_or_candidates = self.candidates
                capacity = settings.max_candidates
            channels_or_candidates[channel_key] = channel
            if len(channels_or_candidates) > capacity:
                dropped_key, _ = channels_or_candidates.popitem(last=False)
                self.mark_channel_deleted(dropped_key)
            self.newest_flow_time = max(
                self.newest_flow_time, channel.last_seen
            )
            # the network id is the first part of the channel key
            network_id = json.loads(channel_key)[0]
            for connection in connections:
                self.seen_uids[
                    self._get_uid_key(network_id, connection.uid)
                ] = None
            self._trim_seen_uids()
