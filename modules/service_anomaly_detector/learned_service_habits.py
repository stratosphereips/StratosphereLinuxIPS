"""What the service anomaly module learns about a service and the clients
that connect to it."""

import json
import math
from dataclasses import dataclass, field
from datetime import datetime
from zoneinfo import ZoneInfo

from .detection_settings_reader import ServiceAnomalySettings
from .service_connection_reader import ServiceConnection

HALF_HOURS_PER_DAY = 48
MAX_REMEMBERED_IPS = 8
MAX_REMEMBERED_EVIDENCE_TIMES = 16


def get_half_hour_of_day(local_time: datetime) -> int:
    """
    Parameters:
        local_time: a date and time.

    Returns:
        which half hour of the day it is, from 0 to 47.
    """
    return local_time.hour * 2 + local_time.minute // 30


@dataclass
class ConnectionTimingHabits:
    """
    The history of the connections of one client to a service, or of all its
    clients together: how many we learned, at which half hours of each day
    they started, how long the ones that closed normally lasted, when we
    last saw one, and the last client IPs.

    e.g. "this client connects on most days between 09:00 and 10:30, and its
    connections usually last a few seconds".

    Why we need it:
        - to say that a connection started at a strange hour or is unusually
          long or short, we need to know what the usual is.

    How we use it:
        - every ServiceHabits has one for each client, and one for all clients
          together, used when we don't know the client.
        - learn_connection() adds to it, and the unusual hour and unusual
          duration checkers read it.
        - the history is capped by the settings, and it is saved to disk as
          part of its service.
    """

    connection_count: int = 0
    last_seen: float = 0
    # {day number: 48 bits, one for each half hour that had a connection}.
    # a half hour counts once a day, however many connections it had
    active_half_hours_per_day: dict[int, int] = field(default_factory=dict)
    # lengths of finished connections, stored as logarithms so that a few
    # very long ones don't hide the rest
    log_durations: list[float] = field(default_factory=list)
    learned_duration_count: int = 0
    recent_ips: list[str] = field(default_factory=list)
    # filled by unusual_hour_checker, emptied when the active hours change
    cached_hour_profiles: dict[tuple[int, int], tuple] = field(
        default_factory=dict, repr=False
    )

    def learn_connection(
        self, connection: ServiceConnection, settings: ServiceAnomalySettings
    ) -> None:
        """
        Adds one accepted connection to what is known.

        Parameters:
            connection: the connection to learn from.
            settings: how much history to keep.
        """
        self.connection_count += 1
        self.last_seen = max(self.last_seen, connection.start_time)
        self._remember_ip(connection.client_ip)
        self._remember_active_half_hour(connection.start_time, settings)
        if connection.is_finished_normally:
            self._remember_duration(connection.duration, settings)

    def _remember_ip(self, ip: str) -> None:
        """
        Keeps the last few IPs this client used.

        Parameters:
            ip: the client's IP.
        """
        if ip not in self.recent_ips:
            self.recent_ips.append(ip)
            self.recent_ips = self.recent_ips[-MAX_REMEMBERED_IPS:]

    def _remember_active_half_hour(
        self, start_time: float, settings: ServiceAnomalySettings
    ) -> None:
        """
        Marks the half hour of the day that had this connection, and drops
        days that are too old.

        Parameters:
            start_time: when the connection started.
            settings: the timezone and how many days to keep.
        """
        local_time = datetime.fromtimestamp(
            start_time, ZoneInfo(settings.timezone)
        )
        day = local_time.toordinal()
        bit = 1 << get_half_hour_of_day(local_time)
        day_bits = self.active_half_hours_per_day.get(day, 0)
        if day_bits & bit:
            return
        self.active_half_hours_per_day[day] = day_bits | bit
        oldest_kept_day = (
            max(self.active_half_hours_per_day)
            - settings.days_of_connection_hours_kept
            + 1
        )
        self.active_half_hours_per_day = {
            kept_day: bits
            for kept_day, bits in self.active_half_hours_per_day.items()
            if kept_day >= oldest_kept_day
        }
        self.cached_hour_profiles.clear()

    def _remember_duration(
        self, duration: float, settings: ServiceAnomalySettings
    ) -> None:
        """
        Keeps the length of a finished connection, replacing the oldest one
        when the list is full.

        Parameters:
            duration: the length in seconds.
            settings: how many lengths to keep.
        """
        log_duration = math.log1p(duration)
        if len(self.log_durations) < settings.max_durations_kept_per_client:
            self.log_durations.append(log_duration)
        else:
            oldest = self.learned_duration_count % len(self.log_durations)
            self.log_durations[oldest] = log_duration
        self.learned_duration_count += 1

    def convert_to_dict(self) -> dict:
        """
        Returns what should be saved to disk. The saved key names must not
        change, or learning saved by older runs can't be loaded.
        """
        return {
            "count": self.connection_count,
            "last_seen": self.last_seen,
            "activity": self.active_half_hours_per_day,
            "durations": self.log_durations,
            "duration_count": self.learned_duration_count,
            "addresses": self.recent_ips,
        }

    @classmethod
    def build_from_dict(
        cls, saved: dict, settings: ServiceAnomalySettings
    ) -> "ConnectionTimingHabits":
        """
        Loads saved habits, cut down to the current limits.

        Parameters:
            saved: what convert_to_dict() returned.
            settings: how much history to keep.

        Returns:
            the habits. raises ValueError for a broken saved length.
        """
        log_durations = cls._read_saved_log_durations(saved, settings)
        return cls(
            int(saved.get("count", 0)),
            float(saved.get("last_seen", 0)),
            cls._read_saved_active_half_hours(saved, settings),
            log_durations,
            int(saved.get("duration_count", len(log_durations))),
            list(saved.get("addresses", []))[-MAX_REMEMBERED_IPS:],
        )

    @staticmethod
    def _read_saved_active_half_hours(
        saved: dict, settings: ServiceAnomalySettings
    ) -> dict[int, int]:
        """
        Parameters:
            saved: the saved habits.
            settings: how many days to keep.

        Returns:
            the newest saved days and their active half hours.
        """
        all_half_hours = (1 << HALF_HOURS_PER_DAY) - 1
        saved_days = {
            int(day): int(bits) & all_half_hours
            for day, bits in saved.get("activity", {}).items()
        }
        oldest_kept_day = (
            max(saved_days, default=0)
            - settings.days_of_connection_hours_kept
            + 1
        )
        return {
            day: bits
            for day, bits in saved_days.items()
            if day >= oldest_kept_day
        }

    @staticmethod
    def _read_saved_log_durations(
        saved: dict, settings: ServiceAnomalySettings
    ) -> list[float]:
        """
        Parameters:
            saved: the saved habits.
            settings: how many lengths to keep.

        Returns:
            the saved connection lengths. raises ValueError if one is
            negative or not a number.
        """
        kept = saved.get("durations", [])[
            -settings.max_durations_kept_per_client :
        ]
        log_durations = [float(value) for value in kept]
        if any(
            not math.isfinite(value) or value < 0 for value in log_durations
        ):
            raise ValueError("Invalid saved connection length")
        return log_durations


@dataclass
class ServiceHabits:
    """
    The learned record of one service, e.g. tcp port 22 of one computer.
    It holds the list of clients that connect to it with the
    ConnectionTimingHabits of each, the same habits for all clients
    together, the days it had connections, and the evidence it already
    caused.

    Why we need it:
        - a client or an hour is only strange compared to a specific service.
        - it also remembers the evidence it caused, so we don't repeat the same
          evidence over and over.

    How we use it:
        - ServiceHabitTracker keeps one per service key (network, server,
          protocol and port).
        - nothing is reported about a service until has_learned_enough() is
          True.
        - LearnedHabitsSaver stores it in the "services" table of
          baseline.sqlite.
    """

    first_seen: float
    last_seen: float
    timezone: str
    all_clients_habits: ConnectionTimingHabits = field(
        default_factory=ConnectionTimingHabits
    )
    # {device id: habits of that client}
    clients: dict[str, ConnectionTimingHabits] = field(default_factory=dict)
    days_with_connections: set[int] = field(default_factory=set)
    # False once a client didn't fit, so "new client" can't be trusted
    is_client_list_complete: bool = True
    evidence_hour: int = -1
    evidence_count_this_hour: int = 0
    # {client and reasons: time of the connection that caused the evidence}
    recent_evidence_times: dict[str, float] = field(default_factory=dict)

    def has_learned_enough(
        self, timestamp: float, settings: ServiceAnomalySettings
    ) -> bool:
        """
        Parameters:
            timestamp: start time of the connection being checked.
            settings: how much learning is needed.

        Returns:
            True once enough hours, connections and days were seen.
        """
        training_end = self.first_seen + settings.training_hours * 3600
        return (
            timestamp >= training_end
            and self.all_clients_habits.connection_count
            >= settings.min_connections_before_checking
            and len(self.days_with_connections)
            >= settings.min_days_before_checking
        )

    def record_service_connection(
        self, connection: ServiceConnection, settings: ServiceAnomalySettings
    ) -> None:
        """
        Adds one accepted connection to what is known about the whole
        service.

        Parameters:
            connection: the connection to learn from.
            settings: how much history to keep.
        """
        self.all_clients_habits.learn_connection(connection, settings)
        self.first_seen = min(self.first_seen, connection.start_time)
        self.last_seen = max(self.last_seen, connection.start_time)
        self.days_with_connections.add(int(connection.start_time // 86400))
        newest_days = sorted(self.days_with_connections)[
            -settings.days_of_connection_hours_kept :
        ]
        self.days_with_connections = set(newest_days)

    def count_evidence_if_allowed(
        self,
        client_id: str,
        timestamp: float,
        reasons: list[dict],
        settings: ServiceAnomalySettings,
    ) -> bool:
        """
        Stops the same evidence from repeating too soon, and limits how
        many a service can cause in one hour.

        Parameters:
            client_id: the client that caused it.
            timestamp: start time of the connection.
            reasons: why the evidence would be set.
            settings: the waiting time and the hourly limit.

        Returns:
            True if the evidence may be set now. It is then counted.
        """
        evidence_id = json.dumps(
            [client_id, [reason["kind"] for reason in reasons]]
        )
        previous_time = self.recent_evidence_times.get(evidence_id)
        if (
            previous_time is not None
            and timestamp - previous_time
            < settings.seconds_before_repeating_evidence
        ):
            return False
        hour = int(timestamp // 3600)
        if hour > self.evidence_hour:
            self.evidence_hour, self.evidence_count_this_hour = hour, 0
        if (
            self.evidence_count_this_hour
            >= settings.max_evidence_per_service_per_hour
        ):
            return False
        self.evidence_count_this_hour += 1
        self._remember_evidence_time(evidence_id, timestamp)
        return True

    def _remember_evidence_time(
        self, evidence_id: str, timestamp: float
    ) -> None:
        """
        Parameters:
            evidence_id: the client and reasons of the evidence.
            timestamp: when it happened.
        """
        self.recent_evidence_times.pop(evidence_id, None)
        self.recent_evidence_times[evidence_id] = timestamp
        while len(self.recent_evidence_times) > MAX_REMEMBERED_EVIDENCE_TIMES:
            oldest = next(iter(self.recent_evidence_times))
            self.recent_evidence_times.pop(oldest)

    def convert_to_dict(self) -> dict:
        """
        Returns what should be saved to disk. The saved key names must not
        change, or learning saved by older runs can't be loaded.
        """
        return {
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "timezone": self.timezone,
            "summary": self.all_clients_habits.convert_to_dict(),
            "clients": {
                client_id: client.convert_to_dict()
                for client_id, client in self.clients.items()
            },
            "training_days": sorted(self.days_with_connections),
            "clients_complete": self.is_client_list_complete,
            "alert_hour": self.evidence_hour,
            "alert_count": self.evidence_count_this_hour,
            "recent_alerts": self.recent_evidence_times,
        }

    @classmethod
    def build_from_dict(
        cls, saved: dict, settings: ServiceAnomalySettings
    ) -> "ServiceHabits":
        """
        Loads a saved service, cut down to the current limits. Learned
        hours are forgotten if the timezone option changed.

        Parameters:
            saved: what convert_to_dict() returned.
            settings: the current options.

        Returns:
            the loaded service.
        """
        service = cls(
            float(saved["first_seen"]),
            float(saved["last_seen"]),
            settings.timezone,
        )
        service.all_clients_habits = ConnectionTimingHabits.build_from_dict(
            saved["summary"], settings
        )
        service._load_saved_clients(saved, settings)
        service._load_saved_counters(saved, settings)
        if saved.get("timezone") != settings.timezone:
            service._forget_learned_hours()
        return service

    def _load_saved_clients(
        self, saved: dict, settings: ServiceAnomalySettings
    ) -> None:
        """
        Loads the most recently seen clients that fit the per service limit.

        Parameters:
            saved: the saved service.
            settings: the client limit.
        """
        saved_clients = saved.get("clients", {})
        newest_first = sorted(
            saved_clients,
            key=lambda client_id: saved_clients[client_id].get("last_seen", 0),
            reverse=True,
        )
        self.clients = {
            client_id: ConnectionTimingHabits.build_from_dict(
                saved_clients[client_id], settings
            )
            for client_id in newest_first[
                : settings.max_clients_kept_per_service
            ]
        }
        self.is_client_list_complete = bool(
            saved.get("clients_complete", True)
        ) and len(self.clients) == len(saved_clients)

    def _load_saved_counters(
        self, saved: dict, settings: ServiceAnomalySettings
    ) -> None:
        """
        Loads the learning days and the evidence limits.

        Parameters:
            saved: the saved service.
            settings: how many days to keep.
        """
        saved_days = sorted(int(day) for day in saved.get("training_days", []))
        self.days_with_connections = set(
            saved_days[-settings.days_of_connection_hours_kept :]
        )
        self.evidence_hour = int(saved.get("alert_hour", -1))
        self.evidence_count_this_hour = int(saved.get("alert_count", 0))
        oldest_first = sorted(
            saved.get("recent_alerts", {}).items(),
            key=lambda item: item[1],
        )
        self.recent_evidence_times = dict(
            oldest_first[-MAX_REMEMBERED_EVIDENCE_TIMES:]
        )

    def _forget_learned_hours(self) -> None:
        """Empties the learned hours of the service and all its clients."""
        for habits in [self.all_clients_habits, *self.clients.values()]:
            habits.active_half_hours_per_day.clear()
