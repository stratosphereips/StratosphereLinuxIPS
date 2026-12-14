"""Learns who connects to each service, when and for how long, and finds
connections that don't match."""

from collections import OrderedDict

from .learned_service_habits import ConnectionTimingHabits, ServiceHabits
from .detection_settings_reader import ServiceAnomalySettings
from .service_connection_reader import ServiceConnection
from .unusual_duration_checker import find_unusual_duration
from .unusual_hour_checker import find_unusual_hour

# how many connection ids are remembered to ignore repeated flows
MAX_CHECKED_UIDS = 8192
FORGET_INTERVAL_SECONDS = 3600


class ServiceHabitTracker:
    """
    Keeps a ServiceHabits record for every service, and compares each new
    connection with the record of the service it goes to. it can find 3
    things: a new client, an unusual start hour, and an unusually long or
    short connection.

    Why we need it:
        - it decides when a service has learned enough, what is unusual, and
          what is safe to learn. it checks before learning, so an attacker
          can't teach us that they're normal in the same connection.

    How we use it:
        - the module calls check_connection() for each connection, it returns
          the reasons to report, or an empty list.
        - services and clients not seen for too long are forgotten, and memory
          is capped by the settings.
        - the saver reads unsaved_keys and forgotten_keys to know what to
          write.
    """

    def __init__(self, settings: ServiceAnomalySettings) -> None:
        """
        Parameters:
            settings: the module options.
        """
        self.settings = settings
        # {service key: habits}
        self.services: dict[str, ServiceHabits] = {}
        # keys of the services that run on a computer of our network. when
        # memory is full, these are kept and services outside are dropped
        self.local_service_keys: set[str] = set()
        self.total_client_count = 0
        self.checked_uids: OrderedDict[str, None] = OrderedDict()
        # services that changed or were forgotten since the last save
        self.unsaved_keys: set[str] = set()
        self.forgotten_keys: set[str] = set()
        # newest connection time seen, old habits are measured against it
        self.latest_timestamp = 0.0
        self.next_forget_time = 0.0
        # how many times something wasn't learned because memory was full
        self.skipped_because_full_count = 0

    def restore_saved_services(
        self, saved_services: dict[str, ServiceHabits]
    ) -> None:
        """
        Adds services loaded from disk, without going over the client limit.

        Parameters:
            saved_services: {service key: habits}.
        """
        for service_key, service in saved_services.items():
            room = max(
                0,
                self.settings.max_clients_kept_in_memory
                - self.total_client_count,
            )
            if len(service.clients) > room:
                service.clients = dict(list(service.clients.items())[:room])
                service.is_client_list_complete = False
            self.services[service_key] = service
            self.total_client_count += len(service.clients)
            self.latest_timestamp = max(
                self.latest_timestamp, service.last_seen
            )
            self.unsaved_keys.add(service_key)

    def forget_local_services_missing_clients(self) -> int:
        """
        Drops the local services that couldn't remember all their clients
        because memory was full, when they have room for more clients now.
        they are learned again from scratch. we can't just mark their client
        list as complete, the clients we missed would be reported as new.

        Returns:
            how many services were dropped.
        """
        dropped_services_count = 0
        for service_key in tuple(self.local_service_keys):
            service = self.services.get(service_key)
            if service is None or not self._can_learn_missing_clients(service):
                continue
            self._forget_service(service_key)
            dropped_services_count += 1
        return dropped_services_count

    def _can_learn_missing_clients(self, service: ServiceHabits) -> bool:
        """
        Parameters:
            service: what is known about a service.

        Returns:
            True if the client list of the service is incomplete and the
            service has room for more clients.
        """
        return (
            not service.is_client_list_complete
            and len(service.clients)
            < self.settings.max_clients_kept_per_service
        )

    def is_already_checked(self, uid: str) -> bool:
        """
        Parameters:
            uid: connection id.

        Returns:
            True if this connection was checked before.
        """
        return uid in self.checked_uids

    def was_service_learned(self, service_key: str, timestamp: float) -> bool:
        """
        Parameters:
            service_key: the service.
            timestamp: current connection time.

        Returns:
            True if connections to this service were learned recently
            enough to still be remembered.
        """
        service = self.services.get(service_key)
        if service is None or service.all_clients_habits.connection_count <= 0:
            return False
        return service.last_seen >= self._get_oldest_kept_time(timestamp)

    def _get_oldest_kept_time(self, timestamp: float) -> float:
        """
        Parameters:
            timestamp: the current connection time.

        Returns:
            anything not seen since this time is forgotten.
        """
        kept_seconds = self.settings.days_before_forgetting_inactive * 86400
        return timestamp - kept_seconds

    def check_connection(
        self,
        connection: ServiceConnection,
        service_key: str,
        client_id: str,
        allow_learning: bool = True,
        is_local_service: bool = False,
    ) -> list[dict]:
        """
        Checks a connection first and learns from it after, so an unusual or
        new client can't teach the module that it is normal.

        Parameters:
            connection: the connection.
            service_key: network, server, protocol and port.
            client_id: the client's MAC address, or its IP.
            allow_learning: False for connections that must not be learned.
            is_local_service: True if the server is a computer of our
                network. when memory is full, services outside our network
                are dropped to make room for it.

        Returns:
            the reasons to set an evidence, or an empty list.
        """
        if self.is_already_checked(connection.uid):
            return []
        self._remember_checked_uid(connection.uid)
        self.forget_inactive_services(connection.start_time)
        service = self._get_or_add_service(
            connection, service_key, is_local_service
        )
        if service is None:
            return []
        if is_local_service:
            self.local_service_keys.add(service_key)
        is_training = (
            self.settings.mode == "train"
            or not service.has_learned_enough(
                connection.start_time, self.settings
            )
        )
        client = service.clients.get(client_id)
        reasons = (
            []
            if is_training
            else self._find_evidence_reasons(connection, service, client_id)
        )
        self._update_last_seen(connection, service_key, client)
        if allow_learning and self._should_learn(
            connection, client, is_training, reasons
        ):
            self._learn_connection(
                connection, service_key, client_id, is_local_service
            )
        if reasons and service.count_evidence_if_allowed(
            client_id, connection.start_time, reasons, self.settings
        ):
            self.unsaved_keys.add(service_key)
            return reasons
        return []

    def _remember_checked_uid(self, uid: str) -> None:
        """
        Parameters:
            uid: connection id.
        """
        self.checked_uids[uid] = None
        if len(self.checked_uids) > MAX_CHECKED_UIDS:
            self.checked_uids.popitem(last=False)

    def _get_or_add_service(
        self,
        connection: ServiceConnection,
        service_key: str,
        is_local_service: bool,
    ) -> ServiceHabits | None:
        """
        Parameters:
            connection: the connection.
            service_key: the service it goes to.
            is_local_service: True if the server is a computer of our
                network.

        Returns:
            the service habits. None if the service is unknown and can't be
            added: no reply, detect mode, or memory is full.
        """
        service = self.services.get(service_key)
        if service is not None:
            return service
        if not connection.server_replied or self.settings.mode == "detect":
            return None
        if not self._make_room_for_new_service(service_key, is_local_service):
            return None
        service = ServiceHabits(
            connection.start_time,
            connection.start_time,
            self.settings.timezone,
        )
        self.services[service_key] = service
        self.unsaved_keys.add(service_key)
        self.forgotten_keys.discard(service_key)
        return service

    def _make_room_for_new_service(
        self, service_key: str, is_local_service: bool
    ) -> bool:
        """
        When memory is full, a service outside our network is dropped to
        learn a local one. a new service outside our network is just not
        learned, so busy internet traffic can't use the memory that local
        services need.

        Parameters:
            service_key: the service we want to add.
            is_local_service: True if its server is a computer of our
                network.

        Returns:
            True if the service can be added.
        """
        if len(self.services) < self.settings.max_services_kept_in_memory:
            return True
        if not is_local_service:
            return False
        if self._forget_one_remote_service(service_key):
            return True
        self.skipped_because_full_count += 1
        return False

    def _forget_one_remote_service(
        self, service_key_to_keep: str, must_have_clients: bool = False
    ) -> bool:
        """
        Drops 1 service that is outside our network to free memory for a
        local one. services that didn't finish training go first, then the
        one that wasn't seen for the longest time.

        Parameters:
            service_key_to_keep: the service we are making room for.
            must_have_clients: True to only drop a service that has learned
                clients, used when the clients are what fills the memory.

        Returns:
            True if a service was dropped.
        """
        remote_services = [
            (key, service)
            for key, service in self.services.items()
            if key != service_key_to_keep
            and key not in self.local_service_keys
            and (service.clients or not must_have_clients)
        ]
        if not remote_services:
            return False
        key_to_forget, _ = min(
            remote_services,
            key=lambda key_and_service: (
                self._has_enough_connections(key_and_service[1]),
                key_and_service[1].last_seen,
            ),
        )
        self._forget_service(key_to_forget)
        return True

    def _has_enough_connections(self, service: ServiceHabits) -> bool:
        """
        Parameters:
            service: what is known about a service.

        Returns:
            True if the service has the number of connections needed
            before we start checking it.
        """
        return (
            service.all_clients_habits.connection_count
            >= self.settings.min_connections_before_checking
        )

    def _find_evidence_reasons(
        self,
        connection: ServiceConnection,
        service: ServiceHabits,
        client_id: str,
    ) -> list[dict]:
        """
        Parameters:
            connection: the connection.
            service: what is known about the service.
            client_id: the client.

        Returns:
            new client, unusual hour and unusual length reasons.
        """
        client = service.clients.get(client_id)
        reasons = []
        if (
            client is None
            and service.is_client_list_complete
            and not self._is_maybe_known_by_another_id(
                service, client_id, connection.client_ip
            )
        ):
            reasons.append(
                {
                    "kind": "new_client",
                    "accepted": connection.is_accepted,
                    "known_clients": len(service.clients),
                }
            )
        return reasons + self._find_hour_and_duration_reasons(
            connection, service, client
        )

    @staticmethod
    def _is_maybe_known_by_another_id(
        service: ServiceHabits, client_id: str, client_ip: str
    ) -> bool:
        """
        A client can be known by its IP in one flow and by its MAC in
        another. It must not look new because of that.

        Parameters:
            service: what is known about the service.
            client_id: "mac:..." or "ip:..." id of an unknown client.
            client_ip: its IP.

        Returns:
            True if a known client may be this same device.
        """
        if client_id.startswith("mac:"):
            return f"ip:{client_ip}" in service.clients
        if client_id.startswith("ip:"):
            return any(
                known_id.startswith("mac:") and client_ip in known.recent_ips
                for known_id, known in service.clients.items()
            )
        return False

    def _find_hour_and_duration_reasons(
        self,
        connection: ServiceConnection,
        service: ServiceHabits,
        client: ConnectionTimingHabits | None,
    ) -> list[dict]:
        """
        Compares with the client's own habits, or with the whole service's
        habits for a client that isn't known.

        Parameters:
            connection: the connection.
            service: what is known about the service.
            client: what is known about this client, if anything.

        Returns:
            unusual hour and unusual length reasons.
        """
        habits = client or service.all_clients_habits
        hour_reason = find_unusual_hour(
            habits, connection.start_time, self.settings
        )
        duration_reason = None
        if connection.is_finished_normally:
            duration_reason = find_unusual_duration(
                habits.log_durations, connection.duration, self.settings
            )
        compared_with = "client" if client else "service"
        return [
            {**reason, "compared_with": compared_with}
            for reason in (hour_reason, duration_reason)
            if reason
        ]

    def _update_last_seen(
        self,
        connection: ServiceConnection,
        service_key: str,
        client: ConnectionTimingHabits | None,
    ) -> None:
        """
        Keeps services and clients that are still in use from being
        forgotten.

        Parameters:
            connection: the connection.
            service_key: the service it goes to.
            client: what is known about this client, if anything.
        """
        if connection.server_replied:
            service = self.services[service_key]
            service.last_seen = max(service.last_seen, connection.start_time)
            self.unsaved_keys.add(service_key)
        if client is not None and connection.is_accepted:
            client.last_seen = max(client.last_seen, connection.start_time)

    def _should_learn(
        self,
        connection: ServiceConnection,
        client: ConnectionTimingHabits | None,
        is_training: bool,
        reasons: list[dict],
    ) -> bool:
        """
        Parameters:
            connection: the connection.
            client: what is known about this client, if anything.
            is_training: whether the service is still being learned.
            reasons: what was found unusual.

        Returns:
            True for accepted connections seen during training, and for
            normal ones of known clients after it.
        """
        if self.settings.mode == "detect" or not connection.is_accepted:
            return False
        if is_training:
            return True
        return (
            client is not None
            and not reasons
            and self.settings.keep_learning_from_known_clients
        )

    def _learn_connection(
        self,
        connection: ServiceConnection,
        service_key: str,
        client_id: str,
        is_local_service: bool,
    ) -> None:
        """
        Parameters:
            connection: the connection to learn from.
            service_key: the service it goes to.
            client_id: the client.
            is_local_service: True if the server is a computer of our
                network.
        """
        service = self.services[service_key]
        client = service.clients.get(client_id) or self._add_client(
            service_key, client_id, is_local_service
        )
        service.record_service_connection(connection, self.settings)
        if client:
            client.learn_connection(connection, self.settings)
        self.unsaved_keys.add(service_key)

    def _add_client(
        self, service_key: str, client_id: str, is_local_service: bool
    ) -> ConnectionTimingHabits | None:
        """
        Parameters:
            service_key: the service the client connects to.
            client_id: the new client.
            is_local_service: True if the server is a computer of our
                network. a service outside our network is then dropped if
                that's what it takes to remember this client.

        Returns:
            empty habits for the client, or None if memory is full. The
            service's client list is then marked as incomplete.
        """
        service = self.services[service_key]
        has_room_for_client = (
            len(service.clients) < self.settings.max_clients_kept_per_service
        )
        if (
            is_local_service
            and has_room_for_client
            and self._is_client_memory_full()
        ):
            self._forget_one_remote_service(
                service_key, must_have_clients=True
            )
        if not has_room_for_client or self._is_client_memory_full():
            # warn once per local service, not for every client we skip
            if is_local_service and service.is_client_list_complete:
                self.skipped_because_full_count += 1
            service.is_client_list_complete = False
            return None
        client = ConnectionTimingHabits()
        service.clients[client_id] = client
        self.total_client_count += 1
        return client

    def _is_client_memory_full(self) -> bool:
        """
        Returns True if no more clients can be remembered, counting the
        clients of all services.
        """
        return (
            self.total_client_count >= self.settings.max_clients_kept_in_memory
        )

    def forget_inactive_services(self, timestamp: float) -> None:
        """
        Drops services and clients not seen for too long. Runs at most once
        per hour of connection time.

        Parameters:
            timestamp: the current connection time.
        """
        self.latest_timestamp = max(self.latest_timestamp, timestamp)
        if self.latest_timestamp < self.next_forget_time:
            return
        self.next_forget_time = self.latest_timestamp + FORGET_INTERVAL_SECONDS
        oldest_kept = self._get_oldest_kept_time(self.latest_timestamp)
        for service_key, service in list(self.services.items()):
            if service.last_seen < oldest_kept:
                self._forget_service(service_key)
            else:
                self._forget_inactive_clients(service_key, oldest_kept)

    def _forget_service(self, service_key: str) -> None:
        """
        Parameters:
            service_key: the service to drop.
        """
        self.total_client_count -= len(self.services[service_key].clients)
        del self.services[service_key]
        self.local_service_keys.discard(service_key)
        self.unsaved_keys.discard(service_key)
        self.forgotten_keys.add(service_key)

    def _forget_inactive_clients(
        self, service_key: str, oldest_kept: float
    ) -> None:
        """
        Parameters:
            service_key: the service.
            oldest_kept: clients not seen since this time are dropped.
        """
        clients = self.services[service_key].clients
        inactive_ids = [
            client_id
            for client_id, client in clients.items()
            if client.last_seen < oldest_kept
        ]
        for client_id in inactive_ids:
            del clients[client_id]
            self.total_client_count -= 1
        if inactive_ids:
            self.unsaved_keys.add(service_key)
