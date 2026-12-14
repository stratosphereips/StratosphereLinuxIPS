"""Learns which ports each local computer answers on, and finds ports that
start answering after the learning period."""

import json
import math
from dataclasses import dataclass, field

from .detection_settings_reader import ServiceAnomalySettings

MAX_IPS_PER_HOST = 8


@dataclass
class HostPorts:
    """
    The record of one local computer: its recent IPs, when we first and last
    saw it, and every TCP or UDP port it answered on. each port is marked as
    normal or not, with the times it first answered, was last seen and last
    caused an evidence.

    Why we need it:
        - to know that a port is new, we need to remember the ports this
          computer already had, and when we started watching it.
        - it also counts its evidence, so one computer can't flood us with new
          service evidence.

    How we use it:
        - NewServiceFinder keeps one per host key (network and device).
        - LearnedHabitsSaver stores it in the "host_services" table of
          baseline.sqlite.
    """

    first_seen: float
    last_seen: float
    recent_ips: list[str] = field(default_factory=list)
    # {"tcp:22": {"first_reply_time", "last_seen", "is_normal",
    #             "last_evidence_time"}}
    ports: dict[str, dict] = field(default_factory=dict)
    # False once a port didn't fit, so "new service" can't be trusted
    is_port_list_complete: bool = True
    evidence_hour: int = -1
    evidence_count_this_hour: int = 0

    def count_normal_ports(self) -> int:
        """Returns how many ports are considered normal for this computer."""
        return sum(port["is_normal"] for port in self.ports.values())

    def count_evidence_if_allowed(
        self,
        port_record: dict,
        timestamp: float,
        settings: ServiceAnomalySettings,
    ) -> bool:
        """
        Stops evidence of the same port from repeating too soon, and limits
        how many one computer can cause in an hour.

        Parameters:
            port_record: the port that would be reported.
            timestamp: start time of the connection.
            settings: the waiting time and the hourly limit.

        Returns:
            True if the evidence may be set now. It is then counted.
        """
        previous_time = port_record["last_evidence_time"]
        if (
            previous_time >= 0
            and timestamp - previous_time
            < settings.seconds_before_repeating_evidence
        ):
            return False
        hour = int(timestamp // 3600)
        if hour > self.evidence_hour:
            self.evidence_hour, self.evidence_count_this_hour = hour, 0
        if (
            self.evidence_count_this_hour
            >= settings.max_new_service_evidence_per_host_per_hour
        ):
            return False
        self.evidence_count_this_hour += 1
        port_record["last_evidence_time"] = timestamp
        return True

    def convert_to_dict(self) -> dict:
        """
        Returns what should be saved to disk. The saved key names must not
        change, or learning saved by older runs can't be loaded.
        """
        return {
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "addresses": self.recent_ips,
            "ports": {
                port_key: _convert_port_to_saved(port_record)
                for port_key, port_record in self.ports.items()
            },
            "complete": self.is_port_list_complete,
            "alert_hour": self.evidence_hour,
            "alert_count": self.evidence_count_this_hour,
        }

    @classmethod
    def build_from_dict(
        cls, saved: dict, settings: ServiceAnomalySettings
    ) -> "HostPorts":
        """
        Loads a saved computer, cut down to the current port limit.

        Parameters:
            saved: what convert_to_dict() returned.
            settings: the current options.

        Returns:
            the loaded computer. raises ValueError if the saved data is
            broken.
        """
        first_seen = float(saved["first_seen"])
        last_seen = float(saved["last_seen"])
        if first_seen > last_seen or not all(
            _is_saved_time(value) for value in (first_seen, last_seen)
        ):
            raise ValueError("Invalid saved host observation time")
        saved_ports = saved.get("ports", {})
        ports = {
            port_key: _read_saved_port(port_key, saved_port)
            for port_key, saved_port in list(saved_ports.items())[
                : settings.max_services_kept_in_memory
            ]
        }
        is_complete = bool(saved.get("complete", True))
        return cls(
            first_seen,
            last_seen,
            list(saved.get("addresses", []))[-MAX_IPS_PER_HOST:],
            ports,
            is_complete and len(ports) == len(saved_ports),
            int(saved.get("alert_hour", -1)),
            int(saved.get("alert_count", 0)),
        )


def _is_saved_time(value: float) -> bool:
    """
    Parameters:
        value: a saved timestamp.

    Returns:
        True if it is a real number that isn't negative.
    """
    return math.isfinite(value) and value >= 0


def _convert_port_to_saved(port_record: dict) -> dict:
    """
    Parameters:
        port_record: a port as kept in memory.

    Returns:
        the port with the key names used in the saved file.
    """
    return {
        "first_reply": port_record["first_reply_time"],
        "last_seen": port_record["last_seen"],
        "normal": port_record["is_normal"],
        "last_alert": port_record["last_evidence_time"],
    }


def _read_saved_port(port_key: str, saved_port: dict) -> dict:
    """
    Parameters:
        port_key: like "tcp:22".
        saved_port: the saved record of this port.

    Returns:
        the checked record. raises ValueError if it is broken.
    """
    proto, port = port_key.split(":")
    first_reply_time = float(saved_port["first_reply"])
    # -1 means no evidence was set for this port yet
    last_evidence_time = float(saved_port.get("last_alert", -1))
    last_seen = float(saved_port.get("last_seen", first_reply_time))
    if (
        proto not in {"tcp", "udp"}
        or not 0 < int(port) <= 65535
        or not _is_saved_time(first_reply_time)
        or not math.isfinite(last_evidence_time)
        or last_evidence_time < -1
        or not math.isfinite(last_seen)
        or last_seen < first_reply_time
        or not isinstance(saved_port["normal"], bool)
    ):
        raise ValueError("Invalid saved host service")
    return {
        "first_reply_time": first_reply_time,
        "last_seen": last_seen,
        "is_normal": saved_port["normal"],
        "last_evidence_time": last_evidence_time,
    }


class NewServiceFinder:
    """
    Keeps a HostPorts record for every local computer. ports that answer
    during the first training_hours of watching a computer are normal for it,
    a port that starts answering after that is reported as a new service.

    Why we need it:
        - a new open port on a local computer may be a backdoor or something
          that was installed without anyone noticing.
        - each computer is trained on its own, starting from the first time we
          see it, even if nobody connects to it.

    How we use it:
        - the module calls record_host_activity() for the local computers of a
          connection, then check_answering_port() if the server replied. it
          returns the reason to report, or None.
        - computers and ports not seen for too long are forgotten, and memory
          is capped by the settings.
        - the saver reads unsaved_keys and forgotten_hosts to know what to
          write.
    """

    def __init__(self, settings: ServiceAnomalySettings) -> None:
        """
        Parameters:
            settings: the module options.
        """
        self.settings = settings
        # {host key: ports}. a host key is the network id and device id
        self.hosts: dict[str, HostPorts] = {}
        self.host_key_per_ip: dict[tuple[str, str], str] = {}
        self.total_port_count = 0
        # computers that changed since the last save
        self.unsaved_keys: set[str] = set()
        # {host key: last seen} of computers to delete from disk
        self.forgotten_hosts: dict[str, float] = {}
        # newest time seen, old computers are measured against it
        self.latest_timestamp = 0.0
        self.next_forget_time = 0.0
        # how many times something wasn't learned because memory was full
        self.skipped_because_full_count = 0

    def restore_saved_hosts(self, saved_hosts: dict[str, HostPorts]) -> None:
        """
        Adds computers loaded from disk, without going over the limits.

        Parameters:
            saved_hosts: {host key: ports}.
        """
        max_hosts = self.settings.max_hosts_kept_in_memory
        for host_key, host in list(saved_hosts.items())[:max_hosts]:
            if host_key in self.hosts or len(self.hosts) >= max_hosts:
                continue
            self._add_saved_host(host_key, host)

    def _add_saved_host(self, host_key: str, host: HostPorts) -> None:
        """
        Parameters:
            host_key: the computer.
            host: its loaded ports.
        """
        room = max(
            0,
            self.settings.max_services_kept_in_memory - self.total_port_count,
        )
        if len(host.ports) > room:
            host.ports = dict(list(host.ports.items())[:room])
            host.is_port_list_complete = False
        self.hosts[host_key] = host
        self.total_port_count += len(host.ports)
        network_id, _ = json.loads(host_key)
        for ip in host.recent_ips:
            self._point_ip_to_host(network_id, ip, host_key)
        self.latest_timestamp = max(self.latest_timestamp, host.last_seen)
        self.unsaved_keys.add(host_key)

    def _point_ip_to_host(
        self, network_id: str, ip: str, host_key: str
    ) -> None:
        """
        Links an IP to the computer that used it most recently.

        Parameters:
            network_id: the network the IP belongs to.
            ip: the IP.
            host_key: the computer that used it.
        """
        current_owner = self.host_key_per_ip.get((network_id, ip))
        if (
            current_owner is None
            or self.hosts[host_key].last_seen
            >= self.hosts[current_owner].last_seen
        ):
            self.host_key_per_ip[network_id, ip] = host_key

    def record_host_activity(
        self, network_id: str, device_id: str, ip: str, timestamp: float
    ) -> str | None:
        """
        Notes that a local computer was seen, adding it if it is new.

        Parameters:
            network_id: which network it is on.
            device_id: its MAC address, or its IP.
            ip: the IP it used.
            timestamp: when it was seen, in connection time.

        Returns:
            the host key. None if the computer is unknown and can't be
            added: detect mode, or memory is full.
        """
        self.forget_inactive_hosts(timestamp)
        host_key = self._find_host_key(network_id, device_id, ip)
        if host_key not in self.hosts and not self._add_host(
            host_key, timestamp
        ):
            return None
        host = self.hosts[host_key]
        host.first_seen = min(host.first_seen, timestamp)
        host.last_seen = max(host.last_seen, timestamp)
        self._remember_host_ip(network_id, host_key, ip)
        self.unsaved_keys.add(host_key)
        return host_key

    def _find_host_key(self, network_id: str, device_id: str, ip: str) -> str:
        """
        Keeps one record for a computer that is sometimes known by IP and
        sometimes by MAC.

        Parameters:
            network_id: which network it is on.
            device_id: "mac:..." or "ip:...".
            ip: the IP it used.

        Returns:
            the key its record should be under.
        """
        host_key = json.dumps([network_id, device_id], separators=(",", ":"))
        key_of_ip = self.host_key_per_ip.get((network_id, ip))
        if host_key in self.hosts or key_of_ip not in self.hosts:
            return host_key
        if device_id.startswith("ip:"):
            return key_of_ip
        if json.loads(key_of_ip)[1].startswith("ip:"):
            self._move_host(network_id, key_of_ip, host_key)
        return host_key

    def _move_host(self, network_id: str, old_key: str, new_key: str) -> None:
        """
        Moves a record to a new key, once the computer's MAC is known.

        Parameters:
            network_id: which network it is on.
            old_key: the IP based key.
            new_key: the MAC based key.
        """
        host = self.hosts.pop(old_key)
        self.hosts[new_key] = host
        self.unsaved_keys.discard(old_key)
        self.forgotten_hosts[old_key] = host.last_seen
        for ip in host.recent_ips:
            self.host_key_per_ip[network_id, ip] = new_key
        self.unsaved_keys.add(new_key)
        self.forgotten_hosts.pop(new_key, None)

    def _add_host(self, host_key: str, timestamp: float) -> bool:
        """
        Parameters:
            host_key: the new computer.
            timestamp: when it was first seen.

        Returns:
            False if it can't be added: detect mode, or memory is full.
        """
        if self.settings.mode == "detect":
            return False
        if len(self.hosts) >= self.settings.max_hosts_kept_in_memory:
            self.skipped_because_full_count += 1
            return False
        self.hosts[host_key] = HostPorts(timestamp, timestamp)
        self.forgotten_hosts.pop(host_key, None)
        return True

    def _remember_host_ip(
        self, network_id: str, host_key: str, ip: str
    ) -> None:
        """
        Parameters:
            network_id: which network it is on.
            host_key: the computer.
            ip: the IP it used.
        """
        if not ip:
            return
        host = self.hosts[host_key]
        if ip not in host.recent_ips:
            if len(host.recent_ips) == MAX_IPS_PER_HOST:
                dropped_ip = host.recent_ips.pop(0)
                if (
                    self.host_key_per_ip.get((network_id, dropped_ip))
                    == host_key
                ):
                    self.host_key_per_ip.pop((network_id, dropped_ip))
            host.recent_ips.append(ip)
        self._point_ip_to_host(network_id, ip, host_key)

    def update_host_last_seen(self, host_key: str, timestamp: float) -> None:
        """
        Parameters:
            host_key: a known computer.
            timestamp: when it was still there.
        """
        host = self.hosts[host_key]
        host.last_seen = max(host.last_seen, timestamp)

    def is_port_reported_as_new(
        self, host_key: str, proto: str, port: int
    ) -> bool:
        """
        Parameters:
            host_key: a known computer.
            proto: "tcp" or "udp".
            port: the port.

        Returns:
            True if the port is remembered but not accepted as normal.
        """
        port_record = self.hosts[host_key].ports.get(f"{proto}:{port}")
        return port_record is not None and not port_record["is_normal"]

    def check_answering_port(
        self,
        host_key: str,
        proto: str,
        port: int,
        timestamp: float,
        allow_learning: bool = True,
        previously_known: bool = False,
    ) -> dict | None:
        """
        Remembers that a computer answered on a port, and decides whether
        that is new.

        Parameters:
            host_key: what record_host_activity() returned.
            proto: "tcp" or "udp".
            port: the port that answered.
            timestamp: start time of the connection.
            allow_learning: False if this connection must not make the port
                normal.
            previously_known: True if connections to this service were
                already learned.

        Returns:
            the reason to report, or None while learning, for a normal
            port, or when the evidence limits are reached.
        """
        host = self.hosts[host_key]
        training_end = host.first_seen + self.settings.training_hours * 3600
        is_training = timestamp <= training_end
        can_learn = (
            allow_learning
            and self.settings.mode != "detect"
            and (is_training or self.settings.mode == "train")
        )
        port_key = f"{proto}:{port}"
        if port_key not in host.ports:
            if self._is_port_memory_full(host_key):
                return None
            if is_training and not can_learn:
                return None
            self._add_port(
                host, port_key, timestamp, can_learn or previously_known
            )
        elif can_learn:
            self._accept_port_as_normal(host.ports[port_key], timestamp)
        port_record = host.ports[port_key]
        port_record["last_seen"] = max(port_record["last_seen"], timestamp)
        self.unsaved_keys.add(host_key)
        if (
            is_training
            or self.settings.mode == "train"
            or port_record["is_normal"]
            or not host.is_port_list_complete
        ):
            return None
        if not host.count_evidence_if_allowed(
            port_record, timestamp, self.settings
        ):
            return None
        return {
            "kind": "new_service",
            "training_hours": self.settings.training_hours,
            "known_services": host.count_normal_ports(),
        }

    def _is_port_memory_full(self, host_key: str) -> bool:
        """
        Parameters:
            host_key: the computer that needs room for a new port.

        Returns:
            True if no port can be added. The computer's port list is then
            marked as incomplete.
        """
        if self.total_port_count < self.settings.max_services_kept_in_memory:
            return False
        self.hosts[host_key].is_port_list_complete = False
        self.unsaved_keys.add(host_key)
        self.skipped_because_full_count += 1
        return True

    def _add_port(
        self,
        host: HostPorts,
        port_key: str,
        timestamp: float,
        is_normal: bool,
    ) -> None:
        """
        Parameters:
            host: the computer.
            port_key: like "tcp:22".
            timestamp: when it first answered.
            is_normal: whether it is expected.
        """
        host.ports[port_key] = {
            "first_reply_time": timestamp,
            "last_seen": timestamp,
            "is_normal": is_normal,
            "last_evidence_time": -1.0,
        }
        self.total_port_count += 1

    @staticmethod
    def _accept_port_as_normal(port_record: dict, timestamp: float) -> None:
        """
        Parameters:
            port_record: a remembered port.
            timestamp: when it answered.
        """
        port_record["is_normal"] = True
        port_record["first_reply_time"] = min(
            port_record["first_reply_time"], timestamp
        )

    def forget_inactive_hosts(self, timestamp: float) -> None:
        """
        Drops computers and ports not seen for too long. Runs at most once
        per hour of connection time.

        Parameters:
            timestamp: the current time.
        """
        self.latest_timestamp = max(self.latest_timestamp, timestamp)
        if self.latest_timestamp < self.next_forget_time:
            return
        self.next_forget_time = self.latest_timestamp + 3600
        oldest_kept = (
            self.latest_timestamp
            - self.settings.days_before_forgetting_inactive * 86400
        )
        self.forgotten_hosts = {
            host_key: last_seen
            for host_key, last_seen in self.forgotten_hosts.items()
            if last_seen >= oldest_kept
        }
        for host_key, host in list(self.hosts.items()):
            if host.last_seen < oldest_kept:
                self._forget_host(host_key)
            else:
                self._forget_inactive_ports(host_key, oldest_kept)

    def _forget_inactive_ports(
        self, host_key: str, oldest_kept: float
    ) -> None:
        """
        Parameters:
            host_key: the computer.
            oldest_kept: ports not seen since this time are dropped.
        """
        ports = self.hosts[host_key].ports
        inactive_ports = [
            port_key
            for port_key, port_record in ports.items()
            if port_record["last_seen"] < oldest_kept
        ]
        for port_key in inactive_ports:
            del ports[port_key]
            self.total_port_count -= 1
        if inactive_ports:
            self.unsaved_keys.add(host_key)

    def _forget_host(self, host_key: str) -> None:
        """
        Parameters:
            host_key: the computer to drop.
        """
        host = self.hosts.pop(host_key)
        network_id, _ = json.loads(host_key)
        for ip in host.recent_ips:
            if self.host_key_per_ip.get((network_id, ip)) == host_key:
                self.host_key_per_ip.pop((network_id, ip))
        self.total_port_count -= len(host.ports)
        self.unsaved_keys.discard(host_key)
        self.forgotten_hosts[host_key] = host.last_seen
