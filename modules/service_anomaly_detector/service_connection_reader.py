"""Turns a Zeek conn.log record into the connection that the service anomaly
module checks."""

import ipaddress
import math
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from slips_files.common.flow_direction import (
    get_zeek_history_in_final_direction,
    is_tcp_initiator_known,
)
from slips_files.common.mac import classify_mac

# zeek connection states of a TCP handshake that completed
ESTABLISHED_TCP_STATES = {"SF", "S1", "S2", "S3", "RSTO"}
# states where the server clearly refused or never finished the handshake
NO_REPLY_TCP_STATES = {"REJ", "RSTRH", "SHR"}
# states of an attempt that got no answer, kept even without a SYN in history
UNANSWERED_TCP_STATES = {"S0", "REJ", "RSTOS0", "SH"}
MAX_UID_LENGTH = 256


@dataclass(frozen=True)
class ServiceConnection:
    """
    One TCP or UDP connection from a client to a port of a server, with
    only the fields this module needs.

    Why we need it:
        - the new_flow dict can have missing or broken values, and it doesn't
          directly say if the server replied or accepted the connection.
        - we work that out once here, so the rest of the module doesn't deal
          with zeek states and history.

    How we use it:
        - build_from_zeek_flow() returns None for flows we can't use, like
          broadcast, multicast or non zeek flows.
        - it is frozen, the same object is passed to the trackers and the
          evidence reporter.
    """

    uid: str
    client_ip: str
    server_ip: str
    client_port: int
    server_port: int
    proto: str
    start_time: float
    duration: float
    server_replied: bool
    # the server accepted it, so it can be used for learning
    is_accepted: bool
    # closed normally, so its length can be learned
    is_finished_normally: bool
    interface: str

    @classmethod
    def build_from_zeek_flow(
        cls, flow: dict[str, Any]
    ) -> "ServiceConnection | None":
        """
        Reads one connection, including attempts that got no answer.

        Parameters:
            flow: the conn.log fields from the new_flow channel.

        Returns:
            the connection, or None if the record is broken or is not a
            TCP or UDP connection between two single computers.
        """
        try:
            proto = _read_proto(flow)
            if proto is None:
                return None
            endpoint_ips = _read_endpoint_ips(flow)
            ports = _read_ports(flow)
            times = _read_start_time_and_duration(flow)
            uid = _read_uid(flow)
            if None in (endpoint_ips, ports, times, uid):
                return None
            outcome = _read_outcome(flow, proto)
            if outcome is None:
                return None
            return cls(
                uid,
                *endpoint_ips,
                *ports,
                proto,
                *times,
                *outcome,
                str(flow.get("interface") or "default"),
            )
        except (KeyError, ValueError, TypeError, OverflowError):
            return None


def _read_proto(flow: dict[str, Any]) -> str | None:
    """
    Parameters:
        flow: the conn.log fields.

    Returns:
        "tcp" or "udp", or None if this is not a zeek connection of one of
        them.
    """
    if flow.get("type_") != "conn":
        return None
    if flow.get("flow_source") not in {None, "", "zeek"}:
        return None
    proto = str(flow["proto"]).lower()
    return proto if proto in {"tcp", "udp"} else None


def _read_endpoint_ips(flow: dict[str, Any]) -> tuple[str, str] | None:
    """
    Parameters:
        flow: the conn.log fields.

    Returns:
        (client IP, server IP), or None if the traffic is not between two
        different single computers.
    """
    client = ipaddress.ip_address(flow["saddr"])
    server = ipaddress.ip_address(flow["daddr"])
    for address in (client, server):
        if (
            address.is_multicast
            or address.is_unspecified
            or address.is_loopback
            or address.is_reserved
            or str(address) == "255.255.255.255"
        ):
            return None
    if client == server or client.version != server.version:
        return None
    if any(
        classify_mac(flow.get(key)) in {"broadcast", "multicast"}
        for key in ("smac", "dmac")
    ):
        return None
    return str(client), str(server)


def _read_ports(flow: dict[str, Any]) -> tuple[int, int] | None:
    """
    Parameters:
        flow: the conn.log fields.

    Returns:
        (client port, server port), or None if one is out of range.
    """
    client_port, server_port = int(flow["sport"]), int(flow["dport"])
    if not 0 < client_port <= 65535 or not 0 < server_port <= 65535:
        return None
    return client_port, server_port


def _read_start_time_and_duration(
    flow: dict[str, Any],
) -> tuple[float, float] | None:
    """
    Parameters:
        flow: the conn.log fields.

    Returns:
        (start time, length in seconds), or None if one is not a real,
        positive number.
    """
    start_time, duration = float(flow["starttime"]), float(flow["dur"])
    if not all(
        math.isfinite(value) and value >= 0 for value in (start_time, duration)
    ):
        return None
    # raises for a time that can't be turned into a date
    datetime.fromtimestamp(start_time, timezone.utc)
    return start_time, duration


def _read_uid(flow: dict[str, Any]) -> str | None:
    """
    Parameters:
        flow: the conn.log fields.

    Returns:
        the connection id, or None if it is missing or too long.
    """
    uid = flow["uid"]
    if not isinstance(uid, str) or not 0 < len(uid) <= MAX_UID_LENGTH:
        return None
    return uid


def _read_outcome(
    flow: dict[str, Any], proto: str
) -> tuple[bool, bool, bool] | None:
    """
    Parameters:
        flow: the conn.log fields.
        proto: "tcp" or "udp".

    Returns:
        (server replied, was accepted, finished normally), or None if it
        can't be told who started the connection.
    """
    history = flow.get("history")
    if not is_tcp_initiator_known(proto, history):
        return None
    got_reply_packets = int(flow.get("dpkts", 0) or 0) > 0
    if proto == "udp":
        answered = got_reply_packets and int(flow.get("spkts", 0) or 0) > 0
        return answered, answered, False
    return _read_tcp_outcome(
        str(flow.get("state", "")),
        get_zeek_history_in_final_direction(str(flow.get("history", ""))),
        got_reply_packets,
    )


def _read_tcp_outcome(
    state: str, history: str, got_reply_packets: bool
) -> tuple[bool, bool, bool] | None:
    """
    Parameters:
        state: zeek's connection state, like SF or REJ.
        history: zeek's connection history, seen from the client.
        got_reply_packets: whether the server sent any packet.

    Returns:
        (server replied, was accepted, finished normally), or None if the
        record doesn't show how the connection started.
    """
    is_established = state in ESTABLISHED_TCP_STATES or (
        state == "RSTR"
        and "h" in history
        and ("A" in history or "D" in history)
    )
    server_replied = is_established or (
        "S" in history and "h" in history and state not in NO_REPLY_TCP_STATES
    )
    if (
        not server_replied
        and "S" not in history
        and state not in UNANSWERED_TCP_STATES
    ):
        return None
    is_accepted = is_established and (got_reply_packets or "h" in history)
    return server_replied, is_accepted, is_accepted and state == "SF"
