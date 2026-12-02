"""Finds the stored flow that a single packet belongs to."""

import json
import math
import sqlite3
from typing import Any

# packet and flow timestamps come from different zeek logs, so allow them
# to be off by a microsecond when comparing
TIMESTAMP_ROUNDING_SECONDS = 0.000001

FLOW_CONTAINING_PACKET_QUERY = (
    "SELECT uid,flow,profileid,twid FROM flows "
    "WHERE profileid IN (?,?) AND event_time<=? AND json_valid(flow) "
    "AND LOWER(json_extract(flow,'$.proto'))=? "
    "AND COALESCE(json_extract(flow,'$.endtime'), "
    "event_time+COALESCE(json_extract(flow,'$.dur'),0))>=? "
    "AND ((json_extract(flow,'$.saddr')=? AND json_extract(flow,'$.daddr')=? "
    "AND CAST(json_extract(flow,'$.sport') AS INTEGER)=? "
    "AND CAST(json_extract(flow,'$.dport') AS INTEGER)=?) OR "
    "(json_extract(flow,'$.saddr')=? AND json_extract(flow,'$.daddr')=? "
    "AND CAST(json_extract(flow,'$.sport') AS INTEGER)=? "
    "AND CAST(json_extract(flow,'$.dport') AS INTEGER)=?)) LIMIT 2"
)


def _read_packet_fields(
    packet: dict[str, Any],
) -> tuple[str, str, int, int, str, float] | None:
    """
    Reads the fields we need from the packet and checks that they make sense.

    Parameters:
        packet: dict with saddr, daddr, sport, dport, proto and timestamp.

    Returns:
        (saddr, daddr, sport, dport, proto, packet_time), or None if a
        field is missing or invalid.
    """
    try:
        saddr, daddr = str(packet["saddr"]), str(packet["daddr"])
        sport, dport = int(packet["sport"]), int(packet["dport"])
        proto = str(packet["proto"]).lower()
        packet_time = float(packet["timestamp"])
    except (KeyError, TypeError, ValueError):
        return None

    if proto not in {"tcp", "udp"} or not math.isfinite(packet_time):
        return None
    if not (0 <= sport <= 65535 and 0 <= dport <= 65535):
        return None
    return saddr, daddr, sport, dport, proto, packet_time


def find_flow_containing_packet(
    connection: sqlite3.Connection, packet: dict[str, Any]
) -> dict[str, Any] | None:
    """
    Finds the stored flow that was open when the given packet was seen.
    The packet may be going in either direction of the flow.

    Parameters:
        connection: sqlite connection to the flows database of this run.
        packet: dict with saddr, daddr, sport, dport, proto and timestamp.

    Returns:
        dict with the uid, flow, profileid and twid of the flow. None if no
        flow matches, or if more than one does, because then we can't tell
        which one the packet belongs to.
    """
    packet_fields = _read_packet_fields(packet)
    if packet_fields is None:
        return None
    saddr, daddr, sport, dport, proto, packet_time = packet_fields

    try:
        matching_flows = connection.execute(
            FLOW_CONTAINING_PACKET_QUERY,
            (
                f"profile_{saddr}",
                f"profile_{daddr}",
                packet_time + TIMESTAMP_ROUNDING_SECONDS,
                proto,
                packet_time - TIMESTAMP_ROUNDING_SECONDS,
                # the packet goes in the same direction as the flow
                saddr,
                daddr,
                sport,
                dport,
                # the packet is a reply
                daddr,
                saddr,
                dport,
                sport,
            ),
        ).fetchall()
    except sqlite3.Error:
        return None

    if len(matching_flows) != 1:
        return None
    uid, flow, profileid, twid = matching_flows[0]
    return {
        "uid": str(uid),
        "flow": json.loads(flow),
        "profileid": profileid,
        "twid": twid,
    }
