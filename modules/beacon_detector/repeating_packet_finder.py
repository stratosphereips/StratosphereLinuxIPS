"""Checks if the packets inside one TCP connection are sent on a regular
schedule, like a heartbeat."""

import ipaddress
import math
from collections import Counter, OrderedDict
from dataclasses import dataclass, replace
from typing import Any

from slips_files.common.flow_direction import is_tcp_initiator_known

from .detection_settings_reader import (
    RepeatingConnectionSettings,
    RepeatingPacketSettings,
)
from .repeating_connection_finder import (
    ConnectionMeasurements,
    extract_timing_features,
    get_next_report_count,
)

# the kinds of packets zeek-scripts/packet-timing.zeek logs
PACKET_KINDS = {"data", "ack", "keepalive"}


@dataclass(frozen=True)
class CheckedPacketTimingFlow:
    """
    The values of a packet_timing flow, after they were checked.

    Usage:
    - Built and read only inside RepeatingPacketFinder.

    Why it is needed:
    - The flow comes from a zeek log as unchecked text and lists. After
      this point the code can trust the types and values.
    """

    uid: str
    # "data", "ack" or "keepalive"
    packet_kind: str
    # when each packet was seen, and how many bytes of data it carried
    packet_times: list[float]
    payload_sizes: list[float]
    # True if the packets were sent by the side that opened the connection
    is_sent_by_client: bool
    # who sent the packets and who received them
    sender: str
    receiver: str
    sender_port: int
    receiver_port: int
    # the port of the server side of the connection
    server_port: int
    # all the packets of this kind seen so far in this direction. can be
    # more than the packets listed in packet_times.
    total_packets: int
    # bytes sent by the client and by the server in the whole connection
    client_bytes: float
    server_bytes: float


class RepeatingPacketFinder:
    """
    Looks for packets that repeat on a schedule inside one long TCP
    connection.

    Usage:
    - BeaconDetector calls check_packet_timing() for every packet_timing
      flow and sets an evidence for what it returns.

    Why it is needed:
    - RepeatingConnectionFinder can not see these beacons, because it
      only gets one flow for the whole connection.
    """

    def __init__(
        self,
        settings: RepeatingPacketSettings,
        connection_settings: RepeatingConnectionSettings,
    ) -> None:
        """
        Parameters:
            settings: the packet timing options.
            connection_settings: the options of the repeating connection finder.
                the ones that have no packet timing version are used from
                here, e.g. the longest period and report_growth_factor.
        """
        settings.validate()
        self.settings = settings
        self.connection_settings = connection_settings
        # the math for finding the period is the same one used for
        # connections, so give it the packet limits under the names it
        # expects
        self.timing_settings = replace(
            connection_settings,
            min_connections=settings.min_events,
            window_connections=settings.window_events,
            min_span_seconds=settings.min_span_seconds,
            min_period_seconds=settings.min_interval_seconds,
            min_support=settings.min_support,
            jitter_tolerance=settings.jitter_tolerance,
        )
        # what we already reported, to not repeat the same evidence.
        # (network, uid, direction, packet kind, evidence type) -> dict
        # with the last packet time, packet count and period reported
        self.reported_patterns: OrderedDict[tuple, dict] = OrderedDict()

    @staticmethod
    def parse_number_list(numbers: Any, max_length: int) -> list[float]:
        """
        Reads a list of numbers that zeek logged. In json logs it is
        already a list, in tab separated logs it is a string like "1,2,3".

        Returns:
            the numbers as floats. an empty list if there are none, more
            than max_length of them, or any is not a number >= 0.
        """
        if isinstance(numbers, str):
            numbers = numbers.split(",")
        if not isinstance(numbers, list) or not 0 < len(numbers) <= max_length:
            return []
        try:
            if any(isinstance(number, bool) for number in numbers):
                return []
            numbers = [float(number) for number in numbers]
            if all(
                math.isfinite(number) and number >= 0 for number in numbers
            ):
                return numbers
            return []
        except (TypeError, ValueError):
            return []

    def _parse_packet_times_and_sizes(
        self, flow: dict[str, Any]
    ) -> tuple[list[float], list[float]] | None:
        """
        Reads the times and payload sizes of the packets in the flow.

        Returns:
            None if there are too few packets, the two lists do not have
            the same length, the times are not increasing, or a size is
            not a whole number or is too big.
        """
        settings = self.settings
        packet_times = self.parse_number_list(
            flow.get("times"), settings.window_events
        )
        payload_sizes = self.parse_number_list(
            flow.get("lengths"), settings.window_events
        )
        if (
            len(packet_times) < settings.min_events
            or len(packet_times) != len(payload_sizes)
            or any(size > settings.max_payload_bytes for size in payload_sizes)
            or any(size != int(size) for size in payload_sizes)
            or any(
                later <= earlier
                for earlier, later in zip(packet_times, packet_times[1:])
            )
        ):
            return None
        return packet_times, payload_sizes

    def _parse_packet_timing_flow(
        self, flow: dict[str, Any]
    ) -> CheckedPacketTimingFlow | None:
        """
        Checks every value we need from the flow.

        Returns:
            None for a flow we should not look at: broken or missing
            values, ACKs and keepalives when include_acks is off, and
            multicast or loopback addresses.
        """
        if (
            not isinstance(flow.get("uid"), str)
            or not 0 < len(flow["uid"]) <= 256
        ):
            return None
        packets = self._parse_packet_times_and_sizes(flow)
        if packets is None:
            return None
        packet_times, payload_sizes = packets
        packet_kind = str(flow.get("kind"))
        if packet_kind not in PACKET_KINDS or (
            packet_kind != "data" and not self.settings.include_acks
        ):
            return None
        try:
            client_ip = ipaddress.ip_address(flow["saddr"])
            server_ip = ipaddress.ip_address(flow["daddr"])
            if client_ip == server_ip or any(
                ip.is_multicast
                or ip.is_loopback
                or ip.is_unspecified
                or ip.is_reserved
                for ip in (client_ip, server_ip)
            ):
                return None
            client_port, server_port = int(flow["sport"]), int(flow["dport"])
            if not all(
                0 < port <= 65535 for port in (client_port, server_port)
            ):
                return None
            total_packets = int(flow["event_count"])
            client_bytes = float(flow["orig_bytes"])
            server_bytes = float(flow["resp_bytes"])
            if total_packets < len(packet_times) or not all(
                math.isfinite(byte_count) and byte_count >= 0
                for byte_count in (client_bytes, server_bytes)
            ):
                return None
        except (KeyError, TypeError, ValueError):
            return None
        # saddr is always the client. zeek's is_orig tells which side sent
        # the packets of this flow.
        is_sent_by_client = flow.get("is_orig") in (True, "T")
        if is_sent_by_client:
            sender, receiver = str(client_ip), str(server_ip)
            sender_port, receiver_port = client_port, server_port
        else:
            sender, receiver = str(server_ip), str(client_ip)
            sender_port, receiver_port = server_port, client_port
        return CheckedPacketTimingFlow(
            uid=flow["uid"],
            packet_kind=packet_kind,
            packet_times=packet_times,
            payload_sizes=payload_sizes,
            is_sent_by_client=is_sent_by_client,
            sender=sender,
            receiver=receiver,
            sender_port=sender_port,
            receiver_port=receiver_port,
            server_port=server_port,
            total_packets=total_packets,
            client_bytes=client_bytes,
            server_bytes=server_bytes,
        )

    def _extract_packet_timing_features(
        self, packets: CheckedPacketTimingFlow
    ) -> dict[str, Any]:
        """
        Looks for a schedule in the packets with the same function used
        for connections. To do that, each packet is given to it as if it
        was a tiny connection that sent 1 packet and took no time.

        Returns:
            the dict of extract_timing_features(), empty if the packets
            are not regular.
        """
        packets_as_connections = [
            ConnectionMeasurements(
                uid=str(packet_index),
                timestamp=packet_time,
                duration=0,
                src=packets.sender,
                dst=packets.receiver,
                port=packets.receiver_port,
                proto="tcp",
                sent=payload_size,
                received=0,
                packets_sent=1,
                packets_received=0,
                answered=packets.server_bytes > 0,
            )
            for packet_index, (packet_time, payload_size) in enumerate(
                zip(packets.packet_times, packets.payload_sizes)
            )
        ]
        return extract_timing_features(
            packets_as_connections, self.timing_settings
        )

    def _is_suspicious_heartbeat(
        self,
        packets: CheckedPacketTimingFlow,
        flow: dict[str, Any],
        stats: dict[str, Any],
        same_size_fraction: float,
    ) -> bool:
        """
        Returns True if the regular packets look like the heartbeat of a
        C2 hiding on a TLS port, and not just any regular packets:
        - they are data packets sent by the client to a port where TLS is
          expected, but zeek did not recognize TLS or any other protocol.
        - we saw the start of the connection, and both sides sent data.
        - they are small, almost all of the same size, and very regular.
        """
        settings = self.settings
        recognized_services = flow.get("service") or []
        if isinstance(recognized_services, str):
            recognized_services = [
                service
                for service in recognized_services.split(",")
                if service not in {"-", "(empty)", ""}
            ]
        return bool(
            packets.packet_kind == "data"
            and packets.is_sent_by_client
            and packets.server_port in settings.expected_tls_ports
            and not recognized_services
            and is_tcp_initiator_known("tcp", flow.get("history"))
            and bool(flow.get("history"))
            and packets.client_bytes > 0
            and packets.server_bytes > 0
            and 0 < stats["sent"] <= settings.small_payload_bytes
            and same_size_fraction >= settings.uniform_size_fraction
            and stats["support"] >= settings.suspicious_min_support
            and stats["jitter"] <= settings.suspicious_max_jitter
        )

    def _mark_reported(
        self,
        packets: CheckedPacketTimingFlow,
        network_id: str,
        evidence_type: str,
        period: float,
    ) -> tuple[bool, int] | None:
        """
        Decides if this pattern should be reported now, and if yes,
        remembers that it was. Zeek logs the same connection again every
        few packets, so without this the same evidence would be set over
        and over.
        A pattern is reported the first time it is seen, when its period
        at least doubles or halves, and when it keeps going and its
        number of packets reaches the next step (10, 100, 1000, ... with
        the default growth factor).

        Returns:
            None if it should not be reported now. otherwise
            (True if it is the same pattern continuing, the number of
            packets at which it will be reported again).
        """
        direction_key = (
            network_id,
            packets.uid,
            packets.is_sent_by_client,
            packets.packet_kind,
        )
        # once the suspicious evidence was set for these packets, do not
        # also set the weaker "periodic packets" one
        is_suspicious = evidence_type == "SUSPICIOUS_PACKET_HEARTBEAT"
        if (
            not is_suspicious
            and (*direction_key, "SUSPICIOUS_PACKET_HEARTBEAT")
            in self.reported_patterns
        ):
            return None
        pattern_key = (*direction_key, evidence_type)
        last_report = self.reported_patterns.get(pattern_key)
        newest_packet_time = packets.packet_times[-1]
        # nothing new since the last report
        if last_report and newest_packet_time <= last_report["last"]:
            return None
        has_period_changed = bool(
            last_report
            and max(
                period / last_report["period"],
                last_report["period"] / period,
            )
            >= 2
        )
        is_continuation = bool(
            last_report
            and packets.total_packets >= last_report["count"]
            and not has_period_changed
        )
        if (
            is_continuation
            and packets.total_packets < last_report["next_count"]
        ):
            return None
        next_report_count = get_next_report_count(
            packets.total_packets,
            self.connection_settings.report_growth_factor,
        )
        self.reported_patterns[pattern_key] = {
            "last": newest_packet_time,
            "count": packets.total_packets,
            "next_count": next_report_count,
            "period": period,
        }
        self.reported_patterns.move_to_end(pattern_key)
        # forget the oldest reports when there are too many. one
        # connection can have a few of them: one for each direction, kind
        # of packet and evidence type.
        while len(self.reported_patterns) > self.settings.max_connections * 6:
            self.reported_patterns.popitem(last=False)
        return is_continuation, next_report_count

    @staticmethod
    def _describe_pattern(
        packets: CheckedPacketTimingFlow,
        stats: dict[str, Any],
        is_suspicious: bool,
    ) -> str:
        """Returns the description of the evidence."""
        if is_suspicious:
            label = "Suspicious application heartbeat"
        else:
            label = f"Periodic {packets.packet_kind} packets"
        description = (
            f"{label}: {packets.sender}:{packets.sender_port} → {packets.receiver}:{packets.receiver_port}/TCP; "
            f"{len(packets.packet_times)} packets in one connection over {stats['span']:.1f}s; period {stats['period']:.3f}s; "
            f"{stats['support']:.0%} timing support, {stats['jitter']:.1%} relative variation; median payload {stats['sent']:.0f} bytes."
        )
        if is_suspicious:
            description += f" Application data on port {packets.server_port} without a recognized TLS or other application protocol."
        return description

    def check_packet_timing(
        self, flow: dict[str, Any], network_id: str
    ) -> dict[str, Any] | None:
        """
        Checks if the packets listed in this flow are sent on a regular
        schedule.
        To avoid repeating the same evidence, a connection that keeps
        doing it is only reported again when its number of packets grows
        10 times.

        Parameters:
            flow: one line of zeek's packet_timing.log as a dict. it has
                the times and sizes of the latest packets of one TCP
                connection in one direction, never their content.
            network_id: the network the flow was seen in, so the same
                connection uid in two networks or runs is not mixed up.

        Returns:
            dict with everything needed to set the evidence, or None if
            there is nothing to report.
        """
        settings = self.settings
        if not settings.enabled or flow.get("type_") != "packet_timing":
            return None
        packets = self._parse_packet_timing_flow(flow)
        if packets is None:
            return None
        stats = self._extract_packet_timing_features(packets)
        if not stats:
            return None
        # fraction of the packets that have the most common payload size
        most_common_size_count = Counter(packets.payload_sizes).most_common(1)[
            0
        ][1]
        same_size_fraction = most_common_size_count / len(
            packets.payload_sizes
        )
        is_suspicious = self._is_suspicious_heartbeat(
            packets, flow, stats, same_size_fraction
        )
        if is_suspicious:
            evidence_type = "SUSPICIOUS_PACKET_HEARTBEAT"
            confidence = settings.suspicious_confidence
            threat_level = settings.suspicious_threat_level
        else:
            evidence_type = "PERIODIC_PACKETS"
            confidence = settings.periodic_confidence
            threat_level = "info"
        report = self._mark_reported(
            packets, network_id, evidence_type, stats["period"]
        )
        if report is None:
            return None
        is_continuation, next_report_count = report
        return {
            "source": packets.sender,
            "destination": packets.receiver,
            "sport": packets.sender_port,
            "dport": packets.receiver_port,
            "timestamp": packets.packet_times[-1],
            "evidence_type": evidence_type,
            "description": self._describe_pattern(
                packets, stats, is_suspicious
            ),
            "confidence": confidence,
            "threat": threat_level,
            "details": {
                **stats,
                "kind": packets.packet_kind,
                "connection_uid": flow["uid"],
                "events_total": packets.total_packets,
                "continuation": is_continuation,
                "next_report_events": next_report_count,
                "uniform_size_fraction": same_size_fraction,
            },
        }
