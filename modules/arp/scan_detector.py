"""
Decides whether a burst of ARP requests is an ARP scan.

A device that asks for many IPs it never talked to before is probably
scanning. A device that asks for the neighbours it uses every day is not.
So the detector remembers who each device really talked to, and only
keeps a limited number of devices, targets and contacts in memory.
"""

import ipaddress
import json
import math
from collections import OrderedDict
from dataclasses import asdict, dataclass, field
from typing import Any

from slips_files.common.mac import classify_mac, normalize_mac
from slips_files.common.scan_progress import ConfirmedScan, get_scan_confidence

from .scan_settings import ARPScanSettings

SECONDS_PER_DAY = 86400
MAX_UID_LENGTH = 256
# how many flow uids are attached to one evidence
MAX_UIDS_PER_EVIDENCE = 20
# a scan gets less confidence when the scanner really used most targets
MOSTLY_USED_RATIO = 0.8
SINGLE_DEVICE_MAC_TYPES = {"universally_administered", "locally_administered"}
SHARED_OR_BAD_MAC_TYPES = {"broadcast", "multicast", "invalid"}
# type_ of the connection flows of zeek and suricata, argus and nfdump
CONNECTION_FLOW_TYPES = {"conn", "argus", "nfdump"}

GroupKey = tuple[str, str, str]


def get_unicast_mac(value: Any) -> str:
    """
    Cleans up a MAC address and returns it only if it belongs to one
    device. Broadcast, multicast and invalid MACs are refused.

    Parameters:
        value: the MAC address to check.

    Returns:
        the MAC in the format slips uses, or an empty string.
    """
    if classify_mac(value) in SINGLE_DEVICE_MAC_TYPES:
        return normalize_mac(value)
    return ""


def get_unicast_ip(value: Any) -> str:
    """
    Returns the given IPv4 address only if it belongs to one device.
    Multicast, broadcast, loopback and 0.0.0.0 are refused, and so is
    anything that is not an IPv4 address.

    Parameters:
        value: the IP address to check.

    Returns:
        the IPv4 address as a string, or an empty string.
    """
    try:
        address = ipaddress.ip_address(value)
    except (ValueError, TypeError):
        return ""
    if address.version != 4:
        return ""
    if (
        address.is_multicast
        or address.is_unspecified
        or address.is_loopback
        or str(address) == "255.255.255.255"
    ):
        return ""
    return str(address)


def get_contact_key(network_id: str, source_mac: str, neighbor_ip: str) -> str:
    """Returns the key of a device and one of its neighbours in contacts."""
    return json.dumps([network_id, source_mac, neighbor_ip])


def is_valid_time(value: float) -> bool:
    """Checks that a timestamp or duration is a normal, non-negative number."""
    return math.isfinite(value) and value >= 0


def is_valid_uid(uid: Any) -> bool:
    """Checks that a flow uid is a non-empty string of a sane length."""
    return isinstance(uid, str) and bool(uid) and len(uid) <= MAX_UID_LENGTH


def is_network_or_broadcast_address(
    subnet: ipaddress.IPv4Network | ipaddress.IPv6Network, ip: str
) -> bool:
    """
    Checks if the IP is the first or last address of the subnet. No device
    owns these two, so asking for them says nothing about scanning.
    Subnets of 1 or 2 addresses (/31, /32) don't have them.

    Parameters:
        subnet: the local network.
        ip: the address to check.
    """
    if subnet.prefixlen >= 31:
        return False
    return ip in {
        str(subnet.network_address),
        str(subnet.broadcast_address),
    }


def drop_oldest_entries(cache: OrderedDict, limit: int) -> list:
    """
    Removes the entries that were used the longest ago until the cache
    fits its limit.
    This is what keeps the memory use of the detector fixed.

    Parameters:
        cache: the cache to shrink.
        limit: the maximum number of entries to keep.

    Returns:
        the keys that were removed.
    """
    dropped = []
    while len(cache) > limit:
        key, _ = cache.popitem(last=False)
        dropped.append(key)
    return dropped


def get_adjacent_step_ratio(targets: "OrderedDict[str, Target]") -> float:
    """
    Tells how much the requests walk through the address range one IP at
    a time, e.g. .1, .2, .3, which is what most scanners do.

    Parameters:
        targets: the requested IPs of one burst.

    Returns:
        the share of requests, from 0 to 1, that asked for the IP right
        before or after the previous one.
    """
    in_request_order = sorted(
        targets.items(), key=lambda item: item[1].last_seen
    )
    addresses = [int(ipaddress.IPv4Address(ip)) for ip, _ in in_request_order]
    adjacent_steps = sum(
        abs(current - following) == 1
        for current, following in zip(addresses, addresses[1:])
    )
    return adjacent_steps / max(1, len(addresses) - 1)


@dataclass(slots=True)
class Contact:
    """
    A neighbour that a device really exchanged data with.

    These records are saved to disk, so the field names must not change.
    first and seen are the times of the first and last connection.
    confirmed stays 0 until two connections happened far enough apart,
    and only then the neighbour counts as familiar.
    """

    network_id: str
    source_mac: str
    source_ip: str
    neighbor_ip: str
    neighbor_mac: str
    first: float
    seen: float
    confirmed: float = 0


@dataclass(slots=True)
class Node:
    """The MAC that was last seen using an IP, and when it was seen."""

    mac: str
    first_seen: float
    last_seen: float


@dataclass(slots=True)
class SourceHistory:
    """Since when and until when a device has had familiar neighbours."""

    first_confirmed: float
    last_seen: float


@dataclass(slots=True)
class Target:
    """
    One IP that a device asked for in the current burst. Repeated requests
    for the same IP update this record instead of adding new ones.

    familiar: the device exchanged data with this IP before the burst.
    known_on_network: slips saw this IP alive before the burst.
    replied_at / used_at: when the IP answered the request, and when the
        device really exchanged data with it. -inf means never.
    """

    first_seen: float
    last_seen: float
    uid: str
    familiar: bool
    known_on_network: bool
    replied_at: float = -math.inf
    used_at: float = -math.inf


@dataclass(frozen=True, slots=True)
class ARPRequest:
    """One valid ARP request, with the profile and timewindow it belongs to."""

    timestamp: float
    src_ip: str
    dst_ip: str
    src_mac: str
    uid: str
    interface: str
    network_id: str
    profileid: str
    twid: str


@dataclass(slots=True)
class RequestGroup:
    """
    The recent ARP requests of one device on one network.

    enough_targets_at: when the group first had enough targets to be
        checked. None means it doesn't have enough yet.
    reported_at, reported_level, reported_confidence: the last evidence
        set for this group, used to avoid repeating the same evidence.
    truncated: some targets were dropped because the group was full.
    next_expiry_at: the earliest time one of the targets gets too old.
    progress: set once a scan is confirmed. From then on only a count of
        the scanned IPs is kept instead of every target.
    """

    network_id: str
    source_mac: str
    source_ip: str
    profileid: str
    twid: str
    interface: str
    last_seen: float
    started_at: float
    targets: OrderedDict[str, Target] = field(default_factory=OrderedDict)
    enough_targets_at: float | None = None
    reported_at: float = -math.inf
    reported_level: int = -1
    evaluated_at: float = -math.inf
    truncated: bool = False
    next_expiry_at: float = math.inf
    reported_confidence: float = 0
    progress: ConfirmedScan | None = None


@dataclass(frozen=True, slots=True)
class BurstStats:
    """The numbers used to decide if one burst of requests is a scan."""

    targets: int
    familiar: int
    unfamiliar: int
    known_on_network: int
    replied: int
    used: int
    adjacent_step_ratio: float
    source_has_history: bool


@dataclass(frozen=True, slots=True)
class ARPFinding:
    """
    What the detector decided about one burst, ready to be set as evidence.

    scan is True for an ARP scan, and False for a large but harmless
    looking discovery that is only reported as info.
    """

    profileid: str
    twid: str
    interface: str
    timestamp: float
    uids: tuple[str, ...]
    scan: bool
    confidence: float
    description: str
    facts: dict[str, Any]


class ARPScanDetector:
    """
    Detects ARP scans from the ARP requests, ARP replies and connections
    that the ARP module passes to it.

    Everything is kept in memory with fixed limits, and nothing is read
    from or written to disk per packet. ARPHistoryStore saves the learned
    contacts every now and then.
    """

    def __init__(self, settings: ARPScanSettings) -> None:
        """
        Starts with no requests and no known contacts.

        Parameters:
            settings: the arp scan limits read from slips.yaml.
        """
        settings.validate()
        self.settings = settings
        # the recent requests of each device, least recently used first
        self.groups: OrderedDict[GroupKey, RequestGroup] = OrderedDict()
        # who each device really talked to. this is what gets saved to disk
        self.contacts: OrderedDict[str, Contact] = OrderedDict()
        # which MAC was last seen using each (network_id, ip)
        self.nodes: OrderedDict[tuple[str, str], Node] = OrderedDict()
        # uids of the connections we already learned from
        self.flow_uids: OrderedDict[str, None] = OrderedDict()
        # (network_id, mac) of the devices that have familiar neighbours
        self.source_history: OrderedDict[tuple[str, str], SourceHistory] = (
            OrderedDict()
        )
        # groups with enough targets that are waiting for a decision
        self.pending: set[GroupKey] = set()
        # timestamp of the latest packet seen
        self.clock = 0.0
        # True when contacts changed since they were last saved
        self.dirty = False
        # how many groups and contacts were dropped for lack of room
        self.evictions = 0

    def _get_oldest_useful_time(self, burst_start: float) -> float:
        """
        Returns the time before which a contact or a device is too old to
        count as familiar for a burst.

        Parameters:
            burst_start: when the burst started.
        """
        return (
            burst_start
            - self.settings.scan_familiar_retention_days * SECONDS_PER_DAY
        )

    def _get_burst_start(self, group: RequestGroup) -> float:
        """
        Returns when the current burst of the group started. Whatever was
        learned after this time can't make a target familiar.
        """
        return max(
            group.started_at,
            group.last_seen - self.settings.scan_window_seconds,
        )

    def _get_known_mac(self, network_id: str, ip: str) -> str:
        """Returns the MAC last seen using the IP, or an empty string."""
        node = self.nodes.get((network_id, ip))
        if node is None:
            return ""
        return node.mac

    def _remember_node(
        self, network_id: str, ip: str, mac: str, timestamp: float
    ) -> None:
        """
        Remembers which MAC is using an IP. Only called for devices that
        sent something themselves, never for the IP an ARP request asks
        about, because that IP may not exist.

        Parameters:
            network_id: the network the device is on.
            ip: the IP of the device.
            mac: the MAC of the device. nothing is stored if it's empty.
            timestamp: when the device was seen.
        """
        if not mac:
            return
        key = (network_id, ip)
        previous = self.nodes.get(key)
        if previous is not None and previous.mac == mac:
            previous.first_seen = min(previous.first_seen, timestamp)
            previous.last_seen = max(previous.last_seen, timestamp)

        elif previous is not None and previous.last_seen > timestamp:
            # a late packet must not replace the MAC we saw more recently
            return
        else:
            self.nodes[key] = Node(mac, timestamp, timestamp)

        self.nodes.move_to_end(key)
        drop_oldest_entries(self.nodes, self.settings.scan_max_relationships)

    def _is_known_on_network(
        self, network_id: str, ip: str, burst_start: float
    ) -> bool:
        """
        Checks if slips saw this IP alive on the network before the burst,
        and not too long ago.

        Parameters:
            network_id: the network the IP is on.
            ip: the requested IP.
            burst_start: when the burst started.
        """
        node = self.nodes.get((network_id, ip))
        if node is None:
            return False
        return (
            node.last_seen >= self._get_oldest_useful_time(burst_start)
            and node.first_seen < burst_start
        )

    def _is_familiar(
        self,
        network_id: str,
        source_mac: str,
        neighbor_ip: str,
        before: float,
    ) -> bool:
        """
        Checks if the device really talked to this IP before the burst.

        The contact has to be confirmed before the burst started, used
        recently, and the IP must still belong to the same MAC.

        Parameters:
            network_id: the network the device is on.
            source_mac: the MAC of the device sending the requests.
            neighbor_ip: the requested IP.
            before: when the burst started.
        """
        saved = self.contacts.get(
            get_contact_key(network_id, source_mac, neighbor_ip)
        )
        if saved is None or not saved.confirmed or saved.confirmed >= before:
            return False
        if saved.seen < self._get_oldest_useful_time(before):
            return False
        known_mac = self._get_known_mac(network_id, neighbor_ip)
        return not known_mac or known_mac == saved.neighbor_mac

    def _update_contact(
        self, contact: Contact, source_ip: str, timestamp: float
    ) -> None:
        """
        Adds one more connection to a contact we already have, and
        confirms it once its first and last connections are far enough
        apart.

        Parameters:
            contact: the contact to update.
            source_ip: the IP the device is using now.
            timestamp: when the connection ended.
        """
        contact.source_ip = source_ip
        contact.first = min(contact.first, timestamp)
        contact.seen = max(contact.seen, timestamp)
        if (
            not contact.confirmed
            and contact.seen - contact.first
            >= self.settings.scan_familiar_min_interval_seconds
        ):
            contact.confirmed = contact.seen

    def _merge_into_source_history(self, contact: Contact) -> None:
        """
        Notes that the device of this confirmed contact has familiar
        neighbours. A device without any gets judged more carefully.
        """
        source = (contact.network_id, contact.source_mac)
        history = self.source_history.get(source)
        if history is None:
            self.source_history[source] = SourceHistory(
                contact.confirmed, contact.seen
            )
            return
        history.first_confirmed = min(
            history.first_confirmed, contact.confirmed
        )
        history.last_seen = max(history.last_seen, contact.seen)

    def _record_contact(
        self,
        network_id: str,
        src: str,
        smac: str,
        dst: str,
        dmac: str,
        timestamp: float,
    ) -> None:
        """
        Remembers that a device exchanged data with a neighbour. If the
        neighbour's IP now belongs to another MAC, the contact starts over.

        Parameters:
            network_id: the network both devices are on.
            src: the IP of the device.
            smac: the MAC of the device.
            dst: the IP of the neighbour.
            dmac: the MAC of the neighbour.
            timestamp: when the connection ended.
        """
        key = get_contact_key(network_id, smac, dst)
        saved = self.contacts.get(key)
        if saved is None or saved.neighbor_mac != dmac:
            if saved is not None and timestamp < saved.seen:
                # a late flow must not replace the newer MAC of this IP
                return
            self.contacts[key] = Contact(
                network_id, smac, src, dst, dmac, timestamp, timestamp
            )
        else:
            self._update_contact(saved, src, timestamp)
        self.contacts.move_to_end(key)
        contact = self.contacts[key]
        if contact.confirmed:
            self._merge_into_source_history(contact)
            self.source_history.move_to_end((network_id, smac))
            drop_oldest_entries(
                self.source_history, self.settings.scan_max_relationships
            )
        dropped = drop_oldest_entries(
            self.contacts, self.settings.scan_max_relationships
        )
        self.evictions += len(dropped)
        self.dirty = True

    def _are_local_hosts(
        self, network_id: str, network: str, ips: tuple[str, str]
    ) -> bool:
        """
        Checks that both ends of a connection are devices on the local
        network. Without a known subnet, both must have been seen sending
        ARP on this network.

        Parameters:
            network_id: the network the connection was seen on.
            network: the local IPv4 subnet, or an empty string.
            ips: the source and destination IPs.
        """
        if not network:
            return all((network_id, ip) in self.nodes for ip in ips)
        subnet = ipaddress.ip_network(network, strict=False)
        if subnet.version != 4:
            return False
        for ip in ips:
            if ipaddress.ip_address(ip) not in subnet:
                return False
            if is_network_or_broadcast_address(subnet, ip):
                return False
        return True

    @staticmethod
    def _has_data_in_both_directions(flow: Any) -> bool:
        """
        Checks that the flow is a TCP or UDP connection where both sides
        sent packets and bytes. Empty probes teach us nothing.
        """
        if flow.type_ not in CONNECTION_FLOW_TYPES:
            return False
        if str(flow.proto or "").lower() not in {"tcp", "udp"}:
            return False
        return all(
            int(getattr(flow, counter) or 0) > 0
            for counter in ("spkts", "dpkts", "sbytes", "dbytes")
        )

    def _get_connection_ips(
        self, flow: Any, network_id: str, network: str
    ) -> tuple[str, str] | None:
        """
        Returns the source and destination IPs of a connection, only if
        both are different devices of the local network.

        Parameters:
            flow: the connection flow.
            network_id: the network the connection was seen on.
            network: the local IPv4 subnet, or an empty string.
        """
        src = get_unicast_ip(flow.saddr)
        dst = get_unicast_ip(flow.daddr)
        if not src or not dst or src == dst:
            return None
        if not self._are_local_hosts(network_id, network, (src, dst)):
            return None
        return src, dst

    def _get_connection_macs(
        self, flow: Any, network_id: str, src: str, dst: str
    ) -> tuple[str, str] | None:
        """
        Returns the source and destination MACs of a connection. Flows
        that don't have them (argus, nfdump, suricata) get the MACs last
        seen using their IPs.

        Parameters:
            flow: the connection flow.
            network_id: the network the connection was seen on.
            src: the source IP.
            dst: the destination IP.

        Returns:
            (source MAC, destination MAC), or None if one is unknown, or
            they don't belong to two different devices.
        """
        # flows without MACs have "" or False here
        given_macs = (flow.smac or "", flow.dmac or "")
        if any(
            classify_mac(mac) in SHARED_OR_BAD_MAC_TYPES for mac in given_macs
        ):
            return None
        smac = get_unicast_mac(given_macs[0]) or self._get_known_mac(
            network_id, src
        )
        dmac = get_unicast_mac(given_macs[1]) or self._get_known_mac(
            network_id, dst
        )
        if not smac or not dmac or smac == dmac:
            return None
        return smac, dmac

    @staticmethod
    def _get_connection_end(flow: Any) -> float | None:
        """
        Returns when the connection ended, or None if its times are
        broken. The endtime of the flow isn't used because only zeek
        flows have it as a number.
        """
        start = float(flow.starttime)
        duration = float(flow.dur or 0)
        end = start + duration
        if not all(is_valid_time(value) for value in (start, duration, end)):
            return None
        return end

    def _read_connection(
        self, flow: Any, network_id: str, network: str
    ) -> tuple[str, str, str, str, float] | None:
        """
        Picks what the detector needs out of a connection flow, and
        refuses flows that can't prove two local devices talked.

        Parameters:
            flow: the connection flow.
            network_id: the network the connection was seen on.
            network: the local IPv4 subnet, or an empty string.

        Returns:
            (source IP, source MAC, destination IP, destination MAC,
            end time), or None if the connection should be ignored.
        """
        if not self._has_data_in_both_directions(flow):
            return None
        if not is_valid_uid(flow.uid) or flow.uid in self.flow_uids:
            return None
        end = self._get_connection_end(flow)
        if end is None:
            return None
        ips = self._get_connection_ips(flow, network_id, network)
        if ips is None:
            return None
        macs = self._get_connection_macs(flow, network_id, *ips)
        if macs is None:
            return None
        return ips[0], macs[0], ips[1], macs[1], end

    def _mark_target_as_used(
        self,
        network_id: str,
        source_ip: str,
        source_mac: str,
        neighbor_ip: str,
        neighbor_mac: str,
        timestamp: float,
    ) -> None:
        """
        If the device recently sent an ARP request for this neighbour,
        notes that it really went on to use it.

        It answers one question: "Did this device send an ARP request for
        this IP shortly before, and has it now actually talked to that IP?"
        — If yes, it records that the ARP request was followed by real use.
        A scan looks up many IPs and uses few of them. A normal device looks
        up an IP and then uses it.


        Parameters:
            network_id: the network both devices are on.
            source_ip: the IP of the device that sent the ARP request.
            source_mac: the MAC of that device.
            neighbor_ip: the IP of the neighbour.
            neighbor_mac: the MAC the neighbour used in this connection.
            timestamp: when the connection ended.
        """
        group = self.groups.get((network_id, source_mac, source_ip))
        if group is None:
            return
        target = group.targets.get(neighbor_ip)
        if target is None:
            return
        latest_allowed = group.last_seen + self.settings.scan_window_seconds
        if not target.first_seen <= timestamp <= latest_allowed:
            return
        target.used_at = max(target.used_at, timestamp)
        previous = self.contacts.get(
            get_contact_key(network_id, source_mac, neighbor_ip)
        )
        if previous and previous.neighbor_mac != neighbor_mac:
            # the IP moved to another MAC, so it's a new neighbour
            target.familiar = False

    def observe_connection(
        self, flow: Any, network_id: str, network: str = ""
    ) -> None:
        """
        Learns who talks to whom from a local TCP or UDP connection that
        was answered. This is how neighbours become familiar.

        Parameters:
            flow: a connection flow of any input type (zeek, suricata,
                argus or nfdump).
            network_id: the network the connection was seen on.
            network: the local IPv4 subnet if known. if not, both devices
                must have been seen sending ARP on this network.
        """
        try:
            connection = self._read_connection(flow, network_id, network)
        except (AttributeError, TypeError, ValueError, OverflowError):
            return

        if connection is None:
            return

        self.flow_uids[flow.uid] = None
        drop_oldest_entries(
            self.flow_uids, self.settings.scan_max_relationships
        )

        src, smac, dst, dmac, end = connection
        self._remember_node(network_id, src, smac, end)
        self._remember_node(network_id, dst, dmac, end)

        # each side is a neighbour of the other
        for source, mac, neighbor_ip, neighbor_mac in (
            (src, smac, dst, dmac),
            (dst, dmac, src, smac),
        ):
            self._mark_target_as_used(
                network_id, source, mac, neighbor_ip, neighbor_mac, end
            )
            self._record_contact(
                network_id, source, mac, neighbor_ip, neighbor_mac, end
            )

    @staticmethod
    def _read_request(
        flow: Any, network_id: str, profileid: str, twid: str, network: str
    ) -> ARPRequest | None:
        """
        Picks what the detector needs out of an ARP request, and refuses
        the ones that can't be part of a scan.

        Parameters:
            flow: the ARP flow.
            network_id: the network the request was seen on.
            profileid: the profile of the device sending the request.
            twid: the timewindow of the request.
            network: the local subnet, or an empty string.

        Returns:
            the request, or None if it should be ignored.
        """
        try:
            timestamp = float(flow.starttime)
            src = get_unicast_ip(flow.saddr)
            dst = get_unicast_ip(flow.daddr)
            mac = get_unicast_mac(flow.src_hw) or get_unicast_mac(flow.smac)
            if "request" not in flow.operation:
                return None
            if not src or not dst or src == dst:
                return None
            if not is_valid_time(timestamp) or not is_valid_uid(flow.uid):
                return None
            if network:
                subnet = ipaddress.ip_network(network, strict=False)
                if subnet.version == 4 and is_network_or_broadcast_address(
                    subnet, dst
                ):
                    return None
        except (TypeError, ValueError, AttributeError):
            return None
        return ARPRequest(
            timestamp,
            src,
            dst,
            mac,
            flow.uid,
            flow.interface,
            network_id,
            profileid,
            twid,
        )

    def _mark_group_as_used(
        self, key: GroupKey, group: RequestGroup, request: ARPRequest
    ) -> None:
        """
        Marks the group as just used, and points it at the profile and
        timewindow of its latest request so evidence lands there.
        """
        group.last_seen = max(request.timestamp, group.last_seen)
        group.profileid, group.twid = request.profileid, request.twid
        self.groups.move_to_end(key)
        self.clock = max(self.clock, request.timestamp)

    @staticmethod
    def _build_continuation_finding(
        request: ARPRequest, progress: ConfirmedScan, count: int
    ) -> ARPFinding:
        """
        Builds the evidence for a confirmed scan that kept going and
        reached the next milestone (1000, 10000, ... targets).

        Parameters:
            request: the request that reached the milestone.
            progress: the running count of the confirmed scan.
            count: roughly how many different IPs were scanned so far.
        """
        duration = request.timestamp - progress.started
        return ARPFinding(
            request.profileid,
            request.twid,
            request.interface,
            request.timestamp,
            tuple(progress.samples.values()),
            True,
            1.0,
            f"Continuing previously confirmed ARP scan: approximately {count} distinct unfamiliar target IPs over {duration:g} seconds.",
            {
                "version": 1,
                "continuation": True,
                "approximate": True,
                "targets": count,
                "window_seconds": duration,
                "source_mac": request.src_mac,
                "network_id": request.network_id,
            },
        )

    def _continue_confirmed_scan(
        self, key: GroupKey, group: RequestGroup, request: ARPRequest
    ) -> list[ARPFinding]:
        """
        Counts one more request of a scan that was already confirmed.
        Only a count is kept from here on, so a long scan can't fill the
        memory or set an evidence per request.

        Parameters:
            key: the key of the group in self.groups.
            group: the group of the scanning device.
            request: the new request.

        Returns:
            one finding when the scan reaches the next milestone,
            otherwise an empty list.
        """
        progress = group.progress
        self._mark_group_as_used(key, group, request)
        if not self._is_familiar(
            request.network_id,
            request.src_mac,
            request.dst_ip,
            progress.started,
        ):
            progress.observe(request.dst_ip, request.uid, request.timestamp)
        if not progress.is_due():
            return []
        count = progress.counter.estimate()
        progress.mark_reported()
        return [self._build_continuation_finding(request, progress, count)]

    @staticmethod
    def _stop_tracking_confirmed_scan(group: RequestGroup) -> None:
        """
        Forgets a confirmed scan that went quiet, so the next burst of the
        device is judged from scratch.
        """
        group.progress = None
        group.reported_at = -math.inf
        group.reported_level = -1
        group.reported_confidence = 0
        group.enough_targets_at = None

    def _expire_old_targets(
        self, group: RequestGroup, timestamp: float
    ) -> None:
        """
        Removes the targets that were requested too long ago to belong to
        the current burst. Each target expires on its own, so old requests
        can't make a new burst look bigger.

        Parameters:
            group: the group to clean.
            timestamp: the time of the request being added.
        """
        now = max(group.last_seen, timestamp)
        if now <= group.next_expiry_at:
            return
        window = self.settings.scan_window_seconds
        for ip in list(group.targets):
            if group.targets[ip].last_seen < now - window:
                del group.targets[ip]
        group.next_expiry_at = min(
            (target.last_seen + window for target in group.targets.values()),
            default=math.inf,
        )

    def _create_group(
        self, key: GroupKey, request: ARPRequest
    ) -> RequestGroup:
        """Starts tracking the requests of a device we have no group for."""
        group = RequestGroup(
            request.network_id,
            request.src_mac,
            request.src_ip,
            request.profileid,
            request.twid,
            request.interface,
            request.timestamp,
            request.timestamp,
        )
        self.groups[key] = group
        return group

    def _add_target(self, group: RequestGroup, request: ARPRequest) -> None:
        """
        Adds the requested IP to the group, or refreshes it if the device
        already asked for it in this burst.
        """
        dst = request.dst_ip
        previous = group.targets.get(dst)
        burst_start = self._get_burst_start(group)
        if previous is None:
            group.targets[dst] = Target(
                request.timestamp,
                request.timestamp,
                request.uid,
                self._is_familiar(
                    request.network_id, request.src_mac, dst, burst_start
                ),
                self._is_known_on_network(
                    request.network_id, dst, burst_start
                ),
            )
        elif request.timestamp >= previous.last_seen:
            previous.last_seen, previous.uid = request.timestamp, request.uid
            group.targets.move_to_end(dst)
        if drop_oldest_entries(group.targets, self.settings.scan_max_targets):
            group.truncated = True
        group.next_expiry_at = min(
            group.next_expiry_at,
            request.timestamp + self.settings.scan_window_seconds,
        )

    def _drop_oldest_groups(self) -> None:
        """Makes room by forgetting the devices that were quiet the longest."""
        for dropped in drop_oldest_entries(
            self.groups, self.settings.scan_max_sources
        ):
            self.pending.discard(dropped)
            self.evictions += 1

    def _evaluate_if_enough_targets(
        self, key: GroupKey, group: RequestGroup
    ) -> ARPFinding | None:
        """
        Checks the group once it has enough targets. To stay cheap during
        a burst, it is checked at most once per second of traffic, or
        every scan_min_targets new targets.

        Returns:
            a finding if the burst is worth reporting.
        """
        minimum = self.settings.scan_min_targets
        if len(group.targets) < minimum:
            return None
        if group.enough_targets_at is None:
            group.enough_targets_at = group.last_seen
        self.pending.add(key)
        if (
            group.last_seen - group.evaluated_at >= 1
            or len(group.targets) % minimum == 0
        ):
            return self._evaluate(key, group, group.last_seen)
        return None

    def _prepare_group_for_new_request(
        self, key: GroupKey, group: RequestGroup, timestamp: float
    ) -> ARPFinding | None:
        """
        Gets a group we already have ready for one more request: decides
        on its last burst if that burst is over, and removes the targets
        that got too old.

        Parameters:
            key: the key of the group in self.groups.
            group: the group the request belongs to.
            timestamp: the time of the new request.

        Returns:
            a finding if the burst that just ended is worth reporting.
        """
        finding = None
        if (
            timestamp - group.last_seen
            > self.settings.scan_context_wait_seconds
        ):
            finding = self._evaluate(key, group, timestamp)
        self._expire_old_targets(group, timestamp)
        if not group.targets:
            # nothing recent is left, so a new burst starts here
            group.started_at = timestamp
            group.enough_targets_at = None
            group.truncated = False
        return finding

    def process_request(
        self,
        flow: Any,
        network_id: str,
        profileid: str,
        twid: str,
        network: str = "",
    ) -> list[ARPFinding]:
        """
        Adds one ARP request to the requests of its sender, and checks
        whether the sender now looks like it's scanning.

        Parameters:
            flow: the ARP flow.
            network_id: the network the request was seen on.
            profileid: the profile of the sender, the evidence goes to it.
            twid: the timewindow of the request, the evidence goes to it.
            network: the local subnet, used to skip its broadcast address.

        Returns:
            the findings to set evidence for. most requests give none.
        """
        request = self._read_request(
            flow, network_id, profileid, twid, network
        )
        if request is None:
            return []
        timestamp = request.timestamp
        sender = request.src_mac or f"ip:{request.src_ip}"
        key = (network_id, sender, request.src_ip)
        group = self.groups.get(key)
        if group is not None and group.progress:
            if timestamp < group.progress.started:
                return []
            cooldown = self.settings.scan_alert_cooldown_seconds
            if timestamp - group.progress.last < cooldown:
                return self._continue_confirmed_scan(key, group, request)
            self._stop_tracking_confirmed_scan(group)

        findings = []
        if group is None:
            group = self._create_group(key, request)
        else:
            if timestamp < group.last_seen - self.settings.scan_window_seconds:
                # too late to belong to the current burst
                return []
            findings.append(
                self._prepare_group_for_new_request(key, group, timestamp)
            )
        self._mark_group_as_used(key, group, request)
        self._remember_node(
            network_id, request.src_ip, request.src_mac, timestamp
        )
        self._add_target(group, request)
        self._drop_oldest_groups()
        findings.append(self._evaluate_if_enough_targets(key, group))
        return [finding for finding in findings if finding]

    def _mark_target_as_replied(
        self,
        network_id: str,
        requester_ip: str,
        requester_mac: str,
        target_ip: str,
        target_mac: str,
        timestamp: float,
    ) -> None:
        """
        Finds the request this reply answers and notes when the answer
        came.

        Parameters:
            network_id: the network the reply was seen on.
            requester_ip: the IP of the device that sent the request.
            requester_mac: the MAC of that device.
            target_ip: the IP that answered.
            target_mac: the MAC that answered.
            timestamp: when the reply was seen.
        """
        group = self.groups.get((network_id, requester_mac, requester_ip))
        if group is None:
            return
        target = group.targets.get(target_ip)
        if target is None:
            return
        latest_allowed = target.last_seen + self.settings.scan_window_seconds
        if not target.first_seen <= timestamp <= latest_allowed:
            return
        target.replied_at = max(target.replied_at, timestamp)
        previous = self.contacts.get(
            get_contact_key(network_id, group.source_mac, target_ip)
        )
        if previous and target_mac and previous.neighbor_mac != target_mac:
            # the IP moved to another MAC, so it's a new neighbour
            target.familiar = False

    def process_reply(self, flow: Any, network_id: str) -> None:
        """
        Notes that a requested IP answered. A missing reply is never held
        against the sender, slips may simply not have seen it.

        Parameters:
            flow: the ARP reply flow.
            network_id: the network the reply was seen on.
        """
        try:
            timestamp = float(flow.starttime)
            src = get_unicast_ip(flow.saddr)
            dst = get_unicast_ip(flow.daddr)
            smac = get_unicast_mac(flow.src_hw) or get_unicast_mac(flow.smac)
            dmac = get_unicast_mac(flow.dst_hw) or get_unicast_mac(flow.dmac)
            if not src or not is_valid_time(timestamp):
                return
            self.clock = max(self.clock, timestamp)
            self._remember_node(network_id, src, smac, timestamp)
            self._mark_target_as_replied(
                network_id, dst, dmac, src, smac, timestamp
            )
        except (ValueError, TypeError, AttributeError):
            return

    def _recheck_carried_over_targets(
        self, group: RequestGroup, burst_start: float
    ) -> None:
        """
        Targets first requested before this burst were judged against an
        older burst, so judge them again against this one.
        """
        for ip, target in group.targets.items():
            if target.first_seen >= burst_start:
                continue
            target.first_seen = target.last_seen
            target.familiar = self._is_familiar(
                group.network_id, group.source_mac, ip, burst_start
            )
            target.known_on_network = self._is_known_on_network(
                group.network_id, ip, burst_start
            )

    def _has_source_history(
        self, group: RequestGroup, burst_start: float
    ) -> bool:
        """
        Checks if the device already had familiar neighbours before the
        burst. If it had none, "unfamiliar" means little for it.
        """
        history = self.source_history.get((group.network_id, group.source_mac))
        if history is None:
            return False
        return (
            history.first_confirmed < burst_start
            and history.last_seen >= self._get_oldest_useful_time(burst_start)
        )

    def _count_burst(
        self, group: RequestGroup, burst_start: float
    ) -> BurstStats:
        """Counts what is needed to decide if the burst is a scan."""
        targets = list(group.targets.values())
        unfamiliar = sum(not target.familiar for target in targets)
        return BurstStats(
            targets=len(targets),
            familiar=len(targets) - unfamiliar,
            unfamiliar=unfamiliar,
            known_on_network=sum(
                target.known_on_network for target in targets
            ),
            replied=sum(
                target.replied_at >= burst_start for target in targets
            ),
            used=sum(target.used_at >= burst_start for target in targets),
            adjacent_step_ratio=get_adjacent_step_ratio(group.targets),
            source_has_history=self._has_source_history(group, burst_start),
        )

    def _is_scan(self, stats: BurstStats) -> bool:
        """
        Decides if the burst is a scan: most targets are IPs the device
        never talked to, and it either walks the address range in order
        or asks for a lot of them.
        """
        settings = self.settings
        minimum = settings.scan_min_unfamiliar_targets
        # a device with no history at all only counts when its targets
        # were also never seen on the network
        never_seen = stats.targets - stats.known_on_network
        if not stats.source_has_history and never_seen < minimum:
            return False
        if stats.unfamiliar < minimum:
            return False
        unfamiliar_ratio = stats.unfamiliar / max(1, stats.targets)
        if unfamiliar_ratio < settings.scan_min_unfamiliar_ratio:
            return False
        return (
            stats.adjacent_step_ratio >= settings.scan_ordered_ratio
            or stats.unfamiliar >= settings.scan_broad_targets
        )

    def _get_confidence(
        self, group: RequestGroup, stats: BurstStats, is_scan: bool
    ) -> float:
        """
        Returns how sure we are about the finding. A larger or more
        ordered scan gets more, and a "scan" where the device went on to
        use most of the targets gets less.
        """
        if not is_scan:
            return 0.3
        settings = self.settings
        is_broad = stats.unfamiliar >= settings.scan_broad_targets
        is_ordered = stats.adjacent_step_ratio >= settings.scan_ordered_ratio
        confidence = min(0.95, 0.7 + 0.1 * is_broad + 0.1 * is_ordered)
        used_most_targets = stats.used / stats.targets >= MOSTLY_USED_RATIO
        if used_most_targets:
            confidence -= 0.1
        return get_scan_confidence(
            confidence,
            stats.unfamiliar,
            settings.scan_min_unfamiliar_targets,
            stats.unfamiliar / max(1, stats.targets),
            strong=bool(group.source_mac)
            and not group.truncated
            and not used_most_targets,
        )

    def _was_already_reported(
        self, group: RequestGroup, level: int, confidence: float
    ) -> bool:
        """
        Checks if an evidence at least this strong was set for the group
        recently, so the same burst isn't reported again and again.

        Parameters:
            group: the group being checked.
            level: 1 for a scan, 0 for an info-only discovery.
            confidence: the confidence of the new finding.
        """
        return (
            group.last_seen
            < group.reported_at + self.settings.scan_alert_cooldown_seconds
            and level <= group.reported_level
            and confidence <= group.reported_confidence
        )

    def _build_facts(
        self, group: RequestGroup, stats: BurstStats
    ) -> dict[str, Any]:
        """Returns the numbers behind the decision, stored with the evidence."""
        settings = self.settings
        return {
            "version": 1,
            "window_seconds": settings.scan_window_seconds,
            "targets": stats.targets,
            "sampled_flows": stats.targets > MAX_UIDS_PER_EVIDENCE,
            "familiar_targets": stats.familiar,
            "unfamiliar_targets": stats.unfamiliar,
            "known_on_network": stats.known_on_network,
            "source_has_prior_contacts": stats.source_has_history,
            "replied_targets": stats.replied,
            "used_targets": stats.used,
            "ordered_ratio": round(stats.adjacent_step_ratio, 3),
            "source_mac": group.source_mac,
            "network_id": group.network_id,
            "truncated": group.truncated,
            "min_unfamiliar_targets": settings.scan_min_unfamiliar_targets,
            "min_unfamiliar_ratio": settings.scan_min_unfamiliar_ratio,
            "broad_targets": settings.scan_broad_targets,
            "ordered_min_ratio": settings.scan_ordered_ratio,
        }

    def _describe_burst(
        self, stats: BurstStats, is_scan: bool, confidence: float
    ) -> str:
        """Writes the evidence description: what was seen and why it counts."""
        if not is_scan:
            title = "Broad ARP neighbour discovery (informational)"
            reason = "the count is large, but there is insufficient evidence of scanning"
        else:
            if confidence == 1.0:
                title = "ARP scan pattern confirmed"
            else:
                title = "Possible ARP scan"
            if stats.adjacent_step_ratio >= self.settings.scan_ordered_ratio:
                reason = "unfamiliar targets and an ordered address sweep"
            else:
                reason = "unfamiliar targets and a large search"
        if stats.source_has_history:
            history = "available"
        else:
            history = "unavailable"
        return (
            f"{title}: {stats.targets} distinct target IPs within {self.settings.scan_window_seconds:g} seconds. "
            f"{stats.familiar} familiar and {stats.unfamiliar} unfamiliar to this source before the burst; "
            f"{stats.known_on_network} previously observed on this network; prior source communication history {history}; "
            f"{stats.replied} observed replying, {stats.used} with observed two-way application traffic; "
            f"{stats.adjacent_step_ratio:.0%} adjacent address steps. Reason: {reason}."
        )

    @staticmethod
    def _start_tracking_confirmed_scan(
        group: RequestGroup, burst_start: float
    ) -> None:
        """
        Once a scan is certain, replaces the list of targets with a small
        running count, so a long scan can't fill the memory.
        """
        unfamiliar_targets = (
            (ip, target.uid)
            for ip, target in group.targets.items()
            if not target.familiar
        )
        group.progress = ConfirmedScan.seed(
            unfamiliar_targets,
            burst_start,
            group.last_seen,
            "unfamiliar ARP targets",
        )
        group.targets.clear()
        group.enough_targets_at = None

    def _build_finding(
        self,
        group: RequestGroup,
        stats: BurstStats,
        is_scan: bool,
        confidence: float,
    ) -> ARPFinding:
        """
        Builds the finding of a burst, with the uids of its latest requests
        so the evidence can be traced back to them.
        """
        latest_targets = list(group.targets.values())[-MAX_UIDS_PER_EVIDENCE:]
        return ARPFinding(
            group.profileid,
            group.twid,
            group.interface,
            group.last_seen,
            tuple(target.uid for target in latest_targets),
            is_scan,
            round(confidence, 2),
            self._describe_burst(stats, is_scan, confidence),
            self._build_facts(group, stats),
        )

    def _evaluate(
        self, key: GroupKey, group: RequestGroup, timestamp: float
    ) -> ARPFinding | None:
        """
        Decides what the current burst of a group is: an ARP scan, a large
        but harmless looking discovery, or nothing worth reporting.

        Parameters:
            key: the key of the group in self.groups.
            group: the group to decide on.
            timestamp: the current packet time. the decision waits a few
                seconds after the group got enough targets, to give
                replies and connections time to show up.

        Returns:
            a finding, or None if there is nothing (new) to report.
        """
        if (
            group.enough_targets_at is None
            or timestamp
            < group.enough_targets_at + self.settings.scan_context_wait_seconds
        ):
            return None
        group.evaluated_at = group.last_seen
        burst_start = self._get_burst_start(group)
        self._recheck_carried_over_targets(group, burst_start)
        stats = self._count_burst(group, burst_start)
        is_scan = self._is_scan(stats)
        is_broad = stats.targets >= self.settings.scan_broad_targets
        self.pending.discard(key)
        if not is_scan and not is_broad:
            return None
        level = 1 if is_scan else 0
        confidence = self._get_confidence(group, stats, is_scan)
        if self._was_already_reported(group, level, confidence):
            return None
        finding = self._build_finding(group, stats, is_scan, confidence)
        group.reported_at = group.last_seen
        group.reported_level = level
        group.reported_confidence = confidence
        if is_scan and confidence == 1.0:
            self._start_tracking_confirmed_scan(group, burst_start)
        return finding

    def flush(self, timestamp: float) -> list[ARPFinding]:
        """
        Decides on the groups that are waiting, without needing another
        ARP packet to arrive, and forgets the devices that went quiet.

        Parameters:
            timestamp: the time of the latest packet plus how long the
                network has been quiet since.

        Returns:
            the findings to set evidence for.
        """
        findings = []
        for key in tuple(self.pending):
            group = self.groups.get(key)
            if group:
                finding = self._evaluate(key, group, timestamp)
                if finding:
                    findings.append(finding)
        max_quiet_time = max(
            self.settings.scan_window_seconds,
            self.settings.scan_alert_cooldown_seconds,
        )
        for key, group in list(self.groups.items()):
            if timestamp - group.last_seen > max_quiet_time:
                del self.groups[key]
                self.pending.discard(key)
        return findings

    def export_contacts(self, timestamp: float) -> list[dict[str, Any]]:
        """
        Returns the contacts to save to disk, after removing the ones that
        weren't used for too long. Requests are never saved.

        Parameters:
            timestamp: the current time, used to tell which contacts
                are too old.

        Returns:
            one dict per contact, oldest first.
        """
        oldest_allowed = self._get_oldest_useful_time(timestamp)
        for key in list(self.contacts):
            if self.contacts[key].seen < oldest_allowed:
                del self.contacts[key]
                self.dirty = True
        return [asdict(contact) for contact in self.contacts.values()]

    @staticmethod
    def _has_valid_addresses(contact: Contact) -> bool:
        """Checks the network_id, MACs and IPs of a contact read from disk."""
        if not isinstance(contact.network_id, str):
            return False
        if not 0 < len(contact.network_id) <= 512:
            return False
        return bool(
            get_unicast_mac(contact.source_mac)
            and get_unicast_mac(contact.neighbor_mac)
            and get_unicast_ip(contact.neighbor_ip)
            and get_unicast_ip(contact.source_ip)
        )

    def _has_valid_times(self, contact: Contact, timestamp: float) -> bool:
        """
        Checks that the times of a contact read from disk make sense, and
        that the contact is neither from the future nor too old.

        Parameters:
            contact: the contact read from disk.
            timestamp: the current time.
        """
        times = (contact.first, contact.seen, contact.confirmed)
        if not all(
            isinstance(value, (int, float)) and is_valid_time(value)
            for value in times
        ):
            return False
        if contact.first > contact.seen or contact.confirmed > contact.seen:
            return False
        if contact.seen > timestamp:
            return False
        return contact.seen >= self._get_oldest_useful_time(timestamp)

    def _restore_contact(
        self, record: dict[str, Any], timestamp: float
    ) -> None:
        """
        Loads one saved contact back into memory if it is valid.

        Parameters:
            record: the contact as it was saved by export_contacts().
            timestamp: the current time.
        """
        contact = Contact(**record)
        if not self._has_valid_addresses(contact):
            return
        if not self._has_valid_times(contact, timestamp):
            return
        if (
            contact.confirmed
            and contact.confirmed - contact.first
            < self.settings.scan_familiar_min_interval_seconds
        ):
            # the minimum interval was raised since this contact was saved
            contact.confirmed = 0
        key = get_contact_key(
            contact.network_id, contact.source_mac, contact.neighbor_ip
        )
        self.contacts[key] = contact
        if contact.confirmed:
            self._merge_into_source_history(contact)
        self._remember_node(
            contact.network_id,
            contact.source_ip,
            contact.source_mac,
            contact.seen,
        )
        self._remember_node(
            contact.network_id,
            contact.neighbor_ip,
            contact.neighbor_mac,
            contact.seen,
        )

    def restore_contacts(
        self, records: list[dict[str, Any]], timestamp: float
    ) -> None:
        """
        Loads the contacts saved by a previous run. Broken or too old
        records are skipped, and requests are never restored.

        Parameters:
            records: the saved contacts, oldest first.
            timestamp: the current time, used to skip old contacts.
        """
        for record in records[-self.settings.scan_max_relationships :]:
            try:
                self._restore_contact(record, timestamp)
            except (TypeError, ValueError, KeyError):
                continue
        self.dirty = False
