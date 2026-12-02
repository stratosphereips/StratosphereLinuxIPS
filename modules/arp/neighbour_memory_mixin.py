"""
What the ARP scan detector knows about the network: which MAC uses each IP,
and which neighbours each device really talks to.
"""

from collections import OrderedDict

from .scan_helpers import SECONDS_PER_DAY, drop_oldest_entries
from .scan_records import Neighbour, Node, SourceHistory


class NeighbourMemoryMixin:
    """
    Remembers devices and their neighbours, within fixed memory limits.
    Needs self.settings and self.evictions.
    """

    def _init_neighbour_memory(self) -> None:
        """Starts without knowing any device or neighbour."""
        # who each device really talked to. this is what gets saved to disk
        self.contacts: OrderedDict[tuple[str, str, str], Neighbour] = (
            OrderedDict()
        )
        # which MAC was last seen using each (network_id, ip)
        self.nodes: OrderedDict[tuple[str, str], Node] = OrderedDict()
        # (network_id, mac) of the devices that have familiar neighbours
        self.source_history: OrderedDict[tuple[str, str], SourceHistory] = (
            OrderedDict()
        )
        # True when contacts changed since they were last saved
        self.dirty = False

    def _get_oldest_useful_time(self, burst_start: float) -> float:
        """
        Tells how far back a contact or device still counts for a burst.

        Parameters:
            burst_start: when the burst started.

        Returns:
            the time before which records are too old.
        """
        retention_days = self.settings.scan_familiar_retention_days
        return burst_start - retention_days * SECONDS_PER_DAY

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
        Remembers which MAC uses an IP. Only call it for devices that sent
        something, never for a requested IP, which may not exist.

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
        Checks if the IP was seen alive before the burst, and recently.

        Parameters:
            network_id: the network the IP is on.
            ip: the requested IP.
            burst_start: when the burst started.

        Returns:
            True if it was.
        """
        node = self.nodes.get((network_id, ip))
        if node is None:
            return False
        return (
            node.last_seen >= self._get_oldest_useful_time(burst_start)
            and node.first_seen < burst_start
        )

    def _is_familiar(
        self, network_id: str, source_mac: str, neighbor_ip: str, before: float
    ) -> bool:
        """
        Checks if the device really talked to this IP: confirmed before the
        burst, used recently, and the IP still has the same MAC.

        Parameters:
            network_id: the network the device is on.
            source_mac: the MAC of the device sending the requests.
            neighbor_ip: the requested IP.
            before: when the burst started.

        Returns:
            True if the neighbour is familiar.
        """
        saved = self.contacts.get((network_id, source_mac, neighbor_ip))
        if saved is None or not saved.confirmed or saved.confirmed >= before:
            return False
        if saved.seen < self._get_oldest_useful_time(before):
            return False
        known_mac = self._get_known_mac(network_id, neighbor_ip)
        return not known_mac or known_mac == saved.neighbor_mac

    def _has_moved_to_another_mac(
        self, key: tuple[str, str, str], mac: str
    ) -> bool:
        """
        Checks if a contact's IP now answers from another MAC.

        Parameters:
            key: (network id, source MAC, neighbour IP) of the contact.
            mac: the MAC the neighbour uses now, may be empty.

        Returns:
            True if it's a different device than the saved one.
        """
        saved = self.contacts.get(key)
        return bool(saved and mac and saved.neighbor_mac != mac)

    def _update_contact(
        self, contact: Neighbour, source_ip: str, timestamp: float
    ) -> None:
        """
        Adds a connection to a known contact, and confirms it once its first
        and last connections are far enough apart.

        Parameters:
            contact: the contact to update.
            source_ip: the IP the device is using now.
            timestamp: when the connection ended.
        """
        contact.source_ip = source_ip
        contact.first = min(contact.first, timestamp)
        contact.seen = max(contact.seen, timestamp)
        min_interval = self.settings.scan_familiar_min_interval_seconds
        if not contact.confirmed and (
            contact.seen - contact.first >= min_interval
        ):
            contact.confirmed = contact.seen

    def _merge_into_source_history(self, contact: Neighbour) -> None:
        """
        Notes that this device has familiar neighbours. A device without
        any gets judged more carefully.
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

    def _remember_contact_with_neighbor(self, latest: Neighbour) -> None:
        """
        Remembers that a device exchanged data with a neighbour. If the
        neighbour's IP now belongs to another MAC, the contact starts over.

        Parameters:
            latest: a record describing only the connection just seen.
        """
        key = latest.key
        contact = self.contacts.get(key)
        if contact is None or contact.neighbor_mac != latest.neighbor_mac:
            if contact is not None and latest.seen < contact.seen:
                # a late flow must not replace the newer MAC of this IP
                return
            contact = self.contacts[key] = latest
        else:
            self._update_contact(contact, latest.source_ip, latest.seen)
        self.contacts.move_to_end(key)

        limit = self.settings.scan_max_relationships
        if contact.confirmed:
            self._merge_into_source_history(contact)
            self.source_history.move_to_end(
                (contact.network_id, contact.source_mac)
            )
            drop_oldest_entries(self.source_history, limit)
        self.evictions += len(drop_oldest_entries(self.contacts, limit))
        self.dirty = True

    def _has_source_history(
        self, network_id: str, source_mac: str, burst_start: float
    ) -> bool:
        """
        Checks if the device had familiar neighbours before the burst. If it
        had none, "unfamiliar" means little for it.

        Parameters:
            network_id: the network the device is on.
            source_mac: the MAC of the device.
            burst_start: when the burst started.

        Returns:
            True if it did.
        """
        history = self.source_history.get((network_id, source_mac))
        if history is None:
            return False
        return (
            history.first_confirmed < burst_start
            and history.last_seen >= self._get_oldest_useful_time(burst_start)
        )
