"""Turns the learned contacts into records to save, and loads them back."""

from dataclasses import asdict
from typing import Any

from .scan_helpers import get_unicast_ip, get_unicast_mac, is_valid_time
from .scan_records import Neighbour


class SavedContactsMixin:
    """Exports and restores contacts. Needs NeighbourMemoryMixin."""

    def export_contacts(self, timestamp: float) -> list[dict[str, Any]]:
        """
        Forgets the contacts unused for too long, and returns the rest.

        Parameters:
            timestamp: the current time.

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
    def _has_valid_addresses(contact: Neighbour) -> bool:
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

    def _has_valid_times(self, contact: Neighbour, timestamp: float) -> bool:
        """
        Checks that the times of a saved contact make sense, and that it's
        neither from the future nor too old.

        Parameters:
            contact: the contact read from disk.
            timestamp: the current time.

        Returns:
            True if the times are usable.
        """
        times = (contact.first, contact.seen, contact.confirmed)
        if not all(
            isinstance(value, (int, float)) and is_valid_time(value)
            for value in times
        ):
            return False
        if contact.first > contact.seen or contact.confirmed > contact.seen:
            return False
        oldest_allowed = self._get_oldest_useful_time(timestamp)
        return oldest_allowed <= contact.seen <= timestamp

    def _restore_contact(
        self, record: dict[str, Any], timestamp: float
    ) -> None:
        """
        Loads one saved contact back into memory if it is valid.

        Parameters:
            record: the contact as saved by export_contacts().
            timestamp: the current time.
        """
        contact = Neighbour(**record)
        if not self._has_valid_addresses(contact):
            return
        if not self._has_valid_times(contact, timestamp):
            return
        min_interval = self.settings.scan_familiar_min_interval_seconds
        if contact.confirmed - contact.first < min_interval:
            # the minimum interval was raised since this contact was saved
            contact.confirmed = 0
        self.contacts[contact.key] = contact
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
        Loads the contacts of a previous run, skipping broken or old ones.

        Parameters:
            records: the saved contacts, oldest first.
            timestamp: the current time.
        """
        for record in records[-self.settings.scan_max_relationships :]:
            try:
                self._restore_contact(record, timestamp)
            except (TypeError, ValueError, KeyError):
                continue
        self.dirty = False
