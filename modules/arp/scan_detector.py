"""
Decides whether a burst of ARP requests is an ARP scan.

A device that asks for many IPs it never talked to before is probably
scanning. A device that asks for the neighbours it uses every day is not.
So the detector remembers who each device really talked to, and only
keeps a limited number of devices, targets and contacts in memory.
"""

from .burst_verdict_mixin import BurstVerdictMixin
from .connection_learning_mixin import ConnectionLearningMixin
from .neighbour_memory_mixin import NeighbourMemoryMixin
from .request_tracking_mixin import RequestTrackingMixin
from .saved_contacts_mixin import SavedContactsMixin
from .scan_records import ARPFinding
from .scan_settings import ARPScanSettings
from .target_activity_mixin import TargetActivityMixin


class ARPScanDetector(
    RequestTrackingMixin,
    TargetActivityMixin,
    BurstVerdictMixin,
    ConnectionLearningMixin,
    NeighbourMemoryMixin,
    SavedContactsMixin,
):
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
        self.settings = settings
        # timestamp of the latest packet seen
        self.clock = 0.0
        # how many senders and contacts were dropped for lack of room
        self.evictions = 0
        self._init_neighbour_memory()
        self._init_connection_learning()
        self._init_request_tracking()

    def flush(self, timestamp: float) -> list[ARPFinding]:
        """
        Decides on the waiting senders without needing another ARP packet,
        and forgets the ones that went quiet.

        Parameters:
            timestamp: the time of the latest packet plus how long the
                network has been quiet since.

        Returns:
            the findings to set evidence for.
        """
        findings = []
        for key in tuple(self.pending):
            recent_requests = self.recent_requests_by_sender.get(key)
            if recent_requests:
                finding = self._evaluate(key, recent_requests, timestamp)
                if finding:
                    findings.append(finding)
        self._forget_quiet_recent_requests(timestamp)
        return findings
