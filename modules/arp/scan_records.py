"""The data that ARP scan detection keeps and returns."""

import math
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any

from slips_files.common.scan_progress import ConfirmedScan

# (network id, sender MAC or IP, sender IP)
GroupKey = tuple[str, str, str]


@dataclass(slots=True)
class Neighbour:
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

    @property
    def key(self) -> tuple[str, str, str]:
        """Returns the key of this record in the detector's contacts."""
        return self.network_id, self.source_mac, self.neighbor_ip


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
    One IP that a device asked for in the current burst.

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
    reported_at, reported_scan, reported_confidence: the last evidence
        set for this group, used to avoid repeating it.
    truncated: some targets were dropped because the group was full.
    next_expiry_at: the earliest time one of the targets gets too old.
    progress: set once a scan is confirmed. From then on only a count of
        the scanned IPs is kept instead of every target.
    """

    network_id: str
    source_mac: str
    profileid: str
    twid: str
    interface: str
    last_seen: float
    started_at: float
    targets: OrderedDict[str, Target] = field(default_factory=OrderedDict)
    enough_targets_at: float | None = None
    reported_at: float = -math.inf
    reported_scan: bool = False
    reported_confidence: float = 0
    evaluated_at: float = -math.inf
    truncated: bool = False
    next_expiry_at: float = math.inf
    progress: ConfirmedScan | None = None

    def get_burst_start(self, window_seconds: float) -> float:
        """
        Tells when the current burst started. Whatever was learned after
        this time can't make a target familiar.

        Parameters:
            window_seconds: how long a burst can be.

        Returns:
            the start time of the burst.
        """
        return max(self.started_at, self.last_seen - window_seconds)


@dataclass(frozen=True, slots=True)
class BurstStats:
    """The numbers used to decide if one burst of requests is a scan."""

    targets: int
    unfamiliar: int
    known_on_network: int
    replied: int
    used: int
    adjacent_step_ratio: float
    source_has_history: bool

    @property
    def familiar(self) -> int:
        """Returns how many targets the device already talked to."""
        return self.targets - self.unfamiliar

    @property
    def unfamiliar_ratio(self) -> float:
        """Returns the share of targets that are new to the device."""
        return self.unfamiliar / max(1, self.targets)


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
