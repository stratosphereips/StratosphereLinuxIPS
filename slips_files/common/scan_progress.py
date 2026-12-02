"""Helpers shared by the scan detectors to report a scan that keeps going."""

import hashlib
import math
from collections import OrderedDict
from dataclasses import dataclass, field
from collections.abc import Iterable


class DistinctTargets:
    """
    Counts how many different values it was given (IPs, ports, ...)
    without storing them.

    A long scan can reach thousands of targets, and keeping all of them
    in memory is expensive. This uses HyperLogLog instead: it always
    takes 1 KB of memory, and its count is usually off by around 3%.
    """

    def __init__(self) -> None:
        """Starts an empty counter."""
        # 1024 slots. each one keeps the highest rank it was given
        self.highest_rank_per_slot = bytearray(1024)
        # sum of 2^-rank of all slots. updated on every add() so that
        # estimate() doesn't have to go through all the slots
        self.sum_of_inverse_powers = 1024.0
        self.empty_slot_count = 1024

    def add(self, target: str) -> None:
        """
        Counts a value. Adding the same value again doesn't change the
        count.

        Parameters:
            target: the IP, port or share name to count, as a string.
        """
        target_hash = int.from_bytes(
            hashlib.blake2b(target.encode(), digest_size=8).digest(), "big"
        )
        slot = target_hash & 1023
        rank = 55 - (target_hash >> 10).bit_length()
        previous_rank = self.highest_rank_per_slot[slot]
        if rank > previous_rank:
            self.sum_of_inverse_powers += math.ldexp(1.0, -rank) - math.ldexp(
                1.0, -previous_rank
            )
            self.highest_rank_per_slot[slot] = rank
            if previous_rank == 0:
                self.empty_slot_count -= 1

    def estimate(self) -> int:
        """Returns roughly how many different values were added so far."""
        estimated_count = (
            (0.7213 / (1 + 1.079 / 1024))
            * 1024**2
            / self.sum_of_inverse_powers
        )
        if estimated_count <= 2560 and self.empty_slot_count:
            # the formula above overcounts when few values were added,
            # counting the empty slots is more accurate then
            estimated_count = 1024 * math.log(1024 / self.empty_slot_count)
        return round(estimated_count)


def get_scan_confidence(
    base_confidence: float,
    target_count: int,
    min_targets: int,
    scan_like_ratio: float = 1.0,
    can_be_confirmed: bool = True,
) -> float:
    """
    Raises the confidence of a scan as more different targets are seen.
    Retries to the same target should not be counted by the caller.

    Parameters:
        base_confidence: the confidence the detector starts with when its
            own checks pass.
        target_count: how many different targets (IPs, ports, ...) were
            seen.
        min_targets: how many different targets the detector needs before
            it reports a scan.
        scan_like_ratio: the share of targets that look like scanning,
            from 0 to 1. e.g. the share of targets that didn't answer.
        can_be_confirmed: False when the detector isn't sure this is a
            scan, e.g. when packets are missing. The confidence is then
            left as is.

    Returns:
        - 1.0 when target_count is at least 10 times min_targets (and at
          least 100) and scan_like_ratio is 0.95 or more.
        - the highest of base_confidence and 0.95 when target_count is at
          least twice min_targets (and at least 20) and scan_like_ratio is
          0.9 or more.
        - base_confidence otherwise.
    """
    if not can_be_confirmed:
        return base_confidence
    if target_count >= max(100, 10 * min_targets) and scan_like_ratio >= 0.95:
        return 1.0
    if target_count >= max(20, 2 * min_targets) and scan_like_ratio >= 0.9:
        return max(base_confidence, 0.95)
    return base_confidence


@dataclass(slots=True)
class ConfirmedScan:
    """
    Follows a scan that Slips is already sure about and is still going.

    Once a scan is confirmed, the detector drops its full list of targets
    and keeps this instead: a rough count of the targets and the uids of
    the last 20. An evidence is set each time the count grows 10 times
    (1000, 10000, ...) instead of once per flow.
    """

    first_flow_time: float
    last_flow_time: float
    # what is being counted, used in the evidence description
    counted_item_name: str = "targets"
    distinct_targets: DistinctTargets = field(default_factory=DistinctTargets)
    # {target: flow uid} of the last 20 targets
    uid_per_recent_target: OrderedDict[str, str] = field(
        default_factory=OrderedDict
    )
    # the count at which the next evidence is set
    next_milestone: int = 1000

    @classmethod
    def start_from_targets(
        cls,
        target_uid_pairs: Iterable[tuple[str, str]],
        first_flow_time: float,
        confirmed_at: float,
        counted_item_name: str = "targets",
    ) -> "ConfirmedScan":
        """
        Starts following a scan, given the targets that confirmed it.

        Parameters:
            target_uid_pairs: (target, flow uid) pairs seen so far.
            first_flow_time: timestamp of the first flow of the scan.
            confirmed_at: when the scan was confirmed.
            counted_item_name: what is being counted, e.g. "targets" or
                "ports".

        Returns:
            a ConfirmedScan that already counted the given targets.
        """
        confirmed_scan = cls(first_flow_time, confirmed_at, counted_item_name)
        for target, uid in target_uid_pairs:
            confirmed_scan.add_target(target, uid, confirmed_at)
        confirmed_scan.raise_next_milestone()
        return confirmed_scan

    def add_target(self, target: str, uid: str, flow_time: float) -> None:
        """
        Counts one more target of the scan and remembers its flow uid.

        Parameters:
            target: the target, e.g. an IP, a port or a share name.
            uid: uid of the flow that reached this target.
            flow_time: timestamp of that flow.
        """
        self.distinct_targets.add(target)
        self.last_flow_time = max(self.last_flow_time, flow_time)
        self.uid_per_recent_target[target] = uid
        self.uid_per_recent_target.move_to_end(target)
        if len(self.uid_per_recent_target) > 20:
            self.uid_per_recent_target.popitem(last=False)

    def has_reached_next_milestone(self) -> bool:
        """Returns True when the scan grew enough to set a new evidence."""
        return self.distinct_targets.estimate() >= self.next_milestone

    def raise_next_milestone(self) -> None:
        """
        Moves the next milestone above the current count.
        Call it after the evidence is set, so that no milestone is passed
        without an evidence.
        """
        while self.next_milestone <= self.distinct_targets.estimate():
            self.next_milestone *= 10
