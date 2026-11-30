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
        self.registers = bytearray(1024)
        # sum of 2^-rank of all slots. updated on every add() so that
        # estimate() doesn't have to go through all the slots
        self.harmonic = 1024.0
        # number of slots that are still empty
        self.zeros = 1024

    def add(self, address: str) -> None:
        """
        Counts a value. Adding the same value again doesn't change the
        count.

        Parameters:
            address: the IP, port or share name to count, as a string.
        """
        value = int.from_bytes(
            hashlib.blake2b(address.encode(), digest_size=8).digest(), "big"
        )
        index = value & 1023
        rank = 55 - (value >> 10).bit_length()
        previous = self.registers[index]
        if rank > previous:
            self.harmonic += math.ldexp(1.0, -rank) - math.ldexp(
                1.0, -previous
            )
            self.registers[index] = rank
            if previous == 0:
                self.zeros -= 1

    def estimate(self) -> int:
        """Returns roughly how many different values were added so far."""
        raw = (0.7213 / (1 + 1.079 / 1024)) * 1024**2 / self.harmonic
        if raw <= 2560 and self.zeros:
            # the formula above overcounts when few values were added,
            # counting the empty slots is more accurate then
            raw = 1024 * math.log(1024 / self.zeros)
        return round(raw)


def get_scan_confidence(
    base: float,
    count: int,
    minimum: int,
    quality: float = 1.0,
    strong: bool = True,
) -> float:
    """
    Raises the confidence of a scan as more different targets are seen.
    Retries to the same target should not be counted by the caller.

    Parameters:
        base: the confidence the detector starts with when its own
            checks pass.
        count: how many different targets (IPs, ports, ...) were seen.
        minimum: how many different targets the detector needs before it
            reports a scan.
        quality: the share of targets that look like scanning, from 0 to
            1. e.g. the share of targets that didn't answer.
        strong: False when the detector isn't sure this is a scan, e.g.
            when packets are missing. The confidence is then left as is.

    Returns:
        - 1.0 when count is at least 10 times the minimum (and at least
          100) and quality is 0.95 or more.
        - the highest of base and 0.95 when count is at least twice the
          minimum (and at least 20) and quality is 0.9 or more.
        - base otherwise.
    """
    if not strong:
        return base
    if count >= max(100, 10 * minimum) and quality >= 0.95:
        return 1.0
    if count >= max(20, 2 * minimum) and quality >= 0.9:
        return max(base, 0.95)
    return base


@dataclass(slots=True)
class ConfirmedScan:
    """
    Follows a scan that Slips is already sure about and is still going.

    Once a scan is confirmed, the detector drops its full list of targets
    and keeps this instead: a rough count of the targets and the uids of
    the last 20. An evidence is set each time the count grows 10 times
    (1000, 10000, ...) instead of once per flow.
    """

    # timestamps of the first and the last flow of the scan
    started: float
    last: float
    # what is being counted, used in the evidence description
    unit: str = "targets"
    counter: DistinctTargets = field(default_factory=DistinctTargets)
    # {target: flow uid} of the last 20 targets
    samples: OrderedDict[str, str] = field(default_factory=OrderedDict)
    # the count at which the next evidence is set
    next_milestone: int = 1000

    @classmethod
    def seed(
        cls,
        observations: Iterable[tuple[str, str]],
        started: float,
        timestamp: float,
        unit: str = "targets",
    ) -> "ConfirmedScan":
        """
        Starts following a scan, given the targets that confirmed it.

        Parameters:
            observations: (target, flow uid) pairs seen so far.
            started: timestamp of the first flow of the scan.
            timestamp: when the scan was confirmed.
            unit: what is being counted, e.g. "targets" or "ports".

        Returns:
            a ConfirmedScan that already counted the given targets.
        """
        result = cls(started, timestamp, unit)
        for identity, uid in observations:
            result.observe(identity, uid, timestamp)
        result.mark_reported()
        return result

    def observe(self, identity: str, uid: str, timestamp: float) -> None:
        """
        Counts one more target of the scan and remembers its flow uid.

        Parameters:
            identity: the target, e.g. an IP, a port or a share name.
            uid: uid of the flow that reached this target.
            timestamp: timestamp of that flow.
        """
        self.counter.add(identity)
        self.last = max(self.last, timestamp)
        self.samples[identity] = uid
        self.samples.move_to_end(identity)
        if len(self.samples) > 20:
            self.samples.popitem(last=False)

    def is_due(self) -> bool:
        """Returns True when the scan grew enough to set a new evidence."""
        return self.counter.estimate() >= self.next_milestone

    def mark_reported(self) -> None:
        """
        Moves the next milestone above the current count.
        Call it after the evidence is set, so that no milestone is passed
        without an evidence.
        """
        while self.next_milestone <= self.counter.estimate():
            self.next_milestone *= 10
