"""
Counts the different IPs each DHCP client asks for, and sets an evidence
for the clients that ask for too many.
"""

import math
import ipaddress
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any

from slips_files.common.scan_progress import ConfirmedScan, get_scan_confidence
from slips_files.core.structures.evidence import (
    Evidence,
    ProfileID,
    TimeWindow,
    Attacker,
    ThreatLevel,
    EvidenceType,
    IoCType,
    Direction,
)

from .scan_settings import ScanSettings

# an evidence lists at most this many flow uids
MAX_EVIDENCE_UIDS = 20


@dataclass(slots=True)
class AddressRequests:
    """
    The IPs one DHCP client asked for. They are kept one by one in
    "addresses" until the scan is confirmed, after that only a small
    counter (progress) is kept.
    """

    started: float
    last_seen: float
    # requested IP -> uid of the flow that asked for it
    addresses: OrderedDict[str, str] = field(default_factory=OrderedDict)
    # the confidence of the last evidence of this client
    confidence: float = 0
    progress: ConfirmedScan | None = None


class DHCPScan:
    """
    Gives each DHCP request to the counter of its client, and sets a
    DHCP_SCAN evidence when a client asks for many different IPs in the
    same timewindow.
    """

    def __init__(self, db: Any, settings: ScanSettings | None = None) -> None:
        """
        Parameters:
            db: the slips database manager.
            settings: the network_discovery settings. the defaults are
                used if not given.
        """
        self.db = db
        self.settings = settings or ScanSettings()
        self.settings.validate()
        # when a client is seen requesting this minimum addresses in 1 tw,
        # slips sets dhcp scan evidence
        self.minimum_requested_addrs = self.settings.dhcp_min_addresses
        # (interface, profileid, client MAC, twid) -> the requested IPs
        self.requests_of_clients: OrderedDict[tuple, AddressRequests] = (
            OrderedDict()
        )

    def check(self, profileid: str, twid: str, flow: object) -> None:
        """
        Detects DHCP scans: a client asking for many different IPs in the
        same timewindow. Asking for the same IP again doesn't count.

        Parameters:
            profileid: the profile of the client.
            twid: the timewindow of the DHCP request.
            flow: the DHCP flow.
        """
        request = self._read_dhcp_request(flow)
        if request is None:
            return
        address, ts, uid = request
        client_requests = self._get_requests_of_client(
            profileid, twid, flow, ts
        )
        if client_requests is None:
            return
        if client_requests.progress:
            self._count_address_of_confirmed_scan(
                client_requests, profileid, twid, flow, request
            )
            return
        client_requests.addresses[address] = uid
        count = len(client_requests.addresses)
        if count < self.minimum_requested_addrs:
            return
        confidence = get_scan_confidence(
            0.8, count, self.minimum_requested_addrs
        )
        if confidence <= client_requests.confidence:
            return
        client_requests.confidence = confidence
        self.set_evidence_dhcp_scan(
            profileid,
            twid,
            flow,
            count,
            confidence,
            False,
            list(client_requests.addresses.values())[-MAX_EVIDENCE_UIDS:],
        )
        if confidence == 1.0:
            # the scan is confirmed, from now on only count its addresses
            client_requests.progress = ConfirmedScan.seed(
                client_requests.addresses.items(),
                client_requests.started,
                ts,
                "requested addresses",
            )
            client_requests.addresses.clear()

    @staticmethod
    def _read_dhcp_request(flow: object) -> tuple[str, float, str] | None:
        """
        Reads what the DHCP scan check needs from a DHCP flow.

        Returns:
            the requested IP, the time of the request and the uid of the
            flow. None if the flow isn't a valid request for a usable IP.
        """
        try:
            address = ipaddress.ip_address(flow.requested_addr)
            ts = float(flow.starttime)
            uid = str(flow.uids[0])
            if (
                not math.isfinite(ts)
                or ts < 0
                or address.is_multicast
                or address.is_unspecified
                or str(address) == "255.255.255.255"
            ):
                return None
        except (ValueError, TypeError, IndexError):
            return None
        return str(address), ts, uid

    def _get_requests_of_client(
        self, profileid: str, twid: str, flow: object, ts: float
    ) -> AddressRequests | None:
        """
        Returns the IPs requested so far by the client of a DHCP flow in
        this timewindow. A client that was quiet for
        other_scan_quiet_seconds starts from zero.

        Parameters:
            profileid: the profile of the client.
            twid: the timewindow of the DHCP request.
            flow: the DHCP flow.
            ts: the time of the request.

        Returns:
            the requests of the client, or None if this request is older
            than the ones being counted.
        """
        client = (
            getattr(flow, "interface", "default"),
            profileid,
            getattr(flow, "smac", ""),
            twid,
        )
        client_requests = self.requests_of_clients.get(client)
        if (
            client_requests is None
            or ts - client_requests.last_seen
            >= self.settings.other_scan_quiet_seconds
        ):
            client_requests = AddressRequests(ts, ts)
            self.requests_of_clients[client] = client_requests
        if ts < client_requests.started:
            return None
        client_requests.last_seen = max(client_requests.last_seen, ts)
        self.requests_of_clients.move_to_end(client)
        while (
            len(self.requests_of_clients) > self.settings.other_scan_max_groups
        ):
            self.requests_of_clients.popitem(last=False)
        return client_requests

    def _count_address_of_confirmed_scan(
        self,
        client_requests: AddressRequests,
        profileid: str,
        twid: str,
        flow: object,
        request: tuple[str, float, str],
    ) -> None:
        """
        Counts a requested IP of a DHCP scan that was already confirmed,
        and sets an evidence when the estimated number of IPs reaches the
        next milestone (1000, 10000, ...).

        Parameters:
            client_requests: the requests of the scanning client.
            profileid: the profile of the client.
            twid: the timewindow of the DHCP request.
            flow: the DHCP flow.
            request: the result of _read_dhcp_request() for this flow.
        """
        address, ts, uid = request
        client_requests.progress.observe(address, uid, ts)
        if client_requests.progress.is_due():
            self.set_evidence_dhcp_scan(
                profileid,
                twid,
                flow,
                client_requests.progress.counter.estimate(),
                1.0,
                True,
                list(client_requests.progress.samples.values()),
            )
            client_requests.progress.mark_reported()

    def forget_closed_timewindow(self, profileid_tw: str) -> None:
        """
        Drops the requests counted in a timewindow that was closed, since
        no more requests are coming for it.

        Parameters:
            profileid_tw: the profile and the closed timewindow, like
                profile_1.2.3.4_timewindow1.
        """
        for client in tuple(self.requests_of_clients):
            if f"{client[1]}_{client[3]}" == profileid_tw:
                del self.requests_of_clients[client]

    def set_evidence_dhcp_scan(
        self,
        profileid: str,
        twid: str,
        flow: object,
        number_of_requested_addrs: int,
        confidence: float = 0.8,
        approximate: bool = False,
        uids: list[str] | None = None,
    ) -> None:
        """
        Sets a DHCP_SCAN evidence.

        Parameters:
            profileid: the profile of the client asking for the IPs.
            twid: the timewindow the evidence is set in.
            flow: the DHCP flow that triggered the evidence.
            number_of_requested_addrs: how many different IPs the client
                asked for.
            confidence: the confidence of the evidence.
            approximate: True when the scan was already confirmed and the
                number of IPs is an estimate.
            uids: the uids to add to the evidence. the uids of the flow
                are used if not given.
        """
        srcip = profileid.split("_")[-1]
        if approximate:
            intro = "Continuing a confirmed DHCP scan: approximately "
        else:
            intro = "Performing a DHCP scan by requesting "
        description = (
            f"{intro}"
            f"{number_of_requested_addrs} different IP addresses. "
            f"Confidence: {confidence}. by Slips"
        )
        twid_number = int(twid.replace("timewindow", ""))
        if uids is None:
            uids = flow.uids
        evidence = Evidence(
            evidence_type=EvidenceType.DHCP_SCAN,
            attacker=Attacker(
                direction=Direction.SRC, ioc_type=IoCType.IP, value=srcip
            ),
            threat_level=ThreatLevel.MEDIUM,
            confidence=confidence,
            description=description,
            profile=ProfileID(ip=srcip),
            timewindow=TimeWindow(number=twid_number),
            uid=uids,
            timestamp=flow.starttime,
        )

        self.db.set_evidence(evidence)
