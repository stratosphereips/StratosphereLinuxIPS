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
    counter (confirmed_scan) is kept.
    """

    first_request_time: float
    last_seen: float
    # requested IP -> uid of the flow that asked for it
    addresses: OrderedDict[str, str] = field(default_factory=OrderedDict)
    # the confidence of the last evidence of this client
    last_reported_confidence: float = 0
    confirmed_scan: ConfirmedScan | None = None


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
        dhcp_request = self._read_dhcp_request(flow)
        if dhcp_request is None:
            return
        address, request_time, uid = dhcp_request
        client_requests = self._get_requests_of_client(
            profileid, twid, flow, request_time
        )
        if client_requests is None:
            return
        if client_requests.confirmed_scan:
            self._count_address_of_confirmed_scan(
                client_requests, profileid, twid, flow, dhcp_request
            )
            return
        client_requests.addresses[address] = uid
        requested_address_count = len(client_requests.addresses)
        if requested_address_count < self.minimum_requested_addrs:
            return
        confidence = get_scan_confidence(
            0.8, requested_address_count, self.minimum_requested_addrs
        )
        if confidence <= client_requests.last_reported_confidence:
            return
        client_requests.last_reported_confidence = confidence
        self.set_evidence_dhcp_scan(
            profileid,
            twid,
            flow,
            requested_address_count,
            confidence,
            False,
            list(client_requests.addresses.values())[-MAX_EVIDENCE_UIDS:],
        )
        if confidence == 1.0:
            # the scan is confirmed, from now on only count its addresses
            client_requests.confirmed_scan = ConfirmedScan.start_from_targets(
                client_requests.addresses.items(),
                client_requests.first_request_time,
                request_time,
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
            request_time = float(flow.starttime)
            uid = str(flow.uids[0])
            if (
                not math.isfinite(request_time)
                or request_time < 0
                or address.is_multicast
                or address.is_unspecified
                or str(address) == "255.255.255.255"
            ):
                return None
        except (ValueError, TypeError, IndexError):
            return None
        return str(address), request_time, uid

    def _get_requests_of_client(
        self, profileid: str, twid: str, flow: object, request_time: float
    ) -> AddressRequests | None:
        """
        Returns the IPs requested so far by the client of a DHCP flow in
        this timewindow. A client that was quiet for
        dhcp_icmp_quiet_seconds starts from zero.

        Parameters:
            profileid: the profile of the client.
            twid: the timewindow of the DHCP request.
            flow: the DHCP flow.
            request_time: the time of the request.

        Returns:
            the requests of the client, or None if this request is older
            than the ones being counted.
        """
        client_key = (
            getattr(flow, "interface", "default"),
            profileid,
            getattr(flow, "smac", ""),
            twid,
        )
        client_requests = self.requests_of_clients.get(client_key)
        if (
            client_requests is None
            or request_time - client_requests.last_seen
            >= self.settings.dhcp_icmp_quiet_seconds
        ):
            client_requests = AddressRequests(request_time, request_time)
            self.requests_of_clients[client_key] = client_requests
        if request_time < client_requests.first_request_time:
            return None
        client_requests.last_seen = max(
            client_requests.last_seen, request_time
        )
        self.requests_of_clients.move_to_end(client_key)
        while (
            len(self.requests_of_clients) > self.settings.dhcp_icmp_max_sources
        ):
            self.requests_of_clients.popitem(last=False)
        return client_requests

    def _count_address_of_confirmed_scan(
        self,
        client_requests: AddressRequests,
        profileid: str,
        twid: str,
        flow: object,
        dhcp_request: tuple[str, float, str],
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
            dhcp_request: the result of _read_dhcp_request() for this flow.
        """
        address, request_time, uid = dhcp_request
        client_requests.confirmed_scan.add_target(address, uid, request_time)
        if client_requests.confirmed_scan.has_reached_next_milestone():
            self.set_evidence_dhcp_scan(
                profileid,
                twid,
                flow,
                client_requests.confirmed_scan.distinct_targets.estimate(),
                1.0,
                True,
                list(
                    client_requests.confirmed_scan.uid_per_recent_target.values()
                ),
            )
            client_requests.confirmed_scan.raise_next_milestone()

    def forget_closed_timewindow(self, profileid_tw: str) -> None:
        """
        Drops the requests counted in a timewindow that was closed, since
        no more requests are coming for it.

        Parameters:
            profileid_tw: the profile and the closed timewindow, like
                profile_1.2.3.4_timewindow1.
        """
        for client_key in tuple(self.requests_of_clients):
            if f"{client_key[1]}_{client_key[3]}" == profileid_tw:
                del self.requests_of_clients[client_key]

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
            description_start = (
                "Continuing a confirmed DHCP scan: approximately "
            )
        else:
            description_start = "Performing a DHCP scan by requesting "
        description = (
            f"{description_start}"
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
