# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import json
import time
import math
import ipaddress
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import List, NamedTuple
from slips_files.common.scan_progress import ConfirmedScan, get_scan_confidence

from slips_files.common.flow_classifier import FlowClassifier
from slips_files.common.slips_utils import utils
from slips_files.common.abstracts.imodule import IModule
from modules.network_discovery.horizontal_portscan import HorizontalPortscan
from modules.network_discovery.vertical_portscan import VerticalPortscan
from modules.network_discovery.scan_settings import ScanSettings
from modules.supported_module_names import Modules
from slips_files.common.input_type import InputType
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

# an evidence lists at most this many flow uids
MAX_EVIDENCE_UIDS = 20
# seconds between two warnings about a detector reaching its memory limit
CAPACITY_WARNING_INTERVAL = 60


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


class ReportedSweep(NamedTuple):
    """The last ICMP scan notice of a source that an evidence was set for."""

    last_seen: float
    confidence: float
    hosts_scanned: int


class NetworkDiscovery(IModule):
    """
    A class process to find port scans
    This should be converted into a module that wakesup alone when a new alert arrives
    """

    name = Modules.NETWORK_DISCOVERY.value
    description = "Detects Horizonal, Vertical, and DHCP Scans."
    authors = ["Sebastian Garcia", "Alya Gomaa"]

    def init(self) -> None:
        """
        Creates the port scan detectors, and what the DHCP and ICMP scan
        checks need to remember.
        """
        settings = ScanSettings.load_from_config(self.conf)
        is_live = self.db.get_input_type() == InputType.INTERFACE or bool(
            self.args.growing
        )
        if isinstance(self.args.interface, str):
            interfaces = (self.args.interface,)
        else:
            interfaces = tuple(self.args.interface or [])
        self.horizontal_ps = HorizontalPortscan(
            self.db, settings, live=is_live, interfaces=interfaces
        )
        self.vertical_ps = VerticalPortscan(
            self.db, self.horizontal_ps.settings, self.horizontal_ps.get_scope
        )
        # how many dropped groups/targets the last memory warning was
        # about, and when the next warning is allowed
        self.horizontal_capacity_reported = 0
        self.horizontal_next_warning = 0.0
        self.vertical_capacity_reported = 0
        self.vertical_next_warning = 0.0
        # To make sure each evidence has more pkts than the last one
        self.cached_thresholds_per_tw = {}
        self.separator = "_"
        self.pingscan_minimum_scanned_ips = 5
        # when a client is seen requesting this minimum addresses in 1 tw,
        # slips sets dhcp scan evidence
        self.minimum_requested_addrs = (
            self.horizontal_ps.settings.dhcp_min_addresses
        )
        # (interface, profileid, client MAC, twid) -> the requested IPs
        self.dhcp_groups: OrderedDict[tuple, AddressRequests] = OrderedDict()
        # (interface, source IP, evidence type) -> the last reported notice
        self.notice_groups: OrderedDict[tuple, ReportedSweep] = OrderedDict()
        self.classifier = FlowClassifier()

    def subscribe_to_channels(self):
        self.c1 = self.db.subscribe("new_flow")
        self.c2 = self.db.subscribe("new_notice")
        self.c3 = self.db.subscribe("new_dhcp")
        self.c4 = self.db.subscribe("tw_closed")
        self.channels = {
            "new_flow": self.c1,
            "new_notice": self.c2,
            "new_dhcp": self.c3,
            "tw_closed": self.c4,
        }

    def check_icmp_sweep(self, twid: str, flow: object) -> None:
        """
        Sets an evidence for the ICMP scans zeek reports in notice.log.

        zeek repeats its notice while the scan grows, so an evidence is
        only set when the scan got more certain, or reached the next round
        number of hosts (10, 100, 1000, ...).

        Parameters:
            twid: the timewindow the evidence is set in.
            flow: the zeek notice, its msg has the number of scanned hosts.
        """
        scan_mapping = {
            "TimestampScan": EvidenceType.ICMP_TIMESTAMP_SCAN,
            "ICMPAddressScan": EvidenceType.ICMP_ADDRESS_SCAN,
            "AddressMaskScan": EvidenceType.ICMP_ADDRESS_MASK_SCAN,
        }

        evidence_type: EvidenceType = next(
            (scan_mapping[key] for key in scan_mapping if key in flow.note),
            False,
        )
        if not evidence_type:
            # unsupported notice type
            return

        notice = self._read_icmp_sweep_notice(flow)
        if notice is None:
            return
        hosts_scanned, ts = notice
        # get the confidence from 0 to 1 based on the number of hosts scanned
        confidence = get_scan_confidence(
            0.65, hosts_scanned, self.pingscan_minimum_scanned_ips
        )
        key = (
            getattr(flow, "interface", "default"),
            flow.saddr,
            evidence_type,
        )
        if not self._record_icmp_sweep(key, ts, confidence, hosts_scanned):
            return
        twid = int(twid.replace("timewindow", ""))
        # this one is detected by Zeek, so we can't track the UIDs causing it
        evidence = Evidence(
            evidence_type=evidence_type,
            attacker=Attacker(
                direction=Direction.SRC,
                ioc_type=IoCType.IP,
                value=flow.saddr,
            ),
            threat_level=ThreatLevel.MEDIUM,
            confidence=confidence,
            description=flow.msg,
            profile=ProfileID(ip=flow.saddr),
            timewindow=TimeWindow(number=twid),
            uid=[flow.uid],
            timestamp=flow.starttime,
        )

        self.db.set_evidence(evidence)

    def _read_icmp_sweep_notice(
        self, flow: object
    ) -> tuple[int, float] | None:
        """
        Reads the number of scanned hosts and the time of an ICMP scan
        notice.

        Returns:
            None if the notice can't be read or has fewer hosts than
            pingscan_minimum_scanned_ips.
        """
        try:
            hosts_scanned = int(flow.msg.split("on ")[1].split(" hosts")[0])
            ts = float(flow.starttime)
        except (ValueError, TypeError, IndexError):
            return None
        if (
            hosts_scanned < self.pingscan_minimum_scanned_ips
            or not math.isfinite(ts)
            or ts < 0
        ):
            return None
        return hosts_scanned, ts

    def _record_icmp_sweep(
        self, key: tuple, ts: float, confidence: float, hosts_scanned: int
    ) -> bool:
        """
        Remembers an ICMP scan notice, and decides if it's worth an
        evidence.

        Parameters:
            key: the (interface, source IP, evidence type) of the notice.
            ts: the time of the notice.
            confidence: the confidence an evidence of it would have.
            hosts_scanned: how many hosts zeek says were scanned.

        Returns:
            False if the same scan was reported less than
            other_scan_quiet_seconds ago, and since then it neither got
            more certain nor reached the next round number of hosts.
        """
        settings = self.horizontal_ps.settings
        previous = self.notice_groups.get(key)
        if (
            previous
            and ts - previous.last_seen < settings.other_scan_quiet_seconds
            and hosts_scanned >= previous.hosts_scanned
        ):
            next_count = 10 ** (
                int(math.log10(max(1, previous.hosts_scanned))) + 1
            )
            if (
                confidence <= previous.confidence
                and hosts_scanned < next_count
            ):
                self.notice_groups[key] = ReportedSweep(
                    max(ts, previous.last_seen),
                    previous.confidence,
                    previous.hosts_scanned,
                )
                self.notice_groups.move_to_end(key)
                return False
        self.notice_groups[key] = ReportedSweep(ts, confidence, hosts_scanned)
        self.notice_groups.move_to_end(key)
        while len(self.notice_groups) > settings.other_scan_max_groups:
            self.notice_groups.popitem(last=False)
        return True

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
            uid=flow.uids if uids is None else uids,
            timestamp=flow.starttime,
        )

        self.db.set_evidence(evidence)

    def check_dhcp_scan(self, profileid: str, twid: str, flow: object) -> None:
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
        group = self._get_dhcp_group(profileid, twid, flow, ts)
        if group is None:
            return
        if group.progress:
            self._count_address_of_confirmed_dhcp_scan(
                group, profileid, twid, flow, request
            )
            return
        group.addresses[address] = uid
        count = len(group.addresses)
        if count < self.minimum_requested_addrs:
            return
        confidence = get_scan_confidence(
            0.8, count, self.minimum_requested_addrs
        )
        if confidence <= group.confidence:
            return
        group.confidence = confidence
        self.set_evidence_dhcp_scan(
            profileid,
            twid,
            flow,
            count,
            confidence,
            False,
            list(group.addresses.values())[-MAX_EVIDENCE_UIDS:],
        )
        if confidence == 1.0:
            # the scan is confirmed, from now on only count its addresses
            group.progress = ConfirmedScan.seed(
                group.addresses.items(),
                group.started,
                ts,
                "requested addresses",
            )
            group.addresses.clear()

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

    def _get_dhcp_group(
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
        settings = self.horizontal_ps.settings
        key = (
            getattr(flow, "interface", "default"),
            profileid,
            getattr(flow, "smac", ""),
            twid,
        )
        group = self.dhcp_groups.get(key)
        if (
            group is None
            or ts - group.last_seen >= settings.other_scan_quiet_seconds
        ):
            group = AddressRequests(ts, ts)
            self.dhcp_groups[key] = group
        if ts < group.started:
            return None
        group.last_seen = max(group.last_seen, ts)
        self.dhcp_groups.move_to_end(key)
        while len(self.dhcp_groups) > settings.other_scan_max_groups:
            self.dhcp_groups.popitem(last=False)
        return group

    def _count_address_of_confirmed_dhcp_scan(
        self,
        group: AddressRequests,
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
            group: the requests of the scanning client.
            profileid: the profile of the client.
            twid: the timewindow of the DHCP request.
            flow: the DHCP flow.
            request: the result of _read_dhcp_request() for this flow.
        """
        address, ts, uid = request
        group.progress.observe(address, uid, ts)
        if group.progress.is_due():
            self.set_evidence_dhcp_scan(
                profileid,
                twid,
                flow,
                group.progress.counter.estimate(),
                1.0,
                True,
                list(group.progress.samples.values()),
            )
            group.progress.mark_reported()

    def cleanup_cache_dicts(self, profile_tw: List[str]):
        """
        removes closed timewindows from cache dicts to
        avoid storing useless info in mem
        """
        profile_tw: str = "_".join(profile_tw)

        for cache_dict in (
            self.cached_thresholds_per_tw,
            self.vertical_ps.cached_thresholds_per_tw,
        ):
            new_cache = {}
            for key, threshold in cache_dict.items():
                if profile_tw in key:
                    continue
                new_cache[key] = threshold

            cache_dict.clear()
            cache_dict.update(new_cache)
        for key in tuple(self.dhcp_groups):
            if f"{key[1]}_{key[3]}" == profile_tw:
                del self.dhcp_groups[key]

    def pre_main(self):
        utils.drop_root_privs_permanently()

    def main(self) -> None:
        """
        Runs the scan checks on each new flow, zeek notice and DHCP flow,
        and forgets the timewindows that were closed.
        """
        if msg := self.get_msg("new_flow"):
            msg = json.loads(msg["data"])
            profileid = msg["profileid"]
            twid = msg["twid"]

            self.print(
                f"Running the detection of portscans in profile "
                f"{profileid} TW {twid}",
                3,
                0,
            )
            try:
                profileid = ProfileID(ip=profileid.split("_")[-1])
            except ValueError:
                return

            twid = TimeWindow(number=int(twid.replace("timewindow", "")))
            self.horizontal_ps.check(
                profileid,
                twid,
                msg.get("flow"),
                msg.get("interpreted_state", ""),
            )
            self._warn_if_horizontal_memory_is_full()
            self.vertical_ps.check(
                profileid,
                twid,
                msg.get("flow"),
                msg.get("interpreted_state", ""),
            )
            self._warn_if_vertical_memory_is_full()

        if msg := self.get_msg("new_notice"):
            data = json.loads(msg["data"])
            twid = data["twid"]
            flow = self.classifier.convert_to_flow_obj(data["flow"])
            self.check_icmp_sweep(twid, flow)

        if msg := self.get_msg("new_dhcp"):
            msg = json.loads(msg["data"])
            profileid = msg["profileid"]
            twid = msg["twid"]
            flow = self.classifier.convert_to_flow_obj(msg["flow"])
            self.check_dhcp_scan(profileid, twid, flow)

        if msg := self.get_msg("tw_closed"):
            profileid_tw: List[str] = utils.get_msg_payload(msg).split("_")
            self.cleanup_cache_dicts(profileid_tw)

    def _warn_if_horizontal_memory_is_full(self) -> None:
        """
        Prints a warning when the horizontal scan detector had to forget
        groups or targets to stay within its limits. At most one warning
        a minute.
        """
        evictions = self.horizontal_ps.detector.capacity_evictions
        if evictions <= self.horizontal_capacity_reported:
            return
        now = time.monotonic()
        if now < self.horizontal_next_warning:
            return
        self.print(
            "The horizontal port scan detection is following too many "
            "sources or destinations, so it dropped the oldest ones "
            f"({evictions} dropped so far) and may miss some scans. "
            "To follow more, raise horizontal_max_groups and "
            "horizontal_max_targets in the network_discovery section of "
            "slips.yaml.",
            1,
            0,
        )
        self.horizontal_capacity_reported = evictions
        self.horizontal_next_warning = now + CAPACITY_WARNING_INTERVAL

    def _warn_if_vertical_memory_is_full(self) -> None:
        """
        Prints a warning when the vertical scan detector had to forget
        groups or ports to stay within its limits. At most one warning a
        minute.
        """
        evictions = self.vertical_ps.detector.evictions
        if (
            evictions > self.vertical_capacity_reported
            and time.monotonic() >= self.vertical_next_warning
        ):
            self.print(
                "The vertical port scan detection is following too many "
                "sources or ports, so it dropped the oldest ones and may "
                "miss some scans. To follow more, raise "
                "vertical_max_groups and vertical_max_ports in the "
                "network_discovery section of slips.yaml.",
                1,
                0,
            )
            self.vertical_capacity_reported = evictions
            self.vertical_next_warning = (
                time.monotonic() + CAPACITY_WARNING_INTERVAL
            )
