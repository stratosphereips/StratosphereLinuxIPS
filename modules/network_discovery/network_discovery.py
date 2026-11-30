# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import json
import time
from typing import List
from slips_files.common.scan_progress import ConfirmedScan, get_scan_confidence

from slips_files.common.flow_classifier import FlowClassifier
from slips_files.common.slips_utils import utils
from slips_files.common.abstracts.imodule import IModule
from modules.network_discovery.dhcp_scan import DHCPScan
from modules.network_discovery.horizontal_portscan import HorizontalPortscan
from modules.network_discovery.icmp_sweep import ICMPSweep
from modules.network_discovery.vertical_portscan import VerticalPortscan
from modules.network_discovery.scan_settings import ScanSettings
from modules.supported_module_names import Modules
from slips_files.common.input_type import InputType
from slips_files.core.structures.evidence import (
    ProfileID,
    TimeWindow,
)

# seconds between two warnings about a detector reaching its memory limit
CAPACITY_WARNING_INTERVAL = 60


class NetworkDiscovery(IModule):
    """
    A class process to find port scans
    This should be converted into a module that wakesup alone when a new alert arrives
    """

    name = Modules.NETWORK_DISCOVERY.value
    description = "Detects Horizonal, Vertical, and DHCP Scans."
    authors = ["Sebastian Garcia", "Alya Gomaa"]

    def init(self) -> None:
        """Creates the port, DHCP and ICMP scan detectors."""
        settings = ScanSettings.load_from_config(self.conf)
        is_live = self.db.get_input_type() == InputType.INTERFACE or bool(
            self.args.growing
        )
        if isinstance(self.args.interface, str):
            interfaces = (self.args.interface,)
        else:
            interfaces = tuple(self.args.interface or [])
        self.horizontal_ps = HorizontalPortscan(
            self.db, settings, is_live=is_live, interfaces=interfaces
        )
        self.vertical_ps = VerticalPortscan(
            self.db,
            self.horizontal_ps.settings,
            self.horizontal_ps.get_network_id,
        )
        self.dhcp_scan = DHCPScan(self.db, self.horizontal_ps.settings)
        self.icmp_sweep = ICMPSweep(self.db, self.horizontal_ps.settings)
        # how many dropped candidates/targets the last memory warning was
        # about, and when the next warning is allowed
        self.horizontal_dropped_count_last_warned = 0
        self.horizontal_next_warning_time = 0.0
        self.vertical_dropped_count_last_warned = 0
        self.vertical_next_warning_time = 0.0
        # To make sure each evidence has more pkts than the last one
        self.cached_thresholds_per_tw = {}
        self.separator = "_"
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
        """Report Zeek's distinct-host counts at confidence/growth milestones.

        Parameters:
            twid: Evidence attribution time window.
            flow: Parsed scan notice containing Zeek's observed host count.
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

        try:
            hosts_scanned = int(flow.msg.split("on ")[1].split(" hosts")[0])
            ts = float(flow.starttime)
        except (ValueError, TypeError, IndexError):
            return
        if (
            hosts_scanned < self.pingscan_minimum_scanned_ips
            or not math.isfinite(ts)
            or ts < 0
        ):
            return
        # get the confidence from 0 to 1 based on the number of hosts scanned
        confidence = get_scan_confidence(
            0.65, hosts_scanned, self.pingscan_minimum_scanned_ips
        )
        settings = self.horizontal_ps.settings
        key = (
            getattr(flow, "interface", "default"),
            flow.saddr,
            evidence_type,
        )
        previous = self.notice_groups.get(key)
        if (
            previous
            and ts - previous[0] < settings.other_scan_quiet_seconds
            and hosts_scanned >= previous[2]
        ):
            next_count = 10 ** (int(math.log10(max(1, previous[2]))) + 1)
            if confidence <= previous[1] and hosts_scanned < next_count:
                self.notice_groups[key] = (
                    max(ts, previous[0]),
                    previous[1],
                    previous[2],
                )
                self.notice_groups.move_to_end(key)
                return
        self.notice_groups[key] = (ts, confidence, hosts_scanned)
        self.notice_groups.move_to_end(key)
        while len(self.notice_groups) > settings.other_scan_max_groups:
            self.notice_groups.popitem(last=False)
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
        """Store a distinct-address DHCP finding with bounded representative IDs.

        Parameters:
            profileid: Requesting client's profile.
            twid: Evidence attribution window.
            flow: Triggering DHCP record.
            number_of_requested_addrs: Exact initial or estimated ongoing count.
            confidence: Support for the observed multi-address request pattern.
            approximate: Whether compact continuation counting was used.
            uids: Sample IDs, or the triggering record's IDs when omitted.
        """
        srcip = profileid.split("_")[-1]
        description = (
            f"{'Continuing a confirmed DHCP scan: approximately ' if approximate else 'Performing a DHCP scan by requesting '}"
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
        """Count requested addresses locally and compact confirmed broad requests.

        Parameters:
            profileid: Source client profile, isolated further by client MAC.
            twid: DHCP request time window.
            flow: Parsed DHCP request with its original supporting IDs.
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
                return
        except (ValueError, TypeError, IndexError):
            return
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
            or ts - group.last >= settings.other_scan_quiet_seconds
        ):
            group = AddressRequests(ts, ts)
            self.dhcp_groups[key] = group
        if ts < group.started:
            return
        group.last = max(group.last, ts)
        self.dhcp_groups.move_to_end(key)
        while len(self.dhcp_groups) > settings.other_scan_max_groups:
            self.dhcp_groups.popitem(last=False)
        if group.progress:
            group.progress.observe(str(address), uid, ts)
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
            return
        group.addresses[str(address)] = uid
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
            list(group.addresses.values())[-20:],
        )
        if confidence == 1.0:
            group.progress = ConfirmedScan.seed(
                group.addresses.items(),
                group.started,
                ts,
                "requested addresses",
            )
            group.addresses.clear()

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
        self.dhcp_scan.forget_closed_timewindow(profile_tw)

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
            self.icmp_sweep.check(twid, flow)

        if msg := self.get_msg("new_dhcp"):
            msg = json.loads(msg["data"])
            profileid = msg["profileid"]
            twid = msg["twid"]
            flow = self.classifier.convert_to_flow_obj(msg["flow"])
            self.dhcp_scan.check(profileid, twid, flow)

        if msg := self.get_msg("tw_closed"):
            profileid_tw: List[str] = utils.get_msg_payload(msg).split("_")
            self.cleanup_cache_dicts(profileid_tw)

    def _warn_if_horizontal_memory_is_full(self) -> None:
        """
        Prints a warning when the horizontal scan detector had to forget
        candidates or targets to stay within its limits. At most one warning
        a minute.
        """
        dropped_count = self.horizontal_ps.detector.dropped_due_to_memory_limit
        if dropped_count <= self.horizontal_dropped_count_last_warned:
            return
        now = time.monotonic()
        if now < self.horizontal_next_warning_time:
            return
        self.print(
            "The horizontal port scan detection is following too many "
            "sources or destinations, so it dropped the oldest ones "
            f"({dropped_count} dropped so far) and may miss some scans. "
            "To follow more, raise horizontal_max_source_port_pairs and "
            "horizontal_max_targets in the network_discovery section of "
            "slips.yaml.",
            1,
            0,
        )
        self.horizontal_dropped_count_last_warned = dropped_count
        self.horizontal_next_warning_time = now + CAPACITY_WARNING_INTERVAL

    def _warn_if_vertical_memory_is_full(self) -> None:
        """
        Prints a warning when the vertical scan detector had to forget
        candidates or ports to stay within its limits. At most one warning a
        minute.
        """
        dropped_count = self.vertical_ps.detector.dropped_due_to_memory_limit
        if (
            dropped_count > self.vertical_dropped_count_last_warned
            and time.monotonic() >= self.vertical_next_warning_time
        ):
            self.print(
                "The vertical port scan detection is following too many "
                "sources or ports, so it dropped the oldest ones and may "
                "miss some scans. To follow more, raise "
                "vertical_max_source_destination_pairs and vertical_max_ports "
                "in the network_discovery section of slips.yaml.",
                1,
                0,
            )
            self.vertical_dropped_count_last_warned = dropped_count
            self.vertical_next_warning_time = (
                time.monotonic() + CAPACITY_WARNING_INTERVAL
            )
