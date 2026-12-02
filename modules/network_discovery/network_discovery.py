# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import json
import time
from typing import List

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
