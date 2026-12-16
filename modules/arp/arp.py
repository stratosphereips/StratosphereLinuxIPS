# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import json
import ipaddress
import os
import time
import sqlite3
from collections import OrderedDict
from pathlib import Path
from typing import Any, Callable

from modules.arp.filter import ARPEvidenceFilter
from modules.arp.connection_learning_mixin import CONNECTION_FLOW_TYPES
from modules.arp.scan_detector import ARPScanDetector
from modules.arp.scan_helpers import get_unicast_mac, is_valid_time
from modules.arp.scan_history import ARPHistoryStore
from modules.arp.scan_records import ARPFinding
from modules.arp.scan_settings import ARPScanSettings
from modules.supported_module_names import Modules
from slips_files.common.flow_classifier import FlowClassifier
from slips_files.common.ips import BROADCAST_MAC, IPV4_ANY, NULL_MAC
from slips_files.common.parsers.config_parser import ConfigParser
from slips_files.common.slips_utils import utils
from slips_files.common.abstracts.imodule import IModule
from slips_files.common.input_type import InputType
from slips_files.core.structures.evidence import (
    Evidence,
    ProfileID,
    TimeWindow,
    Victim,
    Attacker,
    ThreatLevel,
    EvidenceType,
    IoCType,
    Direction,
)

# how many msgs of each channel are handled in one run of main()
MAX_MSGS_PER_LOOP = 32
# how long the network of an interface is remembered before asking the db
NETWORK_STATE_CACHE_SECONDS = 5
MAX_CACHED_INTERFACES = 16
SCAN_WARNING_INTERVAL_SECONDS = 60
SQLITE_BUSY_CODES = (5, 6)
SQLITE_BUSY_MESSAGES = {"database is locked", "database is busy"}


def is_database_busy(error: sqlite3.OperationalError) -> bool:
    """
    Checks if sqlite failed only because another process is using the
    database right now, which is fine to retry later.
    """
    code = getattr(error, "sqlite_errorcode", None)
    if code is not None and code & 255 in SQLITE_BUSY_CODES:
        return True

    return str(error).lower() in SQLITE_BUSY_MESSAGES


class ARP(IModule):

    name = Modules.ARP.value
    description = "Detects ARP attacks"
    authors = ["Alya Gomaa"]

    def init(self) -> None:
        """
        Sets up what the module keeps in memory. The file of saved
        contacts is opened later in pre_main(), after slips drops root.
        """
        self.read_configuration()
        self.classifier = FlowClassifier()
        self._init_scan_detection()
        self.delete_arp_periodically = (
            self.delete_zeek_files and not self.store_zeek_files_copy
        )
        # when arp.log was created, and how long to keep it (1h)
        self.arp_log_creation_time = 0
        self.period_before_deleting = 0
        if self.delete_arp_periodically:
            self.arp_log_creation_time = time.time()
            self.period_before_deleting = 3600
        self.is_zeek_running = self.is_running_zeek()
        self.evidence_filter = ARPEvidenceFilter(self.conf, self.args, self.db)

    def _init_scan_detection(self) -> None:
        """Creates the ARP scan detector and the timers of its periodic work."""
        self.scan_detector = ARPScanDetector(self.scan_settings)
        self.history_store: ARPHistoryStore | None = None
        # True when slips reads traffic as it happens. only then the
        # learned contacts are kept for the next run
        self.live = (
            self.db.get_input_type() == InputType.INTERFACE
            or getattr(self.args, "growing", False) is True
        )
        self.scan_interfaces = self._get_capture_interfaces()
        # interface -> (when this copy gets too old, the network state)
        self.cached_network_states: OrderedDict[str, tuple[float, dict]] = (
            OrderedDict()
        )
        # tells networks apart when their gateway isn't known
        self.scan_run_network_id = f"run:{self.parent_output_dir}:{self.ppid}"
        self.next_scan_flush = 0.0
        self.next_contacts_save = 0.0
        self.next_scan_warning = 0.0
        self.last_arp_received = time.monotonic()

    def _get_capture_interfaces(self) -> list[str]:
        """Returns the interfaces given with -i, or an empty list."""
        interfaces = getattr(self.args, "interface", [])
        if isinstance(interfaces, str):
            return [interfaces]
        if isinstance(interfaces, (list, tuple)):
            return list(interfaces)
        return []

    def subscribe_to_channels(self) -> None:
        """
        Subscribes to new_arp for the ARP packets, and to new_flow to
        learn which neighbours each device really talks to.
        """
        self.channels = {
            name: self.db.subscribe(name) for name in ("new_arp", "new_flow")
        }

    def read_configuration(self):
        conf = ConfigParser()
        self.home_network = conf.home_network_ranges
        self.delete_zeek_files = conf.delete_zeek_files()
        if self.delete_zeek_files:
            self.print(
                "Warning: Slips will delete Zeek log files after "
                "the analysis is done. and will delete arp.log every 1h. "
                "You can modify this by changing "
                "delete_zeek_files in the config file."
            )
        self.store_zeek_files_copy = conf.store_zeek_files_copy()
        self.scan_settings = ARPScanSettings.load_from_config(conf)

    def is_running_zeek(self) -> bool:
        return (
            self.db.get_input_type() == InputType.PCAP
            or self.db.is_running_non_stop()
        )

    def _get_network_state(self, interface: str) -> dict:
        """
        Returns what slips knows about the network of an interface: its
        gateway, its subnet and when it last changed. The answer is kept
        for a few seconds so the db isn't asked for every packet.

        Parameters:
            interface: the interface the packet was captured on.
        """
        now = time.monotonic()
        cached = self.cached_network_states.get(interface)
        if cached is not None and now < cached[0]:
            return cached[1]
        state = self.db.get_network_state(interface)
        if not isinstance(state, dict):
            state = {}
        self.cached_network_states[interface] = (
            now + NETWORK_STATE_CACHE_SECONDS,
            state,
        )
        self.cached_network_states.move_to_end(interface)
        if len(self.cached_network_states) > MAX_CACHED_INTERFACES:
            self.cached_network_states.popitem(last=False)
        return state

    @staticmethod
    def _get_network_state_at(state: dict, timestamp: float) -> dict:
        """
        Returns the network the interface was on at the given time.

        A packet from before the host moved to another network has to be
        checked against the old network, not the current one.

        Parameters:
            state: the current network state, with its past states.
            timestamp: the time of the packet.
        """
        if timestamp >= float(state.get("changed_at") or 0):
            return state

        latest_state = {}
        latest_time = None
        for item in state.get("history", []):
            if not isinstance(item, dict):
                continue
            changed_at = float(item.get("changed_at") or 0)
            if changed_at > timestamp:
                continue
            if latest_time is None or changed_at > latest_time:
                latest_state = item
                latest_time = changed_at
        return latest_state

    def _get_network_info(
        self, interface: str, timestamp: float
    ) -> tuple[str, str, str]:
        """
        Finds which network a packet belongs to, so contacts learned on
        one network are never used to judge requests on another.

        Parameters:
            interface: the interface the packet was captured on.
            timestamp: the time of the packet.

        Returns:
            (network ID, subnet, gateway IP). the network ID is a name for the
            network, made of the gateway MAC and the subnet. when these
            aren't known, or slips is reading a finished capture, it's
            made of this run and the interface, and the other two are
            empty.
        """
        if interface == "default" and len(self.scan_interfaces) == 1:
            interface = self.scan_interfaces[0]

        fallback = f"{self.scan_run_network_id}:{interface}"
        if not self.live:
            return fallback, "", ""

        state = self._get_network_state(interface)
        state = self._get_network_state_at(state, timestamp)
        gateway_mac = get_unicast_mac(state.get("gateway_mac"))
        network = str(state.get("local_network") or "")
        gateway_ip = str(state.get("gateway_ip") or "")
        if gateway_mac and network:
            network_id = f"gateway:{gateway_mac}:{network}"
        else:
            network_id = f"{fallback}:epoch:{state.get('changed_at') or 0}"
        return network_id, network, gateway_ip

    def check_arp_scan(self, profileid: str, twid: str, flow: Any) -> bool:
        """
        Passes an ARP request to the scan detector, and sets an evidence
        if the sender now looks like it's scanning. Requests sent by the
        gateway are skipped.

        Parameters:
            profileid: the profile of the host that sent the request.
            twid: the timewindow the evidence goes to.
            flow: the ARP flow.

        Returns:
            True if an evidence was set.
        """
        try:
            timestamp = float(flow.starttime)
        except (ValueError, TypeError):
            return False
        if not is_valid_time(timestamp):
            return False
        self.scan_detector.clock = max(self.scan_detector.clock, timestamp)
        self.last_arp_received = time.monotonic()
        if profileid.removeprefix("profile_") != flow.saddr:
            return False

        network_id, network, gateway = self._get_network_info(
            flow.interface, timestamp
        )
        if gateway and gateway == flow.saddr:
            return False

        evidence = self.scan_detector.process_request(
            flow, network_id, profileid, twid, network
        )
        self.last_arp_received = time.monotonic()

        for finding in evidence:
            self.set_evidence_arp_scan(finding)
        return bool(evidence)

    def set_evidence_arp_scan(self, finding: ARPFinding) -> None:
        """
        Sets an ARP_SCAN evidence for a scan, or an info-only
        ARP_DISCOVERY evidence for a large burst that doesn't look like
        one.

        Parameters:
            finding: what the scan detector decided about the burst.
        """
        source = finding.profileid.removeprefix("profile_")
        if finding.scan:
            evidence_type = EvidenceType.ARP_SCAN
            threat_level = ThreatLevel.LOW
        else:
            evidence_type = EvidenceType.ARP_DISCOVERY
            threat_level = ThreatLevel.INFO
        evidence = Evidence(
            evidence_type=evidence_type,
            attacker=Attacker(
                direction=Direction.SRC, ioc_type=IoCType.IP, value=source
            ),
            threat_level=threat_level,
            confidence=finding.confidence,
            description=finding.description,
            profile=ProfileID(ip=source),
            timewindow=TimeWindow(
                number=int(finding.twid.replace("timewindow", ""))
            ),
            uid=list(finding.uids),
            timestamp=finding.timestamp,
            interface=finding.interface,
            detection_details={"arp_scan": finding.facts},
        )
        self.set_evidence(evidence)

    def _flush_waiting_scans(self, now: float, force: bool) -> None:
        """
        Sets the evidence of bursts that ended. Without this, a scan
        followed by silence would wait for the next ARP packet to be
        reported.

        Parameters:
            now: the current time.monotonic().
            force: don't wait for the next second or for late replies.
        """
        if not force and now < self.next_scan_flush:
            return
        self.next_scan_flush = now + 1
        seconds_without_arp = max(0, now - self.last_arp_received)
        timestamp = self.scan_detector.clock + seconds_without_arp
        if force:
            timestamp += self.scan_settings.scan_context_wait_seconds
        for finding in self.scan_detector.flush(timestamp):
            self.set_evidence_arp_scan(finding)

    def _print_scan_warning(self, now: float, text: str) -> None:
        """Prints a warning, but not more than once a minute."""
        if now < self.next_scan_warning:
            return
        self.print(text, 0, 1)
        self.next_scan_warning = now + SCAN_WARNING_INTERVAL_SECONDS

    def _save_contacts(self, now: float, force: bool) -> None:
        """
        Saves the learned contacts to disk every scan_checkpoint_seconds.
        If the file is busy, the save is skipped and tried again later so
        the module never blocks on it.

        Parameters:
            now: the current time.monotonic().
            force: save right away.
        """
        if self.history_store is None:
            return
        if not force and now < self.next_contacts_save:
            return
        self.next_contacts_save = (
            now + self.scan_settings.scan_checkpoint_seconds
        )
        if self.live:
            save_time = time.time()
        else:
            save_time = self.scan_detector.clock
        try:
            self.history_store.save(self.scan_detector, save_time)
        except sqlite3.OperationalError as error:
            if not is_database_busy(error):
                raise

            self._print_scan_warning(
                now,
                "The file of saved ARP contacts is busy, slips will retry"
                " saving it later.",
            )

    def _run_scan_maintenance(self, force: bool = False) -> None:
        """
        Does the periodic work of ARP scan detection: reports the bursts
        that ended, saves the contacts, and warns when memory limits made
        the detector forget things.

        Parameters:
            force: do everything right away. used when slips is stopping.
        """
        now = time.monotonic()
        self._flush_waiting_scans(now, force)
        self._save_contacts(now, force)
        if self.scan_detector.evictions:
            self._print_scan_warning(
                now,
                "ARP scan detection reached its memory limits and forgot"
                " some older devices or contacts. If you start seeing more "
                "ARP scan alerts, raise the arp.scan_max_* limits.",
            )

    def check_dstip_outside_localnet(self, twid, flow):
        """Function to setEvidence when daddr is outside the local network"""

        if IPV4_ANY in flow.saddr or IPV4_ANY in flow.daddr:
            # this is the case of arp probe, not an
            # arp outside of local network, don't alert
            return False

        daddr_as_obj = ipaddress.IPv4Address(flow.daddr)
        if daddr_as_obj.is_multicast or daddr_as_obj.is_link_local:
            # The arp to ‘outside’ the network should
            # not detect multicast or link-local addresses.
            return False

        for network in self.home_network:
            if daddr_as_obj in network:
                # IP is in this local network, don't alert
                return False

        # to prevent arp alerts from one IP to itself
        first_octet = flow.saddr.split(".")[0]
        if not flow.daddr.startswith(first_octet):
            # comes here if the IP isn't in any of the local networks
            confidence: float = 0.6
            threat_level: ThreatLevel = ThreatLevel.LOW
            description: str = (
                f"sending ARP packet to a destination "
                f"address outside of local network: {flow.daddr}. "
            )

            attacker: Attacker = Attacker(
                direction=Direction.SRC,
                ioc_type=IoCType.IP,
                value=flow.saddr,
            )
            victim = Victim(
                direction=Direction.DST,
                ioc_type=IoCType.IP,
                value=flow.daddr,
            )

            evidence: Evidence = Evidence(
                evidence_type=EvidenceType.ARP_OUTSIDE_LOCALNET,
                attacker=attacker,
                threat_level=threat_level,
                confidence=confidence,
                description=description,
                profile=ProfileID(ip=flow.saddr),
                timewindow=TimeWindow(
                    number=int(twid.replace("timewindow", ""))
                ),
                uid=[flow.uid],
                timestamp=flow.starttime,
                victim=victim,
            )
            # no need to go through the arp filter here, so use
            # self.db.set_evidence instead of self.set_evidence
            # because the filter is only to filter attacks that can be done
            # using the arp_poisoner, but this one isnt done there.
            self.db.set_evidence(evidence)
            return True

        return False

    def detect_unsolicited_arp(self, twid: str, flow):
        """
        Unsolicited arp is used to update the neighbours'
        arp caches but can also be used in arp spoofing
        """
        if (
            flow.dmac == BROADCAST_MAC
            and flow.dst_hw == BROADCAST_MAC
            and flow.smac != NULL_MAC
            and flow.src_hw != NULL_MAC
        ):
            # We're sure this is unsolicited arp
            # it may be arp spoofing
            confidence: float = 0.8
            threat_level: ThreatLevel = ThreatLevel.LOW
            description: str = "broadcasting unsolicited ARP"

            attacker = Attacker(
                direction=Direction.SRC,
                ioc_type=IoCType.IP,
                value=flow.saddr,
            )

            evidence: Evidence = Evidence(
                evidence_type=EvidenceType.UNSOLICITED_ARP,
                attacker=attacker,
                threat_level=threat_level,
                confidence=confidence,
                description=description,
                profile=ProfileID(ip=flow.saddr),
                timewindow=TimeWindow(
                    number=int(twid.replace("timewindow", ""))
                ),
                uid=[flow.uid],
                timestamp=flow.starttime,
            )

            self.set_evidence(evidence)
            return True

    def _get_ipv4_previously_seen_for_mac(self, mac: str) -> str | None:
        """
        Gets the IPv4 that we saw the given MAC using before.

        ARP only carries IPv4 addresses, and a device normally has IPv6
        addresses (like the link-local fe80::) on the same MAC next to
        its IPv4. Comparing those IPv6s with the IPv4 of an ARP packet
        reports every dual-stack device as an attacker, so we skip them.

        Parameters:
            mac: the MAC to look up.

        Returns:
            The IPv4 stored for this MAC, or None if we never saw one.
        """
        ips_seen_for_mac: str | None = self.db.get_ip_of_mac(mac)
        if not ips_seen_for_mac:
            return None

        # the db returns a serialized list of IPv4 and IPv6 addresses
        for ip in json.loads(ips_seen_for_mac):
            ip = ip.replace("profile_", "")
            try:
                ipaddress.IPv4Address(ip)
            except ValueError:
                continue
            return ip
        return None

    def detect_mitm_arp_attack(self, twid: str, flow) -> bool | None:
        """
        Detects when a MAC with IP A, is trying to tell others that
        now that MAC is also for IP B (arp cache attack)
        """
        # Todo in rare cases, the vendor and IP of this mac is known AFTER
        #  returning from this function so detection is missed

        # to test this add these 2 flows to arp.log
        # {"ts":1636305825.755132,"operation":"reply",
        # "src_mac":"2e:a4:18:f8:3d:02", "dst_mac":"ff:ff:ff:ff:ff:ff",
        # "orig_h":"172.20.7.40","resp_h":"172.20.7.40",
        # "orig_hw":"2e:a4:18:f8:3d:02", "resp_hw":"00:00:00:00:00:00"}
        # {"ts":1636305825.755132,"operation":"reply",
        # "src_mac":"2e:a4:18:f8:3d:02", "dst_mac":"ff:ff:ff:ff:ff:ff",
        # "orig_h":"172.20.7.41","resp_h":"172.20.7.41",
        # "orig_hw":"2e:a4:18:f8:3d:02", "resp_hw":"00:00:00:00:00:00"}

        # todo will we get FPs when an ip changes?
        # todo what if the ip of the attacker came to us
        #  first and we stored it in the db?
        #  the original IP of this src mac is now the IP of the attacker?

        original_ip: str | None = self._get_ipv4_previously_seen_for_mac(
            flow.smac
        )
        if original_ip is None:
            return

        # is this saddr trying to tell everyone that
        # it owns this flow.smac even though we know this
        # src_mac is associated with another IP (original_ip)?
        if flow.saddr == original_ip:
            return

        # From our db we know that:
        # original_ip has flow.smac
        # now saddr has flow.smac and saddr isn't the same as original_ip
        # so this is either a MITM arp attack or the IP
        # address of this flow.smac has simply changed
        # todo how to find out which one is it??

        confidence: float = 0.2  # low confidence for now
        threat_level: ThreatLevel = ThreatLevel.CRITICAL

        attackers_ip = original_ip
        victims_ip = flow.saddr

        gateway_ip = self.db.get_gateway_ip(flow.interface)
        gateway_mac = self.db.get_gateway_mac(flow.interface)

        if flow.smac == gateway_mac:
            src_mac = f"of the gateway {flow.smac}"
        else:
            src_mac = flow.smac

        if original_ip == gateway_ip:
            previous_owner = f"the gateway IP {original_ip}"
        else:
            previous_owner = f"IP {original_ip}"

        attacker: Attacker = Attacker(
            direction=Direction.SRC,
            ioc_type=IoCType.IP,
            value=attackers_ip,
        )

        victim = Victim(
            direction=Direction.DST,  #  TODO not really dst
            ioc_type=IoCType.IP,
            value=victims_ip,
        )
        if flow.saddr == gateway_ip:
            saddr = f"The gateway {flow.saddr}"
        else:
            saddr = flow.saddr
        description = (
            f"{attackers_ip} performing a MITM ARP attack. "
            f"The MAC {src_mac}, now belonging to "
            f"{saddr}, was seen before for {previous_owner}."
        )

        # the flow where the new owner claims this MAC, and the flow
        # where the previous owner used it
        uids_of_supporting_flows: list[str] = [flow.uid]
        uid_of_previous_owner_flow: str | None = (
            self.db.get_uid_of_flow_linking_mac_to_ip(flow.smac, original_ip)
        )
        if uid_of_previous_owner_flow:
            uids_of_supporting_flows.append(uid_of_previous_owner_flow)

        evidence: Evidence = Evidence(
            evidence_type=EvidenceType.MITM_ARP_ATTACK,
            attacker=attacker,
            threat_level=threat_level,
            confidence=confidence,
            description=description,
            profile=ProfileID(ip=attackers_ip),
            timewindow=TimeWindow(number=int(twid.replace("timewindow", ""))),
            uid=uids_of_supporting_flows,
            timestamp=flow.starttime,
            victim=victim,
        )

        self.set_evidence(evidence)
        return True

    def check_if_gratutitous_arp(self, flow):
        """
        Check if an ARP packet is gratuitous

        The Gratuitous arp is sent as a broadcast, as a way for a
        node to announce or update
        its IP to MAC mapping to the entire network.
        Gratuitous ARP shouldn't be marked as an arp scan
        Check https://www.practicalnetworking.net/series/arp/gratuitous-arp/
        dst_mac is the real MAC used to deliver the packet
        src_mac is the real MAC used to deliver the packet
        dst_hw is the MAC in the headers of the ARP packet
        src_hw is the MAC in the headers of the ARP packet
        saddr is the IP in the headers of the ARP packet
        daddr is the IP in the headers of the ARP packet

        Gratuitous ARP can be used for (1) Updating ARP Mapping,
        (2) Announcing a Node’s Existence,
        (3) Redundancy, (4) MITM. Which is similar to an
        'unrequested' load balancing
         The saddr and daddr are the ones being avertised.
         The supposed purpose of the Gratuitous ARP
        """
        # It should be a reply
        # The dst_mac should be ff:ff:ff:ff:ff:ff or 00:00:00:00:00:00
        return "reply" in flow.operation and flow.dst_hw in [
            BROADCAST_MAC,
            NULL_MAC,
        ]

    def clear_arp_logfile(self):
        if not self.delete_arp_periodically:
            return

        if not self.is_zeek_running:
            # we only clear arp.log if it's growing, aka zeek is running in
            # real time and generating logs constantly. like
            # interfaces/pcaps and growing zeek dirs
            return

        if (
            time.time()
            >= self.arp_log_creation_time + self.period_before_deleting
        ):
            arp_log_file_path = os.path.join(
                self.db.get_output_dir(), "zeek_files/arp.log"
            )
            open(arp_log_file_path, "w").close()
            # update ts of the new arp.log
            self.arp_log_creation_time = time.time()

    def set_evidence(self, evidence: Evidence):
        """the goal of this function is to discard evidence of other slips
        peers doing arp scans because that's slips attacking back attackers"""
        if self.evidence_filter.should_discard_evidence(evidence.profile.ip):
            return
        self.db.set_evidence(evidence)

    def pre_main(self) -> None:
        """
        Opens the file of saved contacts. On live traffic, the contacts
        of previous runs are loaded from the permanent dir. A finished
        capture starts with none and keeps its file in its output dir.
        """
        utils.drop_root_privs_permanently()
        if self.live:
            root = Path(self.conf.permanent_dir())
        else:
            root = Path(self.parent_output_dir)
        self.history_store = ARPHistoryStore(
            root / self.name / "contacts.sqlite"
        )
        if self.live:
            self.history_store.load(self.scan_detector, time.time())
        self.print(
            f"ARP scan detection loaded {len(self.scan_detector.contacts)} "
            f"saved contacts. ARP requests are checked together in windows of"
            f" {self.scan_settings.scan_window_seconds:g} seconds.",
            1,
            0,
        )

    def _learn_from_new_flow(self, msg: dict) -> None:
        """
        Passes a connection to the scan detector, so it learns which
        neighbours the source host really talks to.

        Parameters:
            msg: a msg from the new_flow channel.
        """
        msg = json.loads(msg["data"])
        if not isinstance(msg, dict):
            return

        flow = msg.get("flow")
        if not isinstance(flow, dict):
            return

        if flow.get("type_") not in CONNECTION_FLOW_TYPES:
            return

        if msg.get("profileid") != f"profile_{flow.get('saddr')}":
            return

        try:
            flow = self.classifier.convert_to_flow_obj(flow)
            timestamp = float(flow.starttime)
        except (KeyError, TypeError, ValueError, AttributeError):
            # a flow with missing or broken fields
            return

        network_id, network, _ = self._get_network_info(
            str(flow.interface or "default"), timestamp
        )
        self.scan_detector.observe_connection(flow, network_id, network)

    def _handle_new_arp(self, msg: dict) -> None:
        """
        Runs the ARP detections on one ARP packet.

        Parameters:
            msg: a msg from the new_arp channel.
        """
        payload = json.loads(msg["data"])
        if not isinstance(payload, dict):
            return

        if not isinstance(payload.get("flow"), dict):
            return

        flow = self.classifier.convert_to_flow_obj(payload["flow"])

        self.last_arp_received = time.monotonic()

        if "request" in flow.operation:
            self.check_arp_scan(payload["profileid"], payload["twid"], flow)
            self.check_dstip_outside_localnet(payload["twid"], flow)

        elif "reply" in flow.operation:
            network_id, _, _ = self._get_network_info(
                flow.interface, float(flow.starttime)
            )
            self.scan_detector.note_that_a_requested_ip_was_answered(
                flow, network_id
            )
            if self.check_if_gratutitous_arp(flow):
                self.detect_mitm_arp_attack(payload["twid"], flow)
            self.detect_unsolicited_arp(payload["twid"], flow)

    def _handle_new_msgs(
        self, channel: str, handler: Callable[[dict], None]
    ) -> None:
        """
        Handles the waiting msgs of a channel, a limited number per call
        so a busy channel can't keep the other one waiting.

        Parameters:
            channel: the channel to read from.
            handler: the function to call with each msg.
        """
        for _ in range(MAX_MSGS_PER_LOOP):
            msg = self.get_msg(channel)
            if not msg:
                break
            try:
                handler(msg)
            except (KeyError, ValueError, TypeError):
                # skip the msgs that can't be parsed
                continue

    def main(self) -> None:
        """
        Handles the new connections and ARP packets, then does the
        periodic work of scan detection.
        """
        self.clear_arp_logfile()
        self._handle_new_msgs("new_flow", self._learn_from_new_flow)
        self._handle_new_msgs("new_arp", self._handle_new_arp)
        self._run_scan_maintenance()

    def shutdown_gracefully(self) -> None:
        """
        Reports the bursts that are still waiting, saves the contacts and
        closes their file.
        """
        try:
            self._run_scan_maintenance(force=True)
        finally:
            if self.history_store is not None:
                self.history_store.close()
                self.history_store = None
