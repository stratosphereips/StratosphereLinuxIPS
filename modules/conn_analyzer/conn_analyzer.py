# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import asyncio
import bisect
import contextlib
import ipaddress
import json
import math
import time
from collections import OrderedDict
from threading import Lock
from typing import Tuple, List, Dict, Any
import validators

from modules.conn_analyzer.device_ip_change_tracker import (
    DeviceIPChangeTracker,
)
from modules.conn_analyzer.set_evidence import SetEvidenceHelper
from modules.flow_alerts.utils import (
    SPECIAL_IPV4,
    check_if_src_or_dstip_outside_localnet,
    is_interface_timeout_reached as has_interface_timeout_reached,
    should_check_different_localnet,
    should_ignore_dns_or_dhcpv6_flow,
    get_network_state_for_flow,
    is_official_dns_server,
)
from slips_files.common.abstracts.iasync_module import IAsyncModule
from slips_files.common.parsers.config_parser import ConfigParser
from slips_files.common.slips_utils import utils
from slips_files.common.flow_classifier import FlowClassifier
from slips_files.common.input_type import InputType
from slips_files.common.flow_direction import is_tcp_initiator_known
from slips_files.common.mac import classify_mac
from slips_files.core.helpers.whitelist.whitelist import Whitelist
from slips_files.core.structures.evidence import is_icmp_protocol

NOT_ESTAB = "Not Established"
ESTAB = "Established"

IPV4_BROADCAST_TO_ALL = ipaddress.IPv4Address("255.255.255.255")
SECONDS_TO_CACHE_INTERFACE_NETWORKS = 5
# the ports apps pick on the fly, as defined by IANA
FIRST_DYNAMIC_PORT = 49152
LAST_PORT = 65535
MAX_WORKING_DNS_SERVERS = 4096
# how long a dns reply keeps its server trusted as a working one
SECONDS_TO_TRUST_DNS_SERVER = 24 * 60 * 60


class ConnAnalyzer(IAsyncModule):
    name = "conn_analyzer"
    description = (
        "Analyzes conn flows: long connections, unknown ports, data "
        "exfiltration, connections without DNS resolution, etc."
    )
    authors = ["Kamila Babayeva", "Sebastian Garcia", "Alya Gomaa"]

    def init(self):
        self.whitelist = Whitelist(self.logger, self.db, self.bloom_filters)
        self.set_evidence = SetEvidenceHelper(self.db)
        self.p2p_daddrs = {}
        # If 1 flow uploaded this amount of MBs or more,
        # slips will alert data upload
        self.flow_upload_threshold = 100
        self.read_configuration()
        # how much time to wait when running on interface before reporting
        # connections without DNS? Usually the computer resolved DNS
        # already, so we need to wait a little to report
        # In mins
        self.conn_without_dns_interface_wait_time = 30
        self.is_running_non_stop: bool = self.db.is_running_non_stop()
        self.classifier = FlowClassifier()
        self.our_ips: List[str] = utils.get_own_ips(
            ret="List", include_public=False
        )
        self.input_type: str = self.db.get_input_type()
        self.multiple_reconnection_attempts_threshold = 5
        # to avoid duplicate evidence
        self.conn_to_multiple_ports_tracker = {}
        self.ssl_recognized_flows: Dict[Tuple[str, str], List[float]] = {}
        self.ts_of_last_ssl_recognized_flows_cleanup = time.time()
        self.ssl_recognized_flows_lock = Lock()
        self.device_ip_change_tracker = DeviceIPChangeTracker(self.db)
        # {interface: (when it was read, network state, {cidr: network})}
        self.networks_of_each_interface: Dict[str, tuple] = {}
        self.working_dns_servers: OrderedDict[tuple[str, str], float] = (
            OrderedDict()
        )

    def read_configuration(self):
        conf = ConfigParser()
        self.long_connection_threshold = conf.long_connection_threshold()
        self.data_exfiltration_threshold = conf.data_exfiltration_threshold()
        self.data_exfiltration_threshold = conf.data_exfiltration_threshold()
        self.client_ips: List[str] = conf.client_ips()

    def subscribe_to_channels(self):
        self.c1 = self.db.subscribe("new_flow")
        self.c2 = self.db.subscribe("tw_closed")
        self.c3 = self.db.subscribe("new_dns")
        self.channels = {
            "new_flow": self.c1,
            "tw_closed": self.c2,
            "new_dns": self.c3,
        }

    def pre_main(self):
        utils.drop_root_privs_permanently()

    async def shutdown_gracefully(self):
        """wait for all the tasks created by self.create_task()"""
        await asyncio.gather(*self.tasks, return_exceptions=True)

    def check_long_connection(self, twid: str, flow: Any) -> bool | None:
        """
        alerts on connections that lasted longer than the threshold.
        icmp, broadcast and multicast traffic is never reported.

        Parameters:
            twid: the timewindow of the flow.
            flow: the connection to check.

        Returns:
            True if evidence was set, False if the flow is below the
            threshold, None if the flow isn't checked.
        """
        if is_icmp_protocol(getattr(flow, "proto", None)):
            return None
        try:
            flow.dur = float(flow.dur)
        except TypeError:
            return

        # If duration is above threshold, we should set an evidence
        if flow.dur > self.long_connection_threshold:
            if self.is_broadcast_or_multicast_flow(flow):
                return None
            self.set_evidence.long_connection(twid, flow)
            return True
        return False

    def is_p2p(self, flow):
        """
        P2P is defined as following : proto is udp, port numbers are higher
        than 30000 at least 5 connections to different daddrs
        OR trying to connct to 1 ip on more than 5 unkown 30000+/udp ports
        """
        if flow.proto.lower() == "udp" and int(flow.dport) > 30000:
            try:
                # trying to connct to 1 ip on more than 5 unknown ports
                if self.p2p_daddrs[flow.daddr] >= 6:
                    return True
                self.p2p_daddrs[flow.daddr] = self.p2p_daddrs[flow.daddr] + 1
                # now check if we have more than 4 different dst ips
            except KeyError:
                # first time seeing this daddr
                self.p2p_daddrs[flow.daddr] = 1

            if len(self.p2p_daddrs) >= 5:
                # this is another connection on port 3000+/udp and
                # we already have 5 of them, so probably p2p
                return True
        return False

    def port_belongs_to_an_org(self, daddr, portproto, profileid):
        """
        Checks whether the given port and daddr are known to be used by a
        specific organization or not
        and returns true if the daddr belongs to the same org as the port
        - This function says that the port belongs to an org if:
        1. we have its info in ports_used_by_specific_orgs.csv

        - and considers the IP belongs to an org if any of the below:
        1. both saddr and daddr have the MAC vendor for this org e.g. Apple
        2. daddr belongs to the range specified in the
        ports_used_by_specific_orgs.csv
        3. if the SNI, hostname, rDNS, ASN of this ip belong to this org
        4. match the IPs to orgs that slips has info about (apple, fb,
        google,etc.)
        """
        organization_info = self.db.get_organization_of_port(portproto)
        if not organization_info:
            # consider this port as unknown, it doesn't belong to any org
            return False
        # there's an organization that's known to use this port,
        # check if the daddr belongs to the range of this org
        organization_info = json.loads(organization_info)
        # get the organization ip or range
        org_ips: list = organization_info["ip"]

        if daddr in org_ips:
            # it's an ip and it belongs to this org, consider the port as known
            return True

        # TODO this is really slow!
        for ip in org_ips:
            # is any of them a range?
            with contextlib.suppress(ValueError):
                # we have the org range in our database, check if the daddr
                # belongs to this range
                if ipaddress.ip_address(daddr) in ipaddress.ip_network(ip):
                    # it does, consider the port as known
                    return True

        # we reach here if the ip in the csv file is set to ""
        # check the source and dst mac address vendors
        src_mac_vendor = self.db.get_mac_vendor_from_profile(profileid) or ""
        dst_mac_vendor = (
            self.db.get_mac_vendor_from_profile(f"profile_{daddr}") or ""
        )
        # get the list of all orgs known to use this port and proto
        for org_name in organization_info["org_name"]:
            org_name = org_name.lower()
            if (
                org_name in src_mac_vendor.lower()
                and org_name in dst_mac_vendor.lower()
            ):
                return True

            # check if the SNI, hostname, rDNS of this ip belong to org_name
            ip_identification: Dict[str, str] = self.db.get_ip_identification(
                daddr, get_ti_data=False
            )
            ip_identification = utils.get_ip_identification_as_str(
                ip_identification
            )
            if org_name in ip_identification.lower():
                return True

            # if it's an org that slips has info about (apple, fb, google,etc.),
            # check if the daddr belongs to it
            if bool(self.whitelist.org_analyzer.is_ip_in_org(daddr, org_name)):
                return True

        return False

    def check_unknown_port(
        self, profileid: str, twid: str, flow: Any
    ) -> bool | None:
        """
        alerts on connections to ports we know no service for.
        port scanners are still checked for the connections that worked.

        Parameters:
            profileid: profile of the source IP.
            twid: the timewindow of the flow.
            flow: the connection, with its interpreted_state set.

        Returns:
            True if evidence was set, False or None otherwise.
        """
        if not is_tcp_initiator_known(
            flow.proto, getattr(flow, "history", None)
        ):
            return False

        if self.is_broadcast_or_multicast_flow(flow):
            return

        if not flow.dport:
            return

        if "unknown_transport" in flow.proto:
            # the protocol is unrecognized by zeek. not tcp or udp.
            return

        is_established = getattr(flow, "interpreted_state", "") == ESTAB
        if not is_established and self.db.is_a_port_scanner(flow.saddr, twid):
            # the port scan evidence already covers the failed probes
            return False

        proto = str(flow.proto or "").lower()
        portproto = f"{flow.dport}/{proto}"
        if self.db.get_port_info(portproto):
            # it's a known port
            return False

        # we don't have port info in our database
        # is it a port that is known to be used by
        # a specific organization?
        if self.port_belongs_to_an_org(flow.daddr, portproto, profileid):
            return False

        if self.is_local_apple_peer_flow(flow):
            return False

        if (
            "icmp" not in proto
            and not self.db.is_p2p_related_flow(
                flow.saddr, flow.sport, flow.daddr, flow.dport, flow.proto
            )
            and not self.db.is_ftp_port(flow.dport)
        ):
            # we don't have info about this port
            self.set_evidence.unknown_port(twid, flow)
            return True

    @staticmethod
    def _parse_flow_ips(
        flow: Any,
    ) -> List[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        """
        Parameters:
            flow: the flow with a source and destination address.

        Returns:
            the 2 addresses as ip objects, skipping what isn't an IP.
        """
        ip_objs = []
        for ip in (flow.saddr, flow.daddr):
            try:
                ip_objs.append(ipaddress.ip_address(ip))
            except ValueError:
                continue
        return ip_objs

    def _get_networks_of_interface(
        self, interface: str
    ) -> Tuple[float, dict | None, Dict[str, Any]]:
        """
        reads the local networks of the interface, and keeps them for a few
        seconds so we don't ask the db for every flow.

        Parameters:
            interface: the interface the flow was captured on.

        Returns:
            (when it was read, the network state or None when there is no
            history, {cidr: parsed network}).
        """
        now = time.monotonic()
        cached = self.networks_of_each_interface.get(interface)
        if cached and now - cached[0] < SECONDS_TO_CACHE_INTERFACE_NETWORKS:
            return cached

        network_state = self.db.get_network_state(interface)
        if isinstance(network_state, dict):
            cidrs = [
                state_snapshot.get("local_network", "")
                for state_snapshot in [
                    *network_state.get("history", []),
                    network_state,
                ]
            ]
        else:
            network_state = None
            cidrs = [self.db.get_local_network(interface)]

        networks = {}
        for cidr in cidrs:
            try:
                networks[cidr] = ipaddress.ip_network(cidr, strict=False)
            except (TypeError, ValueError):
                continue

        cached = (now, network_state, networks)
        self.networks_of_each_interface[interface] = cached
        return cached

    def _get_parsed_local_network_for_flow(
        self, flow: Any, interface: str
    ) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
        """
        Parameters:
            flow: the flow, its start time selects the network.
            interface: the interface the flow was captured on.

        Returns:
            the local network used when the flow was captured, or None.
        """
        _, network_state, networks = self._get_networks_of_interface(interface)
        if not isinstance(network_state, dict):
            return next(iter(networks.values()), None)

        state_at_capture = get_network_state_for_flow(
            self.db, flow, network_state
        )
        if not state_at_capture:
            return None
        return networks.get(state_at_capture.get("local_network", ""))

    def is_broadcast_or_multicast_flow(self, flow: Any) -> bool:
        """
        tells if the flow was sent to a group of devices, not to one.
        the subnet is needed because not every IP ending in .255 is a
        broadcast address.

        Parameters:
            flow: the flow with addresses, MACs, start time and interface.

        Returns:
            True for multicast IPs, group destination MACs and IPv4
            broadcasts.
        """
        if classify_mac(getattr(flow, "dmac", None)) in {
            "broadcast",
            "multicast",
        }:
            return True

        ip_objs = self._parse_flow_ips(flow)
        if any(
            ip_obj.is_multicast or ip_obj == IPV4_BROADCAST_TO_ALL
            for ip_obj in ip_objs
        ):
            return True

        ipv4_objs = [
            ip_obj
            for ip_obj in ip_objs
            if isinstance(ip_obj, ipaddress.IPv4Address)
        ]
        interface = str(getattr(flow, "interface", "") or "")
        if not ipv4_objs or not interface:
            return False

        local_network = self._get_parsed_local_network_for_flow(
            flow, interface
        )
        if not isinstance(local_network, ipaddress.IPv4Network):
            return False
        # /31 and /32 have no broadcast address
        return local_network.prefixlen < 31 and any(
            ip_obj == local_network.broadcast_address for ip_obj in ipv4_objs
        )

    @staticmethod
    def _is_udp_to_dynamic_port(flow: Any) -> bool:
        """
        Parameters:
            flow: the flow's protocol and destination port are checked.
        """
        if str(flow.proto).lower() != "udp":
            return False
        try:
            dport = int(flow.dport)
        except (TypeError, ValueError):
            return False
        return FIRST_DYNAMIC_PORT <= dport <= LAST_PORT

    def _is_direct_local_flow_from_this_computer(
        self, flow: Any, dst_mac: str
    ) -> bool:
        """
        direct means both IPs are in our local network and the packets don't
        go through the router.

        Parameters:
            flow: the flow with addresses, start time and interface.
            dst_mac: lowercase destination MAC of the flow.
        """
        network_state = get_network_state_for_flow(self.db, flow)
        if not network_state or flow.saddr != network_state.get("host_ip"):
            return False
        try:
            local_network = ipaddress.ip_network(
                network_state["local_network"], strict=False
            )
            if (
                ipaddress.ip_address(flow.saddr) not in local_network
                or ipaddress.ip_address(flow.daddr) not in local_network
            ):
                return False
        except (KeyError, ValueError):
            return False
        router_mac = str(network_state.get("gateway_mac") or "").lower()
        return dst_mac != router_mac

    @staticmethod
    def _are_apple_macs(*macs: str) -> bool:
        """
        Parameters:
            macs: the MAC addresses to look up.

        Returns:
            True if the vendor of every MAC is Apple.
        """
        try:
            vendors = [
                utils.get_mac_vendor_from_mac_addr(mac) or "" for mac in macs
            ]
        except OSError:
            return False
        return all("apple" in vendor.lower() for vendor in vendors)

    def is_local_apple_peer_flow(self, flow: Any) -> bool:
        """
        apple devices talk to each other directly on random high udp ports,
        we don't want an unknown port evidence for that.

        Parameters:
            flow: the flow with IPs, ports, MACs and interface.

        Returns:
            True if this computer sent it directly to another apple device
            on the local network, and it's an apple device too.
        """
        if not self._is_udp_to_dynamic_port(flow):
            return False

        src_mac = str(getattr(flow, "smac", "") or "").lower()
        dst_mac = str(getattr(flow, "dmac", "") or "").lower()
        if not src_mac or not dst_mac or src_mac == dst_mac:
            return False

        if not self._is_direct_local_flow_from_this_computer(flow, dst_mac):
            return False
        return self._are_apple_macs(src_mac, dst_mac)

    def is_telnet(self, flow) -> bool:
        try:
            dport = int(flow.dport)
        except ValueError:
            # binetflow icmp ports are hex strings
            return False

        telnet_ports = (23, 2323)
        return dport in telnet_ports and flow.proto.lower() == "tcp"

    def check_multiple_telnet_reconnection_attempts(
        self, profileid, twid, flow
    ):
        if not is_tcp_initiator_known(
            flow.proto, getattr(flow, "history", None)
        ):
            return
        if flow.interpreted_state != NOT_ESTAB:
            return

        if not self.is_telnet(flow):
            return

        key = f"{flow.saddr}-{flow.daddr}-telnet"
        # add this conn to the stored number of reconnections
        current_reconnections = self.db.get_reconnections_for_tw(
            profileid, twid
        )
        try:
            reconnections, uids = current_reconnections[key]
            reconnections += 1
            uids.append(flow.uid)
            current_reconnections[key] = (reconnections, uids)
        except KeyError:
            current_reconnections[key] = (1, [flow.uid])
            reconnections = 1

        if reconnections < 4:
            # update the reconnections ctr in the db
            self.db.set_reconnections(profileid, twid, current_reconnections)
            return

        self.set_evidence.multiple_telnet_reconnection_attempts(
            twid, flow, reconnections, current_reconnections[key][1]
        )

        # reset the reconnection attempts of this src->dst since an evidence
        # is set
        current_reconnections[key] = (0, [])

        self.db.set_reconnections(profileid, twid, current_reconnections)

    def check_multiple_reconnection_attempts(self, profileid, twid, flow):
        """
        Alerts when 5+ reconnection attempts from the same source IP to
        the same destination IP occurs
        """
        if not is_tcp_initiator_known(
            flow.proto, getattr(flow, "history", None)
        ):
            return
        if flow.state != "REJ":
            return

        key = f"{flow.saddr}-{flow.daddr}-{flow.dport}"

        # add this conn to the stored number of reconnections
        current_reconnections = self.db.get_reconnections_for_tw(
            profileid, twid
        )

        try:
            reconnections, uids = current_reconnections[key]
            reconnections += 1
            uids.append(flow.uid)
        except KeyError:
            uids = [flow.uid]
            reconnections = 1

        current_reconnections[key] = (reconnections, uids)
        if reconnections < self.multiple_reconnection_attempts_threshold:
            self.db.set_reconnections(profileid, twid, current_reconnections)
            return

        self.set_evidence.multiple_reconnection_attempts(
            twid, flow, reconnections, uids
        )
        # reset the reconnection counter of this src->dst
        current_reconnections[key] = (0, [])

        self.db.set_reconnections(profileid, twid, current_reconnections)

    def is_ignored_ip_data_upload(self, ip, interface: str):
        """
        Ignore the IPs that we shouldn't alert about
        """

        ip_obj = ipaddress.ip_address(ip)
        interface = interface or self.db.get_wifi_interface()
        if (
            ip == self.db.get_gateway_ip(interface)
            or ip_obj.is_multicast
            or ip_obj.is_link_local
            or ip_obj.is_reserved
        ):
            return True

        return False

    def get_sent_bytes(
        self, all_flows: Dict[str, dict]
    ) -> Dict[str, Tuple[int, List[str], str]]:
        """
        Returns a dict of sent bytes to all ips in the all_flows dict
         {
            contacted_ip: (
                sum_of_mbs_sent,
                [uids],
                last_ts_of_flow_containging_this_contacted_ip
            )
        }
        """
        bytes_sent = {}
        for uid, flow in all_flows.items():
            daddr = flow["daddr"]
            sbytes: int = int(flow.get("sbytes", 0))
            ts: str = flow.get("starttime", "")
            interface: str = flow.get("interface", "")

            if self.is_ignored_ip_data_upload(daddr, interface) or not sbytes:
                continue

            if daddr in bytes_sent:
                mbs_sent, uids, _ = bytes_sent[daddr]
                mbs_sent += int(sbytes)
                uids.append(uid)
                bytes_sent[daddr] = (mbs_sent, uids, ts)
            else:
                bytes_sent[daddr] = (sbytes, [uid], ts)

        return bytes_sent

    def detect_data_upload_in_twid(self, profileid: str, twid: str) -> None:
        """
        alerts if too many bytes were uploaded to one IP in this timewindow.
        only the flows of the closed timewindow are counted.

        Parameters:
            profileid: profile of the source IP.
            twid: the timewindow that just closed.
        """
        all_flows: Dict[str, dict] = self.db.get_all_flows_in_profileid_twid(
            profileid, twid
        )
        if not all_flows:
            return

        bytes_sent: Dict[str, Tuple[int, List[str], str]]
        bytes_sent = self.get_sent_bytes(all_flows)

        for ip, ip_info in bytes_sent.items():
            ip_info: Tuple[int, List[str], str]
            bytes_uploaded, uids, ts = ip_info
            mbs_uploaded = utils.convert_to_mb(bytes_uploaded)
            if mbs_uploaded < self.data_exfiltration_threshold:
                continue

            self.set_evidence.data_exfiltration(
                ip, mbs_uploaded, profileid, twid, uids, ts
            )

    def _parse_closed_tw_message(self, msg: dict) -> Tuple[str, str] | None:
        """
        Extract the profileid and twid from a tw_closed pub/sub message.

        Parameters:
        msg: Redis pub/sub message for the tw_closed channel.

        Return:
        Tuple[str, str] | None: Normalized (profileid, twid) or None if the
        payload is invalid.
        """
        payload = utils.get_msg_payload(msg)

        if isinstance(payload, dict):
            payload = payload.get("text")

        if isinstance(payload, str):
            payload = payload.strip()

            # Some callers may accidentally pass the serialized pub/sub
            # envelope instead of its text payload.
            if payload.startswith("{"):
                with contextlib.suppress(
                    json.decoder.JSONDecodeError, TypeError
                ):
                    decoded_payload = json.loads(payload)
                    if isinstance(decoded_payload, dict):
                        payload = decoded_payload.get("text", payload)

        if not isinstance(payload, str):
            return None

        profileid, _, twid = payload.rpartition("_")
        if not profileid.startswith("profile_") or not twid.startswith(
            "timewindow"
        ):
            return None

        return profileid, twid

    @staticmethod
    def _is_it_ok_for_ip_to_change(ip) -> bool:
        """Devices send flow as/to these ips all the time, the're not
        suspicious not need to detect them."""
        # its ok to change ips from a link local ip to another private ip
        return ip in SPECIAL_IPV4 or ipaddress.ip_address(ip).is_link_local

    def _is_device_ip_change_candidate(self, flow: Any) -> bool:
        """
        Parameters:
            flow: the flow's type, source MAC and source IP are checked.

        Returns:
            True for conn flows with a real device MAC and a private IPv4
            source that isn't expected to change.
        """
        if "conn" not in flow.type_:
            return False

        if classify_mac(flow.smac) not in {
            "locally_administered",
            "universally_administered",
        }:
            return False

        saddr_obj = ipaddress.ip_address(flow.saddr)
        if not (
            validators.ipv4(flow.saddr) and utils.is_private_ip(saddr_obj)
        ):
            return False

        return not self._is_it_ok_for_ip_to_change(flow.saddr)

    def _is_flow_from_gateway(self, flow: Any) -> bool:
        """
        Parameters:
            flow: the flow's source MAC and IP are compared with the router
                that was used when it was captured.
        """
        network_state = get_network_state_for_flow(self.db, flow)
        if network_state:
            gateway_mac = network_state.get("gateway_mac")
            gateway_ip = network_state.get("gateway_ip")
        else:
            gateway_mac = self.db.get_gateway_mac(flow.interface)
            gateway_ip = self.db.get_gateway_ip(flow.interface)

        return (
            flow.smac.lower() == str(gateway_mac or "").lower()
            or flow.saddr == gateway_ip
        )

    def _get_known_private_ipv4_of_mac(self, mac: str) -> str:
        """
        the db may also have the ipv6 addresses of this MAC. a device can
        have several of them, so only ipv4 is compared.

        Parameters:
            mac: the source MAC of the flow.

        Returns:
            the first private ipv4 stored for the MAC, or an empty string.
        """
        stored_ips = self.db.get_ip_of_mac(mac)
        if not stored_ips:
            return ""

        for ip in json.loads(stored_ips):
            if (
                validators.ipv4(ip)
                and utils.is_private_ip(ip)
                and not self._is_it_ok_for_ip_to_change(ip)
            ):
                return ip
        return ""

    def check_device_changing_ips(self, twid: str, flow: Any) -> None:
        """
        alerts when a private source IP uses the MAC of another private IP.
        on an interface, only IPs of the same network visit are compared.

        Parameters:
            twid: the timewindow of the flow.
            flow: the connection with its source IP and MAC.
        """
        if not self._is_device_ip_change_candidate(flow):
            return

        if self.input_type == InputType.INTERFACE:
            tracker = self.device_ip_change_tracker
            handled, old_ip = tracker.find_previous_ip_on_this_network(flow)
            if handled:
                if old_ip:
                    self.set_evidence.device_changing_ips(twid, flow, old_ip)
                return

        # only check the first time we see this source IP
        if self.db.was_ip_seen_in_connlog_before(flow.saddr):
            return
        self.db.mark_srcip_as_seen_in_connlog(flow.saddr)

        if self._is_flow_from_gateway(flow):
            return

        old_ip = self._get_known_private_ipv4_of_mac(flow.smac)
        if old_ip and old_ip != flow.saddr:
            self.set_evidence.device_changing_ips(twid, flow, old_ip)

    def check_data_upload(self, profileid, twid, flow):
        """
        Set evidence when 1 flow is sending >= the flow_upload_threshold bytes
        """
        if (
            not flow.daddr
            or self.is_ignored_ip_data_upload(flow.daddr, flow.interface)
            or not flow.sbytes
        ):
            return False

        src_mbs = utils.convert_to_mb(int(flow.sbytes))
        if src_mbs >= self.flow_upload_threshold:
            self.set_evidence.data_exfiltration(
                flow.daddr,
                src_mbs,
                profileid,
                twid,
                [flow.uid],
                flow.starttime,
            )
            return True
        return False

    def check_tor_exit_node(self, twid: str, flow: Any) -> bool:
        """
        Check whether the destination IP is a known Tor exit node.

        Parameters:
        twid: Time window ID.
        flow: Connection flow to check.

        Return:
        bool: True when Tor exit node evidence is set.
        """
        if not flow.daddr:
            return False

        if not self.db.is_tor_node(flow.daddr):
            return False

        self.set_evidence.tor_exit_node(twid, flow)
        return True

    def remember_working_dns_server(self, flow: Any) -> bool:
        """
        remembers the server of every dns query that got an answer, so we
        don't report connections to it as connections without dns.

        Parameters:
            flow: a dns.log flow with a response code.

        Returns:
            True if the server was saved.
        """
        if (
            flow.type_ != "dns"
            or str(flow.dport) != "53"
            or flow.proto.lower() not in {"tcp", "udp"}
            or flow.rcode_name not in {"NOERROR", "NXDOMAIN"}
        ):
            return False
        try:
            server = ipaddress.ip_address(flow.daddr)
            reply_time = float(flow.starttime)
            if (
                server.is_multicast
                or server.is_unspecified
                or not math.isfinite(reply_time)
                or reply_time < 0
            ):
                return False
        except (ValueError, TypeError):
            return False
        interface_and_server = (flow.interface, str(server))
        self.working_dns_servers[interface_and_server] = max(
            reply_time,
            self.working_dns_servers.get(interface_and_server, reply_time),
        )
        self.working_dns_servers.move_to_end(interface_and_server)
        while len(self.working_dns_servers) > MAX_WORKING_DNS_SERVERS:
            self.working_dns_servers.popitem(last=False)
        return True

    def is_working_dns_connection(self, flow: Any) -> bool:
        """
        zeek doesn't label every connection to a dns server as dns, so we
        also check the servers we know.

        Parameters:
            flow: the connection being checked for a missing dns lookup.

        Returns:
            True if it goes to port 53 of a configured server, or of one that
            answered a query within a day of this flow.
        """
        if str(flow.dport) != "53" or flow.proto.lower() not in {"tcp", "udp"}:
            return False
        interface_and_server = (flow.interface, flow.daddr)
        last_reply_time = self.working_dns_servers.get(interface_and_server)
        if last_reply_time is not None:
            try:
                flow_time = float(flow.starttime)
                if (
                    math.isfinite(flow_time)
                    and abs(flow_time - last_reply_time)
                    <= SECONDS_TO_TRUST_DNS_SERVER
                ):
                    self.working_dns_servers.move_to_end(interface_and_server)
                    return True
            except (ValueError, TypeError):
                pass
        return is_official_dns_server(self.db, flow, "dstip")

    def should_ignore_conn_without_dns(self, flow: Any) -> bool:
        """
        checks for the cases that we should ignore the connection without dns
        """
        return (
            flow.type_ != "conn"
            or not is_tcp_initiator_known(
                flow.proto, getattr(flow, "history", None)
            )
            or flow.appproto in ("dns", "icmp")
            or self.is_working_dns_connection(flow)
            or utils.is_ignored_ip(flow.daddr)
            or self.db.is_dhcp_server(flow.daddr)
            # if the daddr is a client ip, it means that this is a conn
            # from the internet to our ip, the dns res was probably
            # made on their side before connecting to us,
            # so we shouldn't be doing this detection on this ip
            or utils.is_ip_in_client_ips(flow.daddr, self.client_ips)
            # because there's no dns.log to know if the dns was made
            or self.input_type == InputType.ZEEK_LOG_FILE
            or self.db.is_doh_server(flow.daddr)
            # connection without dns in case of an interface,
            # should only be detected from the srcip of this device,
            # not all ips, to avoid so many alerts of this type when port scanning
            or (
                self.is_running_non_stop
                and flow.saddr not in self.our_ips
                and flow.saddr != self.db.get_host_ip(flow.interface)
            )
        )

    def check_if_resolution_was_made_by_different_version(
        self, profileid, daddr
    ):
        """
        Sometimes the same computer makes dns requests using its ipv4 and
        ipv6 address, check if this is the case
        """
        # get the other ip version of this computer
        other_ip = self.db.get_the_other_ip_version(profileid)
        if other_ip:
            other_ip = json.loads(other_ip)
        # get the domain of this ip
        dns_resolution = self.db.get_dns_resolution(daddr)

        try:
            if other_ip and other_ip in dns_resolution.get("resolved-by", []):
                return True
        except AttributeError:
            # It can be that the dns_resolution sometimes gives back a
            # list and gets this error
            pass
        return False

    async def check_connection_without_dns_resolution(
        self, profileid, twid, flow
    ) -> bool:
        """
        Checks if there's a connection to a dstip that has no cached DNS
        answer
        """
        if self.should_ignore_conn_without_dns(flow):
            return False

        if not has_interface_timeout_reached(
            self.db,
            self.is_running_non_stop,
            self.conn_without_dns_interface_wait_time,
        ):
            # To avoid false positives in case of an interface
            # don't alert ConnectionWithoutDNS until 30 minutes has passed after
            # starting slips because the dns may have happened before starting slips
            return False

        # search 24hs back for a dns resolution
        if self.db.is_ip_resolved(flow.daddr, 24):
            return False

        # There is no DNS resolution, but it can be that Slips is
        # still reading it from the files.
        # To give time to Slips to read all the files and get all the flows
        # don't alert a Connection Without DNS until 15 seconds has passed
        # in real time from the time of this checking.
        await asyncio.sleep(15)
        if self.should_ignore_conn_without_dns(flow) or self.db.is_ip_resolved(
            flow.daddr, 24
        ):
            return False

        # Reaching here means we already waited 15 seconds for the dns
        # to arrive after the connection was checked, but still no dns
        # resolution for it.

        # Sometimes the same computer makes requests using
        # its ipv4 and ipv6 address, check if this is the case
        if self.check_if_resolution_was_made_by_different_version(
            profileid, flow.daddr
        ):
            return False

        if self.is_well_known_org(flow.daddr):
            # if the SNI or rDNS of the IP matches a
            # well-known org, then this is a FP
            return False

        self.set_evidence.conn_without_dns(twid, flow)
        return True

    def check_conn_to_port_0(self, profileid, twid, flow):
        """
        Alerts on connections to or from port 0 using protocols other than
        igmp, icmp
        """
        if flow.proto.lower() in ("igmp", "icmp", "ipv6-icmp", "arp"):
            return

        if ipaddress.ip_address(flow.daddr).is_multicast:
            # igmp
            return

        try:
            flow.sport = int(flow.sport)
            flow.dport = int(flow.dport)
        except ValueError:
            return

        if flow.sport != 0 and flow.dport != 0:
            return

        attacker = flow.saddr if flow.sport == 0 else flow.daddr
        victim = flow.saddr if attacker == flow.daddr else flow.daddr
        self.set_evidence.port_0_connection(
            profileid, twid, flow, victim, attacker
        )

    def detect_connection_to_multiple_ports(self, profileid, twid, flow):
        if not is_tcp_initiator_known(
            flow.proto, getattr(flow, "history", None)
        ):
            return
        if flow.proto != "tcp" or flow.interpreted_state != ESTAB:
            return

        dport_name = flow.appproto
        if not dport_name:
            dport_name = self.db.get_port_info(f"{flow.dport}/{flow.proto}")

        if dport_name:
            # dport is known, we are considering only unknown services
            return

        profile_ip = profileid.split("_")[-1]

        if profile_ip == flow.saddr:
            src_ip, other_ip = profile_ip, flow.daddr
            attacker, victim = profile_ip, flow.daddr
            profile_key = profileid

        elif profile_ip == flow.daddr:
            # happens if direction_analysis = "all"
            src_ip, other_ip = flow.daddr, flow.saddr
            attacker, victim = flow.daddr, profile_ip
            profile_key = f"profile_{flow.daddr}"
        else:
            return

        if not self.db.is_there_estab_tcp_flows(src_ip, other_ip, twid):
            return

        rows = list(self.db.get_dstports_of_flows(profile_key, other_ip, twid))
        if len(rows) <= 1:
            return

        dstports, uids = zip(*rows)

        # avoid setting more than one evidence reporting the same exact ports
        cache_key = f"{profileid}_{twid}"
        if len(uids) > self.conn_to_multiple_ports_tracker.get(cache_key, 0):
            self.set_evidence.connection_to_multiple_ports(
                profileid,
                twid,
                flow,
                victim,
                attacker,
                list(dstports),
                list(uids),
            )
            self.conn_to_multiple_ports_tracker[cache_key] = len(uids)

    def is_well_known_org(self, ip):
        """get the SNI, ASN, and  rDNS of the IP to check if it belongs
        to a well-known org"""

        sni = self.db.get_ip_info(ip, "SNI") or False
        try:
            if isinstance(sni, list):
                # SNI is a list of dicts, each dict contains the
                # 'server_name' and 'port'
                sni = sni[0]
                if sni in (None, ""):
                    sni = False
                elif isinstance(sni, dict):
                    sni = sni.get("server_name", False)
        except (KeyError, TypeError):
            # No SNI data for this ip
            sni = False

        rdns = self.db.get_ip_info(ip, "reverse_dns") or False

        flow_domains = [rdns, sni]
        for org in utils.supported_orgs:
            for domain in flow_domains:
                if self.whitelist.org_analyzer.is_ip_asn_in_org_asn(ip, org):
                    return True

                # we have the rdns or sni of this flow , now check
                if domain and self.whitelist.org_analyzer.is_domain_in_org(
                    domain, org
                ):
                    return True

                # check if the ip belongs to the range of a well known org
                # (fb, twitter, microsoft, etc.)
                if self.whitelist.org_analyzer.is_ip_in_org(ip, org):
                    return True
            return False

    def should_check_diff_localnet(self, flow: Any) -> bool:
        """
        returns true when it's a non-dns flow where
        1. both ips are private
        2. the flow is from a public ip -> a private ip
        """
        return should_check_different_localnet(flow, skip_dns_flows=True)

    def check_different_localnet_usage(self, twid: str, flow: Any) -> None:
        """
        alerts when a connection uses a private IP that doesn't belong to our
        local network, e.g. we are on 192.168.1.0/24 and see 10.0.0.1.
        both IPs are checked at once, so each host gets one evidence.

        Parameters:
            twid: the timewindow of the flow.
            flow: the connection to check.
        """
        if not is_tcp_initiator_known(
            flow.proto, getattr(flow, "history", None)
        ):
            return
        if not self.should_check_diff_localnet(flow):
            return

        local_network, sides_outside = check_if_src_or_dstip_outside_localnet(
            self.db, flow
        )
        if not sides_outside:
            return

        self.set_evidence.different_localnet_usage(
            twid,
            flow,
            ip_outside_localnet=sides_outside,
            local_network=local_network,
        )

    @staticmethod
    def _is_mdns_flow(flow: Any) -> bool:
        """
        Parameters:
            flow: the flow's protocol and ports are checked.
        """
        return str(flow.proto).lower() == "udp" and "5353" in {
            str(flow.sport),
            str(flow.dport),
        }

    def check_connection_to_local_ip(self, twid, flow):
        """
        Alerts when there's a connection from a private IP to another
        private IP except for expected discovery, DNS, and DHCP traffic.
        """

        if not is_tcp_initiator_known(
            flow.proto, getattr(flow, "history", None)
        ):
            return

        if flow.proto.lower() in {"icmp", "icmp6", "icmpv6"}:
            return

        if self.is_broadcast_or_multicast_flow(flow):
            return

        # mDNS is also sent straight to one device, not only to its group
        if self._is_mdns_flow(flow):
            return

        def is_dhcp_conn(flow):
            # Bootstrap protocol server. Used by DHCP servers to communicate
            # addressing information to remote DHCP clients
            return (
                (flow.dport == 67 or flow.dport == 68)
                and flow.proto.lower() == "udp"
                and flow.daddr == self.db.get_gateway_ip(flow.interface)
            )

        with contextlib.suppress(ValueError):
            flow.dport = int(flow.dport)
        with contextlib.suppress(ValueError):
            flow.sport = int(flow.sport)

        if is_dhcp_conn(flow):
            # skip DHCP conns to avoid having tons of this evidence
            return

        if should_ignore_dns_or_dhcpv6_flow(self.db, flow):
            # skip DNS and DHCPv6 service traffic that matches the
            # detected local resolver behavior
            return

        # make sure the 2 ips are private
        if not (
            utils.is_private_ip(ipaddress.ip_address(flow.saddr))
            and utils.is_private_ip(ipaddress.ip_address(flow.daddr))
        ):
            return

        self.set_evidence.conn_to_private_ip(twid, flow)

    def cleanup_conn_to_multiple_ports_tracker(self, profile_tw: List[str]):
        """to avoid having useless keys in mem"""
        self.conn_to_multiple_ports_tracker.pop("_".join(profile_tw), None)

    def is_tcp_established_443_non_empty_flow(self, flow) -> bool:
        state = self.db.get_final_state_from_flags(flow.state, flow.pkts)
        return (
            str(flow.dport) == "443"
            and flow.proto.lower() == "tcp"
            and state == ESTAB
            and (flow.sbytes + flow.dbytes) != 0
        )

    def is_ssl_proto_recognized_by_zeek(self, flow) -> bool:
        """
        if the conn was an ssl conn recognized by zeek, the 'service'
        field aka appproto should be 'ssl''
        """
        return flow.appproto and str(flow.appproto.lower()) == "ssl"

    def search_ssl_recognized_flows_for_ts_range(
        self, flow, start, end
    ) -> List[float]:
        """
        Searches for a flow that matches the given flow in
        self.ssl_recognized_flows.

        given the start and end time, returns the timestamps within that
        range.

        2 flows match if they share the src and dst IPs
        """

        # Handle the case where the key might not exist
        try:
            sorted_timestamps_of_past_ssl_flows = self.ssl_recognized_flows[
                (flow.saddr, flow.daddr)
            ]
        except KeyError:
            return []

        # Find the left and right boundaries
        left_idx = bisect.bisect_left(
            sorted_timestamps_of_past_ssl_flows, start
        )
        right_idx = bisect.bisect_right(
            sorted_timestamps_of_past_ssl_flows, end
        )

        return sorted_timestamps_of_past_ssl_flows[left_idx:right_idx]

    def keep_track_of_ssl_flow(self, flow, key) -> None:
        """keeps track of the given ssl flow in ssl_recognized_flows"""
        # we're using locks here because this is a part of an asyncio
        # function and there's another garbage collector that may be
        # modifying the dict at the same time.
        self.ssl_recognized_flows_lock.acquire()
        try:
            ts_list = self.ssl_recognized_flows[key]
            # to store the ts sorted for faster lookups
            bisect.insort(ts_list, float(flow.starttime))
        except KeyError:
            self.ssl_recognized_flows[key] = [float(flow.starttime)]

        self.ssl_recognized_flows_lock.release()

    async def check_non_ssl_port_443_conns(
        self, twid, flow, timeout_reached=False
    ):
        """
        alerts on established connections on port 443 that are not HTTPS (ssl)
        This is how we do the detection.
        for every detected non ssl flow, we check 5 mins back for
        matching flows that were detected as ssl by zeek. if found,
        we discard the
        evidence. if not found, we check for future 5 mins of matching zeek
        flows  that were detected as ssl by zeek. if found, we dont set an
        evidence, if not found, we set an evidence
        :kwarg timeout_reached: did we wait 5 mins in future and in the
        past for the ssl of the given flow to arrive or not?
        """
        if not self.is_tcp_established_443_non_empty_flow(flow):
            # we're not interested in that flow
            return False
        if not is_tcp_initiator_known(
            flow.proto, getattr(flow, "history", None)
        ):
            return False

        # key for looking up matching ssl flows in ssl_recognized_flows
        key = (flow.saddr, flow.daddr)

        if self.is_ssl_proto_recognized_by_zeek(flow):
            # not a fp, thats a recognized ssl flow
            self.keep_track_of_ssl_flow(flow, key)
            return False

        flow.starttime = float(flow.starttime)

        # in seconds
        five_mins = 5 * 60

        # timeout reached indicates that we did search in the past once,
        # we need to srch in the future now
        if timeout_reached:
            # look in the future
            matching_ssl_flows: List[float] = (
                self.search_ssl_recognized_flows_for_ts_range(
                    flow, flow.starttime, flow.starttime + five_mins
                )
            )
        else:
            # look in the past
            matching_ssl_flows: List[float] = (
                self.search_ssl_recognized_flows_for_ts_range(
                    flow, flow.starttime - five_mins, flow.starttime
                )
            )

        if matching_ssl_flows:
            # awesome! discard evidence. FP dodged.
            # clear these timestamps as we dont need them anymore?
            return False

        # reaching here means we looked in the past 5 mins and
        # found no timestamps, did we look in the future 5 mins?
        if timeout_reached:
            # yes we did. set an evidence
            self.set_evidence.non_ssl_port_443_conn(twid, flow)
            return True

        # ts not reached
        # wait 5 mins real-time (to give slips time to
        # read more flows) maybe the recognized ssl arrives
        # within that time?
        await self.wait_for_new_flows_or_timeout(five_mins)
        # we can safely await here without blocking the main thread because
        # once the timeout is reached, this function will never sleep again,
        # it'll either set the evidence or discard it
        await self.check_non_ssl_port_443_conns(
            twid, flow, timeout_reached=True
        )
        return False

    async def wait_for_new_flows_or_timeout(self, timeout: float):
        """
        waits for new incoming flows, but interrupts the wait if the
        profiler process stops sending new flows within the timeout period.

        :param timeout: the maximum time to wait before resuming execution.
        """

        # repeatedly check if slips is no longer receiving new flows
        async def will_slips_have_new_incoming_flows():
            """if slips will have no incoming flows, aka profiler stopped.
            this function will return False immediately"""
            while self.db.will_slips_have_new_incoming_flows():
                await asyncio.sleep(1)  # sleep to avoid busy looping
            return False

        try:
            # wait until either:
            # - will_slips_have_new_incoming_flows() returns False (no new flows)
            # - timeout is reached (5 minutes)
            await asyncio.wait_for(
                will_slips_have_new_incoming_flows(), timeout
            )

        except asyncio.TimeoutError:
            pass  # timeout reached

    def remove_old_entries_from_ssl_recognized_flows(self) -> None:
        """
        the goal of this is to not have the ssl_recognized_flows dict
        growing forever, so here we remove all timestamps older than the last
        one-5 mins (zeek time)
        meaning, it ensures that all lists have max 5mins worth of timestamps
        changes the ssl_recognized_flows to the cleaned one
        """
        # Runs every 5 mins real time, to reduce unnecessary cleanups every
        # 1s
        now = time.time()
        time_since_last_cleanup = utils.get_time_diff(
            self.ts_of_last_ssl_recognized_flows_cleanup,
            now,
            "minutes",
        )

        if time_since_last_cleanup < 5:
            return

        clean_ssl_recognized_flows = {}
        for ips, timestamps in self.ssl_recognized_flows.items():
            ips: Tuple[str, str]
            timestamps: List[float]

            end: float = float(timestamps[-1])
            start = end - 5 * 60

            left = bisect.bisect_right(timestamps, start)
            right = bisect.bisect_left(timestamps, end)
            # thats the range we wanna remove from the list bc it's too old
            garbage = timestamps[left:right]
            clean_ssl_recognized_flows[ips] = [
                ts for ts in timestamps if ts not in garbage
            ]

        self.ssl_recognized_flows_lock.acquire()
        self.ssl_recognized_flows = clean_ssl_recognized_flows
        self.ssl_recognized_flows_lock.release()
        self.ts_of_last_ssl_recognized_flows_cleanup = now

    async def main(self):
        if msg := self.get_msg("new_dns"):
            msg = json.loads(msg["data"])
            self.remember_working_dns_server(
                self.classifier.convert_to_flow_obj(msg["flow"])
            )
        if msg := self.get_msg("new_flow"):
            msg = json.loads(msg["data"])
            profileid = msg["profileid"]
            twid = msg["twid"]
            flow = self.classifier.convert_to_flow_obj(msg["flow"])
            flow.interpreted_state = self.db.get_final_state_from_flags(
                flow.state, flow.pkts
            )
            self.check_long_connection(twid, flow)
            self.check_unknown_port(profileid, twid, flow)
            self.check_multiple_reconnection_attempts(profileid, twid, flow)
            self.check_multiple_telnet_reconnection_attempts(
                profileid, twid, flow
            )
            self.check_conn_to_port_0(profileid, twid, flow)
            self.check_different_localnet_usage(twid, flow)
            self.create_task(
                self.check_connection_without_dns_resolution,
                profileid,
                twid,
                flow,
            )
            self.detect_connection_to_multiple_ports(profileid, twid, flow)
            self.check_data_upload(profileid, twid, flow)
            self.check_tor_exit_node(twid, flow)

            self.check_connection_to_local_ip(twid, flow)
            self.check_device_changing_ips(twid, flow)

            self.remove_old_entries_from_ssl_recognized_flows()
            self.create_task(self.check_non_ssl_port_443_conns, twid, flow)

        if msg := self.get_msg("tw_closed"):
            closed_tw = self._parse_closed_tw_message(msg)
            if closed_tw:
                profileid, twid = closed_tw
                self.detect_data_upload_in_twid(profileid, twid)
                self.cleanup_conn_to_multiple_ports_tracker(
                    [*profileid.split("_"), twid]
                )
