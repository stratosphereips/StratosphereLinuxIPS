# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import sys
import time
import os
import subprocess
import json
import shutil
from collections import deque
from typing import (
    Dict,
    List,
)
from uuid import uuid4

from modules.leak_detector.ip_geolocation_parser import (
    IPGeolocationReplyParser,
)
from slips_files.common.slips_utils import utils
from slips_files.common.abstracts.imodule import IModule
from slips_files.core.structures.evidence import (
    Evidence,
    ProfileID,
    TimeWindow,
    Attacker,
    Proto,
    ThreatLevel,
    EvidenceType,
    IoCType,
    Direction,
    Victim,
    EvidenceSignal,
)

# how many reported geolocation replies we remember to not report them twice
MAX_REMEMBERED_GEOLOCATION_PACKETS = 1024
# the profiler may still be creating the time window of a packet
SECONDS_TO_WAIT_FOR_TIMEWINDOW = 4
SECONDS_BETWEEN_TIMEWINDOW_LOOKUPS = 0.1


class LeakDetector(IModule):
    # Name: short name of the module. Do not use spaces
    name = "leak_detector"
    description = "Detects leaks of data in the traffic"
    authors = ["Alya Gomaa"]

    def init(self):
        # this module is only loaded when a pcap is given get the pcap path
        try:
            self.pcap = utils.sanitize(sys.argv[sys.argv.index("-f") + 1])
        except ValueError:
            # this error is raised when we start this module in the unit tests so there's no argv
            # ignore it
            pass
        self.yara_rules_path = "modules/leak_detector/yara_rules/rules/"
        self.compiled_yara_rules_path = self.get_module_specific_output_path(
            "compiled_yara_rules"
        )
        # filled by get_packet_info() for the last packet it found
        self.matched_frame_number = None
        self.matched_packet_geolocation = None
        self.reported_geolocation_packets = deque(
            maxlen=MAX_REMEMBERED_GEOLOCATION_PACKETS
        )
        self.bin_found = False
        if self.is_yara_installed():
            self.bin_found = True

    def subscribe_to_channels(self):
        self.channels = {}

    def is_yara_installed(self) -> bool:
        """
        Checks if yara bin is installed
        """
        cmd = "yara -h > /dev/null 2>&1"
        returncode = os.system(cmd)
        if returncode in [256, 0]:
            # it is installed
            return True
        # elif returncode == 32512:
        self.print(
            "yara is not installed. install it using:\nsudo apt-get install yara"
        )
        return False

    def fix_json_packet(self, json_packet):
        """
        in very large pcaps, tshark gets killed before it's done processing,
        but the first packet info is printed in a corrupted json format
        this function fixes the printed packet
        """
        json_packet = json_packet.replace("Killed", "")
        json_packet += "}]"
        try:
            return json.loads(json_packet)
        except json.decoder.JSONDecodeError:
            return False

    def get_packet_info(self, offset: int):
        """
        Parse pcap and determine the packet at this offset
        returns  a tuple with packet info (srcip, dstip, proto, sport, dport, ts) or False if not found
        """
        self.matched_frame_number = None
        self.matched_packet_geolocation = None
        offset = int(offset)
        with open(self.pcap, "rb") as f:
            # every pcap header is 24 bytes
            f.read(24)
            packet_number = 0

            packet_data_length = True
            while packet_data_length:
                # the number of the packet we're currently working with,
                # since packets start from 1 in tshark,
                # the first packet should be 1
                packet_number += 1
                # this offset is exactly when the packet starts
                start_offset = f.tell() + 1
                # get the Packet header, every packet header is exactly 16 bytes long
                packet_header = f.read(16)
                # get the length of the Packet Data field
                # (the second last 4 bytes of the header),
                # [::-1] for little endian
                packet_data_length = packet_header[8:12][::-1]
                # convert the hex into decimal
                packet_length_in_decimal = int.from_bytes(
                    packet_data_length, "big"
                )

                # read until the end of this packet
                f.read(packet_length_in_decimal)
                # this offset is exactly when the packet ends
                end_offset = f.tell()
                if offset <= end_offset and offset >= start_offset:
                    # sanitize tshark params
                    self.pcap = utils.sanitize(self.pcap)
                    try:
                        int(packet_number)
                    except ValueError:
                        self.print(
                            f"Invalid packet number: {packet_number} "
                            f"for offset: {offset} for {self.pcap}"
                        )
                        return

                    # use tshark to get packet info
                    cmd = [
                        "tshark",
                        "-n",
                        "-r",
                        self.pcap,
                        "-c",
                        str(packet_number),
                        "-T",
                        "json",
                        "-Y",
                        f"frame.number=={packet_number}",
                    ]
                    tshark_proc = subprocess.Popen(
                        cmd,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL,
                        stdin=subprocess.PIPE,
                    )

                    result, error = tshark_proc.communicate()
                    if error:
                        self.print(
                            f"tshark error {tshark_proc.returncode}: {error.strip()}"
                        )
                        return

                    json_packet: str = result.decode()

                    try:
                        json_packet: List[Dict[str, str]] = json.loads(
                            json_packet
                        )
                    except json.decoder.JSONDecodeError:
                        json_packet = self.fix_json_packet(json_packet)

                    if json_packet:
                        # sometime tshark can't find the desired packet?
                        json_packet = json_packet[0]["_source"]["layers"]

                        # get ip family and used protocol
                        used_protocols = json_packet["frame"][
                            "frame.protocols"
                        ]
                        ip_family = (
                            "ipv6" if "ipv6" in used_protocols else "ip"
                        )
                        if "tcp" in used_protocols:
                            proto = "tcp"
                        elif "udp" in used_protocols:
                            proto = "udp"
                        else:
                            # probably ipv6.hopopt
                            return

                        try:
                            ts = json_packet["frame"]["frame.time_epoch"]
                            srcip = json_packet[ip_family][f"{ip_family}.src"]
                            dstip = json_packet[ip_family][f"{ip_family}.dst"]
                            sport = json_packet[proto][f"{proto}.srcport"]
                            dport = json_packet[proto][f"{proto}.dstport"]
                        except KeyError:
                            return

                        self.matched_frame_number = packet_number
                        self.matched_packet_geolocation = (
                            IPGeolocationReplyParser.parse_reply(json_packet)
                        )
                        return srcip, dstip, proto, sport, dport, ts

        return False

    def wait_for_timewindow_of_packet(
        self, ip: str, timestamp: float
    ) -> TimeWindow | None:
        """
        gets the time window of a packet, waiting a few seconds if the
        profiler didn't create it yet. only blocks this module.

        Parameters:
            ip: ip of the profile the evidence will be set on.
            timestamp: packet timestamp in seconds.

        Return:
            the time window, or None if it never showed up or slips is
            stopping.
        """
        deadline = time.monotonic() + SECONDS_TO_WAIT_FOR_TIMEWINDOW
        while True:
            twid = self.db.get_tw_of_ts(f"profile_{ip}", timestamp)
            if twid:
                return TimeWindow(
                    number=int(twid[0].replace("timewindow", ""))
                )
            if time.monotonic() >= deadline or self.termination_event.wait(
                SECONDS_BETWEEN_TIMEWINDOW_LOOKUPS
            ):
                return None

    def find_flow_of_packet(
        self, matched_packet: dict
    ) -> tuple[list[str], str]:
        """
        looks up the zeek flow that this packet belongs to

        Parameters:
            matched_packet: saddr, daddr, sport, dport, proto and timestamp.

        Return:
            the evidence's uid list (empty if no flow was found) and
            interface (the pcap path if unknown).
        """
        stored_flow = self.db.get_flow_for_packet(matched_packet)
        if not isinstance(stored_flow, dict):
            stored_flow = {}

        uids = []
        if stored_flow.get("uid"):
            uids.append(stored_flow["uid"])
        interface = stored_flow.get("flow", {}).get("interface", self.pcap)
        return uids, interface

    def build_ip_geolocation_evidence(
        self,
        matched_packet: dict,
        timewindow: TimeWindow,
        uids: list[str],
        interface: str,
        detection_details: dict,
    ) -> Evidence:
        """
        builds the evidence of a geolocation reply. the host that asked for
        the location is the one we set it on.

        Parameters:
            matched_packet: the reply packet, sent by the geolocation service.
            timewindow: time window of the packet.
            uids: uid of the packet's flow, if found.
            interface: interface of the packet's flow.
            detection_details: what yara matched, we add the location to it.

        Return:
            the evidence, not saved yet.
        """
        server_ip = matched_packet["saddr"]
        client_ip = matched_packet["daddr"]
        server_port = matched_packet["sport"]
        client_port = matched_packet["dport"]

        geolocation = self.matched_packet_geolocation
        detection_details["geolocation"] = geolocation
        description = (
            f"IP geolocation response from {server_ip}:{server_port} to "
            f"{client_ip}:{client_port} via {geolocation['host']}. "
            f"Queried IP: {geolocation['query_ip']}; "
            f"latitude: {geolocation['latitude']}, "
            f"longitude: {geolocation['longitude']}."
        )
        return Evidence(
            evidence_type=EvidenceType.IP_GEOLOCATION_RESPONSE,
            attacker=Attacker(
                direction=Direction.SRC,
                ioc_type=IoCType.IP,
                value=client_ip,
            ),
            victim=Victim(
                direction=Direction.DST,
                ioc_type=IoCType.IP,
                value=server_ip,
            ),
            threat_level=ThreatLevel.INFO,
            confidence=0.9,
            description=description,
            profile=ProfileID(ip=client_ip),
            timewindow=timewindow,
            uid=uids,
            timestamp=utils.convert_ts_format(
                matched_packet["timestamp"], utils.alerts_format
            ),
            proto=Proto(matched_packet["proto"]),
            src_port=client_port,
            dst_port=server_port,
            interface=interface,
            evidence_signal=EvidenceSignal.DAMP,
            detection_details=detection_details,
        )

    def set_evidence_ip_geolocation_response(
        self,
        matched_packet: dict,
        uids: list[str],
        interface: str,
        detection_details: dict,
    ) -> None:
        """
        sets the geolocation reply evidence. latitude and longitude match
        yara separately, so each reply packet is only reported once.

        Parameters:
            matched_packet: the reply packet, sent by the geolocation service.
            uids: uid of the packet's flow, if found.
            interface: interface of the packet's flow.
            detection_details: what yara matched.
        """
        packet_endpoints_and_time = (
            matched_packet["saddr"],
            matched_packet["daddr"],
            matched_packet["sport"],
            matched_packet["dport"],
            matched_packet["timestamp"],
        )
        if packet_endpoints_and_time in self.reported_geolocation_packets:
            return

        timewindow = self.wait_for_timewindow_of_packet(
            matched_packet["daddr"], matched_packet["timestamp"]
        )
        if timewindow is None:
            return

        self.db.set_evidence(
            self.build_ip_geolocation_evidence(
                matched_packet,
                timewindow,
                uids,
                interface,
                detection_details,
            )
        )
        self.reported_geolocation_packets.append(packet_endpoints_and_time)

    def get_shared_gps_leak_fields(
        self,
        matched_packet: dict,
        matched_text: str,
        timewindow: TimeWindow,
        uids: list[str],
        interface: str,
        detection_details: dict,
    ) -> dict:
        """
        gets the evidence fields that are the same for the sender's and the
        receiver's leaked location evidence

        Parameters:
            matched_packet: the packet that has the coordinates.
            matched_text: the string that yara matched.
            timewindow: time window of the packet.
            uids: uid of the packet's flow, if found.
            interface: interface of the packet's flow.
            detection_details: what yara matched.

        Return:
            keyword arguments for Evidence().
        """
        srcip = matched_packet["saddr"]
        dstip = matched_packet["daddr"]
        sport = matched_packet["sport"]
        dport = matched_packet["dport"]
        proto = matched_packet["proto"]

        port_service = self.db.get_port_info(f"{dport}/{proto}")
        description = (
            f"Coordinates observed in a packet from {srcip}:{sport} to "
            f"{dstip}:{dport} using {proto.upper()} {port_service or ''}. "
            f"Matched: {matched_text}"
        )
        return {
            "evidence_type": EvidenceType.NETWORK_GPS_LOCATION_LEAKED,
            "confidence": 0.9,
            "description": description,
            "timewindow": timewindow,
            "uid": uids,
            "timestamp": utils.convert_ts_format(
                matched_packet["timestamp"], utils.alerts_format
            ),
            "proto": Proto(proto),
            "src_port": sport,
            "dst_port": dport,
            "interface": interface,
            "detection_details": detection_details,
        }

    def set_evidence_gps_location_leaked(
        self,
        matched_packet: dict,
        matched_text: str,
        uids: list[str],
        interface: str,
        detection_details: dict,
    ) -> None:
        """
        sets two related evidence for coordinates seen in a packet, one on
        the sender and one on the receiver

        Parameters:
            matched_packet: the packet that has the coordinates.
            matched_text: the string that yara matched.
            uids: uid of the packet's flow, if found.
            interface: interface of the packet's flow.
            detection_details: what yara matched.
        """
        srcip = matched_packet["saddr"]
        dstip = matched_packet["daddr"]
        timewindow = self.wait_for_timewindow_of_packet(
            srcip, matched_packet["timestamp"]
        )
        if timewindow is None:
            return

        shared_fields = self.get_shared_gps_leak_fields(
            matched_packet,
            matched_text,
            timewindow,
            uids,
            interface,
            detection_details,
        )
        # each evidence points to the other one
        sender_evidence_id = str(uuid4())
        receiver_evidence_id = str(uuid4())
        self.db.set_evidence(
            Evidence(
                id=sender_evidence_id,
                rel_id=[receiver_evidence_id],
                attacker=Attacker(
                    direction=Direction.SRC, ioc_type=IoCType.IP, value=srcip
                ),
                victim=Victim(
                    direction=Direction.DST, ioc_type=IoCType.IP, value=dstip
                ),
                threat_level=ThreatLevel.LOW,
                profile=ProfileID(ip=srcip),
                **shared_fields,
            )
        )
        self.db.set_evidence(
            Evidence(
                id=receiver_evidence_id,
                rel_id=[sender_evidence_id],
                attacker=Attacker(
                    direction=Direction.DST, ioc_type=IoCType.IP, value=dstip
                ),
                victim=Victim(
                    direction=Direction.SRC, ioc_type=IoCType.IP, value=srcip
                ),
                threat_level=ThreatLevel.HIGH,
                profile=ProfileID(ip=dstip),
                **shared_fields,
            )
        )

    def set_evidence_yara_match(self, yara_match: dict) -> None:
        """
        finds the packet and flow of a yara match, then sets the geolocation
        reply evidence or the leaked location evidence

        Parameters:
            yara_match: rule, offset in the pcap and strings_matched.
        """
        packet_info = self.get_packet_info(yara_match["offset"])
        if not packet_info:
            return
        srcip, dstip, proto, sport, dport, ts = packet_info
        matched_packet = {
            "saddr": srcip,
            "daddr": dstip,
            "proto": proto,
            "sport": int(sport),
            "dport": int(dport),
            "timestamp": float(ts),
        }
        uids, interface = self.find_flow_of_packet(matched_packet)
        matched_text = yara_match.get("strings_matched", "")
        detection_details = {
            "packet": matched_packet,
            "pcap_offset": int(yara_match["offset"]),
            "frame_number": self.matched_frame_number,
            "rule": yara_match["rule"],
            "matched_text": matched_text,
        }

        if self.matched_packet_geolocation:
            self.set_evidence_ip_geolocation_response(
                matched_packet, uids, interface, detection_details
            )
        else:
            self.set_evidence_gps_location_leaked(
                matched_packet,
                matched_text,
                uids,
                interface,
                detection_details,
            )

    def compile_and_save_rules(self):
        """
        Compile and save all yara rules in the compiled_yara_rules_path
        """

        try:
            os.mkdir(self.compiled_yara_rules_path)
        except FileExistsError:
            pass

        for yara_rule in os.listdir(self.yara_rules_path):
            compiled_rule_path = os.path.join(
                self.compiled_yara_rules_path, f"{yara_rule}_compiled"
            )
            # if we already have the rule compiled, don't compile again
            if os.path.exists(compiled_rule_path):
                # we already have the rule compiled
                continue

            # get the complete path of the .yara rule
            rule_path = os.path.join(self.yara_rules_path, yara_rule)

            rule_path = utils.sanitize(rule_path)
            compiled_rule_path = utils.sanitize(compiled_rule_path)
            # compile
            cmd = f"yarac {rule_path} {compiled_rule_path} >/dev/null 2>&1"
            return_code = os.system(cmd)
            if return_code != 0:
                self.print(f"Error compiling {yara_rule}.")
                return False
        return True

    def delete_compiled_rules(self):
        """
        delete old YARA compiled rules when a new version of yara is being used
        """
        shutil.rmtree(self.compiled_yara_rules_path)
        os.mkdir(self.compiled_yara_rules_path)

    def find_matches(self):
        """Run yara rules on the given pcap and find matches"""
        for compiled_rule in os.listdir(self.compiled_yara_rules_path):
            compiled_rule_path = os.path.join(
                self.compiled_yara_rules_path, compiled_rule
            )
            compiled_rule_path = utils.validate_safe_path(compiled_rule_path)
            self.pcap = utils.sanitize(self.pcap)

            # -p 7 means use 7 threads for faster analysis
            # -f to stop searching for strings when they were already found
            # -s prints the found string
            cmd = f'yara -C {compiled_rule_path} "{self.pcap}" -p 7 -f -s '
            yara_proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.PIPE,
                shell=True,
            )

            lines, error = yara_proc.communicate()
            lines = lines.decode()
            if error:
                if (
                    b"rules were compiled with a different version of YARA"
                    in error.strip()
                ):
                    self.delete_compiled_rules()
                    # will re-compile and save rules again and try to find matches
                    self.run()
                else:
                    self.print(
                        f"YARA error {yara_proc.returncode}: {error.strip()}"
                    )
                    return

            if not lines:
                # no match
                return

            lines = lines.splitlines()
            matching_rule = lines[0].split()[0]
            # each match (line) should be a separate detection(yara match)
            for line in lines[1:]:
                # example of a line: 0x4e15c:$rgx_gps_loc: ll=00.000000,-00.000000
                line = line.split(":")
                # offset: pcap index where the rule was matched
                offset = int(line[0], 16)
                # var is either $rgx_gps_loc, $rgx_gps_lon or $rgx_gps_lat
                var = line[1].replace("$", "")
                # strings_matched is exactly the string that was found that triggered this detection
                # starts from the var until the end of the line
                strings_matched = " ".join(list(line[2:]))
                self.set_evidence_yara_match(
                    {
                        "rule": matching_rule,
                        "vars_matched": var,
                        "strings_matched": strings_matched,
                        "offset": offset,
                    }
                )

    def pre_main(self):
        utils.drop_root_privs_permanently()

        if not self.bin_found:
            # yara is not installed
            return 1

        # if we we don't have compiled rules, compile them
        if self.compile_and_save_rules():
            # run the yara rules on the given pcap
            self.find_matches()

    def main(self):
        # nothing runs in a loop in this module
        # exit module
        return 1
