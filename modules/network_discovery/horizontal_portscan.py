"""
Runs the horizontal port scan detector on the flows of the new_flow channel
and sets an evidence for the scans it finds.
"""

import json
import time
import ipaddress
from collections import OrderedDict
from typing import Any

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
)

from .scan_detector import (
    Finding,
    HorizontalScanCandidate,
    ProbesAwaitingP2PCheck,
    HorizontalScanDetector,
    ScanFlow,
)
from .scan_settings import ScanSettings

# how long the network info of an interface is reused before asking the
# database again
NETWORK_INFO_CACHE_SECONDS = 5
MAX_CACHED_INTERFACES = 16
# an evidence lists at most this many flow uids
MAX_EVIDENCE_UIDS = 20


class HorizontalPortscan:
    """
    Gives each flow to the HorizontalScanDetector once, and sets a
    HORIZONTAL_PORT_SCAN evidence for the scans it finds.
    """

    def __init__(
        self,
        db: Any,
        settings: ScanSettings | None = None,
        is_live: bool = False,
        interfaces: tuple[str, ...] = (),
    ) -> None:
        """
        Parameters:
            db: the slips database manager.
            settings: the network_discovery settings. the defaults are
                used if not given.
            is_live: True when slips is monitoring an interface, so the
                gateway and local network of each interface are known.
            interfaces: the interfaces slips is monitoring.
        """
        self.db = db
        self.settings = settings or ScanSettings()
        self.settings.validate()
        self.detector = HorizontalScanDetector(self.settings)
        self.is_live = is_live
        self.interfaces = interfaces
        # interface -> (when the cached info expires, the network info)
        self.network_info_cache: OrderedDict[str, tuple[float, dict]] = (
            OrderedDict()
        )

    def get_network_id(self, flow: ScanFlow) -> str | None:
        """
        Returns an id of the network a flow was seen in. Scans are counted
        per network, so hosts that happen to have the same IP in two
        networks (two interfaces, or after moving to another wifi) aren't
        mixed up.

        Parameters:
            flow: the flow to get the network of.

        Returns:
            the interface name when reading a file. when monitoring an
            interface, the interface with its gateway MAC and local
            network. None if the flow is from or to the broadcast or the
            network address of the local network, those aren't scan targets.
        """
        interface = flow.interface
        if interface == "default" and len(self.interfaces) == 1:
            interface = self.interfaces[0]
        if not self.is_live:
            return interface
        network_info = self._get_network_info(interface)
        network_info = self._get_network_info_at(network_info, flow.start_time)
        if self._is_subnet_broadcast_flow(network_info, flow):
            return None
        return json.dumps(
            [
                interface,
                network_info.get("gateway_mac", ""),
                network_info.get("local_network", ""),
            ]
        )

    def _get_network_info(self, interface: str) -> dict:
        """
        Returns the current gateway and local network of an interface. The
        answer of the database is reused for a few seconds, so it isn't
        asked on every flow.
        """
        now = time.monotonic()
        cached_entry = self.network_info_cache.get(interface)
        if cached_entry is not None and now < cached_entry[0]:
            return cached_entry[1]
        network_info = self.db.get_network_state(interface)
        if not isinstance(network_info, dict):
            network_info = {}
        self.network_info_cache[interface] = (
            now + NETWORK_INFO_CACHE_SECONDS,
            network_info,
        )
        self.network_info_cache.move_to_end(interface)
        if len(self.network_info_cache) > MAX_CACHED_INTERFACES:
            self.network_info_cache.popitem(last=False)
        return network_info

    @staticmethod
    def _get_network_info_at(network_info: dict, timestamp: float) -> dict:
        """
        Returns the network the interface was connected to at the given
        time. A flow can arrive after the interface moved to another
        network, and it still belongs to the old one.

        Parameters:
            network_info: the current network info of the interface, with
                the previous networks in "history".
            timestamp: the start time of the flow.

        Returns:
            the network info at that time, {} if it isn't known.
        """
        if timestamp >= float(network_info.get("changed_at") or 0):
            return network_info
        return max(
            (
                old_info
                for old_info in network_info.get("history", [])
                if isinstance(old_info, dict)
                and float(old_info.get("changed_at") or 0) <= timestamp
            ),
            key=lambda old_info: float(old_info.get("changed_at") or 0),
            default={},
        )

    @staticmethod
    def _is_subnet_broadcast_flow(network_info: dict, flow: ScanFlow) -> bool:
        """
        Checks if the source or the destination of a flow is the broadcast
        or the network address of the local IPv4 network.
        """
        try:
            network = ipaddress.ip_network(
                network_info.get("local_network", ""), strict=False
            )
            return (
                network.version == 4
                and network.prefixlen < 31
                and any(
                    ipaddress.ip_address(ip)
                    in {network.broadcast_address, network.network_address}
                    for ip in (flow.src, flow.dst)
                )
            )
        except ValueError:
            return False

    def check(
        self,
        profileid: ProfileID,
        twid: TimeWindow,
        profiler_flow: dict[str, Any],
        interpreted_state: str = "",
    ) -> None:
        """
        Checks if a flow makes its source a horizontal port scanner, and
        sets an evidence if so.

        Parameters:
            profileid: the profile of the source IP of the flow.
            twid: the timewindow the evidence is set in.
            profiler_flow: the flow as sent in the new_flow channel.
            interpreted_state: "Established" or "Not Established" as decided by
                the profiler. used for flows without packet history.
        """
        if not isinstance(
            profiler_flow, dict
        ) or profileid.ip != profiler_flow.get("saddr"):
            return

        flow = ScanFlow.build_from_flow(profiler_flow, interpreted_state)
        if flow is None:
            return
        network_id = self.get_network_id(flow)
        if network_id is None:
            return
        detection = self.detector.process_flow(flow, network_id)
        if detection is None:
            return
        candidate, finding = detection
        finding = self._remove_p2p_flows(
            candidate, finding, network_id, flow.src
        )
        if finding is None:
            return
        self.set_evidence_horizontal_portscan(
            self._get_evidence_details(profileid, twid, flow, finding)
        )
        self.detector.mark_reported(candidate, finding)
        if finding.threat_level in {"medium", "high"}:
            self.db.mark_ip_as_port_scanner(profileid.ip, str(twid))

    @staticmethod
    def _get_evidence_details(
        profileid: ProfileID,
        twid: TimeWindow,
        flow: ScanFlow,
        finding: Finding,
    ) -> dict[str, Any]:
        """
        Collects what set_evidence_horizontal_portscan() needs to describe
        a scan.

        Parameters:
            profileid: the profile of the scanning IP.
            twid: the timewindow the evidence is set in.
            flow: the flow that triggered the finding.
            finding: the scan to report.
        """
        return {
            "protocol": flow.proto,
            "profileid": str(profileid),
            "twid": str(twid),
            "uids": [
                probe.uid for probe in finding.probes[:MAX_EVIDENCE_UIDS]
            ],
            "dport": flow.dport,
            "pkts_sent": sum(probe.sent_packets for probe in finding.probes),
            "first_timestamp": max(
                probe.start_time for probe in finding.probes
            ),
            "amount_of_dips": finding.target_count or len(finding.probes),
            "approximate": finding.is_count_estimated,
            "threat": finding.threat_level,
            "confidence": finding.confidence,
            "reason": finding.reason,
            "window": finding.window_seconds,
            "failure_ratio": finding.failure_ratio,
        }

    def _remove_p2p_flows(
        self,
        candidate: HorizontalScanCandidate,
        finding: Finding | ProbesAwaitingP2PCheck,
        network_id: str,
        src: str,
    ) -> Finding | None:
        """
        Takes slips' own P2P connections out of a possible scan, since
        connecting to many peers on the same port isn't a scan.

        The database is asked about all the flows at once, and only when
        there's something to report, to keep this off the path of every
        flow.

        Parameters:
            candidate: the candidate the detector returned.
            finding: the Finding or ProbesAwaitingP2PCheck the detector
                returned.
            network_id: the network of the source.
            src: the source IP.

        Returns:
            the finding that's left to report, or None if without the P2P
            flows there's nothing to report.
        """
        if isinstance(finding, ProbesAwaitingP2PCheck):
            probes = list(finding.probes)
        else:
            probes = [
                target.latest_failed_probe
                for target in candidate.targets.values()
                if target.latest_failed_probe
            ]
        is_p2p_per_probe = self.db.is_p2p_related_flow_batch(
            [
                (probe.src, probe.sport, probe.dst, probe.dport, probe.proto)
                for probe in probes
            ]
        )
        if isinstance(finding, ProbesAwaitingP2PCheck):
            return self.detector.count_probes_of_confirmed_scan(
                candidate,
                [
                    probe
                    for probe, is_p2p in zip(probes, is_p2p_per_probe)
                    if not is_p2p
                ],
            )
        removed_any = False
        for probe, is_p2p in zip(probes, is_p2p_per_probe):
            if is_p2p:
                self.detector.forget_target(candidate, probe.dst)
                removed_any = True
        if removed_any:
            return self.detector.get_scan_to_report(candidate, network_id, src)
        return finding

    def set_evidence_horizontal_portscan(
        self, evidence: dict[str, Any]
    ) -> None:
        """
        Sets a HORIZONTAL_PORT_SCAN evidence.

        Parameters:
            evidence: the details of the scan as built in check(): who
                scanned which port, how many IPs, the uids of the flows,
                and the threat level and confidence with the reason for them.
        """
        srcip = evidence["profileid"].split("_", 1)[-1]
        port_and_proto = f"{evidence['dport']}/{evidence['protocol']}"
        port_info = self.db.get_port_info(port_and_proto) or ""
        if evidence.get("approximate"):
            count_prefix = "approximately "
            period_text = "over the continuing scan's"
        else:
            count_prefix = ""
            period_text = "within"
        failure_ratio_text = ""
        if evidence.get("failure_ratio") is not None:
            failure_ratio_text = (
                f"Failed-target fraction: {evidence['failure_ratio']:.0%}. "
            )
        description = (
            f"Horizontal port scan to port {port_info} {port_and_proto}. "
            f"From {srcip} to {count_prefix}{evidence['amount_of_dips']} unique destination IPs "
            f"{period_text} {evidence['window']:g} seconds. {evidence['reason']}. "
            f"{failure_ratio_text}"
            f"Packets in contributing flows: {evidence['pkts_sent']}. "
            f"Confidence: {evidence['confidence']:g}."
        )
        self.db.set_evidence(
            Evidence(
                evidence_type=EvidenceType.HORIZONTAL_PORT_SCAN,
                attacker=Attacker(
                    direction=Direction.SRC, ioc_type=IoCType.IP, value=srcip
                ),
                threat_level=ThreatLevel[evidence["threat"].upper()],
                confidence=evidence["confidence"],
                description=description,
                profile=ProfileID(ip=srcip),
                timewindow=TimeWindow(
                    number=int(evidence["twid"].replace("timewindow", ""))
                ),
                uid=evidence["uids"],
                timestamp=evidence["first_timestamp"],
                proto=Proto(evidence["protocol"].lower()),
                dst_port=evidence["dport"],
            )
        )
