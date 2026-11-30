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
    Group,
    ProgressBatch,
    ScanDetector,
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
    Gives each flow to the ScanDetector once, and sets a
    HORIZONTAL_PORT_SCAN evidence for the scans it finds.
    """

    def __init__(
        self,
        db: Any,
        settings: ScanSettings | None = None,
        live: bool = False,
        interfaces: tuple[str, ...] = (),
    ) -> None:
        """
        Parameters:
            db: the slips database manager.
            settings: the network_discovery settings. the defaults are
                used if not given.
            live: True when slips is monitoring an interface, so the
                gateway and local network of each interface are known.
            interfaces: the interfaces slips is monitoring.
        """
        self.db = db
        self.settings = settings or ScanSettings()
        self.settings.validate()
        self.detector = ScanDetector(self.settings)
        self.live = live
        self.interfaces = interfaces
        # interface -> (when the cached info expires, the network info)
        self.networks: OrderedDict[str, tuple[float, dict]] = OrderedDict()

    def get_scope(self, flow: ScanFlow) -> str | None:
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
        if not self.live:
            return interface
        network_info = self._get_network_info(interface)
        network_info = self._get_network_info_at(network_info, flow.start)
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
        cached = self.networks.get(interface)
        if cached is not None and now < cached[0]:
            return cached[1]
        network_info = self.db.get_network_state(interface)
        if not isinstance(network_info, dict):
            network_info = {}
        self.networks[interface] = (
            now + NETWORK_INFO_CACHE_SECONDS,
            network_info,
        )
        self.networks.move_to_end(interface)
        if len(self.networks) > MAX_CACHED_INTERFACES:
            self.networks.popitem(last=False)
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
        raw: dict[str, Any],
        summary_state: str = "",
    ) -> None:
        """
        Checks if a flow makes its source a horizontal port scanner, and
        sets an evidence if so.

        Parameters:
            profileid: the profile of the source IP of the flow.
            twid: the timewindow the evidence is set in.
            raw: the flow as sent in the new_flow channel.
            summary_state: "Established" or "Not Established" as decided by
                the profiler. used for flows without packet history.
        """
        if not isinstance(raw, dict) or profileid.ip != raw.get("saddr"):
            return
        flow = ScanFlow.build_from_flow(raw, summary_state)
        if flow is None:
            return
        scope = self.get_scope(flow)
        if scope is None:
            return
        result = self.detector.process_flow(flow, scope)
        if result is None:
            return
        group, finding = result
        finding = self._remove_p2p_flows(group, finding, scope, flow.src)
        if finding is None:
            return
        self.set_evidence_horizontal_portscan(
            self._get_evidence_details(profileid, twid, flow, finding)
        )
        self.detector.mark_reported(group, finding)
        if finding.threat in {"medium", "high"}:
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
            "uids": [p.uid for p in finding.flows[:MAX_EVIDENCE_UIDS]],
            "dport": flow.port,
            "pkts_sent": sum(p.packets for p in finding.flows),
            "first_timestamp": max(p.start for p in finding.flows),
            "amount_of_dips": finding.target_count or len(finding.flows),
            "approximate": finding.approximate,
            "threat": finding.threat,
            "confidence": finding.confidence,
            "reason": finding.reason,
            "window": finding.window,
            "failure_ratio": finding.failure_ratio,
        }

    def _remove_p2p_flows(
        self,
        group: Group,
        finding: Finding | ProgressBatch,
        scope: str,
        src: str,
    ) -> Finding | None:
        """
        Takes slips' own P2P connections out of a possible scan, since
        connecting to many peers on the same port isn't a scan.

        The database is asked about all the flows at once, and only when
        there's something to report, to keep this off the path of every
        flow.

        Parameters:
            group: the group the detector returned.
            finding: the Finding or ProgressBatch the detector returned.
            scope: the network of the source.
            src: the source IP.

        Returns:
            the finding that's left to report, or None if without the P2P
            flows there's nothing to report.
        """
        if isinstance(finding, ProgressBatch):
            probes = list(finding.flows)
        else:
            probes = [t.probe for t in group.targets.values() if t.probe]
        p2p_flags = self.db.is_p2p_related_flow_batch(
            [(p.src, p.sport, p.dst, p.port, p.proto) for p in probes]
        )
        if isinstance(finding, ProgressBatch):
            return self.detector.update_scan_progress(
                group,
                [p for p, is_p2p in zip(probes, p2p_flags) if not is_p2p],
            )
        removed_any = False
        for probe, is_p2p in zip(probes, p2p_flags):
            if is_p2p:
                self.detector.forget_target(group, probe.dst)
                removed_any = True
        if removed_any:
            return self.detector.get_finding(group, scope, src)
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
        portproto = f"{evidence['dport']}/{evidence['protocol']}"
        port_info = self.db.get_port_info(portproto) or ""
        if evidence.get("approximate"):
            count_label = "approximately "
            period_label = "over the continuing scan's"
        else:
            count_label = ""
            period_label = "within"
        fraction = ""
        if evidence.get("failure_ratio") is not None:
            fraction = (
                f"Failed-target fraction: {evidence['failure_ratio']:.0%}. "
            )
        description = (
            f"Horizontal port scan to port {port_info} {portproto}. "
            f"From {srcip} to {count_label}{evidence['amount_of_dips']} unique destination IPs "
            f"{period_label} {evidence['window']:g} seconds. {evidence['reason']}. "
            f"{fraction}"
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
