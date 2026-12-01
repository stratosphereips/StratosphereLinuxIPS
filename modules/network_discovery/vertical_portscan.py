# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only

from slips_files.common.slips_utils import utils
from collections.abc import Callable
import time

from .scan_detector import Finding, ScanFlow
from .scan_settings import ScanSettings
from .vertical_detector import VerticalDetector
from slips_files.core.structures.evidence import (
    Evidence,
    ProfileID,
    TimeWindow,
    Attacker,
    ThreatLevel,
    EvidenceType,
    IoCType,
    Direction,
    Victim,
    Proto,
)
from slips_files.core.structures.flow_attributes import (
    State,
    Protocol,
)

# how often slips' own P2P connections are read from the database again
P2P_REFRESH_SECONDS = 5
MAX_P2P_TUPLES = 8192
# an evidence lists at most this many flow uids
MAX_EVIDENCE_UIDS = 20


class VerticalPortscan:
    """
    Gives each flow to the VerticalDetector once, and sets a
    VERTICAL_PORT_SCAN evidence when a source fails to reach many ports of
    the same host.
    """

    def __init__(
        self,
        db: object,
        settings: ScanSettings | None = None,
        get_network_id: Callable | None = None,
    ) -> None:
        """
        Parameters:
            db: the slips database manager.
            settings: the network_discovery settings. the defaults are
                used if not given.
            get_network_id: HorizontalPortscan.get_network_id(), to tell which
                network a flow was seen in. the interface of the flow is
                used if not given.
        """
        self.db = db
        self.settings = settings or ScanSettings()
        self.settings.validate()
        self.detector = VerticalDetector(self.settings)
        self.get_network_id = get_network_id
        # slips' own P2P connections in both directions, as
        # (src ip, src port, dst ip, dst port)
        self.p2p_connection_tuples: set[tuple] = set()
        self.next_p2p_refresh_time = 0.0
        # to keep track of the max dports reported per timewindow
        self.cached_thresholds_per_tw = {}
        # The minimum amount of scanned ports to trigger an evidence
        # is increased exponentially every evidence, and is reset each timewindow
        self.minimum_dports_to_set_evidence = 5

    def set_evidence_vertical_portscan(self, evidence: dict):
        """Sets the vertical portscan evidence in the db"""
        threat_level = ThreatLevel.HIGH
        saddr = evidence["profileid"].split("_")[-1]
        confidence = utils.calculate_confidence(evidence["pkts_sent"])
        description = (
            f"new vertical port scan to IP {evidence['dstip']} from {saddr}. "
            f"Total {evidence['amount_of_dports']} "
            f"{evidence['protocol'].upper()} ports were scanned. "
            f"Total packets sent to all ports: {evidence['pkts_sent']}. "
            f"Confidence: {confidence}. by Slips"
        )

        attacker = Attacker(
            direction=Direction.SRC, ioc_type=IoCType.IP, value=saddr
        )
        victim = Victim(
            direction=Direction.DST,
            ioc_type=IoCType.IP,
            value=evidence["dstip"],
        )
        str_twid = evidence["twid"]
        twid = int(str_twid.replace("timewindow", ""))

        evidence = Evidence(
            evidence_type=EvidenceType.VERTICAL_PORT_SCAN,
            attacker=attacker,
            threat_level=threat_level,
            confidence=confidence,
            description=description,
            profile=ProfileID(ip=saddr),
            timewindow=TimeWindow(number=twid),
            uid=evidence["uid"],
            timestamp=evidence["timestamp"],
            proto=Proto(evidence["protocol"].lower()),
            victim=victim,
        )

        self.db.set_evidence(evidence)

    def check_if_enough_dports_to_trigger_an_evidence(
        self, profileid, twid, dstip, amount_of_dports: int
    ) -> bool:
        """
        checks if the dports scanned so far are enough to trigger a new
        evidence

        Returns True only when int(log10(dports)) exceeds the logarithmic
        bucket of the last reported evidence.

        The goal is to never get an evidence that's
         1 or 2 ports more than the previous one so we dont
         have so many portscan evidence
        """
        if not dstip:
            return False

        twid_identifier = f"{profileid}:{twid}:dstip:{dstip}"

        last_threshold = self.cached_thresholds_per_tw.get(twid_identifier, 0)
        current_threshold = utils.log10(amount_of_dports)

        if current_threshold > last_threshold:
            # keep track of the reported evidence's log(pkts)
            self.cached_thresholds_per_tw[twid_identifier] = current_threshold
            return True
        return False

    def should_set_evidence(
        self,
        amount_of_dports,
        profileid,
        twid,
        dstip,
    ) -> bool:
        return (
            amount_of_dports > self.minimum_dports_to_set_evidence
            and self.check_if_enough_dports_to_trigger_an_evidence(
                profileid, twid, dstip, amount_of_dports
            )
        )

    def check(
        self,
        profileid: ProfileID,
        twid: TimeWindow,
        flow: dict | None = None,
        interpreted_state: str = "",
    ) -> None:
        """
        Checks for vertical port scans by the given profile.

        Parameters:
            profileid: the profile of the source IP.
            twid: the timewindow the evidence is set in.
            flow: the flow as sent in the new_flow channel. only this flow
                is checked. when not given, all the destinations of the
                profile are checked using the database instead.
            interpreted_state: "Established" or "Not Established" as decided by
                the profiler. used for flows without packet history.
        """
        if flow is not None:
            self.check_flow(profileid, twid, flow, interpreted_state)
            return
        # When scanning an open port, the connection will appear as
        # ESTABLISHED.
        # Open ports are typically very few compared to the full port range.
        # Ignoring ESTABLISHED connections is theoretically inaccurate because
        # it misses scans hitting open ports, but in practice this is
        # negligible. Focusing on non-ESTABLISHED states significantly
        # reduces false positives while preserving the port-scan signal.
        for protocol in (Protocol.TCP, Protocol.UDP):
            # For each dstip, see if the amount of ports
            # connections is over the threshold
            for (
                dstip,
                first_seen_ts,
            ) in self.db.get_dstips_with_not_established_flows(
                profileid, twid, protocol
            ):
                if not (
                    utils.are_detection_modules_interested_in_this_ip(dstip)
                ):
                    continue
                # Get the total amount of pkts sent to all
                # ports on the same host
                amount_of_dports, total_pkts_sent_to_all_dports = (
                    self.db.get_info_about_not_established_flows(
                        profileid, twid, protocol, dstip
                    )
                )
                amount_of_dports, total_pkts_sent_to_all_dports = (
                    int(amount_of_dports),
                    int(total_pkts_sent_to_all_dports),
                )

                # todo use this later
                # last_seen = self.db.get_ip_last_seen_ts(
                #     profileid, twid, dstip)

                if amount_of_dports > self.minimum_dports_to_set_evidence:
                    # to be able to avoid setting "unknown port" evidence for each
                    # scanned port from this attacker
                    self.db.mark_ip_as_port_scanner(profileid.ip, str(twid))

                if self.should_set_evidence(
                    amount_of_dports,
                    profileid,
                    twid,
                    dstip,
                ):
                    uids = self.db.get_uids_for_vertical_portscan(
                        profileid, twid, protocol, dstip
                    )
                    # ok why are we excluding p2p related flows here
                    # instead of excluding them early before storing them
                    # in the db? because the latter would require checking
                    # of p2p related flows in the hot path (the hot path is
                    # the path the flow takes from the minute it arrives to
                    # slips until its distributed to the modules)
                    # any heavy checking in this hot path causes severe
                    # latency in slips, it should be as fast as possible
                    # and has minimum checks as possible.
                    p2p_uids = utils.p2p_related_uids(uids, self.db)
                    uids = [uid for uid in uids if uid not in p2p_uids]
                    if not uids:
                        # every contributing flow is Slips's own
                        # P2P traffic, not an actual scan
                        continue
                    evidence_details = {
                        "timestamp": first_seen_ts,
                        "pkts_sent": total_pkts_sent_to_all_dports,
                        "protocol": protocol.name.lower(),
                        "profileid": str(profileid),
                        "twid": str(twid),
                        "uid": uids,
                        "amount_of_dports": amount_of_dports,
                        "dstip": dstip,
                        "state": State.NOT_EST.name.lower(),
                    }

                    self.set_evidence_vertical_portscan(evidence_details)

    def check_flow(
        self,
        profileid: ProfileID,
        twid: TimeWindow,
        profiler_flow: dict,
        interpreted_state: str = "",
    ) -> None:
        """
        Checks if a flow makes its source a vertical port scanner, using
        only what the detector remembers (nothing is read from redis).

        Parameters:
            profileid: the profile of the source IP of the flow.
            twid: the timewindow the evidence is set in.
            profiler_flow: the flow as sent in the new_flow channel.
            interpreted_state: "Established" or "Not Established" as decided by
                the profiler. used for flows without packet history.
        """
        if (
            not isinstance(profiler_flow, dict)
            or profiler_flow.get("saddr") != profileid.ip
        ):
            return
        flow = ScanFlow.build_from_flow(
            profiler_flow,
            interpreted_state or profiler_flow.get("interpreted_state", ""),
        )
        if flow is None:
            return
        if self.get_network_id:
            network_id = self.get_network_id(flow)
        else:
            network_id = flow.interface
        if network_id is None:
            return
        if self._is_p2p_flow(flow):
            return
        finding = self.detector.process_flow(flow, network_id)
        if finding is None:
            return
        self._set_evidence_of_finding(profileid, twid, flow, finding)
        if finding.threat_level in {"medium", "high"}:
            self.db.mark_ip_as_port_scanner(flow.src, str(twid))

    def _is_p2p_flow(self, flow: ScanFlow) -> bool:
        """
        Checks if a TCP flow is one of slips' own P2P connections, those
        aren't port scans.
        """
        if flow.proto != "tcp":
            return False
        now = time.monotonic()
        if now >= self.next_p2p_refresh_time:
            self.next_p2p_refresh_time = now + P2P_REFRESH_SECONDS
            self._refresh_p2p_connections()
        return (
            flow.src,
            flow.sport,
            flow.dst,
            flow.dport,
        ) in self.p2p_connection_tuples

    def _refresh_p2p_connections(self) -> None:
        """
        Reads slips' own P2P connections from the database again. It's
        done every few seconds instead of on every flow to keep the checks
        cheap.
        """
        self.p2p_connection_tuples.clear()
        for connection in self.db.get_authenticated_p2p_connections():
            try:
                local_ip = str(connection["local_ip"])
                local_port = int(connection["local_port"])
                remote_ip = str(connection["remote_ip"])
                remote_port = int(connection["remote_port"])
            except (KeyError, TypeError, ValueError):
                continue
            self.p2p_connection_tuples.add(
                (local_ip, local_port, remote_ip, remote_port)
            )
            self.p2p_connection_tuples.add(
                (remote_ip, remote_port, local_ip, local_port)
            )
            if len(self.p2p_connection_tuples) >= MAX_P2P_TUPLES:
                break

    def _set_evidence_of_finding(
        self,
        profileid: ProfileID,
        twid: TimeWindow,
        flow: ScanFlow,
        finding: Finding,
    ) -> None:
        """
        Sets a VERTICAL_PORT_SCAN evidence for a scan found by the detector.

        Parameters:
            profileid: the profile of the scanning IP.
            twid: the timewindow the evidence is set in.
            flow: the flow that triggered the finding.
            finding: the scan to report.
        """
        scanned_port_count = finding.target_count or len(finding.probes)
        uids = list(
            finding.sample_uids
            or tuple(
                probe.uid for probe in finding.probes[-MAX_EVIDENCE_UIDS:]
            )
        )
        if finding.is_count_estimated:
            count_prefix = "approximately "
            period_text = "over the continuing scan"
        else:
            count_prefix = ""
            period_text = "within"
        description = (
            f"Vertical port scan from {flow.src} to {flow.dst}: "
            f"{count_prefix}{scanned_port_count} distinct {flow.proto.upper()} destination ports "
            f"{period_text} {finding.window_seconds:g} seconds. "
            f"{finding.reason}. Confidence: {finding.confidence:g}."
        )
        self.db.set_evidence(
            Evidence(
                evidence_type=EvidenceType.VERTICAL_PORT_SCAN,
                attacker=Attacker(Direction.SRC, IoCType.IP, flow.src),
                victim=Victim(Direction.DST, IoCType.IP, flow.dst),
                threat_level=ThreatLevel[finding.threat_level.upper()],
                confidence=finding.confidence,
                description=description,
                profile=profileid,
                timewindow=twid,
                uid=uids,
                timestamp=flow.start_time,
                proto=Proto(flow.proto),
            )
        )
