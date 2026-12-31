# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
from uuid import uuid4
from slips_files.common.slips_utils import utils
from slips_files.core.flows.zeek import HTTP, Weird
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
    Proto,
)


class SetEvidenceHelper:
    def __init__(self, db):
        self.db = db

    @staticmethod
    def get_http_header_anomaly_details(
        flow: HTTP, observed_mime_types: list[str] | None
    ) -> dict:
        """
        collects what we saw in the request and response, to store it with
        the evidence

        Parameters:
            flow: the http request and its response.
            observed_mime_types: binary types zeek found in the body.

        Return:
            the evidence's detection_details.
        """
        return {
            "http_transaction": getattr(flow, "trans_depth", ""),
            "host_header": flow.host,
            "method": flow.method,
            "uri": flow.uri,
            "observed_mime_types": observed_mime_types or [],
            "request_headers_complete": getattr(
                flow, "request_headers_complete", False
            ),
            "response_headers_complete": getattr(
                flow, "response_headers_complete", False
            ),
            "request_content_type": getattr(flow, "request_content_type", ""),
            "response_content_type": getattr(
                flow, "response_content_type", ""
            ),
        }

    def set_evidence_http_header_anomaly(
        self,
        twid: str,
        flow: HTTP,
        evidence_type: EvidenceType,
        threat_level: ThreatLevel,
        description: str,
        is_server_responsible: bool = False,
        observed_mime_types: list[str] | None = None,
    ) -> None:
        """
        sets a http header evidence against whoever sent the odd headers

        Parameters:
            twid: time window of the request.
            flow: the http request and its response.
            evidence_type: which header check matched.
            threat_level: how serious it is.
            description: text shown to the user.
            is_server_responsible: True if the problem is in the response,
                so the server is the attacker.
            observed_mime_types: binary types zeek found in the body.
        """
        if is_server_responsible:
            attacker_ip, victim_ip = flow.daddr, flow.saddr
            attacker_direction = Direction.DST
            victim_direction = Direction.SRC
        else:
            attacker_ip, victim_ip = flow.saddr, flow.daddr
            attacker_direction = Direction.SRC
            victim_direction = Direction.DST

        evidence = Evidence(
            evidence_type=evidence_type,
            attacker=Attacker(
                direction=attacker_direction,
                ioc_type=IoCType.IP,
                value=attacker_ip,
            ),
            victim=Victim(
                direction=victim_direction,
                ioc_type=IoCType.IP,
                value=victim_ip,
            ),
            threat_level=threat_level,
            # file types guessed from the bytes can be wrong
            confidence=0.9 if observed_mime_types else 1.0,
            description=description,
            profile=ProfileID(ip=attacker_ip),
            timewindow=TimeWindow(number=int(twid.replace("timewindow", ""))),
            uid=[flow.uid],
            timestamp=flow.starttime,
            proto=Proto.TCP,
            src_port=getattr(flow, "sport", "") or None,
            dst_port=getattr(flow, "dport", "") or None,
            detection_details=self.get_http_header_anomaly_details(
                flow, observed_mime_types
            ),
        )
        self.db.set_evidence(evidence)

    def weird_http_method(
        self, twid: str, weird_flow: Weird, flow: dict
    ) -> None:
        confidence = 0.9
        threat_level: ThreatLevel = ThreatLevel.MEDIUM
        attacker: Attacker = Attacker(
            direction=Direction.SRC,
            ioc_type=IoCType.IP,
            value=flow["saddr"],
        )

        victim: Victim = Victim(
            direction=Direction.DST,
            ioc_type=IoCType.IP,
            value=flow["daddr"],
        )

        description: str = (
            f"Weird HTTP method {weird_flow.addl} to IP: "
            f'{flow["daddr"]}. by Zeek.'
        )

        twid_number: int = int(twid.replace("timewindow", ""))

        evidence: Evidence = Evidence(
            evidence_type=EvidenceType.WEIRD_HTTP_METHOD,
            attacker=attacker,
            victim=victim,
            threat_level=threat_level,
            description=description,
            profile=ProfileID(ip=flow["saddr"]),
            timewindow=TimeWindow(number=twid_number),
            # the connection first, then the weird.log line itself
            uid=[flow["uid"], weird_flow.record_id],
            timestamp=weird_flow.starttime,
            confidence=confidence,
        )

        self.db.set_evidence(evidence)

    def pastebin_downloads(self, flow, twid):
        confidence: float = 1
        threat_level: ThreatLevel = ThreatLevel.INFO
        response_body_len = int(flow.response_body_len)
        response_body_len = utils.convert_to_mb(response_body_len)
        description: str = (
            f"A downloaded file from pastebin.com. "
            f"Size: {response_body_len} MBs"
        )
        attacker = Attacker(
            direction=Direction.SRC, ioc_type=IoCType.IP, value=flow.saddr
        )

        evidence: Evidence = Evidence(
            evidence_type=EvidenceType.PASTEBIN_DOWNLOAD,
            attacker=attacker,
            threat_level=threat_level,
            confidence=confidence,
            description=description,
            profile=ProfileID(ip=flow.saddr),
            timewindow=TimeWindow(number=int(twid.replace("timewindow", ""))),
            uid=[flow.uid],
            timestamp=flow.starttime,
        )

        self.db.set_evidence(evidence)

    def multiple_user_agents_in_a_row(self, flow, ua, twid):
        description: str = (
            f"Using multiple user-agents:" f' "{ua}" then "{flow.user_agent}"'
        )

        evidence: Evidence = Evidence(
            evidence_type=EvidenceType.MULTIPLE_USER_AGENT,
            attacker=Attacker(
                direction=Direction.SRC,
                ioc_type=IoCType.IP,
                value=flow.saddr,
            ),
            threat_level=ThreatLevel.INFO,
            confidence=1,
            description=description,
            profile=ProfileID(ip=flow.saddr),
            timewindow=TimeWindow(number=int(twid.replace("timewindow", ""))),
            uid=[flow.uid],
            timestamp=flow.starttime,
        )

        self.db.set_evidence(evidence)

    def multiple_empty_connections(self, flow, host, uids, twid):
        confidence: float = 1
        description: str = f"Multiple empty HTTP connections to {host}"
        twid_number = twid.replace("timewindow", "")
        evidence: Evidence = Evidence(
            evidence_type=EvidenceType.EMPTY_CONNECTIONS,
            attacker=Attacker(
                direction=Direction.SRC,
                ioc_type=IoCType.IP,
                value=flow.saddr,
            ),
            threat_level=ThreatLevel.MEDIUM,
            confidence=confidence,
            description=description,
            profile=ProfileID(ip=flow.saddr),
            timewindow=TimeWindow(number=int(twid_number)),
            uid=uids,
            timestamp=flow.starttime,
        )

        self.db.set_evidence(evidence)

    def suspicious_user_agent(self, flow, profileid, twid):
        confidence: float = 1
        saddr = profileid.split("_")[1]
        description: str = (
            f"Suspicious user-agent: "
            f"{flow.user_agent} while "
            f"connecting to {flow.host}{flow.uri}"
        )
        evidence: Evidence = Evidence(
            evidence_type=EvidenceType.SUSPICIOUS_USER_AGENT,
            attacker=Attacker(
                direction=Direction.SRC,
                ioc_type=IoCType.IP,
                value=saddr,
            ),
            threat_level=ThreatLevel.HIGH,
            confidence=confidence,
            description=description,
            profile=ProfileID(ip=saddr),
            timewindow=TimeWindow(number=int(twid.replace("timewindow", ""))),
            uid=[flow.uid],
            timestamp=flow.starttime,
        )

        self.db.set_evidence(evidence)

    def non_http_port_80_conn(self, twid, flow) -> None:
        twid_number: int = int(twid.replace("timewindow", ""))
        # to add a correlation between the 2 evidence in alerts.json
        evidence_id_of_dstip_as_the_attacker = str(uuid4())
        evidence_id_of_srcip_as_the_attacker = str(uuid4())
        evidence: Evidence = Evidence(
            id=evidence_id_of_srcip_as_the_attacker,
            rel_id=[evidence_id_of_dstip_as_the_attacker],
            evidence_type=EvidenceType.NON_HTTP_PORT_80_CONNECTION,
            attacker=Attacker(
                direction=Direction.SRC,
                ioc_type=IoCType.IP,
                value=flow.saddr,
            ),
            victim=Victim(
                direction=Direction.DST,
                ioc_type=IoCType.IP,
                value=flow.daddr,
            ),
            threat_level=ThreatLevel.LOW,
            description=(
                f"non-HTTP established connection to port 80. "
                f"destination IP: {flow.daddr}"
            ),
            profile=ProfileID(ip=flow.saddr),
            timewindow=TimeWindow(number=twid_number),
            uid=[flow.uid],
            timestamp=flow.starttime,
            confidence=0.8,
            src_port=flow.sport,
            dst_port=flow.dport,
        )
        self.db.set_evidence(evidence)

        evidence: Evidence = Evidence(
            id=evidence_id_of_dstip_as_the_attacker,
            rel_id=[evidence_id_of_srcip_as_the_attacker],
            evidence_type=EvidenceType.NON_HTTP_PORT_80_CONNECTION,
            attacker=Attacker(
                direction=Direction.DST,
                ioc_type=IoCType.IP,
                value=flow.daddr,
            ),
            victim=Victim(
                direction=Direction.SRC,
                ioc_type=IoCType.IP,
                value=flow.saddr,
            ),
            threat_level=ThreatLevel.MEDIUM,
            description=(
                f"non-HTTP established connection to port 80. "
                f"from IP: {flow.saddr}"
            ),
            profile=ProfileID(ip=flow.daddr),
            timewindow=TimeWindow(number=twid_number),
            uid=[flow.uid],
            timestamp=flow.starttime,
            confidence=0.8,
            src_port=flow.sport,
            dst_port=flow.dport,
        )

        self.db.set_evidence(evidence)

    def http_traffic(self, twid, flow):
        confidence: float = 1
        description = (
            f"Unencrypted HTTP traffic from {flow.saddr} to" f" {flow.daddr}."
        )
        host = str(flow.host or "").strip()
        if host not in ("", "-", "(empty)"):
            # Keep control characters out of logs and terminal alerts while
            # preserving readable internationalized host names.
            safe_host = "".join(
                char if char.isprintable() else repr(char)[1:-1]
                for char in host
            )
            description += f" HTTP host: {safe_host}."

        evidence: Evidence = Evidence(
            evidence_type=EvidenceType.HTTP_TRAFFIC,
            attacker=Attacker(
                direction=Direction.SRC,
                ioc_type=IoCType.IP,
                value=flow.saddr,
            ),
            threat_level=ThreatLevel.INFO,
            confidence=confidence,
            description=description,
            profile=ProfileID(ip=flow.saddr),
            timewindow=TimeWindow(number=int(twid.replace("timewindow", ""))),
            uid=[flow.uid],
            timestamp=flow.starttime,
            victim=Victim(
                direction=Direction.DST,
                ioc_type=IoCType.IP,
                value=flow.daddr,
                queries=[flow.host] if flow.host else [],
            ),
        )

        self.db.set_evidence(evidence)

        return True

    def incompatible_user_agent(
        self, twid: str, flow: HTTP, user_agent: dict, vendor: str
    ) -> None:
        """
        sets evidence for a user agent that doesn't match the MAC vendor.
        missing os or browser names are shown as Unknown.

        Parameters:
            twid: time window of the request.
            flow: the http request.
            user_agent: os, browser and the full user agent string.
            vendor: MAC vendor of the source ip.
        """
        os_type: str = user_agent.get("os_type") or "Unknown"
        os_name: str = user_agent.get("os_name") or "Unknown"
        browser: str = user_agent.get("browser") or "Unknown"
        user_agent_string: str = user_agent.get("user_agent", "")
        description: str = (
            f"using incompatible user-agent ({user_agent_string}) "
            f"that belongs to OS: {os_name} "
            f"type: {os_type} browser: {browser}. "
            f"while connecting to {flow.host}{flow.uri}. "
            f"IP has MAC vendor: {vendor.capitalize()}"
        )

        evidence: Evidence = Evidence(
            evidence_type=EvidenceType.INCOMPATIBLE_USER_AGENT,
            attacker=Attacker(
                direction=Direction.SRC,
                ioc_type=IoCType.IP,
                value=flow.saddr,
            ),
            threat_level=ThreatLevel.HIGH,
            confidence=1,
            description=description,
            profile=ProfileID(ip=flow.saddr),
            timewindow=TimeWindow(number=int(twid.replace("timewindow", ""))),
            uid=[flow.uid],
            timestamp=flow.starttime,
        )

        self.db.set_evidence(evidence)

    def executable_mime_type(self, twid: str, flow: HTTP) -> None:
        """
        sets one evidence for the host that downloaded an executable and one
        for the server that sent it

        Parameters:
            twid: time window of the download.
            flow: the http flow with the executable mime type.
        """
        description: str = (
            f"Download of an executable with MIME type: {flow.resp_mime_types} "
            f"by {flow.saddr} from {flow.daddr}."
        )
        twid_number = int(twid.replace("timewindow", ""))
        # to add a correlation between the 2 evidence in alerts.json
        evidence_id_of_dstip_as_the_attacker = str(uuid4())
        evidence_id_of_srcip_as_the_attacker = str(uuid4())
        evidence: Evidence = Evidence(
            id=evidence_id_of_srcip_as_the_attacker,
            rel_id=[evidence_id_of_dstip_as_the_attacker],
            evidence_type=EvidenceType.EXECUTABLE_MIME_TYPE,
            attacker=Attacker(
                direction=Direction.SRC,
                ioc_type=IoCType.IP,
                value=flow.saddr,
            ),
            threat_level=ThreatLevel.MEDIUM,
            confidence=1,
            description=description,
            profile=ProfileID(ip=flow.saddr),
            timewindow=TimeWindow(number=twid_number),
            uid=[flow.uid],
            timestamp=flow.starttime,
        )

        self.db.set_evidence(evidence)

        evidence: Evidence = Evidence(
            id=evidence_id_of_dstip_as_the_attacker,
            rel_id=[evidence_id_of_srcip_as_the_attacker],
            evidence_type=EvidenceType.EXECUTABLE_MIME_TYPE,
            attacker=Attacker(
                direction=Direction.DST,
                ioc_type=IoCType.IP,
                value=flow.daddr,
            ),
            threat_level=ThreatLevel.MEDIUM,
            confidence=1,
            description=description,
            profile=ProfileID(ip=flow.daddr),
            timewindow=TimeWindow(number=twid_number),
            uid=[flow.uid],
            timestamp=flow.starttime,
        )

        self.db.set_evidence(evidence)
