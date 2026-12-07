# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
"""
Data classes for all types of zeek flows
"""

import hashlib
import json
from dataclasses import (
    asdict,
    dataclass,
    field,
)
from typing import Any, List
from slips_files.common.slips_utils import utils


@dataclass(kw_only=True)
class BaseFlow:
    """A base class for zeek flows, containing common fields."""

    interface: str = field(default="default")


@dataclass(kw_only=True)
class Conn(BaseFlow):
    # TODO if you're going to add fields to this class remember to drop
    #  them if they're not needed in flow ML detection or they'll cause errs
    # drop them in the list called to_drop
    starttime: str
    uid: str
    saddr: str
    daddr: str

    dur: float

    proto: str
    appproto: str

    sport: str
    dport: str

    spkts: int
    dpkts: int

    sbytes: int
    dbytes: int

    state: str
    history: str

    smac: str = ""
    dmac: str = ""

    # this is for when you give flows labeled by the netflow labeler
    # https://github.com/stratosphereips/netflowlabeler
    ground_truth_label: str = ""
    detailed_ground_truth_label: str = ""

    endtime: float = 0.0
    pkts: int = 0
    bytes: int = 0
    state_hist: str = ""

    # will be filled by the AIDManager() later
    aid: str = field(default="")
    # filled later by timeline.py
    dport_name: str = field(default="")
    timestamp_human: str = field(default="")

    interpreted_state: str = field(default="")

    type_: str = field(default="conn")
    dir_: str = field(default="->")

    def __post_init__(self) -> None:
        self.endtime = float(self.starttime) + float(self.dur)
        self.pkts: int = self.spkts + self.dpkts
        self.bytes: int = self.sbytes + self.dbytes
        self.state_hist: str = self.history or self.state
        # happens in zeek v7.1.0, set it to empty so it doesn't break slips
        if self.proto == "unknown_transport":
            self.proto = ""


@dataclass(kw_only=True)
class DNS(BaseFlow):
    starttime: str
    uid: str
    saddr: str
    daddr: str

    sport: str
    dport: str
    proto: str

    query: str

    qclass_name: str
    qtype_name: str
    rcode_name: str

    answers: List[str]
    TTLs: str
    ground_truth_label: str = ""
    detailed_ground_truth_label: str = ""
    mdns_bindings: List[str] = field(default_factory=list)

    answers: List[str] = field(default_factory=list)
    type_: str = field(default="dns")

    def __post_init__(self) -> None:
        # If the answer is only 1, Zeek gives a string
        # so convert to a list
        self.answers = (
            [self.answers] if isinstance(self.answers, str) else self.answers
        )
        self.mdns_bindings = (
            [self.mdns_bindings]
            if isinstance(self.mdns_bindings, str) and self.mdns_bindings
            else self.mdns_bindings or []
        )


@dataclass(kw_only=True)
class HTTP(BaseFlow):
    starttime: str
    uid: str
    saddr: str
    daddr: str

    method: str
    host: str
    uri: str

    version: int
    user_agent: str

    request_body_len: int
    response_body_len: int

    status_code: str
    status_msg: str

    resp_mime_types: str
    resp_fuids: str

    sport: int | str = ""
    dport: int | str = ""
    trans_depth: int | str = ""
    orig_mime_types: list[str] | str = ""
    orig_fuids: list[str] | str = ""
    request_content_type: str = ""
    response_content_type: str = ""
    request_content_encoding: str = ""
    response_content_encoding: str = ""
    request_headers_complete: bool | str = False
    response_headers_complete: bool | str = False

    ground_truth_label: str = ""
    detailed_ground_truth_label: str = ""

    type_: str = field(default="http")

    def __post_init__(self) -> None:
        """
        zeek tab logs write "(empty)" for a header with no value, we turn it
        back into an empty string
        """
        for header_field in (
            "request_content_type",
            "response_content_type",
            "request_content_encoding",
            "response_content_encoding",
        ):
            if getattr(self, header_field) == "(empty)":
                setattr(self, header_field, "")


@dataclass(kw_only=True)
class SSL(BaseFlow):
    starttime: str
    uid: str
    saddr: str
    daddr: str

    version: str
    sport: str
    dport: str

    cipher: str
    resumed: str

    established: str
    cert_chain_fuids: str
    client_cert_chain_fuids: str

    subject: str

    issuer: str
    validation_status: str
    curve: str
    server_name: str

    ja3: str
    ja3s: str
    is_DoH: str

    ground_truth_label: str = ""
    detailed_ground_truth_label: str = ""

    type_: str = field(default="ssl")


@dataclass(kw_only=True)
class SSH(BaseFlow):
    starttime: float
    uid: str
    saddr: str
    daddr: str

    version: int
    auth_success: bool
    auth_attempts: int

    client: str
    server: str
    cipher_alg: str
    mac_alg: str

    compression_alg: str
    kex_alg: str

    host_key_alg: str
    host_key: str
    sport: str = ""
    dport: str = ""

    ground_truth_label: str = ""
    detailed_ground_truth_label: str = ""

    type_: str = field(default="ssh")


@dataclass(kw_only=True)
class DHCP(BaseFlow):
    starttime: float
    uids: List[str]
    client_addr: str
    server_addr: str
    host_name: str

    smac: str  # this is the client mac
    requested_addr: str

    ground_truth_label: str = ""
    detailed_ground_truth_label: str = ""

    saddr: str = ""
    daddr: str = ""
    type_: str = field(default="dhcp")

    def __post_init__(self) -> None:
        # Some zeek flow don't have saddr or daddr,
        # seen in dhcp.log and notice.log use the mac
        # address instead
        self.saddr = self.client_addr
        self.daddr = self.server_addr
        # if the client_addr is empty, use the mac address
        if not self.saddr and not self.daddr:
            self.saddr = self.smac


@dataclass(kw_only=True)
class FTP(BaseFlow):
    starttime: float
    uid: str
    saddr: str
    daddr: str

    used_port: int

    ground_truth_label: str = ""
    detailed_ground_truth_label: str = ""

    type_: str = field(default="ftp")


@dataclass(kw_only=True)
class SMTP(BaseFlow):
    starttime: float
    uid: str
    saddr: str
    daddr: str

    sport: str
    dport: str

    last_reply: str

    ground_truth_label: str = ""
    detailed_ground_truth_label: str = ""

    type_: str = field(default="smtp")


@dataclass(kw_only=True)
class Tunnel(BaseFlow):
    starttime: str
    uid: str
    saddr: str
    daddr: str

    sport: int
    dport: int

    tunnel_type: str
    action: str

    ground_truth_label: str = ""
    detailed_ground_truth_label: str = ""

    type_: str = field(default="tunnel")


@dataclass(kw_only=True)
class Notice(BaseFlow):
    starttime: str
    saddr: str
    daddr: str

    sport: int
    dport: int

    note: str
    msg: str

    scanned_port: str
    scanning_ip: str

    # TODO srsly what is this?
    dst: str

    ground_truth_label: str = ""
    detailed_ground_truth_label: str = ""

    # every evidence needs a uid, notice.log flows dont have one by
    # default, slips adds one to them to be able to deal with it.
    uid: str = field(default_factory=utils.generate_uid)
    type_: str = field(default="notice")

    def __post_init__(self) -> None:
        # portscan notices don't have id.orig_h or id.resp_h
        # fields, instead they have src and dst
        if not self.uid:
            self.uid = utils.generate_uid()
        if not self.saddr:
            self.saddr = self.scanning_ip

        if not self.daddr:
            # set daddr to src for now because the notice
            # that contains portscan doesn't have
            # a dst field and slips needs it to work
            self.daddr = self.dst or self.saddr

        if not self.dport:
            # set the dport to the p field if it's there
            self.dport = self.scanned_port

        if not self.scanned_port:
            # set the dport to the p field if it's there
            self.dport = self.dport


@dataclass(kw_only=True)
class Files(BaseFlow):
    starttime: str
    uid: str
    saddr: str
    daddr: str

    size: int  # downloaded file size
    md5: str

    source: str
    analyzers: str
    sha1: str

    tx_hosts: List[str]
    rx_hosts: List[str]

    ground_truth_label: str = ""
    detailed_ground_truth_label: str = ""

    type_: str = field(default="files")

    def __post_init__(self) -> None:
        if not isinstance(self.tx_hosts, list):
            self.tx_hosts = [self.tx_hosts]
        if saddr := self.tx_hosts[0]:
            self.saddr = saddr

        if not isinstance(self.rx_hosts, list):
            self.rx_hosts = [self.rx_hosts]

        if daddr := self.rx_hosts[0]:
            self.daddr = daddr


@dataclass(kw_only=True)
class ARP(BaseFlow):
    starttime: str
    uid: str
    saddr: str
    daddr: str

    smac: str
    dmac: str

    src_hw: str
    dst_hw: str

    operation: str
    # the following fields are necessary for the add_flow() function
    # the main goal is to treal ARP flows as conn.log flows and show
    # them in the timeline #TODO find a better way
    dur: str = "0"
    proto: str = "ARP"
    state: str = ""
    pkts: int = 0
    sport: str = ""
    dport: str = ""
    bytes: str = ""
    sbytes: str = ""
    dbytes: str = ""
    spkts: str = ""
    dpkts: str = ""
    appproto: str = ""

    ground_truth_label: str = ""
    detailed_ground_truth_label: str = ""

    type_: str = field(default="arp")


@dataclass(kw_only=True)
class Software(BaseFlow):
    starttime: str
    uid: str
    saddr: str
    sport: int

    software: str

    unparsed_version: str
    version_major: str
    version_minor: str
    software_name: str = ""
    # software log lines dont have daddr
    daddr: str = ""
    ground_truth_label: str = ""
    detailed_ground_truth_label: str = ""

    http_browser: str = ""
    type_: str = field(default="software")

    def __post_init__(self) -> None:
        if not self.software and self.software_name:
            self.software = self.software_name
        # store info about everything except http:broswer
        # we're already reading browser UA from http.log
        self.http_browser = self.software == "HTTP::BROWSER"


@dataclass(kw_only=True)
class Weird(BaseFlow):
    starttime: str
    uid: str
    saddr: str
    daddr: str

    name: str
    addl: str

    record_id: str = ""
    type_: str = field(default="weird")

    def __post_init__(self) -> None:
        """
        gives this line its own id. a weird line has the uid of its
        connection, and without this it replaces the http or other flow saved
        with the same uid.
        """
        if not self.record_id:
            fields_as_json = json.dumps(
                asdict(self), sort_keys=True, default=str
            )
            fields_hash = hashlib.sha256(fields_as_json.encode()).hexdigest()
            self.record_id = f"{self.uid}:weird:{fields_hash[:32]}"


@dataclass(kw_only=True)
class Login(BaseFlow):
    """A Zeek login.log entry for telnet, rlogin, or rsh activity."""

    starttime: str
    uid: str
    saddr: str
    daddr: str

    sport: str
    dport: str

    proto: str
    success: bool
    confused: bool
    user: str
    client_user: str
    password: str

    type_: str = field(default="login")

    def __post_init__(self) -> None:
        self.success = self._to_bool(self.success)
        self.confused = self._to_bool(self.confused)

    def _to_bool(self, value: bool | str) -> bool:
        if isinstance(value, bool):
            return value
        return str(value).lower() in ("t", "true", "1")


@dataclass(kw_only=True)
class PacketTiming(BaseFlow):
    """
    The times and sizes of the last packets seen in one direction of a TCP
    connection, as logged by zeek-scripts/packet-timing.zeek. Packet contents
    are never included.
    """

    starttime: Any = ""
    uid: str = ""
    saddr: str = ""
    daddr: str = ""
    sport: int | str = ""
    dport: int | str = ""
    proto: str = "tcp"
    is_orig: bool | str = True
    kind: str = "data"
    history: str = ""
    service: Any = ""
    times: Any = field(default_factory=list)
    lengths: Any = field(default_factory=list)
    event_count: int | str = 0
    orig_bytes: int | str = 0
    resp_bytes: int | str = 0
    record_id: str = ""
    type_: str = "packet_timing"

    def __post_init__(self) -> None:
        """
        Gives this line its own id. Zeek logs many packet timing lines for
        the same connection, so the connection uid alone can't tell them
        apart.
        """
        if not self.record_id:
            fields_as_json = json.dumps(
                asdict(self), sort_keys=True, default=str
            )
            fields_hash = hashlib.sha256(fields_as_json.encode()).hexdigest()
            self.record_id = f"{self.uid}:packet:{fields_hash[:32]}"


@dataclass(kw_only=True)
class BaseSMBFlow(BaseFlow):
    """
    One line of smb_mapping.log, smb_files.log, smb_cmd.log, ntlm.log or
    dce_rpc.log. They share most fields, so each log fills the ones it has.
    File contents are never included.
    """

    starttime: Any = ""
    uid: str = ""
    saddr: str = ""
    daddr: str = ""
    sport: int | str = ""
    dport: int | str = ""
    path: str = ""
    service: str = ""
    share_type: str = ""
    action: str = ""
    name: str = ""
    prev_name: str = ""
    size: int | str = 0
    fuid: str = ""
    file_id: str = ""
    command: str = ""
    sub_command: str = ""
    status: str = ""
    version: str = ""
    username: str = ""
    domainname: str = ""
    success: bool | str = ""
    endpoint: str = ""
    operation: str = ""
    named_pipe: str = ""
    rtt: float | str = ""
    # when the file operation happened, added by zeek-scripts/smb-logging.zeek
    event_ts: float | str = ""
    write_seen: bool | str = ""
    read_seen: bool | str = ""
    record_id: str = ""
    type_: str = ""

    def __post_init__(self) -> None:
        """
        Uses the time of the operation as the start time when zeek logged it,
        and gives this line its own id. One connection has many of these
        lines, so the connection uid alone can't tell them apart.
        """
        if self.event_ts not in ("", "-", None):
            self.starttime = float(self.event_ts)
        if not self.record_id:
            fields_as_json = json.dumps(
                asdict(self), sort_keys=True, default=str
            )
            fields_hash = hashlib.sha256(fields_as_json.encode()).hexdigest()
            self.record_id = f"{self.uid}:smb:{fields_hash[:32]}"


@dataclass(kw_only=True)
class SMBShareMapping(BaseSMBFlow):
    """A share that a client opened on a server, from smb_mapping.log."""

    type_: str = "smb_mapping"


@dataclass(kw_only=True)
class SMBFileAction(BaseSMBFlow):
    """Something done to a file over SMB, from smb_files.log."""

    type_: str = "smb_files"


@dataclass(kw_only=True)
class SMBCommand(BaseSMBFlow):
    """An SMB command and how the server replied, from smb_cmd.log."""

    type_: str = "smb_cmd"


@dataclass(kw_only=True)
class NTLM(BaseSMBFlow):
    """A Windows login attempt, from ntlm.log. The result may be missing."""

    type_: str = "ntlm"


@dataclass(kw_only=True)
class DCERPC(BaseSMBFlow):
    """
    A request to run something on a server, from dce_rpc.log. It doesn't say
    whether the server really ran it.
    """

    type_: str = "dce_rpc"
