"""The flow type slips uses for lines of zeek's packet_timing.log."""

import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Any

from slips_files.core.flows.base_flow import BaseFlow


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
