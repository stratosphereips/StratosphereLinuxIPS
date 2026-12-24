# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
"""
Turns a conn flow or an ARP record into the 18 numbers the network reads,
and reads the global scaler that scales them.
"""

import ipaddress
import json
from typing import Any

import numpy as np

# the global scaler was fit on these features, in this order
FEATURES = [
    "dur",
    "sport",
    "dport",
    "spkts",
    "dpkts",
    "sbytes",
    "dbytes",
    "proto",
    "appproto",
    "state",
    "saddr_num",
    "daddr_num",
    "dir_num",
    "total_bytes",
    "total_pkts",
    "avg_pkt_size",
    "throughput",
    "history_len",
]
# same as MLBaseDetection._encode_proto(), which the global scaler was fit with
PROTOCOLS = {"tcp": 0.0, "udp": 1.0, "icmp": 2.0, "icmp-ipv6": 3.0, "arp": 4.0}
APPLICATION_PROTOCOLS = {
    "http": 0.0,
    "dns": 1.0,
    "ssl": 2.0,
    "ssh": 3.0,
    "smtp": 4.0,
    "ftp": 5.0,
    "pop3": 6.0,
    "imap": 7.0,
    "telnet": 8.0,
    "https": 9.0,
}


def read_number(value: Any) -> float:
    """
    Read a flow field as a number. Missing or text values count as 0.

    Parameters:
        value: the field's value.

    Returns:
        The value as a number.
    """
    try:
        number = float(value)
    except (TypeError, ValueError):
        return 0.0
    if number != number:
        return 0.0
    return number


def encode_state(state: str, spkts: float, dpkts: float) -> float:
    """
    Tell whether a connection was established (1) or not (0).
    Same as MLBaseDetection._infer_state(), which the global scaler was
    fit with.

    Parameters:
        state: the flow's state, e.g. "SF" or "established".
        spkts: the packets the source sent.
        dpkts: the packets the destination sent.

    Returns:
        1.0 when the connection was established, else 0.0.
    """
    packets = int(spkts + dpkts)
    prefix = state.split("_")[0]
    lowered = state.lower()
    if "new" in lowered or lowered == "established":
        return 1.0
    if "closed" in lowered or lowered == "not established":
        return 0.0
    if state in ("S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR"):
        return 0.0
    if state in ("S1", "SF", "S2", "S3", "RSTO", "RSTP", "OTH"):
        return 1.0
    if "S" in prefix and "A" in prefix:
        return 1.0
    if "PA" in prefix or "EST" in prefix:
        return 1.0
    if any(flag in prefix for flag in ("ECO", "ECR", "URH", "URP")):
        return 1.0
    if "RST" in prefix or "FIN" in prefix:
        return 0.0 if packets <= 3 else 1.0
    return 0.0


def encode_ip(address: Any) -> float:
    """
    Turn an IP into a number of at most 6 digits, 0 when it's missing.

    Parameters:
        address: the IP address.

    Returns:
        The IP as a number.
    """
    if not address:
        return 0.0
    return float(int(ipaddress.ip_address(str(address))) % 1_000_000)


def extract_features(flow: Any) -> list[float]:
    """
    Read the 18 features of a conn flow or an ARP record, in the order of
    FEATURES. ARP records lack most conn fields, so those count as 0.

    Parameters:
        flow: a flow object from slips_files/core/flows/.

    Returns:
        The 18 feature values.
    """
    duration = read_number(getattr(flow, "dur", 0))
    spkts = read_number(getattr(flow, "spkts", 0))
    dpkts = read_number(getattr(flow, "dpkts", 0))
    sbytes = read_number(getattr(flow, "sbytes", 0))
    dbytes = read_number(getattr(flow, "dbytes", 0))
    history = getattr(flow, "history", "")
    application_protocol = str(getattr(flow, "appproto", "")).strip().lower()
    feature_values = {
        "dur": duration,
        "sport": read_number(getattr(flow, "sport", 0)),
        "dport": read_number(getattr(flow, "dport", 0)),
        "spkts": spkts,
        "dpkts": dpkts,
        "sbytes": sbytes,
        "dbytes": dbytes,
        "proto": PROTOCOLS.get(
            str(getattr(flow, "proto", "")).strip().lower(), 0.0
        ),
        "appproto": APPLICATION_PROTOCOLS.get(application_protocol, 10.0),
        "state": encode_state(str(getattr(flow, "state", "")), spkts, dpkts),
        "saddr_num": encode_ip(getattr(flow, "saddr", "")),
        "daddr_num": encode_ip(getattr(flow, "daddr", "")),
        "dir_num": 1.0 if getattr(flow, "dir_", "->") == "->" else 0.0,
        "total_bytes": sbytes + dbytes,
        "total_pkts": spkts + dpkts,
        "avg_pkt_size": sbytes / max(spkts, 1.0),
        "throughput": (sbytes + dbytes) / max(duration, 0.001),
        "history_len": float(len(str(history))) if history else 0.0,
    }
    return [feature_values[feature] for feature in FEATURES]


def load_global_scaler(path: str) -> tuple[np.ndarray, np.ndarray]:
    """
    Read the global scaler. Every peer scales its features with it, so
    the peers' models see the same numbers for the same flow. It was fit
    once on the published datasets in its "source" field and never
    changes.

    Parameters:
        path: the scaler's JSON file.

    Returns:
        The mean and the scale of each feature.
    """
    with open(path) as scaler_file:
        scaler = json.load(scaler_file)
    if scaler["features"] != FEATURES:
        raise ValueError(f"{path} was fit on other features")
    return np.array(scaler["mean"]), np.array(scaler["scale"])
