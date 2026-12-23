# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from modules.federated_nn_detector.flow_features import (
    FEATURES,
    encode_state,
    extract_features,
    load_global_scaler,
)
from slips_files.common.abstracts.ml_module_base import MLBaseDetection
from slips_files.core.flows.zeek import ARP, Conn
from tests.module_factory import ModuleFactory


def test_the_features_of_a_conn_flow() -> None:
    """A conn flow gives the 18 features the global scaler was fit on."""
    _module = ModuleFactory().create_federated_nn_detector_obj()
    flow = Conn(
        starttime="1700000000.0",
        uid="C1",
        saddr="192.168.1.2",
        daddr="10.0.0.1",
        dur=2,
        proto="tcp",
        appproto="http",
        sport="40000",
        dport="80",
        spkts=10,
        dpkts=8,
        sbytes=1000,
        dbytes=4000,
        state="SF",
        history="ShADadf",
    )

    assert dict(zip(FEATURES, extract_features(flow))) == {
        "dur": 2.0,
        "sport": 40000.0,
        "dport": 80.0,
        "spkts": 10.0,
        "dpkts": 8.0,
        "sbytes": 1000.0,
        "dbytes": 4000.0,
        "proto": 0.0,
        "appproto": 0.0,
        "state": 1.0,
        "saddr_num": float(3232235778 % 1_000_000),
        "daddr_num": float(167772161 % 1_000_000),
        "dir_num": 1.0,
        "total_bytes": 5000.0,
        "total_pkts": 18.0,
        "avg_pkt_size": 100.0,
        "throughput": 2500.0,
        "history_len": 7.0,
    }


def test_the_features_of_an_arp_record() -> None:
    """ARP records have no ports, packets or bytes, so those count as 0."""
    _module = ModuleFactory().create_federated_nn_detector_obj()
    flow = ARP(
        starttime="1700000000.0",
        uid="A1",
        saddr="192.168.1.2",
        daddr="192.168.1.1",
        smac="",
        dmac="",
        src_hw="",
        dst_hw="",
        operation="request",
    )

    features = dict(zip(FEATURES, extract_features(flow)))

    assert features["proto"] == 4.0
    assert features["appproto"] == 10.0
    assert features["dir_num"] == 1.0
    assert {
        name: value
        for name, value in features.items()
        if name
        not in ("proto", "appproto", "dir_num", "saddr_num", "daddr_num")
    } == {
        name: 0.0
        for name in FEATURES
        if name
        not in ("proto", "appproto", "dir_num", "saddr_num", "daddr_num")
    }


@pytest.mark.parametrize(
    "state, packets",
    [
        (state, packets)
        for state in (
            "SF",
            "S0",
            "S1",
            "REJ",
            "RSTO",
            "RSTOS0",
            "SH",
            "OTH",
            "Established",
            "Not Established",
            "new",
            "closed",
            "SA_SA",
            "PA_FA",
            "EST",
            "RST_FIN",
            "FIN_RST",
            "ECO",
            "",
        )
        for packets in (2.0, 6.0)
    ],
)
def test_the_state_is_encoded_like_the_ml_modules_do(
    state: str, packets: float
) -> None:
    """The global scaler was fit with MLBaseDetection._infer_state(), so
    the copy must stay equal."""
    _module = ModuleFactory().create_federated_nn_detector_obj()

    assert encode_state(state, packets, 0.0) == MLBaseDetection._infer_state(
        None, state, packets, 0.0
    )


@pytest.mark.parametrize(
    "proto", ["tcp", "udp", "icmp", "icmp-ipv6", "arp", " UDP ", "gre", ""]
)
def test_the_protocol_is_encoded_like_the_ml_modules_do(proto: str) -> None:
    """The global scaler was fit with MLBaseDetection._encode_proto(), so
    the copy must stay equal."""
    _module = ModuleFactory().create_federated_nn_detector_obj()
    features = dict(
        zip(FEATURES, extract_features(SimpleNamespace(proto=proto)))
    )

    assert features["proto"] == MLBaseDetection._encode_proto(None, proto)


def test_a_scaler_fit_on_other_features_is_refused(tmp_path: Path) -> None:
    """A scaler whose features don't match the module's is refused."""
    _module = ModuleFactory().create_federated_nn_detector_obj()
    scaler = tmp_path / "scaler.json"
    scaler.write_text(
        json.dumps({"features": FEATURES[::-1], "mean": [0], "scale": [1]})
    )

    with pytest.raises(ValueError):
        load_global_scaler(str(scaler))
