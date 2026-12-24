# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import base64
import copy
import json
from dataclasses import asdict
from pathlib import Path
from unittest.mock import Mock

import numpy as np
import pytest

from modules.federated_nn_detector.federated_nn_detector import (
    FederatedNNDetector,
)
from modules.federated_nn_detector.neural_network import encode_weights
from slips_files.core.flows.suricata import SuricataFlow
from slips_files.core.flows.zeek import ARP, Conn
from slips_files.core.structures.evidence import EvidenceType
from tests.module_factory import ModuleFactory


def create_module(tmp_path: Path) -> FederatedNNDetector:
    """Create the module with its log in tmp_path and no peers."""
    module = ModuleFactory().create_federated_nn_detector_obj()
    module.quality_log_path = str(tmp_path / "models.log")
    return module


def create_conn_flow(
    rng: np.random.Generator, uid: str, malicious: bool
) -> dict:
    """
    A conn flow as Slips stores it. Malicious flows look like SSH password
    guessing: short, few packets, port 22. Benign ones like web browsing.
    """
    if malicious:
        dport, packets, size, state = "22", 4, 300, "S0"
    else:
        dport, packets, size, state = "443", 40, 40000, "SF"
    return asdict(
        Conn(
            starttime="1700000000.0",
            uid=uid,
            saddr=f"192.168.1.{rng.integers(2, 250)}",
            daddr="192.168.1.1",
            dur=float(
                rng.uniform(0.1, 1) if malicious else rng.uniform(5, 60)
            ),
            proto="tcp",
            appproto="ssh" if malicious else "ssl",
            sport=str(rng.integers(30000, 60000)),
            dport=dport,
            spkts=int(packets + rng.integers(0, 3)),
            dpkts=int(packets + rng.integers(0, 3)),
            sbytes=int(size * rng.uniform(0.8, 1.2)),
            dbytes=int(size * rng.uniform(0.8, 1.2)),
            state=state,
            history="ShADadf",
            ground_truth_label="Malicious" if malicious else "Benign",
        )
    )


def create_suricata_flow(uid: str) -> dict:
    """A conn flow as Slips stores it when it reads Suricata's eve.json."""
    return asdict(
        SuricataFlow(
            uid=uid,
            saddr="192.168.1.5",
            sport="40000",
            daddr="192.168.1.1",
            dport="22",
            proto="tcp",
            appproto="ssh",
            starttime="1700000000.0",
            endtime="1700000001.0",
            spkts=4,
            dpkts=4,
            sbytes=300,
            dbytes=300,
            state="established",
            dur="1.0",
        )
    )


def create_window(
    rng: np.random.Generator, malicious: int, benign: int
) -> list[tuple[dict, str]]:
    """
    The flows of a labeled window, as get_alert_labeled_flows() returns
    them.
    """
    window = []
    for number in range(malicious):
        flow = create_conn_flow(rng, f"Cmal{number}", True)
        window.append((flow, "malicious"))
    for number in range(benign):
        window.append(
            (create_conn_flow(rng, f"Cben{number}", False), "benign")
        )
    return window


def learn(module: FederatedNNDetector, window: list[tuple[dict, str]]) -> None:
    """Give the module one labeled window."""
    module.db.get_alert_labeled_flows.return_value = window
    module.learn_from_window({"window_start": 0.0, "window_end": 300.0})


def create_uniform_weights(module: FederatedNNDetector, value: float) -> dict:
    """Weights with our model's shapes, all set to value."""
    return {
        name: np.full_like(weights, value)
        for name, weights in module.shared_weights.items()
    }


def wrap_like_the_pigeon(peer: str, message: dict | bytes) -> str:
    """
    Wrap a message the way the pigeon puts it in the P2P channel. A dict
    is sent as JSON, bytes as they are.
    """
    if isinstance(message, dict):
        message = json.dumps(message).encode()
    return json.dumps(
        {
            "message_type": "go_data",
            "message_contents": {
                "reporter": peer,
                "report_time": 1700000000,
                "message": base64.b64encode(message).decode(),
            },
        }
    )


@pytest.mark.parametrize("finetune_epochs", [0, 5])
def test_a_window_with_both_labels_is_trained_and_shared(
    tmp_path: Path, finetune_epochs: int
) -> None:
    """The peers get the local model from before its fine-tune, and the
    fine-tune doesn't change the optimizer state the next window trains
    from."""
    module = create_module(tmp_path)
    module.finetune_epochs = finetune_epochs
    initial_weights = {
        name: weights.copy() for name, weights in module.shared_weights.items()
    }

    learn(module, create_window(np.random.default_rng(1), 20, 80))

    assert not np.array_equal(
        module.shared_weights["hidden_weight"],
        initial_weights["hidden_weight"],
    )
    is_shared_the_local_model = np.array_equal(
        module.shared_weights["hidden_weight"],
        module.local_model.weights["hidden_weight"],
    )
    assert is_shared_the_local_model is (finetune_epochs == 0)
    steps = module.local_model.optimizer_state["hidden_weight"]["step"]
    assert steps == module.training_epochs


@pytest.mark.parametrize("label", ["malicious", "benign"])
def test_a_window_with_one_label_is_not_trained_but_still_merged(
    tmp_path: Path, label: str
) -> None:
    """Our model, trained on an earlier window, is still merged with a
    peer's model."""
    module = create_module(tmp_path)
    learn(module, create_window(np.random.default_rng(1), 5, 5))
    module.peer_weights = {"peer": create_uniform_weights(module, 1.0)}
    trained_weights = module.local_model.weights["hidden_weight"].copy()
    shared_weights = module.shared_weights["hidden_weight"].copy()
    window = [
        (flow, label)
        for flow, _ in create_window(np.random.default_rng(2), 5, 5)
    ]

    learn(module, window)

    assert np.array_equal(
        module.local_model.weights["hidden_weight"], trained_weights
    )
    assert np.allclose(
        module.merged_model.weights["hidden_weight"],
        (shared_weights + 1.0) / 2,
    )


def test_the_merged_model_is_fine_tuned_on_a_trained_window(
    tmp_path: Path,
) -> None:
    """The merged model fine-tunes on the window's batch from a copy of the
    local training's optimizer state, which stays as it was."""
    module = create_module(tmp_path)
    module.peer_weights = {"peer": create_uniform_weights(module, 0.0)}

    learn(module, create_window(np.random.default_rng(9), 10, 30))

    plain_average = (module.shared_weights["hidden_weight"] + 0.0) / 2
    assert not np.allclose(
        module.merged_model.weights["hidden_weight"], plain_average
    )
    merged_steps = module.merged_model.optimizer_state["hidden_weight"]["step"]
    assert merged_steps == module.training_epochs + module.finetune_epochs
    local_steps = module.local_model.optimizer_state["hidden_weight"]["step"]
    assert local_steps == module.training_epochs


def test_every_window_is_sent_to_the_peers(tmp_path: Path) -> None:
    """Our shared model goes to every peer, and a peer reads back exactly
    the weights we sent."""
    sender = create_module(tmp_path)
    receiver = create_module(tmp_path)

    learn(sender, create_window(np.random.default_rng(3), 10, 10))

    channel, sent = sender.db.publish.call_args.args
    sent = json.loads(sent)
    assert (channel, sent["recipient"]) == ("p2p_pygo", "*")
    receiver.store_peer_model(
        wrap_like_the_pigeon("sender", base64.b64decode(sent["message"]))
    )
    for name, weights in sender.shared_weights.items():
        assert np.array_equal(receiver.peer_weights["sender"][name], weights)


def test_only_the_latest_model_of_each_peer_is_kept(tmp_path: Path) -> None:
    """A peer's new model takes the place of its previous one."""
    module = create_module(tmp_path)
    for value in (1.0, 2.0, 3.0):
        for peer in ("peer_a", "peer_b"):
            module.store_peer_model(
                wrap_like_the_pigeon(
                    peer,
                    {
                        "message_type": "federated_nn_model",
                        "weights": encode_weights(
                            create_uniform_weights(module, value)
                        ),
                    },
                )
            )

    assert set(module.peer_weights) == {"peer_a", "peer_b"}
    assert module.peer_weights["peer_a"]["output_bias"].tolist() == [3.0, 3.0]


@pytest.mark.parametrize(
    "message",
    [
        pytest.param(
            json.dumps(
                {"message_type": "peer_update", "message_contents": {}}
            ),
            id="peer update",
        ),
        pytest.param(
            wrap_like_the_pigeon("peer", {"message_type": "report"}),
            id="report",
        ),
        pytest.param(
            wrap_like_the_pigeon(
                "peer",
                {
                    "message_type": "federated_nn_model",
                    "weights": base64.b64encode(b"short").decode(),
                },
            ),
            id="model that doesn't fit",
        ),
        pytest.param(
            wrap_like_the_pigeon("peer", b"[" * 100_000), id="deeply nested"
        ),
        pytest.param("not json", id="not json"),
    ],
)
def test_other_p2p_messages_are_ignored(tmp_path: Path, message: str) -> None:
    """Only models that fit ours are kept, and no message stops the
    module."""
    module = create_module(tmp_path)

    module.store_peer_model(message)

    assert module.peer_weights == {}


def test_without_peers_there_is_no_merged_model(tmp_path: Path) -> None:
    """Until a peer sends a model, nothing checks the live flows."""
    module = create_module(tmp_path)

    learn(module, create_window(np.random.default_rng(4), 10, 10))
    module.check_live_flow(
        {
            "flow": create_conn_flow(np.random.default_rng(5), "C1", True),
            "twid": "timewindow1",
        }
    )

    assert module.merged_model is None
    module.db.set_evidence.assert_not_called()


def test_without_a_trained_peer_model_there_is_no_merged_model(
    tmp_path: Path,
) -> None:
    """A peer's model that never trained is not merged, as its verdicts mean
    nothing, so without another peer's model there is no merged model."""
    module = create_module(tmp_path)
    module.peer_weights = {"peer": copy.deepcopy(module.initial_weights)}
    window = [
        (flow, "benign")
        for flow, _ in create_window(np.random.default_rng(11), 5, 5)
    ]

    learn(module, window)

    assert module.merged_model is None
    line = Path(module.quality_log_path).read_text().strip()
    assert "| not trained, one label | merged with 0 peers |" in line
    assert line.endswith("| local none | merged none")


def test_models_that_never_trained_are_left_out_of_the_merge(
    tmp_path: Path,
) -> None:
    """Peers whose model never trained are left out, and while our model
    never trained, the trained peers' average stands in for it."""
    module = create_module(tmp_path)
    module.peer_weights = {
        "trained": create_uniform_weights(module, 1.0),
        **{
            f"untrained{number}": copy.deepcopy(module.initial_weights)
            for number in range(5)
        },
    }

    assert module.merge_with_peers(None) == 1

    for weights in module.merged_model.weights.values():
        assert np.allclose(weights, 1.0)


@pytest.mark.parametrize("is_malicious", [True, False])
@pytest.mark.parametrize("record", ["conn", "arp"])
def test_the_merged_model_sets_evidence_for_malicious_live_flows(
    tmp_path: Path, is_malicious: bool, record: str
) -> None:
    """The merged model's verdict on a live conn flow or ARP record decides
    the evidence. ARP records have no ports."""
    module = create_module(tmp_path)
    module.merged_model = Mock()
    module.merged_model.predict_malicious.return_value = np.array(
        [is_malicious]
    )
    if record == "conn":
        flow = create_conn_flow(np.random.default_rng(6), "C1", True)
        ports = (flow["sport"], "22")
        flow_description = (
            f"Src IP {flow['saddr']}:{flow['sport']} to 192.168.1.1:22"
        )
    else:
        flow = asdict(
            ARP(
                starttime="1700000000.0",
                uid="A1",
                saddr="192.168.1.5",
                daddr="192.168.1.1",
                smac="",
                dmac="",
                src_hw="",
                dst_hw="",
                operation="request",
            )
        )
        ports = (None, None)
        flow_description = "Src IP 192.168.1.5 to 192.168.1.1"

    module.check_live_flow({"flow": flow, "twid": "timewindow3"})

    if not is_malicious:
        module.db.set_evidence.assert_not_called()
        return
    evidence = module.db.set_evidence.call_args.args[0]
    assert evidence.evidence_type == EvidenceType.FEDERATED_NN_MALICIOUS_FLOW
    assert evidence.attacker.value == flow["saddr"]
    assert evidence.victim.value == flow["daddr"]
    assert evidence.timewindow.number == 3
    assert evidence.uid == [flow["uid"]]
    assert evidence.confidence == 0.1
    assert evidence.description.endswith(flow_description)
    assert (evidence.src_port, evidence.dst_port) == ports


def test_slips_own_p2p_connections_get_no_evidence(tmp_path: Path) -> None:
    """A flow of Slips' own P2P connections is never evidence, as in the ML
    modules, even when the merged model finds it malicious."""
    module = create_module(tmp_path)
    module.merged_model = Mock()
    module.merged_model.predict_malicious.return_value = np.array([True])
    module.db.is_p2p_related_flow.return_value = True
    flow = create_conn_flow(np.random.default_rng(12), "C1", True)

    module.check_live_flow({"flow": flow, "twid": "timewindow1"})

    module.db.is_p2p_related_flow.assert_called_once_with(
        flow["saddr"], flow["sport"], flow["daddr"], flow["dport"], "tcp"
    )
    module.db.set_evidence.assert_not_called()


def test_a_window_is_logged_with_the_models_scores(tmp_path: Path) -> None:
    """Both models are scored against the ground truth before they train
    on the window."""
    module = create_module(tmp_path)
    module.peer_weights = {"peer": create_uniform_weights(module, 0.0)}
    learn(module, create_window(np.random.default_rng(8), 3, 4))
    # finds every flow malicious until it trains a second time
    module.local_model.predict_malicious = lambda rows: np.full(
        len(rows),
        module.local_model.optimizer_state["hidden_weight"]["step"]
        == module.training_epochs,
    )
    module.merged_model = Mock()
    module.merged_model.predict_malicious.return_value = np.array([False] * 7)

    learn(module, create_window(np.random.default_rng(7), 3, 4))

    line = Path(module.quality_log_path).read_text().splitlines()[-1]
    assert "| malicious 3 | benign 4 | trained on 6 flows |" in line
    assert "| merged with 1 peers | with ground truth 7 |" in line
    assert "| local TP 3 FP 4 TN 0 FN 0 F1 0.600 |" in line
    assert "| merged TP 0 FP 0 TN 4 FN 3 F1 0.000" in line


@pytest.mark.parametrize("flow_source", ["zeek", "suricata"])
def test_without_ground_truth_no_scores_are_logged(
    tmp_path: Path, flow_source: str
) -> None:
    """Live traffic has no ground truth, so there is nothing to score.
    Suricata's flows don't even have the field."""
    module = create_module(tmp_path)
    if flow_source == "zeek":
        window = create_window(np.random.default_rng(10), 3, 4)
        for flow, _ in window:
            flow["ground_truth_label"] = ""
    else:
        window = [
            (create_suricata_flow("S1"), "malicious"),
            (create_suricata_flow("S2"), "benign"),
        ]

    learn(module, window)

    line = Path(module.quality_log_path).read_text().strip()
    assert line.endswith("| merged with 0 peers | with ground truth 0")
