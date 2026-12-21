# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import base64
import json
from dataclasses import asdict
from pathlib import Path
from unittest.mock import Mock, patch

import numpy as np
import pytest

from modules.federated_nn_module.federated_nn_module import (
    FederatedNNModule,
)
from modules.federated_nn_module.neural_network import encode_weights
from slips_files.core.flows.zeek import ARP, Conn
from slips_files.core.structures.evidence import EvidenceType
from tests.module_factory import ModuleFactory

SEND = "modules.federated_nn_module.federated_nn_module.send_b64_to_go"


def create_module(tmp_path: Path) -> FederatedNNModule:
    """Create the module with its log in tmp_path and no peers."""
    module = ModuleFactory().create_federated_nn_module_obj()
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
            dur=float(rng.uniform(0.1, 1) if malicious else rng.uniform(5, 60)),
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


def create_window(
    rng: np.random.Generator, malicious: int, benign: int, labeled: bool = True
) -> list[tuple[dict, str]]:
    """
    The flows of a labeled window, as get_alert_labeled_flows() returns
    them. Unlabeled malicious flows are labeled benign, like the attacks
    this peer's Slips didn't alert on.
    """
    window = []
    for number in range(malicious):
        flow = create_conn_flow(rng, f"Cmal{number}", True)
        window.append((flow, "malicious" if labeled else "benign"))
    for number in range(benign):
        window.append((create_conn_flow(rng, f"Cben{number}", False), "benign"))
    return window


def learn(module: FederatedNNModule, window: list[tuple[dict, str]]) -> None:
    """Give the module one labeled window."""
    module.db.get_alert_labeled_flows.return_value = window
    with patch(SEND):
        module.learn_from_window({"window_start": 0.0, "window_end": 300.0})


def peer_weights(module: FederatedNNModule, value: float) -> dict:
    """Weights with our model's shapes, all set to value."""
    return {
        name: np.full_like(weights, value)
        for name, weights in module.shared_weights.items()
    }


def wrap_like_the_pigeon(peer: str, message: dict) -> str:
    """Wrap a message the way the pigeon puts it in the P2P channel."""
    return json.dumps(
        {
            "message_type": "go_data",
            "message_contents": {
                "reporter": peer,
                "report_time": 1700000000,
                "message": base64.b64encode(
                    json.dumps(message).encode()
                ).decode(),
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
        module.shared_weights["hidden_weight"], initial_weights["hidden_weight"]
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
    module = create_module(tmp_path)
    module.peer_weights = {"peer": peer_weights(module, 1.0)}
    initial_weights = module.local_model.weights["hidden_weight"].copy()
    window = [
        (flow, label) for flow, _ in create_window(np.random.default_rng(2), 5, 5)
    ]

    learn(module, window)

    assert np.array_equal(
        module.local_model.weights["hidden_weight"], initial_weights
    )
    assert np.allclose(
        module.merged_model.weights["hidden_weight"],
        (initial_weights + 1.0) / 2,
    )


def test_the_merged_model_is_fine_tuned_on_a_trained_window(
    tmp_path: Path,
) -> None:
    """The merged model fine-tunes on the window's batch from a copy of the
    local training's optimizer state."""
    module = create_module(tmp_path)
    module.peer_weights = {"peer": peer_weights(module, 0.0)}

    learn(module, create_window(np.random.default_rng(9), 10, 30))

    plain_average = (module.shared_weights["hidden_weight"] + 0.0) / 2
    assert not np.allclose(
        module.merged_model.weights["hidden_weight"], plain_average
    )
    merged_steps = module.merged_model.optimizer_state["hidden_weight"]["step"]
    assert merged_steps == module.training_epochs + module.finetune_epochs


def test_every_window_is_sent_to_the_peers(tmp_path: Path) -> None:
    """Our shared model goes to every peer, and a peer reads back exactly
    the weights we sent."""
    sender = create_module(tmp_path)
    receiver = create_module(tmp_path)
    sender.db.get_alert_labeled_flows.return_value = create_window(
        np.random.default_rng(3), 10, 10
    )

    with patch(SEND) as send:
        sender.learn_from_window({"window_start": 0.0, "window_end": 300.0})

    message, recipient, channel, _ = send.call_args.args
    assert (recipient, channel) == ("*", "p2p_pygo")
    receiver.store_peer_model(
        wrap_like_the_pigeon("sender", json.loads(base64.b64decode(message)))
    )
    for name, weights in sender.shared_weights.items():
        assert np.array_equal(receiver.peer_weights["sender"][name], weights)


def test_only_the_latest_model_of_each_peer_is_kept(tmp_path: Path) -> None:
    module = create_module(tmp_path)
    for value in (1.0, 2.0, 3.0):
        for peer in ("peer_a", "peer_b"):
            module.store_peer_model(
                wrap_like_the_pigeon(
                    peer,
                    {
                        "message_type": "federated_nn_model",
                        "weights": encode_weights(peer_weights(module, value)),
                    },
                )
            )

    assert set(module.peer_weights) == {"peer_a", "peer_b"}
    assert module.peer_weights["peer_a"]["output_bias"].tolist() == [3.0, 3.0]


@pytest.mark.parametrize(
    "message",
    [
        json.dumps({"message_type": "peer_update", "message_contents": {}}),
        wrap_like_the_pigeon("peer", {"message_type": "report"}),
        wrap_like_the_pigeon(
            "peer",
            {
                "message_type": "federated_nn_model",
                "weights": base64.b64encode(b"short").decode(),
            },
        ),
        wrap_like_the_pigeon(
            "peer", {"message_type": "federated_nn_model", "weights": "%%"}
        ),
        "not json",
    ],
)
def test_other_p2p_messages_are_ignored(tmp_path: Path, message: str) -> None:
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


@pytest.mark.parametrize("is_malicious", [True, False])
@pytest.mark.parametrize("record", ["conn", "arp"])
def test_the_merged_model_sets_evidence_for_malicious_live_flows(
    tmp_path: Path, is_malicious: bool, record: str
) -> None:
    module = create_module(tmp_path)
    module.merged_model = Mock()
    module.merged_model.predict_malicious.return_value = np.array(
        [is_malicious]
    )
    if record == "conn":
        flow = create_conn_flow(np.random.default_rng(6), "C1", True)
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


def test_a_window_is_logged_with_the_models_scores(tmp_path: Path) -> None:
    """Both models are scored against the ground truth before they train
    on the window."""
    module = create_module(tmp_path)
    module.peer_weights = {"peer": peer_weights(module, 0.0)}
    module.merged_model = Mock()
    module.merged_model.predict_malicious.return_value = np.array([False] * 7)

    learn(module, create_window(np.random.default_rng(7), 3, 4))

    line = Path(module.quality_log_path).read_text()
    assert "| malicious 3 | benign 4 | trained on 6 flows |" in line
    assert "| merged with 1 peers | with ground truth 7 |" in line
    assert "| merged TP 0 FP 0 TN 4 FN 3 F1 0.000" in line


def test_without_ground_truth_no_scores_are_logged(tmp_path: Path) -> None:
    """Live traffic has no ground truth, so there is nothing to score."""
    module = create_module(tmp_path)
    window = create_window(np.random.default_rng(10), 3, 4)
    for flow, _ in window:
        flow["ground_truth_label"] = ""

    learn(module, window)

    line = Path(module.quality_log_path).read_text().strip()
    assert line.endswith("| merged with 0 peers | with ground truth 0")


def test_a_peer_without_alerts_learns_attacks_from_its_peer(
    tmp_path: Path,
) -> None:
    """A peer whose Slips raises no alerts never trains, but with the model
    of a peer that saw the attack labeled, its merged model finds the
    attack too."""
    strong = create_module(tmp_path)
    weak = create_module(tmp_path)
    rng = np.random.default_rng(8)
    for _ in range(5):
        learn(strong, create_window(rng, 30, 100))
    weak.store_peer_model(
        wrap_like_the_pigeon(
            "strong",
            {
                "message_type": "federated_nn_model",
                "weights": encode_weights(strong.shared_weights),
            },
        )
    )

    learn(weak, create_window(rng, 30, 100, labeled=False))

    weak.db.get_alert_labeled_flows.return_value = create_window(rng, 50, 50)
    _, features, labels = weak.read_window(300.0)
    local_accuracy = np.mean(
        weak.local_model.predict_malicious(features) == labels
    )
    merged_accuracy = np.mean(
        weak.merged_model.predict_malicious(features) == labels
    )
    assert merged_accuracy > 0.9
    assert merged_accuracy > local_accuracy
