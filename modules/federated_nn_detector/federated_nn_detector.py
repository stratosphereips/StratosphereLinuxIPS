# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
"""
Learns to tell malicious flows from benign ones from the labels the flow
labeler gives each window, merges what it learned with the models of its
P2P peers, and sets evidence for the flows the merged model finds malicious.
"""

import base64
import copy
import ipaddress
import json
import os
from typing import Any

import numpy as np

from modules.federated_nn_detector.flow_features import (
    FEATURES,
    extract_features,
    load_global_scaler,
)
from modules.federated_nn_detector.merge_rules import (
    MERGE_RULES,
    merge_trust_weighted,
)
from modules.federated_nn_detector.neural_network import (
    NeuralNetwork,
    decode_weights,
    encode_weights,
)
from modules.p2p_trust.utils.utils import send_b64_to_go
from modules.supported_module_names import Modules
from slips_files.common.abstracts.imodule import IModule
from slips_files.common.flow_classifier import FlowClassifier
from slips_files.common.ml_modules_utils.binary_classification import (
    BENIGN,
    MALICIOUS,
    compute_binary_metrics,
    normalize_binary_label,
)
from slips_files.common.parsers.config_parser import ConfigParser
from slips_files.common.slips_utils import utils
from slips_files.core.structures.evidence import (
    Attacker,
    Direction,
    Evidence,
    EvidenceType,
    IoCType,
    Method,
    ProfileID,
    ThreatLevel,
    TimeWindow,
    Victim,
)

ARTIFACTS_DIR = os.path.join("modules", "federated_nn_detector", "artifacts")
LIVE_CHANNELS = ("new_flow", "new_arp")
# the channels p2p_trust and its pigeon use to send and receive messages
P2P_SEND_CHANNEL = "p2p_pygo"
P2P_RECEIVE_CHANNEL = "p2p_gopy"
MODEL_MESSAGE_TYPE = "federated_nn_model"
UNDERSAMPLING_SEED = 1111


class FederatedNNDetector(IModule):
    name = Modules.FEDERATED_NN_DETECTOR.value
    description = (
        "Learns malicious flows from Slips alerts together with P2P peers"
    )
    authors = ["Jan Svoboda"]

    def init(self) -> None:
        """Read the settings and create the model every peer starts from."""
        self.read_configuration()
        self.classifier = FlowClassifier()
        self.scaler_mean, self.scaler_scale = load_global_scaler(
            os.path.join(ARTIFACTS_DIR, "global_scaler.json")
        )
        self.local_model = NeuralNetwork.create(
            np.load(os.path.join(ARTIFACTS_DIR, "random_projection.npy"))
        )
        # every peer starts from these weights, so a model that still has
        # them never trained
        self.initial_weights = copy.deepcopy(self.local_model.weights)
        # what our peers get from us: the local model before its fine-tune
        self.shared_weights = copy.deepcopy(self.local_model.weights)
        # the latest model each peer sent
        self.peer_weights = {}
        # merged from our model and our peers' models at every window
        self.merged_model = None
        self.windows_learned = 0
        self.quality_log_path = self.get_module_specific_output_path(
            "models_vs_ground_truth.log"
        )

    def read_configuration(self) -> None:
        """Read the module's settings from slips.yaml."""
        conf = ConfigParser()
        self.merge_rule = conf.federated_nn_merge_rule()
        self.learning_rate = conf.federated_nn_learning_rate()
        self.training_epochs = conf.federated_nn_local_training_epochs()
        self.finetune_epochs = conf.federated_nn_finetune_epochs()

    def subscribe_to_channels(self) -> None:
        """Listen for labeled windows, live flows and the peers' models."""
        self.channels = {
            channel: self.db.subscribe(channel)
            for channel in (
                self.db.channels.NEW_WINDOW_FLOWS_LABELED,
                *LIVE_CHANNELS,
                P2P_RECEIVE_CHANNEL,
            )
        }
        # old pigeon binaries don't add Slips' version to their messages
        self.unversioned_channels = frozenset({P2P_RECEIVE_CHANNEL})

    def pre_main(self) -> None:
        """Drop root privileges and start the log file."""
        utils.drop_root_privs_permanently()
        utils.initialize_logfile(
            self.quality_log_path,
            getattr(self.args, "is_slips_started_by_an_update", False),
        )

    def main(self) -> None:
        """Handle one message of each channel that has one."""
        if message := self.get_msg(self.db.channels.NEW_WINDOW_FLOWS_LABELED):
            self.learn_from_window(json.loads(message["data"]))
        if message := self.get_msg(P2P_RECEIVE_CHANNEL):
            self.store_peer_model(message["data"])
        for channel in LIVE_CHANNELS:
            if message := self.get_msg(channel):
                self.check_live_flow(json.loads(message["data"]))

    def scale_features(self, rows: list) -> np.ndarray:
        """
        Scale feature rows with the global scaler.

        Parameters:
            rows: feature rows, as extract_features() gives them.

        Returns:
            The scaled rows, one per flow.
        """
        rows = np.array(rows, dtype=np.float64).reshape(-1, len(FEATURES))
        return ((rows - self.scaler_mean) / self.scaler_scale).astype(
            np.float32
        )

    def read_window(
        self, window_end: float
    ) -> tuple[list[str], np.ndarray, np.ndarray]:
        """
        Read the flows of a labeled window. Flows whose features can't be
        read, e.g. with a broken IP, are left out.

        Parameters:
            window_end: the window's end, as the flow labeler announced it.

        Returns:
            The ground truth each flow came with (BENIGN, MALICIOUS or
            another label), the scaled features, and the labels, 1 for
            malicious and 0 for benign.
        """
        ground_truths, rows, labels = [], [], []
        for flow, label in self.db.get_alert_labeled_flows(window_end):
            try:
                flow = self.classifier.convert_to_flow_obj(flow)
                row = extract_features(flow)
            except (TypeError, ValueError, KeyError):
                continue
            # only Zeek's flows can bring a ground truth
            ground_truths.append(
                normalize_binary_label(getattr(flow, "ground_truth_label", ""))
            )
            rows.append(row)
            labels.append(1 if label == "malicious" else 0)
        return (
            ground_truths,
            self.scale_features(rows),
            np.array(labels, dtype=np.int64),
        )

    def learn_from_window(self, window: dict) -> None:
        """
        Train the local model on a labeled window, send it to the peers and
        merge it with their models. A window without both labels can't be
        undersampled, so it isn't trained on, but the models are still
        merged.

        Parameters:
            window: the new_window_flows_labeled message.
        """
        ground_truths, features, labels = self.read_window(
            window["window_end"]
        )
        # scored before training, so no model is scored on what it learned,
        # and a model that never trained predicts nothing
        local_model = None
        if self.has_trained(self.local_model.weights):
            local_model = self.local_model
        local_scores = self.compare_with_ground_truth(
            local_model, ground_truths, features
        )
        merged_scores = self.compare_with_ground_truth(
            self.merged_model, ground_truths, features
        )
        batch = self.train_local_model(features, labels)
        self.send_shared_weights()
        merged_peer_count = self.merge_with_peers(batch)
        self.windows_learned += 1
        self.log_window(
            window,
            labels,
            batch,
            merged_peer_count,
            ground_truths,
            local_scores,
            merged_scores,
        )

    def undersample(
        self, features: np.ndarray, labels: np.ndarray
    ) -> tuple[np.ndarray, np.ndarray]:
        """
        Keep all flows of the smaller class and as many of the other,
        picked at random.

        Parameters:
            features: scaled features, one row per flow.
            labels: 1 for malicious, 0 for benign.

        Returns:
            The kept features and labels.
        """
        rng = np.random.default_rng([UNDERSAMPLING_SEED, self.windows_learned])
        malicious = np.flatnonzero(labels == 1)
        benign = np.flatnonzero(labels == 0)
        size = min(len(malicious), len(benign))
        kept = np.sort(
            np.concatenate(
                [
                    rng.choice(malicious, size, replace=False),
                    rng.choice(benign, size, replace=False),
                ]
            )
        )
        return features[kept], labels[kept]

    def train_local_model(
        self, features: np.ndarray, labels: np.ndarray
    ) -> tuple[np.ndarray, np.ndarray] | None:
        """
        Train the local model on a window that has both labels, then
        fine-tune it. The peers get the model from before the fine-tune.
        The fine-tune starts from a copy of the optimizer state, so it
        doesn't change how the next window trains.

        Parameters:
            features: the window's scaled features, one row per flow.
            labels: 1 for malicious, 0 for benign.

        Returns:
            The undersampled batch, or None when the window has one label.
        """
        if labels.sum() == 0 or labels.sum() == len(labels):
            return None
        batch = self.undersample(features, labels)
        self.local_model.train(
            *batch, self.training_epochs, self.learning_rate
        )
        self.shared_weights = copy.deepcopy(self.local_model.weights)
        optimizer_state = copy.deepcopy(self.local_model.optimizer_state)
        self.local_model.train(
            *batch, self.finetune_epochs, self.learning_rate
        )
        self.local_model.optimizer_state = optimizer_state
        return batch

    def merge_with_peers(self, batch: tuple | None) -> int:
        """
        Build the merged model from our shared model and the latest model
        of every peer, and fine-tune it on this window's batch when there
        is one. The merged model checks the live flows until the next
        window, then it's thrown away; the local model never takes it.
        A model that never trained predicts nothing, so it isn't merged:
        peers whose model never trained are left out, and while our model
        never trained, the average of the peers' models stands in for it.
        Without a peer's model to merge there is no merged model.

        Parameters:
            batch: the window's undersampled flows and labels, or None when
                the window wasn't trained on.

        Returns:
            How many peers' models were merged.
        """
        peers = self.peer_weights
        if self.merge_rule == "trust_weighted":
            trusts = self.read_peer_trusts()
            peers = {peer: peers[peer] for peer in trusts}
        peers = {
            peer: weights
            for peer, weights in peers.items()
            if self.has_trained(weights)
        }
        if not peers:
            self.merged_model = None
            return 0
        own = self.shared_weights
        if not self.has_trained(own):
            own = {
                name: np.mean(
                    [model[name] for model in peers.values()], axis=0
                )
                for name in own
            }
        if self.merge_rule == "trust_weighted":
            weights = merge_trust_weighted(own, peers, trusts)
        else:
            weights = MERGE_RULES[self.merge_rule](own, peers)
        merged_model = NeuralNetwork(self.local_model.projection, weights)
        if batch is not None:
            merged_model.optimizer_state = copy.deepcopy(
                self.local_model.optimizer_state
            )
            merged_model.train(
                *batch, self.finetune_epochs, self.learning_rate
            )
        self.merged_model = merged_model
        return len(peers)

    def has_trained(self, weights: dict) -> bool:
        """
        Tell whether a model has trained, that is whether its weights
        moved from the ones every peer starts from.

        Parameters:
            weights: the model's learned weights.

        Returns:
            Whether any weight moved.
        """
        return any(
            not np.array_equal(weights[name], initial)
            for name, initial in self.initial_weights.items()
        )

    def read_peer_trusts(self) -> dict:
        """
        Read the newest trust p2p_trust saved for each peer we have a
        model of. Peers it saved no trust for are left out.

        Returns:
            The trust of each peer, between -0.5 and 0.85.
        """
        trusts = {}
        for peer in self.peer_weights:
            trust = self.db.get_latest_peer_trust(peer)
            if trust is not None:
                trusts[peer] = trust
        return trusts

    def send_shared_weights(self) -> None:
        """Send our shared model to every peer."""
        message = json.dumps(
            {
                "message_type": MODEL_MESSAGE_TYPE,
                "weights": encode_weights(self.shared_weights),
            }
        )
        send_b64_to_go(
            base64.b64encode(message.encode()).decode(),
            "*",
            P2P_SEND_CHANNEL,
            self.db,
        )

    def store_peer_model(self, pigeon_message: str) -> None:
        """
        Keep the model a peer sent, in place of its previous one. Other
        messages, and models that don't fit ours, are ignored.

        Parameters:
            pigeon_message: what the pigeon put in the P2P channel.
        """
        try:
            pigeon_message = json.loads(pigeon_message)
            contents = pigeon_message["message_contents"]
            message = json.loads(base64.b64decode(contents["message"]))
            peer = str(contents["reporter"])
        # json.loads() raises RecursionError on deeply nested input
        except (KeyError, TypeError, ValueError, RecursionError):
            return
        if not isinstance(message, dict) or (
            message.get("message_type") != MODEL_MESSAGE_TYPE
        ):
            return
        weights = decode_weights(message.get("weights"), self.shared_weights)
        if weights is not None:
            self.peer_weights[peer] = weights

    def check_live_flow(self, message: dict) -> None:
        """
        Let the merged model check a flow Slips just read, and set evidence
        when it finds it malicious. Nothing is checked while there is no
        merged model, and Slips' own P2P connections never get evidence,
        as in the ML modules.

        Parameters:
            message: a new_flow or new_arp message.
        """
        if self.merged_model is None:
            return
        try:
            flow = self.classifier.convert_to_flow_obj(message["flow"])
            features = self.scale_features([extract_features(flow)])
        except (TypeError, ValueError, KeyError):
            return
        if not self.merged_model.predict_malicious(features)[0]:
            return
        if self.db.is_p2p_related_flow(
            flow.saddr, flow.sport, flow.daddr, flow.dport, flow.proto
        ):
            return
        self.set_evidence_malicious_flow(flow, message["twid"])

    def set_evidence_malicious_flow(self, flow: Any, twid: str) -> None:
        """
        Set the evidence the ML modules set for a flow they find malicious
        (MLBaseDetection.set_evidence_malicious_flow()).

        Parameters:
            flow: the flow object.
            twid: the Slips time window the flow belongs to.
        """
        try:
            source_ip = str(ipaddress.ip_address(flow.saddr))
            destination_ip = str(ipaddress.ip_address(flow.daddr))
        except ValueError:
            return
        # ARP records have no ports
        source = f"{source_ip}:{flow.sport}" if flow.sport else source_ip
        destination = (
            f"{destination_ip}:{flow.dport}" if flow.dport else destination_ip
        )
        evidence = Evidence(
            evidence_type=EvidenceType.FEDERATED_NN_MALICIOUS_FLOW,
            attacker=Attacker(
                direction=Direction.SRC, ioc_type=IoCType.IP, value=source_ip
            ),
            victim=Victim(
                direction=Direction.DST,
                ioc_type=IoCType.IP,
                value=destination_ip,
            ),
            threat_level=ThreatLevel.LOW,
            confidence=0.1,
            description=(
                f"Flow with malicious characteristics detected by "
                f"{self.name}. Src IP {source} to {destination}"
            ),
            profile=ProfileID(ip=source_ip),
            timewindow=TimeWindow(int(twid.replace("timewindow", ""))),
            uid=[flow.uid],
            timestamp=flow.starttime,
            method=Method.AI,
            src_port=flow.sport or None,
            dst_port=flow.dport or None,
        )
        self.db.set_evidence(evidence)

    def compare_with_ground_truth(
        self,
        model: NeuralNetwork | None,
        ground_truths: list[str],
        features: np.ndarray,
    ) -> dict | None:
        """
        Count how the model's predictions match the ground truth of the
        flows that have one, as in the labeled datasets. Only those flows
        are predicted.

        Parameters:
            model: the model to score, or None when there is none.
            ground_truths: the ground truth of each flow, as read_window()
                gives it.
            features: the scaled features, one row per flow.

        Returns:
            TP, FP, TN and FN, or None with no model.
        """
        if model is None:
            return None
        counts = {"TP": 0, "FP": 0, "TN": 0, "FN": 0}
        compared_rows = [
            row
            for row, truth in enumerate(ground_truths)
            if truth in (MALICIOUS, BENIGN)
        ]
        if not compared_rows:
            return counts
        predictions = model.predict_malicious(features[compared_rows])
        for row, is_predicted_malicious in zip(compared_rows, predictions):
            is_malicious = ground_truths[row] == MALICIOUS
            if is_predicted_malicious:
                counts["TP" if is_malicious else "FP"] += 1
            else:
                counts["FN" if is_malicious else "TN"] += 1
        return counts

    def log_window(
        self,
        window: dict,
        labels: np.ndarray,
        batch: tuple | None,
        merged_peer_count: int,
        ground_truths: list[str],
        local_scores: dict | None,
        merged_scores: dict | None,
    ) -> None:
        """
        Write one line about what the module did with a window, and how
        both models did on the flows that have a ground truth. A model that
        doesn't exist or never trained shows as none.

        Parameters:
            window: the new_window_flows_labeled message.
            labels: the window's labels, 1 for malicious, 0 for benign.
            batch: the undersampled batch, or None when the window wasn't
                trained on.
            merged_peer_count: how many peers' models were merged.
            ground_truths: the ground truth of each flow.
            local_scores: the local model's TP, FP, TN and FN, or None.
            merged_scores: the merged model's TP, FP, TN and FN, or None.
        """
        start, end = (
            utils.convert_ts_format(window[key], "%Y/%m/%d %H:%M:%S")
            for key in ("window_start", "window_end")
        )
        if batch is None:
            training = "not trained, one label"
        else:
            training = f"trained on {len(batch[1])} flows"
        with_ground_truth = sum(
            truth in (MALICIOUS, BENIGN) for truth in ground_truths
        )
        line = (
            f"{start} - {end} | malicious {int(labels.sum())} | "
            f"benign {len(labels) - int(labels.sum())} | {training} | "
            f"merged with {merged_peer_count} peers | "
            f"with ground truth {with_ground_truth}"
        )
        if with_ground_truth:
            line += (
                f" | local {self.describe_scores(local_scores)} | "
                f"merged {self.describe_scores(merged_scores)}"
            )
        with open(self.quality_log_path, "a") as quality_log:
            quality_log.write(line + "\n")

    @staticmethod
    def describe_scores(scores: dict | None) -> str:
        """
        Describe a model's TP, FP, TN, FN and F1.

        Parameters:
            scores: the TP, FP, TN and FN counts, or None without a model.

        Returns:
            The text for the log line, "none" without a model.
        """
        if scores is None:
            return "none"
        f1 = compute_binary_metrics(scores)["f1"]
        return (
            "TP {TP} FP {FP} TN {TN} FN {FN} F1 ".format(**scores)
            + f"{f1:.3f}"
        )
