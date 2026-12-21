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
import sqlite3

import numpy as np

from modules.federated_nn_module.flow_features import (
    FEATURES,
    extract_features,
    load_global_scaler,
)
from modules.federated_nn_module.merge_rules import (
    MERGE_RULES,
    merge_trust_weighted,
)
from modules.federated_nn_module.neural_network import (
    NeuralNetwork,
    decode_weights,
    encode_weights,
)
from modules.p2p_trust.utils.utils import send_b64_to_go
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

ARTIFACTS_DIR = os.path.join("modules", "federated_nn_module", "artifacts")
LIVE_CHANNELS = ("new_flow", "new_arp")
# the channels p2p_trust and its pigeon use to send and receive messages
P2P_SEND_CHANNEL = "p2p_pygo"
P2P_RECEIVE_CHANNEL = "p2p_gopy"
MODEL_MESSAGE_TYPE = "federated_nn_model"
UNDERSAMPLING_SEED = 1111


class FederatedNNModule(IModule):
    name = "federated_nn_module"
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
        # what our peers get from us: the local model before its fine-tune
        self.shared_weights = copy.deepcopy(self.local_model.weights)
        # the latest model each peer sent
        self.peer_weights = {}
        # merged from our model and our peers' models at every window
        self.merged_model = None
        self.windows_learned = 0
        self.quality_log_path = os.path.join(
            self.output_dir, "models_vs_ground_truth.log"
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
        # the pigeon's messages don't carry Slips' version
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
        """Scale feature rows with the global scaler."""
        rows = np.array(rows, dtype=np.float64).reshape(-1, len(FEATURES))
        return ((rows - self.scaler_mean) / self.scaler_scale).astype(
            np.float32
        )

    def read_window(
        self, window_end: float
    ) -> tuple[list, np.ndarray, np.ndarray]:
        """
        Read the flows of a labeled window with their scaled features and
        labels, 1 for malicious and 0 for benign. Flows whose features
        can't be read, e.g. with a broken IP, are left out.
        """
        flows, rows, labels = [], [], []
        for flow, label in self.db.get_alert_labeled_flows(window_end):
            try:
                flow = self.classifier.convert_to_flow_obj(flow)
                row = extract_features(flow)
            except (TypeError, ValueError, KeyError):
                continue
            flows.append(flow)
            rows.append(row)
            labels.append(1 if label == "malicious" else 0)
        return (
            flows,
            self.scale_features(rows),
            np.array(labels, dtype=np.int64),
        )

    def learn_from_window(self, window: dict) -> None:
        """
        Train the local model on a labeled window, send it to the peers and
        merge it with their models. A window without both labels can't be
        undersampled, so it isn't trained on, but the latest local model is
        still merged with the peers' models.

        Parameters:
            window: the new_window_flows_labeled message.
        """
        flows, features, labels = self.read_window(window["window_end"])
        # scored before training, so no model is scored on what it learned
        local_scores = self.compare_with_ground_truth(
            self.local_model, flows, features
        )
        merged_scores = self.compare_with_ground_truth(
            self.merged_model, flows, features
        )
        batch = self.train_local_model(features, labels)
        self.send_shared_weights()
        self.merge_with_peers(batch)
        self.windows_learned += 1
        self.log_window(window, labels, batch, local_scores, merged_scores)

    def undersample(
        self, features: np.ndarray, labels: np.ndarray
    ) -> tuple[np.ndarray, np.ndarray]:
        """Keep all flows of the smaller class and as many of the other."""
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

    def merge_with_peers(self, batch: tuple | None) -> None:
        """
        Build the merged model from our shared model and the latest model
        of every peer, and fine-tune it on this window's batch when there
        is one. The merged model checks the live flows until the next
        window, then it's thrown away; the local model never takes it.
        """
        if not self.peer_weights:
            self.merged_model = None
            return
        if self.merge_rule == "trust_weighted":
            weights = merge_trust_weighted(
                self.shared_weights, self.peer_weights, self.read_peer_trusts()
            )
        else:
            weights = MERGE_RULES[self.merge_rule](
                self.shared_weights, self.peer_weights
            )
        merged_model = NeuralNetwork(self.local_model.projection, weights)
        if batch is not None:
            merged_model.optimizer_state = copy.deepcopy(
                self.local_model.optimizer_state
            )
            merged_model.train(
                *batch, self.finetune_epochs, self.learning_rate
            )
        self.merged_model = merged_model

    def read_peer_trusts(self) -> dict:
        """
        Read the latest trust p2p_trust computed for each peer we have a
        model of. p2p_trust stores it once a minute in its own database.
        """
        trusts = {}
        path = self.db.get_p2p_trust_db_path()
        try:
            with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as trust_db:
                for peer in self.peer_weights:
                    row = trust_db.execute(
                        "SELECT trust FROM peer_trust_history WHERE peerid = ? "
                        "ORDER BY update_time DESC LIMIT 1",
                        (peer,),
                    ).fetchone()
                    if row:
                        trusts[peer] = float(row[0])
        except sqlite3.Error as error:
            self.print(f"Can't read the trust of the peers: {error}", 0, 1)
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
        except (KeyError, TypeError, ValueError):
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
        when it finds it malicious. Nothing is checked before the first
        merge.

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
        if self.merged_model.predict_malicious(features)[0]:
            self.set_evidence_malicious_flow(flow, message["twid"])

    def set_evidence_malicious_flow(self, flow, twid: str) -> None:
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
                f"{self.name}. Src IP {source_ip}:{flow.sport} to "
                f"{destination_ip}:{flow.dport}"
            ),
            profile=ProfileID(ip=source_ip),
            timewindow=TimeWindow(int(twid.replace("timewindow", ""))),
            uid=[flow.uid],
            timestamp=flow.starttime,
            method=Method.AI,
            src_port=flow.sport,
            dst_port=flow.dport,
        )
        self.db.set_evidence(evidence)

    def compare_with_ground_truth(
        self, model: NeuralNetwork | None, flows: list, features: np.ndarray
    ) -> dict | None:
        """
        Count how the model's predictions match the ground truth of the
        flows that have one, as in the labeled datasets.

        Returns:
            TP, FP, TN and FN, or None with no model.
        """
        if model is None:
            return None
        counts = {"TP": 0, "FP": 0, "TN": 0, "FN": 0}
        if not flows:
            return counts
        predictions = model.predict_malicious(features)
        for flow, is_predicted_malicious in zip(flows, predictions):
            truth = normalize_binary_label(flow.ground_truth_label)
            if truth not in (MALICIOUS, BENIGN):
                continue
            if is_predicted_malicious:
                counts["TP" if truth == MALICIOUS else "FP"] += 1
            else:
                counts["FN" if truth == MALICIOUS else "TN"] += 1
        return counts

    def log_window(
        self,
        window: dict,
        labels: np.ndarray,
        batch: tuple | None,
        local_scores: dict,
        merged_scores: dict | None,
    ) -> None:
        """
        Write one line about what the module did with a window, and how
        both models did on the flows that have a ground truth.
        """
        start, end = (
            utils.convert_ts_format(window[key], "%Y/%m/%d %H:%M:%S")
            for key in ("window_start", "window_end")
        )
        if batch is None:
            training = "not trained, one label"
        else:
            training = f"trained on {len(batch[1])} flows"
        with_ground_truth = sum(local_scores.values())
        line = (
            f"{start} - {end} | malicious {int(labels.sum())} | "
            f"benign {len(labels) - int(labels.sum())} | {training} | "
            f"merged with {len(self.peer_weights)} peers | "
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
        """Describe a model's TP, FP, TN, FN and F1."""
        if scores is None:
            return "none"
        f1 = compute_binary_metrics(scores)["f1"]
        return (
            "TP {TP} FP {FP} TN {TN} FN {FN} F1 ".format(**scores)
            + f"{f1:.3f}"
        )
