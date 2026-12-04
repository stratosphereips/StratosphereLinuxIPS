"""Tests how the RNN C&C module prepares letters and decides when to predict."""

import json
from pathlib import Path
from unittest.mock import Mock, patch

import numpy as np
import pytest

from modules.rnn_cc_detection.preprocessing import (
    count_connections,
    encode_letters,
    is_established,
)
from modules.rnn_cc_detection.training_code.train_optimization_optuna import (
    load_dataset_splits,
)
from tests.module_factory import ModuleFactory


@pytest.mark.parametrize(
    "state,accepted",
    [
        ("SF", True),
        ("Established", True),
        ("Not Established", False),
        ("NotEstablished", False),
        ("REJ", False),
        ("S0", False),
    ],
)
def test_exact_established_gate(state: str, accepted: bool) -> None:
    """
    The model is only asked about established connections, and
    "Not Established" must not pass just because it contains
    "established".

    Parameters:
        state: the connection state to try.
        accepted: whether the model should be asked for that state.
    """
    module = ModuleFactory().create_rnn_detection_object()
    assert is_established(state) == accepted
    module.tcpmodel = Mock()
    module.tcpmodel.predict.return_value = np.array([[0.1]])
    module.print = Mock()
    msg = {
        "new_symbol": "a." * 20,
        "profileid": "profile_192.168.1.2",
        "twid": "timewindow1",
        "tupleid": "8.8.8.8-443-tcp",
        "flow": {"state": state},
    }
    module.handle_new_letters({"data": json.dumps(msg)})
    assert module.tcpmodel.predict.called == accepted


def test_padding_current_suffix_and_flow_count() -> None:
    """
    Missing letters are filled with zeros, only the newest 500 letters
    are used, and time gap symbols are not counted as connections.
    """
    module = ModuleFactory().create_rnn_detection_object()
    assert np.all(module.convert_input_for_module("") == 0)
    assert module.convert_input_for_module("0")[0, 0, 0] == 45
    assert not np.array_equal(
        encode_letters("a" * 500 + "b" * 500), encode_letters("a" * 1000)
    )
    assert count_connections("a.0+8*H,") == 3
    assert encode_letters("a", encoding_schema=2)[0, 0, 0] == 1
    assert encode_letters("a", encoding_schema=2)[0, 1, 0] == 0


def test_prediction_cadence_cooldown_and_long_window() -> None:
    """
    The model is not asked again about a connection that got fewer than
    4 new letters or was asked less than 5 seconds ago, and the same
    connection is reported at most once per hour.
    """
    module = ModuleFactory().create_rnn_detection_object()
    module.tcpmodel = Mock()
    module.tcpmodel.predict.return_value = np.array([[0.999]])
    module.set_evidence_cc_channel = Mock()
    module.print = Mock()
    msg = {
        "new_symbol": "a." * 300,
        "profileid": "profile_192.168.1.2",
        "twid": "timewindow1",
        "tupleid": "8.8.8.8-443-tcp",
        "uid": "x",
        "flow": {"state": "SF", "starttime": 1700000000, "daddr": "8.8.8.8"},
    }
    with patch(
        "modules.rnn_cc_detection.rnn_cc_detection.time.monotonic",
        side_effect=[0, 1, 6, 4000],
    ):
        module.handle_new_letters({"data": json.dumps(msg)})
        msg["new_symbol"] += "b." * 4
        module.handle_new_letters({"data": json.dumps(msg)})
        module.handle_new_letters({"data": json.dumps(msg)})
        msg["new_symbol"] += "b." * 4
        module.handle_new_letters({"data": json.dumps(msg)})
    assert module.tcpmodel.predict.call_count == 3
    assert module.set_evidence_cc_channel.call_count == 2


@pytest.mark.parametrize("problem", ["capture", "duplicate", "broad-label"])
def test_training_rejects_leakage_and_ambiguous_labels(
    tmp_path: Path, problem: str
) -> None:
    """
    Training must refuse a dataset where the same capture or the same
    letters are in two splits, or where a label is not benign or c2.

    Parameters:
        tmp_path: empty directory for the dataset file.
        problem: which mistake to put in the dataset.
    """
    ModuleFactory().create_rnn_detection_object()
    path = tmp_path / "labels.tsv"
    rows = [
        ("a", "train", "benign", "a" * 20),
        ("b", "train", "c2", "b" * 20),
        ("c", "validation", "benign", "c" * 20),
        ("d", "validation", "c2", "d" * 20),
        ("e", "test", "benign", "e" * 20),
        ("f", "test", "c2", "f" * 20),
    ]
    if problem == "capture":
        rows[-1] = ("b", "test", "c2", "f" * 20)
    elif problem == "duplicate":
        rows[-1] = ("f", "test", "c2", "b" * 20)
    else:
        rows[-1] = ("f", "test", "Botnet", "f" * 20)
    path.write_text(
        "group\tsplit\tlabel\tstate\n"
        + "\n".join("\t".join(row) for row in rows)
    )
    with pytest.raises(ValueError):
        load_dataset_splits(path)


def test_offline_predictions_follow_packet_time() -> None:
    """
    When reading recorded traffic, the 5 seconds between predictions are
    measured with the timestamps of the flows, not the clock of this
    machine.
    """
    module = ModuleFactory().create_rnn_detection_object()
    module.is_reading_recorded_traffic = True
    module.tcpmodel = Mock()
    module.tcpmodel.predict.return_value = np.array([[0.1]])
    module.print = Mock()
    msg = {
        "new_symbol": "a." * 20,
        "profileid": "profile_192.168.1.2",
        "twid": "timewindow1",
        "tupleid": "8.8.8.8-443-tcp",
        "flow": {"state": "SF", "starttime": 1700000000},
    }
    with patch(
        "modules.rnn_cc_detection.rnn_cc_detection.time.monotonic",
        return_value=0,
    ):
        module.handle_new_letters({"data": json.dumps(msg)})
        msg["new_symbol"] += "a." * 4
        msg["flow"]["starttime"] += 60
        module.handle_new_letters({"data": json.dumps(msg)})
    assert module.tcpmodel.predict.call_count == 2
