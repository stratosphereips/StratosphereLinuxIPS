"""Tests that the ML modules test several waiting flows in one model call."""

import json
from unittest.mock import Mock, call

import numpy
import pytest

from modules.ml_linear_model.ml_linear_model import MLLinearModel
from modules.ml_online_model.ml_online_model import MLOnlineModel
from slips_files.common.abstracts.ml_module_base import BENIGN, MALICIOUS


@pytest.mark.parametrize("backend", [MLLinearModel, MLOnlineModel])
def test_batch_predictions_keep_filtered_flow_and_window_alignment(
    backend: type,
) -> None:
    """
    Each prediction must be stored for the flow it belongs to, even when
    a flow with an unsupported protocol is dropped before predicting.

    Parameters:
        backend: the ML module whose feature processing is used.
    """
    module = backend.__new__(backend)
    module.print = Mock()
    module.ground_truth_config_label = BENIGN
    module.detect = Mock(
        return_value=numpy.asarray([MALICIOUS, BENIGN, MALICIOUS])
    )
    module.set_evidence_malicious_flow = Mock()
    module.store_testing_results = Mock()
    flows_to_test = [
        (
            {
                "uid": str(n),
                "proto": proto,
                "state": "Not Established",
                "sport": 50000,
                "dport": 22,
                "ground_truth_label": BENIGN,
            },
            f"timewindow{n}",
            f"profile_{n}",
        )
        for n, proto in enumerate(("tcp", "icmp", "udp", "tcp"))
    ]
    module._test_flows_together(flows_to_test)
    assert module.detect.call_count == 1
    assert len(module.detect.call_args.args[0]) == 3
    assert module.set_evidence_malicious_flow.call_args_list == [
        call(flows_to_test[0][0], "timewindow0"),
        call(flows_to_test[3][0], "timewindow3"),
    ]
    assert module.store_testing_results.call_args_list == [
        call(BENIGN, MALICIOUS),
        call(BENIGN, BENIGN),
        call(BENIGN, MALICIOUS),
    ]


@pytest.mark.parametrize("count", [1, 32, 35])
def test_inference_drains_ready_messages_without_waiting(count: int) -> None:
    """
    One round of main() reads at most 32 waiting flows, does not wait
    for more when fewer are waiting, and skips p2p and background flows.

    Parameters:
        count: how many msgs are waiting in the new_flow channel.
    """
    module = MLLinearModel.__new__(MLLinearModel)
    module.mode = "test"
    module.ground_truth_config_label = BENIGN
    module.db = Mock()
    module.db.is_p2p_related_flow.side_effect = (
        lambda src, *args: src == "own-peer"
    )
    module._test_flows_together = Mock()
    messages = [
        {
            "data": json.dumps(
                {
                    "twid": "timewindow1",
                    "profileid": f"profile_{n}",
                    "interpreted_state": "Not Established",
                    "label": "benign",
                    "module_labels": {},
                    "flow": {
                        "uid": str(n),
                        "saddr": "own-peer" if n == 2 else "192.0.2.1",
                        "ground_truth_label": (
                            "Background" if n == 3 else BENIGN
                        ),
                    },
                }
            )
        }
        for n in range(count)
    ]
    module.get_msg = Mock(side_effect=[*messages, None])
    module.main()
    assert module.get_msg.call_count == min(count + 1, 32)
    tested_flows = module._test_flows_together.call_args.args[0]
    assert [flow["uid"] for flow, _twid, _profileid in tested_flows] == [
        str(n) for n in range(min(count, 32)) if n not in (2, 3)
    ]
    if count > 32:
        module.main()
        tested_flows = module._test_flows_together.call_args.args[0]
        assert [flow["uid"] for flow, _twid, _profileid in tested_flows] == [
            "32",
            "33",
            "34",
        ]
