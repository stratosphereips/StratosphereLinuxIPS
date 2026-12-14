"""Explanations and LLM prompts built from the selected evidence."""

from typing import Any

import pytest

from modules.web_interface.explanation_prompt import (
    build_explanation_prompt,
    explain_https_anomaly_group,
    explain_localnet_group,
    explain_unknown_port_evidence,
    explain_unknown_port_group,
)
from tests.module_factory import ModuleFactory


def test_repeated_localnet_group_explains_behavior_and_detection_reason() -> None:
    """Explain a telnet sweep without listing the destination IPs."""
    _factory = ModuleFactory()
    records: list[dict[str, Any]] = []
    for index in range(40):
        port = 23 if index < 31 else 20000 + index
        protocol = "tcp" if index < 31 else "udp"
        records.append({
            "evidence_type": "DIFFERENT_LOCALNET",
            "description": (
                "192.168.1.247 initiated a connection to 172.20.1.1 "
                "using TCP: the private destination address is outside "
                "the local network 192.168.1.0/24."
            ),
            "victim": {"value": f"172.20.1.{index + 1}"},
            "proto": protocol,
            "dst_port": port,
        })

    explanation = explain_localnet_group(22537, records)

    assert explanation is not None
    assert "40 sampled records" in explanation
    assert "22,537" in explanation
    assert "TCP/23 (telnet) on 31 distinct hosts" in explanation
    assert "outside the observed 192.168.1.0/24 subnet" in explanation
    assert "172.20.1.1" not in explanation
    assert "successful connection or login" in explanation


@pytest.mark.parametrize("evidence_type,ports", [
    ("UNKNOWN_PORT", [23, 23, 23]),
    ("DIFFERENT_LOCALNET", [23, 24, 25]),
])
def test_direct_explanation_requires_repeated_localnet_behavior(
    evidence_type: str, ports: list[int]
) -> None:
    """Leave other evidence and mixed ports for the LLM to explain.

    Parameters:
        evidence_type: Type of the selected evidence.
        ports: Destination ports of the evidence.
    """
    _factory = ModuleFactory()
    records = [
        {
            "evidence_type": evidence_type,
            "victim": {"value": f"172.20.1.{index + 1}"},
            "proto": "tcp", "dst_port": port,
        }
        for index, port in enumerate(ports)
    ]

    assert explain_localnet_group(100, records) is None


def test_group_prompt_summarizes_patterns_instead_of_event_lines() -> None:
    """Keep the prompt short and mention the most used service."""
    _factory = ModuleFactory()
    records = [
        {
            "evidence_type": "DIFFERENT_LOCALNET",
            "threat_level": "high", "profile_ip": "192.168.1.247",
            "victim": {"value": f"172.20.1.{index + 1}"},
            "proto": "tcp", "dst_port": 23,
            "timestamp": 1795624257 + index,
            "description": (
                f"192.168.1.247 connected to 172.20.1.{index + 1}: "
                "private destination outside local network 192.168.1.0/24"
            ),
        }
        for index in range(40)
    ]

    prompt = build_explanation_prompt("group", 22537, records)

    assert "40 contacts to 40 distinct hosts on TCP/23 (telnet)" in prompt
    assert "40 sampled from the newest and oldest records" in prompt
    assert "172.20.1.40" not in prompt
    assert prompt.count("private destination outside") == 1
    assert len(prompt) < 2500


def test_https_anomaly_group_explains_baseline_features() -> None:
    """Explain why the HTTPS evidence differs from the host's usual traffic."""
    _factory = ModuleFactory()
    records = []
    for index in range(40):
        feature = "bytes_to_known_server" if index < 25 else "new_server"
        records.append({
            "evidence_type": "ANOMALOUS_FLOW",
            "source_module": "https_anomaly_detector",
            "proto": "tcp", "dst_port": 443,
            "victim": {"value": "chatgpt.com"},
            "description": "Unusual HTTPS connection to chatgpt.com.",
            "detection_details": {"https_anomaly": {"reasons": [{
                "feature": feature, "value": 8192, "mean": 4096,
            }]}},
        })

    explanation = explain_https_anomaly_group(136, records)

    assert explanation is not None
    assert "40 sampled records from this group of 136" in explanation
    assert "25 with unusual transfer sizes" in explanation
    assert "15 with servers not previously seen" in explanation
    assert "Anomalous Flow" in explanation


def test_https_anomaly_explanation_requires_its_own_module() -> None:
    """Do not use the HTTPS wording for another module's evidence."""
    _factory = ModuleFactory()
    records = [{
        "evidence_type": "ANOMALOUS_FLOW",
        "source_module": "other_detector",
        "detection_details": {"https_anomaly": {"reasons": [
            {"feature": "new_server"}
        ]}},
    }]

    assert explain_https_anomaly_group(1, records) is None


def test_unknown_port_group_counts_all_ports_and_destinations() -> None:
    """Count every port and destination IP in the group."""
    _factory = ModuleFactory()
    records = [
        {
            "evidence_type": "UNKNOWN_PORT",
            "proto": "udp",
            "dst_port": 19295 + (index % 37),
            "victim": {"value": f"104.29.159.{index % 44}"},
        }
        for index in range(50)
    ]

    explanation = explain_unknown_port_group(50, records)

    assert explanation is not None
    assert "Across all 50 records" in explanation
    assert "50 Unknown Port findings (50 UDP)" in explanation
    assert "44 destination IPs and 37 distinct destination ports" in explanation


def test_single_unknown_port_explains_only_its_flow() -> None:
    """Explain one evidence using only its own IPs and port."""
    _factory = ModuleFactory()
    record = {
        "evidence_type": "UNKNOWN_PORT",
        "profile": {"ip": "192.168.1.158"},
        "victim": {"value": "104.29.159.166"},
        "proto": "udp", "dst_port": 19333,
        "description": "Connection to unknown destination port 19333/UDP.",
    }

    explanation = explain_unknown_port_evidence(record)
    prompt = build_explanation_prompt("evidence", 1, [record])

    assert explanation is not None
    assert "192.168.1.158 to 104.29.159.166" in explanation
    assert "destination port 19333" in explanation
    assert "exactly one evidence record" in prompt
    assert "Destination: 104.29.159.166" in prompt
