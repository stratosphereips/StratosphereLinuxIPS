# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
from pathlib import Path
from unittest.mock import Mock

import pytest

from tests.module_factory import ModuleFactory


def test_web_explanation_reply_is_saved_for_the_web_interface() -> None:
    """The web interface reads the LLM explanation from the database."""
    llm_proxy = ModuleFactory().create_llm_obj()
    llm_proxy.db = Mock()
    llm_proxy._log_operation = Mock()
    explanation_id = "a" * 64

    llm_proxy._publish_response(
        {
            "requester": "web_explain",
            "request_id": "request-1",
            "metadata": {"cache_key": explanation_id},
            "success": True,
            "text": "Observed a connection.",
            "backend": "local",
        }
    )

    llm_proxy.db.save_web_explanation.assert_called_once_with(
        explanation_id,
        {
            "success": True,
            "text": "Observed a connection.",
            "error": "",
            "backend": "local",
        },
    )
    llm_proxy.db.publish.assert_called_once()


def test_same_question_is_answered_with_the_saved_answer(
    tmp_path: Path,
) -> None:
    """The model is asked once, even if slips restarted in between."""
    llm_proxy = ModuleFactory().create_llm_obj()
    llm_proxy.responses_db = ModuleFactory().create_llm_responses_db_obj(
        tmp_path
    )
    llm_proxy._log_operation = Mock()
    llm_proxy._publish_response = Mock()
    backend = llm_proxy.backends["local_qwen"]
    backend.generate = Mock(
        return_value={
            "provider": "ollama",
            "model": "qwen2.5:3b",
            "text": "One observed event.",
            "usage": {"total_tokens": 10},
        }
    )
    payload = {
        "request_id": "first",
        "requester": "web_explain",
        "backend": "local_qwen",
        "cache": True,
        "messages": [{"role": "user", "content": "Observed event"}],
        "metadata": {"cache_key": "a" * 64},
    }
    llm_proxy._handle_request(payload)
    llm_proxy.responses_db = ModuleFactory().create_llm_responses_db_obj(
        tmp_path
    )
    llm_proxy._handle_request({**payload, "request_id": "second"})

    backend.generate.assert_called_once()
    reply = llm_proxy._publish_response.call_args.args[0]
    assert reply["request_id"] == "second"
    assert reply["cached"] is True
    assert reply["usage"] == {}
    assert reply["text"] == "One observed event."


def test_requests_without_cache_always_ask_the_model(
    tmp_path: Path,
) -> None:
    """The regex generator needs a new answer every time."""
    llm_proxy = ModuleFactory().create_llm_obj()
    llm_proxy.responses_db = ModuleFactory().create_llm_responses_db_obj(
        tmp_path
    )
    llm_proxy._log_operation = Mock()
    llm_proxy._publish_response = Mock()
    backend = llm_proxy.backends["local_qwen"]
    backend.generate = Mock(
        return_value={
            "provider": "ollama",
            "model": "qwen2.5:3b",
            "text": "Pattern",
            "usage": {},
        }
    )
    payload = {
        "request_id": "first",
        "requester": "regex_generator",
        "backend": "local_qwen",
        "messages": [{"role": "user", "content": "Generate regex"}],
    }
    llm_proxy._handle_request(payload)
    llm_proxy._handle_request({**payload, "request_id": "second"})

    assert backend.generate.call_count == 2


def test_empty_answer_is_asked_again(tmp_path: Path) -> None:
    """An empty answer is useless, so it must not be saved."""
    llm_proxy = ModuleFactory().create_llm_obj()
    llm_proxy.responses_db = ModuleFactory().create_llm_responses_db_obj(
        tmp_path
    )
    llm_proxy._log_operation = Mock()
    llm_proxy._publish_response = Mock()
    backend = llm_proxy.backends["local_qwen"]
    backend.generate = Mock(
        return_value={
            "provider": "ollama",
            "model": "qwen2.5:3b",
            "text": "",
            "usage": {},
        }
    )
    payload = {
        "request_id": "first",
        "requester": "alert_summary",
        "backend": "local_qwen",
        "cache": True,
        "messages": [{"role": "user", "content": "Observed event"}],
    }
    llm_proxy._handle_request(payload)
    llm_proxy._handle_request({**payload, "request_id": "second"})

    assert backend.generate.call_count == 2


@pytest.mark.parametrize("model_answer,is_accepted", [
    ("For DIFFERENT_LOCALNET, check routing.", False),
    ("These Anomalous Flow records show unusual HTTPS sizes.", True),
])
def test_web_explanation_naming_unselected_evidence_type_is_not_saved(
    tmp_path: Path, model_answer: str, is_accepted: bool
) -> None:
    """Reject answers that name an evidence type the user did not select.

    Parameters:
        tmp_path: Directory of the saved answers db.
        model_answer: Text the model answers with.
        is_accepted: Whether the answer should be sent and saved.
    """
    llm_proxy = ModuleFactory().create_llm_obj()
    llm_proxy.responses_db = ModuleFactory().create_llm_responses_db_obj(
        tmp_path
    )
    llm_proxy._log_operation = Mock()
    llm_proxy._publish_response = Mock()
    llm_proxy.backends["local_qwen"].generate = Mock(return_value={
        "provider": "ollama", "model": "qwen2.5:3b",
        "text": model_answer, "usage": {},
    })
    llm_proxy._handle_request({
        "request_id": "one", "requester": "web_explain",
        "backend": "local_qwen", "cache": True,
        "messages": [{"role": "user", "content": "Explain HTTPS anomaly"}],
        "metadata": {
            "cache_key": "a" * 64,
            "allowed_evidence_types": ["ANOMALOUS_FLOW"],
        },
    })

    reply = llm_proxy._publish_response.call_args.args[0]
    assert reply["success"] is is_accepted
    saved_answer = llm_proxy.responses_db.read_web_explanation(
        llm_proxy.responses_db.db_path, "a" * 64
    )
    assert (saved_answer is not None) is is_accepted
