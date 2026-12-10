# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
from pathlib import Path
from unittest.mock import Mock

from modules.llm_proxy.response_cache import (
    LLMResponseCache,
    response_cache_path,
)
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


def test_identical_opt_in_requests_reuse_persistent_response(
    tmp_path: Path,
) -> None:
    """Skip model inference for an identical prompt, including after cache reopen.

    Parameters:
        tmp_path: Isolated permanent directory.
    """
    llm_proxy = ModuleFactory().create_llm_obj()
    llm_proxy.response_cache = LLMResponseCache(response_cache_path(tmp_path))
    llm_proxy._log_operation = Mock()
    llm_proxy._publish_response = Mock()
    backend = llm_proxy.backends["local_qwen"]
    backend.generate = Mock(return_value={
        "provider": "ollama", "model": "qwen2.5:3b",
        "text": "One observed event.", "usage": {"total_tokens": 10},
    })
    payload = {
        "request_id": "first", "requester": "web_explain",
        "backend": "local_qwen", "cache": True,
        "messages": [{"role": "user", "content": "Observed event"}],
        "metadata": {"cache_key": "a" * 64},
    }
    llm_proxy._handle_request(payload)
    llm_proxy.response_cache = LLMResponseCache(
        response_cache_path(tmp_path), create=False
    )
    llm_proxy._handle_request({**payload, "request_id": "second"})

    backend.generate.assert_called_once()
    reply = llm_proxy._publish_response.call_args.args[0]
    assert reply["request_id"] == "second"
    assert reply["cached"] is True
    assert reply["usage"] == {}
    assert reply["text"] == "One observed event."


def test_uncached_requests_still_generate_new_responses(tmp_path: Path) -> None:
    """Keep regex and other non-opt-in requests fresh.

    Parameters:
        tmp_path: Isolated permanent directory.
    """
    llm_proxy = ModuleFactory().create_llm_obj()
    llm_proxy.response_cache = LLMResponseCache(response_cache_path(tmp_path))
    llm_proxy._log_operation = Mock()
    llm_proxy._publish_response = Mock()
    backend = llm_proxy.backends["local_qwen"]
    backend.generate = Mock(return_value={
        "provider": "ollama", "model": "qwen2.5:3b",
        "text": "Pattern", "usage": {},
    })
    payload = {
        "request_id": "first", "requester": "regex_generator",
        "backend": "local_qwen", "messages": [
            {"role": "user", "content": "Generate regex"}
        ],
    }
    llm_proxy._handle_request(payload)
    llm_proxy._handle_request({**payload, "request_id": "second"})

    assert backend.generate.call_count == 2


def test_empty_response_is_not_cached(tmp_path: Path) -> None:
    """Retry an empty model response on the next identical request.

    Parameters:
        tmp_path: Isolated permanent directory.
    """
    llm_proxy = ModuleFactory().create_llm_obj()
    llm_proxy.response_cache = LLMResponseCache(response_cache_path(tmp_path))
    llm_proxy._log_operation = Mock()
    llm_proxy._publish_response = Mock()
    backend = llm_proxy.backends["local_qwen"]
    backend.generate = Mock(return_value={
        "provider": "ollama", "model": "qwen2.5:3b",
        "text": "", "usage": {},
    })
    payload = {
        "request_id": "first", "requester": "alert_summary",
        "backend": "local_qwen", "cache": True,
        "messages": [{"role": "user", "content": "Observed event"}],
    }
    llm_proxy._handle_request(payload)
    llm_proxy._handle_request({**payload, "request_id": "second"})

    assert backend.generate.call_count == 2
