# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
from unittest.mock import Mock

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
