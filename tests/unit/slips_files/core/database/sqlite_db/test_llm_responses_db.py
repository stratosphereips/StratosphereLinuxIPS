# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
from pathlib import Path

import pytest

from modules.llm_proxy.llm_backend_config import LLMBackendConfig
from tests.module_factory import ModuleFactory

BACKEND = LLMBackendConfig(
    alias="local",
    provider="llama_cpp",
    model="summary-model",
    base_url="http://127.0.0.1:8080/v1",
    timeout=60,
)
REQUEST = {
    "backend": "local",
    "messages": [{"role": "user", "content": "event"}],
    "temperature": 0,
    "max_tokens": 100,
}
ANSWER = {
    "text": "Observed one event.",
    "provider": "llama_cpp",
    "model": "summary-model",
    "backend": "local",
}


def test_saved_answers_survive_reopening_the_db(tmp_path: Path) -> None:
    """Answers are still there after a restart, and only the owner reads them."""
    responses_db = ModuleFactory().create_llm_responses_db_obj(tmp_path)
    responses_db.save_response("some-key", ANSWER, "a" * 64)
    responses_db.close()

    reopened = ModuleFactory().create_llm_responses_db_obj(tmp_path)

    assert reopened.read_response("some-key") == ANSWER
    assert reopened.read_web_explanation(reopened.db_path, "a" * 64) == ANSWER
    assert reopened.read_web_explanation(reopened.db_path, "b" * 64) is None
    assert reopened.db_path.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize(
    "what_changed",
    [
        {"model": "other-model"},
        {"max_tokens": 200},
        {"temperature": 1},
        {"messages": [{"role": "user", "content": "new event"}]},
    ],
)
def test_response_key_changes_with_what_affects_the_answer(
    tmp_path: Path, what_changed: dict
) -> None:
    """A different prompt or setting must not reuse an old answer."""
    responses_db = ModuleFactory().create_llm_responses_db_obj(tmp_path)

    original = responses_db.build_response_key(REQUEST, BACKEND)
    changed = responses_db.build_response_key(
        {**REQUEST, **what_changed}, BACKEND
    )

    assert changed != original


def test_oldest_answer_is_deleted_when_the_db_is_full(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The db must not grow without a limit."""
    monkeypatch.setattr(
        "slips_files.core.database.sqlite_db.llm_responses_db."
        "MAX_SAVED_RESPONSES",
        2,
    )
    responses_db = ModuleFactory().create_llm_responses_db_obj(tmp_path)

    for response_key in ("first", "second", "third"):
        responses_db.save_response(response_key, ANSWER)

    assert responses_db.read_response("first") is None
    assert responses_db.read_response("third") == ANSWER
