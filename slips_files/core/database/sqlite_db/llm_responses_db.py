# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import hashlib
import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from modules.llm_proxy.llm_backend_config import LLMBackendConfig
from slips_files.common.abstracts.isqlite import ISQLite
from slips_files.common.printer import Printer
from slips_files.core.output import Output

# limits of the db, the oldest answers are deleted when one of them is passed
MAX_SAVED_RESPONSES = 50000
MAX_SAVED_RESPONSES_BYTES = 256 * 1024 * 1024


class LLMResponsesDB(ISQLite):
    """
    The sqlite db that keeps the answers of the LLM, so the same question
    isn't sent to the model twice.

    Why we need it:
    - generating an answer is slow, and costs money with remote backends.
    - the web interface keeps its explanations in redis for 7 days only,
      and redis is gone after a restart.

    How we use it:
    - the llm_proxy module looks here before asking the model, and saves
      every successful answer. Only requests with "cache": true do this.
    - the web interface reads it when an explanation is no longer in redis.

    The prompts are not stored, only a hash of each request and its answer.

    Path of the db: <permanent_dir>/databases/llm_responses.sqlite
    """

    name = "llm_responses_db"

    def __init__(self, logger: Output, db_path: Path, main_pid: int):
        """
        Parameters:
            logger: where this db prints its errors.
            db_path: path of the sqlite file, created if it doesn't exist.
            main_pid: pid of slips.py, used to name the db lock file.
        """
        self.printer = Printer(logger, self.name)
        self.db_path = db_path
        # only the user running slips should read the answers. sqlite gives
        # its -wal and -shm files the same permissions as the db file
        db_path.parent.mkdir(parents=True, exist_ok=True)
        db_path.touch(mode=0o600, exist_ok=True)
        db_path.chmod(0o600)
        super().__init__(self.name, main_pid, str(db_path))
        self.create_table(
            "responses",
            "cache_key TEXT PRIMARY KEY, "
            "web_digest TEXT, "
            "response_json TEXT NOT NULL, "
            "size_bytes INTEGER NOT NULL, "
            "created_at REAL NOT NULL",
        )
        self.execute(
            "CREATE INDEX IF NOT EXISTS responses_web_digest "
            "ON responses(web_digest)"
        )
        self.execute(
            "CREATE INDEX IF NOT EXISTS responses_created_at "
            "ON responses(created_at)"
        )

    @staticmethod
    def get_db_path(permanent_dir: str | Path) -> Path:
        """
        Returns where this db is, inside the permanent dir.

        Parameters:
            permanent_dir: the directory slips keeps its persistent data in.
        """
        return Path(permanent_dir) / "databases" / "llm_responses.sqlite"

    @staticmethod
    def build_response_key(
        request: dict[str, Any], backend: LLMBackendConfig
    ) -> str:
        """
        Hashes everything that can change the answer of the model, so two
        requests get the same key only when they ask the same thing.

        Parameters:
            request: the request, after llm_proxy prepared it.
            backend: config of the backend that gets the request.

        Returns:
            SHA-256 hex digest.
        """
        what_affects_the_answer = {
            "backend": request["backend"],
            "provider": backend.provider,
            "base_url": backend.base_url,
            "model": request.get("model") or backend.model,
            "messages": request["messages"],
            "temperature": request.get("temperature"),
            "max_tokens": request.get("max_tokens"),
        }
        serialized = json.dumps(
            what_affects_the_answer,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    def read_response(self, response_key: str) -> dict[str, Any] | None:
        """
        Returns the saved answer of a request, or None if it was never asked.

        Parameters:
            response_key: the key from build_response_key().
        """
        row = self.select(
            "responses",
            columns="response_json",
            condition="cache_key=?",
            params=(response_key,),
            limit=1,
        )
        return json.loads(row[0]) if row else None

    @staticmethod
    def read_web_explanation(
        db_path: Path, web_explanation_id: str
    ) -> dict[str, Any] | None:
        """
        Returns the newest saved answer of an explanation the web interface
        asked for, or None.

        It's static because the web server only reads: it shouldn't create
        the db, and it has no logger to give to ISQLite.

        Parameters:
            db_path: path of the db of the run being viewed.
            web_explanation_id: the ID the page got when it asked.
        """
        if not db_path.is_file():
            return None
        with closing(sqlite3.connect(db_path, timeout=2)) as connection:
            row = connection.execute(
                "SELECT response_json FROM responses WHERE web_digest=? "
                "ORDER BY created_at DESC LIMIT 1",
                (web_explanation_id,),
            ).fetchone()
        return json.loads(row[0]) if row else None

    def save_response(
        self,
        response_key: str,
        response: dict[str, Any],
        web_explanation_id: str = "",
    ) -> None:
        """
        Saves one answer, replacing the old one of the same request. Answers
        with no text are not saved, so the model is asked again next time.

        Parameters:
            response_key: the key from build_response_key().
            response: the text, provider, model and backend of the answer.
            web_explanation_id: only set when the web interface asked.
        """
        if not response.get("text"):
            return

        serialized = json.dumps(
            response, ensure_ascii=False, separators=(",", ":")
        )
        size_bytes = (
            len(serialized.encode("utf-8"))
            + len(response_key)
            + len(web_explanation_id)
        )
        if size_bytes > MAX_SAVED_RESPONSES_BYTES:
            return

        self.execute(
            "INSERT OR REPLACE INTO responses "
            "(cache_key, web_digest, response_json, size_bytes, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                response_key,
                web_explanation_id or None,
                serialized,
                size_bytes,
                time.time(),
            ),
        )
        self._delete_oldest_responses_over_the_limits()

    def _delete_oldest_responses_over_the_limits(self) -> None:
        """
        Deletes the oldest answers until the db is within both limits.
        """
        totals = self.select(
            "responses",
            columns="COUNT(*), COALESCE(SUM(size_bytes), 0)",
            limit=1,
        )
        if not totals:
            return

        saved_responses, used_bytes = totals
        while (
            saved_responses > MAX_SAVED_RESPONSES
            or used_bytes > MAX_SAVED_RESPONSES_BYTES
        ):
            oldest = self.select(
                "responses",
                columns="cache_key, size_bytes",
                order_by="created_at",
                limit=1,
            )
            if not oldest:
                return

            self.delete("responses", "cache_key=?", (oldest[0],))
            saved_responses -= 1
            used_bytes -= oldest[1]
