# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
import json
import logging
import os
import queue
import re
import sqlite3
import threading
import time
import uuid
from typing import Any, Dict, List, Tuple

from slips_files.common.abstracts.imodule import IModule
from slips_files.common.parsers.config_parser import ConfigParser
from slips_files.common.slips_utils import utils
from slips_files.core.structures.evidence import EvidenceType
from slips_files.core.database.sqlite_db.llm_responses_db import (
    LLMResponsesDB,
)

from modules.llm_proxy.anthropic_backend_mixin import MixinAnthropicBackend
from modules.llm_proxy.llm_backend import LLMBackend
from modules.llm_proxy.llm_backend_config import LLMBackendConfig
from modules.llm_proxy.llm_errors import LLMConfigurationError, LLMRequestError
from modules.llm_proxy.ollama_backend_mixin import MixinOllamaBackend
from modules.llm_proxy.openai_backend_mixin import MixinOpenAIBackend

AnthropicBackend = MixinAnthropicBackend
OllamaBackend = MixinOllamaBackend
OpenAIBackend = MixinOpenAIBackend


# the requester name the web interface uses to ask for explanations
WEB_EXPLANATION_REQUESTER = "web_explain"


class LLMProxy(IModule):
    name = "llm_proxy"
    description = (
        "LLM proxy that forwards msgs from Slips modules to "
        "local/remote configured LLMs."
    )
    authors = ["Sebastian Garcia"]

    def init(self):
        self.channels = {}
        self.subscribe_to_channels()
        self.request_queue: queue.Queue = queue.Queue()
        self.worker_stop_event = threading.Event()
        self.workers: List[threading.Thread] = []
        self.backends: Dict[str, LLMBackend] = {}
        self.failed_backends: Dict[str, str] = {}
        self.default_backend = ""
        self.worker_threads = 2
        self.queue_size = 100
        self.last_request_activity = time.time()
        self.operation_log = None
        self.responses_db: LLMResponsesDB | None = None
        self.operation_log_path = self.get_module_specific_output_path(
            "llm_proxy.log"
        )
        self.waiting_for_upstream_modules_logged = False
        logging.getLogger("urllib3.connectionpool").setLevel(logging.ERROR)
        self.read_configuration()

    def subscribe_to_channels(self):
        """
        Subscribe to the Redis channels used by the shared LLM service.
        """
        if self.channels:
            return

        self.c1 = self.db.subscribe(self.db.channels.LLM_REQUEST)
        self.channels = {
            self.db.channels.LLM_REQUEST: self.c1,
        }

    def read_configuration(self):
        conf = (
            self.conf if hasattr(self.conf, "llm_enabled") else ConfigParser()
        )
        self.enabled = conf.llm_enabled()
        self.default_backend = conf.llm_default_backend().strip()
        self.worker_threads = conf.llm_worker_threads()
        self.queue_size = conf.llm_queue_size()
        self.request_queue = queue.Queue(maxsize=self.queue_size)

        backend_data = conf.llm_backends()
        for alias, data in backend_data.items():
            try:
                config = LLMBackendConfig.from_dict(alias, data)
                self.backends[alias] = self._create_backend(config)
            except LLMConfigurationError as exc:
                self.failed_backends[alias] = str(exc)

    def _create_backend(self, config: LLMBackendConfig) -> LLMBackend:
        # Keep the reusable HTTP connection pool comfortably above the
        # worker concurrency so busy runs do not spam pool-discard warnings.
        pool_maxsize = max(2, self.worker_threads * 2)
        if config.provider in {"openai", "llama_cpp"}:
            return OpenAIBackend(config, pool_maxsize=pool_maxsize)
        if config.provider == "anthropic":
            return AnthropicBackend(config, pool_maxsize=pool_maxsize)
        return OllamaBackend(config, pool_maxsize=pool_maxsize)

    @staticmethod
    def _empty_available_backends_registry() -> dict:
        return {"default_backend": "", "backends": {}}

    def _get_available_backends_registry(self) -> dict:
        available_backends = {}
        for alias, backend in self.backends.items():
            available_backends[alias] = {
                "provider": backend.config.provider,
                "model": backend.config.model,
            }

        default_backend = self.default_backend
        if default_backend not in available_backends:
            default_backend = ""

        return {
            "default_backend": default_backend,
            "backends": available_backends,
        }

    def _store_available_backends_registry(self):
        self.db.set_available_llm_backends(
            self._get_available_backends_registry()
        )

    def _store_empty_available_backends_registry(self):
        self.db.set_available_llm_backends(
            self._empty_available_backends_registry()
        )

    def pre_main(self):
        utils.drop_root_privs_permanently()
        self._init_operation_log_file()
        self.db.reset_pending_llm_request_counts()

        if not self.enabled:
            self._store_empty_available_backends_registry()
            self._log_operation("LLM module disabled in config.")
            self.print("LLM module disabled in config.", 2, 0)
            return True

        if self.failed_backends:
            for alias, error in self.failed_backends.items():
                self._log_operation(f"Skipping backend alias={alias}: {error}")
                self.print(
                    f"Skipping LLM backend {alias}: {error}",
                    0,
                    1,
                )

        if not self.backends:
            self._store_empty_available_backends_registry()
            self._log_operation("No valid LLM backends configured.")
            self.print(
                "No valid LLM backends configured. Stopping LLM module.",
                0,
                1,
            )
            return True

        if self.default_backend and self.default_backend not in self.backends:
            self._log_operation(
                f"Configured default backend {self.default_backend} is unavailable."
            )
            self.print(
                f"Default LLM backend {self.default_backend} is not available.",
                0,
                1,
            )
            self.default_backend = ""

        self.print(
            f"Using backed: {self.default_backend}",
            1,
            0,
        )

        self._open_responses_db()

        for idx in range(self.worker_threads):
            worker = threading.Thread(
                target=self._worker_loop,
                name=f"llm_worker_{idx}",
                daemon=True,
            )
            worker.start()
            self.workers.append(worker)
            self._log_operation(f"Started worker thread name={worker.name}")

        self._store_available_backends_registry()
        self._log_operation(
            "LLM module ready. "
            f"default_backend={self.default_backend or 'none'} "
            f"available_backends={sorted(self.backends)} "
            f"queue_size={self.queue_size} "
            f"worker_threads={self.worker_threads}"
        )
        self.print(
            f"LLM module ready with backends: {list(self.backends)}",
            2,
            0,
        )

    def main(self):
        if msg := self.get_msg(self.db.channels.LLM_REQUEST):
            self._enqueue_request(msg)

    def should_stop(self) -> bool:
        """
        Don't stop while a request is queued or still with the backend. The
        default only looks at new channel messages.
        """
        if self._has_pending_requests():
            return False
        return super().should_stop()

    def _has_pending_requests(self) -> bool:
        """
        :return: True while requests are queued or being handled by a worker.
        """
        return self.request_queue.unfinished_tasks > 0

    def shutdown_gracefully(self):
        self._store_empty_available_backends_registry()
        self.worker_stop_event.set()
        for worker in self.workers:
            try:
                self.request_queue.put_nowait(None)
                worker.join(timeout=1)
            except queue.Full:
                break

        self._close_responses_db()
        self.db.reset_pending_llm_request_counts()
        self._log_operation("LLM module stopped.")
        if self.operation_log is not None:
            self.operation_log.close()
        return True

    def _close_responses_db(self) -> None:
        """
        Closes the db of saved answers, unless a worker is still waiting for
        the model and may save its answer.
        """
        if self.responses_db is None:
            return
        if any(worker.is_alive() for worker in self.workers):
            return
        self.responses_db.close()

    def _enqueue_request(self, msg: dict):
        try:
            payload = json.loads(msg["data"])
        except json.JSONDecodeError:
            self._publish_response(
                {
                    "request_id": str(uuid.uuid4()),
                    "success": False,
                    "error": "Invalid JSON on llm_request channel.",
                    "text": "",
                }
            )
            return

        payload["request_id"] = str(payload.get("request_id") or uuid.uuid4())

        try:
            self.request_queue.put_nowait(payload)
            self.db.increment_pending_llm_request_count(
                payload.get("requester", "")
            )
            self._record_request_activity_ts()
            self._log_operation(
                "Queued llm_request "
                f"request_id={payload['request_id']} "
                f"requester={payload.get('requester', '')} "
                f"backend={payload.get('backend') or self.default_backend} "
                f"queue_size={self.request_queue.qsize()}"
            )
        except queue.Full:
            self._log_operation(
                "Rejected llm_request because the queue is full "
                f"request_id={payload['request_id']}"
            )
            self._publish_response(
                {
                    "request_id": payload["request_id"],
                    "requester": payload.get("requester"),
                    "backend": payload.get("backend"),
                    "success": False,
                    "error": "LLM request queue is full.",
                    "text": "",
                    "metadata": payload.get("metadata", {}),
                }
            )

    def _worker_loop(self):
        while not self.worker_stop_event.is_set():
            try:
                payload = self.request_queue.get(timeout=0.2)
            except queue.Empty:
                continue

            if payload is None:
                self.request_queue.task_done()
                return

            self._record_request_activity_ts()
            try:
                self._handle_request(payload)
            finally:
                self.request_queue.task_done()
                self._record_request_activity_ts()

    def _handle_request(self, payload: dict):
        request_id = payload["request_id"]
        requester = payload.get("requester")
        metadata = payload.get("metadata", {})
        self._log_operation(
            "Handling llm_request "
            f"request_id={request_id} "
            f"requester={requester or ''} "
            f"backend={payload.get('backend') or self.default_backend}"
        )

        try:
            request = self._prepare_request(payload)
            result, is_saved_response = self._get_llm_result(request, payload)
            response = {
                "request_id": request_id,
                "requester": requester,
                "backend": request["backend"],
                "provider": result["provider"],
                "model": result["model"],
                "success": True,
                "text": result["text"],
                "usage": result["usage"],
                "cached": is_saved_response,
                "metadata": metadata,
                "ts": time.time(),
            }
            self._log_operation(
                "Completed llm_request "
                f"request_id={request_id} "
                f"backend={request['backend']} "
                f"success=True "
                f"cached={is_saved_response} "
                f"output_chars={len(response['text'])}"
            )
        except (LLMRequestError, KeyError, ValueError) as exc:
            response = {
                "request_id": request_id,
                "requester": requester,
                "backend": payload.get("backend"),
                "success": False,
                "error": str(exc),
                "text": "",
                "metadata": metadata,
                "ts": time.time(),
            }
            self._log_operation(
                "Completed llm_request "
                f"request_id={request_id} "
                f"backend={payload.get('backend')} "
                f"success=False error={exc}"
            )
        except Exception as exc:
            response = {
                "request_id": request_id,
                "requester": requester,
                "backend": payload.get("backend"),
                "success": False,
                "error": f"Unexpected LLM error: {exc}",
                "text": "",
                "metadata": metadata,
                "ts": time.time(),
            }
            self._log_operation(
                "Completed llm_request "
                f"request_id={request_id} "
                f"backend={payload.get('backend')} "
                f"success=False "
                f"error=Unexpected LLM error: {exc}"
            )

        self._publish_response(response)

    def _open_responses_db(self) -> None:
        """
        Opens the db of saved answers. If it can't be opened, every request
        goes to the model like before.
        """
        db_path = LLMResponsesDB.get_db_path(self.conf.permanent_dir())
        try:
            self.responses_db = LLMResponsesDB(self.logger, db_path, self.ppid)
        except (OSError, sqlite3.Error) as exc:
            self._log_operation(f"Could not open the saved LLM answers: {exc}")

    def _get_llm_result(
        self, request: dict, payload: dict
    ) -> Tuple[dict, bool]:
        """
        Gets the answer of one request, from the saved answers when possible
        and from the model otherwise.

        Parameters:
            request: the prepared request.
            payload: the msg received on the llm_request channel.

        Returns:
            The answer, and True if it was a saved one.
        """
        backend = self.backends[request["backend"]]
        if payload.get("cache") is not True or not self.responses_db:
            return self._ask_model(backend, request, payload), False

        response_key = self.responses_db.build_response_key(
            request, backend.config
        )
        saved_response = self._read_saved_response(response_key)
        if (
            saved_response
            and not self._find_unrelated_evidence_type_in_answer(
                saved_response, payload
            )
        ):
            # no tokens were used this time
            return {**saved_response, "usage": {}}, True

        result = self._ask_model(backend, request, payload)
        self._save_response(response_key, result, payload)
        return result, False

    def _ask_model(self, backend, request: dict, payload: dict) -> dict:
        """
        Asks the model. Small models sometimes talk about a detection the user
        didn't select, we throw those answers away.

        Parameters:
            backend: the backend that gets the request.
            request: the prepared request.
            payload: the msg received on the llm_request channel.

        Returns:
            What the backend returned.
        """
        result = backend.generate(request)
        if unrelated := self._find_unrelated_evidence_type_in_answer(
            result, payload
        ):
            raise LLMRequestError(
                f"The LLM explanation mentioned {unrelated}, which is not part "
                "of the selected evidence"
            )
        return result

    def _find_unrelated_evidence_type_in_answer(
        self, result: dict, payload: dict
    ) -> str:
        """
        Checks the answers of web interface explanations. Other requests are
        not checked.

        Parameters:
            result: the saved or new answer of the model.
            payload: the msg received on the llm_request channel.

        Returns:
            The evidence type that shouldn't be there, or an empty string.
        """
        if payload.get("requester") != WEB_EXPLANATION_REQUESTER:
            return ""

        metadata = payload.get("metadata") or {}
        return self._find_unrelated_evidence_type_in_text(
            str(result.get("text") or ""),
            metadata.get("allowed_evidence_types"),
        )

    def _read_saved_response(self, response_key: str) -> dict | None:
        """
        Returns the saved answer of a request, or None.

        Parameters:
            response_key: hash of the request.
        """
        try:
            return self.responses_db.read_response(response_key)
        except (OSError, sqlite3.Error, ValueError) as exc:
            self._log_operation(f"Could not read the saved LLM answer: {exc}")
            return None

    def _save_response(
        self, response_key: str, result: dict, payload: dict
    ) -> None:
        """
        Saves the answer of the model for next time.

        Parameters:
            response_key: hash of the request.
            result: what the backend returned.
            payload: the msg received on the llm_request channel.
        """
        if not result.get("text"):
            return

        web_explanation_id = ""
        if payload.get("requester") == WEB_EXPLANATION_REQUESTER:
            metadata = payload.get("metadata") or {}
            web_explanation_id = str(metadata.get("cache_key") or "")

        response = {
            "text": result["text"],
            "provider": result["provider"],
            "model": result["model"],
            "backend": payload.get("backend") or self.default_backend,
        }
        try:
            self.responses_db.save_response(
                response_key, response, web_explanation_id
            )
        except (OSError, sqlite3.Error, ValueError) as exc:
            self._log_operation(f"Could not save the LLM answer: {exc}")

    @staticmethod
    def _find_unrelated_evidence_type_in_text(
        text: str, allowed: object
    ) -> str:
        """
        Looks for the name of an evidence type that the user didn't select,
        written like PORT_SCAN or like "Port Scan".

        Parameters:
            text: the explanation the model wrote.
            allowed: evidence types of the selected evidence.

        Returns:
            The first evidence type that shouldn't be there, or an empty
            string.
        """
        if not isinstance(allowed, list):
            return ""
        selected_types = {str(name).upper() for name in allowed}
        for evidence_type in EvidenceType:
            name = evidence_type.name
            if name in selected_types:
                continue
            display_name = name.replace("_", " ").title()
            if re.search(rf"(?<!\w){re.escape(name)}(?!\w)", text, re.I):
                return name
            if re.search(rf"(?<!\w){re.escape(display_name)}(?!\w)", text):
                return name
        return ""

    def _prepare_request(self, payload: dict) -> dict:
        backend_name = str(
            payload.get("backend") or self.default_backend
        ).strip()
        if not backend_name:
            raise LLMRequestError("No backend specified for LLM request.")
        if backend_name not in self.backends:
            raise LLMRequestError(
                f"Unknown LLM backend requested: {backend_name}"
            )

        messages = self._normalize_messages(payload)
        request = {
            "request_id": payload["request_id"],
            "backend": backend_name,
            "messages": messages,
            "model": payload.get("model"),
            "temperature": payload.get("temperature"),
            "max_tokens": payload.get("max_tokens"),
        }
        return request

    def _normalize_messages(self, payload: dict) -> List[dict]:
        messages = payload.get("messages")
        if not messages:
            prompt = payload.get("prompt")
            if not isinstance(prompt, str) or not prompt.strip():
                raise LLMRequestError(
                    "LLM request needs either messages or prompt."
                )
            messages = [{"role": "user", "content": prompt}]

        if not isinstance(messages, list) or not messages:
            raise LLMRequestError("LLM messages must be a non-empty list.")

        normalized_messages = []
        for message in messages:
            if not isinstance(message, dict):
                raise LLMRequestError("Each LLM message must be an object.")
            role = str(message.get("role", "")).strip().lower()
            if role not in {"system", "user", "assistant"}:
                raise LLMRequestError(f"Invalid LLM role: {role!r}")

            content = self._normalize_message_content(message.get("content"))
            if not content:
                raise LLMRequestError("LLM message content cannot be empty.")

            normalized_messages.append({"role": role, "content": content})

        return normalized_messages

    @staticmethod
    def _normalize_message_content(content: Any) -> str:
        if isinstance(content, str):
            return content.strip()
        if isinstance(content, list):
            parts = []
            for item in content:
                if isinstance(item, dict) and item.get("type") == "text":
                    parts.append(str(item.get("text", "")))
            return "".join(parts).strip()
        if content is None:
            return ""
        return str(content).strip()

    def _save_explanation_for_web_interface(self, response: dict) -> None:
        """
        The web interface asks the LLM to explain evidence when you click
        "Explain with AI". It can't wait for the reply on a channel, so
        the reply is saved in redis where it keeps looking for it.

        Parameters:
            response: the reply that is about to be published.
        """
        metadata = response.get("metadata") or {}
        explanation_id = str(metadata.get("cache_key") or "")
        # the ID becomes part of a redis key, so only accept a sha256
        if not re.fullmatch(r"[0-9a-f]{64}", explanation_id):
            return

        explanation = {
            "success": bool(response.get("success")),
            "text": str(response.get("text") or "")[:10000],
            "error": str(response.get("error") or "")[:1000],
            "backend": str(response.get("backend") or ""),
        }
        try:
            self.db.save_web_explanation(explanation_id, explanation)
        except Exception as error:
            self._log_operation(
                f"Could not save web explanation {explanation_id}: {error}"
            )

    def _publish_response(self, payload: dict):
        requester = str(payload.get("requester") or "").strip()
        try:
            if requester == WEB_EXPLANATION_REQUESTER:
                self._save_explanation_for_web_interface(payload)
            self._log_operation(
                "Published llm_response "
                f"request_id={payload.get('request_id')} "
                f"requester={requester} "
                f"backend={payload.get('backend')} "
                f"success={payload.get('success')}"
            )
            self.db.publish(
                self.db.channels.LLM_RESPONSE,
                json.dumps(payload),
            )
        finally:
            remaining = self.db.decrement_pending_llm_request_count(requester)
            if requester:
                self._log_operation(
                    "Updated requester inflight count "
                    f"requester={requester} remaining={remaining}"
                )

    def _record_request_activity_ts(self):
        """Update the timestamp used to keep the LLM service alive."""
        self.last_request_activity = time.time()

    def _init_operation_log_file(self):
        """
        Create the per-run LLM operation log inside the module output dir.

        :return: None
        """
        utils.initialize_logfile(
            self.operation_log_path,
            getattr(self.args, "is_slips_started_by_an_update", False),
        )
        self.operation_log = open(
            self.operation_log_path,
            "a",
            encoding="utf-8",
        )

        conf = ConfigParser()
        utils.change_logfiles_ownership(
            self.operation_log_path,
            conf.get_UID(),
            conf.get_GID(),
        )

    def _log_operation(self, message: str):
        """
        Append one line to the LLM module operation log.

        :param message: Log message to append.
        :return: None
        """
        if self.operation_log is None:
            return

        timestamp = utils.get_human_readable_datetime()
        self.operation_log.write(f"{timestamp} {message}\n")
        self.operation_log.flush()
        os.fsync(self.operation_log.fileno())
