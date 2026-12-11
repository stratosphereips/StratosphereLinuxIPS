import pytest
import urllib3
from pytest_mock import MockerFixture

from modules.llm_proxy.llm_backend_config import LLMBackendConfig
from modules.llm_proxy.llm_errors import LLMRequestError
from tests.module_factory import ModuleFactory


def test_llama_cpp_request_has_no_authorization_header(mocker) -> None:
    llm_proxy = ModuleFactory().create_llm_obj()
    backend = llm_proxy._create_backend(LLMBackendConfig.from_dict(
        "summary", {"provider": "llama_cpp", "model": "slips-summary-q4"}
    ))
    request = mocker.patch.object(backend, "_request_json", return_value={
        "choices": [{"message": {"content": "Observed a scan."}}],
        "model": "slips-summary-q4",
    })

    assert backend.generate({"messages": [{"role": "user", "content": "test"}]})["text"] == "Observed a scan."
    assert request.call_args.kwargs["headers"] == {"Content-Type": "application/json"}


def test_local_model_connection_failure_names_the_server(
    mocker: MockerFixture,
) -> None:
    """Report an unavailable local server without a retry-limit message."""
    llm_proxy = ModuleFactory().create_llm_obj()
    backend = llm_proxy._create_backend(LLMBackendConfig.from_dict(
        "local_qwen", {
            "provider": "llama_cpp",
            "model": "qwen2.5-3b",
            "base_url": "http://127.0.0.1:8081/v1",
        },
    ))
    request = mocker.patch.object(
        backend.http, "request",
        side_effect=urllib3.exceptions.NewConnectionError(None, "Connection refused"),
    )
    with pytest.raises(LLMRequestError) as error:
        backend.generate({"messages": [{"role": "user", "content": "test"}]})

    assert str(error.value) == (
        "Cannot connect to local_qwen at http://127.0.0.1:8081/v1. "
        "Check that the model server is running."
    )
    assert request.call_args.kwargs["retries"] is False
