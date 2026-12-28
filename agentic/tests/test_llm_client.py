"""Tests for agentic/llm_client.py — the OpenAI-compatible client (§F.2).

Covers: request shape, response and usage parsing, structured provider errors
(never raised), env-only API key, token accumulation, cost from the operator
price table (null when absent / incomplete).
"""
import json
import os
import sys

import pytest
import requests
import responses as resp_mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from agentic.llm_client import (DEFAULT_API_KEY_ENV, LLMClient, LLMConfig,
                                LLMConfigError, LLMResult, OpenAICompatibleClient,
                                estimate_cost)
from agentic.profile import AgenticProfile, parse_agentic_profile

URL = "http://llm.test/v1/chat/completions"
MESSAGES = [{"role": "user", "content": "hi"}]


class _Recorder:
    """Capturing stand-in for the logger."""

    def __init__(self):
        self.errors = []

    def error(self, message, *args):
        self.errors.append(message % args if args else message)


def _cfg(**over):
    base = dict(base_url="http://llm.test/v1", model="m1", api_key_env="AWPTF_TEST_KEY")
    base.update(over)
    return LLMConfig(**base)


def _client(**over):
    logger = _Recorder()
    return OpenAICompatibleClient(_cfg(**over), api_key="sk-test", logger=logger), logger


def _completion(content, prompt=10, completion=5, total=15):
    return {
        "choices": [{"message": {"role": "assistant", "content": content}}],
        "usage": {"prompt_tokens": prompt, "completion_tokens": completion,
                  "total_tokens": total},
    }


@resp_mock.activate
def test_complete_sends_an_openai_chat_completions_request():
    resp_mock.add(resp_mock.POST, URL, json=_completion("hello"), status=200)
    client, _ = _client()
    res = client.complete({"messages": MESSAGES, "max_tokens": 128})

    assert res.ok is True and res.content == "hello"
    assert res.usage == {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
    assert res.error is None and res.total_tokens == 15
    call = resp_mock.calls[0].request
    assert call.url == URL
    assert call.headers["Authorization"] == "Bearer sk-test"
    body = json.loads(call.body)
    assert body["model"] == "m1"
    assert body["messages"] == MESSAGES
    assert body["max_tokens"] == 128
    assert body["temperature"] == 0.0


@resp_mock.activate
def test_max_tokens_is_clamped_to_the_config_cap():
    resp_mock.add(resp_mock.POST, URL, json=_completion("x"), status=200)
    client, _ = _client(max_tokens=64)
    client.complete({"messages": MESSAGES, "max_tokens": 99999})
    client.complete({"messages": MESSAGES})
    assert json.loads(resp_mock.calls[0].request.body)["max_tokens"] == 64
    assert json.loads(resp_mock.calls[1].request.body)["max_tokens"] == 64


@resp_mock.activate
def test_api_key_is_read_from_the_environment_variable_only(monkeypatch):
    monkeypatch.setenv("AWPTF_TEST_KEY", "sk-from-env")
    resp_mock.add(resp_mock.POST, URL, json=_completion("ok"), status=200)
    client = OpenAICompatibleClient(_cfg())
    assert client.complete({"messages": MESSAGES}).ok is True
    assert resp_mock.calls[0].request.headers["Authorization"] == "Bearer sk-from-env"


def test_missing_api_key_is_a_config_error(monkeypatch):
    monkeypatch.delenv("AWPTF_TEST_KEY", raising=False)
    with pytest.raises(LLMConfigError, match="AWPTF_TEST_KEY"):
        OpenAICompatibleClient(_cfg())


def test_default_api_key_env_is_agentic_api_key():
    assert DEFAULT_API_KEY_ENV == "AGENTIC_API_KEY"
    assert LLMConfig(base_url="http://x", model="m").api_key_env == "AGENTIC_API_KEY"


def test_config_from_profile_requires_base_url_and_model():
    profile = parse_agentic_profile({
        "base_url": "http://llm.test/v1", "model": "m1", "api_key_env": "MY_KEY",
        "pricing": {"input_per_1m": 1.0, "output_per_1m": 2.0},
    })
    cfg = LLMConfig.from_profile(profile)
    assert cfg.base_url == "http://llm.test/v1" and cfg.model == "m1"
    assert cfg.api_key_env == "MY_KEY"
    assert cfg.pricing == {"input_per_1m": 1.0, "output_per_1m": 2.0}
    assert cfg.chat_completions_url() == "http://llm.test/v1/chat/completions"
    with pytest.raises(LLMConfigError, match="base_url"):
        LLMConfig.from_profile(AgenticProfile())
    with pytest.raises(LLMConfigError, match="model"):
        LLMConfig.from_profile(AgenticProfile(base_url="http://llm.test/v1"))


# ── provider failures: structured results, never raised ──────────────────────

@resp_mock.activate
def test_http_4xx_becomes_a_structured_error():
    resp_mock.add(resp_mock.POST, URL, json={"error": "bad key"}, status=401)
    client, logger = _client()
    res = client.complete({"messages": MESSAGES})
    assert res.ok is False and res.error_kind == "http_4xx"
    assert "401" in res.error
    assert logger.errors and "401" in logger.errors[0]


@resp_mock.activate
def test_http_5xx_becomes_a_structured_error():
    resp_mock.add(resp_mock.POST, URL, json={"error": "boom"}, status=503)
    client, _ = _client()
    res = client.complete({"messages": MESSAGES})
    assert res.ok is False and res.error_kind == "http_5xx" and "503" in res.error


@resp_mock.activate
def test_timeout_becomes_a_structured_error():
    resp_mock.add(resp_mock.POST, URL, body=requests.exceptions.Timeout("read timed out"))
    client, _ = _client()
    res = client.complete({"messages": MESSAGES})
    assert res.ok is False and res.error_kind == "timeout" and "timeout" in res.error


@resp_mock.activate
def test_connection_error_becomes_a_structured_error():
    resp_mock.add(resp_mock.POST, URL, body=requests.exceptions.ConnectionError("refused"))
    client, _ = _client()
    res = client.complete({"messages": MESSAGES})
    assert res.ok is False and res.error_kind == "connection"


@resp_mock.activate
def test_malformed_json_body_becomes_a_structured_error():
    resp_mock.add(resp_mock.POST, URL, body="not json at all", status=200)
    client, _ = _client()
    res = client.complete({"messages": MESSAGES})
    assert res.ok is False and res.error_kind == "malformed"


@resp_mock.activate
def test_missing_usage_becomes_a_structured_error():
    body = {"choices": [{"message": {"content": "hi"}}]}
    resp_mock.add(resp_mock.POST, URL, json=body, status=200)
    client, _ = _client()
    res = client.complete({"messages": MESSAGES})
    assert res.ok is False and res.error_kind == "no_usage"


@resp_mock.activate
def test_missing_choices_becomes_a_structured_error():
    resp_mock.add(resp_mock.POST, URL, json={"usage": _completion("x")["usage"]}, status=200)
    client, _ = _client()
    res = client.complete({"messages": MESSAGES})
    assert res.ok is False and res.error_kind == "malformed"


def test_a_request_without_messages_is_a_structured_error():
    client, _ = _client()
    res = client.complete({})
    assert res.ok is False and res.error_kind == "malformed_request"
    assert client.calls == 0                       # no HTTP request was made


@resp_mock.activate
def test_usage_is_accumulated_across_calls():
    resp_mock.add(resp_mock.POST, URL, json=_completion("a", 10, 5, 15), status=200)
    resp_mock.add(resp_mock.POST, URL, json=_completion("b", 20, 7, 27), status=200)
    client, _ = _client()
    client.complete({"messages": MESSAGES})
    client.complete({"messages": MESSAGES})
    assert client.calls == 2
    assert client.usage == {"prompt_tokens": 30, "completion_tokens": 12, "total_tokens": 42}


# ── cost estimation and the exchange record ──────────────────────────────────

def test_estimate_cost_uses_the_operator_price_table():
    pricing = {"input_per_1m": 3.0, "output_per_1m": 15.0}
    assert estimate_cost(1_000_000, 500_000, pricing) == 10.5
    assert estimate_cost(0, 0, pricing) == 0.0
    assert estimate_cost(1000, 0, pricing) == 0.003


@pytest.mark.parametrize("pricing", [
    None, {}, {"input_per_1m": 3.0}, {"output_per_1m": 15.0},
    {"input_per_1m": None, "output_per_1m": None},
])
def test_estimate_cost_is_null_without_a_complete_price_table(pricing):
    assert estimate_cost(1000, 1000, pricing) is None


def test_llm_result_to_record_is_the_exchange_payload():
    res = LLMResult(ok=True, content="hi",
                    usage={"prompt_tokens": 1, "completion_tokens": 2, "total_tokens": 3})
    assert res.to_record() == {"content": "hi",
                               "usage": {"prompt_tokens": 1, "completion_tokens": 2,
                                         "total_tokens": 3}}


def test_client_implements_the_llm_client_protocol():
    client, _ = _client()
    assert isinstance(client, LLMClient)
