"""OpenAI-compatible chat-completions client for the agentic plane (Layer 2).

docs/AGENTIC_DESIGN.md §F.2 — OpenAI-compatible only: ``base_url``,
``api_key_env`` (default ``AGENTIC_API_KEY``), ``model``. The client is used by
the planner and the evaluator only; the executor never calls an LLM.

Guarantees:

* the API key is read **only** from the environment variable named by
  ``api_key_env`` — never from config, profile or source;
* provider failures (HTTP 4xx/5xx, timeout, connection error, malformed JSON,
  missing usage) are logged on stderr and returned as a structured
  :class:`LLMResult` with ``ok=False``: the client never raises an unhandled
  error and never fails the scan. The caller (planner / evaluator) decides
  whether to retry or skip;
* token usage comes from the provider response and is the single source of
  truth for ``agentic_usage``;
* ``estimated_cost`` comes from an operator-configured price table
  (``agentic.pricing``); with no — or an incomplete — table it is ``None``,
  never fabricated (§E);
* :meth:`LLMResult.to_record` is the exchange payload stored in the run
  record, which :class:`agentic.replay.ReplayLLMClient` replays verbatim.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Protocol, Tuple, runtime_checkable

import requests

from utils.logger import get_logger

DEFAULT_API_KEY_ENV = "AGENTIC_API_KEY"
DEFAULT_TIMEOUT_SECONDS = 60.0
DEFAULT_MAX_TOKENS = 1024

log = get_logger(__name__)


class LLMConfigError(RuntimeError):
    """Run-start configuration problem (missing ``base_url`` / ``model`` / API key)."""


@dataclass
class LLMConfig:
    """Provider settings for one run (docs/AGENTIC_DESIGN.md §F.2)."""

    base_url: str
    model: str
    api_key_env: str = DEFAULT_API_KEY_ENV
    pricing: Optional[Dict[str, Optional[float]]] = None
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    temperature: float = 0.0
    max_tokens: int = DEFAULT_MAX_TOKENS

    @classmethod
    def from_profile(cls, profile: Any) -> "LLMConfig":
        """Build from an :class:`agentic.profile.AgenticProfile`.

        Raises :class:`LLMConfigError` when ``base_url`` or ``model`` is not
        configured: the run fails at start (exit 2) rather than calling an
        unknown URL at run time.
        """
        base_url = str(getattr(profile, "base_url", None) or "").strip()
        model = str(getattr(profile, "model", None) or "").strip()
        if not base_url:
            raise LLMConfigError("agentic.base_url is not configured")
        if not model:
            raise LLMConfigError("agentic.model is not configured")
        return cls(
            base_url=base_url,
            model=model,
            api_key_env=str(getattr(profile, "api_key_env", None) or DEFAULT_API_KEY_ENV),
            pricing=getattr(profile, "pricing", None),
        )

    def chat_completions_url(self) -> str:
        """``<base_url>/chat/completions`` — the OpenAI-compatible path."""
        return self.base_url.rstrip("/") + "/chat/completions"


@dataclass
class LLMResult:
    """One completion attempt: content + usage, or a structured error."""

    ok: bool
    content: str = ""
    usage: Dict[str, int] = field(
        default_factory=lambda: {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0})
    error: Optional[str] = None
    error_kind: Optional[str] = None

    @property
    def total_tokens(self) -> int:
        """``usage['total_tokens']`` as an int."""
        return int(self.usage.get("total_tokens", 0) or 0)

    def to_record(self) -> Dict[str, Any]:
        """The exchange payload for the run record (a successful reply)."""
        return {
            "content": self.content,
            "usage": {key: int(self.usage.get(key, 0) or 0)
                      for key in ("prompt_tokens", "completion_tokens", "total_tokens")},
        }


@runtime_checkable
class LLMClient(Protocol):
    """Anything the planner / evaluator can ask for one completion."""

    def complete(self, request: Dict[str, Any]) -> LLMResult:
        """Return a structured result; provider failures come back as ``ok=False``."""
        ...


def estimate_cost(
    prompt_tokens: int,
    completion_tokens: int,
    pricing: Optional[Dict[str, Optional[float]]],
) -> Optional[float]:
    """Cost from the operator's price table, or ``None`` when not configured.

    ``pricing`` is the operator's ``agentic.pricing`` mapping
    (``input_per_1m`` / ``output_per_1m``). Absent — or missing either side —
    yields ``None``: the cost is never fabricated (docs/AGENTIC_DESIGN.md §E).
    """
    if not pricing:
        return None
    per_input = pricing.get("input_per_1m")
    per_output = pricing.get("output_per_1m")
    if per_input is None or per_output is None:
        return None
    prompt = max(0, int(prompt_tokens or 0))
    completion = max(0, int(completion_tokens or 0))
    cost = (prompt / 1_000_000) * float(per_input) + (completion / 1_000_000) * float(per_output)
    return round(cost, 6)


def _parse_chat_completion(
    data: Dict[str, Any],
) -> Tuple[Optional[str], Optional[Dict[str, int]], Optional[str]]:
    """Extract ``(content, usage, failure)`` from a chat-completions response."""
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices:
        return None, None, "provider response has no choices"
    first = choices[0]
    if not isinstance(first, dict):
        return None, None, "provider response choices[0] is not an object"
    message = first.get("message")
    if not isinstance(message, dict):
        return None, None, "provider response has no choices[0].message"
    content = message.get("content")
    if not isinstance(content, str):
        return None, None, "provider response has no text choices[0].message.content"
    raw_usage = data.get("usage")
    if not isinstance(raw_usage, dict):
        return None, None, "provider response has no usage block"
    try:
        prompt = int(raw_usage.get("prompt_tokens"))
        completion = int(raw_usage.get("completion_tokens"))
    except (TypeError, ValueError):
        return None, None, "provider response usage has no token counts"
    if prompt < 0 or completion < 0:
        return None, None, "provider response usage has negative token counts"
    try:
        total = int(raw_usage.get("total_tokens", prompt + completion))
    except (TypeError, ValueError):
        total = prompt + completion
    return content, {"prompt_tokens": prompt, "completion_tokens": completion,
                     "total_tokens": total}, None


class OpenAICompatibleClient:
    """Chat-completions client for an OpenAI-compatible endpoint (§F.2).

    One instance serves one run. ``complete(request)`` never raises for a
    provider failure: the failure is logged and returned as
    ``LLMResult(ok=False, error=..., error_kind=...)``.
    """

    def __init__(
        self,
        config: LLMConfig,
        *,
        session: Optional[requests.Session] = None,
        api_key: Optional[str] = None,
        logger: Any = None,
    ) -> None:
        self.config = config
        key = api_key if api_key is not None else os.environ.get(config.api_key_env, "")
        if not str(key or "").strip():
            raise LLMConfigError(
                f"missing API key: set the {config.api_key_env} environment variable "
                "(the key is read from the environment only)"
            )
        self._api_key = str(key)
        self._session = session if session is not None else requests.Session()
        self._log = logger if logger is not None else log
        self.calls = 0
        self.usage: Dict[str, int] = {"prompt_tokens": 0, "completion_tokens": 0,
                                      "total_tokens": 0}

    def build_payload(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """The chat-completions body for *request* (``max_tokens`` clamped)."""
        max_tokens = request.get("max_tokens", self.config.max_tokens)
        try:
            max_tokens = int(max_tokens)
        except (TypeError, ValueError):
            max_tokens = int(self.config.max_tokens)
        max_tokens = max(1, min(max_tokens, int(self.config.max_tokens)))
        try:
            temperature = float(request.get("temperature", self.config.temperature))
        except (TypeError, ValueError):
            temperature = float(self.config.temperature)
        return {
            "model": self.config.model,
            "messages": request.get("messages"),
            "temperature": temperature,
            "max_tokens": max_tokens,
        }

    def complete(self, request: Dict[str, Any]) -> LLMResult:
        """Send one chat-completions request; provider failures become ``ok=False``."""
        messages = request.get("messages") if isinstance(request, dict) else None
        if not isinstance(messages, list) or not messages:
            return self._fail("request must carry a non-empty 'messages' list",
                              "malformed_request")
        payload = self.build_payload(request)
        headers = {"Authorization": f"Bearer {self._api_key}",
                   "Content-Type": "application/json"}
        self.calls += 1
        try:
            response = self._session.post(
                self.config.chat_completions_url(), json=payload, headers=headers,
                timeout=self.config.timeout_seconds,
            )
        except requests.exceptions.Timeout as exc:
            return self._fail(f"provider timeout: {exc}", "timeout")
        except requests.exceptions.RequestException as exc:
            return self._fail(f"provider connection error: {exc}", "connection")
        status = int(getattr(response, "status_code", 0) or 0)
        if status >= 500:
            return self._fail(f"provider returned HTTP {status}", "http_5xx")
        if status >= 400:
            return self._fail(f"provider returned HTTP {status}", "http_4xx")
        try:
            data = response.json()
        except ValueError:
            return self._fail("provider returned a non-JSON body", "malformed")
        if not isinstance(data, dict):
            return self._fail("provider returned a non-object JSON body", "malformed")
        content, usage, failure = _parse_chat_completion(data)
        if failure is not None or usage is None:
            kind = "no_usage" if failure and "usage" in failure else "malformed"
            return self._fail(failure or "provider response is incomplete", kind)
        result = LLMResult(ok=True, content=content or "", usage=usage)
        self._add_usage(usage)
        return result

    def _fail(self, message: str, kind: str) -> LLMResult:
        self._log.error("agentic LLM: %s", message)
        return LLMResult(ok=False, error=message, error_kind=kind)

    def _add_usage(self, usage: Dict[str, int]) -> None:
        for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
            self.usage[key] = int(self.usage.get(key, 0)) + int(usage.get(key, 0))
