"""Run budget for the agentic plane (Layer 2): four hard caps + per-call timeout.

docs/AGENTIC_DESIGN.md §E, §G.2, §G.3:

* ``max_steps``, ``max_tool_calls``, ``max_wall_seconds`` and ``max_llm_tokens``
  are independent hard caps. Exceeding one records ``stop_reason`` and raises
  :class:`BudgetExceeded`; the caller stops the run cleanly — nothing continues
  silently and no unhandled exception escapes the executor;
* the per-tool-call timeout is independent of the wall-clock budget: a timeout
  yields ``ToolResult(status="error", error="timeout")`` and the run continues
  subject to the remaining budgets (§G.3);
* a request rejected because the host is paused by the rate-limit manager is
  counted in ``paused_requests`` and does **not** consume the request budget —
  it never left the client (§G.2). The tool call it belonged to still counts as
  one step and one tool call;
* all state is guarded by a lock.
"""
from __future__ import annotations

import threading
import time
from typing import Any, Callable, Dict, Optional

from agentic.tools.base_tool import ToolResult, make_result

# ``stop_reason`` values recorded when a cap is reached.
STOP_STEPS = "budget_steps"
STOP_TOOL_CALLS = "budget_tool_calls"
STOP_WALL_SECONDS = "budget_wall_seconds"
STOP_LLM_TOKENS = "budget_llm_tokens"

DEFAULT_MAX_STEPS = 20
DEFAULT_MAX_TOOL_CALLS = 50
DEFAULT_MAX_WALL_SECONDS = 600.0
DEFAULT_MAX_LLM_TOKENS = 200000
DEFAULT_TOOL_TIMEOUT_SECONDS = 60.0


class BudgetExceeded(Exception):
    """Raised when a budget cap is reached. ``stop_reason`` names the cap."""

    def __init__(self, stop_reason: str, message: str = "") -> None:
        self.stop_reason = stop_reason
        super().__init__(message or f"agentic budget exhausted: {stop_reason}")


class Budget:
    """Thread-safe run budget: four independent caps + paused-request accounting."""

    def __init__(
        self,
        *,
        max_steps: int = DEFAULT_MAX_STEPS,
        max_tool_calls: int = DEFAULT_MAX_TOOL_CALLS,
        max_wall_seconds: float = DEFAULT_MAX_WALL_SECONDS,
        max_llm_tokens: int = DEFAULT_MAX_LLM_TOKENS,
        tool_timeout_seconds: float = DEFAULT_TOOL_TIMEOUT_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if int(max_steps) < 1 or int(max_tool_calls) < 1 or int(max_llm_tokens) < 1:
            raise ValueError("agentic budget caps must be >= 1")
        if float(max_wall_seconds) <= 0:
            raise ValueError("max_wall_seconds must be > 0")
        self.max_steps = int(max_steps)
        self.max_tool_calls = int(max_tool_calls)
        self.max_wall_seconds = float(max_wall_seconds)
        self.max_llm_tokens = int(max_llm_tokens)
        self.tool_timeout_seconds = float(tool_timeout_seconds)
        self._clock = clock
        self._lock = threading.Lock()
        self._started = clock()
        self.steps = 0
        self.tool_calls = 0
        self.llm_tokens = 0
        self.paused_requests = 0
        self.stop_reason: Optional[str] = None

    @classmethod
    def from_profile(cls, profile: Any) -> "Budget":
        """Build a budget from an :class:`agentic.profile.AgenticProfile`."""
        return cls(
            max_steps=profile.max_steps,
            max_tool_calls=profile.max_tool_calls,
            max_wall_seconds=profile.max_wall_seconds,
            max_llm_tokens=profile.max_llm_tokens,
            tool_timeout_seconds=profile.tool_timeout_seconds,
        )

    def elapsed(self) -> float:
        """Seconds since the budget started."""
        return max(0.0, self._clock() - self._started)

    def remaining_seconds(self) -> float:
        """Seconds left on the wall-clock budget (never negative)."""
        return max(0.0, self.max_wall_seconds - self.elapsed())

    @property
    def stopped(self) -> bool:
        """True once a cap has been reached."""
        return self.stop_reason is not None

    def _exhausted_locked(self, reason: str) -> None:
        self.stop_reason = reason
        raise BudgetExceeded(reason)

    def _check_wall_locked(self) -> None:
        if self.elapsed() >= self.max_wall_seconds:
            self._exhausted_locked(STOP_WALL_SECONDS)

    def reserve_step(self) -> None:
        """Reserve one step; raises :class:`BudgetExceeded` at ``max_steps``."""
        with self._lock:
            if self.stop_reason is not None:
                raise BudgetExceeded(self.stop_reason)
            self._check_wall_locked()
            if self.steps >= self.max_steps:
                self._exhausted_locked(STOP_STEPS)
            self.steps += 1

    def reserve_tool_call(self) -> None:
        """Reserve one tool call; raises :class:`BudgetExceeded` at the cap."""
        with self._lock:
            if self.stop_reason is not None:
                raise BudgetExceeded(self.stop_reason)
            self._check_wall_locked()
            if self.tool_calls >= self.max_tool_calls:
                self._exhausted_locked(STOP_TOOL_CALLS)
            self.tool_calls += 1

    def add_llm_tokens(self, tokens: int) -> None:
        """Record planner/evaluator token usage; raises at ``max_llm_tokens``."""
        with self._lock:
            if self.stop_reason is not None:
                raise BudgetExceeded(self.stop_reason)
            self._check_wall_locked()
            amount = max(0, int(tokens))
            if self.llm_tokens + amount > self.max_llm_tokens:
                self._exhausted_locked(STOP_LLM_TOKENS)
            self.llm_tokens += amount

    def record_paused_request(self) -> None:
        """Count a request refused because the rate-limit manager paused its host.

        It does not consume the request budget: it never left the client (§G.2).
        """
        with self._lock:
            self.paused_requests += 1

    def check(self) -> Optional[str]:
        """The stop reason, or ``None`` while the run may continue."""
        with self._lock:
            if self.stop_reason is None and self.elapsed() >= self.max_wall_seconds:
                self.stop_reason = STOP_WALL_SECONDS
            return self.stop_reason

    def usage(self) -> Dict[str, Any]:
        """Budget snapshot for the run ledger / ``agentic_usage``."""
        with self._lock:
            return {
                "steps": self.steps,
                "tool_calls": self.tool_calls,
                "llm_tokens": self.llm_tokens,
                "paused_requests": self.paused_requests,
                "elapsed_seconds": round(self.elapsed(), 3),
                "stop_reason": self.stop_reason,
            }


def run_tool_call(
    tool: Any,
    inputs: dict,
    ctx: Any,
    *,
    timeout: Optional[float] = None,
    budget: Optional[Budget] = None,
) -> ToolResult:
    """Run one tool call with a per-call timeout, independent of the wall clock.

    The timeout (``timeout``, else ``budget.tool_timeout_seconds``, else 60 s)
    yields ``ToolResult(status="error", error="timeout")`` and the run continues
    (docs/AGENTIC_DESIGN.md §E, §G.3). A tool exception is isolated the same
    way. The call is *not* charged to the budget here — the caller reserves its
    step / tool call, so the accounting stays explicit.
    """
    if timeout is None:
        timeout = (budget.tool_timeout_seconds if budget is not None
                   else DEFAULT_TOOL_TIMEOUT_SECONDS)
    limit = max(0.0, float(timeout))
    box: Dict[str, Any] = {}

    def _run() -> None:
        try:
            box["result"] = tool.run(inputs, ctx)
        except Exception as exc:        # noqa: BLE001 - isolated tool failure
            box["error"] = exc

    worker = threading.Thread(target=_run, name="awptf-tool-call", daemon=True)
    worker.start()
    worker.join(limit)
    if worker.is_alive():
        return make_result(status="error", error="timeout", meta={"timeout": limit})
    if "error" in box:
        exc = box["error"]
        return make_result(status="error", error=f"{type(exc).__name__}: {exc}")
    result = box.get("result")
    if not isinstance(result, dict):
        return make_result(status="error", error="tool returned no result")
    return result
