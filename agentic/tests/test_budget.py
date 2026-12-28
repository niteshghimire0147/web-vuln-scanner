"""Tests for agentic/budget.py — four independent caps, per-call timeout,
paused-request accounting (C1), thread safety.

docs/AGENTIC_DESIGN.md §E (caps, per-tool timeout), §G.2 (paused hosts do not
consume request budget), §G.3 (timeout -> ToolResult(status="error",
error="timeout")).
"""
import os
import sys
import threading
import time

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from agentic.budget import (STOP_LLM_TOKENS, STOP_STEPS, STOP_TOOL_CALLS,
                            STOP_WALL_SECONDS, Budget, BudgetExceeded,
                            run_tool_call)
from agentic.profile import parse_agentic_profile

OK_RESULT = {"findings": [], "requests": [], "status": "ok", "error": None, "meta": {}}


class FakeClock:
    """Monotonic clock under test control."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


class _Tool:
    def __init__(self, delay: float = 0.0, result=None, exc=None) -> None:
        self.delay = delay
        self.result = result if result is not None else OK_RESULT
        self.exc = exc

    def run(self, inputs, ctx):
        if self.delay:
            time.sleep(self.delay)
        if self.exc is not None:
            raise self.exc
        return self.result


def test_defaults_and_from_profile():
    b = Budget.from_profile(parse_agentic_profile({}))
    assert (b.max_steps, b.max_tool_calls, b.max_llm_tokens) == (20, 50, 200000)
    assert b.max_wall_seconds == 600.0 and b.tool_timeout_seconds == 60.0
    assert b.stop_reason is None and not b.stopped
    assert b.usage()["steps"] == 0 and b.usage()["paused_requests"] == 0


@pytest.mark.parametrize("kw", [{"max_steps": 0}, {"max_tool_calls": 0},
                                {"max_llm_tokens": 0}, {"max_wall_seconds": 0}])
def test_invalid_caps_are_rejected(kw):
    with pytest.raises(ValueError):
        Budget(**kw)


def test_max_steps_cap_is_enforced_and_stops_cleanly():
    b = Budget(max_steps=2, max_tool_calls=99, max_wall_seconds=100, max_llm_tokens=999)
    b.reserve_step()
    b.reserve_step()
    with pytest.raises(BudgetExceeded) as exc:
        b.reserve_step()
    assert exc.value.stop_reason == STOP_STEPS
    assert b.stop_reason == STOP_STEPS and b.stopped
    assert b.steps == 2                       # the refused step is not counted
    assert b.tool_calls == 0 and b.llm_tokens == 0     # other budgets untouched
    assert b.check() == STOP_STEPS


def test_max_tool_calls_cap_is_enforced():
    b = Budget(max_steps=99, max_tool_calls=2, max_wall_seconds=100, max_llm_tokens=999)
    b.reserve_tool_call()
    b.reserve_tool_call()
    with pytest.raises(BudgetExceeded) as exc:
        b.reserve_tool_call()
    assert exc.value.stop_reason == STOP_TOOL_CALLS
    assert b.tool_calls == 2 and b.steps == 0 and b.llm_tokens == 0


def test_max_llm_tokens_cap_is_enforced():
    b = Budget(max_steps=99, max_tool_calls=99, max_wall_seconds=100, max_llm_tokens=100)
    b.add_llm_tokens(60)
    with pytest.raises(BudgetExceeded) as exc:
        b.add_llm_tokens(41)
    assert exc.value.stop_reason == STOP_LLM_TOKENS
    assert b.llm_tokens == 60 and b.steps == 0 and b.tool_calls == 0
    b2 = Budget(max_llm_tokens=100)
    b2.add_llm_tokens(100)                    # exactly at the cap is allowed


def test_wall_clock_cap_is_enforced():
    clock = FakeClock()
    b = Budget(max_wall_seconds=10, clock=clock)
    assert b.check() is None and b.remaining_seconds() == 10.0
    clock.now += 10
    assert b.check() == STOP_WALL_SECONDS
    with pytest.raises(BudgetExceeded) as exc:
        b.reserve_step()
    assert exc.value.stop_reason == STOP_WALL_SECONDS
    assert b.elapsed() == 10.0 and b.remaining_seconds() == 0.0


def test_every_cap_is_independent_of_the_others():
    # the first exhausted cap is the sticky stop_reason: nothing continues silently
    b = Budget(max_steps=1, max_tool_calls=1, max_wall_seconds=100, max_llm_tokens=1)
    b.add_llm_tokens(1)
    with pytest.raises(BudgetExceeded) as exc:
        b.add_llm_tokens(1)
    assert exc.value.stop_reason == STOP_LLM_TOKENS
    with pytest.raises(BudgetExceeded) as exc2:
        b.reserve_step()
    assert exc2.value.stop_reason == STOP_LLM_TOKENS


# ── paused hosts (C1) ────────────────────────────────────────────────────────

def test_paused_requests_are_counted_but_do_not_consume_the_request_budget():
    b = Budget(max_steps=10, max_tool_calls=2, max_wall_seconds=100, max_llm_tokens=100)
    for _ in range(5):
        b.record_paused_request()
    assert b.paused_requests == 5
    assert b.tool_calls == 0                  # no request budget consumed
    assert b.stop_reason is None and b.check() is None   # no stop_reason for a pause

    b.reserve_step()                          # the invoked tool call still counts
    b.reserve_tool_call()
    b.reserve_tool_call()
    with pytest.raises(BudgetExceeded):
        b.reserve_tool_call()
    assert b.tool_calls == 2 and b.steps == 1
    assert b.usage()["paused_requests"] == 5


# ── per-tool-call timeout ────────────────────────────────────────────────────

def test_tool_call_timeout_returns_error_and_the_run_continues():
    b = Budget(max_steps=5, max_tool_calls=5, max_wall_seconds=100,
               tool_timeout_seconds=0.05)
    started = time.time()
    result = run_tool_call(_Tool(delay=0.5), {"url": "http://x"}, object(), budget=b)
    assert time.time() - started < 0.4
    assert result["status"] == "error" and result["error"] == "timeout"
    assert result["findings"] == [] and result["requests"] == []
    # the run continues subject to the remaining budgets
    b.reserve_step()
    b.reserve_tool_call()
    assert b.check() is None


def test_explicit_tool_call_timeout_overrides_the_budget_default():
    b = Budget(tool_timeout_seconds=5)
    result = run_tool_call(_Tool(delay=0.3), {}, object(), timeout=0.02, budget=b)
    assert result["status"] == "error" and result["error"] == "timeout"


def test_per_tool_timeout_is_independent_of_the_wall_clock_budget():
    clock = FakeClock()
    b = Budget(max_steps=5, max_tool_calls=5, max_wall_seconds=0.1,
               tool_timeout_seconds=5, clock=clock)
    clock.now += 1.0                          # wall-clock budget already exhausted
    result = run_tool_call(_Tool(delay=0.05), {}, object(), budget=b)
    assert result["status"] == "ok"           # the call ran to completion
    assert b.check() == STOP_WALL_SECONDS     # ... and the wall clock is reported


def test_tool_call_exception_is_isolated():
    result = run_tool_call(_Tool(exc=RuntimeError("boom")), {}, object(), timeout=1)
    assert result["status"] == "error" and "boom" in result["error"]


def test_tool_call_returns_the_tool_result_when_fast():
    assert run_tool_call(_Tool(), {}, object(), timeout=1) == OK_RESULT


def test_tool_call_without_a_dict_result_is_an_error():
    class _Bad:
        def run(self, inputs, ctx):
            return None
    result = run_tool_call(_Bad(), {}, object(), timeout=1)
    assert result["status"] == "error"


# ── thread safety ────────────────────────────────────────────────────────────

def test_accounting_is_thread_safe():
    b = Budget(max_steps=1000, max_tool_calls=10000, max_wall_seconds=100,
               max_llm_tokens=10000)

    def worker():
        for _ in range(100):
            b.reserve_step()
            b.reserve_tool_call()
            b.add_llm_tokens(1)
            b.record_paused_request()

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert b.steps == 800 and b.tool_calls == 800
    assert b.llm_tokens == 800 and b.paused_requests == 800
