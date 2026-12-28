"""Tests for agentic/orchestrator.py — the live loop (scripted LLM, fake tools).

Covers: the full loop (plan -> execute -> evaluate -> stop), every stop reason
(goal_proven / goal_exhausted / plan_complete / plan_invalid / budget_* /
host_paused / interrupted / error), the run record and state ledger, the
coverage ledger, ``agentic_usage`` aggregation, cooperative Ctrl-C, the
host-paused handling (and that ``authorize_resume`` is never called), and that
findings enter as ``suspected`` only.
"""
import ast
import inspect
import io
import json
import os
import signal
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from agentic import orchestrator as orchestrator_module
from agentic.approval import ApprovalController
from agentic.budget import Budget
from agentic.coverage import CoverageLedger
from agentic.evidence_store import EvidenceStore
from agentic.llm_client import LLMResult
from agentic.orchestrator import (STOP_ERROR, STOP_GOAL_EXHAUSTED, STOP_INTERRUPTED,
                                  STOP_HOST_PAUSED, STOP_PLAN_INVALID, Orchestrator,
                                  _interrupt_guard)
from agentic.profile import AgenticProfile
from agentic.replay import RunStore, agentic_delta, load_state, previous_run
from agentic.tools.base_tool import make_result

RUN = "run-orch"
TARGET = "https://x.test"
URL = "https://x.test/item"
TRACEBACK = "Traceback (most recent call last): ValueError: invalid literal"


class FakeTool:
    """A tool double: records every call and returns canned findings."""

    def __init__(self, name="headers", side_effect="read_only", findings=None, on_run=None):
        self.name = name
        self.side_effect = side_effect
        self.estimated_cost = {"requests": 1, "tokens": 0}
        self.findings = list(findings or [])
        self.on_run = on_run
        self.calls = []

    def validate_inputs(self, inputs):
        if not inputs.get("url"):
            raise ValueError("inputs['url'] (str) is required")

    def run(self, inputs, ctx):
        self.calls.append({"inputs": dict(inputs), "ctx": ctx})
        if self.on_run is not None:
            self.on_run(self, ctx)
        if ctx.coverage is not None:
            ctx.coverage.record(
                url=str(inputs.get("url") or ""),
                parameter=str(inputs.get("parameter") or ""), endpoint="/",
                module=self.name, action_kind=ctx.action_kind, status="ok",
                finding_count=len(self.findings),
                evidence_refs=[f["evidence_ref"] for f in self.findings
                               if isinstance(f, dict) and f.get("evidence_ref")])
        return make_result(
            findings=list(self.findings),
            requests=[f["evidence_ref"] for f in self.findings
                      if isinstance(f, dict) and f.get("evidence_ref")],
            status="ok", error=None, meta={"count": len(self.findings)})


class FakeRegistry:
    """The ToolRegistry surface the planner / executor / evaluator use."""

    def __init__(self, *tools):
        self._tools = {tool.name: tool for tool in tools}

    def names(self):
        return list(self._tools)

    def get(self, name):
        if name not in self._tools:
            raise KeyError(f"tool not enabled or unknown: {name!r}")
        return self._tools[name]

    def __contains__(self, name):
        return name in self._tools

    def __len__(self):
        return len(self._tools)


class ScriptedClient:
    """An LLM client scripted per request kind (``planner`` / ``evaluator``)."""

    def __init__(self, planner=(), evaluator=()):
        self.replies = {"planner": list(planner), "evaluator": list(evaluator)}
        self.requests = []

    def complete(self, request):
        kind = request.get("kind") if isinstance(request, dict) else None
        self.requests.append(request)
        queue = self.replies.get(kind) or []
        if not queue:
            return LLMResult(ok=False, error=f"no {kind} reply scripted",
                             error_kind="protocol")
        return queue.pop(0)


class FakeRateLimiter:
    """A rate-limit manager double: per-host pause state and resume calls."""

    def __init__(self, paused=()):
        self.paused = set(paused)
        self.resume_calls = []

    def is_paused(self, host):
        return host in self.paused

    def authorize_resume(self, host):
        self.resume_calls.append(host)
        return True


def _reply(obj, total=30, prompt=20, completion=10):
    return LLMResult(ok=True, content=json.dumps(obj),
                     usage={"prompt_tokens": prompt, "completion_tokens": completion,
                            "total_tokens": total})


def _step(number=1, tool="headers", url=URL, action_kind="get",
          side_effect="read_only", **extra):
    inputs = {"url": url, "action_kind": action_kind}
    inputs.update(extra)
    return {"step": number, "tool": tool, "inputs": inputs, "side_effect": side_effect,
            "rationale": "because", "depends_on": []}


def _plan_reply(*steps):
    return _reply({"steps": list(steps)})


def _stop(stop_reason, rationale="done"):
    return _reply({"decision": "stop", "stop_reason": stop_reason, "rationale": rationale})


def _continue(*steps):
    reply = {"decision": "continue", "rationale": "next round"}
    if steps:
        reply["steps"] = list(steps)
    return _reply(reply)


def _budget(**over):
    base = dict(max_steps=10, max_tool_calls=10, max_wall_seconds=100,
                max_llm_tokens=100000, tool_timeout_seconds=5.0)
    base.update(over)
    return Budget(**base)


def _store(tmp_path, run_id=RUN):
    return EvidenceStore(run_id, output_dir=str(tmp_path))


def _admitted_finding(store, step=1):
    ref = store.record(step=step, method="GET", url=URL, response_status=200,
                       response_body=f"<html><pre>{TRACEBACK}</pre></html>")
    return {"title": "Verbose Error Message: Python traceback", "url": URL,
            "severity": "LOW", "cwe_id": "CWE-200", "evidence": TRACEBACK,
            "source": "agentic", "agentic_run_id": RUN, "agentic_step": step,
            "evidence_ref": ref}


def _orchestrator(tmp_path, client, tool, **kw):
    store = kw.pop("store", None)
    if store is None:
        store = _store(tmp_path)
    coverage = kw.pop("coverage", None)
    if coverage is None:
        coverage = CoverageLedger(RUN, output_dir=str(tmp_path))
    budget = kw.pop("budget", None) or _budget()
    profile = kw.pop("profile", None) or AgenticProfile(model="test-model")
    orch = Orchestrator(
        run_id=kw.pop("run_id", RUN), goal=kw.pop("goal", "check the target"),
        target=TARGET, scope=kw.pop("scope", [TARGET]),
        registry=FakeRegistry(tool), budget=budget, llm_client=client, profile=profile,
        evidence_store=store, coverage=coverage, output_dir=str(tmp_path), **kw)
    return orch, budget


# ── the full loop ────────────────────────────────────────────────────────────

def test_full_loop_plans_executes_evaluates_and_stops(tmp_path):
    store = _store(tmp_path)
    finding = _admitted_finding(store)
    tool = FakeTool(findings=[finding])
    client = ScriptedClient(planner=[_plan_reply(_step())],
                            evaluator=[_stop("goal_proven")])
    orch, budget = _orchestrator(tmp_path, client, tool, store=store)

    result = orch.run()

    assert result.stop_reason == "goal_proven"
    assert len(tool.calls) == 1
    assert [f["title"] for f in result.findings] == [finding["title"]]
    assert result.findings[0]["verification_status"] == "suspected"
    record = result.record
    assert record.run_id == RUN and record.target == TARGET and record.scope == [TARGET]
    # The Plan carries the orchestrator-owned run_id / goal / seed.
    assert record.plan["run_id"] == RUN and record.plan["goal"] == "check the target"
    assert record.plan["seed"] == 0 and len(record.plan["steps"]) == 1
    assert [c["status"] for c in record.tool_calls] == ["ok"]
    assert [d["action"] for d in record.decisions] == ["stop"]
    assert record.decisions[0]["stop_reason"] == "goal_proven"
    assert [e["kind"] for e in record.llm_exchanges] == ["planner", "evaluator"]
    assert record.evidence_refs, "evidence ids of the round are recorded"
    assert budget.steps == 1 and budget.tool_calls == 1


def test_the_run_record_has_every_field_replay_consumes(tmp_path):
    store = _store(tmp_path)
    tool = FakeTool(findings=[_admitted_finding(store)])
    client = ScriptedClient(planner=[_plan_reply(_step())], evaluator=[_stop("plan_complete")])
    orch, _ = _orchestrator(tmp_path, client, tool, store=store)

    result = orch.run()

    assert result.record_path == RunStore(str(tmp_path)).path(RUN)
    with open(result.record_path, encoding="utf-8") as fh:
        doc = json.load(fh)
    assert set(doc) == {"version", "run_id", "target", "scope", "created_at", "plan",
                        "tool_calls", "llm_exchanges", "approvals", "decisions",
                        "stop_reason", "findings_summary", "evidence_refs",
                        "agentic_usage"}
    assert doc["version"] == 1 and doc["stop_reason"] == "plan_complete"
    for exchange in doc["llm_exchanges"]:
        assert set(exchange) == {"kind", "request", "response"}
        assert set(exchange["response"]) == {"content", "usage"}
        assert set(exchange["response"]["usage"]) == {"prompt_tokens", "completion_tokens",
                                                     "total_tokens"}
        assert exchange["kind"] in ("planner", "evaluator")
    assert set(doc["agentic_usage"]) == {"llm_calls", "prompt_tokens", "completion_tokens",
                                         "total_tokens", "estimated_cost", "provider",
                                         "model"}
    summary = doc["findings_summary"]
    assert summary["admitted"] == 1 and summary["dropped"] == 0
    assert summary["verification"] == {"confirmed": 0, "suspected": 1, "unverified": 0}
    assert summary["modules"]["headers"]["admitted"] == 1


def test_approvals_are_small_references_not_queue_copies(tmp_path):
    store = _store(tmp_path)
    tool = FakeTool(name="sqli", side_effect="state_changing")
    gate = ApprovalController(RUN, interactive=True, output_dir=str(tmp_path),
                              input_fn=lambda: "y", output=io.StringIO())
    client = ScriptedClient(planner=[_plan_reply(_step(tool="sqli", action_kind="post_form",
                                                       side_effect="state_changing"))],
                            evaluator=[_stop("plan_complete")])
    orch, _ = _orchestrator(tmp_path, client, tool, store=store, approval_gate=gate)

    result = orch.run()

    assert result.stop_reason == "plan_complete"
    approvals = result.record.approvals
    assert len(approvals) == 1
    assert set(approvals[0]) == {"step", "action_id", "decision", "source"}
    assert approvals[0]["decision"] == "approved" and approvals[0]["source"] == "interactive"
    assert approvals[0]["action_id"].startswith("ap-")
    assert "payload" not in approvals[0] and "redacted_payload" not in approvals[0]
    assert result.tool_calls[0].status == "ok"


def test_state_ledger_gets_one_summary_line_per_run(tmp_path):
    store = _store(tmp_path)
    tool = FakeTool(findings=[_admitted_finding(store)])
    client = ScriptedClient(planner=[_plan_reply(_step())], evaluator=[_stop("goal_proven")])
    orch, _ = _orchestrator(tmp_path, client, tool, store=store)

    result = orch.run()

    state = load_state(str(tmp_path))
    assert len(state["runs"]) == 1
    line = state["runs"][0]
    assert line["run_id"] == RUN and line["target"] == TARGET
    assert line["stop_reason"] == "goal_proven"
    assert line["findings_count"] == 1
    assert line["verification_summary"] == {"confirmed": 0, "suspected": 1, "unverified": 0}
    assert line["agentic_usage"]["llm_calls"] == 2
    assert result.state_path == os.path.join(str(tmp_path), ".agentic", "state.json")
    # §D: a later run's state line gives the delta its data.
    second = ScriptedClient(planner=[_plan_reply(_step())], evaluator=[_stop("goal_exhausted")])
    store2 = _store(tmp_path, "run-orch-2")
    orch2, _ = _orchestrator(tmp_path, second, FakeTool(findings=[_admitted_finding(store2)]),
                             store=store2, run_id="run-orch-2",
                             coverage=CoverageLedger("run-orch-2", output_dir=str(tmp_path)))
    orch2.run()
    state = load_state(str(tmp_path))
    assert [r["run_id"] for r in state["runs"]] == [RUN, "run-orch-2"]
    assert previous_run(state, TARGET)["run_id"] == "run-orch-2"   # the most recent one
    delta = agentic_delta(state["runs"][0], state["runs"][-1])
    assert delta["available"] is True and delta["absent"] == "not observed"
    assert delta["previous_run_id"] == RUN and delta["findings_delta"] == 0


# ── rounds: the evaluator's next plan, re-planning, stop reasons ─────────────

def test_the_evaluators_next_plan_runs_as_the_next_round(tmp_path):
    store = _store(tmp_path)
    tool = FakeTool(findings=[_admitted_finding(store)])
    client = ScriptedClient(planner=[_plan_reply(_step(1))],
                            evaluator=[_continue(_step(1)), _stop("plan_complete")])
    orch, budget = _orchestrator(tmp_path, client, tool, store=store)

    result = orch.run()

    assert result.stop_reason == "plan_complete"
    assert len(tool.calls) == 2                      # round 1 (planner) + round 2 (evaluator)
    assert [c["status"] for c in result.record.tool_calls] == ["ok", "ok"]
    assert [d["action"] for d in result.record.decisions] == ["continue", "stop"]
    assert result.decisions[0]["has_next_plan"] is True
    assert budget.steps == 2
    assert [r["kind"] for r in client.requests if r["kind"] == "planner"] == ["planner"]


def test_continue_without_steps_replans(tmp_path):
    tool = FakeTool()
    client = ScriptedClient(planner=[_plan_reply(_step(1)), _plan_reply(_step(1))],
                            evaluator=[_continue(), _stop("goal_exhausted")])
    orch, _ = _orchestrator(tmp_path, client, tool)

    result = orch.run()

    assert result.stop_reason == "goal_exhausted"
    assert len(tool.calls) == 2
    assert sum(1 for r in client.requests if r["kind"] == "planner") == 2
    assert [d["action"] for d in result.record.decisions] == ["continue", "stop"]


@pytest.mark.parametrize("stop_reason", ["goal_proven", "goal_exhausted", "plan_complete"])
def test_evaluator_stop_reasons_are_recorded(tmp_path, stop_reason):
    tool = FakeTool()
    client = ScriptedClient(planner=[_plan_reply(_step())], evaluator=[_stop(stop_reason)])
    orch, _ = _orchestrator(tmp_path, client, tool)

    result = orch.run()

    assert result.stop_reason == stop_reason
    assert result.record.stop_reason == stop_reason
    assert load_state(str(tmp_path))["runs"][0]["stop_reason"] == stop_reason


def test_the_iteration_cap_stops_the_run_and_is_recorded(tmp_path):
    tool = FakeTool()
    client = ScriptedClient(planner=[_plan_reply() for _ in range(5)],
                            evaluator=[_continue() for _ in range(5)])
    orch, _ = _orchestrator(tmp_path, client, tool, max_iterations=2)

    result = orch.run()

    assert result.stop_reason == STOP_GOAL_EXHAUSTED
    assert any("iteration cap" in e for e in result.errors)
    assert len(result.record.decisions) == 2


def test_a_rejected_plan_stops_with_plan_invalid(tmp_path):
    bad = _plan_reply(_step(tool="nope"))
    tool = FakeTool()
    client = ScriptedClient(planner=[bad, bad], evaluator=[_stop("goal_proven")])
    orch, _ = _orchestrator(tmp_path, client, tool)

    result = orch.run()

    assert result.stop_reason == STOP_PLAN_INVALID
    assert tool.calls == []
    assert result.record.plan == {}
    assert [e["kind"] for e in result.record.llm_exchanges] == ["planner", "planner"]
    assert any("plan rejected after one retry" in e for e in result.errors)
    assert os.path.isfile(result.record_path)
    assert not any(r["kind"] == "evaluator" for r in client.requests)


def test_a_rejected_evaluator_reply_stops_with_plan_invalid(tmp_path):
    tool = FakeTool()
    bad = _reply({"decision": "stop", "stop_reason": "made_up"})
    client = ScriptedClient(planner=[_plan_reply(_step())], evaluator=[bad, bad])
    orch, _ = _orchestrator(tmp_path, client, tool)

    result = orch.run()

    assert result.stop_reason == STOP_PLAN_INVALID
    assert len(tool.calls) == 1
    assert any("evaluator reply rejected" in e for e in result.errors)


# ── budget stop reasons ──────────────────────────────────────────────────────

def test_tool_call_budget_exhaustion_stops_with_budget_tool_calls(tmp_path):
    tool = FakeTool()
    client = ScriptedClient(planner=[_plan_reply(_step(1))],
                            evaluator=[_continue(_step(1)), _stop("goal_proven")])
    orch, budget = _orchestrator(tmp_path, client, tool, budget=_budget(max_tool_calls=1))

    result = orch.run()

    assert result.stop_reason == "budget_tool_calls"
    assert budget.stop_reason == "budget_tool_calls"
    assert len(tool.calls) == 1
    assert [d["action"] for d in result.record.decisions] == ["continue"]


def test_wall_clock_budget_exhaustion_stops_with_budget_wall_seconds(tmp_path):
    now = {"t": 0.0}
    budget = Budget(max_steps=10, max_tool_calls=10, max_wall_seconds=10.0,
                    max_llm_tokens=100000, clock=lambda: now["t"])
    tool = FakeTool(on_run=lambda _tool, _ctx: now.__setitem__("t", 100.0))
    client = ScriptedClient(planner=[_plan_reply(_step(1))], evaluator=[_stop("goal_proven")])
    orch, _ = _orchestrator(tmp_path, client, tool, budget=budget)

    result = orch.run()

    assert result.stop_reason == "budget_wall_seconds"
    assert len(tool.calls) == 1


def test_llm_token_budget_exhaustion_stops_with_budget_llm_tokens(tmp_path):
    tool = FakeTool()
    client = ScriptedClient(planner=[_reply({"steps": [_step()]}, total=30)],
                            evaluator=[_stop("goal_proven")])
    orch, budget = _orchestrator(tmp_path, client, tool, budget=_budget(max_llm_tokens=30))

    result = orch.run()

    assert result.stop_reason == "budget_llm_tokens"
    assert budget.stop_reason == "budget_llm_tokens"
    assert [e["kind"] for e in result.record.llm_exchanges] == ["planner"]
    assert not any(r["kind"] == "evaluator" for r in client.requests)


def test_the_step_budget_caps_the_evaluators_next_plan(tmp_path):
    """A plan can never ask for more steps than remain (validate_plan, §0.5)."""
    tool = FakeTool()
    client = ScriptedClient(planner=[_plan_reply(_step(1))],
                            evaluator=[_continue(_step(1)), _stop("goal_proven")])
    orch, budget = _orchestrator(tmp_path, client, tool, budget=_budget(max_steps=1))

    result = orch.run()

    assert budget.steps == 1 and len(tool.calls) == 1
    assert result.stop_reason == "goal_proven"       # the retry after the rejection
    evaluator_requests = [r for r in client.requests if r["kind"] == "evaluator"]
    assert len(evaluator_requests) == 2
    assert "budget remain" in evaluator_requests[1]["messages"][1]["content"]


# ── provider errors never fail the scan ──────────────────────────────────────

def test_a_planner_provider_error_stops_with_error_and_never_raises(tmp_path):
    tool = FakeTool()
    failure = LLMResult(ok=False, error="provider returned HTTP 503", error_kind="http_5xx")
    client = ScriptedClient(planner=[failure], evaluator=[_stop("goal_proven")])
    orch, _ = _orchestrator(tmp_path, client, tool)

    result = orch.run()

    assert result.stop_reason == STOP_ERROR
    assert tool.calls == []
    assert any("planner provider error" in e and "503" in e for e in result.errors)
    assert result.record.llm_exchanges[0]["kind"] == "planner"
    assert result.record.llm_exchanges[0]["error"] == {
        "message": "provider returned HTTP 503"}
    assert os.path.isfile(result.record_path), "the record is still written"


def test_an_evaluator_provider_error_stops_with_error_and_never_raises(tmp_path):
    store = _store(tmp_path)
    tool = FakeTool(findings=[_admitted_finding(store)])
    failure = LLMResult(ok=False, error="provider timeout", error_kind="timeout")
    client = ScriptedClient(planner=[_plan_reply(_step())], evaluator=[failure])
    orch, _ = _orchestrator(tmp_path, client, tool, store=store)

    result = orch.run()

    assert result.stop_reason == STOP_ERROR
    assert len(result.findings) == 1, "the admitted findings of the round are kept"
    assert any("evaluator provider error" in e for e in result.errors)
    assert result.record.agentic_usage["llm_calls"] == 2
    assert os.path.isfile(result.record_path)


def test_an_unexpected_failure_stops_with_error_and_never_raises(tmp_path):
    class BrokenPlanner:
        def plan(self, *_args, **_kwargs):
            raise ValueError("boom")

    tool = FakeTool()
    orch, _ = _orchestrator(tmp_path, None, tool, planner=BrokenPlanner(),
                            evaluator=object())

    result = orch.run()

    assert result.stop_reason == STOP_ERROR
    assert any("ValueError: boom" in e for e in result.errors)
    assert os.path.isfile(result.record_path)


def test_the_orchestrator_needs_an_llm_client_or_both_halves_injected():
    with pytest.raises(ValueError):
        Orchestrator(run_id=RUN, registry=FakeRegistry(FakeTool()), budget=_budget())


# ── agentic_usage ────────────────────────────────────────────────────────────

def test_agentic_usage_aggregates_tokens_and_the_price_table(tmp_path):
    tool = FakeTool()
    pricing = {"input_per_1m": 2.0, "output_per_1m": 4.0}
    client = ScriptedClient(planner=[_reply({"steps": [_step()]}, prompt=20, completion=10,
                                            total=30)],
                            evaluator=[_reply({"decision": "stop", "stop_reason": "goal_proven"},
                                              prompt=100, completion=50, total=150)])
    orch, _ = _orchestrator(tmp_path, client, tool,
                            profile=AgenticProfile(model="test-model", pricing=pricing))

    usage = orch.run().agentic_usage

    assert usage == {
        "llm_calls": 2,
        "prompt_tokens": 120,
        "completion_tokens": 60,
        "total_tokens": 180,
        "estimated_cost": 0.00048,          # 120/1e6*2 + 60/1e6*4
        "provider": "openai_compatible",
        "model": "test-model",
    }


def test_estimated_cost_is_null_without_a_price_table(tmp_path):
    tool = FakeTool()
    client = ScriptedClient(planner=[_plan_reply(_step())], evaluator=[_stop("goal_proven")])
    orch, _ = _orchestrator(tmp_path, client, tool,
                            profile=AgenticProfile(model="test-model"))

    usage = orch.run().agentic_usage

    assert usage["estimated_cost"] is None, "never fabricated (§E)"
    assert usage["total_tokens"] == 60 and usage["llm_calls"] == 2
    assert usage["model"] == "test-model"


# ── host_paused: stop agentic actions on the host, never resume it ───────────

def test_a_paused_host_stops_with_host_paused_and_no_tool_call(tmp_path):
    limiter = FakeRateLimiter(paused={"x.test"})
    tool = FakeTool()
    client = ScriptedClient(planner=[_plan_reply(_step())], evaluator=[_stop("goal_proven")])
    orch, _ = _orchestrator(tmp_path, client, tool, rate_limiter=limiter)

    result = orch.run()

    assert result.stop_reason == STOP_HOST_PAUSED
    assert tool.calls == [], "no action is attempted on a paused host"
    assert result.record.tool_calls[0]["status"] == "skipped"
    assert result.record.tool_calls[0]["error"] == "host paused: x.test"
    assert result.record.tool_calls[0]["result"]["meta"]["reason"] == "host_paused"
    assert not any(r["kind"] == "evaluator" for r in client.requests)
    assert limiter.resume_calls == [], "authorize_resume is never called automatically"
    assert os.path.isfile(result.record_path)


def test_a_pause_detected_after_a_tool_call_stops_the_run(tmp_path):
    limiter = FakeRateLimiter()
    tool = FakeTool(on_run=lambda _tool, _ctx: limiter.paused.add("x.test"))
    client = ScriptedClient(planner=[_plan_reply(_step())], evaluator=[_stop("goal_proven")])
    orch, budget = _orchestrator(tmp_path, client, tool, rate_limiter=limiter)

    result = orch.run()

    assert result.stop_reason == STOP_HOST_PAUSED
    assert len(tool.calls) == 1
    assert budget.paused_requests == 1, "the refused request is counted, §G.2"
    assert limiter.resume_calls == []


def test_a_paused_host_is_skipped_while_other_hosts_continue(tmp_path):
    limiter = FakeRateLimiter(paused={"a.test"})
    tool = FakeTool()
    client = ScriptedClient(
        planner=[_plan_reply(_step(1, url="https://a.test/x"), _step(2, url=URL))],
        evaluator=[_stop("goal_proven")])
    orch, _ = _orchestrator(tmp_path, client, tool, scope=[TARGET, "https://a.test"],
                            rate_limiter=limiter)

    result = orch.run()

    assert result.stop_reason == STOP_HOST_PAUSED
    assert len(tool.calls) == 1, "the other host still ran"
    assert [c["status"] for c in result.record.tool_calls] == ["skipped", "ok"]
    assert limiter.resume_calls == []


def test_the_orchestrator_never_calls_authorize_resume():
    """Structural proof: no ``authorize_resume`` call exists in the module."""
    tree = ast.parse(inspect.getsource(orchestrator_module))
    called = [node.func.attr for node in ast.walk(tree)
              if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)]
    assert "authorize_resume" not in called
    assert "is_paused" in called


# ── Ctrl-C / SIGTERM: cooperative stop (§E) ──────────────────────────────────

def test_the_signal_guard_sets_a_flag_and_restores_the_handlers():
    seen = []
    before_int = signal.getsignal(signal.SIGINT)
    before_term = signal.getsignal(signal.SIGTERM)

    with _interrupt_guard(seen.append):
        handler = signal.getsignal(signal.SIGINT)
        assert handler is not before_int and handler is not before_term
        handler(signal.SIGINT, None)
        signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)

    assert seen == [signal.SIGINT, signal.SIGTERM]
    assert signal.getsignal(signal.SIGINT) is before_int
    assert signal.getsignal(signal.SIGTERM) is before_term


def test_a_stop_request_finishes_the_current_tool_call_then_stops(tmp_path):
    holder = {}

    def trigger(_tool, _ctx):
        holder["orch"].request_stop(signal.SIGINT)

    tool = FakeTool(on_run=trigger)
    client = ScriptedClient(planner=[_plan_reply(_step(1), _step(2))],
                            evaluator=[_stop("goal_proven")])
    orch, _ = _orchestrator(tmp_path, client, tool)
    holder["orch"] = orch

    result = orch.run()

    assert result.stop_reason == STOP_INTERRUPTED
    assert len(tool.calls) == 1, "the running call finished; step 2 never started"
    assert result.record.tool_calls[0]["status"] == "ok"
    assert not any(r["kind"] == "evaluator" for r in client.requests)
    assert os.path.isfile(result.record_path)
    assert load_state(str(tmp_path))["runs"][0]["stop_reason"] == STOP_INTERRUPTED


def test_a_keyboard_interrupt_stops_cooperatively_and_writes_the_record(tmp_path):
    class InterruptingEvaluator:
        def evaluate(self, **_kwargs):
            raise KeyboardInterrupt

    tool = FakeTool()
    client = ScriptedClient(planner=[_plan_reply(_step())])
    orch, _ = _orchestrator(tmp_path, client, tool, evaluator=InterruptingEvaluator())

    result = orch.run()

    assert result.stop_reason == STOP_INTERRUPTED
    assert result.record.tool_calls[0]["status"] == "ok"
    assert os.path.isfile(result.record_path)
    assert result.errors == []


# ── coverage, dropped findings, persist=False ────────────────────────────────

def test_coverage_ledger_records_every_tool_call(tmp_path):
    store = _store(tmp_path)
    tool = FakeTool(findings=[_admitted_finding(store)])
    coverage = CoverageLedger(RUN, output_dir=str(tmp_path))
    client = ScriptedClient(planner=[_plan_reply(_step(parameter="id"))],
                            evaluator=[_stop("goal_proven")])
    orch, _ = _orchestrator(tmp_path, client, tool, store=store, coverage=coverage)

    result = orch.run()

    runs = [run for asset in coverage.snapshot()["assets"] for run in asset["modules_run"]]
    assert len(runs) == 1
    assert runs[0]["module"] == "headers" and runs[0]["status"] == "ok"
    assert runs[0]["action_kind"] == "get" and runs[0]["finding_count"] == 1
    assert runs[0]["evidence_refs"] and result.record.evidence_refs


def test_dropped_findings_are_counted_per_module_with_reasons(tmp_path):
    store = _store(tmp_path)
    admitted = _admitted_finding(store)
    dropped = {"title": "Missing Security Header: X-Frame-Options", "url": URL,
               "severity": "MEDIUM", "cwe_id": "CWE-693", "evidence": "missing header"}
    tool = FakeTool(findings=[admitted, dropped])
    client = ScriptedClient(planner=[_plan_reply(_step())], evaluator=[_stop("goal_proven")])
    orch, _ = _orchestrator(tmp_path, client, tool, store=store)

    result = orch.run()

    summary = result.findings_summary
    assert summary["admitted"] == 1 and summary["dropped"] == 1
    assert summary["modules"] == {"headers": {"admitted": 1, "dropped": 1}}
    reason_row = summary["dropped_reasons"][0]
    assert reason_row["module"] == "headers"
    assert reason_row["title"] == "Missing Security Header: X-Frame-Options"
    assert "references no evidence entry" in reason_row["reason"]
    assert [f["title"] for f in result.findings] == [admitted["title"]]


def test_the_planner_prompt_carries_the_per_module_drop_counts(tmp_path):
    """§I.3: dropped counts + bounded reasons reach the planner untrusted block."""
    store = _store(tmp_path)
    admitted = _admitted_finding(store)
    dropped = [
        {"title": "Missing Security Header: X-Frame-Options", "url": URL,
         "severity": "MEDIUM", "cwe_id": "CWE-693", "evidence": "missing header"},
        {"title": "Missing Security Header: X-Content-Type-Options", "url": URL,
         "severity": "MEDIUM", "cwe_id": "CWE-693", "evidence": "missing header"},
    ]
    tool = FakeTool(findings=[admitted] + dropped)
    client = ScriptedClient(
        planner=[_plan_reply(_step()), _plan_reply(_step())],
        evaluator=[_continue(), _stop("goal_proven")])
    orch, _ = _orchestrator(tmp_path, client, tool, store=store)

    result = orch.run()

    planner_requests = [r for r in client.requests if r.get("kind") == "planner"]
    assert len(planner_requests) == 2, "the second planning turn sees the first round"

    def _payload(request):
        user = request["messages"][1]["content"]
        return user, json.loads(
            user.split("<<<TARGET DATA\n", 1)[1].split("\nDATA>>>", 1)[0])

    first_user, first = _payload(planner_requests[0])
    assert first["findings_by_module"] == {}, "no findings yet on the first turn"

    second_user, second = _payload(planner_requests[1])
    row = second["findings_by_module"]["headers"]
    assert row["admitted"] == 1 and row["dropped"] == 2
    assert len(row["dropped_reasons"]) == 1, "identical reasons are deduplicated"
    assert "references no evidence entry" in row["dropped_reasons"][0]
    # target-derived text stays inside the untrusted-data block
    assert second_user.index("<<<TARGET DATA") < second_user.index("findings_by_module") \
        < second_user.index("DATA>>>")
    # the bounded view is hoisted — the nested copy is not repeated
    assert "findings_by_module" not in second["evidence_summary"]["agentic_run"]
    assert second["evidence_summary"]["agentic_run"]["dropped"] == 2
    # the prompt and the run record are built from the same accumulator
    summary = result.findings_summary
    assert summary["modules"]["headers"]["dropped"] == len(dropped) * 2
    assert summary["dropped_reasons"][0]["module"] == "headers"
    assert summary["admitted"] == len(result.findings)


def test_persist_false_writes_no_record_and_no_state_line(tmp_path):
    tool = FakeTool()
    client = ScriptedClient(planner=[_plan_reply(_step())], evaluator=[_stop("goal_proven")])
    orch, _ = _orchestrator(tmp_path, client, tool, persist=False)

    result = orch.run()

    assert result.stop_reason == "goal_proven"
    assert result.record_path is None and result.state_path is None
    assert not os.path.exists(os.path.join(str(tmp_path), ".agentic", "runs"))
    assert load_state(str(tmp_path))["runs"] == []


def test_result_summary_is_json_serialisable(tmp_path):
    store = _store(tmp_path)
    client = ScriptedClient(planner=[_plan_reply(_step())], evaluator=[_stop("goal_proven")])
    orch, _ = _orchestrator(tmp_path, client,
                            FakeTool(findings=[_admitted_finding(store)]), store=store)

    summary = orch.run().summary()

    assert summary["run_id"] == RUN and summary["stop_reason"] == "goal_proven"
    assert summary["tool_calls"] == 1 and summary["llm_exchanges"] == 2
    assert summary["findings_summary"]["admitted"] == 1
    assert summary["agentic_usage"]["llm_calls"] == 2
    assert json.loads(json.dumps(summary, default=str))["stop_reason"] == "goal_proven"


# ── defensive paths: the loop never crashes the scan ─────────────────────────

def test_a_budget_blown_inside_the_planner_stops_with_its_reason(tmp_path):
    tool = FakeTool()
    client = ScriptedClient(planner=[_reply({"steps": [_step()]}, total=30)],
                            evaluator=[_stop("goal_proven")])
    orch, budget = _orchestrator(tmp_path, client, tool, budget=_budget(max_llm_tokens=1))

    result = orch.run()

    assert result.stop_reason == "budget_llm_tokens"
    assert budget.stop_reason == "budget_llm_tokens"
    assert tool.calls == []


def test_an_evidence_cap_stops_the_run_with_evidence_cap(tmp_path):
    store = _store(tmp_path)

    def hit_cap(_tool, _ctx):
        store.stop_reason = "evidence_cap"

    tool = FakeTool(on_run=hit_cap)
    client = ScriptedClient(planner=[_plan_reply(_step(1), _step(2))],
                            evaluator=[_stop("goal_proven")])
    orch, _ = _orchestrator(tmp_path, client, tool, store=store)

    result = orch.run()

    assert result.stop_reason == "evidence_cap"
    assert len(tool.calls) == 1, "the run stops after the step that hit the cap"
    assert os.path.isfile(result.record_path)


def test_a_broken_rate_limiter_does_not_crash_the_loop(tmp_path):
    class BrokenLimiter:
        def is_paused(self, host):
            raise RuntimeError("limiter unavailable")

    tool = FakeTool()
    client = ScriptedClient(planner=[_plan_reply(_step())], evaluator=[_stop("goal_proven")])
    orch, _ = _orchestrator(tmp_path, client, tool, rate_limiter=BrokenLimiter())

    result = orch.run()

    assert result.stop_reason == "goal_proven"
    assert len(tool.calls) == 1


def test_a_persist_failure_is_recorded_and_never_raises(tmp_path, monkeypatch):
    from agentic.replay import ReplayError

    class BrokenStore:
        def __init__(self, *_args, **_kwargs):
            pass

        def save(self, _record):
            raise ReplayError("disk full")

    monkeypatch.setattr(orchestrator_module, "RunStore", BrokenStore)
    tool = FakeTool()
    client = ScriptedClient(planner=[_plan_reply(_step())], evaluator=[_stop("goal_proven")])
    orch, _ = _orchestrator(tmp_path, client, tool)

    result = orch.run()

    assert result.stop_reason == "goal_proven"
    assert result.record_path is None
    assert any("cannot persist the agentic run record" in e for e in result.errors)


def test_the_signal_guard_is_a_noop_outside_the_main_thread():
    import threading

    seen, errors = [], []

    def worker():
        try:
            with _interrupt_guard(seen.append):
                pass
        except Exception as exc:            # pragma: no cover - would fail the test
            errors.append(exc)

    thread = threading.Thread(target=worker)
    thread.start()
    thread.join()
    assert errors == [] and seen == []
