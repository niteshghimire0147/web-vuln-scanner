"""Tests for the orchestrator in replay mode (docs/AGENTIC_DESIGN.md §E).

A recorded run is replayed with ``agentic.replay`` (``ReplayLLMClient`` /
``ReplayApprovalGate`` / ``revalidate_scope``), the LLM client adapter and the
non-executing registry: no provider call, no target HTTP request, recorded
approvals reused (no prompt, no queue write), scope revalidated against the
current target (a mismatch refuses the replay), and nothing written over the
recorded run.
"""
import io
import json
import os
import sys

import pytest
import responses as resp_mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from agentic.approval import ApprovalController, ApprovalQueue
from agentic.budget import Budget
from agentic.coverage import CoverageLedger
from agentic.evidence_store import EvidenceStore
from agentic.llm_client import LLMResult
from agentic.orchestrator import (STOP_ERROR, ReplayClientAdapter, Orchestrator,
                                  replay_registry)
from agentic.profile import AgenticProfile
from agentic.replay import ReplayError, RunStore, replay
from agentic.tool_registry import ToolRegistry
from agentic.tools.base_tool import make_result

RUN = "run-replay"
TARGET = "https://x.test"
URL = "https://x.test/item"
GOAL = "check the target"


class FakeTool:
    """A tool double that records calls (never used by a replay registry)."""

    def __init__(self, name="headers", side_effect="read_only", findings=None):
        self.name = name
        self.side_effect = side_effect
        self.estimated_cost = {"requests": 1, "tokens": 0}
        self.findings = list(findings or [])
        self.calls = []

    def validate_inputs(self, inputs):
        if not inputs.get("url"):
            raise ValueError("inputs['url'] (str) is required")

    def run(self, inputs, ctx):
        self.calls.append({"inputs": dict(inputs), "ctx": ctx})
        return make_result(status="ok", meta={"count": len(self.findings)})


class FakeRegistry:
    """The registry surface the orchestrator uses (for the live recording run)."""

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
    """An LLM client scripted per request kind (the live recording run)."""

    def __init__(self, planner=(), evaluator=()):
        self.replies = {"planner": list(planner), "evaluator": list(evaluator)}
        self.requests = []

    def complete(self, request):
        kind = request.get("kind")
        self.requests.append(request)
        queue = self.replies.get(kind) or []
        if not queue:
            return LLMResult(ok=False, error=f"no {kind} reply scripted",
                             error_kind="protocol")
        return queue.pop(0)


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


def _stop(stop_reason="goal_proven"):
    return _reply({"decision": "stop", "stop_reason": stop_reason,
                   "rationale": "done"})


def _budget(**over):
    base = dict(max_steps=10, max_tool_calls=10, max_wall_seconds=100,
                max_llm_tokens=100000, tool_timeout_seconds=5.0)
    base.update(over)
    return Budget(**base)


def _live_run(tmp_path, *, steps=None, planner_replies=None, evaluator_reply=None,
              tool=None, gate=None, run_id=RUN, scope=None):
    """Record one run with a scripted LLM and a fake tool; returns its result."""
    tool = tool or FakeTool()
    client = ScriptedClient(planner=list(planner_replies or [_plan_reply(*(steps or [_step()]))]),
                            evaluator=[evaluator_reply or _stop()])
    orch = Orchestrator(
        run_id=run_id, goal=GOAL, target=TARGET, scope=scope or [TARGET],
        registry=FakeRegistry(tool), budget=_budget(), llm_client=client,
        profile=AgenticProfile(model="test-model"),
        evidence_store=EvidenceStore(run_id, output_dir=str(tmp_path)),
        coverage=CoverageLedger(run_id, output_dir=str(tmp_path)),
        approval_gate=gate, output_dir=str(tmp_path))
    return orch.run(), tool


def _replay_orchestrator(tmp_path, *, run_id=RUN, current_scope=None, modules=("headers", "sqli"),
                         **kw):
    """Build an orchestrator for replay mode exactly as the CLI does (§E)."""
    ready = replay(run_id, current_scope or [TARGET], output_dir=str(tmp_path))
    registry = replay_registry(ToolRegistry(list(modules)), ready.record)
    orch = Orchestrator(
        run_id=ready.run_id, goal=GOAL, target=ready.record.target,
        scope=list(ready.record.scope), registry=registry, budget=_budget(),
        llm_client=ReplayClientAdapter(ready.llm_client), approval_gate=ready.gate,
        profile=AgenticProfile(model="test-model"), evidence_store=None, coverage=None,
        output_dir=str(tmp_path), persist=False, **kw)
    return orch, ready


# ── the replay reproduces the run without a provider or a target call ────────

@resp_mock.activate
def test_replay_reproduces_the_run_with_no_provider_call_and_no_target_request(
        tmp_path, monkeypatch):
    live, tool = _live_run(tmp_path)
    assert live.stop_reason == "goal_proven" and len(tool.calls) == 1

    class NoProvider:
        def __init__(self, *args, **kwargs):
            raise AssertionError("a replay must not construct the provider client")

    monkeypatch.setattr("agentic.llm_client.OpenAICompatibleClient", NoProvider)
    orch, ready = _replay_orchestrator(tmp_path)

    result = orch.run()

    assert result.stop_reason == "goal_proven"
    assert result.record.stop_reason == "goal_proven"
    assert [e["kind"] for e in result.record.llm_exchanges] == ["planner", "evaluator"]
    assert [e["response"]["content"] for e in result.record.llm_exchanges] == \
        [e["response"]["content"] for e in ready.record.llm_exchanges]
    assert ready.llm_client.calls == 2
    assert len(resp_mock.calls) == 0, "no request to the target"
    # The tool call was replayed from the record, not executed.
    step = result.tool_calls[0]
    assert step.status == "ok" and step.admitted_findings == [] and step.evidence_refs == []
    assert orch.registry.get("headers").calls == 1


def test_replay_writes_nothing_over_the_recorded_run(tmp_path):
    live, _ = _live_run(tmp_path)
    record_path = live.record_path
    state_path = live.state_path
    with open(record_path, "rb") as fh:
        record_before = fh.read()
    with open(state_path, "rb") as fh:
        state_before = fh.read()

    orch, ready = _replay_orchestrator(tmp_path)
    result = orch.run()

    assert result.record_path is None and result.state_path is None
    with open(record_path, "rb") as fh:
        assert fh.read() == record_before
    with open(state_path, "rb") as fh:
        assert fh.read() == state_before
    assert ready.record.stop_reason == "goal_proven"
    assert RunStore(str(tmp_path)).load(RUN).stop_reason == "goal_proven"


def test_replay_scope_is_revalidated_against_the_current_target(tmp_path):
    _live_run(tmp_path)

    with pytest.raises(ReplayError) as exc:
        replay(RUN, ["https://other.test"], output_dir=str(tmp_path))
    assert "outside the current scope" in str(exc.value)

    with pytest.raises(ReplayError) as exc:
        replay(RUN, [], output_dir=str(tmp_path))
    assert "no current scope" in str(exc.value)

    with pytest.raises(ReplayError) as exc:
        replay("run-does-not-exist", [TARGET], output_dir=str(tmp_path))
    assert "no recorded run" in str(exc.value)

    # Widening is not needed: the recorded scope itself is accepted.
    assert replay(RUN, [TARGET], output_dir=str(tmp_path)).run_id == RUN
    assert replay(RUN, [TARGET, "https://extra.test"], output_dir=str(tmp_path)).run_id == RUN


# ── recorded approvals are reused (no prompt, no queue write) ────────────────

def test_recorded_approvals_are_reused_with_no_prompt_and_no_queue_write(tmp_path):
    gate = ApprovalController(RUN, interactive=True, output_dir=str(tmp_path),
                              input_fn=lambda: "y", output=io.StringIO())
    live, _ = _live_run(tmp_path,
                        steps=[_step(tool="sqli", action_kind="post_form",
                                     side_effect="state_changing", payload="id=1'")],
                        tool=FakeTool(name="sqli", side_effect="state_changing"), gate=gate)
    assert live.stop_reason == "goal_proven"
    assert live.record.approvals[0]["decision"] == "approved"
    queue_path = ApprovalQueue(RUN, output_dir=str(tmp_path)).path
    with open(queue_path, encoding="utf-8") as fh:
        queue_before = fh.read()

    orch, ready = _replay_orchestrator(tmp_path, modules=("sqli",))

    result = orch.run()

    assert result.stop_reason == "goal_proven"
    # The gate replayed the recorded approval with the same action_id.
    assert ready.gate.decisions == [{
        "step": 1, "action_id": live.record.approvals[0]["action_id"],
        "decision": "approved", "source": "replay"}]
    assert result.record.approvals == [{
        "step": 1, "action_id": live.record.approvals[0]["action_id"],
        "decision": "approved", "source": "replay"}]
    assert result.record.tool_calls[0]["classification"] == "state_changing"
    assert result.record.tool_calls[0]["status"] == "ok"
    assert orch.registry.get("sqli").calls == 1
    # No prompt was shown and the approval queue was not written to.
    assert len(gate.decisions) == 1 and gate.decisions[0].source == "interactive"
    with open(queue_path, encoding="utf-8") as fh:
        assert fh.read() == queue_before


@resp_mock.activate
def test_a_replay_denied_state_changing_action_is_not_executed(tmp_path):
    gate = ApprovalController(RUN, interactive=False, output_dir=str(tmp_path))
    live, _ = _live_run(tmp_path,
                        steps=[_step(tool="sqli", action_kind="post_form",
                                     side_effect="state_changing")],
                        tool=FakeTool(name="sqli", side_effect="state_changing"), gate=gate)
    assert live.tool_calls[0].status == "needs_approval"

    orch, ready = _replay_orchestrator(tmp_path, modules=("sqli",))
    result = orch.run()

    assert result.stop_reason == "goal_proven"
    assert ready.gate.decisions[0]["decision"] == "needs_approval"
    assert result.record.tool_calls[0]["status"] == "needs_approval"
    assert orch.registry.get("sqli").calls == 0             # never invoked
    assert len(resp_mock.calls) == 0


# ── recorded provider failures and a divergent replay ────────────────────────

def test_a_recorded_provider_failure_is_reproduced_as_a_provider_error(tmp_path):
    failure = LLMResult(ok=False, error="provider returned HTTP 503", error_kind="http_5xx")
    live, _ = _live_run(tmp_path, planner_replies=[failure])
    assert live.stop_reason == STOP_ERROR
    assert live.record.llm_exchanges[0]["error"] == {
        "message": "provider returned HTTP 503"}

    orch, ready = _replay_orchestrator(tmp_path)
    result = orch.run()

    assert result.stop_reason == STOP_ERROR
    assert any("provider returned HTTP 503" in e for e in result.errors)
    assert ready.llm_client.calls == 1


def test_a_replay_that_runs_past_the_recorded_exchanges_stops_with_error(tmp_path):
    live, _ = _live_run(tmp_path)
    with open(live.record_path, encoding="utf-8") as fh:
        doc = json.load(fh)
    doc["llm_exchanges"] = doc["llm_exchanges"][:1]          # drop the evaluator exchange
    with open(live.record_path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh)

    orch, _ = _replay_orchestrator(tmp_path)
    result = orch.run()

    assert result.stop_reason == STOP_ERROR
    assert any("ran past the recorded LLM exchanges" in e for e in result.errors)


# ── the adapter and the replay registry ──────────────────────────────────────

def test_the_replay_adapter_converts_recorded_responses():
    from agentic.replay import ReplayLLMClient

    client = ReplayLLMClient([
        {"kind": "planner", "request": {}, "response": {
            "content": '{"steps": []}',
            "usage": {"prompt_tokens": 2, "completion_tokens": 3, "total_tokens": 5}}},
        {"kind": "planner", "request": {}, "error": {"message": "provider timeout"}},
        {"kind": "planner", "request": {}, "response": {"usage": {}}},
    ])
    adapter = ReplayClientAdapter(client)

    first = adapter.complete({"kind": "planner"})
    assert first.ok is True and first.content == '{"steps": []}'
    assert first.usage == {"prompt_tokens": 2, "completion_tokens": 3, "total_tokens": 5}
    second = adapter.complete({"kind": "planner"})
    assert second.ok is False and second.error == "provider timeout"
    assert second.error_kind == "replay"
    third = adapter.complete({"kind": "planner"})
    assert third.ok is False and third.error_kind == "malformed"
    assert adapter.calls == 3


def test_the_replay_registry_never_executes_a_tool(tmp_path):
    from agentic.tools.base_tool import ExecutionContext

    live, _ = _live_run(tmp_path)
    registry = replay_registry(ToolRegistry(["headers", "sqli"]), live.record)

    assert registry.names() == ["headers", "sqli"]
    assert "headers" in registry and len(registry) == 2
    with pytest.raises(KeyError):
        registry.get("api")
    tool = registry.get("headers")
    assert tool.side_effect == "read_only"
    assert registry.get("sqli").side_effect == "state_changing"
    with pytest.raises(ValueError):
        tool.validate_inputs({})                             # the real input contract
    assert tool.calls == 0

    result = tool.run({"url": URL}, ExecutionContext(run_id=RUN, session=None, step=1))
    assert result["meta"]["replay"] is True and result["meta"]["recorded"] is True
    assert result["status"] == "ok" and result["findings"] == []
    assert tool.calls == 1


def test_the_recorded_plan_carries_the_orchestrator_owned_fields(tmp_path):
    live, _ = _live_run(tmp_path)
    assert live.record.plan["run_id"] == RUN
    assert live.record.plan["goal"] == GOAL
    assert live.record.plan["seed"] == 0
    assert [s["tool"] for s in live.record.plan["steps"]] == ["headers"]
