"""Tests for agentic/executor.py — deterministic policy enforcement + dispatch.

Proves the properties docs/AGENTIC_DESIGN.md §0.2, §A, §B, §G.3, §0.6 require:

* the executor never calls an LLM (no LLM import; a spy client is never used);
* host policy is re-validated before every tool call (block -> allow -> scope);
* ``classify_action`` is authoritative over the plan's ``side_effect``: a step
  planned ``read_only`` for a state-changing action is routed through the
  approval gate, and an admin path is denied whatever the plan says;
* a denied state-changing action is ``needs_approval`` (no tool call), an
  approved one runs (interactive or the exact per-action queue approval);
* budget: steps and tool calls are reserved; ``BudgetExceeded`` stops the run;
* the per-tool-call timeout yields ``error``/``timeout`` and the run continues;
* every finding passes the anti-hallucination gate: admitted findings enter as
  ``suspected`` (never ``confirmed``), the rest are dropped with reasons.
"""
import ast
import inspect
import io
import json
import os
import sys
import time

import pytest
import requests
import responses as resp_mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from agentic import executor as executor_module
from agentic.approval import (ApprovalController, ApprovalQueue, approve_action,
                              NEEDS_APPROVAL)
from agentic.budget import STOP_STEPS, STOP_TOOL_CALLS, Budget, BudgetExceeded
from agentic.coverage import CoverageLedger
from agentic.evidence_store import EvidenceStore
from agentic.executor import Executor
from agentic.plan import Plan, PlanStep
from agentic.tool_registry import ToolRegistry
from agentic.tools.base_tool import make_result
from core.verification import apply_verification_defaults

RUN = "run-exec"
URL = "https://x.test/item"
SCOPE = ["https://x.test"]
TRACEBACK = "Traceback (most recent call last): ValueError: invalid literal"

_LLM_MODULES = {"agentic.llm_client", "agentic.planner", "agentic.evaluator",
                "agentic.orchestrator", "openai", "anthropic"}


class FakeTool:
    """A tool double: records every call and returns canned findings."""

    def __init__(self, name="headers", side_effect="read_only", findings=None,
                 status="ok", delay=0.0, raises=None, require=()):
        self.name = name
        self.side_effect = side_effect
        self.estimated_cost = {"requests": 1, "tokens": 0}
        self.findings = list(findings or [])
        self.status = status
        self.delay = delay
        self.raises = raises
        self.require = tuple(require)
        self.calls = []

    def validate_inputs(self, inputs):
        url = inputs.get("url")
        if not isinstance(url, str) or not url:
            raise ValueError("inputs['url'] (str) is required")
        for key in self.require:
            if not inputs.get(key):
                raise ValueError(f"inputs[{key!r}] is required")

    def run(self, inputs, ctx):
        self.calls.append({"inputs": dict(inputs), "ctx": ctx})
        if self.delay:
            time.sleep(self.delay)
        if self.raises is not None:
            raise self.raises
        if ctx.coverage is not None:
            # Mirrors AwptfScanTool: one ledger entry per tool call (§H.1).
            ctx.coverage.record(
                url=str(inputs.get("url") or ""),
                parameter=str(inputs.get("parameter") or ""),
                endpoint="/", module=self.name, action_kind=ctx.action_kind,
                status=self.status, finding_count=len(self.findings),
                evidence_refs=[f.get("evidence_ref") for f in self.findings
                               if isinstance(f, dict) and f.get("evidence_ref")])
        return make_result(
            findings=list(self.findings),
            requests=[f["evidence_ref"] for f in self.findings
                      if isinstance(f, dict) and f.get("evidence_ref")],
            status=self.status, error=None, meta={"count": len(self.findings)})


class FakeRegistry:
    """The ToolRegistry surface the executor uses."""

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


# ── helpers ──────────────────────────────────────────────────────────────────

def _budget(**over):
    base = dict(max_steps=10, max_tool_calls=10, max_wall_seconds=100,
                max_llm_tokens=100000, tool_timeout_seconds=5.0)
    base.update(over)
    return Budget(**base)


def _step(number=1, tool="headers", url=URL, action_kind="get",
          side_effect="read_only", **extra):
    inputs = {"url": url, "action_kind": action_kind}
    inputs.update(extra)
    return PlanStep(step=number, tool=tool, inputs=inputs, side_effect=side_effect,
                    rationale="because", depends_on=[])


def _plan(*steps):
    return Plan(run_id=RUN, goal="check the target", seed=0, steps=list(steps))


def _executor(tmp_path, *tools, budget=None, gate=None, store=None, coverage=None, **kw):
    return Executor(run_id=RUN, registry=FakeRegistry(*tools), budget=budget or _budget(),
                    scope=kw.pop("scope", SCOPE), evidence_store=store, approval_gate=gate,
                    coverage=coverage, **kw)


def _stored_finding(tmp_path, body=None, **over):
    """An evidence store with one captured response and a finding bound to it."""
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    ref = store.record(step=1, method="GET", url=URL, response_status=200,
                       response_body=body if body is not None
                       else f"<html><pre>{TRACEBACK}</pre></html>")
    finding = {"title": "Verbose Error Message: Python traceback", "url": URL,
               "severity": "LOW", "cwe_id": "CWE-200", "evidence": TRACEBACK,
               "source": "agentic", "agentic_run_id": RUN, "agentic_step": 1,
               "evidence_ref": ref}
    finding.update(over)
    return store, ref, finding


def _stored_sqli_finding(tmp_path):
    """A SQLi finding whose captured response does carry the DB error signature."""
    sql_error = ("You have an error in your SQL syntax; check the manual near "
                 "'x''' at line 1")
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    ref = store.record(step=1, method="POST", url=URL, response_status=200,
                       response_body=f"<html><pre>{sql_error}</pre></html>")
    finding = {"title": "SQL Injection (Error-Based) in Form", "url": URL,
               "severity": "CRITICAL", "cwe_id": "CWE-89", "evidence": "SQL error",
               "payload": "' OR 1=1--", "payload_sent": "' OR 1=1--",
               "source": "agentic", "evidence_ref": ref}
    return store, ref, finding


def _imported_modules(module):
    tree = ast.parse(inspect.getsource(module))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            names.add(base)
            names.update(f"{base}.{alias.name}" for alias in node.names)
    return names


# ── determinism: the executor never calls an LLM ─────────────────────────────

def test_the_executor_imports_no_llm_module():
    imported = _imported_modules(executor_module)
    assert imported, "expected the executor to import its policy modules"
    assert not (imported & _LLM_MODULES), f"executor imports: {imported & _LLM_MODULES}"


def test_a_spy_llm_client_is_never_called_during_execution(tmp_path, monkeypatch):
    calls = []

    class SpyClient:
        def __init__(self, *args, **kwargs):
            calls.append("init")

        def complete(self, request):
            calls.append("complete")
            raise AssertionError("the executor must never call an LLM")

    monkeypatch.setattr("agentic.llm_client.OpenAICompatibleClient", SpyClient)
    store, ref, finding = _stored_finding(tmp_path)
    tool = FakeTool(findings=[finding])
    ex = _executor(tmp_path, tool, store=store)

    record = ex.execute(_step())

    assert record.status == "ok"
    assert len(record.admitted_findings) == 1
    assert calls == []


# ── a read-only step runs, and the record carries everything ─────────────────

def test_read_only_step_runs_the_tool_and_records_the_step(tmp_path):
    store, ref, finding = _stored_finding(tmp_path)
    coverage = CoverageLedger(RUN, output_dir=str(tmp_path))
    tool = FakeTool(findings=[finding])
    budget = _budget()
    ex = _executor(tmp_path, tool, budget=budget, store=store, coverage=coverage)

    record = ex.execute(_step(parameter="id"))

    assert record.status == "ok" and record.error is None
    assert record.step == 1 and record.tool == "headers"
    assert record.action_kind == "get" and record.parameter == "id"
    assert record.classification == "read_only"
    assert record.plan_side_effect == "read_only"
    assert record.admitted_findings == [finding]
    assert record.dropped_findings == []
    assert ref in record.evidence_refs
    assert record.result["status"] == "ok"
    assert record.elapsed_seconds >= 0.0
    assert record.as_dict()["findings_admitted"][0]["verification_status"] == "suspected"
    assert json.loads(json.dumps(record.as_dict(), default=str))["step"] == 1
    # Budget: one step, one tool call.
    assert (budget.steps, budget.tool_calls) == (1, 1)
    # The tool received the run context the executor built.
    ctx = tool.calls[0]["ctx"]
    assert ctx.run_id == RUN and ctx.step == 1 and ctx.action_kind == "get"
    assert ctx.scope_list == SCOPE and ctx.evidence_store is store
    assert ctx.coverage is coverage


def test_out_of_scope_step_is_skipped_without_a_tool_call(tmp_path):
    tool = FakeTool()
    budget = _budget()
    ex = _executor(tmp_path, tool, budget=budget)

    record = ex.execute(_step(url="https://evil.test/x"))

    assert record.status == "skipped"
    assert record.error == "target out of scope: https://evil.test/x"
    assert record.result["meta"]["reason"] == "out_of_scope"
    assert tool.calls == []
    assert (budget.steps, budget.tool_calls) == (1, 0)      # step counts, tool call does not


def test_a_blocked_host_is_skipped_before_the_scope_check(tmp_path):
    tool = FakeTool()
    ex = _executor(tmp_path, tool, scope=["https://example.gov"])

    record = ex.execute(_step(url="https://example.gov/page"))

    assert record.status == "skipped"
    assert record.error == "host blocked"
    assert record.result["meta"]["reason"] == "host_blocked"
    assert tool.calls == []


def test_allow_hosts_restrict_the_scope_further(tmp_path):
    tool = FakeTool()
    ex = _executor(tmp_path, tool, allow_hosts=["api.x.test"])

    record = ex.execute(_step())

    assert record.status == "skipped"
    assert record.error.startswith("host not allowed:")
    assert record.result["meta"]["reason"] == "host_not_allowed"
    assert tool.calls == []


def test_scope_is_revalidated_before_every_tool_call(tmp_path):
    store, ref, finding = _stored_finding(tmp_path)
    tool = FakeTool(findings=[finding])
    ex = _executor(tmp_path, tool, store=store)

    first = ex.execute(_step(1))
    ex.scope = ["https://other.test"]                 # the run's scope changes mid-run
    second = ex.execute(_step(2))

    assert first.status == "ok"
    assert second.status == "skipped" and second.result["meta"]["reason"] == "out_of_scope"
    assert len(tool.calls) == 1


# ── classify_action is authoritative over the plan's side_effect ─────────────

def test_plan_read_only_cannot_downgrade_a_state_changing_action(tmp_path):
    """A plan that says read_only for ``sqli/post_form`` is routed through the gate."""
    tool = FakeTool(name="sqli", side_effect="state_changing")
    gate = ApprovalController(RUN, interactive=False, output_dir=str(tmp_path))
    budget = _budget()
    ex = _executor(tmp_path, tool, budget=budget, gate=gate)

    record = ex.execute(_step(tool="sqli", action_kind="post_form",
                              side_effect="read_only", payload="id=1'"))

    assert record.plan_side_effect == "read_only"          # what the plan claimed
    assert record.classification == "state_changing"       # what the executor enforced
    assert record.status == NEEDS_APPROVAL
    assert "requires approval" in record.error and "non_interactive_no_prompt" in record.error
    assert record.approval["approval_decision"] == "needs_approval"
    assert record.approval["source"] == "non_interactive"
    assert tool.calls == [], "the state-changing action must not run without approval"
    assert (budget.steps, budget.tool_calls) == (1, 0)
    queue = ApprovalQueue(RUN, output_dir=str(tmp_path)).read_entries()
    assert len(queue) == 1 and queue[0]["decision"] == "pending"
    assert queue[0]["tool"] == "sqli" and queue[0]["method"] == "POST"


def test_an_admin_path_is_denied_regardless_of_the_plan(tmp_path):
    tool = FakeTool(name="headers")
    gate = ApprovalController(RUN, interactive=False, output_dir=str(tmp_path))
    ex = _executor(tmp_path, tool, gate=gate)

    record = ex.execute(_step(url="https://x.test/admin/users"))

    assert record.classification == "deny"
    assert record.status == "skipped"
    assert record.error == "denied by policy: admin_path_denied"
    assert record.approval["approval_decision"] == "denied"
    assert record.approval["reason"] == "admin_path_denied"
    assert tool.calls == []
    assert ApprovalQueue(RUN, output_dir=str(tmp_path)).read_entries() == []


def test_an_unknown_action_pair_is_denied(tmp_path):
    tool = FakeTool(name="headers")
    ex = _executor(tmp_path, tool)

    record = ex.execute(_step(action_kind="post_form", side_effect="state_changing"))

    assert record.classification == "deny"
    assert record.status == "skipped"
    assert record.error == "denied by policy: denied_by_policy"
    assert record.approval is None                        # no gate configured
    assert tool.calls == []


def test_an_interactively_approved_action_runs(tmp_path):
    store, ref, finding = _stored_sqli_finding(tmp_path)
    tool = FakeTool(name="sqli", side_effect="state_changing", findings=[finding])
    gate = ApprovalController(RUN, interactive=True, output_dir=str(tmp_path),
                              input_fn=lambda: "y", output=io.StringIO())
    ex = _executor(tmp_path, tool, gate=gate, store=store)

    record = ex.execute(_step(tool="sqli", action_kind="post_form",
                              side_effect="state_changing", payload="id=1'"))

    assert record.status == "ok" and record.classification == "state_changing"
    assert record.approval["approval_decision"] == "approved"
    assert record.approval["source"] == "interactive"
    assert record.approval["reason"] == "interactive_operator_yes"
    assert len(tool.calls) == 1
    assert len(record.admitted_findings) == 1
    assert record.admitted_findings[0]["verification_status"] == "suspected"


def test_a_per_action_queue_approval_is_single_use(tmp_path):
    store, ref, finding = _stored_finding(tmp_path)
    tool = FakeTool(name="sqli", side_effect="state_changing", findings=[finding])
    gate = ApprovalController(RUN, interactive=False, output_dir=str(tmp_path))
    ex = _executor(tmp_path, tool, gate=gate, store=store)
    step = _step(tool="sqli", action_kind="post_form", side_effect="state_changing")

    first = ex.execute(step)
    assert first.status == NEEDS_APPROVAL and tool.calls == []
    queue = ApprovalQueue(RUN, output_dir=str(tmp_path))
    pending = [e for e in queue.read_entries() if e.get("decision") == "pending"]
    assert len(pending) == 1
    action_id = pending[0]["action_id"]

    approve_action(action_id, RUN, output_dir=str(tmp_path))
    second = ex.execute(step)

    assert second.status == "ok"
    assert second.approval["approval_decision"] == "approved"
    assert second.approval["source"] == "queue"
    assert second.approval["action_id"] == action_id
    assert len(tool.calls) == 1
    assert any(e.get("decision") == "consumed" for e in queue.read_entries())

    third = ex.execute(step)                              # the approval is spent
    assert third.status == NEEDS_APPROVAL
    assert tool.calls == [tool.calls[0]]
    pending_again = [e for e in queue.read_entries() if e.get("decision") == "pending"]
    assert len(pending_again) == 2 and pending_again[-1]["action_id"] != action_id


def test_no_approval_gate_denies_state_changing_actions(tmp_path):
    tool = FakeTool(name="sqli", side_effect="state_changing")
    ex = _executor(tmp_path, tool)                        # approval_gate is None

    record = ex.execute(_step(tool="sqli", action_kind="post_form",
                              side_effect="state_changing"))

    assert record.status == NEEDS_APPROVAL
    assert "requires approval (approval_denied)" in record.error
    assert record.approval is None
    assert tool.calls == []


# ── budget and the per-tool-call timeout ─────────────────────────────────────

def test_step_budget_exhaustion_stops_the_run(tmp_path):
    tool = FakeTool()
    budget = _budget(max_steps=1)
    ex = _executor(tmp_path, tool, budget=budget)

    ex.execute(_step(1))
    with pytest.raises(BudgetExceeded) as exc:
        ex.execute(_step(2))

    assert exc.value.stop_reason == STOP_STEPS
    assert budget.stop_reason == STOP_STEPS
    assert len(tool.calls) == 1


def test_tool_call_budget_exhaustion_stops_the_run(tmp_path):
    tool = FakeTool()
    budget = _budget(max_steps=5, max_tool_calls=1)
    ex = _executor(tmp_path, tool, budget=budget)

    ex.execute(_step(1))
    with pytest.raises(BudgetExceeded) as exc:
        ex.execute(_step(2))

    assert exc.value.stop_reason == STOP_TOOL_CALLS
    assert budget.stop_reason == STOP_TOOL_CALLS
    assert len(tool.calls) == 1


def test_a_per_call_timeout_is_an_error_result_and_the_run_continues(tmp_path):
    slow = FakeTool(name="headers", delay=0.5)
    ex = _executor(tmp_path, slow, tool_timeout=0.05)

    timed_out = ex.execute(_step(1))

    assert timed_out.status == "error" and timed_out.error == "timeout"
    assert timed_out.result["meta"]["timeout"] == 0.05
    assert timed_out.admitted_findings == [] and timed_out.dropped_findings == []

    ex.tool_timeout = 5.0
    fast = ex.execute(_step(2))
    assert fast.status == "ok"


def test_a_tool_exception_is_isolated_as_an_error_result(tmp_path):
    tool = FakeTool(raises=RuntimeError("module blew up"))
    ex = _executor(tmp_path, tool)

    record = ex.execute(_step())

    assert record.status == "error"
    assert "RuntimeError: module blew up" in record.error


# ── the anti-hallucination gate is applied to every finding ──────────────────

def test_every_finding_goes_through_the_gate_before_it_enters_the_finding_set(tmp_path):
    store, ref, admitted_finding = _stored_finding(tmp_path)
    hallucinated = {"title": "SQL Injection (Error-Based) in Form", "url": URL,
                    "severity": "CRITICAL", "cwe_id": "CWE-89", "module": "sqli",
                    "evidence": "SQL syntax error", "payload": "' OR 1=1--",
                    "evidence_ref": ref}                   # the body has no SQL error
    unbound = {"title": "Missing Security Header: X-Frame-Options", "url": URL,
               "severity": "MEDIUM", "cwe_id": "CWE-693", "evidence": "missing header"}
    tool = FakeTool(findings=[admitted_finding, hallucinated, unbound])
    ex = _executor(tmp_path, tool, store=store)

    record = ex.execute(_step())

    assert record.status == "ok"
    assert [f["title"] for f in record.admitted_findings] == [admitted_finding["title"]]
    assert [d["title"] for d in record.dropped_findings] == [hallucinated["title"],
                                                            unbound["title"]]
    sql_drop, header_drop = record.dropped_findings
    assert sql_drop["extractor"] == "sqli" and "No SQL error signature" in sql_drop["reason"]
    assert header_drop["extractor"] == "generic"
    assert "references no evidence entry" in header_drop["reason"]
    assert all(d["verification_status"] == "unverified" for d in record.dropped_findings)
    # The dropped findings never enter the finding set.
    assert all(f is not hallucinated and f is not unbound
               for f in record.admitted_findings)


def test_admitted_findings_are_handed_to_core_verification_as_suspected(tmp_path, monkeypatch):
    store, ref, finding = _stored_finding(tmp_path, verification_status="confirmed")
    calls = []
    real = apply_verification_defaults

    def spy(items):
        calls.append(list(items))
        return real(items)

    monkeypatch.setattr(executor_module, "apply_verification_defaults", spy)
    tool = FakeTool(findings=[finding])
    ex = _executor(tmp_path, tool, store=store)

    record = ex.execute(_step())

    admitted = record.admitted_findings[0]
    assert calls == [[admitted]], "core/verification.py receives the admitted findings"
    assert admitted["verification_status"] == "suspected"   # never confirmed by the gate
    assert admitted["verification_reason"].startswith("generic extractor:")
    # The core taxonomy leaves ``suspected`` alone: it cannot be raised here.
    assert apply_verification_defaults([dict(admitted)])[0]["verification_status"] == "suspected"


def test_without_an_evidence_store_no_finding_is_admitted(tmp_path):
    store, ref, finding = _stored_finding(tmp_path)
    tool = FakeTool(findings=[finding])
    ex = _executor(tmp_path, tool, store=None)

    record = ex.execute(_step())

    assert record.status == "ok"
    assert record.admitted_findings == []
    assert len(record.dropped_findings) == 1
    assert "no evidence store" in record.dropped_findings[0]["reason"]


def test_the_executor_tags_the_module_and_keeps_the_tool_refs(tmp_path):
    store, ref, finding = _stored_finding(tmp_path)
    finding.pop("evidence_ref")
    finding["evidence_refs"] = [ref]
    tool = FakeTool(name="info", findings=[finding])
    ex = _executor(tmp_path, tool, store=store)

    record = ex.execute(_step(tool="info", action_kind="get"))

    admitted = record.admitted_findings[0]
    assert admitted["module"] == "info"
    assert admitted["verification_status"] == "suspected"
    assert record.evidence_refs == [ref]


# ── coverage ledger, plan membership, input validation ───────────────────────

def test_coverage_is_recorded_once_per_step(tmp_path):
    store, ref, finding = _stored_finding(tmp_path)
    coverage = CoverageLedger(RUN, output_dir=str(tmp_path))
    tool = FakeTool(findings=[finding])
    ex = _executor(tmp_path, tool, store=store, coverage=coverage)

    ran = ex.execute(_step(1, parameter="id"))
    skipped = ex.execute(_step(2, url="https://evil.test/x"))

    assets = coverage.snapshot()["assets"]
    runs = [run for asset in assets for run in asset["modules_run"]]
    assert len(runs) == 2
    assert runs[0]["module"] == "headers" and runs[0]["status"] == "ok"
    assert runs[0]["finding_count"] == 1 and runs[0]["action_kind"] == "get"
    assert runs[1]["status"] == "skipped"
    assert ran.coverage_recorded is False and skipped.coverage_recorded is True


def test_a_step_that_is_not_part_of_the_plan_is_refused(tmp_path):
    tool = FakeTool()
    ex = _executor(tmp_path, tool)
    plan = _plan(_step(1))
    stray = _step(2)

    record = ex.execute(stray, plan)

    assert record.status == "skipped" and record.error == "step is not part of the plan"
    assert tool.calls == []
    assert ex.execute(plan.steps[0], plan).status == "ok"


def test_an_unknown_tool_is_refused_without_a_coverage_entry(tmp_path):
    coverage = CoverageLedger(RUN, output_dir=str(tmp_path))
    ex = _executor(tmp_path, FakeTool(name="headers"), coverage=coverage)

    record = ex.execute(_step(tool="sqli", action_kind="get_inject"))

    assert record.status == "skipped" and "unknown or disabled tool" in record.error
    assert record.coverage_recorded is False
    assert coverage.snapshot()["assets"] == []


class MinimalGate:
    """An ApprovalGate implementation with only the Protocol method (§A)."""

    def __init__(self, allow=False):
        self.allow = allow
        self.actions = []

    def request(self, action):
        self.actions.append(dict(action))
        return self.allow


class BrokenLedger:
    """A coverage ledger whose writes always fail."""

    def record(self, **kwargs):
        raise RuntimeError("ledger is read-only")


def test_the_executor_works_with_any_approval_gate_implementation(tmp_path):
    tool = FakeTool(name="api", side_effect="state_changing")
    gate = MinimalGate(allow=True)
    ex = _executor(tmp_path, tool, gate=gate)

    record = ex.execute(_step(tool="api", action_kind="write_verb",
                              side_effect="state_changing", method="delete",
                              payload="id=1"))

    assert record.status == "ok" and record.classification == "state_changing"
    assert record.approval is None                        # a plain gate has no ledger entry
    action = gate.actions[0]
    assert action["method"] == "DELETE"                   # explicit inputs["method"] wins
    assert action["action_kind"] == "write_verb" and action["tool"] == "api"
    assert action["expected_effect"].startswith("sends one write request")
    assert action["reversibility"] == "unknown"
    assert action["payload"] == "id=1" and action["step"] == 1


def test_a_malformed_finding_is_dropped_and_recorded(tmp_path):
    store, ref, finding = _stored_finding(tmp_path)
    tool = FakeTool(findings=[finding, "not-a-finding"])
    ex = _executor(tmp_path, tool, store=store)

    record = ex.execute(_step())

    assert len(record.admitted_findings) == 1
    dropped = record.dropped_findings[-1]
    assert dropped["reason"] == "finding is not an object"
    assert dropped["title"] is None and dropped["verification_status"] == "unverified"


def test_a_broken_coverage_ledger_does_not_break_a_refusal(tmp_path):
    ex = _executor(tmp_path, FakeTool(), coverage=BrokenLedger())

    record = ex.execute(_step(url="https://evil.test/x"))

    assert record.status == "skipped"
    assert record.coverage_recorded is False


def test_tool_inputs_are_validated_before_the_tool_call(tmp_path):
    tool = FakeTool(require=("parameter",))
    budget = _budget()
    ex = _executor(tmp_path, tool, budget=budget)

    record = ex.execute(_step())                          # no parameter -> rejected

    assert record.status == "error" and "invalid inputs" in record.error
    assert tool.calls == []
    assert (budget.steps, budget.tool_calls) == (1, 0)


# ── integration: the executor drives the real registry + tool + store ────────

@resp_mock.activate
def test_the_executor_drives_the_real_headers_tool(tmp_path):
    import re

    target = "http://testapp.local"
    resp_mock.add(resp_mock.GET, re.compile(r"http://testapp\.local.*"),
                  body="<html><body>hello</body></html>", status=200,
                  content_type="text/html")
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    coverage = CoverageLedger(RUN, output_dir=str(tmp_path))
    ex = Executor(run_id=RUN, registry=ToolRegistry(["headers"]), budget=_budget(),
                  scope=[target], evidence_store=store, coverage=coverage,
                  session=requests.Session())

    record = ex.execute(_step(url=target, action_kind="get"))

    assert record.status == "ok" and record.classification == "read_only"
    assert record.tool == "headers" and record.step == 1
    # Phase 4 (§I.1): the header extractor verifies each "missing <header>"
    # claim against the *complete* full-traffic capture, so the missing-header
    # findings of this response are admitted — always as `suspected` only.
    assert record.admitted_findings, "the headers module returns missing-header findings"
    assert record.dropped_findings == []
    for admitted in record.admitted_findings:
        assert admitted["verification_status"] == "suspected"
        assert admitted["verification_reason"].startswith("header extractor:")
        assert admitted["evidence_ref"], "the decision names the capture that decided it"
    assert record.evidence_refs, "the tool call is bound to captured evidence"
    runs = [run for asset in coverage.snapshot()["assets"] for run in asset["modules_run"]]
    assert len(runs) == 1 and runs[0]["module"] == "headers" and runs[0]["status"] == "ok"
    assert runs[0]["evidence_refs"], "coverage records the traffic evidence ids (§H.4)"
