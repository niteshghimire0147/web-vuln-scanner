"""Executor for the agentic plane (Layer 2) — deterministic policy + tool dispatch.

The executor is the only place a planned step becomes an action. It is
**deterministic**: it never calls an LLM (no import of ``agentic/llm_client``,
planner or evaluator) and it never trusts the plan (docs/AGENTIC_DESIGN.md §0.2,
§0.5):

* host policy is re-validated before every tool call, in order — block list,
  then allow list, then scope (``core.scope``, §F, §H.3). A refused target is
  ``ToolResult(status="skipped")`` and the run continues;
* ``classify_action`` is authoritative and the plan's ``side_effect`` is
  advisory only (§B): a step planned ``read_only`` whose action classifies
  ``state_changing`` is treated as state-changing and routed through the
  approval gate; an admin path — or an unknown action pair — is ``deny``
  regardless of what the plan says;
* a ``state_changing`` action runs only when the approval gate allows it (§A:
  interactive prompt or an exact per-action queue decision, §H.2); a denial
  yields ``ToolResult(status="needs_approval")`` and the run continues;
* budget: one step is reserved per executed step and one tool call per tool
  invocation; :class:`agentic.budget.BudgetExceeded` propagates with
  ``stop_reason`` set so the orchestrator stops the run cleanly;
* the per-tool-call timeout is independent of the wall-clock budget — a timeout
  yields ``ToolResult(status="error", error="timeout")`` and the run continues
  (§E, §G.3);
* every finding a tool returns goes through the deterministic anti-hallucination
  gate (§0.6): admitted findings enter as ``suspected`` and are handed to
  ``core/verification.py``; the rest are dropped with the gate's reason. No
  finding reaches the finding set without passing the gate. The executor never
  promotes a finding to ``confirmed``.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from agentic.anti_hallucination import SUSPECTED, UNVERIFIED, AdmitResult, admit_all
from agentic.approval import NEEDS_APPROVAL
from agentic.budget import run_tool_call
from agentic.classify_action import classify_action, is_admin_path
from agentic.domain_scope import in_registered_scope
from agentic.plan import Plan, PlanStep
from agentic.tools.base_tool import ExecutionContext, ToolResult
from core.scope import is_allowed, is_blocked, is_in_scope
from core.verification import apply_verification_defaults

# Default HTTP verb per action kind — part of the approval-queue fingerprint
# (§H.2). A step may override it with ``inputs["method"]``.
_ACTION_METHODS: Dict[str, str] = {
    "get": "GET", "get_inject": "GET", "get_probe": "GET", "get_browse": "GET",
    "bola_enum": "GET", "paced": "GET", "chat_probe": "GET", "metadata_probe": "GET",
    "burst": "GET",
    "post_form": "POST", "write_verb": "POST", "verb_tamper": "POST",
    "login_attempt": "POST", "live_post": "POST",
}

# What the approval prompt / queue record shows for a state-changing action (§A).
_EXPECTED_EFFECTS: Dict[str, str] = {
    "post_form": "submits one form POST to the target",
    "write_verb": "sends one write request (POST/PUT/PATCH/DELETE) to the target",
    "metadata_probe": "probes a cloud-metadata / internal endpoint through the target",
    "verb_tamper": "replays the request with an alternate HTTP verb",
    "login_attempt": "attempts one login with a candidate credential",
    "live_post": "posts one live prompt to a discovered AI chat endpoint",
    "burst": "sends a burst of requests (not implemented — always denied)",
}

_REVERSIBILITY: Dict[str, str] = {
    "post_form": "reversible",
}


def _finding_summary(finding: Dict[str, Any]) -> Dict[str, Any]:
    """The run-record summary of one admitted finding (no bodies)."""
    return {
        "title": finding.get("title"),
        "url": finding.get("url"),
        "severity": finding.get("severity"),
        "cwe_id": finding.get("cwe_id"),
        "verification_status": finding.get("verification_status"),
        "verification_reason": finding.get("verification_reason"),
        "evidence_ref": finding.get("evidence_ref"),
    }


def _dropped_record(finding: Any, verdict: AdmitResult) -> Dict[str, Any]:
    """The run-record entry for a finding the gate refused (§0.6)."""
    data = finding if isinstance(finding, dict) else {}
    return {
        "title": data.get("title"),
        "url": data.get("url"),
        "severity": data.get("severity"),
        "cwe_id": data.get("cwe_id"),
        "module": data.get("module"),
        "reason": verdict.reason,
        "extractor": verdict.extractor,
        "verification_status": UNVERIFIED,
    }


def _result_summary(result: ToolResult) -> Dict[str, Any]:
    """JSON-serialisable summary of a ToolResult (findings are recorded separately)."""
    meta = result.get("meta")
    return {
        "status": str(result.get("status") or "error"),
        "error": result.get("error"),
        "requests": list(result.get("requests") or []),
        "meta": dict(meta) if isinstance(meta, dict) else {},
    }


def _evidence_refs(result: ToolResult, admitted: Sequence[Dict[str, Any]]) -> List[str]:
    """Every evidence id behind this step, in order: requests, traffic, admitted."""
    refs: List[str] = []

    def _add(values: Any) -> None:
        if not isinstance(values, (list, tuple)):
            return
        for value in values:
            if isinstance(value, str) and value and value not in refs:
                refs.append(value)

    _add(result.get("requests"))
    meta = result.get("meta")
    if isinstance(meta, dict):
        _add(meta.get("traffic_refs"))
    for finding in admitted:
        _add(finding.get("evidence_ref"))
        _add(finding.get("evidence_refs"))
    return refs


def _decision_record(gate: Any, before: int) -> Optional[Dict[str, Any]]:
    """The gate's ``approval_decision`` ledger entry for this request, if any."""
    decisions = getattr(gate, "decisions", None)
    if not isinstance(decisions, list) or len(decisions) <= before:
        return None
    decision = decisions[-1]
    as_entry = getattr(decision, "as_ledger_entry", None)
    if callable(as_entry):
        try:
            return dict(as_entry())
        except (TypeError, ValueError):      # pragma: no cover - defensive
            return None
    if isinstance(decision, dict):           # a gate that records plain refs (replay)
        return dict(decision)
    return None


@dataclass
class StepRecord:
    """Everything one executed (or refused) plan step produced."""

    step: int
    tool: str
    action_kind: str
    parameter: str
    url: str
    plan_side_effect: str
    classification: str
    status: str
    error: Optional[str] = None
    approval: Optional[Dict[str, Any]] = None
    result: Optional[Dict[str, Any]] = None
    evidence_refs: List[str] = field(default_factory=list)
    admitted_findings: List[Dict[str, Any]] = field(default_factory=list)
    dropped_findings: List[Dict[str, Any]] = field(default_factory=list)
    coverage_recorded: bool = False
    elapsed_seconds: float = 0.0

    def as_dict(self) -> Dict[str, Any]:
        """JSON-serialisable record for the run record (no response bodies)."""
        return {
            "step": self.step,
            "tool": self.tool,
            "action_kind": self.action_kind,
            "parameter": self.parameter,
            "url": self.url,
            "plan_side_effect": self.plan_side_effect,
            "classification": self.classification,
            "status": self.status,
            "error": self.error,
            "approval": self.approval,
            "result": self.result,
            "evidence_refs": list(self.evidence_refs),
            "findings_admitted": [_finding_summary(f) for f in self.admitted_findings],
            "findings_dropped": [dict(f) for f in self.dropped_findings],
            "coverage_recorded": self.coverage_recorded,
            "elapsed_seconds": self.elapsed_seconds,
        }


class Executor:
    """Deterministic policy enforcement + tool dispatch for the agentic plane.

    One executor serves one run. :meth:`execute` is the only entry point; it
    never calls an LLM and re-validates the host policy and the action
    classification for every step (docs/AGENTIC_DESIGN.md §0.2, §A, §B, §0.6).
    """

    def __init__(
        self,
        *,
        run_id: str,
        registry: Any,
        budget: Any,
        scope: Sequence[str] = (),
        evidence_store: Optional[Any] = None,
        approval_gate: Optional[Any] = None,
        coverage: Optional[Any] = None,
        session: Optional[Any] = None,
        allow_hosts: Optional[Sequence[str]] = None,
        block_hosts: Optional[Sequence[str]] = None,
        interactive: bool = False,
        verbose: bool = False,
        delay: float = 0.0,
        request_timeout: int = 10,
        tool_timeout: Optional[float] = None,
    ) -> None:
        self.run_id = str(run_id)
        self.registry = registry
        self.budget = budget
        self.scope = [str(entry) for entry in (scope or [])]
        self.evidence_store = evidence_store
        self.approval_gate = approval_gate
        self.coverage = coverage
        self.session = session
        self.allow_hosts = [str(h) for h in allow_hosts] if allow_hosts else None
        self.block_hosts = [str(h) for h in block_hosts] if block_hosts is not None else None
        self.interactive = bool(interactive)
        self.verbose = bool(verbose)
        self.delay = float(delay)
        self.request_timeout = int(request_timeout)
        self.tool_timeout = tool_timeout

    # ── helpers ──────────────────────────────────────────────────────────────

    def _tool_timeout(self) -> float:
        """Per-tool-call timeout (§E): explicit override, else the budget's."""
        if self.tool_timeout is not None:
            return float(self.tool_timeout)
        value = getattr(self.budget, "tool_timeout_seconds", None)
        return float(value) if value is not None else 60.0

    def _scope_refusal(self, url: str, tool: str = "",
                       action_kind: str = "") -> Optional[Tuple[str, str]]:
        """Block -> allow -> scope (§F, §H.3); ``None`` when the URL is permitted.

        ``subdomains``/``enumerate`` is the **one explicit scope exception**
        (docs §I.4 amendment): its scope is the registered domain derived from
        the authorised target (``app.example.com`` -> ``example.com``) rather
        than the origin scope. Every other action kind — including any later
        step against a *discovered* subdomain — is checked against the origin
        scope as usual and is refused ``out_of_scope``.
        """
        if is_blocked(url, self.block_hosts):
            return "host blocked", "host_blocked"
        if self.allow_hosts and not is_allowed(url, self.allow_hosts):
            return f"host not allowed: {url}", "host_not_allowed"
        if tool == "subdomains" and action_kind == "enumerate":
            if in_registered_scope(url, self.scope):
                return None
            return f"target out of scope: {url}", "out_of_scope"
        if not is_in_scope(url, self.scope):
            return f"target out of scope: {url}", "out_of_scope"
        return None

    @staticmethod
    def _method(inputs: Dict[str, Any], action_kind: str) -> str:
        """HTTP verb for the approval fingerprint: explicit input, else the default."""
        explicit = inputs.get("method")
        if isinstance(explicit, str) and explicit.strip():
            return explicit.strip().upper()
        return _ACTION_METHODS.get(action_kind, "GET")

    def _approve(
        self, tool: str, action_kind: str, url: str, inputs: Dict[str, Any], step_no: Any
    ) -> Tuple[bool, Optional[Dict[str, Any]]]:
        """Ask the approval gate (§A, §H.2). No gate -> denied (fail closed)."""
        gate = self.approval_gate
        if gate is None:
            return False, None
        payload = inputs.get("payload")
        action = {
            "tool": tool,
            "action_kind": action_kind,
            "url": url,
            "method": self._method(inputs, action_kind),
            "payload": payload if isinstance(payload, str) else "",
            "expected_effect": _EXPECTED_EFFECTS.get(action_kind, "performs the planned action"),
            "reversibility": _REVERSIBILITY.get(action_kind, "unknown"),
            "step": step_no,
        }
        decisions = getattr(gate, "decisions", None)
        before = len(decisions) if isinstance(decisions, list) else 0
        allowed = bool(gate.request(action))
        return allowed, _decision_record(gate, before)

    def _record_coverage(self, record: StepRecord) -> bool:
        """Append a refused step to the coverage ledger (§H.1) — planning input only."""
        ledger = self.coverage
        if ledger is None:
            return False
        try:
            endpoint = urlsplit(record.url).path or "/"
        except ValueError:                   # pragma: no cover - defensive
            endpoint = ""
        try:
            ledger.record(
                url=record.url, parameter=record.parameter, endpoint=endpoint,
                module=record.tool, action_kind=record.action_kind, status=record.status,
                finding_count=0, evidence_refs=[],
            )
        except Exception:                    # noqa: BLE001 - the ledger is advisory
            return False
        return True

    @staticmethod
    def _finish(record: StepRecord, started: float) -> StepRecord:
        record.elapsed_seconds = round(max(0.0, time.monotonic() - started), 3)
        return record

    def _refuse(
        self, record: StepRecord, status: str, error: str, reason: str, started: float
    ) -> StepRecord:
        """Close a step that was refused before any tool call."""
        record.status = status
        record.error = error
        record.result = {"status": status, "error": error, "requests": [],
                         "meta": {"reason": reason}}
        record.coverage_recorded = self._record_coverage(record)
        return self._finish(record, started)

    # ── the step ─────────────────────────────────────────────────────────────

    def execute(self, step: PlanStep, plan: Optional[Plan] = None) -> StepRecord:
        """Run one plan step under executor-enforced policy.

        Every outcome returns a :class:`StepRecord` except an exhausted budget:
        :class:`agentic.budget.BudgetExceeded` propagates with
        ``budget.stop_reason`` set so the orchestrator stops the run cleanly.
        """
        started = time.monotonic()
        tool_name = str(getattr(step, "tool", "") or "")
        inputs = dict(getattr(step, "inputs", None) or {})
        action_kind = str(inputs.get("action_kind") or "")
        parameter = inputs.get("parameter")
        record = StepRecord(
            step=getattr(step, "step", 0), tool=tool_name, action_kind=action_kind,
            parameter=parameter if isinstance(parameter, str) else "",
            url=str(inputs.get("url") or ""),
            plan_side_effect=str(getattr(step, "side_effect", "") or ""),
            classification="", status="skipped")

        # 1. Step budget — raises BudgetExceeded (stop_reason "budget_steps").
        self.budget.reserve_step()

        # 2. A step is only ever executed as part of its plan.
        if plan is not None and step not in list(getattr(plan, "steps", None) or []):
            return self._finish(
                self._set(record, "skipped", "step is not part of the plan"), started)

        # 3. The tool must be enabled in this run's registry (docs §E).
        if tool_name not in self.registry:
            return self._finish(
                self._set(record, "skipped", f"unknown or disabled tool: {tool_name!r}"),
                started)

        # 4. Host policy, re-validated before every action: block -> allow -> scope.
        refusal = self._scope_refusal(record.url, tool_name, action_kind)
        if refusal is not None:
            error, reason = refusal
            return self._refuse(record, "skipped", error, reason, started)

        # 5. classify_action is authoritative; the plan's side_effect is advisory.
        verdict = classify_action(tool_name, action_kind, record.url)
        record.classification = verdict
        if verdict in ("deny", "state_changing"):
            allowed, decision = self._approve(tool_name, action_kind, record.url, inputs,
                                              record.step)
            record.approval = decision
            if verdict == "deny":
                reason = "admin_path_denied" if is_admin_path(record.url) else "denied_by_policy"
                return self._refuse(record, "skipped", f"denied by policy: {reason}",
                                    reason, started)
            if not allowed:
                why = (decision or {}).get("reason") or "approval_denied"
                return self._refuse(
                    record, NEEDS_APPROVAL,
                    f"state-changing action requires approval ({why}); it was not performed",
                    why, started)

        # 6. The tool's own input contract (validate_plan checks this as well).
        tool = self.registry.get(tool_name)
        try:
            tool.validate_inputs(inputs)
        except ValueError as exc:
            return self._finish(self._set(record, "error", f"invalid inputs: {exc}"), started)

        # 7. Tool-call budget — raises BudgetExceeded (stop_reason "budget_tool_calls").
        self.budget.reserve_tool_call()

        # 8. Run the tool: per-call timeout independent of the wall clock (§E, §G.3).
        ctx = ExecutionContext(
            run_id=self.run_id,
            session=self.session,
            scope_list=list(self.scope),
            evidence_store=self.evidence_store,
            timeout=self.request_timeout,
            delay=self.delay,
            verbose=self.verbose,
            interactive=self.interactive,
            step=record.step,
            action_kind=action_kind,
            coverage=self.coverage,
            allow_hosts=list(self.allow_hosts) if self.allow_hosts is not None else None,
            block_hosts=list(self.block_hosts) if self.block_hosts is not None else None,
            tool_timeout=self._tool_timeout(),
        )
        result = run_tool_call(tool, inputs, ctx, timeout=self._tool_timeout())
        record.result = _result_summary(result)
        record.status = str(result.get("status") or "error")
        record.error = result.get("error")
        self._apply_gate(record, result)
        return self._finish(record, started)

    @staticmethod
    def _set(record: StepRecord, status: str, error: str) -> StepRecord:
        """Close a step that was refused without touching the coverage ledger."""
        record.status = status
        record.error = error
        record.result = {"status": status, "error": error, "requests": [], "meta": {}}
        return record

    def _apply_gate(self, record: StepRecord, result: ToolResult) -> None:
        """Admit or drop every finding the tool returned (docs §0.6) — no LLM."""
        raw = result.get("findings")
        findings = list(raw) if isinstance(raw, (list, tuple)) else []
        for finding in findings:
            if isinstance(finding, dict):
                # Provenance only: the module tag the native path also sets.
                finding.setdefault("module", record.tool)
        admitted: List[Dict[str, Any]] = []
        dropped: List[Dict[str, Any]] = []
        for finding, verdict in admit_all(findings, self.evidence_store, self.run_id):
            if not isinstance(finding, dict):
                dropped.append(_dropped_record(finding, verdict))
                continue
            if verdict.admitted:
                # The gate only admits: the finding enters as ``suspected`` and
                # core/verification.py is the only thing that may go beyond (§0.6).
                finding["verification_status"] = SUSPECTED
                finding["verification_reason"] = verdict.reason
                admitted.append(finding)
            else:
                dropped.append(_dropped_record(finding, verdict))
        apply_verification_defaults(admitted)
        record.admitted_findings = admitted
        record.dropped_findings = dropped
        record.evidence_refs = _evidence_refs(result, admitted)
