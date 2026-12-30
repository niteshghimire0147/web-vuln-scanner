"""Orchestrator for the agentic plane (Layer 2) — Phase 3.

The loop (docs/AGENTIC_DESIGN.md §0.2, §0.5, §0.6, §E, §G.2, §H.1):

    plan   -> planner.plan(...)           -> validated Plan (§0.5)
    act    -> executor.execute(step, plan) -> StepRecord per step
              (scope, classify_action, approval gate, budget, gate)
    decide -> evaluator.evaluate(...)      -> continue (next plan / re-plan) | stop

Responsibilities:

* fills ``run_id``/``goal``/``seed`` on every :class:`agentic.plan.Plan` before
  ``validate_plan`` runs the full check (the planner and the evaluator do this
  through ``plan_from_dict(..., run_id=, goal=, seed=)``);
* writes the run record to ``output/.agentic/runs/<run_id>.json`` (plan, tool
  calls, LLM exchanges, approval references, decisions, stop reason, findings
  summary, evidence refs, ``agentic_usage``) and one summary line to
  ``output/.agentic/state.json`` — both atomically via ``agentic/replay.py``;
* aggregates ``agentic_usage`` from the recorded LLM exchanges
  (``estimated_cost`` from the operator price table, ``null`` when not
  configured — never fabricated);
* cooperative Ctrl-C / SIGTERM: the handler sets a flag (it never raises); the
  current tool call finishes or reaches its per-call timeout, then the loop
  stops with ``stop_reason="interrupted"`` and the record is still written;
* ``host_paused``: a host the rate-limit manager paused stops agentic actions
  on that host; **``authorize_resume`` is never called** (§G.2);
* LLM provider errors never fail the scan: they stop the agentic loop with
  ``stop_reason="error"``, are logged, and the native results are untouched;
* replay mode (``--agentic-replay``): an LLM client adapter over
  ``agentic.replay.ReplayLLMClient`` and the recorded ``ReplayApprovalGate``;
  the registry is wrapped with :func:`replay_registry` so no tool call makes a
  request to the target, and nothing is persisted over the recorded run.
"""
from __future__ import annotations

import contextlib
import signal
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

from agentic.budget import (STOP_LLM_TOKENS, STOP_STEPS, STOP_TOOL_CALLS,
                            STOP_WALL_SECONDS, BudgetExceeded)
from agentic.evaluator import (Evaluator, EvaluatorDecision, EvaluatorInvalid,
                               STOP_GOAL_EXHAUSTED, STOP_GOAL_PROVEN, STOP_PLAN_COMPLETE)
from agentic.executor import Executor, StepRecord
from agentic.llm_client import LLMResult, estimate_cost
from agentic.plan import Plan
from agentic.planner import (DEFAULT_GOAL, EVIDENCE_REFS_MAX, FINDING_TYPES_MAX, PlanInvalid,
                             Planner)
from agentic.replay import (LLMProviderError, RunRecord, RunStore, approval_references,
                            load_state, record_run_summary, save_state, state_path)
from agentic.storage import now_iso
from agentic.tools.base_tool import make_result
from core.rate_limit_manager import host_of
from core.verification import verification_counts
from utils.logger import get_logger

log = get_logger(__name__)

# ``stop_reason`` values the orchestrator can record.
STOP_PLAN_INVALID = "plan_invalid"
STOP_HOST_PAUSED = "host_paused"
STOP_INTERRUPTED = "interrupted"
STOP_ERROR = "error"
STOP_EVIDENCE_CAP = "evidence_cap"

STOP_REASONS: Tuple[str, ...] = (
    STOP_GOAL_PROVEN, STOP_GOAL_EXHAUSTED, STOP_PLAN_COMPLETE, STOP_PLAN_INVALID,
    STOP_STEPS, STOP_TOOL_CALLS, STOP_WALL_SECONDS, STOP_LLM_TOKENS,
    STOP_HOST_PAUSED, STOP_INTERRUPTED, STOP_ERROR, STOP_EVIDENCE_CAP,
)

USAGE_PROVIDER = "openai_compatible"       # docs/AGENTIC_DESIGN.md §F.2
DEFAULT_MAX_ITERATIONS = 8
_DROPPED_REASON_LIMIT = 20
# Bounds on the per-module drop view shared with the planner (docs §I.3).
_DROPPED_REASONS_PER_MODULE = 3
_DROPPED_REASON_CHARS = 200
_PLANNER_MODULE_LIMIT = 10


def _bounded_reason(reason: Any) -> str:
    """One drop reason: whitespace-collapsed and bounded to 200 characters."""
    return " ".join(str(reason or "").split())[:_DROPPED_REASON_CHARS]


class _Stop(Exception):
    """Internal control flow: stop the loop with ``stop_reason``."""

    def __init__(self, stop_reason: str) -> None:
        self.stop_reason = stop_reason
        super().__init__(stop_reason)


class RecordingLLMClient:
    """Wraps an LLM client and records every exchange for the run record.

    ``llm_exchanges`` entries are ``{"kind", "request", "response"}`` (a
    successful call, ``LLMResult.to_record()``) or ``{"kind", "request",
    "error": {"message"}}`` for a provider failure — exactly what
    ``agentic.replay.ReplayLLMClient`` replays.
    """

    def __init__(self, inner: Any, exchanges: List[Dict[str, Any]]) -> None:
        self._inner = inner
        self._exchanges = exchanges
        self.calls = 0

    def complete(self, request: Dict[str, Any]) -> LLMResult:
        """Forward one completion; record the exchange whatever the outcome."""
        kind = str(request.get("kind") or "llm") if isinstance(request, dict) else "llm"
        result = self._inner.complete(request)
        self.calls += 1
        if result.ok:
            self._exchanges.append({"kind": kind, "request": request,
                                    "response": result.to_record()})
        else:
            self._exchanges.append({"kind": kind, "request": request,
                                    "error": {"message": result.error or "provider error"}})
        return result


class ReplayClientAdapter:
    """Presents a ``ReplayLLMClient`` as an ``LLMClient`` for the loop.

    ``ReplayLLMClient.complete`` returns the recorded response dict and raises
    ``LLMProviderError`` for a recorded provider failure; the planner and the
    evaluator expect an :class:`agentic.llm_client.LLMResult`. A recorded
    failure becomes ``LLMResult(ok=False)`` which the planner/evaluator turn
    back into the same :class:`LLMProviderError` — no provider call is made.
    """

    def __init__(self, replay_client: Any) -> None:
        self._replay = replay_client
        self.calls = 0

    def complete(self, request: Dict[str, Any]) -> LLMResult:
        """Return the next recorded response as an :class:`LLMResult`."""
        self.calls += 1
        try:
            response = self._replay.complete(request)
        except LLMProviderError as exc:
            return LLMResult(ok=False, error=str(exc), error_kind="replay")
        if not isinstance(response, dict):
            return LLMResult(ok=False, error="recorded LLM response is not an object",
                             error_kind="malformed")
        content = response.get("content")
        if not isinstance(content, str):
            return LLMResult(ok=False, error="recorded LLM response has no content",
                             error_kind="malformed")
        raw_usage = response.get("usage") if isinstance(response.get("usage"), dict) else {}
        usage = {key: int(raw_usage.get(key, 0) or 0)
                 for key in ("prompt_tokens", "completion_tokens", "total_tokens")}
        return LLMResult(ok=True, content=content, usage=usage)


class ReplayTool:
    """A tool double that returns the recorded outcome instead of a request (§E)."""

    def __init__(self, name: str, real: Any, recorded: Dict[int, Dict[str, Any]]) -> None:
        self.name = name
        self.side_effect = getattr(real, "side_effect", "state_changing")
        self.estimated_cost = dict(getattr(real, "estimated_cost", None) or {})
        self._real = real
        self._recorded = recorded
        self.calls = 0

    def validate_inputs(self, inputs: dict) -> None:
        """The real tool's input contract (same validation as the live run)."""
        self._real.validate_inputs(inputs)

    def run(self, inputs: dict, ctx: Any) -> dict:
        """Return the recorded tool-call outcome — no request to the target."""
        self.calls += 1
        step = getattr(ctx, "step", None)
        entry = self._recorded.get(step) if isinstance(step, int) else None
        result = (entry or {}).get("result")
        result = result if isinstance(result, dict) else {}
        requests = [ref for ref in (result.get("requests") or []) if isinstance(ref, str)]
        return make_result(
            findings=[],
            requests=requests,
            status=str(result.get("status") or "skipped"),
            error=result.get("error"),
            meta={"replay": True, "step": step, "recorded": entry is not None},
        )


class ReplayToolRegistry:
    """Wraps a tool registry so a replay makes no request to the target (§E)."""

    def __init__(self, registry: Any, record: RunRecord) -> None:
        self.record = record
        self._registry = registry
        self._recorded: Dict[int, Dict[str, Any]] = {}
        for entry in record.tool_calls or []:
            if isinstance(entry, dict) and isinstance(entry.get("step"), int):
                self._recorded.setdefault(entry["step"], entry)
        self._tools = {name: ReplayTool(name, registry.get(name), self._recorded)
                       for name in registry.names()}

    def names(self) -> List[str]:
        return list(self._tools)

    def get(self, name: str) -> ReplayTool:
        if name not in self._tools:
            raise KeyError(f"tool not enabled or unknown: {name!r}")
        return self._tools[name]

    def __contains__(self, name: str) -> bool:
        return name in self._tools

    def __len__(self) -> int:
        return len(self._tools)


def replay_registry(registry: Any, record: RunRecord) -> ReplayToolRegistry:
    """A non-executing registry for replay mode: recorded outcomes, no requests."""
    return ReplayToolRegistry(registry, record)


@contextlib.contextmanager
def _interrupt_guard(on_signal: Callable[[int], None]) -> Iterator[None]:
    """Cooperative Ctrl-C / SIGTERM: call *on_signal*, never raise (§E).

    Installed only in the main thread (``ValueError`` otherwise) and always
    restored. Because the handler only sets a flag, the current tool call
    finishes (or reaches its per-call timeout) before the loop stops.
    """
    installed: Dict[Any, Any] = {}
    try:
        for name in ("SIGINT", "SIGTERM"):
            signum = getattr(signal, name, None)
            if signum is None:
                continue
            previous = signal.getsignal(signum)
            signal.signal(signum, lambda number, frame, _cb=on_signal: _cb(number))
            installed[signum] = previous
    except (ValueError, OSError):            # not the main thread / unsupported
        installed.clear()
    try:
        yield
    finally:
        for signum, previous in installed.items():
            try:
                signal.signal(signum, previous)
            except (ValueError, OSError):    # pragma: no cover - defensive
                pass


def _paused_step(step: Any, host: str) -> StepRecord:
    """A step the orchestrator did not hand to the executor: its host is paused."""
    inputs = dict(getattr(step, "inputs", None) or {})
    parameter = inputs.get("parameter")
    error = f"host paused: {host}"
    return StepRecord(
        step=getattr(step, "step", 0), tool=str(getattr(step, "tool", "") or ""),
        action_kind=str(inputs.get("action_kind") or ""),
        parameter=parameter if isinstance(parameter, str) else "",
        url=str(inputs.get("url") or ""),
        plan_side_effect=str(getattr(step, "side_effect", "") or ""),
        classification="", status="skipped", error=error,
        result={"status": "skipped", "error": error, "requests": [],
                "meta": {"reason": STOP_HOST_PAUSED, "host": host}})


@dataclass
class OrchestratorResult:
    """The outcome of one orchestrator run (live or replay)."""

    run_id: str
    stop_reason: str
    record: RunRecord
    findings: List[Dict[str, Any]] = field(default_factory=list)
    tool_calls: List[StepRecord] = field(default_factory=list)
    decisions: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    record_path: Optional[str] = None
    state_path: Optional[str] = None

    @property
    def agentic_usage(self) -> Dict[str, Any]:
        """The ``agentic_usage`` block aggregated for the run (§E)."""
        return dict(self.record.agentic_usage)

    @property
    def findings_summary(self) -> Dict[str, Any]:
        """The post-gate findings summary recorded in the run record."""
        return dict(self.record.findings_summary)

    def summary(self) -> Dict[str, Any]:
        """Small JSON-serialisable summary of the run (the operator line)."""
        return {
            "run_id": self.run_id,
            "target": self.record.target,
            "stop_reason": self.stop_reason,
            "tool_calls": len(self.record.tool_calls),
            "llm_exchanges": len(self.record.llm_exchanges),
            "approvals": len(self.record.approvals),
            "findings_summary": self.findings_summary,
            "agentic_usage": self.agentic_usage,
            "errors": list(self.errors),
            "record_path": self.record_path,
            "state_path": self.state_path,
        }


class Orchestrator:
    """The agentic loop: planner -> executor -> evaluator (docs §0.2, §0.5, §0.6).

    One instance runs one ``run_id``. :meth:`run` never raises: a provider
    error, a rejected plan, a budget cap, a paused host, an interrupt or an
    unexpected failure each stop the loop with a recorded ``stop_reason`` (and
    the record is still written) so the native scan is never affected.
    """

    def __init__(
        self,
        *,
        run_id: str,
        registry: Any,
        budget: Any,
        goal: str = DEFAULT_GOAL,
        target: str = "",
        scope: Sequence[str] = (),
        llm_client: Any = None,
        profile: Any = None,
        evidence_store: Any = None,
        approval_gate: Any = None,
        coverage: Any = None,
        session: Any = None,
        output_dir: Optional[str] = None,
        planner: Any = None,
        evaluator: Any = None,
        rate_limiter: Any = None,
        evidence_summary: Optional[Dict[str, Any]] = None,
        seed: int = 0,
        interactive: bool = False,
        verbose: bool = False,
        delay: float = 0.0,
        max_iterations: int = DEFAULT_MAX_ITERATIONS,
        persist: bool = True,
        logger: Any = None,
    ) -> None:
        if llm_client is None and (planner is None or evaluator is None):
            raise ValueError(
                "the orchestrator needs an LLM client (or both an injected planner "
                "and an injected evaluator)")
        self.run_id = str(run_id)
        self.goal = goal or DEFAULT_GOAL
        self.target = str(target or "")
        self.scope = [str(entry) for entry in (scope or [])]
        self.registry = registry
        self.budget = budget
        self.profile = profile
        self.evidence_store = evidence_store
        self.approval_gate = approval_gate
        self.coverage = coverage
        self.session = session
        self.rate_limiter = rate_limiter
        self.output_dir = output_dir
        self.evidence_summary = dict(evidence_summary or {})
        self.seed = int(seed)
        self.interactive = bool(interactive)
        self.verbose = bool(verbose)
        self.delay = float(delay)
        self.max_iterations = max(1, int(max_iterations))
        self.persist = bool(persist)
        self._log = logger if logger is not None else log
        self._exchanges: List[Dict[str, Any]] = []
        self._errors: List[str] = []
        self._stop_requested = False
        self._recorder = (RecordingLLMClient(llm_client, self._exchanges)
                          if llm_client is not None else None)
        self.planner = planner if planner is not None else Planner(
            self._recorder, run_id=self.run_id, registry=registry, budget=budget,
            scope=self.scope, seed=self.seed, goal=self.goal)
        self.evaluator = evaluator if evaluator is not None else Evaluator(
            self._recorder, run_id=self.run_id, registry=registry, budget=budget,
            scope=self.scope, seed=self.seed, goal=self.goal,
            evidence_store=evidence_store)
        self.executor = Executor(
            run_id=self.run_id, registry=registry, budget=budget, scope=self.scope,
            evidence_store=evidence_store, approval_gate=approval_gate, coverage=coverage,
            session=session, allow_hosts=getattr(profile, "allow_hosts", None),
            block_hosts=getattr(profile, "block_hosts", None),
            interactive=self.interactive, verbose=self.verbose, delay=self.delay)
        # Per-run accumulators (nothing here is ever written by the LLM layer).
        self._findings: List[Dict[str, Any]] = []
        self._dropped: List[Dict[str, Any]] = []
        self._tool_calls: List[StepRecord] = []
        self._decisions: List[Dict[str, Any]] = []
        self._approvals: List[Dict[str, Any]] = []
        self._evidence_refs: List[str] = []
        self._plan: Optional[Plan] = None

    # ── cooperative stop (§E) ────────────────────────────────────────────────

    def request_stop(self, signum: Optional[int] = None) -> None:
        """Ask the loop to stop once the current tool call is done (signal hook)."""
        self._stop_requested = True
        self._log.warning("agentic: stop requested (%s) — finishing the current step",
                          "signal" if signum is not None else "request")

    def _check_stop(self) -> None:
        if self._stop_requested:
            raise _Stop(STOP_INTERRUPTED)

    def _note_error(self, message: str) -> None:
        """Record and log a non-fatal agentic error (it never fails the scan)."""
        self._errors.append(str(message))
        self._log.error("agentic: %s", message)

    # ── the run ──────────────────────────────────────────────────────────────

    def run(self) -> OrchestratorResult:
        """Run the loop, write the run record + state summary and return the result."""
        record = RunRecord(run_id=self.run_id, target=self.target, scope=list(self.scope))
        stop_reason: Optional[str] = None
        try:
            with _interrupt_guard(self.request_stop):
                stop_reason = self._run_loop()
        except KeyboardInterrupt:            # signal handler not installed / raised in code
            stop_reason = STOP_INTERRUPTED
        except _Stop as stop:
            stop_reason = stop.stop_reason
        except Exception as exc:             # the agentic loop never breaks the scan
            stop_reason = STOP_ERROR
            self._note_error(f"{type(exc).__name__}: {exc}")
        stop_reason = stop_reason or STOP_GOAL_EXHAUSTED
        record.plan = self._plan.to_dict() if self._plan is not None else {}
        record.tool_calls = [step.as_dict() for step in self._tool_calls]
        record.llm_exchanges = list(self._exchanges)
        record.approvals = approval_references(self._approvals)
        record.decisions = list(self._decisions)
        record.stop_reason = stop_reason
        record.findings_summary = self._findings_summary()
        record.evidence_refs = list(self._evidence_refs)
        record.agentic_usage = self._usage()
        record.created_at = now_iso()
        result = OrchestratorResult(
            run_id=self.run_id, stop_reason=stop_reason, record=record,
            findings=list(self._findings), tool_calls=list(self._tool_calls),
            decisions=list(self._decisions), errors=list(self._errors))
        if self.persist:
            self._persist(result)
        return result

    def _persist(self, result: OrchestratorResult) -> None:
        """Write the run record and one summary line to the state ledger (atomic)."""
        try:
            result.record_path = RunStore(self.output_dir).save(result.record)
            state = load_state(self.output_dir)
            record_run_summary(
                state, run_id=self.run_id, target=self.target,
                stop_reason=result.stop_reason, findings_count=len(self._findings),
                verification_summary=verification_counts(self._findings),
                agentic_usage=result.record.agentic_usage)
            save_state(state, self.output_dir)
            result.state_path = state_path(self.output_dir)
        except Exception as exc:             # a record failure never fails the scan
            message = f"cannot persist the agentic run record: {exc}"
            self._note_error(message)
            result.errors.append(message)

    # ── the loop ─────────────────────────────────────────────────────────────

    def _run_loop(self) -> str:
        """plan -> act -> decide, until a stop reason is reached."""
        pending: Optional[Plan] = None
        for _ in range(self.max_iterations):
            self._check_stop()
            plan = pending if pending is not None else self._next_plan()
            pending = None
            self._plan = plan
            before = len(self._tool_calls)
            self._run_steps(plan)
            self._check_stop()
            decision = self._evaluate(plan, self._tool_calls[before:])
            self._decisions.append(decision.to_dict())
            if decision.action == "stop":
                return decision.stop_reason or STOP_GOAL_EXHAUSTED
            pending = decision.next_plan
        self._note_error(f"iteration cap reached after {self.max_iterations} round(s)")
        return STOP_GOAL_EXHAUSTED

    def _next_plan(self) -> Plan:
        """Ask the planner for a plan; map its failures onto a stop reason."""
        try:
            return self.planner.plan(self.goal, coverage=self.coverage,
                                     evidence_summary=self._planner_evidence())
        except PlanInvalid as exc:
            self._note_error("plan rejected after one retry: " + "; ".join(exc.errors[:3]))
            raise _Stop(STOP_PLAN_INVALID) from exc
        except BudgetExceeded as exc:
            raise self._budget_stop(exc) from exc
        except LLMProviderError as exc:
            self._note_error(f"planner provider error (agentic loop skipped): {exc}")
            raise _Stop(STOP_ERROR) from exc

    def _run_steps(self, plan: Plan) -> None:
        """Execute the plan's steps; stop cleanly on budget, pause or evidence cap."""
        paused: List[str] = []
        for step in plan.steps:
            self._check_stop()
            url = str((step.inputs or {}).get("url") or "")
            host = host_of(url) if url else ""
            if host and self._host_paused(host):
                self._tool_calls.append(_paused_step(step, host))
                paused.append(host)
                continue
            try:
                record = self.executor.execute(step, plan)
            except BudgetExceeded as exc:
                raise self._budget_stop(exc) from exc
            self._record_step(record)
            if host and self._host_paused(host):
                paused.append(host)
                self.budget.record_paused_request()
                self._log.warning(
                    "agentic: rate-limit paused %s — stopping agentic actions on that "
                    "host (never resumed automatically)", host)
            if self._evidence_capped():
                raise _Stop(STOP_EVIDENCE_CAP)
        if paused:
            raise _Stop(STOP_HOST_PAUSED)

    def _evaluate(self, plan: Plan, results: Sequence[StepRecord]) -> EvaluatorDecision:
        """Ask the evaluator; map its failures onto a stop reason."""
        try:
            return self.evaluator.evaluate(
                plan=plan, results=list(results), coverage=self.coverage,
                findings_summary=self._prompt_findings(), goal=self.goal)
        except EvaluatorInvalid as exc:
            self._note_error("evaluator reply rejected after one retry: "
                             + "; ".join(exc.errors[:3]))
            raise _Stop(STOP_PLAN_INVALID) from exc
        except BudgetExceeded as exc:
            raise self._budget_stop(exc) from exc
        except LLMProviderError as exc:
            self._note_error(f"evaluator provider error (agentic loop skipped): {exc}")
            raise _Stop(STOP_ERROR) from exc

    def _budget_stop(self, exc: BudgetExceeded) -> _Stop:
        """Stop the loop for a budget cap and mirror the reason on the budget."""
        if getattr(self.budget, "stop_reason", None) is None:
            self.budget.stop_reason = exc.stop_reason
        return _Stop(exc.stop_reason)

    def _record_step(self, record: StepRecord) -> None:
        """Fold one executor record into the run's accumulators."""
        self._tool_calls.append(record)
        for ref in record.evidence_refs:
            if isinstance(ref, str) and ref and ref not in self._evidence_refs:
                self._evidence_refs.append(ref)
        self._findings.extend(record.admitted_findings)
        self._dropped.extend(record.dropped_findings)
        if record.approval:
            self._approvals.append(record.approval)

    def _host_paused(self, host: str) -> bool:
        """True when the rate-limit manager paused *host* (never resumes it, §G.2)."""
        limiter = self.rate_limiter
        if limiter is None or not host:
            return False
        try:
            return bool(limiter.is_paused(host))
        except Exception:                    # noqa: BLE001 - a paused host must not crash
            return False

    def _evidence_capped(self) -> bool:
        """True when the evidence store hit its per-run size cap (§G.1)."""
        return bool(getattr(self.evidence_store, "stop_reason", None))

    # ── summaries and usage ──────────────────────────────────────────────────

    @staticmethod
    def _finding_row(finding: Dict[str, Any]) -> Dict[str, Any]:
        """Titles + verification status only — never a body or an evidence excerpt."""
        return {
            "title": finding.get("title"),
            "module": finding.get("module"),
            "severity": finding.get("severity"),
            "verification_status": finding.get("verification_status"),
        }

    def _planner_evidence(self) -> Dict[str, Any]:
        """The caller's context plus a bounded view of the run's own findings.

        Phase 12c (§M.8): also carries the run's ``evidence_refs`` (bounded,
        ``EVIDENCE_REFS_MAX``) and the ``finding_types`` seen so far (bounded,
        ``FINDING_TYPES_MAX``); the planner re-bounds both into the untrusted block.
        """
        summary = dict(self.evidence_summary)
        ordered = sorted(self._module_rows().items(),
                         key=lambda item: (-item[1]["dropped"], -item[1]["admitted"],
                                           item[0]))
        summary["agentic_run"] = {
            "admitted": [self._finding_row(f) for f in self._findings[-_DROPPED_REASON_LIMIT:]],
            "dropped": len(self._dropped),
            "findings_by_module": dict(ordered[:_PLANNER_MODULE_LIMIT]),
            "evidence_refs": list(self._evidence_refs[-EVIDENCE_REFS_MAX:]),
            "finding_types": self._finding_types(),
        }
        return summary

    def _finding_types(self) -> List[str]:
        """Distinct finding types (type, else module, else title) seen so far — bounded."""
        types: List[str] = []
        for finding in self._findings:
            label = str(finding.get("type") or finding.get("module")
                        or finding.get("title") or "").strip()
            if label and label not in types:
                types.append(label)
            if len(types) == FINDING_TYPES_MAX:
                break
        return types

    def _prompt_findings(self) -> Dict[str, Any]:
        """What the evaluator may see of the findings (titles + status, no bodies)."""
        return {"admitted": [self._finding_row(f) for f in self._findings],
                "dropped": len(self._dropped)}

    def _module_rows(self) -> Dict[str, Dict[str, Any]]:
        """Per-module admitted/dropped counts and up to 3 distinct drop reasons.

        The single source both the run record's ``findings_summary`` and the
        planner's ``findings_by_module`` are built from (docs §I.3), so the
        prompt and the run record agree. Reasons are whitespace-collapsed and
        bounded to 200 chars; target-derived text never leaves the run.
        """
        rows: Dict[str, Dict[str, Any]] = {}
        for finding in self._findings:
            key = str(finding.get("module") or "")
            rows.setdefault(key, {"admitted": 0, "dropped": 0,
                                  "dropped_reasons": []})["admitted"] += 1
        for dropped in self._dropped:
            key = str(dropped.get("module") or "")
            row = rows.setdefault(key, {"admitted": 0, "dropped": 0,
                                        "dropped_reasons": []})
            row["dropped"] += 1
            reason = _bounded_reason(dropped.get("reason"))
            if reason and reason not in row["dropped_reasons"]:
                row["dropped_reasons"].append(reason)
        for row in rows.values():
            row["dropped_reasons"] = row["dropped_reasons"][:_DROPPED_REASONS_PER_MODULE]
        return rows

    def _findings_summary(self) -> Dict[str, Any]:
        """The run-record findings summary: post-gate counts, modules, drop reasons."""
        modules: Dict[str, Dict[str, int]] = {}
        for module, row in self._module_rows().items():
            modules[module] = {"admitted": row["admitted"], "dropped": row["dropped"]}
        return {
            "admitted": len(self._findings),
            "dropped": len(self._dropped),
            "verification": verification_counts(self._findings),
            "modules": modules,
            "dropped_reasons": [
                {"module": item.get("module"), "title": item.get("title"),
                 "reason": item.get("reason")}
                for item in self._dropped[:_DROPPED_REASON_LIMIT]
            ],
        }

    def _usage(self) -> Dict[str, Any]:
        """Aggregate ``agentic_usage`` from the recorded LLM exchanges (§E)."""
        prompt = completion = total = 0
        for exchange in self._exchanges:
            response = exchange.get("response")
            if not isinstance(response, dict):
                continue
            usage = response.get("usage") if isinstance(response.get("usage"), dict) else {}
            step_prompt = int(usage.get("prompt_tokens", 0) or 0)
            step_completion = int(usage.get("completion_tokens", 0) or 0)
            prompt += step_prompt
            completion += step_completion
            total += int(usage.get("total_tokens", step_prompt + step_completion) or 0)
        return {
            "llm_calls": len(self._exchanges),
            "prompt_tokens": prompt,
            "completion_tokens": completion,
            "total_tokens": total,
            "estimated_cost": estimate_cost(prompt, completion,
                                            getattr(self.profile, "pricing", None)),
            "provider": USAGE_PROVIDER,
            "model": getattr(self.profile, "model", None),
        }

