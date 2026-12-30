"""Tool interface for the agentic exploration plane (Layer 2).

Defines the contract every tool implements (`Tool`), the structured result it
returns (`ToolResult`), and the per-run execution context (`ExecutionContext`).

No detection logic lives here. No tool may bypass ``core/verification.py``;
agentic findings enter the pipeline as ``suspected`` at most. See
docs/AGENTIC_DESIGN.md §B (classification), §G.3 (status mapping), §0.6
(anti-hallucination gate).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Literal, Optional, Protocol, TypedDict, runtime_checkable

# A tool's declared worst-case effect. Per-action policy is classify_action().
SideEffect = Literal["read_only", "state_changing"]

# ToolResult.status values. Mapping (docs/AGENTIC_DESIGN.md §G.3):
#   ok              -> the tool ran
#   skipped         -> not run (e.g. target out of scope)
#   needs_approval  -> a state_changing action was denied (no approval)
#   error           -> module raised, or a per-call timeout fired
ToolStatus = Literal["ok", "error", "skipped", "needs_approval"]


class ToolResult(TypedDict):
    """Structured result of one tool call.

    ``findings`` use the existing finding schema (see modules/scanner_base.py);
    ``requests`` are evidence-store ids (``evidence_ref``).
    """
    findings: List[dict]
    requests: List[str]
    status: ToolStatus
    error: Optional[str]
    meta: Dict[str, Any]


@dataclass
class ExecutionContext:
    """Per-run context handed to every tool call.

    ``scope_list`` and the ``allow_hosts`` / ``block_hosts`` host policy
    (docs/AGENTIC_DESIGN.md §H.3) gate every action; ``evidence_store`` (when
    present) captures the response context behind each finding. Budget, approval
    gate and rate-limit wiring are added in Phases 2–3 (§A, §G.2).
    """
    run_id: str
    session: Any                                   # requests.Session
    scope_list: List[str] = field(default_factory=list)
    evidence_store: Optional[Any] = None
    timeout: int = 10
    delay: float = 0.0
    verbose: bool = False
    interactive: bool = False
    step: int = 0
    # ``action_kind`` is the classified action the executor is running (e.g.
    # "get_inject"); the coverage ledger records it (§H.1). ``coverage`` is the
    # run's CoverageLedger (optional, like ``evidence_store``).
    action_kind: str = ""
    coverage: Optional[Any] = None
    # Per-task host policy (docs/AGENTIC_DESIGN.md §H.3). ``block_hosts=None``
    # applies the conservative default list; an explicit empty list means "no
    # block list". ``allow_hosts`` is an extra restriction on top of scope
    # (``None`` or empty = no extra restriction).
    allow_hosts: Optional[List[str]] = None
    block_hosts: Optional[List[str]] = None
    # The budget's per-call timeout in seconds (docs §E, §I.4): the executor
    # hands it to the tool so a child process (e.g. ``nmap``) is killed at the
    # same bound the executor enforces around the call. ``None`` = not set.
    tool_timeout: Optional[float] = None


@runtime_checkable
class Tool(Protocol):
    """Interface every agentic tool implements."""

    name: str
    side_effect: SideEffect
    estimated_cost: Dict[str, int]                 # {"requests": int, "tokens": int}

    def validate_inputs(self, inputs: dict) -> None:
        """Raise ValueError if *inputs* are missing/ill-typed."""
        ...

    def run(self, inputs: dict, ctx: ExecutionContext) -> ToolResult:
        """Run the tool and return a well-formed ToolResult."""
        ...


def make_result(
    *,
    findings: Optional[List[dict]] = None,
    requests: Optional[List[str]] = None,
    status: ToolStatus = "ok",
    error: Optional[str] = None,
    meta: Optional[Dict[str, Any]] = None,
) -> ToolResult:
    """Build a well-formed ToolResult with all required keys present."""
    return ToolResult(
        findings=findings if findings is not None else [],
        requests=requests if requests is not None else [],
        status=status,
        error=error,
        meta=meta if meta is not None else {},
    )
