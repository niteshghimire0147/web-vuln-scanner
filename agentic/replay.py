"""Run records, replay and the agentic state ledger (Layer 2).

Storage and replay contract (docs/AGENTIC_DESIGN.md §E, §D, §H.1, §H.2):

* ``output/.agentic/runs/<run_id>.json`` — the recorded run: the plan, the tool
  calls, the LLM exchanges (in order), the approval decisions (small
  references: the full record stays in the approval queue), the stop reason,
  the findings summary, the evidence ids and the ``agentic_usage`` block;
* ``output/.agentic/state.json`` — one summary line per run, **separate** from
  ``output/.automation/state.json``;
* **replay** (``--agentic-replay <run_id>``) reads the record and reuses the
  recorded planner/evaluator LLM responses and approval decisions without
  calling the provider and without a single target request. The recorded scope
  is revalidated against the CURRENT target; a mismatch refuses the replay.

Run-record schema (version 1)::

    {"version": 1, "run_id": "...", "target": "...", "scope": ["..."],
     "created_at": "...", "plan": {}, "tool_calls": [],
     "llm_exchanges": [{"kind": "planner", "request": {...},
                        "response": {...}}],
     "approvals": [{"step": 3, "action_id": "ap-...",
                    "decision": "approved", "source": "queue"}],
     "decisions": [], "stop_reason": null, "findings_summary": {},
     "evidence_refs": [], "agentic_usage": {"llm_calls": 0, ...}}

An LLM exchange that failed at the provider is recorded as ``{"kind": ...,
"request": {...}, "error": {"message": "..."}}`` — a replay reproduces the
failure instead of inventing a response.
"""
from __future__ import annotations

import copy
import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from agentic.approval import action_fingerprint, derive_action_id
from agentic.classify_action import classify_action
from agentic.evidence_store import redact
from agentic.storage import (
    StorageError,
    atomic_write_json,
    default_output_dir,
    ensure_private_dir,
    is_reparse_point,
    now_iso,
)
from core.scope import is_in_scope

RUN_RECORD_VERSION = 1
STATE_VERSION = 1
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")


class ReplayError(RuntimeError):
    """Raised when a replay is refused (unknown run, scope mismatch, ...)."""


class LLMProviderError(RuntimeError):
    """A recorded provider failure, reproduced on replay."""


def agentic_usage_block(profile: Any = None) -> Dict[str, Any]:
    """The ``agentic_usage`` block (docs/AGENTIC_DESIGN.md §E).

    With ``--agentic`` on and no orchestrator (Phase 2) the block exists with
    zeros: a schema placeholder so the Phase 3 orchestrator fills the numbers
    without changing the schema. ``estimated_cost`` is ``null`` until a price
    table is configured — never fabricated. With ``--agentic`` off the block is
    omitted entirely (the report is then byte-identical to v2.1.3).
    """
    return {
        "llm_calls": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "total_tokens": 0,
        "estimated_cost": None,
        "provider": "openai_compatible",
        "model": getattr(profile, "model", None),
    }


def approval_references(decisions: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Small run-record references for the approval decisions (§H.2).

    Each entry keeps only ``step``, ``action_id``, ``decision`` and ``source``.
    The full record (redacted payload, timestamps, operator_response, reason)
    stays in the approval queue — the run record never duplicates it.
    """
    refs: List[Dict[str, Any]] = []
    for entry in decisions or []:
        if not isinstance(entry, dict):
            continue
        refs.append({
            "step": entry.get("step"),
            "action_id": entry.get("action_id"),
            "decision": entry.get("approval_decision", entry.get("decision")),
            "source": entry.get("source"),
        })
    return refs


@dataclass
class RunRecord:
    """One recorded agentic run — ``output/.agentic/runs/<run_id>.json``."""

    run_id: str
    target: str = ""
    scope: List[str] = field(default_factory=list)
    plan: Dict[str, Any] = field(default_factory=dict)
    tool_calls: List[Dict[str, Any]] = field(default_factory=list)
    llm_exchanges: List[Dict[str, Any]] = field(default_factory=list)
    approvals: List[Dict[str, Any]] = field(default_factory=list)
    decisions: List[Dict[str, Any]] = field(default_factory=list)
    stop_reason: Optional[str] = None
    findings_summary: Dict[str, Any] = field(default_factory=dict)
    evidence_refs: List[str] = field(default_factory=list)
    agentic_usage: Dict[str, Any] = field(default_factory=dict)
    created_at: str = ""
    version: int = RUN_RECORD_VERSION

    def to_dict(self) -> Dict[str, Any]:
        """JSON-serialisable document for ``runs/<run_id>.json``."""
        return {
            "version": self.version,
            "run_id": self.run_id,
            "target": self.target,
            "scope": list(self.scope or []),
            "created_at": self.created_at or now_iso(),
            "plan": self.plan or {},
            "tool_calls": list(self.tool_calls or []),
            "llm_exchanges": list(self.llm_exchanges or []),
            "approvals": list(self.approvals or []),
            "decisions": list(self.decisions or []),
            "stop_reason": self.stop_reason,
            "findings_summary": dict(self.findings_summary or {}),
            "evidence_refs": list(self.evidence_refs or []),
            "agentic_usage": dict(self.agentic_usage or {}),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RunRecord":
        """Build a record from a parsed JSON document (tolerant of absent keys)."""
        if not isinstance(data, dict) or not isinstance(data.get("run_id"), str) \
                or not data["run_id"].strip():
            raise ReplayError("run record has no run_id")

        def _list(key: str) -> List[Any]:
            value = data.get(key)
            return list(value) if isinstance(value, list) else []

        def _dict(key: str) -> Dict[str, Any]:
            value = data.get(key)
            return dict(value) if isinstance(value, dict) else {}

        return cls(
            run_id=data["run_id"],
            target=str(data.get("target") or ""),
            scope=[str(s) for s in _list("scope")],
            plan=_dict("plan"),
            tool_calls=_list("tool_calls"),
            llm_exchanges=_list("llm_exchanges"),
            approvals=_list("approvals"),
            decisions=_list("decisions"),
            stop_reason=data.get("stop_reason"),
            findings_summary=_dict("findings_summary"),
            evidence_refs=[str(e) for e in _list("evidence_refs")],
            agentic_usage=_dict("agentic_usage"),
            created_at=str(data.get("created_at") or ""),
        )


def _validate_run_id(run_id: str) -> str:
    if not isinstance(run_id, str) or not _RUN_ID_RE.match(run_id):
        raise ValueError(f"invalid run_id: {run_id!r}")
    return run_id


class RunStore:
    """Reads and writes ``<output>/.agentic/runs/<run_id>.json``."""

    def __init__(self, output_dir: Optional[str] = None) -> None:
        self._output_dir = os.path.abspath(output_dir) if output_dir else default_output_dir()
        self._dir = os.path.join(self._output_dir, ".agentic", "runs")
        try:
            ensure_private_dir(self._output_dir, self._dir)
        except StorageError as exc:
            raise ReplayError(str(exc)) from exc

    @property
    def directory(self) -> str:
        """Absolute path of ``<output>/.agentic/runs``."""
        return self._dir

    def path(self, run_id: str) -> str:
        """Path of the run record for *run_id* (the id is validated)."""
        return os.path.join(self._dir, _validate_run_id(run_id) + ".json")

    def exists(self, run_id: str) -> bool:
        """True when a readable run record exists for *run_id*."""
        try:
            path = self.path(run_id)
        except ValueError:
            return False
        return not is_reparse_point(path) and os.path.isfile(path)

    def save(self, record: RunRecord) -> str:
        """Write *record* atomically (0o600) and return the file path."""
        path = self.path(record.run_id)
        try:
            atomic_write_json(path, record.to_dict())
        except StorageError as exc:
            raise ReplayError(str(exc)) from exc
        return path

    def load(self, run_id: str) -> RunRecord:
        """Load the run record for *run_id* (``ReplayError`` when absent)."""
        path = self.path(run_id)
        if is_reparse_point(path) or not os.path.isfile(path):
            raise ReplayError(f"no recorded run {run_id!r} at {path}")
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError) as exc:
            raise ReplayError(f"cannot read run record {run_id!r}: {exc}") from exc
        if not isinstance(data, dict):
            raise ReplayError(f"run record {run_id!r} is not a JSON object")
        return RunRecord.from_dict(data)


# ── agentic state ledger (separate from output/.automation/state.json) ───────

def state_path(output_dir: Optional[str] = None) -> str:
    """Path of the agentic summary ledger: ``<output>/.agentic/state.json``."""
    base = os.path.abspath(output_dir) if output_dir else default_output_dir()
    return os.path.join(base, ".agentic", "state.json")


def load_state(output_dir: Optional[str] = None) -> Dict[str, Any]:
    """Load the agentic state ledger; a missing or corrupt file is an empty ledger."""
    path = state_path(output_dir)
    if is_reparse_point(path) or not os.path.isfile(path):
        return {"version": STATE_VERSION, "runs": []}
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError):
        return {"version": STATE_VERSION, "runs": []}
    if not isinstance(doc, dict) or not isinstance(doc.get("runs"), list):
        return {"version": STATE_VERSION, "runs": []}
    return doc


def save_state(state: Dict[str, Any], output_dir: Optional[str] = None) -> None:
    """Atomically write the agentic state ledger (0o600)."""
    base = os.path.abspath(output_dir) if output_dir else default_output_dir()
    try:
        ensure_private_dir(base, os.path.join(base, ".agentic"))
        atomic_write_json(state_path(output_dir), state)
    except StorageError as exc:
        raise ReplayError(str(exc)) from exc


def record_run_summary(
    state: Dict[str, Any],
    *,
    run_id: str,
    target: str = "",
    stop_reason: Optional[str] = None,
    findings_count: int = 0,
    verification_summary: Optional[Dict[str, Any]] = None,
    agentic_usage: Optional[Dict[str, Any]] = None,
    timestamp: Optional[str] = None,
) -> Dict[str, Any]:
    """Append one summary line (run_id, timestamp, stop_reason, ...) to the ledger."""
    line = {
        "run_id": run_id,
        "timestamp": timestamp or now_iso(),
        "target": target,
        "stop_reason": stop_reason,
        "findings_count": int(findings_count),
        "verification_summary": dict(verification_summary or {}),
        "agentic_usage": dict(agentic_usage or {}),
    }
    state.setdefault("runs", []).append(line)
    return line


def previous_run(state: Dict[str, Any], target: str) -> Optional[Dict[str, Any]]:
    """The most recent summary line for *target*, or ``None``."""
    for line in reversed(state.get("runs") or []):
        if isinstance(line, dict) and line.get("target") == target:
            return line
    return None


# ── replay (no provider call, no target request) ─────────────────────────────

class ReplayLLMClient:
    """Replays the recorded planner/evaluator exchanges in order, no provider call."""

    def __init__(self, exchanges: Sequence[Dict[str, Any]]) -> None:
        self._exchanges = [dict(x) for x in (exchanges or []) if isinstance(x, dict)]
        self._position = 0
        self.calls = 0

    def complete(self, request: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Return the next recorded response; re-raise a recorded provider failure."""
        if self._position >= len(self._exchanges):
            raise ReplayError("replay ran past the recorded LLM exchanges")
        exchange = self._exchanges[self._position]
        self._position += 1
        self.calls += 1
        error = exchange.get("error")
        if error:
            message = error.get("message") if isinstance(error, dict) else str(error)
            raise LLMProviderError(str(message or "provider error"))
        return copy.deepcopy(exchange.get("response") or {})


class ReplayApprovalGate:
    """Replays the recorded approval decisions without prompting or queue writes."""

    def __init__(self, record: RunRecord) -> None:
        self._run_id = record.run_id
        self._decisions: Dict[str, str] = {}
        for ref in record.approvals or []:
            if not isinstance(ref, dict):
                continue
            aid = ref.get("action_id")
            decision = ref.get("decision")
            if aid and decision:
                self._decisions[str(aid)] = str(decision)
        self._approved: Dict[str, int] = {}
        self.decisions: List[Dict[str, Any]] = []

    def request(self, action: Dict[str, Any]) -> bool:
        """True only for a read-only action or an approved recorded action."""
        tool = str(action.get("tool") or "")
        action_kind = str(action.get("action_kind") or "")
        url = str(action.get("url") or "")
        method = str(action.get("method") or "GET").upper()
        step = action.get("step")
        redacted_payload = redact(action.get("payload")) or ""

        verdict = classify_action(tool, action_kind, url)
        if verdict == "deny":
            self.decisions.append({"step": step, "action_id": None,
                                   "decision": "denied", "source": "policy"})
            return False
        if verdict == "read_only":
            return True

        fingerprint = action_fingerprint(
            self._run_id, tool, action_kind, method, url, redacted_payload)
        attempt = self._approved.get(fingerprint, 0)
        aid = derive_action_id(
            self._run_id, tool, action_kind, method, url, redacted_payload, attempt)
        decision = self._decisions.get(aid)
        approved = decision == "approved"
        if approved:
            self._approved[fingerprint] = attempt + 1
        self.decisions.append({
            "step": step, "action_id": aid,
            "decision": decision or "needs_approval", "source": "replay",
        })
        return approved


@dataclass
class ReplayResult:
    """Everything a replay needs, built from the record without touching the target."""

    run_id: str
    record: RunRecord
    llm_client: ReplayLLMClient
    gate: ReplayApprovalGate

    def summary(self) -> Dict[str, Any]:
        """Small, printable summary of the replayed run."""
        record = self.record
        return {
            "run_id": self.run_id,
            "target": record.target,
            "scope": list(record.scope),
            "stop_reason": record.stop_reason,
            "tool_calls": len(record.tool_calls),
            "llm_exchanges": len(record.llm_exchanges),
            "approvals": len(record.approvals),
            "findings_summary": dict(record.findings_summary),
        }


def revalidate_scope(record: RunRecord, current_scope: Sequence[str]) -> None:
    """Refuse a replay whose recorded scope is outside the CURRENT scope.

    The target set is never widened: the recorded target — and every recorded
    scope entry — must still be inside the scope the operator replays with.
    """
    scope = [s for s in (current_scope or []) if s]
    if not scope:
        raise ReplayError(
            "replay refused: no current scope to validate against "
            "(pass --url for the current target)"
        )
    target = record.target
    if not target:
        raise ReplayError("replay refused: the run record has no target")
    if not is_in_scope(target, scope):
        raise ReplayError(
            f"replay refused: recorded target {target!r} is outside the "
            f"current scope {scope!r}"
        )
    for entry in record.scope or []:
        if not is_in_scope(entry, scope):
            raise ReplayError(
                f"replay refused: recorded scope entry {entry!r} is outside the "
                f"current scope {scope!r}"
            )


def replay(
    run_id: str,
    current_scope: Sequence[str],
    *,
    output_dir: Optional[str] = None,
) -> ReplayResult:
    """Load a recorded run and prepare its replay.

    Reuses the recorded LLM responses and approval decisions; makes no provider
    call and no target request. The scope is revalidated against the CURRENT
    scope before anything is returned (docs/AGENTIC_DESIGN.md §E).
    """
    record = RunStore(output_dir).load(run_id)
    revalidate_scope(record, current_scope)
    return ReplayResult(
        run_id=record.run_id,
        record=record,
        llm_client=ReplayLLMClient(record.llm_exchanges),
        gate=ReplayApprovalGate(record),
    )


def agentic_delta(
    previous: Optional[Dict[str, Any]],
    current: Dict[str, Any],
) -> Dict[str, Any]:
    """The supplementary agentic delta (docs/AGENTIC_DESIGN.md §D).

    ``previous`` is the last agentic state summary line for this target (or
    ``None``). An agentic finding absent from a later run is reported as
    "not observed", never "resolved".
    """
    cur = {
        "findings_count": int(current.get("findings_count", 0)),
        "verification_summary": dict(current.get("verification_summary") or {}),
    }
    if not previous:
        return {
            "available": False,
            "reason": "no previous agentic run for this target",
            "current": cur,
            "absent": "not observed",
        }
    prev_ver = dict(previous.get("verification_summary") or {})
    cur_ver = cur["verification_summary"]
    ver_delta = {
        key: int(cur_ver.get(key, 0)) - int(prev_ver.get(key, 0))
        for key in sorted(set(prev_ver) | set(cur_ver))
    }
    return {
        "available": True,
        "previous_run_id": previous.get("run_id"),
        "previous_timestamp": previous.get("timestamp"),
        "previous_stop_reason": previous.get("stop_reason"),
        "previous": {
            "findings_count": int(previous.get("findings_count", 0)),
            "verification_summary": prev_ver,
        },
        "current": cur,
        "findings_delta": cur["findings_count"] - int(previous.get("findings_count", 0)),
        "verification_delta": ver_delta,
        "absent": "not observed",
    }
