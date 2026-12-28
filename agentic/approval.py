"""Approval gate and per-action approval queue for the agentic plane (Layer 2).

Implements docs/AGENTIC_DESIGN.md §A, §B, §G.3 and §H.2:

* read-only actions run without approval; ``deny`` actions never run;
* a ``state_changing`` action is denied unless the operator approves it live
  (``--agentic-interactive``, literal ``y`` only) or an exact per-action
  decision is recorded in the queue (``--agentic-approve-action``);
* **there is no configuration-based pre-approval** — no patterns, no wildcards,
  no host or path globs. ``--agentic-approve`` does not exist and
  ``agentic.approved_actions`` is rejected by the profile schema;
* admin paths — and every unknown ``(tool, action_kind)`` pair — are denied
  regardless of the interactive answer or of any queue decision;
* an approval is **single-use**: consuming it appends a ``consumed`` record to
  the queue, re-approving a consumed ``action_id`` is an error, and a second
  attempt at the same action gets a new ``action_id``.

The queue is one append-only JSON Lines file per run at
``output/.agentic/approvals/<run_id>.jsonl``::

    {"action_id": "ap-…", "fingerprint": "…", "attempt": 0, "tool": "sqli",
     "action_kind": "post_form", "url": "https://example.test/item",
     "method": "POST", "redacted_payload": "id=1", "expected_effect": "…",
     "reversibility": "reversible", "requested_at": "…",
     "decision": "pending", "decided_at": null,
     "operator_response": null, "reason": null}

``action_id`` is deterministic: ``ap-<sha256(run_id, tool, action_kind, method,
url, redacted_payload)[:16]>`` for the first attempt, and a digest over that
plus the attempt number afterwards. The attempt number is the number of consumed
attempts already recorded for the same action, so a consumed approval can never
be reused by a later attempt.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import threading
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Protocol, TextIO, runtime_checkable

from agentic.classify_action import classify_action, is_admin_path
from agentic.evidence_store import redact
from agentic.storage import (
    StorageError,
    append_jsonl,
    default_output_dir,
    ensure_private_dir,
    is_reparse_point,
    now_iso,
)

PENDING = "pending"
APPROVED = "approved"
DENIED = "denied"
CONSUMED = "consumed"
DECISIONS = (PENDING, APPROVED, DENIED, CONSUMED)

# ``ApprovalDecision.approval_decision`` for a state_changing action that was
# denied because it still needs an approval (docs/AGENTIC_DESIGN.md §G.3).
NEEDS_APPROVAL = "needs_approval"

# Seconds to wait for the interactive answer before denying (§A: timeout = deny).
DEFAULT_PROMPT_TIMEOUT_SECONDS = 30.0

_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_ACTION_ID_RE = re.compile(r"^ap-[0-9a-f]{16}$")


class ApprovalError(RuntimeError):
    """Raised when an approval-queue operation is refused."""


def action_fingerprint(
    run_id: str,
    tool: str,
    action_kind: str,
    method: str,
    url: str,
    redacted_payload: str = "",
) -> str:
    """Stable digest of one action: run id, tool, kind, method, url, payload."""
    parts = [run_id, tool, action_kind, (method or "").upper(), url, redacted_payload or ""]
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()


def derive_action_id(
    run_id: str,
    tool: str,
    action_kind: str,
    method: str,
    url: str,
    redacted_payload: str = "",
    attempt: int = 0,
) -> str:
    """Deterministic ``ap-<16 hex>`` id for one attempt of one action.

    The first attempt is ``ap-<sha256(run_id, tool, action_kind, method, url,
    redacted_payload)[:16]>``. A later attempt (its predecessor was already
    consumed) hashes that digest with the attempt number, so an exhausted
    approval can never be matched again.
    """
    base = action_fingerprint(run_id, tool, action_kind, method, url, redacted_payload)
    if attempt:
        base = hashlib.sha256(f"{base}:{int(attempt)}".encode("utf-8")).hexdigest()
    return "ap-" + base[:16]


class ApprovalQueue:
    """Append-only per-run approval queue (``<output>/.agentic/approvals``)."""

    def __init__(self, run_id: str, *, output_dir: Optional[str] = None) -> None:
        if not isinstance(run_id, str) or not _RUN_ID_RE.match(run_id):
            raise ValueError(f"invalid run_id: {run_id!r}")
        self.run_id = run_id
        self._output_dir = os.path.abspath(output_dir) if output_dir else default_output_dir()
        self._dir = os.path.join(self._output_dir, ".agentic", "approvals")
        self._path = os.path.join(self._dir, run_id + ".jsonl")
        self._lock = threading.Lock()
        try:
            ensure_private_dir(self._output_dir, self._dir)
        except StorageError as exc:
            raise ApprovalError(str(exc)) from exc

    @property
    def path(self) -> str:
        """Absolute path of the queue file."""
        return self._path

    def read_entries(self) -> List[Dict[str, Any]]:
        """Read every queue record (append-only; malformed lines are skipped)."""
        if is_reparse_point(self._path) or not os.path.isfile(self._path):
            return []
        entries: List[Dict[str, Any]] = []
        try:
            with open(self._path, encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(obj, dict):
                        entries.append(obj)
        except OSError:
            return []
        return entries

    def append(self, entry: Dict[str, Any]) -> None:
        """Append one decision record (fsynced, 0o600)."""
        with self._lock:
            try:
                append_jsonl(self._path, entry)
            except StorageError as exc:
                raise ApprovalError(str(exc)) from exc

    def status(self, action_id: str) -> str:
        """Latest decision for *action_id*: pending/approved/denied/consumed/unknown."""
        state = "unknown"
        for entry in self.read_entries():
            if entry.get("action_id") == action_id and entry.get("decision") in DECISIONS:
                state = str(entry["decision"])
        return state

    def get(self, action_id: str) -> Optional[Dict[str, Any]]:
        """The most recent record for *action_id* (or ``None``)."""
        found: Optional[Dict[str, Any]] = None
        for entry in self.read_entries():
            if entry.get("action_id") == action_id:
                found = entry
        return found

    def current_attempt(self, fingerprint: str) -> int:
        """Number of attempts of this action that were already consumed."""
        entries = self.read_entries()
        consumed = {e.get("action_id") for e in entries if e.get("decision") == CONSUMED}
        attempted = {e.get("action_id") for e in entries if e.get("fingerprint") == fingerprint}
        return len(attempted & consumed)

    def approve(self, action_id: str, *, operator: str = "cli") -> Dict[str, Any]:
        """Record an out-of-band approval for exactly *action_id*.

        Per-action only: the id must already exist in the queue as ``pending``.
        Re-approving, approving a denied action, or approving an already
        consumed action is refused (:class:`ApprovalError`) — single-use.
        """
        state = self.status(action_id)
        if state == "unknown":
            raise ApprovalError(f"unknown action_id: {action_id!r}")
        if state == CONSUMED:
            raise ApprovalError(f"action_id already consumed (single-use): {action_id!r}")
        if state == APPROVED:
            raise ApprovalError(f"action_id already approved: {action_id!r}")
        if state == DENIED:
            raise ApprovalError(f"action_id already denied: {action_id!r}")
        entry = dict(self.get(action_id) or {})
        entry.update({
            "action_id": action_id,
            "decision": APPROVED,
            "decided_at": now_iso(),
            "operator_response": operator or "cli",
            "reason": "approved out-of-band",
        })
        self.append(entry)
        return entry

    def consume(self, action_id: str, *, step: object = None) -> Dict[str, Any]:
        """Mark one approved action as consumed (single-use) and return the record."""
        entry = {
            "action_id": action_id,
            "decision": CONSUMED,
            "consumed_at": now_iso(),
            "consumed_by": "unknown" if step is None else f"step:{step}",
        }
        self.append(entry)
        return entry


def approve_action(
    action_id: str, run_id: str, *, output_dir: Optional[str] = None
) -> Dict[str, Any]:
    """Out-of-band approval for one exact action (``--agentic-approve-action``).

    Per-action only: the id must be an existing ``ap-<16 hex>`` queue entry —
    no patterns, wildcards, host or path globs are accepted
    (docs/AGENTIC_DESIGN.md §H.2).
    """
    if not isinstance(action_id, str) or not _ACTION_ID_RE.match(action_id):
        raise ApprovalError(
            f"invalid action_id {action_id!r}: expected ap-<16 hex> "
            "(per-action only; patterns and globs are not accepted)"
        )
    queue = ApprovalQueue(run_id, output_dir=output_dir)
    return queue.approve(action_id)


@runtime_checkable
class ApprovalGate(Protocol):
    """Decides whether one agentic action may run (docs/AGENTIC_DESIGN.md §A)."""

    def request(self, action: Dict[str, Any]) -> bool:
        """True only for a read-only action or an approved state-changing one."""
        ...


@dataclass
class ApprovalDecision:
    """One gate decision, mirrored into the run ledger as ``approval_decision``."""

    action_id: Optional[str]
    tool: str
    action_kind: str
    url: str
    method: str
    approval_decision: str
    reason: str
    source: str
    at: str
    step: Optional[Any] = None

    def as_ledger_entry(self) -> Dict[str, Any]:
        """The run-ledger record for this decision (``approval_decision``)."""
        return {
            "step": self.step,
            "action_id": self.action_id,
            "tool": self.tool,
            "action_kind": self.action_kind,
            "url": self.url,
            "method": self.method,
            "approval_decision": self.approval_decision,
            "reason": self.reason,
            "source": self.source,
            "at": self.at,
        }


class ApprovalController:
    """The approval gate: policy, per-action queue and the interactive prompt.

    ``interactive=False`` (the default, and the only mode with ``--schedule``)
    never prompts: every state-changing action is denied with
    ``approval_decision="needs_approval"`` and a ``pending`` queue record. With
    ``interactive=True`` the request is printed on ``stderr`` and only a literal
    ``y`` (case-insensitive, trimmed) approves; anything else — including a
    timeout — denies (docs/AGENTIC_DESIGN.md §A).
    """

    def __init__(
        self,
        run_id: str,
        *,
        interactive: bool = False,
        output_dir: Optional[str] = None,
        input_fn: Optional[Callable[[], str]] = None,
        output: Optional[TextIO] = None,
        prompt_timeout: Optional[float] = DEFAULT_PROMPT_TIMEOUT_SECONDS,
    ) -> None:
        self.run_id = run_id
        self.interactive = bool(interactive)
        self.queue = ApprovalQueue(run_id, output_dir=output_dir)
        self._input_fn = input_fn
        self._output = output if output is not None else sys.stderr
        self._prompt_timeout = prompt_timeout
        self.decisions: List[ApprovalDecision] = []

    def ledger_entries(self) -> List[Dict[str, Any]]:
        """``approval_decision`` records for every gated action (run ledger)."""
        return [decision.as_ledger_entry() for decision in self.decisions]

    def request(self, action: Dict[str, Any]) -> bool:
        """Decide one action; ``action`` carries tool/action_kind/url/method/payload."""
        tool = str(action.get("tool") or "")
        action_kind = str(action.get("action_kind") or "")
        url = str(action.get("url") or "")
        method = str(action.get("method") or "GET").upper()
        step = action.get("step")
        redacted_payload = redact(action.get("payload")) or ""

        verdict = classify_action(tool, action_kind, url)
        if verdict == "deny":
            # Admin paths and unknown actions are never approvable: neither the
            # prompt nor a queue decision can reach them (§A, §B).
            reason = "admin_path_denied" if is_admin_path(url) else "denied_by_policy"
            self._decide(None, tool, action_kind, url, method, "denied", reason, "policy",
                         step=step)
            return False
        if verdict == "read_only":
            return True

        fingerprint = action_fingerprint(
            self.run_id, tool, action_kind, method, url, redacted_payload)
        attempt = self.queue.current_attempt(fingerprint)
        aid = derive_action_id(
            self.run_id, tool, action_kind, method, url, redacted_payload, attempt)

        state = self.queue.status(aid)
        if state == APPROVED:
            self.queue.consume(aid, step=step)      # single-use
            self._decide(aid, tool, action_kind, url, method,
                         "approved", "queue_approved", "queue", step=step)
            return True
        if state == DENIED:
            self._decide(aid, tool, action_kind, url, method,
                         "denied", "queue_denied", "queue", step=step)
            return False
        if state == PENDING:
            self._decide(aid, tool, action_kind, url, method,
                         NEEDS_APPROVAL, "pending_approval", "queue", step=step)
            return False

        pending: Dict[str, Any] = {
            "action_id": aid,
            "fingerprint": fingerprint,
            "attempt": attempt,
            "tool": tool,
            "action_kind": action_kind,
            "url": url,
            "method": method,
            "redacted_payload": redacted_payload,
            "expected_effect": str(action.get("expected_effect") or ""),
            "reversibility": str(action.get("reversibility") or "unknown"),
            "requested_at": now_iso(),
            "decision": PENDING,
            "decided_at": None,
            "operator_response": None,
            "reason": None,
        }
        self.queue.append(pending)
        if not self.interactive:
            self._decide(aid, tool, action_kind, url, method,
                         NEEDS_APPROVAL, "non_interactive_no_prompt", "non_interactive",
                         step=step)
            return False

        answer = self._prompt(pending)
        if answer is not None and answer.strip().lower() == "y":
            self._record_interactive(pending, APPROVED, "y", "interactive_operator_yes")
            self.queue.consume(aid, step=step)
            self._decide(aid, tool, action_kind, url, method,
                         "approved", "interactive_operator_yes", "interactive", step=step)
            return True
        if answer is None:
            reason, response = "interactive_timeout", None
        else:
            reason, response = "interactive_operator_declined", answer
        self._record_interactive(pending, DENIED, response, reason)
        self._decide(aid, tool, action_kind, url, method, "denied", reason, "interactive",
                     step=step)
        return False

    def _decide(
        self,
        action_id: Optional[str],
        tool: str,
        action_kind: str,
        url: str,
        method: str,
        decision: str,
        reason: str,
        source: str,
        *,
        step: Optional[Any] = None,
    ) -> None:
        self.decisions.append(ApprovalDecision(
            action_id=action_id, tool=tool, action_kind=action_kind, url=url,
            method=method, approval_decision=decision, reason=reason, source=source,
            at=now_iso(), step=step,
        ))

    def _record_interactive(
        self,
        pending: Dict[str, Any],
        decision: str,
        operator_response: Optional[str],
        reason: str,
    ) -> None:
        entry = dict(pending)
        entry.update({
            "decision": decision,
            "decided_at": now_iso(),
            "operator_response": operator_response,
            "reason": reason,
        })
        self.queue.append(entry)

    def _write(self, text: str) -> None:
        try:
            self._output.write(text)
            self._output.flush()
        except (OSError, ValueError):       # pragma: no cover - closed stream
            pass

    def _prompt(self, pending: Dict[str, Any]) -> Optional[str]:
        """Print the request on stderr and read one line; ``None`` on timeout."""
        lines = [
            "",
            "[agentic] approval required for a state-changing action",
            f"  action_id    : {pending['action_id']}",
            f"  tool         : {pending['tool']} ({pending['action_kind']})",
            f"  method       : {pending['method']}",
            f"  url          : {pending['url']}",
            f"  payload      : {pending['redacted_payload']}",
            f"  effect       : {pending['expected_effect']}",
            f"  reversibility: {pending['reversibility']}",
        ]
        self._write("\n".join(lines) + "\n")
        self._write("Approve this action? [y/N] ")
        return self._read_line()

    def _read_line(self) -> Optional[str]:
        """Read one answer line, waiting at most ``prompt_timeout`` seconds."""
        reader = self._input_fn or input
        timeout = self._prompt_timeout
        if timeout is None or timeout <= 0:
            try:
                line = reader()
            except (EOFError, OSError, ValueError):
                return None
            return line if isinstance(line, str) else None
        box: Dict[str, Any] = {}

        def _read() -> None:
            try:
                box["line"] = reader()
            except Exception as exc:        # noqa: BLE001 - reported as a denial
                box["error"] = exc

        worker = threading.Thread(target=_read, name="awptf-approval-prompt", daemon=True)
        worker.start()
        worker.join(timeout)
        if worker.is_alive():
            return None                      # timeout -> deny (§A)
        line = box.get("line")
        return line if isinstance(line, str) else None
