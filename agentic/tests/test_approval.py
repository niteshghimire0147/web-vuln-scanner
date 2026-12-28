"""Tests for agentic/approval.py — approval gate + H.2 per-action queue.

docs/AGENTIC_DESIGN.md §A, §G.3, §H.2:
  * non-interactive default denies state_changing and records needs_approval;
  * interactive accepts the literal "y" only (anything else / timeout denies);
  * admin paths are always denied, even with "y" or a queue approval;
  * the queue is append-only, per-action, single-use (consumed), and has no
    pattern / wildcard / glob mechanism.
"""
import io
import json
import os
import stat
import sys
import time

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from agentic.approval import (APPROVED, CONSUMED, DENIED, NEEDS_APPROVAL, PENDING,
                              ApprovalController, ApprovalError, ApprovalGate,
                              ApprovalQueue, action_fingerprint, approve_action,
                              derive_action_id)

RUN = "run-1"
POST = {"tool": "sqli", "action_kind": "post_form", "url": "https://x.test/item",
        "method": "POST", "payload": "id=1",
        "expected_effect": "submits one form POST", "reversibility": "reversible",
        "step": 4}
READ_ONLY = {"tool": "sqli", "action_kind": "get_inject",
             "url": "https://x.test/item", "method": "GET", "payload": "id=1"}
ADMIN = {"tool": "sqli", "action_kind": "post_form", "url": "https://x.test/wp-admin/x",
         "method": "POST", "payload": "id=1"}


def _gate(tmp_path, **kw):
    kw.setdefault("output_dir", str(tmp_path))
    return ApprovalController(RUN, **kw)


def _queue(tmp_path, run_id=RUN):
    return ApprovalQueue(run_id, output_dir=str(tmp_path))


def _lines(tmp_path, run_id=RUN):
    path = tmp_path / ".agentic" / "approvals" / f"{run_id}.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()]


# ── classification-driven decisions ──────────────────────────────────────────

def test_read_only_runs_without_approval_or_queue_entry(tmp_path):
    gate = _gate(tmp_path)
    assert gate.request(READ_ONLY) is True
    assert gate.decisions == []                 # read-only actions are not gated
    assert _queue(tmp_path).read_entries() == []


def test_non_interactive_denies_state_changing_and_records_needs_approval(tmp_path):
    gate = _gate(tmp_path)
    assert isinstance(gate, ApprovalGate)
    assert gate.request(POST) is False

    decision = gate.decisions[-1]
    assert decision.approval_decision == NEEDS_APPROVAL
    assert decision.reason == "non_interactive_no_prompt"
    assert decision.source == "non_interactive"
    assert gate.ledger_entries()[-1]["approval_decision"] == NEEDS_APPROVAL

    entries = _queue(tmp_path).read_entries()
    assert len(entries) == 1 and entries[0]["decision"] == PENDING
    assert entries[0]["tool"] == "sqli" and entries[0]["action_kind"] == "post_form"
    assert entries[0]["url"] == POST["url"] and entries[0]["method"] == "POST"
    assert entries[0]["decided_at"] is None and entries[0]["operator_response"] is None


def test_non_interactive_never_prompts(tmp_path):
    calls = []
    gate = _gate(tmp_path, input_fn=lambda: calls.append("x") or "y")
    assert gate.request(POST) is False
    assert calls == []


def test_unknown_action_is_denied_by_policy(tmp_path):
    gate = _gate(tmp_path)
    action = {"tool": "sqli", "action_kind": "not_a_kind", "url": "https://x.test/"}
    assert gate.request(action) is False
    assert gate.decisions[-1].approval_decision == "denied"
    assert gate.decisions[-1].reason == "denied_by_policy"
    assert gate.decisions[-1].action_id is None
    assert _queue(tmp_path).read_entries() == []


def test_admin_path_is_always_denied_even_with_interactive_y(tmp_path):
    out = io.StringIO()
    gate = _gate(tmp_path, interactive=True, input_fn=lambda: "y", output=out)
    assert gate.request(ADMIN) is False
    assert gate.decisions[-1].approval_decision == "denied"
    assert gate.decisions[-1].reason == "admin_path_denied"
    assert _queue(tmp_path).read_entries() == []
    assert out.getvalue() == ""                  # never prompted for admin paths


def test_admin_path_is_denied_even_when_the_queue_approved_it(tmp_path):
    # Simulate an operator having approved an admin action out-of-band.
    payload = "id=1"
    fp = action_fingerprint(RUN, "sqli", "post_form", "POST", ADMIN["url"], payload)
    aid = derive_action_id(RUN, "sqli", "post_form", "POST", ADMIN["url"], payload)
    queue = _queue(tmp_path)
    queue.append({"action_id": aid, "fingerprint": fp, "tool": "sqli",
                  "action_kind": "post_form", "url": ADMIN["url"], "method": "POST",
                  "redacted_payload": payload, "decision": PENDING})
    queue.approve(aid)
    assert queue.status(aid) == APPROVED

    gate = _gate(tmp_path, interactive=True, input_fn=lambda: "y", output=io.StringIO())
    assert gate.request(ADMIN) is False
    assert gate.decisions[-1].reason == "admin_path_denied"
    assert queue.status(aid) == APPROVED          # the approval was never consumed


# ── interactive prompt ───────────────────────────────────────────────────────

@pytest.mark.parametrize("answer,approved", [
    ("y", True), ("Y", True), (" y ", True),
    ("yes", False), ("n", False), ("", False), ("yy", False), ("1", False),
])
def test_interactive_accepts_only_the_literal_y(tmp_path, answer, approved):
    gate = _gate(tmp_path, interactive=True, input_fn=lambda: answer,
                 output=io.StringIO())
    assert gate.request(POST) is approved
    decision = gate.decisions[-1]
    assert decision.approval_decision == ("approved" if approved else "denied")
    assert decision.source == "interactive"


def test_interactive_timeout_denies(tmp_path):
    gate = _gate(tmp_path, interactive=True, input_fn=lambda: time.sleep(5),
                 output=io.StringIO(), prompt_timeout=0.05)
    started = time.time()
    assert gate.request(POST) is False
    assert time.time() - started < 2.0
    assert gate.decisions[-1].reason == "interactive_timeout"
    entries = _lines(tmp_path)
    assert [e["decision"] for e in entries] == [PENDING, DENIED]


def test_prompt_lists_the_required_fields_and_redacts_the_payload(tmp_path):
    out = io.StringIO()
    action = dict(POST, payload="password=hunter2&id=1")
    gate = _gate(tmp_path, interactive=True, input_fn=lambda: "n", output=out)
    assert gate.request(action) is False
    prompt = out.getvalue()
    for needle in ("sqli", "post_form", "https://x.test/item", "POST",
                   "submits one form POST", "reversible", "[REDACTED]"):
        assert needle in prompt
    assert "hunter2" not in prompt
    assert "hunter2" not in json.dumps(_lines(tmp_path))
    assert _lines(tmp_path)[0]["redacted_payload"] == "[REDACTED]"


# ── H.2 approval queue ───────────────────────────────────────────────────────

def test_action_id_is_deterministic_and_attempt_specific():
    aid = derive_action_id(RUN, "sqli", "post_form", "POST", "https://x.test/item", "id=1")
    assert aid == derive_action_id(RUN, "sqli", "post_form", "post", "https://x.test/item", "id=1")
    assert aid.startswith("ap-") and len(aid) == 19
    assert derive_action_id(RUN, "sqli", "post_form", "POST", "https://x.test/item", "id=1", 1) != aid
    assert derive_action_id("other", "sqli", "post_form", "POST", "https://x.test/item", "id=1") != aid
    fp = action_fingerprint(RUN, "sqli", "post_form", "POST", "https://x.test/item", "id=1")
    assert fp == action_fingerprint(RUN, "sqli", "post_form", "post", "https://x.test/item", "id=1")


def test_out_of_band_approval_is_consumed_exactly_once(tmp_path):
    gate = _gate(tmp_path)                                # non-interactive
    assert gate.request(POST) is False
    aid = _queue(tmp_path).read_entries()[0]["action_id"]
    assert aid == derive_action_id(RUN, "sqli", "post_form", "POST", POST["url"], "id=1")

    approve_action(aid, RUN, output_dir=str(tmp_path))
    queue = _queue(tmp_path)
    assert queue.status(aid) == APPROVED

    assert gate.request(POST) is True                     # executor re-reads the queue
    assert gate.decisions[-1].approval_decision == "approved"
    assert gate.decisions[-1].source == "queue"
    assert queue.status(aid) == CONSUMED

    entries = queue.read_entries()
    assert [e["decision"] for e in entries] == [PENDING, APPROVED, CONSUMED]
    assert entries[-1]["consumed_at"] and entries[-1]["consumed_by"] == "step:4"


def test_approval_is_per_action_and_never_a_pattern(tmp_path):
    gate = _gate(tmp_path)
    gate.request(POST)
    aid = _queue(tmp_path).read_entries()[0]["action_id"]
    approve_action(aid, RUN, output_dir=str(tmp_path))

    other = dict(POST, url="https://x.test/other")
    assert gate.request(other) is False
    assert gate.decisions[-1].approval_decision == NEEDS_APPROVAL
    ids = {e["action_id"] for e in _queue(tmp_path).read_entries()}
    assert len(ids) == 2 and aid in ids


def test_second_attempt_gets_a_new_action_id_and_needs_approval_again(tmp_path):
    gate = _gate(tmp_path)
    gate.request(POST)
    first = _queue(tmp_path).read_entries()[0]["action_id"]
    approve_action(first, RUN, output_dir=str(tmp_path))
    assert gate.request(POST) is True
    assert _queue(tmp_path).status(first) == CONSUMED

    # The same action is requested again: new attempt, new id, no old approval.
    assert gate.request(POST) is False
    second = _queue(tmp_path).read_entries()[-1]["action_id"]
    assert second != first
    assert _queue(tmp_path).status(second) == PENDING
    assert gate.decisions[-1].approval_decision == NEEDS_APPROVAL


def test_reapproval_of_a_consumed_id_is_an_error_not_a_no_op(tmp_path):
    gate = _gate(tmp_path)
    gate.request(POST)
    first = _queue(tmp_path).read_entries()[0]["action_id"]
    approve_action(first, RUN, output_dir=str(tmp_path))
    assert gate.request(POST) is True
    before = _lines(tmp_path)
    with pytest.raises(ApprovalError, match="consumed"):
        approve_action(first, RUN, output_dir=str(tmp_path))
    assert _lines(tmp_path) == before                     # nothing was appended
    assert _queue(tmp_path).status(first) == CONSUMED


def test_approving_a_missing_approved_or_denied_action_is_refused(tmp_path):
    gate = _gate(tmp_path)
    gate.request(POST)
    aid = _queue(tmp_path).read_entries()[0]["action_id"]
    with pytest.raises(ApprovalError, match="unknown"):
        approve_action("ap-" + "0" * 16, RUN, output_dir=str(tmp_path))
    approve_action(aid, RUN, output_dir=str(tmp_path))
    with pytest.raises(ApprovalError, match="already approved"):
        approve_action(aid, RUN, output_dir=str(tmp_path))

    gate2 = ApprovalController(RUN, interactive=True, input_fn=lambda: "n",
                               output=io.StringIO(), output_dir=str(tmp_path))
    assert gate2.request(dict(POST, url="https://x.test/declined")) is False
    other_id = _lines(tmp_path)[-1]["action_id"]
    assert _queue(tmp_path).status(other_id) == DENIED
    with pytest.raises(ApprovalError, match="denied"):
        approve_action(other_id, RUN, output_dir=str(tmp_path))


@pytest.mark.parametrize("bad", ["*", "ap-*", "*.gov", "https://x.test/item", "ap-1234",
                                 "AP-0123456789abcdef", "", "ap-0123456789abcdef; rm -rf /"])
def test_approve_action_rejects_patterns_and_globs(tmp_path, bad):
    with pytest.raises(ApprovalError):
        approve_action(bad, RUN, output_dir=str(tmp_path))


def test_queue_is_append_only_and_validates_the_run_id(tmp_path):
    gate = _gate(tmp_path)
    gate.request(POST)
    approve_action(_lines(tmp_path)[0]["action_id"], RUN, output_dir=str(tmp_path))
    assert len(_lines(tmp_path)) == 2
    for bad in ("../evil", "a/b", "", "run id"):
        with pytest.raises(ValueError):
            ApprovalQueue(bad, output_dir=str(tmp_path))


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_queue_files_are_private(tmp_path):
    gate = _gate(tmp_path)
    gate.request(POST)
    path = tmp_path / ".agentic" / "approvals" / f"{RUN}.jsonl"
    assert stat.S_IMODE(os.stat(path.parent).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
