"""Tests for agentic/replay.py — run records, replay, the state ledger, delta."""
import json
import os
import stat
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from agentic.approval import ApprovalController, ApprovalQueue, derive_action_id
from agentic.replay import (LLMProviderError, ReplayApprovalGate, ReplayError,
                            ReplayLLMClient, RunRecord, RunStore, agentic_delta,
                            agentic_usage_block, approval_references, load_state,
                            previous_run, record_run_summary, replay,
                            revalidate_scope, save_state, state_path)

RUN = "run-1"
TARGET = "https://x.test/item"
POST = {"tool": "sqli", "action_kind": "post_form", "url": TARGET, "method": "POST",
        "payload": "id=1", "step": 3}
CREATED = "2026-01-01T00:00:00Z"


def _record(**over):
    base = dict(
        run_id=RUN, target=TARGET, scope=["https://x.test"], created_at=CREATED,
        plan={"goal": "g", "steps": []},
        tool_calls=[{"step": 1, "tool": "headers"}],
        llm_exchanges=[{"kind": "planner", "request": {"goal": "g"},
                        "response": {"steps": []}}],
        approvals=[{"step": 3, "action_id": "ap-" + "0" * 16,
                    "decision": "approved", "source": "queue"}],
        decisions=[], stop_reason="max_steps",
        findings_summary={"total": 1}, evidence_refs=["ev-1"],
        agentic_usage={"llm_calls": 1},
    )
    base.update(over)
    return RunRecord(**base)


def _store(tmp_path):
    return RunStore(output_dir=str(tmp_path))


# ── run record ───────────────────────────────────────────────────────────────

def test_run_record_round_trip(tmp_path):
    store = _store(tmp_path)
    record = _record()
    path = store.save(record)
    assert os.path.isfile(path)
    loaded = store.load(RUN)
    assert loaded.to_dict() == record.to_dict()
    assert loaded.run_id == RUN
    assert loaded.target == TARGET and loaded.scope == ["https://x.test"]
    assert loaded.stop_reason == "max_steps" and loaded.agentic_usage == {"llm_calls": 1}


def test_run_record_has_the_documented_keys(tmp_path):
    store = _store(tmp_path)
    store.save(_record())
    doc = json.loads(open(store.path(RUN), encoding="utf-8").read())
    for key in ("run_id", "plan", "tool_calls", "llm_exchanges", "approvals",
                "decisions", "stop_reason", "findings_summary", "evidence_refs",
                "agentic_usage"):
        assert key in doc
    assert doc["run_id"] == RUN and doc["created_at"] == CREATED


def test_load_missing_run_is_a_clear_error(tmp_path):
    with pytest.raises(ReplayError, match="no recorded run"):
        _store(tmp_path).load("missing")


def test_run_id_traversal_is_rejected(tmp_path):
    store = _store(tmp_path)
    for bad in ("../evil", "a/b", "", "run id"):
        with pytest.raises(ValueError):
            store.path(bad)
    assert store.exists("../evil") is False


def test_run_record_without_a_run_id_is_rejected():
    with pytest.raises(ReplayError):
        RunRecord.from_dict({})


# ── replay: LLM responses and approvals ──────────────────────────────────────

def test_replay_reuses_recorded_llm_responses_without_a_provider():
    exchanges = [
        {"kind": "planner", "request": {"goal": "g"},
         "response": {"steps": [{"tool": "headers"}]}},
        {"kind": "evaluator", "request": {"f": 1}, "response": {"verdict": "confirmed"}},
    ]
    client = ReplayLLMClient(exchanges)
    assert client.complete({"goal": "g"}) == {"steps": [{"tool": "headers"}]}
    assert client.complete({"f": 1}) == {"verdict": "confirmed"}
    assert client.calls == 2
    with pytest.raises(ReplayError, match="past the recorded"):
        client.complete({})


def test_replay_reproduces_a_recorded_provider_failure():
    client = ReplayLLMClient([
        {"kind": "planner", "request": {}, "error": {"message": "upstream 503"}},
    ])
    with pytest.raises(LLMProviderError, match="upstream 503"):
        client.complete({})


def test_replay_gate_reuses_the_recorded_approval_for_the_exact_action():
    aid = derive_action_id(RUN, "sqli", "post_form", "POST", TARGET, "id=1")
    gate = ReplayApprovalGate(_record(approvals=[
        {"step": 3, "action_id": aid, "decision": "approved", "source": "queue"}]))
    assert gate.request(POST) is True
    # a different action, or a second attempt at the same one, is not approved
    assert gate.request(dict(POST, url="https://x.test/other")) is False
    assert gate.request(POST) is False
    assert gate.decisions[-1]["decision"] == "needs_approval"
    assert gate.decisions[-1]["source"] == "replay"


def test_replay_gate_keeps_read_only_allowed_and_admin_denied():
    gate = ReplayApprovalGate(_record())
    assert gate.request({"tool": "sqli", "action_kind": "get_inject", "url": TARGET}) is True
    assert gate.request({"tool": "sqli", "action_kind": "post_form",
                         "url": "https://x.test/wp-admin/x"}) is False
    assert gate.decisions[-1]["source"] == "policy"


# ── replay: scope revalidation ───────────────────────────────────────────────

def test_replay_refuses_on_scope_mismatch(tmp_path):
    _store(tmp_path).save(_record())
    with pytest.raises(ReplayError, match="outside the current scope"):
        replay(RUN, ["https://other.test"], output_dir=str(tmp_path))
    with pytest.raises(ReplayError, match="no current scope"):
        replay(RUN, [], output_dir=str(tmp_path))


def test_replay_refuses_when_a_recorded_scope_entry_is_outside(tmp_path):
    _store(tmp_path).save(_record(scope=["https://x.test", "https://other.test"]))
    with pytest.raises(ReplayError, match="outside the current scope"):
        replay(RUN, ["https://x.test"], output_dir=str(tmp_path))


def test_replay_refuses_a_record_without_a_target(tmp_path):
    _store(tmp_path).save(_record(target=""))
    with pytest.raises(ReplayError, match="no target"):
        replay(RUN, ["https://x.test"], output_dir=str(tmp_path))


def test_replay_returns_the_replay_clients_for_the_current_scope(tmp_path):
    _store(tmp_path).save(_record())
    result = replay(RUN, ["https://x.test"], output_dir=str(tmp_path))
    assert result.run_id == RUN
    assert isinstance(result.llm_client, ReplayLLMClient)
    assert isinstance(result.gate, ReplayApprovalGate)
    summary = result.summary()
    assert summary["tool_calls"] == 1 and summary["llm_exchanges"] == 1
    assert summary["approvals"] == 1 and summary["stop_reason"] == "max_steps"


def test_replay_makes_no_target_request(tmp_path):
    import responses

    _store(tmp_path).save(_record())
    with responses.RequestsMock() as rsps:
        result = replay(RUN, ["https://x.test"], output_dir=str(tmp_path))
        result.llm_client.complete({})
        result.gate.request(POST)
        assert len(rsps.calls) == 0


def test_revalidate_scope_can_be_used_directly():
    record = _record()
    revalidate_scope(record, ["https://x.test"])            # no raise
    with pytest.raises(ReplayError):
        revalidate_scope(record, ["https://other.test"])


# ── agentic state ledger (separate from automation state) ────────────────────

def test_state_ledger_is_one_summary_line_per_run(tmp_path):
    out = str(tmp_path)
    assert load_state(out) == {"version": 1, "runs": []}
    state = load_state(out)
    record_run_summary(
        state, run_id=RUN, target=TARGET, stop_reason="max_steps",
        findings_count=2,
        verification_summary={"confirmed": 1, "suspected": 1, "unverified": 0},
        agentic_usage={"llm_calls": 3},
    )
    save_state(state, out)

    assert os.path.isfile(state_path(out))
    ledger = os.path.join(out, ".agentic", "state.json")
    assert os.path.isfile(ledger)
    assert not os.path.exists(os.path.join(out, ".automation", "state.json"))
    loaded = load_state(out)
    assert len(loaded["runs"]) == 1
    line = loaded["runs"][0]
    assert line["run_id"] == RUN and line["stop_reason"] == "max_steps"
    assert line["findings_count"] == 2 and line["timestamp"].endswith("Z")
    assert line["verification_summary"]["confirmed"] == 1
    assert line["agentic_usage"] == {"llm_calls": 3}


def test_corrupt_state_is_treated_as_empty(tmp_path):
    path = tmp_path / ".agentic" / "state.json"
    path.parent.mkdir(parents=True)
    path.write_text("{not json", encoding="utf-8")
    assert load_state(str(tmp_path)) == {"version": 1, "runs": []}


def test_previous_run_matches_the_target(tmp_path):
    state = load_state(str(tmp_path))
    record_run_summary(state, run_id="run-1", target="https://a.test", timestamp="t1")
    record_run_summary(state, run_id="run-2", target="https://b.test", timestamp="t2")
    assert previous_run(state, "https://a.test")["run_id"] == "run-1"
    assert previous_run(state, "https://b.test")["run_id"] == "run-2"
    assert previous_run(state, "https://c.test") is None


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_state_and_run_files_are_private(tmp_path):
    store = _store(tmp_path)
    path = store.save(_record())
    save_state(load_state(str(tmp_path)), str(tmp_path))
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(tmp_path / ".agentic" / "state.json").st_mode) == 0o600


# ── agentic delta (§D) and the usage block (§E) ──────────────────────────────

def test_agentic_delta_without_a_previous_run():
    delta = agentic_delta(None, {"findings_count": 0, "verification_summary": {}})
    assert delta["available"] is False
    assert delta["absent"] == "not observed"


def test_agentic_delta_is_reported_separately_and_never_resolved():
    prev = {"run_id": "run-1", "timestamp": "t1", "stop_reason": "max_steps",
            "findings_count": 3,
            "verification_summary": {"confirmed": 1, "suspected": 2, "unverified": 0}}
    delta = agentic_delta(prev, {"findings_count": 1,
                                 "verification_summary": {"confirmed": 1, "suspected": 0,
                                                          "unverified": 0}})
    assert delta["available"] is True
    assert delta["previous_run_id"] == "run-1"
    assert delta["findings_delta"] == -2
    assert delta["verification_delta"] == {"confirmed": 0, "suspected": -2, "unverified": 0}
    assert delta["absent"] == "not observed"
    assert "resolved" not in delta


def test_agentic_usage_block_is_zeroed_and_never_fabricates_a_cost():
    block = agentic_usage_block(None)
    assert block == {
        "llm_calls": 0, "prompt_tokens": 0, "completion_tokens": 0,
        "total_tokens": 0, "estimated_cost": None,
        "provider": "openai_compatible", "model": None,
    }


def test_agentic_usage_block_takes_the_model_from_the_profile():
    from agentic.profile import parse_agentic_profile

    block = agentic_usage_block(parse_agentic_profile({"model": "gpt-x"}))
    assert block["model"] == "gpt-x"


# ── hold point 1: approvals in the run record are small references ───────────

def test_approval_references_are_small_refs_not_queue_copies(tmp_path):
    gate = ApprovalController(RUN, output_dir=str(tmp_path))
    action = dict(POST, expected_effect="submits one form POST",
                  reversibility="reversible", payload="password=hunter2")
    assert gate.request(action) is False

    refs = approval_references(gate.ledger_entries())
    assert refs and set(refs[0]) == {"step", "action_id", "decision", "source"}
    assert refs[0]["step"] == 3
    assert refs[0]["decision"] == "needs_approval"
    assert refs[0]["source"] == "non_interactive"

    text = json.dumps(refs)
    for queue_only in ("hunter2", "redacted_payload", "requested_at",
                       "operator_response", "decided_at", "reason"):
        assert queue_only not in text

    # ... while the queue keeps the full record (§H.2)
    entry = ApprovalQueue(RUN, output_dir=str(tmp_path)).read_entries()[0]
    assert entry["redacted_payload"] == "[REDACTED]"
    assert entry["expected_effect"] == "submits one form POST"
