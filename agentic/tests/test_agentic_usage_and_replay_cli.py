"""CLI tests: the agentic_usage block (§E), the agentic delta (§D), --agentic-replay."""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import main as awptf_main
from agentic.replay import (RunRecord, RunStore, agentic_usage_block,
                            load_state, record_run_summary, save_state)

RUN = "run-1"
TARGET = "https://x.test"


def _args(**kw):
    base = dict(url=TARGET, modules=["headers"], json=True, output=None,
                agentic=False, agentic_profile=None, agentic_max_steps=None,
                agentic_replay=None, automation=None, verbose=False, threads=1,
                delta=False, markdown=False, sarif=False)
    base.update(kw)
    return argparse.Namespace(**base)


def _write_output(tmp_path, monkeypatch, args, **kw):
    monkeypatch.setattr(awptf_main, "_output_dir", lambda: str(tmp_path))
    awptf_main._write_output([], args, base=str(tmp_path / "scan"), **kw)
    return json.loads((tmp_path / "scan.json").read_text(encoding="utf-8"))


def test_agentic_report_keys_are_absent_when_agentic_is_off(tmp_path, monkeypatch):
    data = _write_output(tmp_path, monkeypatch, _args())
    assert "agentic_usage" not in data
    assert "agentic_delta" not in data


def test_agentic_usage_is_zeroed_not_omitted_when_agentic_is_on(tmp_path, monkeypatch):
    args = _args(agentic=True)
    data = _write_output(tmp_path, monkeypatch, args,
                         agentic_usage=agentic_usage_block(None))
    assert data["agentic_usage"] == {
        "llm_calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0,
        "estimated_cost": None, "provider": "openai_compatible", "model": None,
    }
    assert "agentic_delta" not in data


def test_sarif_carries_agentic_usage_only_when_present():
    from reporter import SarifReporter

    payload = {"target": TARGET, "findings": [], "agentic_usage": agentic_usage_block(None)}
    doc = json.loads(SarifReporter().render(payload))
    assert doc["runs"][0]["properties"]["agenticUsage"] == payload["agentic_usage"]

    plain = json.loads(SarifReporter().render({"target": TARGET, "findings": []}))
    assert "agenticUsage" not in (plain["runs"][0].get("properties") or {})


def test_agentic_delta_reads_the_agentic_state_ledger(tmp_path, monkeypatch):
    monkeypatch.setattr(awptf_main, "_output_dir", lambda: str(tmp_path))
    state = load_state(str(tmp_path))
    record_run_summary(
        state, run_id="run-1", target=TARGET, stop_reason="max_steps",
        findings_count=2,
        verification_summary={"confirmed": 1, "suspected": 1, "unverified": 0})
    save_state(state, str(tmp_path))

    delta = awptf_main._compute_agentic_delta(_args(), [])
    assert delta["available"] is True
    assert delta["previous_run_id"] == "run-1"
    assert delta["findings_delta"] == -2
    assert delta["absent"] == "not observed"


def test_agentic_delta_without_a_previous_run(tmp_path, monkeypatch):
    monkeypatch.setattr(awptf_main, "_output_dir", lambda: str(tmp_path))
    delta = awptf_main._compute_agentic_delta(_args(), [])
    assert delta["available"] is False


def _record(tmp_path, run_id=RUN, target=TARGET, scope=None):
    RunStore(str(tmp_path)).save(RunRecord(
        run_id=run_id, target=target, scope=scope or ["https://x.test"],
        created_at="2026-01-01T00:00:00Z"))


def _run_main(argv, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["awptf"] + argv)
    return awptf_main.main()


def test_replay_cli_accepts_a_matching_scope(tmp_path, monkeypatch):
    _record(tmp_path)
    monkeypatch.setattr(awptf_main, "_output_dir", lambda: str(tmp_path))
    assert _run_main(["--agentic", "--agentic-replay", RUN, "--url", TARGET + "/"],
                     monkeypatch) == 0


def test_replay_cli_refuses_a_scope_mismatch(tmp_path, monkeypatch):
    _record(tmp_path)
    monkeypatch.setattr(awptf_main, "_output_dir", lambda: str(tmp_path))
    assert _run_main(["--agentic", "--agentic-replay", RUN, "--url", "https://other.test"],
                     monkeypatch) == 2


def test_replay_cli_refuses_without_a_current_scope(tmp_path, monkeypatch):
    _record(tmp_path)
    monkeypatch.setattr(awptf_main, "_output_dir", lambda: str(tmp_path))
    # --automation is absent and --url is not given -> no current scope
    assert _run_main(["--agentic", "--agentic-replay", RUN], monkeypatch) == 2


def test_replay_cli_refuses_an_unknown_run(tmp_path, monkeypatch):
    monkeypatch.setattr(awptf_main, "_output_dir", lambda: str(tmp_path))
    assert _run_main(["--agentic", "--agentic-replay", "missing", "--url", TARGET],
                     monkeypatch) == 2
