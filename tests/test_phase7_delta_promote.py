"""
Phase 7 follow-up: --delta detects a verification_status change across runs,
not only new/resolved keys.

End-to-end, no network. A suspected finding is imported via --import-report so
no live module runs. Run 1 (heuristic only) leaves it `suspected`. Run 2 runs
with --llm-promote, with the LLM provider stubbed to return a high-confidence
true_positive, so the SAME finding is promoted to `confirmed`. The delta of run 2
against run 1 must report that finding as verification_changed — never unchanged.

This makes the paper's "heuristic-only vs. +promotion" comparison automatic
rather than a manual diff of two reports.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest

import main
from core.llm_verifier import LLMVerifier as _RealLLMVerifier
from reporter import JsonReporter

# Stable identity across both runs: (type, normalised url, parameter) must match
# so the delta treats the change as a status change, not new+resolved.
SUSPECTED_FINDING = {
    "title": "Reflected XSS",
    "type": "cross site scripting",
    "severity": "HIGH",
    "url": "http://delta-lab.invalid/app?q=1",
    "parameter": "q",
    "owasp_id": "A03:2021",
    "cwe_id": "CWE-79",
    "verification_status": "suspected",
    "verification_reason": "payload reflected in response",
}


@pytest.fixture
def import_fixture(tmp_path):
    p = tmp_path / "prior.json"
    JsonReporter().save({"target": "http://delta-lab.invalid/app",
                         "findings": [dict(SUSPECTED_FINDING)]}, str(p))
    return str(p)


def _args(import_path, out_base, promote):
    argv = ["-u", "http://delta-lab.invalid/app",
            "--import-report", import_path, "--delta", "-o", out_base]
    if promote:
        argv.append("--llm-promote")
    a = main.build_parser().parse_args(argv)
    a.modules = []            # no live modules -> no network; findings come from import
    return a


def _promoting_llm_factory():
    """A drop-in for main.LLMVerifier: builds the REAL verifier wired to a stub
    provider that returns a high-confidence true_positive verdict. The real
    _maybe_promote() logic runs — nothing about promotion is re-implemented here."""
    def fake_post(url, headers, body, timeout):
        content = json.dumps({"verdict": "true_positive", "confidence": 0.95,
                              "reasoning": "stubbed provider"})
        return 200, json.dumps({"choices": [{"message": {"content": content}}]})

    def factory(config, logger=None, **_kw):
        config.base_url = "http://llm.invalid"          # satisfy available()
        config.api_key_env = "LLM_VERIFY_API_KEY"
        return _RealLLMVerifier(config, http_post=fake_post, logger=logger)
    return factory


def test_delta_reports_llm_promotion_as_verification_change(tmp_path, import_fixture,
                                                            monkeypatch):
    # Keep every report + the ledger inside tmp_path (no repo/output pollution).
    monkeypatch.setattr(main, "_output_dir", lambda: str(tmp_path))
    monkeypatch.setenv("LLM_VERIFY_API_KEY", "stub-key")
    monkeypatch.setattr(main, "LLMVerifier", _promoting_llm_factory())

    # Run 1: heuristic only — the imported finding stays suspected.
    rc1 = main.run_scan(_args(import_fixture, str(tmp_path / "run1"), promote=False))
    with open(tmp_path / "run1.json", encoding="utf-8") as fh:
        run1 = json.load(fh)
    assert [f["verification_status"] for f in run1["findings"]] == ["suspected"]
    assert rc1 in (0, 1)                      # exit code irrelevant here

    # Run 2: with --llm-promote the SAME finding is promoted to confirmed.
    res2 = main.run_scan(_args(import_fixture, str(tmp_path / "run2"), promote=True),
                         collect=True)
    assert [f["verification_status"] for f in res2["findings"]] == ["confirmed"]

    delta = res2["delta"]
    assert delta["counts"]["verification_changed"] == 1
    assert delta["counts"]["unchanged"] == 0
    assert delta["counts"]["new"] == 0 and delta["counts"]["resolved"] == 0
    entry = delta["verification_changed"][0]
    assert entry["previous_verification_status"] == "suspected"
    assert entry["verification_status"] == "confirmed"
