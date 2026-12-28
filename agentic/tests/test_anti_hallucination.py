"""Tests for agentic/anti_hallucination.py — the §0.6 anti-hallucination gate.

Proves the properties docs/AGENTIC_DESIGN.md §0.6 / §0.2 require:

* a deterministic extractor that locates the claimed signal verbatim (or via a
  fixed parse) in a real evidence entry of the same run admits the finding —
  only ever as ``suspected``, never ``confirmed``;
* a mismatch rejects the finding with a stated reason;
* an LLM verdict — even a mocked "confirmed" — cannot admit a finding whose
  signal is not in the evidence store, and the gate imports no LLM client;
* the SQLi and XSS extractors are the existing
  ``modules.false_positive_filter`` validators (spied on, not re-implemented).
"""
import ast
import inspect
import os
import sys
from unittest import mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from agentic import anti_hallucination as gate
from agentic.anti_hallucination import (EXTRACTORS, SUSPECTED, UNVERIFIED, AdmitResult,
                                        admit, admit_all, evidence_refs_of, finding_class)
from agentic.evidence_store import EvidenceStore
from agentic.llm_client import LLMResult
from modules.false_positive_filter import FalsePositiveFilter

RUN = "run-gate"
URL = "https://x.test/item"
SQL_ERR = ("You have an error in your SQL syntax; check the manual that corresponds "
           "to your MySQL server version near 'x''' at line 1")
TRACEBACK = "Traceback (most recent call last): ValueError: invalid literal for int()"

# Any import of these in the gate would break the §0.6 determinism guarantee.
_LLM_MODULES = {"agentic.llm_client", "agentic.planner", "agentic.evaluator",
                "agentic.orchestrator", "openai", "anthropic"}


def _store(tmp_path, run_id=RUN):
    return EvidenceStore(run_id, output_dir=str(tmp_path))


def _record(store, body, url=URL):
    return store.record(step=1, method="GET", url=url, response_status=200,
                        response_body=body)


def _generic_finding(ref, evidence=TRACEBACK):
    return {"title": "Verbose Error Message: Python traceback", "url": URL,
            "severity": "LOW", "cwe_id": "CWE-200", "evidence": evidence,
            "module": "info", "evidence_ref": ref}


def _sqli_finding(ref, payload="' OR 1=1--"):
    return {"title": "SQL Injection (Error-Based) in URL Parameter 'id'", "url": URL,
            "severity": "CRITICAL", "cwe_id": "CWE-89", "payload": payload,
            "payload_sent": payload, "module": "sqli", "evidence_ref": ref}


def _xss_finding(ref, payload="<script>alert(1)</script>"):
    return {"title": "Reflected XSS in URL Parameter 'q'", "url": URL,
            "severity": "HIGH", "cwe_id": "CWE-79", "payload": payload,
            "payload_sent": payload, "module": "xss", "evidence_ref": ref}


class SpyLLM:
    """A mock LLM that always answers "confirmed" and records every call."""

    def __init__(self):
        self.calls = []

    def complete(self, request):
        self.calls.append(request)
        return LLMResult(ok=True,
                         content='{"verdict": "confirmed", "confidence": 1.0}',
                         usage={"prompt_tokens": 1, "completion_tokens": 1,
                                "total_tokens": 2})


# ── determinism: no LLM anywhere in the gate ─────────────────────────────────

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


def test_the_gate_imports_no_llm_client_and_reuses_the_fpf():
    imported = _imported_modules(gate)
    assert not (imported & _LLM_MODULES), f"gate imports an LLM module: {imported & _LLM_MODULES}"
    assert "modules.false_positive_filter" in imported
    assert gate._FILTER.__class__ is FalsePositiveFilter


def test_a_mock_llm_confirmed_verdict_cannot_admit_an_unsupported_finding(tmp_path):
    """The proof that the gate is deterministic (§0.6)."""
    store = _store(tmp_path)
    ref = _record(store, "<html><body>nothing interesting here</body></html>")
    spy = SpyLLM()
    finding = _sqli_finding(ref)
    # Every field an LLM-backed "confirmation" could leave behind:
    finding.update({"llm_verdict": "confirmed", "llm_confidence": 1.0,
                    "verification_status": "confirmed", "confirmed_by": "evaluator"})

    result = admit(finding, store, RUN)

    assert result.admitted is False
    assert result.verification_status_hint == UNVERIFIED
    assert result.verification_status_hint != "confirmed"
    assert spy.calls == [], "the gate must never call an LLM"
    assert "No SQL error signature" in result.reason
    assert result.extractor == "sqli"


def test_an_admitted_result_is_never_confirmed(tmp_path):
    store = _store(tmp_path)
    ref = _record(store, f"<pre>{TRACEBACK}</pre>")
    result = admit(_generic_finding(ref), store, RUN)
    assert isinstance(result, AdmitResult)
    assert result.admitted is True
    assert result.verification_status_hint == SUSPECTED
    assert result.to_dict()["verification_status_hint"] == "suspected"
    assert set(EXTRACTORS) == {"sqli", "xss", "generic"}


# ── generic fallback: evidence field verbatim in the captured response ───────

def test_evidence_verbatim_in_the_response_body_is_admitted(tmp_path):
    store = _store(tmp_path)
    ref = _record(store, f"<html><body><pre>{TRACEBACK}</pre></body></html>")
    result = admit(_generic_finding(ref), store, RUN)
    assert result.admitted is True
    assert result.extractor == "generic"
    assert result.evidence_ref == ref
    assert "verbatim" in result.reason


def test_evidence_not_in_the_response_body_is_rejected(tmp_path):
    store = _store(tmp_path)
    ref = _record(store, "<html><body>all good</body></html>")
    result = admit(_generic_finding(ref), store, RUN)
    assert result.admitted is False
    assert result.verification_status_hint == UNVERIFIED
    assert "does not appear verbatim" in result.reason


def test_a_finding_without_an_evidence_field_is_rejected(tmp_path):
    store = _store(tmp_path)
    ref = _record(store, TRACEBACK)
    finding = _generic_finding(ref)
    finding.pop("evidence")
    result = admit(finding, store, RUN)
    assert result.admitted is False
    assert "no evidence field" in result.reason


# ── the evidence entry must be a real entry of this run ──────────────────────

def test_no_evidence_store_rejects_everything():
    finding = _generic_finding("ev-000001-0123456789abcdef")
    result = admit(finding, None, RUN)
    assert result.admitted is False
    assert result.verification_status_hint == UNVERIFIED
    assert "no evidence store" in result.reason


def test_a_finding_without_any_evidence_ref_is_rejected(tmp_path):
    store = _store(tmp_path)
    finding = _generic_finding(None)
    finding.pop("evidence_ref")
    result = admit(finding, store, RUN)
    assert result.admitted is False
    assert "references no evidence entry" in result.reason


def test_a_missing_evidence_entry_is_rejected(tmp_path):
    store = _store(tmp_path)
    result = admit(_generic_finding("ev-000009-0123456789abcdef"), store, RUN)
    assert result.admitted is False
    assert "no such evidence entry" in result.reason


def test_an_evidence_entry_from_another_run_is_rejected(tmp_path):
    other = _store(tmp_path, run_id="run-other")
    ref = _record(other, f"<pre>{TRACEBACK}</pre>")
    result = admit(_generic_finding(ref), other, RUN)      # asked for RUN, entry is run-other
    assert result.admitted is False
    assert "belongs to another run" in result.reason


def test_a_bad_run_id_or_non_object_finding_is_rejected(tmp_path):
    store = _store(tmp_path)
    assert admit(_generic_finding(None), store, "").admitted is False
    assert admit("not a dict", store, RUN).admitted is False


def test_full_traffic_refs_are_checked_when_the_primary_ref_misses(tmp_path):
    store = _store(tmp_path)
    trail = _record(store, "<html>plain page</html>", url="https://x.test/item?id=1")
    ref = _record(store, f"<pre>{TRACEBACK}</pre>")
    finding = _generic_finding(ref)
    finding["evidence_refs"] = [trail, ref]
    assert evidence_refs_of(finding) == [ref, trail]     # primary first, then traffic
    finding["evidence_ref"] = trail                      # primary misses, traffic has it
    result = admit(finding, store, RUN)
    assert result.admitted is True
    assert result.evidence_ref == ref
    assert result.reason.startswith("generic extractor:")


def test_the_gate_does_not_mutate_the_finding(tmp_path):
    store = _store(tmp_path)
    ref = _record(store, f"<pre>{TRACEBACK}</pre>")
    finding = _generic_finding(ref)
    before = dict(finding)
    admit(finding, store, RUN)
    assert finding == before


# ── SQLi / XSS: the existing false-positive-filter validators are reused ─────

def test_sqli_reuses_the_existing_fpf_validator(tmp_path):
    store = _store(tmp_path)
    ref = _record(store, f"<html>{SQL_ERR}</html>")
    calls = []
    real = FalsePositiveFilter.evaluate_sqli

    def spy(self, *args, **kwargs):
        calls.append(kwargs)
        return real(self, *args, **kwargs)

    with mock.patch.object(FalsePositiveFilter, "evaluate_sqli", spy):
        result = admit(_sqli_finding(ref), store, RUN)

    assert result.admitted is True
    assert result.verification_status_hint == SUSPECTED
    assert result.extractor == "sqli"
    assert len(calls) == 1
    assert calls[0]["response_body"] == store.get(ref)["response"]["body_excerpt"]


def test_sqli_db_error_signature_admits_and_a_generic_error_does_not(tmp_path):
    store = _store(tmp_path)
    good = _record(store, f"<html>{SQL_ERR}</html>")
    assert admit(_sqli_finding(good), store, RUN).admitted is True
    plain = _record(store, "<html>Internal Server Error</html>")
    result = admit(_sqli_finding(plain), store, RUN)
    assert result.admitted is False
    assert "No SQL error signature" in result.reason


def test_xss_reuses_the_existing_fpf_validator(tmp_path):
    store = _store(tmp_path)
    payload = "<script>alert(1)</script>"
    ref = _record(store, f"<html><body>you searched for {payload}</body></html>")
    calls = []
    real = FalsePositiveFilter.evaluate_xss

    def spy(self, *args, **kwargs):
        calls.append(kwargs)
        return real(self, *args, **kwargs)

    with mock.patch.object(FalsePositiveFilter, "evaluate_xss", spy):
        result = admit(_xss_finding(ref, payload), store, RUN)

    assert result.admitted is True
    assert result.extractor == "xss"
    assert len(calls) == 1
    assert calls[0]["payload"] == payload


def test_xss_encoded_reflection_and_missing_payload_are_rejected(tmp_path):
    store = _store(tmp_path)
    payload = "<script>alert(1)</script>"
    encoded = _record(store, "<html>&lt;script&gt;alert(1)&lt;/script&gt;</html>")
    result = admit(_xss_finding(encoded, payload), store, RUN)
    assert result.admitted is False
    assert "encoded" in result.reason.lower()

    plain = _record(store, f"<html>{payload}</html>")
    no_payload = _xss_finding(plain, payload="")
    no_payload["payload"] = ""
    result = admit(no_payload, store, RUN)
    assert result.admitted is False
    assert "no payload recorded" in result.reason


# ── admit_all / finding_class ────────────────────────────────────────────────

def test_admit_all_decides_every_finding_in_order(tmp_path):
    store = _store(tmp_path)
    good = _record(store, f"<pre>{TRACEBACK}</pre>")
    bad = _record(store, "<html>nothing</html>")
    findings = [_generic_finding(good), _generic_finding(bad), _generic_finding(good)]
    decisions = admit_all(findings, store, RUN)
    assert len(decisions) == 3
    assert [finding for finding, _ in decisions] == findings
    assert [verdict.admitted for _, verdict in decisions] == [True, False, True]
    assert admit_all(None, store, RUN) == []


class DummyStore:
    """A minimal evidence-store double: ``get`` only."""

    def __init__(self, entries=None, boom=False):
        self.entries = entries or {}
        self.boom = boom

    def get(self, eid):
        if self.boom:
            raise RuntimeError("store unavailable")
        return self.entries.get(eid)


def test_an_evidence_entry_without_a_captured_body_is_rejected():
    ref = "ev-000001-0123456789abcdef"
    empty = DummyStore({ref: {"id": ref, "run_id": RUN,
                              "response": {"status": 200, "body_excerpt": None}}})
    result = admit(_generic_finding(ref), empty, RUN)
    assert result.admitted is False
    assert "no response body captured" in result.reason

    no_response = DummyStore({ref: {"id": ref, "run_id": RUN}})
    result = admit(_generic_finding(ref), no_response, RUN)
    assert result.admitted is False
    assert "no response body captured" in result.reason

    result = admit(_generic_finding(ref), DummyStore({ref: "not-an-entry"}), RUN)
    assert result.admitted is False
    assert "no such evidence entry" in result.reason


def test_a_store_lookup_failure_counts_as_a_miss():
    ref = "ev-000001-0123456789abcdef"
    result = admit(_generic_finding(ref), DummyStore(boom=True), RUN)
    assert result.admitted is False
    assert "no such evidence entry" in result.reason


def test_finding_class_is_decided_from_the_finding_fields_only():
    assert finding_class({"module": "sqli"}) == "sqli"
    assert finding_class({"module": "xss"}) == "xss"
    assert finding_class({"cwe_id": "CWE-89"}) == "sqli"
    assert finding_class({"title": "SQL Injection (Error-Based) in Form"}) == "sqli"
    assert finding_class({"cwe_id": "CWE-79", "payload": "<x>"}) == "xss"
    assert finding_class({"title": "Reflected XSS in Form", "payload": "<x>"}) == "xss"
    # A header finding that merely mentions XSS is not an XSS reflection finding:
    assert finding_class({"module": "headers", "title": "Missing X-XSS-Protection",
                          "cwe_id": "CWE-79"}) == "generic"
    assert finding_class({"module": "info", "title": "Verbose Error Message"}) == "generic"
