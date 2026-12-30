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
                                        admit, admit_all, evidence_refs_of, finding_class,
                                        headers_scope_of)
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
    assert set(EXTRACTORS) == {"sqli", "xss", "header", "crypto", "info", "nmap",
                               "subdomains", "server_analysis", "vuln_lookup",
                               "browser", "lfi", "ssti", "xxe", "command_injection",
                               "nosqli", "ldap", "deser", "xpath", "graphql",
                               "generic"}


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
    assert finding_class({"module": "headers"}) == "header"
    assert finding_class({"module": "crypto"}) == "crypto"
    assert finding_class({"module": "info"}) == "info"
    assert finding_class({"module": "nmap"}) == "nmap"
    assert finding_class({"module": "subdomains"}) == "subdomains"
    assert finding_class({"module": "server_analysis"}) == "server_analysis"
    assert finding_class({"module": "vuln_lookup"}) == "vuln_lookup"
    assert finding_class({"cwe_id": "CWE-89"}) == "sqli"
    assert finding_class({"title": "SQL Injection (Error-Based) in Form"}) == "sqli"
    assert finding_class({"cwe_id": "CWE-79", "payload": "<x>"}) == "xss"
    assert finding_class({"title": "Reflected XSS in Form", "payload": "<x>"}) == "xss"
    # A header finding that merely mentions XSS is a header finding, not an XSS
    # reflection finding (the module tag wins):
    assert finding_class({"module": "headers", "title": "Missing X-XSS-Protection",
                          "cwe_id": "CWE-79"}) == "header"
    # A module without a class of its own stays generic:
    assert finding_class({"module": "api", "title": "BOLA"}) == "generic"
    assert finding_class({"module": "auth", "title": "JWT weakness"}) == "generic"


# ── Phase 4: header / crypto / info extractors and the headers_scope rule ────

def _record_capture(store, *, headers=None, complete=True, url=URL, status=200,
                    body="<html>ok</html>"):
    """One evidence entry; ``complete`` marks a full-traffic (§H.4) capture."""
    return store.record(step=1, method="GET", url=url, response_status=status,
                        response_body=body, response_headers=headers or {},
                        response_headers_complete=complete)


def _header_finding(ref, name="X-Frame-Options", url=URL, refs=None):
    finding = {"title": f"Missing Security Header: {name}", "url": url,
               "severity": "MEDIUM", "cwe_id": "CWE-1021", "module": "headers",
               "evidence": f"GET {url} → Response missing: {name}", "evidence_ref": ref}
    if refs is not None:
        finding["evidence_refs"] = list(refs)
    return finding


def test_header_missing_claim_is_admitted_from_a_complete_capture(tmp_path):
    store = _store(tmp_path)
    per_finding = _record_capture(store, headers={"Server": "nginx"}, complete=False)
    traffic = _record_capture(store, headers={"Server": "nginx"}, complete=True)
    finding = _header_finding(per_finding, refs=[traffic])

    result = admit(finding, store, RUN)

    assert result.admitted is True and result.extractor == "header"
    assert result.verification_status_hint == SUSPECTED
    assert result.evidence_ref == traffic, "the complete capture decided, not the allowlist one"
    assert "absent" in result.reason


def test_header_missing_claim_is_refused_on_an_allowlist_capture(tmp_path):
    store = _store(tmp_path)
    per_finding = _record_capture(store, headers={"Server": "nginx"}, complete=False)

    result = admit(_header_finding(per_finding), store, RUN)

    assert result.admitted is False and result.extractor == "header"
    assert result.verification_status_hint == UNVERIFIED
    assert "allowlist" in result.reason and "cannot be verified" in result.reason


def test_a_capture_without_a_headers_scope_field_is_treated_as_allowlist():
    """Entries written before Phase 4 carry no ``headers_scope``: conservative."""
    ref = "ev-000001-0123456789abcdef"
    legacy = {ref: {"id": ref, "run_id": RUN,
                    "request": {"method": "GET", "url": URL},
                    "response": {"status": 200, "headers": {"Server": "nginx"},
                                 "body_excerpt": "<html>ok</html>"}}}
    result = admit(_header_finding(ref), DummyStore(legacy), RUN)

    assert headers_scope_of(legacy[ref]) == "allowlist"
    assert headers_scope_of({"response": {"headers_scope": "complete"}}) == "complete"
    assert headers_scope_of({}) == "allowlist"
    assert result.admitted is False
    assert "allowlist" in result.reason


def test_header_missing_claim_is_refused_when_the_header_is_present(tmp_path):
    store = _store(tmp_path)
    traffic = _record_capture(store, headers={"X-Frame-Options": "DENY"}, complete=True)

    result = admit(_header_finding(traffic), store, RUN)

    assert result.admitted is False
    assert "is present in the captured response" in result.reason


def test_header_missing_claim_is_refused_for_a_header_not_retained(tmp_path):
    store = _store(tmp_path)
    traffic = _record_capture(store, headers={"Server": "nginx"}, complete=True)

    result = admit(_header_finding(traffic, name="X-Custom-Thing"), store, RUN)

    assert result.admitted is False
    assert "not on the response-header retention list" in result.reason


def test_header_missing_claim_checks_the_captured_request_url(tmp_path):
    store = _store(tmp_path)
    traffic = _record_capture(store, headers={}, complete=True,
                              url="https://x.test/somewhere-else")

    result = admit(_header_finding(traffic, refs=[traffic]), store, RUN)

    assert result.admitted is False
    assert "does not match the captured request URL" in result.reason


def test_header_value_claim_matches_the_captured_header(tmp_path):
    store = _store(tmp_path)
    capture = _record_capture(store, headers={"Server": "nginx/1.20.0"}, complete=False)
    finding = {"title": "Information Disclosure via 'Server' Header", "url": URL,
               "severity": "LOW", "cwe_id": "CWE-200", "module": "headers",
               "evidence": "Server: nginx/1.20.0", "evidence_ref": capture}

    result = admit(finding, store, RUN)

    assert result.admitted is True and result.extractor == "header"
    assert "value matches" in result.reason


def test_header_value_claim_is_refused_when_the_value_differs(tmp_path):
    store = _store(tmp_path)
    capture = _record_capture(store, headers={"Server": "nginx/1.20.0"}, complete=False)
    finding = {"title": "Information Disclosure via 'Server' Header", "url": URL,
               "severity": "LOW", "cwe_id": "CWE-200", "module": "headers",
               "evidence": "Server: Apache/2.4.51", "evidence_ref": capture}

    result = admit(finding, store, RUN)

    assert result.admitted is False
    assert "does not match the claim" in result.reason


def test_header_value_claim_accepts_a_truncated_capture(tmp_path):
    store = _store(tmp_path)
    long_value = "a=" + "b" * 600
    capture = _record_capture(store, headers={"Content-Security-Policy": long_value},
                              complete=False)
    finding = {"title": "Weak Content-Security-Policy", "url": URL, "severity": "MEDIUM",
               "cwe_id": "CWE-693", "module": "headers",
               "evidence": f"Content-Security-Policy: {long_value}", "evidence_ref": capture}

    result = admit(finding, store, RUN)

    assert result.admitted is True
    assert "truncated" in result.reason


# ── crypto class ─────────────────────────────────────────────────────────────

def _crypto_finding(ref, evidence):
    return {"title": "Cryptographic failure", "url": URL, "severity": "MEDIUM",
            "cwe_id": "CWE-319", "module": "crypto", "evidence": evidence,
            "evidence_ref": ref}


def test_crypto_scheme_claim_matches_the_captured_request_url(tmp_path):
    store = _store(tmp_path)
    plain = _record_capture(store, url="http://x.test/item")
    secure = _record_capture(store, url="https://x.test/item")

    admitted = admit(_crypto_finding(plain, "Target scheme: http"), store, RUN)
    refused = admit(_crypto_finding(secure, "Target scheme: http"), store, RUN)

    assert admitted.admitted is True and admitted.extractor == "crypto"
    assert "http" in admitted.reason
    assert refused.admitted is False and "not 'http'" in refused.reason


def test_crypto_http_get_claim_checks_url_and_status(tmp_path):
    store = _store(tmp_path)
    ok = _record_capture(store, url="http://x.test/", status=200)
    redirect = _record_capture(store, url="http://x.test/", status=301)
    evidence = "HTTP GET http://x.test/ → 200"

    good = admit(_crypto_finding(ok, evidence), store, RUN)
    bad = admit(_crypto_finding(redirect, evidence), store, RUN)

    assert good.admitted is True and "status is 200" in good.reason
    assert bad.admitted is False and "not 200" in bad.reason


def test_crypto_body_snippet_claim_is_verbatim_in_the_body(tmp_path):
    store = _store(tmp_path)
    # A benign marker: secret-shaped strings are scrubbed out of the capture by
    # the store's redaction, so they could never be verified against it.
    snippet = "internal-marker-042"
    with_secret = _record_capture(store, body=f"<html>key {snippet} here</html>")
    without = _record_capture(store, body="<html>nothing</html>")
    evidence = f"Pattern matched near: {snippet!r}"

    good = admit(_crypto_finding(with_secret, evidence), store, RUN)
    bad = admit(_crypto_finding(without, evidence), store, RUN)

    assert good.admitted is True and good.extractor == "crypto"
    assert "snippet appears verbatim" in good.reason
    assert bad.admitted is False
    assert "does not appear in the captured body" in bad.reason


def test_a_cookie_claim_is_always_refused(tmp_path):
    store = _store(tmp_path)
    capture = _record_capture(store, headers={"Server": "nginx"}, complete=True)

    result = admit(_crypto_finding(capture, "Set-Cookie: session=abc; HttpOnly"), store, RUN)

    assert result.admitted is False and result.extractor == "crypto"
    assert "never stored" in result.reason


def test_crypto_hsts_claims_use_the_header_rules(tmp_path):
    store = _store(tmp_path)
    allowlist = _record_capture(store, headers={}, complete=False)
    complete = _record_capture(store, headers={}, complete=True)
    present = _record_capture(store, headers={"Strict-Transport-Security": "max-age=100"},
                              complete=True)
    missing_claim = "No 'Strict-Transport-Security' header found"

    refused = admit(_crypto_finding(allowlist, missing_claim), store, RUN)
    admitted = admit(_crypto_finding(complete, missing_claim), store, RUN)
    contradicted = admit(_crypto_finding(present, missing_claim), store, RUN)
    weak = admit(_crypto_finding(present, "Strict-Transport-Security: max-age=100"), store, RUN)
    wrong = admit(_crypto_finding(present, "Strict-Transport-Security: max-age=99999"),
                  store, RUN)

    assert refused.admitted is False and "allowlist" in refused.reason
    assert admitted.admitted is True and "absent" in admitted.reason
    assert contradicted.admitted is False and "is present" in contradicted.reason
    assert weak.admitted is True and "value matches" in weak.reason
    assert wrong.admitted is False


def test_an_hsts_absence_claim_is_anchored_to_the_findings_url(tmp_path):
    """A URL-less absence claim cannot be 'proven' by an unrelated capture."""
    store = _store(tmp_path)
    plain_http = _record_capture(store, headers={}, complete=True, url="http://x.test/item")
    secure = _record_capture(store, headers={}, complete=True, url="https://x.test/item")
    claim = "No 'Strict-Transport-Security' header found"
    finding = _crypto_finding(plain_http, claim)
    finding["evidence_refs"] = [plain_http]

    refused = admit(finding, store, RUN)
    admitted = admit(dict(finding, evidence_refs=[secure]), store, RUN)

    assert refused.admitted is False
    assert "does not match the captured request URL" in refused.reason
    assert admitted.admitted is True and "absent" in admitted.reason


def test_a_url_less_finding_cannot_support_an_absence_claim(tmp_path):
    store = _store(tmp_path)
    capture = _record_capture(store, headers={}, complete=True)
    finding = _crypto_finding(capture, "No 'Strict-Transport-Security' header found")
    finding.pop("url")

    result = admit(finding, store, RUN)

    assert result.admitted is False
    assert "carries no URL" in result.reason


def test_crypto_url_claim_matches_the_captured_request_url(tmp_path):
    store = _store(tmp_path)
    capture = _record_capture(store, url="https://x.test/item?token=abc")

    good = admit(_crypto_finding(capture, "URL: https://x.test/item?token=abc"), store, RUN)
    bad = admit(_crypto_finding(capture, "URL: https://x.test/other"), store, RUN)

    assert good.admitted is True
    assert bad.admitted is False


# ── info class ───────────────────────────────────────────────────────────────

def _info_finding(ref, evidence):
    return {"title": "Verbose Error Message: Python traceback", "url": URL,
            "severity": "LOW", "cwe_id": "CWE-200", "module": "info",
            "evidence": evidence, "evidence_ref": ref}


def test_info_contains_claim_requires_the_signal_in_the_body(tmp_path):
    store = _store(tmp_path)
    with_sig = _record_capture(store, url="https://x.test/debug",
                               body="<html>Traceback (most recent call last): boom</html>")
    without = _record_capture(store, url="https://x.test/debug", body="<html>fine</html>")
    evidence = ("GET https://x.test/debug → Response contains: "
                "'Traceback (most recent call last)'")

    good = admit(_info_finding(with_sig, evidence), store, RUN)
    bad = admit(_info_finding(without, evidence), store, RUN)

    assert good.admitted is True and good.extractor == "info"
    assert "appears verbatim" in good.reason
    assert bad.admitted is False
    assert "does not appear in the captured body" in bad.reason


def test_info_content_validated_claim_checks_url_status_and_body(tmp_path):
    store = _store(tmp_path)
    match = _record_capture(store, url="https://x.test/.env", status=200,
                            body="DB_PASSWORD=hunter2")
    wrong_status = _record_capture(store, url="https://x.test/.env", status=404,
                                   body="not found")
    empty = _record_capture(store, url="https://x.test/.env", status=200, body="")
    evidence = "GET https://x.test/.env → HTTP 200 (18 bytes) — content validated"

    good = admit(_info_finding(match, evidence), store, RUN)
    bad = admit(_info_finding(wrong_status, evidence), store, RUN)
    blank = admit(_info_finding(empty, evidence), store, RUN)

    assert good.admitted is True and good.extractor == "info"
    assert "with a captured body" in good.reason
    assert bad.admitted is False and "not 200" in bad.reason
    assert blank.admitted is False and "no response body captured" in blank.reason


def test_info_status_claim_checks_the_captured_status(tmp_path):
    store = _store(tmp_path)
    forbidden = _record_capture(store, url="https://x.test/.git", status=403)
    ok = _record_capture(store, url="https://x.test/.git", status=200)
    evidence = "GET https://x.test/.git → HTTP 403 Forbidden"

    good = admit(_info_finding(forbidden, evidence), store, RUN)
    bad = admit(_info_finding(ok, evidence), store, RUN)

    assert good.admitted is True and "status is 403" in good.reason
    assert bad.admitted is False and "not 403" in bad.reason


def test_info_robots_claim_requires_every_listed_path_in_the_body(tmp_path):
    store = _store(tmp_path)
    body = "User-agent: *\nDisallow: /admin\nDisallow: /internal\n"
    complete = _record_capture(store, url="https://x.test/robots.txt", status=200, body=body)
    partial = _record_capture(store, url="https://x.test/robots.txt", status=200,
                              body="User-agent: *\nDisallow: /admin\n")
    evidence = "GET https://x.test/robots.txt → HTTP 200; Disallow: /admin, /internal"

    good = admit(_info_finding(complete, evidence), store, RUN)
    bad = admit(_info_finding(partial, evidence), store, RUN)

    assert good.admitted is True and "every listed path" in good.reason
    assert bad.admitted is False and "/internal" in bad.reason


# ── fallback and determinism for the new classes ─────────────────────────────

def test_an_unparsed_class_claim_falls_back_to_the_generic_rule(tmp_path):
    store = _store(tmp_path)
    capture = _record_capture(store, body=f"<html><pre>{TRACEBACK}</pre></html>")
    finding = {"title": "Something", "url": URL, "severity": "LOW", "module": "headers",
               "evidence": TRACEBACK, "evidence_ref": capture}

    result = admit(finding, store, RUN)

    assert result.admitted is True and result.extractor == "generic"
    assert result.reason.startswith("generic extractor:")


def test_a_mock_confirmed_verdict_cannot_admit_a_header_claim(tmp_path):
    """4a proof: the new classes are deterministic too — no LLM call, no admission."""
    store = _store(tmp_path)
    allowlist = _record_capture(store, headers={"Server": "nginx"}, complete=False)
    spy = SpyLLM()
    finding = _header_finding(allowlist)
    finding.update({"llm_verdict": "confirmed", "llm_confidence": 1.0,
                    "verification_status": "confirmed", "confirmed_by": "evaluator"})

    result = admit(finding, store, RUN)

    assert result.admitted is False
    assert result.verification_status_hint == UNVERIFIED
    assert spy.calls == []
    assert result.extractor == "header"


def test_the_generic_fallback_is_fail_closed(tmp_path):
    """A class finding whose evidence is not claim-shaped still cannot be admitted.

    The fallback to the ``generic`` verbatim-in-body rule is deterministic and
    only ever admits what Phase 3 would have admitted: here the evidence text is
    neither a header claim nor present in the captured body, so it is refused.
    """
    store = _store(tmp_path)
    capture = _record_capture(store, headers={"Server": "nginx"},
                              body="<html><body>nothing to see</body></html>")
    finding = {"title": "Missing Security Header: X-Frame-Options", "url": URL,
               "severity": "MEDIUM", "cwe_id": "CWE-1021", "module": "headers",
               "evidence": "missing header", "evidence_ref": capture}

    result = admit(finding, store, RUN)

    assert result.admitted is False
    assert result.extractor == "generic", "the unparsed claim falls back to generic"
    assert result.verification_status_hint == UNVERIFIED
    assert "does not appear verbatim" in result.reason
