"""
Phase 1 tests: response-context capture + false-positive verification pipeline.

Covers: attach_response_context schema/truncation/header allowlist, internal-key
stripping before serialization, FP filter confirmation vs. suspected downgrade
(never silently dropped), and the end-to-end post_process ordering.
All HTTP is mocked with `responses`.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import responses as rmock
import requests

import main
from modules.sql_injection import SQLiScanner
from modules.xss_scanner import XSSScanner, XSS_MARKER
from modules.false_positive_filter import FalsePositiveFilter
from core.result_collector import strip_internal_fields
from utils.config import load_config

TARGET = "http://ctx.local"


def _scanner():
    return SQLiScanner(session=requests.Session(), target_url=TARGET, verbose=False)


# ── attach_response_context ──────────────────────────────────────────────────

class _FakeResp:
    def __init__(self, status=200, headers=None, text=""):
        self.status_code = status
        self.headers = headers or {}
        self.text = text


def test_attach_populates_schema_fields():
    s = _scanner()
    f = s._finding(title="x", severity="HIGH", description="", evidence="",
                   recommendation="", owasp_id="A03:2021", payload="' OR 1=1--")
    resp = _FakeResp(500, {"Content-Type": "text/html", "Server": "nginx",
                           "Set-Cookie": "secret=1"}, "boom")
    out = s.attach_response_context(f, resp, "' OR 1=1--")
    assert out is f                                   # returns the finding
    assert f["response_status"] == 500
    assert f["response_body_excerpt"] == "boom"
    assert f["_response_body_full"] == "boom"
    assert f["payload_sent"] == "' OR 1=1--"


def test_attach_header_allowlist_excludes_sensitive_headers():
    s = _scanner()
    f = s._finding(title="x", severity="LOW", description="", evidence="",
                   recommendation="", owasp_id="A03:2021")
    resp = _FakeResp(200, {"Content-Type": "text/html", "Set-Cookie": "sid=abc",
                           "Authorization": "Bearer t"}, "ok")
    s.attach_response_context(f, resp, None)
    assert set(f["response_headers"]) <= {"Content-Type", "Content-Length",
                                          "Location", "Server"}
    assert "Set-Cookie" not in f["response_headers"]
    assert "Authorization" not in f["response_headers"]


def test_attach_truncates_to_config_caps():
    s = _scanner()
    caps_body, caps_excerpt = s._fp_caps()
    f = s._finding(title="x", severity="LOW", description="", evidence="",
                   recommendation="", owasp_id="A03:2021")
    big = "A" * (caps_body + 5000)
    s.attach_response_context(f, _FakeResp(200, {}, big), None)
    assert len(f["_response_body_full"]) == caps_body
    assert len(f["response_body_excerpt"]) == caps_excerpt


def test_attach_handles_none_finding():
    s = _scanner()
    assert s.attach_response_context(None, _FakeResp(), None) is None


# ── Internal-key stripping ───────────────────────────────────────────────────

def test_strip_internal_fields_removes_underscore_keys():
    findings = [{"title": "t", "_response_body_full": "SECRET BODY",
                 "response_body_excerpt": "ok", "url": "u"}]
    strip_internal_fields(findings)
    assert "_response_body_full" not in findings[0]
    assert findings[0]["response_body_excerpt"] == "ok"   # public field kept


def test_internal_body_never_serialized():
    findings = [{"title": "t", "_response_body_full": "SHOULD NOT LEAK",
                 "response_body_excerpt": "safe excerpt"}]
    strip_internal_fields(findings)
    assert "SHOULD NOT LEAK" not in json.dumps(findings)


# ── FP filter: context path labels, never drops ──────────────────────────────

def _finding(vtype, body, payload="' OR 1=1--", status=200):
    return {
        "title": f"{vtype} issue", "type": vtype, "severity": "HIGH",
        "url": TARGET, "payload": payload, "payload_sent": payload,
        "response_status": status, "_response_body_full": body,
        "response_body_excerpt": body[:4096],
    }


def test_sqli_signature_confirms():
    flt = FalsePositiveFilter()
    f = _finding("sqli", "You have an error in your SQL syntax near ''")
    confirmed, filtered = flt.filter_findings([f])
    assert filtered == []
    assert confirmed[0]["verification_status"] == "confirmed"


def test_sqli_500_without_signature_downgraded_not_dropped():
    flt = FalsePositiveFilter()
    f = _finding("sqli", "<html>Internal Server Error</html>", status=500)
    confirmed, filtered = flt.filter_findings([f])
    assert filtered == []                      # NOT dropped
    assert len(confirmed) == 1
    assert confirmed[0]["verification_status"] == "suspected"
    assert "500" in confirmed[0]["verification_reason"]


def test_xss_unencoded_reflection_confirms():
    flt = FalsePositiveFilter()
    payload = f'<script>alert("{XSS_MARKER}")</script>'
    f = _finding("xss", f"<html><body>{payload}</body></html>", payload=payload)
    confirmed, filtered = flt.filter_findings([f])
    assert filtered == []
    assert confirmed[0]["verification_status"] == "confirmed"


def test_xss_entity_encoded_downgraded_not_dropped():
    flt = FalsePositiveFilter()
    payload = "<script>alert(1)</script>"
    body = "<html>&lt;script&gt;alert(1)&lt;/script&gt;</html>"
    f = _finding("xss", body, payload=payload)
    confirmed, filtered = flt.filter_findings([f])
    assert filtered == []                      # kept, not silently dropped
    assert confirmed[0]["verification_status"] == "suspected"


def test_finding_without_context_is_untouched():
    flt = FalsePositiveFilter()
    f = {"title": "sqli issue", "type": "sqli", "severity": "HIGH",
         "url": TARGET, "payload": "'"}
    confirmed, filtered = flt.filter_findings([f])
    assert confirmed == [f] and filtered == []
    assert "verification_status" not in f       # nothing to verify against


def test_use_response_context_false_is_inert():
    flt = FalsePositiveFilter()
    f = _finding("sqli", "You have an error in your SQL syntax")
    confirmed, _ = flt.filter_findings([f], use_response_context=False)
    assert "verification_status" not in confirmed[0]


# ── post_process ordering + stripping (end to end on dicts) ──────────────────

def test_post_process_runs_fp_after_collection():
    cfg = load_config()
    findings = [_finding("sqli", "You have an error in your SQL syntax near ''")]
    scored, chains, summary = main.post_process(findings, fp_config=cfg)
    assert len(scored) == 1
    assert scored[0]["verification_status"] == "confirmed"
    assert "_response_body_full" in scored[0]          # not stripped yet
    strip_internal_fields(scored)
    assert "_response_body_full" not in scored[0]      # stripped before reporters
    # The public excerpt legitimately keeps (capped) response text; only the
    # internal full body is removed. No underscore-prefixed key survives.
    assert not any(k.startswith("_") for k in scored[0])
    json.dumps(scored)                                 # still serializable


def test_post_process_without_fp_config_skips_fp_confirmation():
    # Phase 2 still guarantees a status, but without fp_config the FP filter
    # does not run, so a SQLi finding is NOT confirmed — it stays unverified.
    findings = [_finding("sqli", "You have an error in your SQL syntax")]
    scored, _, _ = main.post_process(findings)          # no fp_config
    assert scored[0]["verification_status"] == "unverified"


# ── Module integration: SQLi/XSS actually attach context in a mocked scan ────

@rmock.activate
def test_sqli_module_attaches_context_on_finding():
    rmock.add(rmock.GET, f"{TARGET}/search",
              body="You have an error in your sql syntax near ''", status=500)
    s = SQLiScanner(session=requests.Session(), target_url=TARGET, verbose=False)
    s.scan_url_params([{"url": f"{TARGET}/search?q=1", "param_name": "q",
                        "original_value": "1"}])
    assert s.findings
    assert s.findings[0].get("_response_body_full") is not None
    assert s.findings[0].get("response_status") == 500


@rmock.activate
def test_xss_module_attaches_context_on_finding():
    payload = f'<script>alert("{XSS_MARKER}")</script>'
    rmock.add(rmock.GET, f"{TARGET}/page",
              body=f"<html>{payload}</html>", status=200)
    s = XSSScanner(session=requests.Session(), target_url=TARGET, verbose=False)
    s.scan_url_params([{"url": f"{TARGET}/page?q=x", "param_name": "q",
                        "original_value": "x"}])
    assert s.findings
    assert s.findings[0].get("response_body_excerpt") is not None
    assert s.findings[0].get("payload_sent")
