"""
Phase 2 tests: verification-status taxonomy.

Covers the default schema status, the central classifier (deterministic modules
confirmed; others unverified with a reason; FP confirmed/suspected preserved),
counts, and that all three categories appear in every reporter.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import requests

import main
from core.verification import (
    apply_verification_defaults, verification_counts, VERIFICATION_STATUSES,
)
from modules.header_auditor import HeaderAuditor
from reporter import HtmlReporter, MarkdownReporter, JsonReporter


# ── Schema default ────────────────────────────────────────────────────────────

def test_finding_factory_defaults_to_unverified():
    s = HeaderAuditor(session=requests.Session(), target_url="http://t.local")
    f = s._finding(title="x", severity="LOW", description="", evidence="",
                   recommendation="", owasp_id="A05:2021")
    assert f["verification_status"] == "unverified"
    assert f["verification_reason"] == ""
    assert f["source"] == "scanner"


# ── Central classifier ──────────────────────────────────────────────────────

def _f(status="unverified", module="", reason=""):
    return {"title": "t", "type": "t", "severity": "LOW", "url": "u",
            "module": module, "verification_status": status,
            "verification_reason": reason}


def test_deterministic_modules_become_confirmed():
    findings = [_f(module="headers"), _f(module="crypto")]
    apply_verification_defaults(findings)
    assert all(f["verification_status"] == "confirmed" for f in findings)
    assert all(f["verification_reason"] for f in findings)


def test_unknown_module_stays_unverified_with_reason():
    findings = [_f(module="zzz_unclassified")]     # no classifier for this module
    apply_verification_defaults(findings)
    assert findings[0]["verification_status"] == "unverified"
    assert findings[0]["verification_reason"]        # reason filled in


def test_existing_confirmed_is_preserved():
    findings = [_f(status="confirmed", module="sqli", reason="DB error signature")]
    apply_verification_defaults(findings)
    assert findings[0]["verification_status"] == "confirmed"
    assert findings[0]["verification_reason"] == "DB error signature"


def test_existing_suspected_is_preserved_even_for_deterministic_module():
    findings = [_f(status="suspected", module="headers", reason="ambiguous")]
    apply_verification_defaults(findings)
    assert findings[0]["verification_status"] == "suspected"


def test_counts_cover_all_categories():
    findings = [_f(status="confirmed", module="headers"),
                _f(status="suspected", module="sqli"),
                _f(module="zzz_unclassified")]
    apply_verification_defaults(findings)
    counts = verification_counts(findings)
    assert counts == {"confirmed": 1, "suspected": 1, "unverified": 1}
    assert set(counts) == set(VERIFICATION_STATUSES)


# ── post_process guarantees a status on every finding ────────────────────────

def test_post_process_assigns_status_to_every_finding():
    # Distinct type/url so the collector does not dedup them into one.
    findings = [
        {"title": "A", "type": "hdr", "severity": "LOW", "url": "http://t/a",
         "module": "headers"},
        {"title": "B", "type": "crypto", "severity": "LOW", "url": "http://t/b",
         "module": "crypto"},
        {"title": "C", "type": "misc", "severity": "LOW", "url": "http://t/c",
         "module": "zzz_unclassified"},
    ]
    scored, _, summary = main.post_process(findings)
    assert len(scored) == 3
    assert all(f.get("verification_status") in VERIFICATION_STATUSES for f in scored)
    assert summary["verification_counts"]["confirmed"] == 2   # headers + crypto
    assert summary["verification_counts"]["unverified"] == 1  # unclassified module


# ── Reporter integration (all three categories present) ──────────────────────

def _mixed():
    return [
        {"title": "Confirmed finding", "severity": "HIGH", "url": "http://t/",
         "owasp_id": "A05:2021", "verification_status": "confirmed",
         "verification_reason": "deterministic check"},
        {"title": "Suspected finding", "severity": "MEDIUM", "url": "http://t/",
         "owasp_id": "A03:2021", "verification_status": "suspected",
         "verification_reason": "no signature"},
        {"title": "Unverified finding", "severity": "LOW", "url": "http://t/",
         "owasp_id": "A01:2021", "verification_status": "unverified",
         "verification_reason": "no evidence captured"},
    ]


def test_json_report_includes_verification_fields():
    out = JsonReporter().render({"target": "http://t/", "findings": _mixed()})
    data = json.loads(out)
    statuses = {f["verification_status"] for f in data["findings"]}
    assert statuses == {"confirmed", "suspected", "unverified"}
    assert all("verification_reason" in f for f in data["findings"])


def test_markdown_report_has_verification_column_and_counts():
    out = MarkdownReporter().render({"target": "http://t/", "findings": _mixed()})
    assert "| Verification | Count |" in out
    assert "**Verification**" in out            # per-finding row
    for status in ("confirmed", "suspected", "unverified"):
        assert status in out


def test_html_report_shows_verification_badges_and_legend():
    out = HtmlReporter().render({"target": "http://t/", "findings": _mixed()})
    assert "Verification:" in out
    assert "1 confirmed" in out and "1 suspected" in out and "1 unverified" in out
    assert 'data-verification="confirmed"' in out


def test_html_report_escapes_verification_reason():
    findings = [{"title": "x", "severity": "LOW", "url": "http://t/",
                 "owasp_id": "", "verification_status": "suspected",
                 "verification_reason": '<img src=x onerror=alert(1)>'}]
    out = HtmlReporter().render({"target": "http://t/", "findings": findings})
    assert "<img src=x onerror=alert(1)>" not in out
    assert "&lt;img" in out
