"""
Phase 2.2 tests: per-module classification of already-captured evidence.

Each classifier reads only recorded fields (title/cwe/captured response) — no
requests, no probes. Carve-outs (BAC sensitive-content markers, API BOLA
cross-subject proof) are asserted to stay `suspected` with a stated reason.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest

from core.verification import (
    classify_info, classify_ssrf, classify_auth, classify_bac,
    classify_api, classify_ai, apply_verification_defaults, MODULE_CLASSIFIERS,
)


def _f(title, module, **kw):
    d = {"title": title, "type": title, "module": module, "cwe_id": "",
         "verification_status": "unverified", "verification_reason": ""}
    d.update(kw)
    return d


# ── info ─────────────────────────────────────────────────────────────────────

def test_info_exposed_file_confirmed():
    assert classify_info(_f("Sensitive File Exposed: /.env", "info"))[0] == "confirmed"


def test_info_restricted_path_suspected():
    assert classify_info(_f("Sensitive Path Exists (Access Restricted): /admin", "info"))[0] == "suspected"


# ── ssrf ─────────────────────────────────────────────────────────────────────

def test_ssrf_signature_confirmed():
    assert classify_ssrf(_f("Server-Side Request Forgery (SSRF) - Parameter 'url'", "ssrf"))[0] == "confirmed"


def test_ssrf_anomaly_suspected():
    assert classify_ssrf(_f("Potential SSRF - Anomalous Response for Parameter 'url'", "ssrf"))[0] == "suspected"


# ── auth ─────────────────────────────────────────────────────────────────────

def test_auth_default_creds_confirmed():
    assert classify_auth(_f("Default Credentials Accepted: 'admin' / 'admin'", "auth"))[0] == "confirmed"


def test_auth_lockout_and_jwt_suspected():
    assert classify_auth(_f("No Account Lockout / Rate Limiting on Login Endpoint", "auth"))[0] == "suspected"
    assert classify_auth(_f("JWT 'none' Algorithm Accepted", "auth"))[0] == "suspected"


# ── bac (carve-out: confirmed only for traversal) ────────────────────────────

def test_bac_path_traversal_confirmed():
    status, _ = classify_bac(_f("Path Traversal (Directory Traversal) Detected", "bac", cwe_id="CWE-22"))
    assert status == "confirmed"


def test_bac_idor_and_forced_browse_suspected_with_carveout_reason():
    for title in ("Potential IDOR on Parameter 'id'", "Sensitive Path Exposed (No Auth): /admin"):
        status, reason = classify_bac(_f(title, "bac"))
        assert status == "suspected"
        assert "out of scope" in reason.lower()


# ── api (carve-out: BOLA suspected) ──────────────────────────────────────────

def test_api_cors_verbose_noauth_docs_confirmed():
    assert classify_api(_f("API8:2023 - CORS Wildcard with Credentials", "api"))[0] == "confirmed"
    assert classify_api(_f("API8:2023 - Verbose Error / Stack Trace Exposed", "api"))[0] == "confirmed"
    assert classify_api(_f("API2:2023 - API Endpoint Accessible Without Authentication", "api"))[0] == "confirmed"
    assert classify_api(_f("API9:2023 - API Documentation Exposed: /swagger.json", "api"))[0] == "confirmed"


def test_api_bola_suspected_with_carveout_reason():
    status, reason = classify_api(_f("API1:2023 - Broken Object Level Authorization (BOLA)", "api"))
    assert status == "suspected" and "out of scope" in reason.lower()


def test_api_rate_limit_suspected():
    assert classify_api(_f("API4:2023 - No Rate Limiting Detected on API Endpoint", "api"))[0] == "suspected"


# ── ai ───────────────────────────────────────────────────────────────────────

def test_ai_injection_and_echo_confirmed():
    assert classify_ai(_f("LLM01:2025 - Prompt Injection Vulnerability Detected", "ai"))[0] == "confirmed"
    assert classify_ai(_f("LLM02:2025 - AI Output Echoed Without Sanitisation", "ai"))[0] == "confirmed"


def test_ai_artifact_exposed_confirmed():
    assert classify_ai(_f("LLM10:2025 - Model / Training Artifact Exposed: /model.bin", "ai"))[0] == "confirmed"


def test_ai_model_dos_suspected():
    assert classify_ai(_f("LLM04:2025 - No Input Token Limit / Potential Model DoS", "ai"))[0] == "suspected"


# ── integration through apply_verification_defaults ──────────────────────────

def test_apply_defaults_routes_to_module_classifiers():
    findings = [
        _f("Sensitive File Exposed: /.env", "info"),
        _f("Potential SSRF - Anomalous Response", "ssrf"),
        _f("Default Credentials Accepted: 'admin' / 'admin'", "auth"),
    ]
    apply_verification_defaults(findings)
    assert [f["verification_status"] for f in findings] == ["confirmed", "suspected", "confirmed"]
    assert all(f["verification_reason"] for f in findings)


def test_fp_set_status_is_not_overridden_by_classifier():
    # A SQLi finding already marked suspected by the FP filter must be preserved.
    f = _f("SQL Injection", "sqli", verification_status="suspected",
           verification_reason="HTTP 500 without a DB error signature")
    apply_verification_defaults([f])
    assert f["verification_status"] == "suspected"
    assert "500" in f["verification_reason"]


def test_all_six_modules_have_classifiers():
    assert set(MODULE_CLASSIFIERS) == {"info", "ssrf", "auth", "bac", "api", "ai"}


# ── Reproducible per-module distribution (the paper's Phase 2.2 table) ────────

def _corpus():
    def g(title, module, **kw):
        d = {"title": title, "type": title, "module": module, "cwe_id": "",
             "verification_status": "unverified", "verification_reason": ""}
        d.update(kw)
        return d
    return {
        "bac": [g("Path Traversal (Directory Traversal) Detected", "bac", cwe_id="CWE-22"),
                g("Potential IDOR on Parameter 'id'", "bac"),
                g("Sensitive Path Exposed (No Auth): /admin", "bac"),
                g("HTTP Method Override Bypasses Access Control", "bac")],
        "ssrf": [g("Server-Side Request Forgery (SSRF) - Parameter 'url'", "ssrf"),
                 g("SSRF via Header Injection ('X-Forwarded-For')", "ssrf"),
                 g("Potential SSRF - Anomalous Response for Parameter 'url'", "ssrf")],
        "auth": [g("Default Credentials Accepted: 'admin' / 'admin'", "auth"),
                 g("No Account Lockout / Rate Limiting on Login Endpoint", "auth"),
                 g("JWT 'none' Algorithm Accepted - Signature Bypass", "auth"),
                 g("JWT Missing 'exp' Claim - Token Never Expires", "auth"),
                 g("Password Reset Token Exposed in URL", "auth")],
        "api": [g("API1:2023 - Broken Object Level Authorization (BOLA)", "api"),
                g("API2:2023 - API Endpoint Accessible Without Authentication", "api"),
                g("API4:2023 - No Rate Limiting Detected on API Endpoint", "api"),
                g("API8:2023 - CORS Wildcard with Credentials", "api"),
                g("API8:2023 - Verbose Error / Stack Trace Exposed", "api"),
                g("API9:2023 - API Documentation Exposed: /swagger.json", "api")],
        "ai": [g("LLM01:2025 - Prompt Injection Vulnerability Detected", "ai"),
               g("LLM02:2025 - AI Output Echoed Without Sanitisation", "ai"),
               g("LLM04:2025 - No Input Token Limit / Potential Model DoS", "ai"),
               g("LLM06:2025 - AI Sensitive Information Disclosure", "ai"),
               g("LLM07:2025 - AI Plugin / Tool Definition Exposed: /api/plugin", "ai"),
               g("LLM10:2025 - Model / Training Artifact Exposed: /model.bin", "ai"),
               g("AI Platform / Model Version Disclosed in Header: X-Model", "ai")],
    }


def test_representative_per_module_distribution():
    from core.verification import verification_counts
    corpus = _corpus()
    for items in corpus.values():
        apply_verification_defaults(items)
    expected = {   # (confirmed, suspected, unverified)
        "bac":  (1, 3, 0),
        "ssrf": (2, 1, 0),
        "auth": (1, 4, 0),
        "api":  (4, 2, 0),
        "ai":   (5, 2, 0),
    }
    for module, (c, s, u) in expected.items():
        counts = verification_counts(corpus[module])
        assert (counts["confirmed"], counts["suspected"], counts["unverified"]) == (c, s, u), \
            f"{module}: {counts}"
    # No finding type in this corpus is left unverified after Phase 2.2.
    assert sum(verification_counts(v)["unverified"] for v in corpus.values()) == 0
