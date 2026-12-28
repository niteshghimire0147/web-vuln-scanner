"""
Tests for the post-scan pipeline: CVSS scoring, result collection/dedup,
MITRE mapping, attack-chain correlation, TLS session settings and reporters.
"""
import os
import sys
from argparse import Namespace

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import responses as resp_mock
import requests

from core.cvss import select_preset, score_finding
from core.result_collector import ResultCollector
from utils.mitre import classify, get_dict
from reporter import HtmlReporter, MarkdownReporter, JsonReporter
from modules.cryptographic_failures import CryptographicFailuresScanner
import main


def _f(title, severity="MEDIUM", cwe="", url="http://t.local/", **kw):
    d = {
        "title": title, "severity": severity, "cwe_id": cwe, "url": url,
        "description": "", "evidence": "", "recommendation": "",
        "owasp_id": "", "parameter": "", "payload": "",
    }
    d.update(kw)
    return d


# ── CVSS preset selection ─────────────────────────────────────────────────────

def test_cvss_cwe_takes_precedence_over_keywords():
    preset, source = select_preset(_f("Header issue", cwe="CWE-89"))
    assert (preset, source) == ("sqli_critical", "cwe")


def test_cvss_keyword_used_when_no_cwe():
    preset, source = select_preset(_f("Reflected XSS in Form"))
    assert (preset, source) == ("xss_reflected", "keyword")


def test_cvss_missing_header_not_scored_as_hsts():
    """Previously every 'header' finding received the HSTS preset."""
    preset, _ = select_preset(_f("Missing Security Header: X-Content-Type-Options"))
    assert preset == "missing_header"


def test_cvss_api_finding_not_forced_to_bola():
    """Previously any title containing 'api' was scored as BOLA."""
    preset, source = select_preset(_f("API Version Exposed", severity="LOW"))
    assert preset != "api_bola"


def test_cvss_severity_fallback_for_unknown_types():
    preset, source = select_preset(_f("Something Unusual", severity="HIGH"))
    assert (preset, source) == ("generic_high", "severity")


def test_cvss_info_fallback_scores_zero():
    f = score_finding(_f("Something Unusual", severity="INFORMATIONAL"))
    assert f["cvss"]["cvss_score"] == 0.0


def test_score_finding_records_preset_and_source():
    f = score_finding(_f("SQL Injection (Error-Based)", cwe="CWE-89", severity="CRITICAL"))
    assert f["cvss"]["preset"] == "sqli_critical"
    assert f["cvss"]["source"] == "cwe"
    assert f["cvss"]["cvss_score"] >= 9.0
    assert f["cvss"]["vector_string"].startswith("CVSS:3.1/")


def test_score_finding_keeps_scanner_severity():
    f = score_finding(_f("Missing Security Header: CSP", severity="LOW"))
    assert f["severity"] == "LOW"


# ── ResultCollector ───────────────────────────────────────────────────────────

def test_collector_preserves_module_specific_keys():
    c = ResultCollector()
    c.add(_f("Reflected XSS", cwe="CWE-79", mitre={"technique_id": "T1059.007"}), module="xss")
    out = c.all()[0]
    assert out["title"] == "Reflected XSS"
    assert out["url"] == "http://t.local/"
    assert out["mitre"]["technique_id"] == "T1059.007"
    assert out["module"] == "xss"
    assert "cvss" in out


def test_collector_deduplicates_same_title_url_parameter():
    c = ResultCollector()
    assert c.add(_f("Reflected XSS", parameter="q")) is True
    assert c.add(_f("Reflected XSS", parameter="q")) is False
    assert c.add(_f("Reflected XSS", parameter="search")) is True
    assert len(c) == 2


def test_collector_sorts_by_cvss_descending():
    c = ResultCollector()
    c.add(_f("Missing Security Header: CSP", severity="LOW"))
    c.add(_f("SQL Injection", severity="CRITICAL", cwe="CWE-89"))
    c.add(_f("Reflected XSS", severity="HIGH", cwe="CWE-79"))
    scores = [f["cvss"]["cvss_score"] for f in c.all()]
    assert scores == sorted(scores, reverse=True)
    assert c.all()[0]["title"] == "SQL Injection"


def test_collector_timestamp_is_utc_iso():
    c = ResultCollector()
    c.add(_f("X"))
    assert c.all()[0]["timestamp"].endswith("Z")


# ── MITRE mapping ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("title,cwe,expected", [
    ("SQL Injection (Error-Based) in Form", "", "sql_injection"),
    ("Reflected XSS in URL Parameter 'q'", "", "xss"),
    ("SSRF via 'url' parameter", "", "ssrf"),
    ("Possible IDOR on /api/users/2", "", "bola_idor"),
    ("JWT accepts alg=none", "", "jwt_none_alg"),
    ("LLM Prompt Injection Accepted", "", "prompt_injection"),
    ("Application Served Over Unencrypted HTTP", "", "cleartext_transport"),
    ("Missing Security Header: CSP", "", "info_disclosure"),
    ("Anything", "CWE-918", "ssrf"),
])
def test_mitre_classify(title, cwe, expected):
    assert classify(_f(title, cwe=cwe)) == expected


def test_mitre_ssrf_no_longer_mapped_to_info_disclosure():
    data = get_dict(classify(_f("SSRF via 'url' parameter")))
    assert data["technique_id"] == "T1190"


def test_mitre_returns_none_rather_than_guessing():
    assert classify(_f("Completely Unrelated Thing")) is None


def test_attach_mitre_skips_unmapped_findings():
    findings = [_f("SQL Injection"), _f("Completely Unrelated Thing")]
    main.attach_mitre(findings)
    assert findings[0]["mitre"]["technique_id"] == "T1190"
    assert "mitre" not in findings[1]


# ── Pipeline (dedup + CVSS + attack chains) ───────────────────────────────────

def test_post_process_dedups_scores_and_correlates_chain():
    findings = [
        _f("Reflected XSS in Form", severity="HIGH", cwe="CWE-79", module="xss"),
        _f("Reflected XSS in Form", severity="HIGH", cwe="CWE-79", module="xss"),
        _f("Insecure Cookie: Missing 'HttpOnly' Flag — 'session'",
           cwe="CWE-1004", module="crypto"),
    ]
    scored, chains, summary = main.post_process(findings)
    assert len(scored) == 2
    assert all("cvss" in f for f in scored)
    assert any(c["chain"] == "Session Hijacking via XSS" for c in chains)
    assert summary["total_findings"] == 2
    assert summary["module_counts"] == {"xss": 1, "crypto": 1}


def test_post_process_empty():
    scored, chains, summary = main.post_process([])
    assert scored == [] and chains == [] and summary["total_findings"] == 0


# ── TLS verification ──────────────────────────────────────────────────────────

def _args(**kw):
    base = dict(cookie=None, header=None, proxy=None, insecure=False)
    base.update(kw)
    return Namespace(**base)


def test_session_verifies_tls_by_default():
    assert main.build_session(_args()).verify is True


def test_session_insecure_flag_disables_verification():
    assert main.build_session(_args(insecure=True)).verify is False


def test_cli_insecure_flag_parses():
    p = main.build_parser()
    assert p.parse_args(["-u", "http://x"]).insecure is False
    assert p.parse_args(["-u", "http://x", "-k"]).insecure is True


# ── Cookie CWE accuracy ───────────────────────────────────────────────────────

@resp_mock.activate
def test_cookie_flags_use_distinct_cwes():
    resp_mock.add(resp_mock.GET, "https://t.local/", status=200,
                  headers={"Set-Cookie": "sid=abc; Path=/",
                           "Strict-Transport-Security": "max-age=63072000"})
    s = CryptographicFailuresScanner(session=requests.Session(), target_url="https://t.local")
    s._check_cookie_flags()
    cwes = sorted(f["cwe_id"] for f in s.findings)
    assert cwes == ["CWE-1004", "CWE-1275", "CWE-614"]


@resp_mock.activate
def test_cookie_named_secure_is_not_treated_as_flag():
    resp_mock.add(resp_mock.GET, "https://t.local/", status=200,
                  headers={"Set-Cookie": "secure_pref=1; HttpOnly; SameSite=Lax"})
    s = CryptographicFailuresScanner(session=requests.Session(), target_url="https://t.local")
    s._check_cookie_flags()
    assert [f["cwe_id"] for f in s.findings] == ["CWE-614"]


@resp_mock.activate
def test_fully_flagged_cookie_has_no_findings():
    resp_mock.add(resp_mock.GET, "https://t.local/", status=200,
                  headers={"Set-Cookie": "sid=abc; Secure; HttpOnly; SameSite=Strict"})
    s = CryptographicFailuresScanner(session=requests.Session(), target_url="https://t.local")
    s._check_cookie_flags()
    assert s.findings == []


@resp_mock.activate
def test_csrf_cookie_exempt_from_httponly_only():
    """Laravel's XSRF-TOKEN must be JS-readable; Secure/SameSite still apply."""
    resp_mock.add(resp_mock.GET, "https://t.local/", status=200,
                  headers={"Set-Cookie": "XSRF-TOKEN=eyJpdiI6; expires=Mon, 01 Jan 2030 00:00:00 GMT; path=/"})
    s = CryptographicFailuresScanner(session=requests.Session(), target_url="https://t.local")
    s._check_cookie_flags()
    assert sorted(f["cwe_id"] for f in s.findings) == ["CWE-1275", "CWE-614"]


@resp_mock.activate
def test_cookie_evidence_never_contains_the_value():
    """A session cookie value in a shared report is a credential: keep name + attributes only."""
    resp_mock.add(resp_mock.GET, "https://t.local/", status=200,
                  headers={"Set-Cookie": "shop_session=s3cr3tValue; path=/; httponly"})
    s = CryptographicFailuresScanner(session=requests.Session(), target_url="https://t.local")
    s._check_cookie_flags()
    assert s.findings
    for f in s.findings:
        assert "s3cr3tValue" not in f["evidence"]
        assert f["evidence"] == "Set-Cookie: shop_session=<redacted>; path=/; httponly"


# ── Reporters ─────────────────────────────────────────────────────────────────

_EVIL = '<script>alert("x")</script>'


def _report_data(**kw):
    finding = score_finding(_f(
        f"Reflected XSS {_EVIL}", severity="HIGH", cwe="CWE-79",
        evidence=f"Payload: {_EVIL}", description=_EVIL, parameter='q"><b>',
        mitre={"technique_id": "T1059.007", "technique_name": "JavaScript",
               "tactic": "Execution", "url": "javascript:alert(1)"},
    ))
    data = {
        "target": f"http://t.local/?q={_EVIL}",
        "scanner_version": "2.0.0",
        "findings": [finding],
        "attack_chains": [{
            "chain": "Session Hijacking via XSS", "risk": "Critical",
            "description": _EVIL, "related_findings": [finding],
            "owasp_refs": ["A03:2021"], "mitre_refs": ["T1539"],
            "recommendation": "Set HttpOnly",
        }],
    }
    data.update(kw)
    return data


def test_html_report_escapes_all_finding_content():
    out = HtmlReporter().render(_report_data())
    assert _EVIL not in out
    assert "&lt;script&gt;" in out
    assert 'q"><b>' not in out


def test_html_report_blocks_non_http_links():
    out = HtmlReporter().render(_report_data())
    assert "javascript:alert(1)" not in out


def test_html_report_shows_cvss_chains_and_version():
    out = HtmlReporter().render(_report_data())
    assert "CVSS v3.1" in out
    assert "Attack Chains (1)" in out
    assert "Session Hijacking via XSS" in out
    assert "v2.0.0" in out
    assert "v1.0" not in out


def test_html_report_without_findings():
    out = HtmlReporter().render({"target": "http://t.local", "findings": []})
    assert "No vulnerabilities found" in out


def test_markdown_report_has_cvss_chains_and_safe_fence():
    data = _report_data()
    data["findings"][0]["evidence"] = "before ``` after"
    out = MarkdownReporter().render(data)
    assert "CVSS v3.1" in out
    assert "## Attack Chains (1)" in out
    assert "````" in out          # fence longer than the backtick run in evidence
    assert "v2.0.0" in out


def test_json_report_round_trips(tmp_path):
    import json
    path = JsonReporter().save(_report_data(), tmp_path / "r.json")
    loaded = json.loads(path.read_text(encoding="utf-8"))
    assert loaded["attack_chains"][0]["chain"] == "Session Hijacking via XSS"
    assert "generated_at" in loaded
