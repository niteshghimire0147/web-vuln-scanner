"""
Tests for core/attack_chain.py — rule matching precision.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from core.attack_chain import AttackChainEngine, ChainRule, keyword_in


def _f(title, evidence="", cwe="", owasp="", description=""):
    return {"title": title, "type": title, "evidence": evidence,
            "cwe_id": cwe, "owasp_id": owasp, "description": description}


def _names(findings):
    return {c["chain"] for c in AttackChainEngine().correlate(findings)}


# ── Keyword matching ──────────────────────────────────────────────────────────

def test_short_keyword_requires_whole_word():
    assert keyword_in("ai", "ai platform version disclosed")
    assert not keyword_in("ai", "page contains a domain")
    assert not keyword_in("exp", "sensitive file exposed")
    assert keyword_in("exp", "jwt missing 'exp' claim")


def test_long_keyword_matches_as_stem():
    assert keyword_in("exfiltrat", "data exfiltration possible")
    assert not keyword_in("exfiltrat", "nonexfiltration")  # must start on a word boundary


# ── Regression: static page produced false Critical chains ────────────────────

STATIC_PAGE_FINDINGS = [
    _f("Information Disclosure via 'Server' Header", "Server: SimpleHTTP/0.6 Python/3.14",
       description="The server header discloses data about the software and session handling."),
    _f("Missing Security Header: Strict-Transport-Security",
       "Header 'Strict-Transport-Security' not present"),
    _f("Missing Security Header: X-Content-Type-Options",
       "Header 'X-Content-Type-Options' not present"),
    _f("Missing Security Header: Content-Security-Policy",
       "Header 'Content-Security-Policy' not present"),
    _f("Application Served Over Unencrypted HTTP", "Target scheme: http",
       description="All data (including session cookies) is transmitted in cleartext."),
]


def test_static_page_produces_no_attack_chains():
    assert _names(STATIC_PAGE_FINDINGS) == set()


def test_description_prose_is_not_matched():
    findings = [
        _f("Reflected XSS in Form"),
        _f("Missing Security Header: X-Frame-Options",
           description="Attackers may steal the session cookie."),
    ]
    assert "Session Hijacking via XSS" not in _names(findings)


# ── True positives still fire ─────────────────────────────────────────────────

def test_xss_plus_insecure_cookie_chain():
    findings = [
        _f("Reflected XSS in URL Parameter 'q'", cwe="CWE-79"),
        _f("Insecure Cookie: Missing 'Httponly' Flag — 'sid'", "Set-Cookie: sid=abc; Path=/"),
    ]
    assert "Session Hijacking via XSS" in _names(findings)


def test_prompt_injection_plus_sensitive_disclosure_chain():
    findings = [
        _f("LLM01:2025 — Prompt Injection Vulnerability Detected"),
        _f("LLM06:2025 — AI Sensitive Information Disclosure"),
    ]
    assert "AI Prompt Injection Leading to Data Exfiltration" in _names(findings)


def test_ai_version_header_alone_does_not_make_prompt_injection_chain():
    findings = [
        _f("AI Platform / Model Version Disclosed in Header: X-Model"),
        _f("Information Disclosure via 'Server' Header"),
    ]
    assert "AI Prompt Injection Leading to Data Exfiltration" not in _names(findings)


def test_cleartext_plus_cookie_chain():
    findings = [
        _f("Application Served Over Unencrypted HTTP", "Target scheme: http"),
        _f("Insecure Cookie: Missing 'Secure' Flag — 'sid'", "Set-Cookie: sid=abc"),
    ]
    assert "Insecure Cryptography + Data Transmission Risk" in _names(findings)


# ── Distinct-step requirement ─────────────────────────────────────────────────

def test_one_finding_cannot_satisfy_two_steps():
    rule = ChainRule(name="R", description="", must_match=[{"alpha"}, {"beta"}], min_findings=1)
    engine = AttackChainEngine(rules=[rule])
    assert engine.correlate([_f("alpha beta")]) == []
    assert len(engine.correlate([_f("alpha"), _f("beta")])) == 1


def test_veto_keyword_blocks_rule():
    rule = ChainRule(name="R", description="", must_match=[{"alpha"}, {"beta"}],
                     may_not_match={"gamma"})
    engine = AttackChainEngine(rules=[rule])
    assert engine.correlate([_f("alpha"), _f("beta"), _f("gamma")]) == []


def test_chain_lists_all_contributing_findings():
    findings = [
        _f("Reflected XSS in Form"),
        _f("Reflected XSS in URL Parameter 'q'"),
        _f("Insecure Cookie: Missing 'Httponly' Flag — 'sid'"),
    ]
    chain = next(c for c in AttackChainEngine().correlate(findings)
                 if c["chain"] == "Session Hijacking via XSS")
    assert len(chain["related_findings"]) == 3
