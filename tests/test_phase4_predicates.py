"""
Phase 4 tests: evidence-based attack-chain correlation.

Covers the EvidencePredicate mechanism (success, failure, missing evidence,
negation, regex), the require_confirmed_steps gate (confirmed accepted,
suspected/unverified rejected), chain explanations, backward compatibility of
predicate-less rules, and the two real rules that gained predicates.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest

from core.attack_chain import (
    AttackChainEngine, ChainRule, EvidencePredicate,
)


def _f(title, **kw):
    d = {"title": title, "type": title, "evidence": "", "owasp_id": "",
         "cwe_id": "", "url": "http://t/", "verification_status": "unverified"}
    d.update(kw)
    return d


def _fire(rule, findings):
    return AttackChainEngine(rules=[rule]).correlate(findings)


# ── Predicate pass / fail / missing ──────────────────────────────────────────

def _rule_with_pred(pred, **extra):
    return ChainRule(name="R", description="", min_findings=2,
                     must_match=[{"alpha"}, {"beta"}],
                     step_predicates=((), (pred,)), **extra)


def test_predicate_success():
    rule = _rule_with_pred(EvidencePredicate(field="evidence", match="ami-id"))
    chains = _fire(rule, [_f("alpha"), _f("beta", evidence="found ami-id here")])
    assert len(chains) == 1


def test_predicate_failure_blocks_chain():
    rule = _rule_with_pred(EvidencePredicate(field="evidence", match="ami-id"))
    chains = _fire(rule, [_f("alpha"), _f("beta", evidence="nothing relevant")])
    assert chains == []


def test_missing_evidence_does_not_satisfy_positive_predicate():
    rule = _rule_with_pred(EvidencePredicate(field="response_body_excerpt",
                                             match="ami-id"))
    # step-1 finding has no response_body_excerpt field at all
    chains = _fire(rule, [_f("alpha"), _f("beta")])
    assert chains == []


def test_regex_predicate():
    rule = _rule_with_pred(EvidencePredicate(field="evidence",
                                             match=r"ami-id|instance-id", regex=True))
    assert len(_fire(rule, [_f("alpha"), _f("beta", evidence="instance-id: i-9")])) == 1
    assert _fire(rule, [_f("alpha"), _f("beta", evidence="unrelated")]) == []


def test_negated_predicate_requires_absence():
    rule = _rule_with_pred(EvidencePredicate(field="evidence",
                                             match="login", negate=True))
    assert len(_fire(rule, [_f("alpha"), _f("beta", evidence="public data")])) == 1
    assert _fire(rule, [_f("alpha"), _f("beta", evidence="login form")]) == []


def test_case_insensitive_by_default():
    rule = _rule_with_pred(EvidencePredicate(field="evidence", match="AMI-ID"))
    assert len(_fire(rule, [_f("alpha"), _f("beta", evidence="ami-id")])) == 1


# ── require_confirmed_steps ──────────────────────────────────────────────────

def _confirmed_rule():
    return ChainRule(name="C", description="", min_findings=2,
                     must_match=[{"alpha"}, {"beta"}],
                     require_confirmed_steps=(0,))


def test_confirmed_requirement_accepts_confirmed():
    findings = [_f("alpha", verification_status="confirmed"), _f("beta")]
    assert len(_fire(_confirmed_rule(), findings)) == 1


def test_confirmed_requirement_rejects_suspected():
    findings = [_f("alpha", verification_status="suspected"), _f("beta")]
    assert _fire(_confirmed_rule(), findings) == []


def test_confirmed_requirement_rejects_unverified():
    findings = [_f("alpha", verification_status="unverified"), _f("beta")]
    assert _fire(_confirmed_rule(), findings) == []


# ── Explanation + backward compatibility ─────────────────────────────────────

def test_chain_includes_evidence_explanation():
    rule = ChainRule(name="R", description="", min_findings=2,
                     must_match=[{"alpha"}, {"beta"}])
    chains = _fire(rule, [_f("alpha", verification_status="confirmed"), _f("beta")])
    ev = chains[0]["evidence"]
    assert len(ev) == 2
    assert all({"title", "url", "verification_status"} <= set(e) for e in ev)
    assert any(e["verification_status"] == "confirmed" for e in ev)


def test_rule_without_predicates_is_unchanged():
    # No predicates / no confirmed requirement → behaves exactly as pre-Phase-4.
    rule = ChainRule(name="Legacy", description="", min_findings=2,
                     must_match=[{"alpha"}, {"beta"}])
    assert len(_fire(rule, [_f("alpha"), _f("beta")])) == 1
    assert _fire(rule, [_f("alpha")]) == []     # still needs both steps


# ── Real rules that gained predicates ────────────────────────────────────────

def test_real_ssrf_metadata_rule_requires_body_evidence():
    from core.attack_chain import AttackChainEngine
    eng = AttackChainEngine()   # default CHAIN_RULES
    ssrf = _f("Server-Side Request Forgery (SSRF) - Parameter 'url'",
              type="ssrf", evidence="probe reached internal")
    meta_with = _f("SSRF cloud metadata reached", type="ssrf metadata",
                   evidence="metadata", response_body_excerpt="ami-id: ami-1")
    meta_without = _f("SSRF cloud metadata reached", type="ssrf metadata",
                      evidence="metadata", response_body_excerpt="generic page")
    names_with = {c["chain"] for c in eng.correlate([ssrf, meta_with])}
    names_without = {c["chain"] for c in eng.correlate([ssrf, meta_without])}
    assert "Cloud Credential Exposure via SSRF" in names_with
    assert "Cloud Credential Exposure via SSRF" not in names_without


def test_real_sqli_auth_rule_requires_confirmed():
    from core.attack_chain import AttackChainEngine
    eng = AttackChainEngine()
    sqli_conf = _f("SQL Injection (Error-Based) in Form", type="sql injection",
                   verification_status="confirmed")
    sqli_susp = _f("SQL Injection (Error-Based) in Form", type="sql injection",
                   verification_status="suspected")
    login = _f("Login endpoint", type="login auth", evidence="password field")
    names_conf = {c["chain"] for c in eng.correlate([sqli_conf, login])}
    names_susp = {c["chain"] for c in eng.correlate([sqli_susp, login])}
    assert "Authentication Bypass via SQL Injection" in names_conf
    assert "Authentication Bypass via SQL Injection" not in names_susp
