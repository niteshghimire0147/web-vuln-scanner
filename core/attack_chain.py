"""
core/attack_chain.py — Attack Chain Correlation Engine

Correlates individual vulnerability findings into multi-step attack
chains that represent higher-level business risk.

Design:
  - Rules are defined as ChainRule objects in CHAIN_RULES.
  - Each rule specifies required vulnerability-type keywords and
    optional exclusion keywords.
  - New rules can be appended to CHAIN_RULES without modifying
    any other code — the engine iterates the registry at runtime.
  - Each matched chain is enriched with the contributing findings
    and a CVSS-based aggregate risk rating.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Callable, Optional

# Finding fields used for rule matching. Free-text 'description' and
# 'recommendation' are deliberately excluded: they are generic prose that
# mentions related concepts ("session cookies", "data") and caused chains to
# fire on findings that had nothing to do with them.
MATCH_FIELDS = ("type", "title", "evidence", "owasp_id", "cwe_id")


@lru_cache(maxsize=512)
def _kw_pattern(keyword: str) -> re.Pattern:
    """
    Compile a keyword matcher.

    The keyword must start on a word boundary. Short keywords (<= 4 chars,
    e.g. "ai", "sql", "exp", "http") must also end on one, so "ai" no longer
    matches "contains" and "exp" no longer matches "exposed". Longer keywords
    may be stems ("exfiltrat" matches "exfiltration").
    """
    kw = keyword.lower()
    pattern = r"(?<![a-z0-9])" + re.escape(kw)
    if len(kw) <= 4:
        pattern += r"(?![a-z0-9])"
    return re.compile(pattern)


def keyword_in(keyword: str, text: str) -> bool:
    """True if *keyword* occurs in *text* (lower-cased) per _kw_pattern rules."""
    return _kw_pattern(keyword).search(text) is not None


# ── Evidence predicates (Phase 4) ───────────────────────────────────────────────

@dataclass(frozen=True)
class EvidencePredicate:
    """
    A condition on a single finding field, used to require that a chain step is
    backed by actual recorded evidence rather than only a keyword match.

    field:          finding key to read (e.g. "response_body_excerpt", "evidence",
                    "verification_reason", "title").
    match:          substring (default) or regular expression to look for.
    regex:          treat ``match`` as a regular expression.
    case_sensitive: match case-sensitively (default: insensitive).
    negate:         invert the result (the pattern must be ABSENT).

    Semantics: a *positive* predicate (negate=False) is satisfied only when the
    field is present and matches — missing evidence never satisfies it. A
    *negated* predicate is satisfied when the pattern is absent (including when
    the field is absent), since that is exactly what "must not be present" means.
    """
    field:          str
    match:          str
    regex:          bool = False
    case_sensitive: bool = False
    negate:         bool = False


# ── Rule definition ────────────────────────────────────────────────────────────

@dataclass
class ChainRule:
    """
    Defines one attack-chain correlation rule.

    Attributes:
        name:           Human-readable chain name.
        description:    Narrative description of the combined risk.
        risk:           Aggregate risk level (Critical / High / Medium).
        must_match:     ALL of these keyword sets must be satisfied.
                        Each element is a set of alternative keywords —
                        at least ONE keyword in the set must appear in
                        a finding's 'type' or 'title' (case-insensitive).
        may_not_match:  If any of these keywords appear in any finding,
                        this rule does NOT fire (veto condition).
        min_findings:   Minimum number of distinct contributing findings.
        owasp_refs:     Relevant OWASP identifiers.
        mitre_refs:     Relevant MITRE ATT&CK technique IDs.
        recommendation: Remediation guidance for the chain.
        extra_check:    Optional callable(findings_list) → bool for
                        complex matching logic that cannot be expressed
                        as simple keyword matching.
        step_predicates: Optional per-step evidence predicates. Element i is a
                        tuple of EvidencePredicate that the finding chosen for
                        must_match[i] must ALL satisfy. An empty tuple (the
                        default) means that step has no predicate — so existing
                        rules keep their exact behaviour (backward compatible).
        require_confirmed_steps: indices of must_match steps whose finding must
                        have verification_status == "confirmed". Suspected or
                        unverified findings are rejected for those steps.
    """
    name:           str
    description:    str
    risk:           str                        = "High"
    must_match:     list[set[str]]             = field(default_factory=list)
    may_not_match:  set[str]                   = field(default_factory=set)
    min_findings:   int                        = 2
    owasp_refs:     list[str]                  = field(default_factory=list)
    mitre_refs:     list[str]                  = field(default_factory=list)
    recommendation: str                        = ""
    extra_check:    Optional[Callable]         = field(default=None, repr=False)
    step_predicates: tuple                     = ()
    require_confirmed_steps: tuple             = ()


# Shared predicates. A step backed by a finding the false-positive filter
# downgraded to "suspected" (e.g. an XSS payload that was only reflected
# encoded) must not be escalated into a chain.
_NOT_SUSPECTED = EvidencePredicate(field="verification_status",
                                   match=r"^\s*suspected\s*$", regex=True, negate=True)
# Double-submit CSRF cookies are readable by JavaScript by design; their lack
# of HttpOnly does not expose a session.
_NOT_CSRF_COOKIE = EvidencePredicate(field="title", match=r"xsrf|csrf",
                                     regex=True, negate=True)


# ── Rule registry (extensible — append to add new rules) ──────────────────────

CHAIN_RULES: list[ChainRule] = [

    ChainRule(
        name="Session Hijacking via XSS",
        description=(
            "A reflected or stored XSS vulnerability exists alongside "
            "cookies that lack the HttpOnly flag. An attacker can inject "
            "JavaScript that reads the session cookie and exfiltrates it "
            "to an attacker-controlled server, achieving full account takeover."
        ),
        risk="Critical",
        must_match=[
            {"xss", "cross-site scripting"},
            # Specifically a cookie without HttpOnly — a missing Secure or
            # SameSite flag does not let injected script read the cookie.
            {"httponly", "cwe-1004"},
        ],
        step_predicates=(
            (_NOT_SUSPECTED,),
            (_NOT_CSRF_COOKIE,),
        ),
        owasp_refs=["A03:2021", "A02:2021"],
        mitre_refs=["T1539"],
        recommendation=(
            "Set HttpOnly and Secure flags on all session cookies. "
            "Implement a Content-Security-Policy that restricts script sources. "
            "Encode all user-supplied output contextually."
        ),
    ),

    ChainRule(
        name="Sensitive Data Exposure via IDOR",
        description=(
            "Insecure Direct Object Reference combined with missing or broken "
            "authentication allows an attacker to enumerate resource identifiers "
            "and access other users' sensitive data without authorisation."
        ),
        risk="Critical",
        must_match=[
            {"idor", "broken object", "object level"},
            {"auth", "authentication", "missing auth", "no auth", "unauthenticated"},
        ],
        owasp_refs=["A01:2021", "A07:2021"],
        mitre_refs=["T1530"],
        recommendation=(
            "Enforce object-level authorisation on every API and page endpoint. "
            "Verify the authenticated user owns the requested resource before "
            "returning any data. Use non-sequential, opaque resource identifiers."
        ),
    ),

    ChainRule(
        name="Cloud Credential Exposure via SSRF",
        description=(
            "Server-Side Request Forgery reaching a cloud metadata endpoint "
            "(e.g., AWS IMDSv1, GCP, Azure) enables an attacker to retrieve "
            "IAM credentials or access tokens, granting direct cloud API access."
        ),
        risk="Critical",
        must_match=[
            {"ssrf", "server-side request forgery", "server side request"},
            {"metadata", "cloud", "169.254", "imds", "credential"},
        ],
        owasp_refs=["A10:2021"],
        mitre_refs=["T1552.005"],
        recommendation=(
            "Block server-side requests to RFC-1918 and link-local ranges at "
            "the network layer. Require IMDSv2 (token-based) on AWS. Validate "
            "and allowlist all user-supplied URLs."
        ),
        # Phase 4: the metadata step must carry actual cloud-metadata content
        # in the captured response, not merely a matching keyword.
        step_predicates=(
            (),  # step 0 (SSRF) — keyword match is sufficient
            (EvidencePredicate(
                field="response_body_excerpt",
                match=(r"AccessKeyId|SecretAccessKey|ami-id|instance-id|"
                       r"securityCredentials|computeMetadata|"
                       r"metadata\.google\.internal"),
                regex=True),),
        ),
    ),

    ChainRule(
        name="Authentication Bypass via SQL Injection",
        description=(
            "A SQL injection vulnerability in a login or authentication endpoint "
            "allows an attacker to bypass password validation entirely, achieving "
            "unauthenticated administrative access."
        ),
        risk="Critical",
        must_match=[
            {"sql injection", "sqli", "sql"},
            {"login", "auth", "sign in", "password", "credential"},
        ],
        owasp_refs=["A03:2021", "A07:2021"],
        mitre_refs=["T1190", "T1078"],
        recommendation=(
            "Use parameterised queries or prepared statements exclusively. "
            "Implement account lockout and MFA on all authentication endpoints. "
            "Apply input validation as a defence-in-depth measure."
        ),
        # Phase 4: only emit this critical chain when the SQLi step is a
        # verification_status == "confirmed" finding (reject suspected).
        require_confirmed_steps=(0,),
    ),

    ChainRule(
        name="Full Account Takeover via Broken Auth + Weak Session",
        description=(
            "Broken authentication (e.g., missing lockout, default credentials) "
            "combined with weak session tokens (short entropy or no expiry) "
            "creates a multi-vector path to complete account takeover."
        ),
        risk="Critical",
        must_match=[
            {"broken auth", "default cred", "no lockout", "authentication failure"},
            {"jwt", "session", "token", "cookie", "no expiry", "exp"},
        ],
        owasp_refs=["A07:2021"],
        mitre_refs=["T1110", "T1539"],
        recommendation=(
            "Enforce account lockout, MFA, and strong password policies. "
            "Use short-lived JWTs with mandatory exp claims and implement "
            "refresh token rotation. Invalidate sessions on logout."
        ),
    ),

    ChainRule(
        name="AI Prompt Injection Leading to Data Exfiltration",
        description=(
            "A prompt injection vulnerability in an LLM-powered endpoint, "
            "combined with the AI having access to sensitive data sources, "
            "allows an attacker to exfiltrate confidential information via "
            "crafted prompts that override system instructions."
        ),
        risk="Critical",
        must_match=[
            {"prompt injection", "llm01"},
            {"llm06", "sensitive information disclosure", "exfiltrat"},
        ],
        owasp_refs=["LLM01:2025", "LLM06:2025"],
        mitre_refs=["T1530"],
        recommendation=(
            "Treat all user input as untrusted in LLM pipelines. "
            "Implement an output validation layer. Apply data minimisation "
            "to RAG context. Use a guard model to detect policy violations."
        ),
    ),

    ChainRule(
        name="Stored XSS Leading to Malware Distribution",
        description=(
            "A stored XSS vulnerability in content visible to many users "
            "combined with missing Content-Security-Policy allows an attacker "
            "to inject malicious scripts that execute for every visitor, "
            "enabling credential harvesting or drive-by malware distribution."
        ),
        risk="High",
        must_match=[
            # Only a stored/persistent XSS reaches every visitor; a reflected
            # XSS does not make this chain.
            {"stored xss", "persistent xss", "stored cross-site", "persistent cross-site"},
            {"csp", "content-security-policy", "content security policy"},
        ],
        step_predicates=((_NOT_SUSPECTED,), ()),
        owasp_refs=["A03:2021", "A05:2021"],
        mitre_refs=["T1059.007"],
        recommendation=(
            "Deploy a strict Content-Security-Policy header. "
            "HTML-encode all user-supplied content at output. "
            "Implement server-side output filtering."
        ),
    ),

    ChainRule(
        name="Path Traversal to Remote Code Execution",
        description=(
            "A path traversal vulnerability combined with a writable upload "
            "endpoint or log-poisoning vector may allow an attacker to "
            "read server configuration files and subsequently achieve "
            "remote code execution."
        ),
        risk="Critical",
        must_match=[
            {"path traversal", "directory traversal", "lfi"},
            {"upload", "file write", "log", "include", "rce"},
        ],
        owasp_refs=["A01:2021"],
        mitre_refs=["T1190"],
        recommendation=(
            "Resolve canonical paths and enforce base-directory constraints. "
            "Never construct file paths from user input. "
            "Disable dangerous PHP include functions. "
            "Restrict upload directories to be non-executable."
        ),
    ),

    ChainRule(
        name="API Key Leakage Leading to Service Compromise",
        description=(
            "An exposed API key or credential in an HTTP response, combined "
            "with an API endpoint lacking authentication, allows an attacker "
            "to directly invoke privileged API operations."
        ),
        risk="High",
        must_match=[
            {"api key", "credential", "secret", "token exposed"},
            {"api", "endpoint", "unauthenticated", "no auth"},
        ],
        owasp_refs=["A02:2021", "API2:2023"],
        mitre_refs=["T1552"],
        recommendation=(
            "Rotate all exposed credentials immediately. "
            "Store secrets in a vault (e.g., HashiCorp Vault, AWS Secrets Manager). "
            "Require authentication on all API endpoints."
        ),
    ),

    ChainRule(
        name="Insecure Cryptography + Data Transmission Risk",
        description=(
            "Traffic can travel in cleartext — the site is served over HTTP, or "
            "it lacks HSTS so a network attacker can force a plain-HTTP request — "
            "while cookies lack the Secure flag. A network-level attacker can "
            "then capture those cookies (including session tokens) in cleartext."
        ),
        risk="High",
        must_match=[
            # Transport weakness only. The bare word "http" is NOT a keyword:
            # it matched any finding whose evidence said "HTTP 200".
            {"unencrypted http", "cleartext", "plaintext", "no https", "no encryption",
             "missing hsts", "strict-transport-security", "cwe-319", "cwe-523"},
            # A cookie missing its Secure flag specifically.
            {"'secure' flag", "secure flag", "cwe-614"},
        ],
        owasp_refs=["A02:2021"],
        mitre_refs=["T1040"],
        recommendation=(
            "Enforce HTTPS with HSTS. Set the Secure flag on all cookies. "
            "Redirect all HTTP traffic to HTTPS at the load-balancer level."
        ),
    ),
]


# ── Engine ─────────────────────────────────────────────────────────────────────

class AttackChainEngine:
    """
    Correlates individual findings into multi-step attack chains
    by evaluating findings against the registered CHAIN_RULES.

    New correlation rules can be added at runtime via register_rule().
    """

    def __init__(self, rules: Optional[list[ChainRule]] = None) -> None:
        self._rules: list[ChainRule] = list(rules or CHAIN_RULES)

    def register_rule(self, rule: ChainRule) -> None:
        """Register a new correlation rule at runtime."""
        self._rules.append(rule)

    def correlate(self, findings: list[dict]) -> list[dict]:
        """
        Evaluate all findings against the rule registry.

        Args:
            findings: List of normalised finding dicts from ResultCollector.

        Returns:
            List of attack chain dicts:
            {
                "chain":            str,
                "description":      str,
                "risk":             str,
                "related_findings": [finding, ...],
                "owasp_refs":       [str, ...],
                "mitre_refs":       [str, ...],
                "recommendation":   str,
            }
        """
        chains = []

        # Pre-compute lowercase text fields for each finding
        finding_texts = [
            self._finding_text(f) for f in findings
        ]

        for rule in self._rules:
            matched_findings = self._evaluate_rule(rule, findings, finding_texts)

            if len(matched_findings) >= rule.min_findings:
                # Run optional extra check
                if rule.extra_check and not rule.extra_check(matched_findings):
                    continue

                chains.append({
                    "chain":            rule.name,
                    "description":      rule.description,
                    "risk":             rule.risk,
                    "related_findings": matched_findings,
                    "owasp_refs":       rule.owasp_refs,
                    "mitre_refs":       rule.mitre_refs,
                    "recommendation":   rule.recommendation,
                    "evidence":         self._explain(rule, matched_findings),
                })

        return chains

    @staticmethod
    def _explain(rule: "ChainRule", matched: list[dict]) -> list[dict]:
        """Build a concise, serialisable explanation of why a chain fired."""
        explanation = []
        for f in matched:
            explanation.append({
                "title":               f.get("title") or f.get("type", ""),
                "url":                 f.get("url") or f.get("endpoint", ""),
                "verification_status": f.get("verification_status", "unverified"),
            })
        return explanation

    # ── Internal helpers ──────────────────────────────────────────────────

    @staticmethod
    def _finding_text(finding: dict) -> str:
        """Concatenate the matchable fields of a finding (see MATCH_FIELDS)."""
        return " ".join(
            str(finding.get(k, "") or "") for k in MATCH_FIELDS
        ).lower()

    def _evaluate_rule(
        self,
        rule: ChainRule,
        findings: list[dict],
        texts: list[str],
    ) -> list[dict]:
        """
        Determine which findings contribute to satisfying the given rule.

        A rule is satisfied only when every must_match set is matched by a
        *different* finding (a chain is a multi-step path, so one finding
        cannot be two steps of it) and no may_not_match keyword is present.

        Returns all findings that match any must_match set, or [] if the
        rule is not satisfied.
        """
        # Veto check: if any excluded keyword is present, skip the rule
        for veto_kw in rule.may_not_match:
            if any(keyword_in(veto_kw, t) for t in texts):
                return []

        # Candidate findings (by index) for each step of the chain. A candidate
        # must match the step's keywords AND (Phase 4) satisfy that step's
        # evidence predicates and any confirmed-status requirement.
        candidates: list[list[int]] = []
        for step_idx, kw_set in enumerate(rule.must_match):
            step_preds = (rule.step_predicates[step_idx]
                          if step_idx < len(rule.step_predicates) else ())
            require_confirmed = step_idx in rule.require_confirmed_steps

            idx = []
            for i, t in enumerate(texts):
                if not any(keyword_in(kw, t) for kw in kw_set):
                    continue
                finding = findings[i]
                if require_confirmed and \
                        finding.get("verification_status") != "confirmed":
                    continue
                if step_preds and not all(
                        self._predicate_ok(p, finding) for p in step_preds):
                    continue
                idx.append(i)

            if not idx:
                return []
            candidates.append(idx)

        if not self._distinct_assignment(candidates):
            return []

        contributing_idx = sorted({i for idx in candidates for i in idx})
        return [findings[i] for i in contributing_idx]

    @staticmethod
    def _predicate_ok(pred: "EvidencePredicate", finding: dict) -> bool:
        """True if *finding* satisfies the evidence predicate (see EvidencePredicate)."""
        raw = finding.get(pred.field, "")
        text = "" if raw is None else str(raw)
        if pred.regex:
            flags = 0 if pred.case_sensitive else re.IGNORECASE
            try:
                matched = re.search(pred.match, text, flags) is not None
            except re.error:
                matched = False
        else:
            if pred.case_sensitive:
                matched = pred.match in text
            else:
                matched = pred.match.lower() in text.lower()
        return (not matched) if pred.negate else matched

    @staticmethod
    def _distinct_assignment(candidates: list[list[int]]) -> bool:
        """True if each step can be assigned a different finding (backtracking)."""
        order = sorted(range(len(candidates)), key=lambda k: len(candidates[k]))

        def assign(pos: int, used: set) -> bool:
            if pos == len(order):
                return True
            for i in candidates[order[pos]]:
                if i not in used:
                    used.add(i)
                    if assign(pos + 1, used):
                        return True
                    used.discard(i)
            return False

        return assign(0, set())
