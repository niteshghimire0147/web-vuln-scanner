"""Deterministic finding-kind vocabulary for the compliance layer (§J.3).

A finding's ``type`` field is not a stable vocabulary (the native modules leave
it to the title; only the Phase 4 tools set slugs), so the mapping engine keys
on a **kind** derived from the finding's own fields: **module tag first**, then
an explicit ``type``, then ``cwe_id`` / title keywords, else ``"other"``.

The closed vocabulary is :data:`FINDING_KINDS`; ``"other"`` is the fail-closed
fallback and is never mappable (§J.2: a catalog may not list it). The
module -> kind dispatch is the table approved in §J.3; the same title can carry
a different kind depending on the module that produced it (``headers``
HSTS-missing -> ``missing_security_header``; ``crypto`` HSTS findings ->
``transport_security``).
"""
from __future__ import annotations

import re
from typing import Any, Dict, Tuple

#: Closed vocabulary, in documentation order. ``other`` is never mappable.
FINDING_KINDS: Tuple[str, ...] = (
    "sql_injection", "xss", "ssrf", "lfi", "ssti", "xxe", "command_injection",
    # Phase 12 (§M.1, §M.12): the five detection-depth modules.
    "nosql_injection", "ldap_injection", "xpath_injection", "insecure_deserialization",
    "graphql_issue",
    "access_control", "authentication",
    "api_security", "ai_risk", "missing_security_header",
    "weak_security_configuration", "transport_security", "secret_exposure",
    "information_disclosure", "open_port", "service_version",
    "subdomain_discovery", "known_vulnerability", "other",
)

#: The kinds a catalog may map (everything except the fail-closed fallback).
MAPPABLE_KINDS: Tuple[str, ...] = tuple(k for k in FINDING_KINDS if k != "other")

#: The fallback kind for anything unrecognised — never mappable.
OTHER_KIND = "other"

#: Module -> kind, for modules whose findings all share one kind (module-first).
_MODULE_KINDS: Dict[str, str] = {
    "sqli": "sql_injection",
    "xss": "xss",
    "ssrf": "ssrf",
    "bac": "access_control",
    "auth": "authentication",
    "api": "api_security",
    "ai": "ai_risk",
    "info": "information_disclosure",
    "subdomains": "subdomain_discovery",
    "vuln_lookup": "known_vulnerability",
    # Phase 8 (§L.3): the four new injection modules (cmdi → command_injection).
    "lfi": "lfi",
    "ssti": "ssti",
    "xxe": "xxe",
    "cmdi": "command_injection",
    # Phase 12 (§M.1, §M.12): the five detection-depth modules.
    "nosqli": "nosql_injection",
    "ldap": "ldap_injection",
    "xpath": "xpath_injection",
    "deser": "insecure_deserialization",
    "graphql": "graphql_issue",
}

#: Explicit finding ``type`` -> kind (used for module-less / imported findings,
#: and for the ``nmap`` module which dispatches on its finding type).
_TYPE_KINDS: Dict[str, str] = {
    "open_port": "open_port",
    "service_version": "service_version",
    "nmap_script": "service_version",
    "server_banner": "information_disclosure",
    "tech_fingerprint": "information_disclosure",
    "subdomain_discovery": "subdomain_discovery",
    "known_vulnerability": "known_vulnerability",
    # Phase 8 (§L.3): keys are lower-case — ``finding_kind`` lower-cases ``type``.
    "local file inclusion": "lfi",
    "server-side template injection": "ssti",
    "xml external entity injection": "xxe",
    "command injection": "command_injection",
    # Phase 12 (§M.1): keys are lower-case — the ``type`` strings the five
    # detection-depth modules actually emit (every GraphQL variant → graphql_issue).
    "nosql injection": "nosql_injection",
    "ldap injection": "ldap_injection",
    "insecure deserialization": "insecure_deserialization",
    "xpath injection": "xpath_injection",
    "graphql issue": "graphql_issue",
    "graphql introspection enabled": "graphql_issue",
    "graphql introspection": "graphql_issue",
    "graphql query depth not limited": "graphql_issue",
    "graphql depth": "graphql_issue",
    "graphql alias abuse not limited": "graphql_issue",
    "graphql alias": "graphql_issue",
    "graphql batching abuse not limited": "graphql_issue",
    "graphql batch": "graphql_issue",
    "graphql error disclosure": "graphql_issue",
}

#: Secondary title-keyword rules (module-less findings only), first match wins.
#: Phase 12 (§M.1): ``nosql``/``ldap``/``xpath``/``deser``/``graphql`` phrases come first —
#: "nosql injection" contains "sql injection" as a substring, so it must match before it.
_TITLE_KEYWORDS: Tuple[Tuple[str, str], ...] = (
    ("nosql injection", "nosql_injection"),
    ("ldap injection", "ldap_injection"),
    ("xpath injection", "xpath_injection"),
    ("insecure deserialization", "insecure_deserialization"),
    ("graphql", "graphql_issue"),
    ("sql injection", "sql_injection"),
    ("reflected xss", "xss"),
    ("cross-site scripting", "xss"),
    ("server-side request forgery", "ssrf"),
    ("ssrf", "ssrf"),
    ("local file inclusion", "lfi"),
    ("server-side template injection", "ssti"),
    ("xml external entity injection", "xxe"),
    ("command injection", "command_injection"),
    ("missing security header", "missing_security_header"),
    ("weak content-security-policy", "weak_security_configuration"),
    ("insecure cookie", "weak_security_configuration"),
    ("sensitive parameter", "weak_security_configuration"),
    ("verbose error", "information_disclosure"),
    ("sensitive file", "information_disclosure"),
    ("sensitive path", "information_disclosure"),
    ("robots.txt", "information_disclosure"),
    ("stack trace", "information_disclosure"),
    ("documentation exposed", "information_disclosure"),
    ("information disclosure", "information_disclosure"),
    ("path traversal", "access_control"),
    ("restricted path", "access_control"),
    ("method override", "access_control"),
    ("idor", "access_control"),
    ("lockout", "authentication"),
    ("session token", "authentication"),
    ("jwt", "authentication"),
    ("bola", "api_security"),
    ("cors", "api_security"),
)

#: Secondary title-pattern rules (module-less findings only).
_TITLE_PATTERNS: Tuple[Tuple[Any, str], ...] = (
    (re.compile(r"\bapi\d\b"), "api_security"),
    (re.compile(r"\bllm\d\d\b"), "ai_risk"),
)


def _payload_of(finding: dict) -> str:
    """The payload the finding says it sent (``payload_sent`` else ``payload``)."""
    for key in ("payload_sent", "payload"):
        value = finding.get(key)
        if isinstance(value, str) and value:
            return value
    return ""


def finding_kind(finding: Any) -> str:
    """The finding kind of *finding* (§J.3) — deterministic, module-first.

    Reads only the finding's own fields (``module``, ``type``, ``cwe_id``,
    ``title``, payload); no target content and no LLM is consulted. Returns a
    member of :data:`FINDING_KINDS` (``"other"`` when nothing matches).
    """
    if not isinstance(finding, dict):
        return OTHER_KIND
    module = str(finding.get("module") or "").strip().lower()
    ftype = str(finding.get("type") or "").strip().lower()
    title = str(finding.get("title") or "").strip().lower()
    cwe = str(finding.get("cwe_id") or "").strip().upper()

    # 1. Module-first: the module decides, then the title/type refines within it.
    if module == "headers":
        if title.startswith("weak content-security-policy"):
            return "weak_security_configuration"
        if title.startswith("information disclosure via"):
            return "information_disclosure"
        return "missing_security_header"
    if module == "crypto":
        if "exposed in http response" in title:
            return "secret_exposure"
        if title.startswith("insecure cookie") or "sensitive parameter" in title:
            return "weak_security_configuration"
        return "transport_security"        # incl. the HSTS findings
    if module == "nmap":
        return _TYPE_KINDS.get(ftype, OTHER_KIND)
    if module == "server_analysis":
        return "information_disclosure"    # server_banner and tech_fingerprint
    if module in _MODULE_KINDS:
        return _MODULE_KINDS[module]

    # 2. Explicit finding type (module-less / imported findings).
    if ftype in _TYPE_KINDS:
        return _TYPE_KINDS[ftype]
    # 3. CWE id.
    if cwe == "CWE-89":
        return "sql_injection"
    if cwe == "CWE-79" and _payload_of(finding):
        return "xss"
    # 4. Title keywords, then title patterns.
    for keyword, kind in _TITLE_KEYWORDS:
        if keyword in title:
            return kind
    for pattern, kind in _TITLE_PATTERNS:
        if pattern.search(title):
            return kind
    return OTHER_KIND
