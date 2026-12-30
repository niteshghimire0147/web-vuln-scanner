"""Tests for compliance/finding_kinds.py — the §J.3 kind vocabulary.

Every reachable module → kind pair of the approved dispatch table is asserted
with the title/type the shipped module actually produces; the set of kinds the
table reaches must equal the 25 mappable kinds (``"other"`` stays the fallback).
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from compliance.finding_kinds import (FINDING_KINDS, MAPPABLE_KINDS, OTHER_KIND,
                                      finding_kind)

#: One sample per reachable (module, kind) pair — the §J.3 module-first table,
#: using the titles / finding types the shipped modules actually emit.
REACHABLE_CASES = [
    ("sqli", {"module": "sqli", "type": "SQL Injection in 'id'",
              "title": "SQL Injection (Error-Based) in URL Parameter 'id'"},
     "sql_injection"),
    ("xss", {"module": "xss", "title": "Reflected XSS in URL Parameter 'q'"}, "xss"),
    ("ssrf", {"module": "ssrf",
              "title": "Potential SSRF — Anomalous Response for Parameter 'url'"},
     "ssrf"),
    ("bac", {"module": "bac", "title": "Potential IDOR on Parameter 'id'"},
     "access_control"),
    ("auth", {"module": "auth", "title": "No Account Lockout After Failed Logins"},
     "authentication"),
    ("api-bola", {"module": "api",
                  "title": "API1:2023 - Broken Object Level Authorization (BOLA)"},
     "api_security"),
    ("api-cors", {"module": "api", "title": "API8:2023 - CORS Wildcard with Credentials"},
     "api_security"),
    ("ai", {"module": "ai", "title": "LLM01:2025 — Prompt Injection Vulnerability Detected"},
     "ai_risk"),
    ("headers-missing", {"module": "headers",
                         "title": "Missing Security Header: X-Frame-Options"},
     "missing_security_header"),
    ("headers-hsts-missing", {"module": "headers",
                              "title": "Missing Security Header: Strict-Transport-Security"},
     "missing_security_header"),
    ("headers-weak-csp", {"module": "headers",
                          "title": "Weak Content-Security-Policy: unsafe directives present"},
     "weak_security_configuration"),
    ("headers-disclosure", {"module": "headers",
                            "title": "Information Disclosure via 'Server' Header"},
     "information_disclosure"),
    ("crypto-hsts-missing", {"module": "crypto",
                             "title": "Missing Security Header: Strict-Transport-Security"},
     "transport_security"),
    ("crypto-hsts-max-age", {"module": "crypto", "title": "HSTS max-age Too Short"},
     "transport_security"),
    ("crypto-cleartext", {"module": "crypto",
                          "title": "Application Served Over Unencrypted HTTP"},
     "transport_security"),
    ("crypto-secret", {"module": "crypto",
                       "title": "Potential AWS Access Key Exposed in HTTP Response"},
     "secret_exposure"),
    ("crypto-insecure-cookie", {"module": "crypto",
                                "title": "Insecure Cookie: HttpOnly — 'session'"},
     "weak_security_configuration"),
    ("crypto-url-parameter", {"module": "crypto",
                              "title": "Sensitive Parameter 'token' Transmitted in URL"},
     "weak_security_configuration"),
    ("info-verbose", {"module": "info", "title": "Verbose Error Message: Python traceback"},
     "information_disclosure"),
    ("info-sensitive-file", {"module": "info", "title": "Sensitive File Accessible: /.env"},
     "information_disclosure"),
    ("nmap-open-port", {"module": "nmap", "type": "open_port",
                        "title": "Open port 8080/tcp on example.test"}, "open_port"),
    ("nmap-service-version", {"module": "nmap", "type": "service_version",
                              "title": "Service version: Apache httpd 2.4.41"},
     "service_version"),
    ("nmap-script", {"module": "nmap", "type": "nmap_script",
                     "title": "Nmap script http-title"}, "service_version"),
    ("server-banner", {"module": "server_analysis", "type": "server_banner",
                       "title": "Server banner disclosed: nginx/1.18"},
     "information_disclosure"),
    ("server-tech", {"module": "server_analysis", "type": "tech_fingerprint",
                     "title": "Technology fingerprint: PHP 7.4"},
     "information_disclosure"),
    ("subdomains", {"module": "subdomains", "type": "subdomain_discovery",
                    "title": "Subdomain discovered: api.example.test"},
     "subdomain_discovery"),
    ("vuln-lookup", {"module": "vuln_lookup", "type": "known_vulnerability",
                     "title": "Known vulnerability: Apache 2.4.49"},
     "known_vulnerability"),
    # Phase 8 (§L.3): the four new injection modules.
    ("lfi", {"module": "lfi", "type": "Local File Inclusion",
             "title": "Local File Inclusion via URL parameter 'file'"}, "lfi"),
    ("ssti", {"module": "ssti", "type": "Server-Side Template Injection",
              "title": "Server-Side Template Injection via URL parameter 'q'"}, "ssti"),
    ("xxe", {"module": "xxe", "type": "XML External Entity Injection",
             "title": "XML External Entity Injection via 'xml'"}, "xxe"),
    ("cmdi", {"module": "cmdi", "type": "Command Injection",
              "title": "Command Injection via 'host'"}, "command_injection"),
    # Phase 12 (§M.1, §M.12): the five detection-depth modules.
    ("nosqli", {"module": "nosqli", "type": "NoSQL Injection",
                "title": "NoSQL Injection via URL parameter 'q'"}, "nosql_injection"),
    ("ldap", {"module": "ldap", "type": "LDAP Injection",
              "title": "LDAP Injection via URL parameter 'uid'"}, "ldap_injection"),
    ("deser", {"module": "deser", "type": "Insecure Deserialization",
               "title": "Insecure Deserialization (java) at http://x/import"},
     "insecure_deserialization"),
    ("xpath", {"module": "xpath", "type": "XPath Injection",
               "title": "XPath Injection via URL parameter 'title'"}, "xpath_injection"),
    ("graphql-introspection", {"module": "graphql", "type": "GraphQL Introspection Enabled",
                               "title": "GraphQL introspection enabled at http://x/graphql"},
     "graphql_issue"),
    ("graphql-depth", {"module": "graphql", "type": "GraphQL Query Depth Not Limited",
                       "title": "GraphQL query depth limit not enforced at http://x/graphql"},
     "graphql_issue"),
    ("graphql-alias", {"module": "graphql", "type": "GraphQL Alias Abuse Not Limited",
                       "title": "GraphQL alias abuse not limited at http://x/graphql"},
     "graphql_issue"),
    ("graphql-batch", {"module": "graphql", "type": "GraphQL Batching Abuse Not Limited",
                       "title": "GraphQL batching abuse not limited at http://x/graphql"},
     "graphql_issue"),
    ("graphql-error", {"module": "graphql", "type": "GraphQL Error Disclosure",
                       "title": "GraphQL verbose error disclosure at http://x/graphql"},
     "graphql_issue"),
]


def test_vocabulary_is_closed_and_unique():
    assert len(FINDING_KINDS) == 26
    assert len(set(FINDING_KINDS)) == 26
    assert len(MAPPABLE_KINDS) == 25
    assert "other" in FINDING_KINDS
    assert "other" not in MAPPABLE_KINDS
    assert set(MAPPABLE_KINDS) == set(FINDING_KINDS) - {"other"}


@pytest.mark.parametrize("name,finding,expected", REACHABLE_CASES)
def test_module_to_kind_table(name, finding, expected):
    assert finding_kind(finding) == expected


def test_every_mappable_kind_is_reached_by_a_shipped_module():
    reached = {finding_kind(finding) for _, finding, _ in REACHABLE_CASES}
    assert reached == set(MAPPABLE_KINDS)
    assert OTHER_KIND not in reached


def test_every_kind_is_always_in_the_closed_vocabulary():
    for _, finding, expected in REACHABLE_CASES:
        assert finding_kind(finding) in FINDING_KINDS
        assert finding_kind(finding) == expected


def test_hsts_is_split_by_module_not_by_title():
    title = "Missing Security Header: Strict-Transport-Security"
    assert finding_kind({"module": "headers", "title": title}) == "missing_security_header"
    assert finding_kind({"module": "crypto", "title": title}) == "transport_security"
    assert finding_kind({"module": "crypto", "title": "HSTS max-age Too Short"}) \
        == "transport_security"


def test_module_decides_before_the_title():
    # module-first: a headers finding titled like a crypto finding stays a header
    assert finding_kind({"module": "headers", "title": "HSTS max-age Too Short"}) \
        == "missing_security_header"
    assert finding_kind({"module": "info", "title": "Missing Security Header: CSP"}) \
        == "information_disclosure"
    assert finding_kind({"module": "crypto", "title": "Weak Content-Security-Policy: x"}) \
        == "transport_security"
    # info never yields secret_exposure; only crypto's "Exposed in HTTP Response" does
    assert finding_kind({"module": "info", "title": "Secret Key Exposed in HTTP Response"}) \
        == "information_disclosure"


def test_module_is_case_and_whitespace_insensitive():
    assert finding_kind({"module": " SQLI ", "title": "x"}) == "sql_injection"
    assert finding_kind({"module": "Headers", "title": "Missing Security Header: CSP"}) \
        == "missing_security_header"


def test_nmap_dispatches_on_finding_type_only():
    assert finding_kind({"module": "nmap", "type": "open_port", "title": "x"}) == "open_port"
    assert finding_kind({"module": "nmap", "type": "service_version", "title": "x"}) \
        == "service_version"
    assert finding_kind({"module": "nmap", "type": "nmap_script", "title": "x"}) \
        == "service_version"
    assert finding_kind({"module": "nmap", "type": "weird", "title": "Open port 80"}) \
        == OTHER_KIND


# ── Secondary rules: findings without a module tag (imported reports) ────────
@pytest.mark.parametrize("finding,expected", [
    ({"type": "open_port"}, "open_port"),
    ({"type": "service_version"}, "service_version"),
    ({"type": "nmap_script"}, "service_version"),
    ({"type": "server_banner"}, "information_disclosure"),
    ({"type": "tech_fingerprint"}, "information_disclosure"),
    ({"type": "subdomain_discovery"}, "subdomain_discovery"),
    ({"type": "known_vulnerability"}, "known_vulnerability"),
    ({"cwe_id": "CWE-89", "title": "Reflected XSS in q"}, "sql_injection"),
    ({"cwe_id": "CWE-79", "payload_sent": "<script>alert(1)</script>"}, "xss"),
    ({"title": "Reflected XSS in URL Parameter 'q'"}, "xss"),
    ({"title": "Cross-Site Scripting via search"}, "xss"),
    ({"title": "Potential SSRF on Parameter 'url'"}, "ssrf"),
    ({"title": "Missing Security Header: CSP"}, "missing_security_header"),
    ({"title": "Weak Content-Security-Policy: unsafe-inline"}, "weak_security_configuration"),
    ({"title": "Insecure Cookie: Secure — 'sid'"}, "weak_security_configuration"),
    ({"title": "Verbose Error Message: stack trace"}, "information_disclosure"),
    ({"title": "Sensitive Path Exists (Access Restricted): /.git"}, "information_disclosure"),
    ({"title": "Robots.txt Discloses Paths"}, "information_disclosure"),
    ({"title": "Restricted Path Accessible (Login Required): /admin"}, "access_control"),
    ({"title": "Potential IDOR on Parameter 'id'"}, "access_control"),
    ({"title": "No Account Lockout After Failed Logins"}, "authentication"),
    ({"title": "API1:2023 - Broken Object Level Authorization (BOLA)"}, "api_security"),
    ({"title": "LLM01:2025 — Prompt Injection Vulnerability Detected"}, "ai_risk"),
    # Phase 12 (§M.1): explicit type and title fallbacks without a module tag.
    ({"type": "NoSQL Injection"}, "nosql_injection"),
    ({"type": "LDAP Injection"}, "ldap_injection"),
    ({"type": "Insecure Deserialization"}, "insecure_deserialization"),
    ({"type": "XPath Injection"}, "xpath_injection"),
    ({"type": "GraphQL Issue"}, "graphql_issue"),
    ({"type": "GraphQL Introspection Enabled"}, "graphql_issue"),
    ({"type": "GraphQL Query Depth Not Limited"}, "graphql_issue"),
    ({"title": "NoSQL Injection via URL parameter 'q'"}, "nosql_injection"),
    ({"title": "LDAP Injection via URL parameter 'uid'"}, "ldap_injection"),
    ({"title": "Insecure Deserialization (pickle) at http://x/import"},
     "insecure_deserialization"),
    ({"title": "XPath Injection via URL parameter 'title'"}, "xpath_injection"),
    ({"title": "GraphQL introspection enabled at http://x/graphql"}, "graphql_issue"),
    ({"title": "GraphQL verbose error disclosure at http://x/graphql"}, "graphql_issue"),
])
def test_secondary_rules_for_module_less_findings(finding, expected):
    assert finding_kind(finding) == expected


@pytest.mark.parametrize("finding", [
    {},
    {"title": "Something entirely novel"},
    {"cwe_id": "CWE-79"},                          # CWE-79 without a payload is not XSS
    {"module": "unknown_module", "title": "novel"},
    {"type": "unknown_type", "title": "novel"},
    {"cwe_id": "CWE-200", "title": "novel"},
    "not-a-dict",
    None,
])
def test_unrecognised_findings_fall_back_to_other(finding):
    assert finding_kind(finding) == OTHER_KIND
