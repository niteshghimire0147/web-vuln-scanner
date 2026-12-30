"""
Software-quality unit tests for modules/ldap_scanner.py (Phase 12, §M.2).

Covers the frozen LDAP marker-pair table (engine signatures per LDAP server),
the false-positive guards (signature without confirm, reflection-only, generic
500 without an LDAP signature, a static baseline that already carries the
marker), GET-only behaviour, payload bounds and the evidence line. All HTTP is
mocked with ``responses`` — no live network.
"""
import json
import os
import sys
from urllib.parse import unquote_plus

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import requests
import responses as rmock

from modules.ldap_scanner import (DEFAULT_PAYLOADS, LDAP_MARKERS, MAX_PAYLOADS,
                                  LdapScanner, match_ldap_marker)

TARGET = "http://ldap.local"
ENDPOINT = f"{TARGET}/search?user=alice"


def make_scanner(**kw):
    return LdapScanner(session=requests.Session(), target_url=TARGET, verbose=False, **kw)


def _serve(fragment):
    """Register a callback on GET /search; ``fragment(unquoted_url)`` -> (status, body)."""
    def callback(request):
        status, body = fragment(unquote_plus(request.url))
        return (status, {"Content-Type": "text/html"}, body)
    rmock.add_callback(rmock.GET, f"{TARGET}/search", callback=callback)


def _url_param(url=ENDPOINT, name="user"):
    return [{"url": url, "param_name": name}]


# ── Frozen marker-pair table + matcher ───────────────────────────────────────

def test_ldap_markers_table_is_frozen():
    engines = {row[0] for row in LDAP_MARKERS}
    assert engines == {"openldap", "activedirectory", "jndi", "python_ldap"}
    pairs = {(engine, sig): confirms for engine, sig, confirms in LDAP_MARKERS}
    assert "Invalid DN syntax" in pairs[("openldap", "ldap_search:")]
    assert "Protocol error" in pairs[("openldap", "ldap_search:")]
    assert "00002020" in pairs[("activedirectory", "LDAP: error code")]
    assert "invalidDNSyntax" in pairs[("activedirectory", "LDAP: error code")]
    assert "CommunicationException" in pairs[("jndi", "javax.naming")]
    assert "INVALID_CREDENTIALS" in pairs[("python_ldap", "ldap.")]


def test_match_ldap_marker_requires_the_signature_and_a_confirm():
    assert match_ldap_marker("ldap_search: Invalid DN syntax (34)") == (
        "openldap", "ldap_search:", "Invalid DN syntax")
    assert match_ldap_marker("ldap_search: something else") is None      # no confirm
    assert match_ldap_marker("Invalid DN syntax (34)", baseline=None) == (
        "openldap", "Invalid DN syntax", "(34)")
    assert match_ldap_marker("javax.naming alone is not an error") is None
    assert match_ldap_marker("") is None


def test_match_ldap_marker_rejects_payload_and_baseline_matches():
    body = "ldap_search: Invalid DN syntax (34)"
    assert match_ldap_marker(body, payload="ldap_search: Invalid DN syntax") is None
    assert match_ldap_marker(body, baseline=body) is None


def test_ldap_payloads_use_filter_metacharacters():
    joined = "\n".join(DEFAULT_PAYLOADS)
    assert ")(|(objectClass=*" in joined
    assert "admin)(&(password=*" in joined and "%00" in joined


# ── Error-based detection per LDAP server ────────────────────────────────────

@pytest.mark.parametrize("engine,body", [
    ("openldap", "<p>ldap_search: Invalid DN syntax (34)</p>"),
    ("openldap", "<p>ldap_search: Protocol error</p>"),
    ("activedirectory", "<p>LDAP: error code 34 - 00002020: invalidDNSyntax</p>"),
    ("jndi", "<p>javax.naming.CommunicationException: connection refused</p>"),
    ("python_ldap", "<p>ldap.LDAPError: ('ldap.INVALID_CREDENTIALS', 'invalid')</p>"),
])
@rmock.activate
def test_ldap_error_signature_is_a_high_finding(engine, body):
    _serve(lambda url: (200, body) if "*" in url else (200, "<p>ok</p>"))
    s = make_scanner(custom_payloads=["*"])
    s.scan_url_params(_url_param())

    assert len(s.findings) == 1
    f = s.findings[0]
    assert f["type"] == "LDAP Injection" and f["module"] == "ldap"
    assert f["ldap_engine"] == engine
    assert f["severity"] == "HIGH" and f["cwe_id"] == "CWE-90"
    assert f["owasp_id"] == "A03:2021" and f["parameter"] == "user"
    assert f["payload"] == "*"
    assert f["verification_status"] == "unverified" and f["source"] == "native"
    assert f["evidence"].startswith(f"ldap: {ENDPOINT} param user engine {engine} marker ")
    assert f["response_status"] == 200
    json.dumps(f)


@rmock.activate
def test_ldap_url_param_finding_shape():
    _serve(lambda url: (200, "ldap_search: Invalid DN syntax (34)") if "*" in url
           else (200, "<p>ok</p>"))
    s = make_scanner(custom_payloads=["*)(|(objectClass=*"])
    s.scan_url_params(_url_param())

    f = s.findings[0]
    assert f["title"] == "LDAP Injection via URL parameter 'user'"
    assert f["evidence"] == (f"ldap: {ENDPOINT} param user engine openldap "
                             "marker ldap_search:")
    assert f["payload"] == "*)(|(objectClass=*"


# ── False-positive guards ────────────────────────────────────────────────────

@rmock.activate
def test_reflection_only_is_not_a_finding():
    _serve(lambda url: (200, f"<p>you sent: {url}</p>"))
    s = make_scanner(custom_payloads=["*"])
    s.scan_url_params(_url_param())
    assert s.findings == []


@rmock.activate
def test_generic_500_without_ldap_signature_is_not_a_finding():
    _serve(lambda url: (500, "<h1>Internal Server Error</h1>"))
    s = make_scanner(custom_payloads=["*"])
    s.scan_url_params(_url_param())
    assert s.findings == []


@rmock.activate
def test_static_baseline_carrying_the_marker_is_not_a_finding():
    _serve(lambda url: (200, "ldap_search: Invalid DN syntax (34)"))
    s = make_scanner(custom_payloads=["*"])
    s.scan_url_params(_url_param())
    assert s.findings == []


# ── GET-only behaviour, bounds, errors ───────────────────────────────────────

@rmock.activate
def test_get_form_is_scanned_and_finding_says_form():
    _serve(lambda url: (200, "ldap_search: Protocol error") if "*" in url
           else (200, "<p>ok</p>"))
    s = make_scanner(custom_payloads=["*"])
    s.scan_forms([{"action": f"{TARGET}/search", "method": "GET",
                   "inputs": [{"name": "user", "type": "text", "value": ""}]}])
    assert len(s.findings) == 1
    assert s.findings[0]["title"] == "LDAP Injection via GET form"


@rmock.activate
def test_post_form_is_never_submitted():
    posted = []

    def callback(request):
        posted.append(request)
        return (200, {"Content-Type": "text/html"}, "ok")

    rmock.add_callback(rmock.POST, f"{TARGET}/search", callback=callback)
    s = make_scanner(custom_payloads=["*"])
    s.scan_forms([{"action": f"{TARGET}/search", "method": "POST",
                   "inputs": [{"name": "user", "type": "text", "value": ""}]}])
    assert posted == [] and s.findings == []


@rmock.activate
def test_scan_uses_the_targets_own_query_parameters():
    _serve(lambda url: (200, "ldap_search: Protocol error") if "*" in url else (200, "ok"))
    s = make_scanner(custom_payloads=["*"])
    s.target = ENDPOINT
    s.scan()
    assert len(s.findings) == 1 and s.findings[0]["parameter"] == "user"


def test_payload_list_is_bounded():
    s = make_scanner(custom_payloads=[f"x)(|(cn=*{i}" for i in range(80)])
    assert len(s._payloads) == MAX_PAYLOADS


@rmock.activate
def test_request_exception_is_skipped():
    rmock.add(rmock.GET, f"{TARGET}/search", body=requests.ConnectionError("boom"))
    s = make_scanner(custom_payloads=["*"])
    s.scan_url_params(_url_param())
    assert s.findings == []


@rmock.activate
def test_parameter_is_probed_once():
    def callback(request):
        url = unquote_plus(request.url)
        return (200, {"Content-Type": "text/html"},
                "ldap_search: Protocol error" if "*" in url else "ok")

    rmock.add_callback(rmock.GET, f"{TARGET}/search", callback=callback)
    s = make_scanner(custom_payloads=["*"])
    s.scan_url_params(_url_param())
    s.scan_url_params(_url_param())
    assert len(s.findings) == 1

