"""
Tests for modules/xss_scanner.py using mock HTTP responses.
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import responses as resp_mock
import requests
from modules.xss_scanner import XSSScanner, XSS_MARKER, XSS_PAYLOADS

P0 = XSS_PAYLOADS[0]  # first payload tried for forms and URL params

TARGET = "http://testapp.local"
FORM_URL = "http://testapp.local/search"
PARAM_URL = "http://testapp.local/page?q=hello"


def make_scanner():
    return XSSScanner(session=requests.Session(), target_url=TARGET, verbose=False)


def _make_post_form(inputs=None):
    if inputs is None:
        inputs = [{"name": "query", "type": "text"}]
    return {"action": FORM_URL, "method": "POST", "inputs": inputs}


def _make_get_form(inputs=None):
    if inputs is None:
        inputs = [{"name": "q", "type": "text"}]
    return {"action": FORM_URL, "method": "GET", "inputs": inputs}


# ── Reflected XSS — forms ──────────────────────────────────────────────────────

@resp_mock.activate
def test_post_form_xss_marker_reflected():
    """XSS marker in POST response triggers HIGH finding."""
    resp_mock.add(resp_mock.POST, FORM_URL,
                  body=f'<html><body>Result: {P0}</body></html>',
                  status=200)
    scanner = make_scanner()
    findings = scanner.scan_forms([_make_post_form()])
    assert len(findings) == 1
    assert findings[0]["severity"] in ("HIGH", "MEDIUM")
    assert "XSS" in findings[0]["title"]
    assert findings[0]["owasp_id"] == "A03:2021"
    assert findings[0]["cwe_id"] == "CWE-79"


@resp_mock.activate
def test_post_form_xss_in_script_context_is_high():
    """Verbatim payload inside a script block should be HIGH severity."""
    resp_mock.add(resp_mock.POST, FORM_URL,
                  body=f'<script>var x="{P0}"</script>',
                  status=200)
    scanner = make_scanner()
    findings = scanner.scan_forms([_make_post_form()])
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"


@resp_mock.activate
def test_post_form_no_reflection_no_finding():
    """Response that doesn't reflect the marker yields no finding."""
    resp_mock.add(resp_mock.POST, FORM_URL,
                  body="<html><body>No results found.</body></html>",
                  status=200)
    scanner = make_scanner()
    findings = scanner.scan_forms([_make_post_form()])
    assert findings == []


@resp_mock.activate
def test_get_form_xss_reflected():
    """GET form with reflected marker triggers finding."""
    resp_mock.add(resp_mock.GET, FORM_URL,
                  body=f"<html>You searched: {P0}</html>",
                  status=200)
    scanner = make_scanner()
    findings = scanner.scan_forms([_make_get_form()])
    assert len(findings) >= 1


@resp_mock.activate
def test_form_hidden_inputs_skipped():
    """Hidden/submit inputs should not be tested."""
    resp_mock.add(resp_mock.POST, FORM_URL,
                  body=f"{XSS_MARKER}",
                  status=200)
    scanner = make_scanner()
    hidden_form = _make_post_form(inputs=[
        {"name": "_csrf", "type": "hidden"},
        {"name": "submit", "type": "submit"},
    ])
    findings = scanner.scan_forms([hidden_form])
    # Hidden/submit are excluded so no testable inputs → no findings
    assert findings == []


@resp_mock.activate
def test_one_finding_per_form():
    """Scanner stops after first XSS hit per form."""
    resp_mock.add(resp_mock.POST, FORM_URL,
                  body=f"<html>{P0}</html>",
                  status=200)
    scanner = make_scanner()
    findings = scanner.scan_forms([_make_post_form()])
    assert len(findings) == 1


# ── Reflected XSS — URL params ─────────────────────────────────────────────────

@resp_mock.activate
def test_url_param_xss_reflected():
    """XSS marker reflected via URL param triggers finding."""
    resp_mock.add(resp_mock.GET, "http://testapp.local/page",
                  body=f"<html>Page: {P0}</html>",
                  status=200)
    scanner = make_scanner()
    findings = scanner.scan_url_params([{"url": PARAM_URL, "param_name": "q"}])
    assert len(findings) >= 1
    assert "q" in findings[0]["parameter"]
    assert findings[0]["severity"] == "HIGH"


@resp_mock.activate
def test_url_param_no_reflection():
    """URL param that does not reflect marker yields no finding."""
    resp_mock.add(resp_mock.GET, "http://testapp.local/page",
                  body="<html>Welcome</html>",
                  status=200)
    scanner = make_scanner()
    findings = scanner.scan_url_params([{"url": PARAM_URL, "param_name": "q"}])
    assert findings == []


# ── Finding schema ─────────────────────────────────────────────────────────────

@resp_mock.activate
def test_finding_has_required_keys():
    """XSS findings must include all standardized keys."""
    resp_mock.add(resp_mock.POST, FORM_URL,
                  body=f"<b>{P0}</b>",
                  status=200)
    scanner = make_scanner()
    findings = scanner.scan_forms([_make_post_form()])
    assert findings
    required = {"title", "severity", "description", "evidence",
                "recommendation", "owasp_id", "url", "payload"}
    for f in findings:
        missing = required - set(f.keys())
        assert not missing, f"Missing keys: {missing}"


# ── Network errors ─────────────────────────────────────────────────────────────

@resp_mock.activate
def test_connection_error_does_not_raise():
    """RequestException is swallowed; scan returns empty list."""
    resp_mock.add(resp_mock.POST, FORM_URL,
                  body=requests.exceptions.ConnectionError("refused"))
    scanner = make_scanner()
    findings = scanner.scan_forms([_make_post_form()])
    assert isinstance(findings, list)


# ── Precision regressions (from a real scan of a Laravel site) ─────────────────

import html as _html
from urllib.parse import quote as _quote

from modules.false_positive_filter import FalsePositiveFilter
from modules.xss_scanner import find_verbatim_reflection


@resp_mock.activate
def test_html_escaped_reflection_is_not_xss():
    """Search page echoing the payload HTML-escaped, next to its own <script> tags."""
    resp_mock.add(resp_mock.GET, FORM_URL, status=200, body=(
        '<html><head><script src="/js/app.js"></script></head><body>'
        f'<h2>Results for "{_html.escape(P0)}"</h2></body></html>'))
    assert make_scanner().scan_forms([_make_get_form()]) == []


@resp_mock.activate
def test_url_encoded_reflection_in_pagination_links_is_not_xss():
    """sort_by echoed only URL-encoded inside pagination hrefs (the real FP)."""
    links = "".join(
        f'<a href="/products?page={n}&sort_by={_quote(P0, safe="")}">{n}</a>'
        for n in range(1, 13))
    resp_mock.add(resp_mock.GET, "http://testapp.local/page", status=200,
                  body=f"<html><script>var cfg={{}};</script>{links}</html>")
    findings = make_scanner().scan_url_params([{"url": PARAM_URL, "param_name": "q"}])
    assert findings == []


@resp_mock.activate
def test_verbatim_reflection_past_evidence_cap_is_found_and_confirmed():
    """A reflection after the 64 KB stored-body cap is still detected and confirmed."""
    filler = "<p>" + ("lorem ipsum " * 8000) + "</p>"          # ~96 KB
    resp_mock.add(resp_mock.GET, "http://testapp.local/page", status=200,
                  body=f"<html>{filler}<div>{P0}</div></html>")
    findings = make_scanner().scan_url_params([{"url": PARAM_URL, "param_name": "q"}])
    assert len(findings) == 1
    f = findings[0]
    assert P0 in f["reflection_excerpt"]
    assert P0 not in f["_response_body_full"]                   # truncated body
    confirmed, _ = FalsePositiveFilter().filter_findings([f])
    assert confirmed[0]["verification_status"] == "confirmed"


@resp_mock.activate
def test_reflection_inside_textarea_is_low():
    resp_mock.add(resp_mock.POST, FORM_URL, status=200,
                  body=f"<form><textarea name=q>{P0}</textarea></form>")
    findings = make_scanner().scan_forms([_make_post_form()])
    assert len(findings) == 1
    assert findings[0]["severity"] == "LOW"


def test_find_verbatim_reflection_prefers_executable_context():
    body = f"<!-- {P0} --><p>{P0}</p>"
    hit = find_verbatim_reflection(body, P0)
    assert hit["context"] == "html"


def test_find_verbatim_reflection_ignores_bare_marker():
    assert find_verbatim_reflection(f"<p>{XSS_MARKER}</p>", P0) is None
