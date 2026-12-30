"""
Software-quality unit tests for modules/xpath_scanner.py (Phase 12, §M.3).

Covers the frozen XPath error signatures (engine-specific + the generic
error-only rule), the false-positive guards (generic 500 without a signature,
generic markers on a success response, reflection-only, static baseline),
GET-only behaviour, payload bounds and the evidence line. All HTTP is mocked
with ``responses`` — no live network.
"""
import json
import os
import sys
from urllib.parse import unquote_plus

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import requests
import responses as rmock

from modules.xpath_scanner import (DEFAULT_PAYLOADS, MAX_PAYLOADS,
                                   XPATH_GENERIC_MARKERS, XPATH_SPECIFIC_MARKERS,
                                   XpathScanner, match_xpath_marker)

TARGET = "http://xpath.local"
ENDPOINT = f"{TARGET}/search?q=widget"


def make_scanner(**kw):
    return XpathScanner(session=requests.Session(), target_url=TARGET, verbose=False, **kw)


def _serve(fragment):
    """Register a callback on GET /search; ``fragment(unquoted_url)`` -> (status, body)."""
    def callback(request):
        status, body = fragment(unquote_plus(request.url))
        return (status, {"Content-Type": "text/html"}, body)
    rmock.add_callback(rmock.GET, f"{TARGET}/search", callback=callback)


def _url_param(url=ENDPOINT, name="q"):
    return [{"url": url, "param_name": name}]


# ── Frozen marker tables + matcher ───────────────────────────────────────────

def test_xpath_marker_tables_are_frozen():
    assert XPATH_SPECIFIC_MARKERS == (
        ("java", "XPathExpressionException"),
        ("java", "Invalid XPath"),
        ("python", "lxml.etree.XPathEvalError"),
        ("python", "XPathSyntaxError"),
        ("dotnet", "System.Xml.XPath.XPathException"),
        ("php", "XPath query error"),
    )
    assert XPATH_GENERIC_MARKERS == ("XPath", "Invalid expression")


def test_specific_markers_match_on_any_response():
    assert match_xpath_marker("javax.xml.xpath.XPathExpressionException", 200) == (
        "java", "XPathExpressionException")
    assert match_xpath_marker("Invalid XPath expression", 200) == ("java", "Invalid XPath")
    assert match_xpath_marker("lxml.etree.XPathEvalError: bad", 200) == (
        "python", "lxml.etree.XPathEvalError")
    assert match_xpath_marker("System.Xml.XPath.XPathException: x", 200) == (
        "dotnet", "System.Xml.XPath.XPathException")
    assert match_xpath_marker("Warning: XPath query error", 200) == (
        "php", "XPath query error")


def test_generic_markers_only_count_on_an_error_response_that_mentions_xpath():
    body = "<h1>XPath processing failed</h1>"
    assert match_xpath_marker(body, 200) is None                  # success response
    assert match_xpath_marker(body, 500) == ("generic", "XPath")  # error response
    assert match_xpath_marker("Invalid expression", 500) is None  # no XPath context
    assert match_xpath_marker("xpath: Invalid expression", 500) == (
        "generic", "Invalid expression")
    assert match_xpath_marker("", 500) is None


def test_marker_in_baseline_or_payload_is_not_a_match():
    body = "javax.xml.xpath.XPathExpressionException: bad"
    assert match_xpath_marker(body, 200, baseline=body) is None
    assert match_xpath_marker(body, 200, payload="XPathExpressionException") is None


def test_xpath_payloads_cover_quote_and_nodeset_probes():
    joined = "\n".join(DEFAULT_PAYLOADS)
    assert "' or '1'='1" in joined
    assert "'] | //* | //*['" in joined
    assert "admin' or '1'='1" in joined


# ── Detection per engine ─────────────────────────────────────────────────────

@pytest.mark.parametrize("engine,body", [
    ("java", "<p>javax.xml.xpath.XPathExpressionException: invalid</p>"),
    ("java", "<p>Invalid XPath expression</p>"),
    ("python", "<p>lxml.etree.XPathEvalError: Invalid expression</p>"),
    ("dotnet", "<p>System.Xml.XPath.XPathException: bad query</p>"),
    ("php", "<p>Warning: XPath query error</p>"),
])
@rmock.activate
def test_xpath_error_signature_is_a_high_finding(engine, body):
    _serve(lambda url: (200, body) if "'" in url else (200, "<p>ok</p>"))
    s = make_scanner(custom_payloads=["'"])
    s.scan_url_params(_url_param())

    assert len(s.findings) == 1
    f = s.findings[0]
    assert f["type"] == "XPath Injection" and f["module"] == "xpath"
    assert f["xpath_engine"] == engine
    assert f["severity"] == "HIGH" and f["cwe_id"] == "CWE-643"
    assert f["owasp_id"] == "A03:2021" and f["parameter"] == "q"
    assert f["verification_status"] == "unverified" and f["source"] == "native"
    assert f["evidence"].startswith(f"xpath: {ENDPOINT} param q marker ")
    json.dumps(f)


@rmock.activate
def test_generic_marker_on_an_error_response_is_a_finding():
    _serve(lambda url: (500, "<h1>XPath processing failed</h1>") if "'" in url
           else (200, "<p>ok</p>"))
    s = make_scanner(custom_payloads=["'"])
    s.scan_url_params(_url_param())

    assert len(s.findings) == 1
    f = s.findings[0]
    assert f["xpath_engine"] == "generic"
    assert f["evidence"] == f"xpath: {ENDPOINT} param q marker XPath"
    assert f["response_status"] == 500


@rmock.activate
def test_generic_marker_on_a_success_response_is_not_a_finding():
    _serve(lambda url: (200, "<p>XPath documentation page</p>"))
    s = make_scanner(custom_payloads=["'"])
    s.scan_url_params(_url_param())
    assert s.findings == []


@rmock.activate
def test_xpath_url_param_finding_shape():
    _serve(lambda url: (200, "javax.xml.xpath.XPathExpressionException: bad")
           if "admin" in url else (200, "<p>ok</p>"))
    s = make_scanner(custom_payloads=["admin' or '1'='1"])
    s.scan_url_params(_url_param())

    f = s.findings[0]
    assert f["title"] == "XPath Injection via URL parameter 'q'"
    assert f["payload"] == "admin' or '1'='1"
    assert f["evidence"] == (f"xpath: {ENDPOINT} param q marker "
                             "XPathExpressionException")
    assert f["response_status"] == 200


# ── False-positive guards ────────────────────────────────────────────────────

@rmock.activate
def test_reflection_only_is_not_a_finding():
    _serve(lambda url: (200, f"<p>you sent: {url}</p>"))
    s = make_scanner(custom_payloads=["'"])
    s.scan_url_params(_url_param())
    assert s.findings == []


@rmock.activate
def test_generic_500_without_xpath_signature_is_not_a_finding():
    _serve(lambda url: (500, "<h1>Internal Server Error</h1>"))
    s = make_scanner(custom_payloads=["'"])
    s.scan_url_params(_url_param())
    assert s.findings == []


@rmock.activate
def test_static_baseline_carrying_the_marker_is_not_a_finding():
    _serve(lambda url: (200, "lxml.etree.XPathEvalError: static page"))
    s = make_scanner(custom_payloads=["'"])
    s.scan_url_params(_url_param())
    assert s.findings == []


# ── GET-only behaviour, bounds, errors ───────────────────────────────────────

@rmock.activate
def test_get_form_is_scanned_and_finding_says_form():
    _serve(lambda url: (200, "Invalid XPath expression") if "'" in url
           else (200, "<p>ok</p>"))
    s = make_scanner(custom_payloads=["'"])
    s.scan_forms([{"action": f"{TARGET}/search", "method": "GET",
                   "inputs": [{"name": "q", "type": "text", "value": ""}]}])
    assert len(s.findings) == 1
    assert s.findings[0]["title"] == "XPath Injection via GET form"


@rmock.activate
def test_post_form_is_never_submitted():
    posted = []

    def callback(request):
        posted.append(request)
        return (200, {"Content-Type": "text/html"}, "ok")

    rmock.add_callback(rmock.POST, f"{TARGET}/search", callback=callback)
    s = make_scanner(custom_payloads=["'"])
    s.scan_forms([{"action": f"{TARGET}/search", "method": "POST",
                   "inputs": [{"name": "q", "type": "text", "value": ""}]}])
    assert posted == [] and s.findings == []


@rmock.activate
def test_scan_uses_the_targets_own_query_parameters():
    _serve(lambda url: (200, "Invalid XPath expression") if "'" in url else (200, "ok"))
    s = make_scanner(custom_payloads=["'"])
    s.target = ENDPOINT
    s.scan()
    assert len(s.findings) == 1 and s.findings[0]["parameter"] == "q"


def test_payload_list_is_bounded():
    s = make_scanner(custom_payloads=[f"' or {i}=1 or ''='" for i in range(80)])
    assert len(s._payloads) == MAX_PAYLOADS


@rmock.activate
def test_request_exception_is_skipped():
    rmock.add(rmock.GET, f"{TARGET}/search", body=requests.ConnectionError("boom"))
    s = make_scanner(custom_payloads=["'"])
    s.scan_url_params(_url_param())
    assert s.findings == []


@rmock.activate
def test_parameter_is_probed_once():
    def callback(request):
        return (200, {"Content-Type": "text/html"},
                "Invalid XPath expression" if "'" in unquote_plus(request.url) else "ok")

    rmock.add_callback(rmock.GET, f"{TARGET}/search", callback=callback)
    s = make_scanner(custom_payloads=["'"])
    s.scan_url_params(_url_param())
    s.scan_url_params(_url_param())
    assert len(s.findings) == 1

