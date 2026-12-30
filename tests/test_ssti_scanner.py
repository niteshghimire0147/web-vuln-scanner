"""
Software-quality unit tests for modules/ssti_scanner.py (Phase 8, §L.1.2).

Covers the arithmetic probe/cross-check derivation, the false-positive guards
(reflection-only responses, encoded reflections, a computed number inside a
longer number, a static baseline that already shows the number, a cross-check
that does not compute), GET-only behaviour, payload bounds, the gate claim line
and the response context. All HTTP is mocked with ``responses``.
"""
import html
import json
import os
import re
import sys
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import requests
import responses as rmock

from modules.ssti_scanner import (CONFIG_PROBES, DEFAULT_PAYLOADS, MAX_PAYLOADS,
                                  SstiScanner, result_in, ssti_probes)

TARGET = "http://ssti.local"
PRODUCT = re.compile(r"(\d+)\s*\*\s*(\d+)")


def make_scanner(**kw):
    return SstiScanner(session=requests.Session(), target_url=TARGET, verbose=False, **kw)


def _param(request, name="q"):
    query = parse_qs(urlsplit(request.url).query, keep_blank_values=True)
    return (query.get(name) or [""])[0]


def _serve_vulnerable(request):
    """A template simulator: a numeric product in the value is evaluated."""
    value = _param(request)
    match = PRODUCT.search(value)
    if match is None:
        return (200, {"Content-Type": "text/html"}, "<p>hello</p>")
    a, b = int(match.group(1)), int(match.group(2))
    return (200, {"Content-Type": "text/html"}, f"<p>answer: {a * b}</p>")


def _url_param(url=f"{TARGET}/render?q=hi", name="q"):
    return [{"url": url, "param_name": name}]


# ── Probe derivation (pure logic) ────────────────────────────────────────────

def test_ssti_probes_derives_the_cross_check():
    assert ssti_probes("{{7*7}}") == ("{{7*7}}", "49", "{{7*6}}", "42")
    assert ssti_probes("<%= 7*7 %>") == ("<%= 7*7 %>", "49", "<%= 7*6 %>", "42")
    assert ssti_probes("${7*7}") == ("${7*7}", "49", "${7*6}", "42")
    # B < 2 falls back to (A-1)*B
    assert ssti_probes("{{7*1}}") == ("{{7*1}}", "7", "{{6*1}}", "6")


def test_ssti_probes_skips_rows_without_arithmetic():
    assert ssti_probes("{{.}}") is None
    assert ssti_probes("{{7*'7'}}") is None
    assert ssti_probes("") is None
    assert ssti_probes("{{1*1}}") is None      # (A-1)*B would be 0 — not derivable


def test_result_in_requires_whole_number_boundaries():
    assert result_in("answer: 49;", "49") is True
    assert result_in("value=49px", "49") is True
    assert result_in("1490", "49") is False
    assert result_in("490", "49") is False
    assert result_in("", "49") is False


# ── Detection + finding shape ────────────────────────────────────────────────

@rmock.activate
def test_arithmetic_probe_and_cross_check_admit():
    rmock.add_callback(rmock.GET, f"{TARGET}/render", callback=_serve_vulnerable)
    s = make_scanner(custom_payloads=["{{7*7}}"])
    s.scan_url_params(_url_param())

    assert len(s.findings) == 1
    f = s.findings[0]
    assert f["type"] == "Server-Side Template Injection"
    assert f["title"] == "Server-Side Template Injection via URL parameter 'q'"
    assert f["severity"] == "HIGH" and f["cwe_id"] == "CWE-1336"
    assert f["owasp_id"] == "A03:2021" and f["parameter"] == "q"
    assert f["payload"] == "{{7*7}}"
    assert f["evidence"] == f"ssti: {TARGET}/render?q=hi param q expr {{{{7*7}}}} result 49"
    assert f["template_result"] == "49"
    assert f["verification_status"] == "unverified" and f["source"] == "native"
    assert f["response_status"] == 200 and f["payload_sent"] == "{{7*7}}"
    assert "49" in (f["response_body_excerpt"] or "")
    json.dumps(f)


@rmock.activate
def test_both_the_primary_and_the_cross_check_are_sent():
    rmock.add_callback(rmock.GET, f"{TARGET}/render", callback=_serve_vulnerable)
    s = make_scanner(custom_payloads=["{{7*7}}"])
    s.scan_url_params(_url_param())
    values = [_param(c.request) for c in rmock.calls]
    # The arithmetic proof first; after it succeeds the bounded §M.7 config probes follow.
    assert values == ["1", "{{7*7}}", "{{7*6}}", *CONFIG_PROBES]


# ── False-positive guards ────────────────────────────────────────────────────

@rmock.activate
def test_reflection_only_response_is_not_a_finding():
    def cb(request):
        value = _param(request)
        return (200, {"Content-Type": "text/html"}, f"<p>you said: {value}</p>")
    rmock.add_callback(rmock.GET, f"{TARGET}/render", callback=cb)
    s = make_scanner(custom_payloads=["{{7*7}}"])
    s.scan_url_params(_url_param())
    assert s.findings == []


@rmock.activate
def test_encoded_reflection_only_is_not_a_finding():
    def cb(request):
        value = _param(request)
        return (200, {"Content-Type": "text/html"},
                f"<p>you said: {html.escape(value)}</p>")
    rmock.add_callback(rmock.GET, f"{TARGET}/render", callback=cb)
    s = make_scanner(custom_payloads=["{{7*7}}"])
    s.scan_url_params(_url_param())
    assert s.findings == []


@rmock.activate
def test_a_cross_check_that_does_not_compute_is_not_a_finding():
    def cb(request):
        value = _param(request)
        if "*6" in value:
            return (200, {"Content-Type": "text/html"}, "<p>error</p>")
        return _serve_vulnerable(request)
    rmock.add_callback(rmock.GET, f"{TARGET}/render", callback=cb)
    s = make_scanner(custom_payloads=["{{7*7}}"])
    s.scan_url_params(_url_param())
    assert s.findings == []


@rmock.activate
def test_a_static_number_in_the_baseline_skips_the_probe():
    def cb(request):
        return (200, {"Content-Type": "text/html"}, "<p>price 49 and 42</p>")
    rmock.add_callback(rmock.GET, f"{TARGET}/render", callback=cb)
    s = make_scanner(custom_payloads=["{{7*7}}"])
    s.scan_url_params(_url_param())
    assert s.findings == []
    assert len(rmock.calls) == 1                  # baseline only — the probe was skipped


@rmock.activate
def test_a_result_inside_a_longer_number_is_not_a_match():
    def cb(request):
        return (200, {"Content-Type": "text/html"}, "<p>id 1490</p>")
    rmock.add_callback(rmock.GET, f"{TARGET}/render", callback=cb)
    s = make_scanner(custom_payloads=["{{7*7}}"])
    s.scan_url_params(_url_param())
    assert s.findings == []


@rmock.activate
def test_error_page_is_not_a_finding():
    rmock.add(rmock.GET, f"{TARGET}/render", status=404, body="<p>answer: 49</p>")
    s = make_scanner(custom_payloads=["{{7*7}}"])
    s.scan_url_params(_url_param())
    assert s.findings == []


# ── GET-only: POST forms are never submitted ────────────────────────────────

@rmock.activate
def test_post_form_is_never_submitted():
    rmock.add_callback(rmock.GET, f"{TARGET}/render", callback=_serve_vulnerable)
    s = make_scanner(custom_payloads=["{{7*7}}"])
    forms = [{"action": f"{TARGET}/render", "method": "POST",
              "inputs": [{"name": "q", "type": "text"}]}]
    s.scan_forms(forms)
    assert len(rmock.calls) == 0
    assert s.findings == []


@rmock.activate
def test_get_form_is_scanned_and_reported_as_a_form_finding():
    rmock.add_callback(rmock.GET, f"{TARGET}/render", callback=_serve_vulnerable)
    s = make_scanner(custom_payloads=["{{7*7}}"])
    forms = [{"action": f"{TARGET}/render", "method": "GET",
              "inputs": [{"name": "q", "type": "text"}]}]
    s.scan_forms(forms)

    assert len(s.findings) == 1
    f = s.findings[0]
    assert f["title"] == "Server-Side Template Injection via GET form"
    assert f["evidence"] == f"ssti: {TARGET}/render param q expr {{{{7*7}}}} result 49"


# ── Entry points, payload selection, bounds ─────────────────────────────────

@rmock.activate
def test_scan_uses_the_targets_own_query_parameters():
    rmock.add_callback(rmock.GET, f"{TARGET}/render", callback=_serve_vulnerable)
    s = SstiScanner(session=requests.Session(), target_url=f"{TARGET}/render?q=hi",
                    custom_payloads=["{{7*7}}"])
    s.scan()
    assert len(s.findings) == 1
    assert s.findings[0]["evidence"].startswith(
        f"ssti: {TARGET}/render?q=hi param q expr ")


def test_non_arithmetic_payloads_are_skipped():
    s = make_scanner(custom_payloads=["{{.}}", "{{7*'7'}}", "{{#each .}}{{.}}{{/each}}"])
    assert s._payloads == []


@rmock.activate
def test_payload_list_is_bounded():
    rmock.add_callback(rmock.GET, f"{TARGET}/render", callback=_serve_vulnerable)
    payloads = [f"{{{{7*7}}}}" + (" " * i) for i in range(40)]
    s = make_scanner(custom_payloads=payloads)
    s.scan_url_params(_url_param())
    assert len(rmock.calls) <= 1 + MAX_PAYLOADS   # baseline + at most the cap
    assert len(s.findings) == 1


def test_default_payloads_are_arithmetic_and_exist():
    s = make_scanner()
    assert s._payloads == list(DEFAULT_PAYLOADS)
    assert all(ssti_probes(p) is not None for p in s._payloads)
