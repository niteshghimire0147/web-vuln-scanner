"""
Software-quality unit tests for modules/xxe_scanner.py (Phase 8, §L.1.3).

Covers the targeting heuristic (XML-suggestive parameter names / paths /
content type), the frozen file-marker pair inside an XML-ish response, the
false-positive guards (HTML error pages, reflection-only, 404, "not found"
bodies, static baselines, incomplete marker pairs), the probe caps (5 payloads
per candidate, 5 candidates per endpoint), GET-only behaviour and the response
context. All HTTP is mocked with ``responses`` — no live network.
"""
import json
import os
import sys
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import requests
import responses as rmock

from modules.xxe_scanner import (DEFAULT_PAYLOADS, MAX_CANDIDATE_PARAMS, MAX_PAYLOADS,
                                 XxeScanner, is_xml_param, is_xml_path, is_xml_response)

TARGET = "http://xxe.local"
PASSWD = ("root:x:0:0:root:/root:/bin/bash\n"
          "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
          "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n")
XML_DECL = '<?xml version="1.0"?>'
XML_CT = {"Content-Type": "text/xml"}
HTML_CT = {"Content-Type": "text/html"}


def make_scanner(**kw):
    return XxeScanner(session=requests.Session(), target_url=TARGET, verbose=False, **kw)


def _param(request, name="xml"):
    query = parse_qs(urlsplit(request.url).query, keep_blank_values=True)
    return (query.get(name) or [""])[0]


def _serve(body_for, headers=XML_CT, path="/api/xml", name="xml"):
    def callback(request):
        return (200, headers, body_for(_param(request, name)))
    rmock.add_callback(rmock.GET, f"{TARGET}{path}", callback=callback)


# ── Targeting heuristic (pure logic) ─────────────────────────────────────────

def test_xml_path_hints():
    assert is_xml_path("http://t/api/xml?x=1") is True
    assert is_xml_path("http://t/service.xml") is True
    assert is_xml_path("http://t/soap/endpoint") is True
    assert is_xml_path("http://t/wsdl") is True
    assert is_xml_path("http://t/api/users?id=1") is False


def test_xml_param_names():
    for name in ("xml", "XML", "data", "request", "soap", "input", "body"):
        assert is_xml_param(name) is True
    for name in ("id", "q", "file", ""):
        assert is_xml_param(name) is False


def test_xml_response_rule():
    assert is_xml_response("application/xml", "x") is True
    assert is_xml_response("text/xml; charset=utf-8", "x") is True
    assert is_xml_response("text/html", "<html><body>root:x:0:0: /bin/</body></html>") is False
    assert is_xml_response("text/html", XML_DECL + "<r>root:x:0:0: /bin/</r>") is True
    assert is_xml_response("text/plain", "<root>value</root>") is True
    assert is_xml_response("text/plain", "no markup here") is False


def test_default_payloads_are_external_entity_documents():
    assert DEFAULT_PAYLOADS
    assert all("<!ENTITY" in p and "SYSTEM" in p for p in DEFAULT_PAYLOADS)
    s = make_scanner()
    assert s._payloads == list(DEFAULT_PAYLOADS)


# ── Detection + finding shape ────────────────────────────────────────────────

@rmock.activate
def test_marker_pair_in_an_xml_response_is_a_finding():
    _serve(lambda v: XML_DECL + f"<r>{PASSWD}</r>" if "etc/passwd" in v
           else XML_DECL + "<r>ok</r>")
    s = make_scanner(custom_payloads=[
        XML_DECL + '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        '<root>&xxe;</root>'])
    s.scan_url_params([{"url": f"{TARGET}/api/xml?xml=1", "param_name": "xml"}])

    assert len(s.findings) == 1
    f = s.findings[0]
    assert f["type"] == "XML External Entity Injection"
    assert f["title"] == "XML External Entity Injection via 'xml'"
    assert f["severity"] == "HIGH" and f["cwe_id"] == "CWE-611"
    assert f["owasp_id"] == "A05:2021" and f["parameter"] == "xml"
    assert f["module"] == "xxe"
    assert f["evidence"] == (f"xxe: {TARGET}/api/xml?xml=1 param xml "
                             "file passwd marker root:x:0:0:")
    assert f["verification_status"] == "unverified" and f["source"] == "native"
    assert f["response_status"] == 200 and f["payload_sent"] == f["payload"]
    assert "root:x:0:0:" in (f["response_body_excerpt"] or "")
    json.dumps(f)


@rmock.activate
@pytest.mark.parametrize("body,file_id,severity", [
    ("[fonts]\r\n[extensions]\r\n", "win_ini", "HIGH"),
    ("PATH=/usr/bin\nHOME=/root\n", "environ", "CRITICAL"),
    ("[Unit]\nDescription=Test\nAfter=x\n", "systemd", "MEDIUM"),
])
def test_each_marker_family_is_recognised(body, file_id, severity):
    _serve(lambda v: XML_DECL + f"<r>{body}</r>" if v != "1" else XML_DECL + "<r>ok</r>")
    s = make_scanner(custom_payloads=[DEFAULT_PAYLOADS[0]])
    s.scan_url_params([{"url": f"{TARGET}/api/xml?xml=1", "param_name": "xml"}])

    assert len(s.findings) == 1
    f = s.findings[0]
    assert f["severity"] == severity
    assert f"file {file_id} marker " in f["evidence"]


# ── False-positive guards ────────────────────────────────────────────────────

@rmock.activate
def test_html_error_page_holding_marker_content_is_not_a_finding():
    _serve(lambda v: f"<html><body>{PASSWD}</body></html>", headers=HTML_CT)
    s = make_scanner(custom_payloads=[DEFAULT_PAYLOADS[0]])
    s.scan_url_params([{"url": f"{TARGET}/api/xml?xml=1", "param_name": "xml"}])
    assert s.findings == []


@rmock.activate
def test_plain_text_response_without_xml_markup_is_not_a_finding():
    _serve(lambda v: PASSWD, headers={"Content-Type": "text/plain"})
    s = make_scanner(custom_payloads=[DEFAULT_PAYLOADS[0]])
    s.scan_url_params([{"url": f"{TARGET}/api/xml?xml=1", "param_name": "xml"}])
    assert s.findings == []


@rmock.activate
def test_reflection_only_response_is_not_a_finding():
    _serve(lambda v: f"<r>{v}</r>")
    s = make_scanner(custom_payloads=[DEFAULT_PAYLOADS[0]])
    s.scan_url_params([{"url": f"{TARGET}/api/xml?xml=1", "param_name": "xml"}])
    assert s.findings == []


@rmock.activate
def test_error_status_is_not_a_finding():
    rmock.add(rmock.GET, f"{TARGET}/api/xml", status=500,
              body=XML_DECL + f"<r>{PASSWD}</r>", content_type="text/xml")
    s = make_scanner(custom_payloads=[DEFAULT_PAYLOADS[0]])
    s.scan_url_params([{"url": f"{TARGET}/api/xml?xml=1", "param_name": "xml"}])
    assert s.findings == []


@rmock.activate
def test_not_found_only_body_is_not_a_finding():
    _serve(lambda v: XML_DECL + "<r>no such document</r>")
    s = make_scanner(custom_payloads=[DEFAULT_PAYLOADS[0]])
    s.scan_url_params([{"url": f"{TARGET}/api/xml?xml=1", "param_name": "xml"}])
    assert s.findings == []


@rmock.activate
def test_incomplete_marker_pair_is_not_a_finding():
    _serve(lambda v: XML_DECL + "<r>root:x:0:0: truncated</r>")
    s = make_scanner(custom_payloads=[DEFAULT_PAYLOADS[0]])
    s.scan_url_params([{"url": f"{TARGET}/api/xml?xml=1", "param_name": "xml"}])
    assert s.findings == []

    rmock.reset()
    _serve(lambda v: XML_DECL + "<r>listing /bin/ and /sbin/</r>")
    s = make_scanner(custom_payloads=[DEFAULT_PAYLOADS[0]])
    s.scan_url_params([{"url": f"{TARGET}/api/xml?xml=1", "param_name": "xml"}])
    assert s.findings == []


@rmock.activate
def test_static_baseline_content_is_not_a_finding():
    _serve(lambda v: XML_DECL + f"<r>{PASSWD}</r>")
    s = make_scanner(custom_payloads=[DEFAULT_PAYLOADS[0]])
    s.scan_url_params([{"url": f"{TARGET}/api/xml?xml=1", "param_name": "xml"}])
    assert s.findings == []


# ── Targeting heuristic (request behaviour) ─────────────────────────────────

@rmock.activate
def test_non_xml_parameter_and_path_are_not_probed():
    _serve(lambda v: XML_DECL + f"<r>{PASSWD}</r>", headers=HTML_CT, path="/page",
           name="id")
    s = make_scanner(custom_payloads=[DEFAULT_PAYLOADS[0]])
    s.scan_url_params([{"url": f"{TARGET}/page?id=1", "param_name": "id"}])
    assert s.findings == []
    assert len(rmock.calls) == 1              # the baseline content-type sniff only


@rmock.activate
def test_xml_suggesting_parameter_name_is_probed():
    _serve(lambda v: XML_DECL + f"<r>{PASSWD}</r>" if v != "1" else XML_DECL + "<r>ok</r>",
           headers=HTML_CT, path="/page", name="xml")
    s = make_scanner(custom_payloads=[DEFAULT_PAYLOADS[0]])
    s.scan_url_params([{"url": f"{TARGET}/page?xml=1", "param_name": "xml"}])
    assert len(s.findings) == 1


@rmock.activate
def test_xml_content_type_makes_a_plain_parameter_a_candidate():
    _serve(lambda v: XML_DECL + f"<r>{PASSWD}</r>" if v != "1" else XML_DECL + "<r>ok</r>",
           headers=XML_CT, path="/page", name="q")
    s = make_scanner(custom_payloads=[DEFAULT_PAYLOADS[0]])
    s.scan_url_params([{"url": f"{TARGET}/page?q=1", "param_name": "q"}])
    assert len(s.findings) == 1


@rmock.activate
def test_payloads_and_candidates_are_capped():
    _serve(lambda v: XML_DECL + "<r>ok</r>")
    payloads = [XML_DECL + f'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/{i}">]>'
                '<root>&xxe;</root>' for i in range(12)]
    s = make_scanner(custom_payloads=payloads)
    s.scan_url_params([{"url": f"{TARGET}/api/xml?xml=1", "param_name": "xml"}])
    assert len(rmock.calls) == 1 + MAX_PAYLOADS      # baseline + 5 payloads

    rmock.reset()
    _serve(lambda v: XML_DECL + "<r>ok</r>")
    s = make_scanner(custom_payloads=[DEFAULT_PAYLOADS[0]])
    params = [{"url": f"{TARGET}/api/xml?p{i}=1", "param_name": f"p{i}"}
              for i in range(8)]
    s.scan_url_params(params)
    # per candidate: 1 baseline + 1 payload; the 6th+ candidate is skipped
    assert len(rmock.calls) == MAX_CANDIDATE_PARAMS * 2


# ── GET-only, entry points ──────────────────────────────────────────────────

@rmock.activate
def test_post_form_is_never_submitted():
    _serve(lambda v: XML_DECL + f"<r>{PASSWD}</r>")
    s = make_scanner(custom_payloads=[DEFAULT_PAYLOADS[0]])
    s.scan_forms([{"action": f"{TARGET}/api/xml", "method": "POST",
                   "inputs": [{"name": "xml", "type": "text"}]}])
    assert len(rmock.calls) == 0
    assert s.findings == []


@rmock.activate
def test_get_form_with_an_xml_field_is_scanned():
    _serve(lambda v: XML_DECL + f"<r>{PASSWD}</r>" if v != "1" else XML_DECL + "<r>ok</r>",
           path="/soap", name="xml")
    s = make_scanner(custom_payloads=[DEFAULT_PAYLOADS[0]])
    s.scan_forms([{"action": f"{TARGET}/soap", "method": "GET",
                   "inputs": [{"name": "xml", "type": "text"}]}])
    assert len(s.findings) == 1
    assert s.findings[0]["title"] == "XML External Entity Injection via GET form"


@rmock.activate
def test_get_form_without_xml_hints_is_skipped():
    _serve(lambda v: XML_DECL + f"<r>{PASSWD}</r>", path="/search", name="q")
    s = make_scanner(custom_payloads=[DEFAULT_PAYLOADS[0]])
    s.scan_forms([{"action": f"{TARGET}/search", "method": "GET",
                   "inputs": [{"name": "q", "type": "text"}]}])
    assert len(rmock.calls) == 0
    assert s.findings == []


@rmock.activate
def test_scan_uses_the_targets_own_query_parameters():
    _serve(lambda v: XML_DECL + f"<r>{PASSWD}</r>" if v != "1" else XML_DECL + "<r>ok</r>")
    s = XxeScanner(session=requests.Session(), target_url=f"{TARGET}/api/xml?xml=1",
                   custom_payloads=[DEFAULT_PAYLOADS[0]], verbose=False)
    s.scan()
    assert len(s.findings) == 1
    assert s.findings[0]["evidence"].startswith(f"xxe: {TARGET}/api/xml?xml=1 param xml ")


@rmock.activate
def test_request_exception_is_skipped():
    def boom(request):
        raise requests.ConnectionError("down")

    rmock.add_callback(rmock.GET, f"{TARGET}/api/xml", callback=boom)
    s = make_scanner(custom_payloads=[DEFAULT_PAYLOADS[0]])
    s.scan_url_params([{"url": f"{TARGET}/api/xml?xml=1", "param_name": "xml"}])
    assert s.findings == []
