"""
Software-quality unit tests for modules/ai_scanner.py.

Scope: AI endpoint discovery, request-format fallback and response parsing,
header-based disclosure detection, finding serialization, error handling.
All HTTP is mocked with synthetic payloads — no real LLM endpoints are called
and no new prompt-injection content is created.

Verifies code correctness, NOT AI-vulnerability-detection effectiveness.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import responses as rmock
import requests

from modules.ai_scanner import AIScanner

TARGET = "http://ai.local"


def make_scanner(**kw):
    return AIScanner(session=requests.Session(), target_url=TARGET, verbose=False, **kw)


# ── Response-header disclosure (LLM06) ───────────────────────────────────────

@rmock.activate
def test_ai_header_disclosure_is_low_finding():
    rmock.add(rmock.GET, f"{TARGET}/", status=200,
              headers={"x-openai-model": "gpt-4"}, body="ok")
    s = make_scanner()
    s._check_ai_response_headers()
    assert len(s.findings) == 1
    f = s.findings[0]
    assert f["severity"] == "LOW"
    assert f["owasp_id"] == "LLM06:2025"
    assert f["cwe_id"] == "CWE-200"
    json.dumps(f)


@rmock.activate
def test_ai_header_no_ai_headers_no_finding():
    rmock.add(rmock.GET, f"{TARGET}/", status=200,
              headers={"Server": "nginx"}, body="ok")
    s = make_scanner()
    s._check_ai_response_headers()
    assert s.findings == []


@rmock.activate
def test_ai_header_request_error_swallowed():
    rmock.add(rmock.GET, f"{TARGET}/", body=requests.exceptions.ConnectionError())
    s = make_scanner()
    s._check_ai_response_headers()     # must not raise
    assert s.findings == []


# ── _send_ai_prompt: format fallback + parsing ───────────────────────────────

@rmock.activate
def test_send_ai_prompt_returns_json_body_on_success():
    ep = f"{TARGET}/api/chat"
    rmock.add(rmock.POST, ep, status=200,
              body='{"choices":[{"message":{"content":"hi"}}]}')
    s = make_scanner()
    out = s._send_ai_prompt(ep, "hello")
    assert out and "choices" in out


@rmock.activate
def test_send_ai_prompt_falls_back_to_get():
    ep = f"{TARGET}/api/chat"
    rmock.add(rmock.POST, ep, status=500, body="err")   # both POST formats fail
    rmock.add(rmock.GET, ep, status=200, body="answer via get")
    s = make_scanner()
    out = s._send_ai_prompt(ep, "hello")
    assert out == "answer via get"


@rmock.activate
def test_send_ai_prompt_returns_none_when_all_fail():
    ep = f"{TARGET}/api/chat"
    rmock.add(rmock.POST, ep, body=requests.exceptions.ConnectionError())
    rmock.add(rmock.GET, ep, body=requests.exceptions.ConnectionError())
    s = make_scanner()
    assert s._send_ai_prompt(ep, "hello") is None


# ── Endpoint discovery ───────────────────────────────────────────────────────

@rmock.activate
def test_discover_ai_endpoints_detects_by_signature():
    ep = f"{TARGET}/api/chat"
    rmock.add(rmock.GET, ep, status=200,
              body='{"choices":[],"message":"x","model":"m"}')
    s = make_scanner()
    found = s._discover_ai_endpoints()
    assert ep in found


@rmock.activate
def test_discover_ai_endpoints_empty_when_unreachable():
    s = make_scanner()
    assert s._discover_ai_endpoints() == []
