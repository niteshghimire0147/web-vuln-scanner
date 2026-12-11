"""
Software-quality unit tests for modules/api_scanner.py.

Scope: CORS header-reflection logic, verbose-error signature detection,
endpoint discovery/dedup, result formatting and serialization, error handling.
All responses are mocked; no live API calls.

Verifies code correctness, NOT API-vulnerability-detection effectiveness.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import responses as rmock
import requests

from modules.api_scanner import APIScanner

TARGET = "http://api.local"


def make_scanner(**kw):
    return APIScanner(session=requests.Session(), target_url=TARGET, verbose=False, **kw)


# ── CORS: wildcard + credentials = CRITICAL ──────────────────────────────────

@rmock.activate
def test_cors_wildcard_with_credentials_is_critical():
    ep = f"{TARGET}/api/data"
    rmock.add(rmock.OPTIONS, ep, status=200, headers={
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Credentials": "true",
    })
    s = make_scanner()
    s._test_api8_cors(ep)
    assert len(s.findings) == 1
    f = s.findings[0]
    assert f["severity"] == "CRITICAL"
    assert f["cwe_id"] == "CWE-942"
    json.dumps(f)


@rmock.activate
def test_cors_reflected_untrusted_origin_without_creds_is_medium():
    ep = f"{TARGET}/api/data"
    rmock.add(rmock.OPTIONS, ep, status=200, headers={
        "Access-Control-Allow-Origin": "https://evil.com",
    })
    s = make_scanner()
    s._test_api8_cors(ep)
    assert len(s.findings) == 1
    assert s.findings[0]["severity"] == "MEDIUM"
    assert s.findings[0]["cwe_id"] == "CWE-942"


@rmock.activate
def test_cors_reflected_origin_with_creds_is_high():
    ep = f"{TARGET}/api/data"
    rmock.add(rmock.OPTIONS, ep, status=200, headers={
        "Access-Control-Allow-Origin": "https://evil.com",
        "Access-Control-Allow-Credentials": "true",
    })
    s = make_scanner()
    s._test_api8_cors(ep)
    assert s.findings and s.findings[0]["severity"] == "HIGH"


@rmock.activate
def test_cors_no_headers_no_finding():
    ep = f"{TARGET}/api/data"
    rmock.add(rmock.OPTIONS, ep, status=200, body="{}")
    s = make_scanner()
    s._test_api8_cors(ep)
    assert s.findings == []


@rmock.activate
def test_cors_connection_error_is_swallowed():
    ep = f"{TARGET}/api/data"
    rmock.add(rmock.OPTIONS, ep, body=requests.exceptions.ConnectionError())
    s = make_scanner()
    s._test_api8_cors(ep)          # must not raise
    assert s.findings == []


# ── Verbose error / stack-trace exposure ─────────────────────────────────────

@rmock.activate
def test_verbose_error_signature_detected():
    ep = f"{TARGET}/api/data"
    rmock.add(rmock.POST, ep, status=500,
              body="Traceback (most recent call last): org.springframework...")
    s = make_scanner()
    s._test_api8_verbose_errors(ep)
    assert len(s.findings) == 1
    assert s.findings[0]["cwe_id"] == "CWE-209"
    assert s.findings[0]["severity"] == "MEDIUM"
    json.dumps(s.findings[0])


@rmock.activate
def test_verbose_error_generic_message_no_finding():
    ep = f"{TARGET}/api/data"
    rmock.add(rmock.POST, ep, status=400, body='{"error":"bad request"}')
    s = make_scanner()
    s._test_api8_verbose_errors(ep)
    assert s.findings == []


# ── Endpoint discovery / dedup ───────────────────────────────────────────────

@rmock.activate
def test_discover_api_endpoints_returns_live_paths():
    rmock.add(rmock.GET, f"{TARGET}/swagger.json", status=200,
              headers={"Content-Type": "application/json"},
              body='{"openapi":"3.0.0"}')
    s = make_scanner()
    found = s._discover_api_endpoints()
    assert f"{TARGET}/swagger.json" in found


@rmock.activate
def test_discover_api_endpoints_empty_when_nothing_live():
    s = make_scanner()
    assert s._discover_api_endpoints() == []   # all probes ConnectionError


@rmock.activate
def test_discover_api_endpoints_skips_small_non_json_200():
    rmock.add(rmock.GET, f"{TARGET}/swagger.json", status=200,
              headers={"Content-Type": "text/html"}, body="hi")   # <100 bytes
    s = make_scanner()
    assert f"{TARGET}/swagger.json" not in s._discover_api_endpoints()
