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


# ── Precision regressions (from a real scan of a Laravel site) ───────────────

import re as _re

# Laravel catch-all served for every /api/* path, with HTTP 200.
INVALID_ROUTE = '{"data":[],"success":false,"status":404,"message":"Invalid Route"}'
HOMEPAGE = ("<!DOCTYPE html><html><head><title>Shop</title>"
            '<script type="application/ld+json">{"@context":"https://schema.org"}</script>'
            "</head><body>" + "<div class=product>item</div>" * 400 + "</body></html>")


def _api_catch_all():
    rmock.add(rmock.GET, _re.compile(rf"{TARGET}/api/.*"), status=200,
              headers={"Content-Type": "application/json"}, body=INVALID_ROUTE)


@rmock.activate
def test_bola_ignores_json_not_found_envelope():
    _api_catch_all()
    s = make_scanner()
    s._test_api1_bola()
    assert s.findings == []


@rmock.activate
def test_bfla_ignores_json_not_found_envelope():
    for method in (rmock.GET, rmock.POST, rmock.PUT, rmock.DELETE, rmock.PATCH):
        rmock.add(method, _re.compile(rf"{TARGET}/api/.*"), status=200,
                  headers={"Content-Type": "application/json"}, body=INVALID_ROUTE)
    s = make_scanner()
    s._test_api5_bfla()
    assert s.findings == []


@rmock.activate
def test_bfla_ignores_catch_all_identical_to_random_path():
    body = '{"items":[]}'
    for method in (rmock.GET, rmock.POST, rmock.PUT, rmock.DELETE, rmock.PATCH):
        rmock.add(method, _re.compile(rf"{TARGET}/.*"), status=200,
                  headers={"Content-Type": "application/json"}, body=body)
    s = make_scanner()
    s._test_api5_bfla()
    assert s.findings == []


@rmock.activate
def test_bola_still_reports_distinct_objects():
    rmock.add(rmock.GET, f"{TARGET}/api/v1/users/1", status=200,
              headers={"Content-Type": "application/json"},
              body='{"id":1,"email":"a@example.test"}')
    rmock.add(rmock.GET, f"{TARGET}/api/v1/users/2", status=200,
              headers={"Content-Type": "application/json"},
              body='{"id":2,"email":"b@example.test"}')
    s = make_scanner()
    s._test_api1_bola()
    assert len(s.findings) == 1
    assert s.findings[0]["owasp_id"] == "API1:2023"


@rmock.activate
def test_wsdl_query_returning_homepage_is_not_docs_or_api():
    """'/?wsdl' answered with the homepage (which mentions schema.org)."""
    rmock.add(rmock.GET, _re.compile(rf"{TARGET}/(\?.*)?$"), status=200,
              headers={"Content-Type": "text/html; charset=UTF-8"}, body=HOMEPAGE)
    s = make_scanner()
    assert s._discover_api_endpoints() == []
    s._test_api9_inventory()
    assert s.findings == []


@rmock.activate
def test_real_wsdl_is_reported():
    wsdl = ('<?xml version="1.0"?><wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/">'
            + "<wsdl:types/>" * 20 + "</wsdl:definitions>")
    rmock.add(rmock.GET, _re.compile(rf"{TARGET}/\?wsdl$"), status=200,
              headers={"Content-Type": "text/xml"}, body=wsdl)
    s = make_scanner()
    s._test_api9_inventory()
    assert any("wsdl" in f["title"].lower() for f in s.findings)


@rmock.activate
def test_rate_limit_check_skips_html_pages():
    rmock.add(rmock.GET, f"{TARGET}/", status=200,
              headers={"Content-Type": "text/html"}, body=HOMEPAGE)
    s = make_scanner()
    s._test_api4_rate_limiting(f"{TARGET}/")
    assert s.findings == []
