"""
Phase 2.1 tests: existing-response evidence capture across modules.

Each scanner module, where it already holds an HTTP response, now attaches it
via ScannerBase.attach_response_context(). These tests prove the context is
captured, that it does NOT change the finding's classification (still
unverified for these classes), and that the internal full body is strippable.

Evidence capture only — no new requests or probes. All HTTP is mocked.
"""
import os
import sys
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import responses as rmock
import requests

from modules.ssrf_scanner import SSRFScanner
from modules.api_scanner import APIScanner
from modules.broken_access_control import BrokenAccessControlScanner
from modules.broken_auth_scanner import BrokenAuthScanner
from core.result_collector import strip_internal_fields

T = "http://ev.local"


def _has_context(f):
    return (f.get("response_status") is not None
            and "_response_body_full" in f
            and "response_body_excerpt" in f)


# ── SSRF ─────────────────────────────────────────────────────────────────────

@rmock.activate
def test_ssrf_finding_captures_response_context():
    rmock.add(rmock.GET, f"{T}/fetch", body="baseline", status=200)
    rmock.add(rmock.GET, f"{T}/fetch", body="ami-id: ami-1\ninstance-id: i-2", status=200)
    s = SSRFScanner(session=requests.Session(), target_url=T,
                    custom_payloads=["http://169.254.169.254/latest/meta-data/"])
    s._probe_param(f"{T}/fetch?url=x", "url", "x")
    assert s.findings and _has_context(s.findings[0])
    assert "ami-id" in s.findings[0]["_response_body_full"]
    # capture must NOT reclassify — SSRF is not verified by captured evidence here
    assert s.findings[0]["verification_status"] == "unverified"


# ── API (CORS) ───────────────────────────────────────────────────────────────

@rmock.activate
def test_api_cors_finding_captures_response_context():
    ep = f"{T}/api/data"
    rmock.add(rmock.OPTIONS, ep, status=200, headers={
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Credentials": "true",
        "Content-Type": "application/json",
    })
    s = APIScanner(session=requests.Session(), target_url=T)
    s._test_api8_cors(ep)
    assert s.findings and s.findings[0]["response_status"] == 200
    # only allowlisted headers retained
    assert set(s.findings[0]["response_headers"]) <= {
        "Content-Type", "Content-Length", "Location", "Server"}
    assert s.findings[0]["verification_status"] == "unverified"


# ── BAC (path traversal) ─────────────────────────────────────────────────────

@rmock.activate
def test_bac_finding_captures_response_context():
    rmock.add(rmock.GET, f"{T}/view", body="ordinary page", status=200)      # baseline
    rmock.add(rmock.GET, f"{T}/view", body="root:x:0:0:root:/root:/bin/bash", status=200)
    s = BrokenAccessControlScanner(session=requests.Session(), target_url=T)
    s._check_path_traversal_param(f"{T}/view?file=a", "file")
    assert s.findings and _has_context(s.findings[0])
    assert "root:x:" in s.findings[0]["_response_body_full"]
    assert s.findings[0]["verification_status"] == "unverified"


# ── Auth (no-lockout) ────────────────────────────────────────────────────────

@rmock.activate
@patch("modules.broken_auth_scanner.time.sleep", lambda *_: None)
def test_auth_finding_captures_response_context():
    login = f"{T}/login"
    rmock.add(rmock.POST, login, body="invalid credentials", status=200)
    s = BrokenAuthScanner(session=requests.Session(), target_url=T)
    s._test_account_lockout(login)
    assert s.findings and _has_context(s.findings[0])
    assert s.findings[0]["verification_status"] == "unverified"


# ── Capture itself does not classify (classification is Phase 2.2, later) ─────

@rmock.activate
def test_capture_does_not_classify_finding():
    rmock.add(rmock.GET, f"{T}/view", body="ordinary page", status=200)      # baseline
    rmock.add(rmock.GET, f"{T}/view", body="root:x:0:0:root:/root:/bin/bash", status=200)
    s = BrokenAccessControlScanner(session=requests.Session(), target_url=T)
    s._check_path_traversal_param(f"{T}/view?file=a", "file")
    f = s.findings[0]
    # Straight out of the module, before central classification, the finding is
    # unverified — attach_response_context only adds evidence, never a status.
    assert f["verification_status"] == "unverified"
    assert _has_context(f)


# ── Internal body is strippable before reporting ─────────────────────────────

@rmock.activate
def test_captured_internal_body_is_stripped():
    rmock.add(rmock.GET, f"{T}/view", body="ordinary page", status=200)      # baseline
    rmock.add(rmock.GET, f"{T}/view", body="root:x:0:0:root:/root:/bin/bash SENSITIVE", status=200)
    s = BrokenAccessControlScanner(session=requests.Session(), target_url=T)
    s._check_path_traversal_param(f"{T}/view?file=a", "file")
    strip_internal_fields(s.findings)
    assert "_response_body_full" not in s.findings[0]
    assert "response_body_excerpt" in s.findings[0]   # public field kept
