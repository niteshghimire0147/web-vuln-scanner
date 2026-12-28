"""
Software-quality unit tests for modules/broken_access_control.py.

Scope: input validation, finding data structure/serialization, baseline
fingerprint logic, and exception handling. All HTTP is mocked with the
`responses` library — no live network, no real traversal targets.

These tests verify code correctness, NOT vulnerability-detection accuracy
(see tests/MODULE_TEST_PLAN.md).
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import responses as rmock
import requests

from modules.broken_access_control import BrokenAccessControlScanner, _body_hash

TARGET = "http://bac.local"
REQUIRED_KEYS = {"title", "severity", "description", "evidence",
                 "recommendation", "owasp_id", "url"}


def make_scanner(**kw):
    return BrokenAccessControlScanner(session=requests.Session(), target_url=TARGET,
                                      verbose=False, **kw)


# ── _body_hash / _matches_baseline (pure logic) ──────────────────────────────

def test_body_hash_is_deterministic_and_handles_unicode():
    assert _body_hash("abc") == _body_hash("abc")
    assert _body_hash("a") != _body_hash("b")
    _body_hash("snowman ☃")  # must not raise


def test_matches_baseline_empty_hash_is_false():
    s = make_scanner()
    assert s._matches_baseline("anything", "", 0) is False


def test_matches_baseline_exact_hash_match():
    s = make_scanner()
    body = "<html>404 not found</html>"
    assert s._matches_baseline(body, _body_hash(body), len(body)) is True


def test_matches_baseline_near_size_match_within_two_percent():
    s = make_scanner()
    base = "x" * 1000
    near = "y" * 1005          # 0.5% larger, different content
    assert s._matches_baseline(near, _body_hash(base), len(base)) is True


def test_matches_baseline_large_difference_is_false():
    s = make_scanner()
    base = "x" * 1000
    different = "y" * 2000
    assert s._matches_baseline(different, _body_hash(base), len(base)) is False


# ── IDOR input validation & exception handling ───────────────────────────────

@rmock.activate
def test_idor_non_numeric_id_is_skipped():
    """Non-integer IDs must be rejected before any request is made."""
    s = make_scanner()
    s._check_idor(f"{TARGET}/item?id=abc", "id", "abc")
    assert s.findings == []
    assert len(rmock.calls) == 0


@rmock.activate
def test_idor_baseline_404_produces_no_finding():
    rmock.add(rmock.GET, f"{TARGET}/item", body="not found", status=404)
    s = make_scanner()
    s._check_idor(f"{TARGET}/item?id=5", "id", "5")
    assert s.findings == []


@rmock.activate
def test_idor_connection_error_is_swallowed():
    rmock.add(rmock.GET, f"{TARGET}/item", body=requests.exceptions.ConnectionError())
    s = make_scanner()
    s._check_idor(f"{TARGET}/item?id=5", "id", "5")   # must not raise
    assert s.findings == []


@rmock.activate
def test_idor_positive_finding_structure():
    # Different IDs return different objects; an unknown ID has its own page.
    for object_id, text in ((5, "alice order"), (6, "bruno order"), (2147480001, "no such object")):
        rmock.add(rmock.GET, f"{TARGET}/item", body=f"<p>{text}</p>" * 20, status=200,
                  match=[rmock.matchers.query_param_matcher({"id": str(object_id)})])
    s = make_scanner()
    s._check_idor(f"{TARGET}/item?id=5", "id", "5")
    assert len(s.findings) == 1
    f = s.findings[0]
    assert REQUIRED_KEYS <= set(f)
    assert f["severity"] == "HIGH"
    assert f["cwe_id"] == "CWE-639"
    assert f["owasp_id"] == "A01:2021"
    assert f["parameter"] == "id"
    json.dumps(f)   # finding must be JSON-serializable


# ── Path traversal detection (mocked file-read signature) ────────────────────

@rmock.activate
def test_path_traversal_signature_triggers_critical_finding():
    rmock.add(rmock.GET, f"{TARGET}/view", body="ordinary page", status=200)   # baseline
    rmock.add(rmock.GET, f"{TARGET}/view",
              body="root:x:0:0:root:/root:/bin/bash\n", status=200)
    s = make_scanner()
    s._check_path_traversal_param(f"{TARGET}/view?file=a", "file")
    assert len(s.findings) == 1
    f = s.findings[0]
    assert f["severity"] == "CRITICAL"
    assert f["cwe_id"] == "CWE-22"
    assert f["parameter"] == "file"
    assert f["payload"]          # payload recorded
    json.dumps(f)


@rmock.activate
def test_path_traversal_clean_response_no_finding():
    rmock.add(rmock.GET, f"{TARGET}/view", body="<html>ok</html>", status=200)
    s = make_scanner()
    s._check_path_traversal_param(f"{TARGET}/view?file=a", "file")
    assert s.findings == []


# ── scan_url_params dispatch (routing by parameter name) ─────────────────────

@rmock.activate
def test_scan_url_params_routes_id_and_file_params():
    rmock.add(rmock.GET, f"{TARGET}/p", body="root:x:0:0", status=200)
    s = make_scanner()
    out = s.scan_url_params([
        {"url": f"{TARGET}/p?file=x"},     # file-like → traversal
        {"url": f"{TARGET}/p?unrelated=1"},  # ignored param name
    ])
    assert isinstance(out, list)
    assert all(f["owasp_id"] == "A01:2021" for f in out)


@rmock.activate
def test_scan_url_params_ignores_non_target_parameters():
    s = make_scanner()
    out = s.scan_url_params([{"url": f"{TARGET}/p?color=red"}])
    assert out == []
    assert len(rmock.calls) == 0


# ── Verb tampering: restricted-only guard + positive path ────────────────────

@rmock.activate
def test_verb_tampering_skips_unrestricted_resource():
    rmock.add(rmock.GET, f"{TARGET}/ok", body="fine", status=200)
    s = make_scanner()
    s._check_verb_tampering(f"{TARGET}/ok")
    assert s.findings == []       # only 403/405 resources are interesting


@rmock.activate
def test_verb_tampering_override_bypass_finding():
    # 1st call (plain GET) = 403; 2nd call (with override header) = 200
    rmock.add(rmock.GET, f"{TARGET}/secret", body="denied", status=403)
    rmock.add(rmock.GET, f"{TARGET}/secret", body="S" * 80, status=200)
    s = make_scanner()
    s._check_verb_tampering(f"{TARGET}/secret")
    assert len(s.findings) == 1
    assert s.findings[0]["cwe_id"] == "CWE-284"
    assert s.findings[0]["severity"] == "HIGH"
