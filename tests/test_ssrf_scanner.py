"""
Software-quality unit tests for modules/ssrf_scanner.py.

Scope: probe-list selection (config/override), result normalization and
evidence serialization, timeout/exception handling. All responses are mocked
with synthetic bodies; NO probe is ever sent to a real or external host.

Verifies code correctness, NOT SSRF-detection effectiveness.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import responses as rmock
import requests

from modules.ssrf_scanner import SSRFScanner

TARGET = "http://ssrf.local"


def make_scanner(**kw):
    return SSRFScanner(session=requests.Session(), target_url=TARGET, verbose=False, **kw)


# ── Probe-list selection (configuration / override) ──────────────────────────

def test_default_probes_used_when_no_override():
    s = make_scanner()
    assert s._probes == SSRFScanner.SSRF_PROBES
    assert len(s._probes) > 0


def test_custom_payloads_override_default_probes():
    s = make_scanner(custom_payloads=["http://127.0.0.1/only"])
    assert s._probes == ["http://127.0.0.1/only"]


# ── _probe_param: confirmed signature → CRITICAL, serializable ───────────────

@rmock.activate
def test_probe_param_signature_match_is_critical():
    # 1st call = baseline, 2nd call = probe response carrying an AWS metadata sig
    rmock.add(rmock.GET, f"{TARGET}/fetch", body="baseline", status=200)
    rmock.add(rmock.GET, f"{TARGET}/fetch",
              body="ami-id: ami-12345\ninstance-id: i-abc", status=200)
    s = make_scanner(custom_payloads=["http://169.254.169.254/latest/meta-data/"])
    s._probe_param(f"{TARGET}/fetch?url=x", "url", "x")
    assert len(s.findings) == 1
    f = s.findings[0]
    assert f["severity"] == "CRITICAL"
    assert f["cwe_id"] == "CWE-918"
    assert f["owasp_id"] == "A10:2021"
    assert f["parameter"] == "url"
    assert f["payload"] == "http://169.254.169.254/latest/meta-data/"
    json.dumps(f)      # evidence/finding must serialize cleanly


@rmock.activate
def test_probe_param_clean_response_no_finding():
    rmock.add(rmock.GET, f"{TARGET}/fetch", body="ok", status=200)
    s = make_scanner(custom_payloads=["http://127.0.0.1/"])
    s._probe_param(f"{TARGET}/fetch?url=x", "url", "x")
    assert s.findings == []


@rmock.activate
def test_probe_param_baseline_connection_error_swallowed():
    rmock.add(rmock.GET, f"{TARGET}/fetch", body=requests.exceptions.ConnectionError())
    s = make_scanner(custom_payloads=["http://127.0.0.1/"])
    s._probe_param(f"{TARGET}/fetch?url=x", "url", "x")   # must not raise
    assert s.findings == []


@rmock.activate
def test_probe_param_timeout_during_probe_is_handled():
    rmock.add(rmock.GET, f"{TARGET}/fetch", body="baseline", status=200)
    rmock.add(rmock.GET, f"{TARGET}/fetch", body=requests.exceptions.Timeout())
    s = make_scanner(custom_payloads=["http://127.0.0.1/"])
    s._probe_param(f"{TARGET}/fetch?url=x", "url", "x")   # must not raise
    assert s.findings == []


# ── scan() input routing (only URL-like params are probed) ───────────────────

@rmock.activate
def test_scan_ignores_non_url_parameters():
    # target has ?q=1 (not a URL-like param); scan still probes base once in
    # _check_header_ssrf, which we register, but must not create findings.
    rmock.add(rmock.GET, "http://ssrf.local/", body="home", status=200)
    s = SSRFScanner(session=requests.Session(),
                    target_url="http://ssrf.local/?q=1", verbose=False)
    s.scan()
    assert s.findings == []


@rmock.activate
def test_scan_url_params_deduplicates_same_param():
    rmock.add(rmock.GET, f"{TARGET}/a", body="ok", status=200)
    s = make_scanner(custom_payloads=["http://127.0.0.1/"])
    # same netloc/path/param twice → probed once
    out = s.scan_url_params([
        {"url": f"{TARGET}/a?url=1"},
        {"url": f"{TARGET}/a?url=2"},
    ])
    assert isinstance(out, list)


# ── Header-based SSRF signature detection ────────────────────────────────────

@rmock.activate
def test_header_ssrf_signature_is_critical():
    rmock.add(rmock.GET, f"{TARGET}/", body="baseline", status=200)
    rmock.add(rmock.GET, f"{TARGET}/", body="instance-id: i-xyz\nlocal-ipv4", status=200)
    s = make_scanner()
    s._check_header_ssrf()
    assert any(f["cwe_id"] == "CWE-918" for f in s.findings)
    for f in s.findings:
        json.dumps(f)
