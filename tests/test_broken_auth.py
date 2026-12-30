"""
Software-quality unit tests for modules/broken_auth_scanner.py.

Scope: JWT header/claim parsing and serialization, login-endpoint discovery,
session-token inspection, lockout result formatting, and error handling.
All HTTP is mocked; no real credentials are ever sent to a live host.

These tests use synthetic, non-secret tokens and verify parsing/serialization
correctness, NOT authentication-bypass effectiveness.
"""
import base64
import json
import os
import sys
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import responses as rmock
import requests

from modules import broken_auth_scanner
from modules.broken_auth_scanner import BrokenAuthScanner
from utils.config import Config

TARGET = "http://auth.local"


def make_scanner(**kw):
    return BrokenAuthScanner(session=requests.Session(), target_url=TARGET,
                             verbose=False, **kw)


def make_jwt(header: dict, payload: dict, sig: str = "sig") -> str:
    """Build a synthetic JWT. Guarantees each segment is base64-decodable
    under the scanner's own re-padding logic (unpadded length %% 4 != 0)."""
    def seg(d: dict) -> str:
        d = dict(d)
        raw = json.dumps(d).encode()
        while len(raw) % 3 == 0:                 # avoid the %4==0 padding case
            d["_pad"] = d.get("_pad", "") + " "
            raw = json.dumps(d).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")
    return f"{seg(header)}.{seg(payload)}.{sig}"


# ── JWT analysis: alg=none ───────────────────────────────────────────────────

def test_jwt_none_algorithm_is_critical():
    s = make_scanner()
    token = make_jwt({"alg": "none", "typ": "JWT"}, {"sub": "1", "exp": 9999999999})
    s._analyse_jwt(token, TARGET)
    crit = [f for f in s.findings if "none" in f["title"].lower()]
    assert crit and crit[0]["severity"] == "CRITICAL"
    assert crit[0]["cwe_id"] == "CWE-347"
    json.dumps(crit[0])


def test_jwt_hs256_flags_algorithm_confusion():
    s = make_scanner()
    token = make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "1", "exp": 9999999999})
    s._analyse_jwt(token, TARGET)
    assert any("Symmetric" in f["title"] for f in s.findings)
    assert all(f["cwe_id"] in ("CWE-347", "CWE-613") for f in s.findings)


def test_jwt_missing_exp_is_high():
    s = make_scanner()
    token = make_jwt({"alg": "RS256", "typ": "JWT"}, {"sub": "1"})   # no exp
    s._analyse_jwt(token, TARGET)
    exp = [f for f in s.findings if "exp" in f["title"].lower()]
    assert exp and exp[0]["severity"] == "HIGH" and exp[0]["cwe_id"] == "CWE-613"


def test_jwt_with_exp_and_rs256_has_no_findings():
    s = make_scanner()
    token = make_jwt({"alg": "RS256", "typ": "JWT"}, {"sub": "1", "exp": 9999999999})
    s._analyse_jwt(token, TARGET)
    assert s.findings == []


# ── JWT analysis: malformed input (exception handling) ───────────────────────

def test_jwt_two_segments_is_ignored():
    s = make_scanner()
    s._analyse_jwt("only.twoparts", TARGET)
    assert s.findings == []


def test_jwt_undecodable_segments_are_swallowed():
    s = make_scanner()
    s._analyse_jwt("!!!.@@@.###", TARGET)   # not valid base64/JSON
    assert s.findings == []


def test_jwt_empty_string_is_ignored():
    s = make_scanner()
    s._analyse_jwt("", TARGET)
    assert s.findings == []


# ── Login endpoint discovery ─────────────────────────────────────────────────

@rmock.activate
def test_find_login_url_detects_login_page():
    rmock.add(rmock.GET, f"{TARGET}/login",
              body="<form>username password sign in</form>" + "x" * 250, status=200)
    s = make_scanner()
    assert s._find_login_url() == f"{TARGET}/login"


@rmock.activate
def test_find_login_url_none_when_no_login_pages():
    # Nothing registered → every probed path raises ConnectionError, which the
    # scanner swallows, and discovery returns None without raising.
    s = make_scanner()
    assert s._find_login_url() is None


# ── Session token inspection via mocked cookies ──────────────────────────────

@rmock.activate
def test_check_session_tokens_analyses_jwt_cookie():
    rmock.add(rmock.GET, f"{TARGET}/", body="home", status=200)
    s = make_scanner()
    token = make_jwt({"alg": "none"}, {"sub": "1"})      # no exp → findings
    s.session.cookies.set("session", token)
    s._check_session_tokens()
    assert any(f["owasp_id"] == "A07:2021" for f in s.findings)


@rmock.activate
def test_check_session_tokens_ignores_non_jwt_cookie():
    rmock.add(rmock.GET, f"{TARGET}/", body="home", status=200)
    s = make_scanner()
    s.session.cookies.set("session", "plain-opaque-value")
    s._check_session_tokens()
    assert s.findings == []


@rmock.activate
def test_check_session_tokens_connection_error_swallowed():
    rmock.add(rmock.GET, f"{TARGET}/", body=requests.exceptions.ConnectionError())
    s = make_scanner()
    s._check_session_tokens()        # must not raise
    assert s.findings == []


# ── Account-lockout result formatting (time.sleep patched for speed) ─────────

@rmock.activate
@patch("modules.broken_auth_scanner.time.sleep", lambda *_: None)
def test_no_lockout_produces_high_finding():
    login = f"{TARGET}/login"
    rmock.add(rmock.POST, login, body="invalid credentials", status=200)
    s = make_scanner()
    s._test_account_lockout(login)
    assert len(s.findings) == 1
    assert s.findings[0]["cwe_id"] == "CWE-307"
    assert s.findings[0]["severity"] == "HIGH"
    json.dumps(s.findings[0])


@rmock.activate
@patch("modules.broken_auth_scanner.time.sleep", lambda *_: None)
def test_lockout_429_suppresses_finding():
    login = f"{TARGET}/login"
    rmock.add(rmock.POST, login, body="too many attempts", status=429)
    s = make_scanner()
    s._test_account_lockout(login)
    assert s.findings == []


# ── Credential-attempt cap (account-lockout safety) ─────────────────────────

def test_max_credential_tests_default_is_eight():
    """Default per-login cap is 8 — a higher value risks locking real accounts."""
    assert BrokenAuthScanner.MAX_CREDENTIAL_TESTS == 8


def test_max_credential_tests_defaults_when_config_absent(monkeypatch):
    monkeypatch.setattr(broken_auth_scanner, "load_config", lambda *a, **k: Config({}))
    assert make_scanner()._max_credential_tests() == 8


def test_max_credential_tests_is_configurable(monkeypatch):
    monkeypatch.setattr(broken_auth_scanner, "load_config",
                        lambda *a, **k: Config({"auth": {"max_credential_tests": 3}}))
    assert make_scanner()._max_credential_tests() == 3


def test_max_credential_tests_invalid_value_falls_back(monkeypatch):
    """Non-numeric values fall back to the low default instead of guessing."""
    for bad in ("not-a-number", "", True, None):
        monkeypatch.setattr(broken_auth_scanner, "load_config",
                            lambda *a, **k: Config({"auth": {"max_credential_tests": bad}}))
        assert make_scanner()._max_credential_tests() == 8


def test_max_credential_tests_negative_value_falls_back(monkeypatch):
    """A negative cap is nonsense and falls back to the low default."""
    monkeypatch.setattr(broken_auth_scanner, "load_config",
                        lambda *a, **k: Config({"auth": {"max_credential_tests": -3}}))
    assert make_scanner()._max_credential_tests() == 8


class _LoginForm:
    status_code = 200
    text = '<form><input type="password" name="pw"></form>'

    def __init__(self, url):
        self.url = url


def test_max_credential_tests_zero_means_no_credential_attempts(monkeypatch):
    """0 disables the default-credential attempts (no real account is touched)."""
    monkeypatch.setattr(broken_auth_scanner, "load_config",
                        lambda *a, **k: Config({"auth": {"max_credential_tests": 0}}))
    scanner = make_scanner()
    assert scanner._max_credential_tests() == 0
    attempts = []

    def fake_login(login_url, username, password):
        attempts.append((username, password))
        return _LoginForm(login_url)

    scanner._login_attempt = fake_login
    scanner._test_default_credentials(f"{TARGET}/login")
    defaults = set(BrokenAuthScanner.default_credentials())
    assert [pair for pair in attempts if pair in defaults] == []
    assert all(u == "definitely_invalid_user_xyz" for u, _p in attempts)


def test_max_credential_tests_custom_value_bounds_the_attempts(monkeypatch):
    """A custom auth.max_credential_tests caps the pairs tried per login URL."""
    monkeypatch.setattr(broken_auth_scanner, "load_config",
                        lambda *a, **k: Config({"auth": {"max_credential_tests": 2}}))
    scanner = make_scanner()
    assert scanner._max_credential_tests() == 2
    attempts = []

    def fake_login(login_url, username, password):
        attempts.append((username, password))
        return _LoginForm(login_url)

    scanner._login_attempt = fake_login
    scanner._test_default_credentials(f"{TARGET}/login")
    defaults = set(BrokenAuthScanner.default_credentials())
    assert len([pair for pair in attempts if pair in defaults]) == 2
    assert scanner.findings == []
