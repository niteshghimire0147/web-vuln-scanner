"""SSTI ``{{config}}`` field-name proof tests (Phase 12, §M.7).

After the arithmetic cross-check proves SSTI, the module sends the bounded
engine-specific config-access probes (``CONFIG_PROBES``). Only config
STRUCTURE is captured — engine marker, ``config_signature`` and field NAMES
(``config_fields``); secret VALUES are never captured and the attached response
context is redacted. All HTTP is mocked with ``responses``.
"""
import json
import os
import re
import sys
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import requests
import responses as rmock

from modules.ssti_scanner import (CONFIG_PROBES, SstiScanner, config_engine,
                                  config_fields, config_signature_of,
                                  redact_config_values)

TARGET = "http://ssti.local"
RENDER = f"{TARGET}/render"
PRODUCT = re.compile(r"(\d+)\s*\*\s*(\d+)")
FLASK_CONFIG = ("Config {DEBUG: False, SECRET_KEY: 'abc123xyz', APPLICATION_ROOT: '/', "
                "SESSION_COOKIE_HTTPONLY: True}")
TWIG_ENV = 'Twig_Environment {"charset":"UTF-8","debug":true}'
FLASK_CLASS = "<class 'flask.config.Config'>"


def make_scanner(custom_payloads=None):
    return SstiScanner(session=requests.Session(), target_url=TARGET, verbose=False,
                       custom_payloads=custom_payloads)


def _param(request, name="q"):
    query = parse_qs(urlsplit(request.url).query, keep_blank_values=True)
    return (query.get(name) or [""])[0]


def _vulnerable(react):
    """Template simulator: numeric products evaluate; *react(value)* answers the rest."""
    def cb(request):
        value = _param(request)
        match = PRODUCT.search(value)
        if match is not None:
            a, b = int(match.group(1)), int(match.group(2))
            return (200, {"Content-Type": "text/html"}, f"<p>answer: {a * b}</p>")
        return (200, {"Content-Type": "text/html"}, react(value))
    return cb


def _scan(callback):
    rmock.add_callback(rmock.GET, RENDER, callback=callback)
    s = make_scanner(custom_payloads=["{{7*7}}"])
    return s.scan_url_params([{"url": f"{RENDER}?q=hi", "param_name": "q"}])


# ── Pure logic: field NAMES only, values redacted ─────────────────────────────

def test_config_fields_extracts_names_only_never_values():
    assert config_fields(FLASK_CONFIG) == ["DEBUG", "SECRET_KEY", "APPLICATION_ROOT",
                                           "SESSION_COOKIE_HTTPONLY"]
    assert "abc123xyz" not in config_fields(FLASK_CONFIG)
    assert config_fields("APPLICATION_ROOT: 'http://x.test/'") == ["APPLICATION_ROOT"]
    assert config_fields("") == []


def test_redact_config_values_strips_every_value():
    redacted = redact_config_values(FLASK_CONFIG, config_fields(FLASK_CONFIG))
    assert "abc123xyz" not in redacted
    assert "SECRET_KEY" in redacted and "SESSION_COOKIE_HTTPONLY" in redacted
    assert redacted.count("[REDACTED]") == 4
    assert "]]" not in redacted


def test_config_markers_and_engine():
    assert config_engine(FLASK_CONFIG) == "flask"
    assert config_signature_of(FLASK_CONFIG) == "Config {"
    assert config_engine(FLASK_CLASS) == "flask"
    assert config_signature_of(FLASK_CLASS) == "flask.config.Config"
    assert config_engine(TWIG_ENV) == "twig"
    assert config_engine("<p>hello</p>") is None


# ── Flask {{config}}: field names captured, secret value never stored ────────

@rmock.activate
def test_flask_config_probe_captures_field_names_only():
    findings = _scan(_vulnerable(
        lambda v: FLASK_CONFIG if v == "{{config}}" else "<p>ok</p>"))
    assert len(findings) == 1
    f = findings[0]
    assert f["proof"] == "ssti_config_access"
    assert f["config_engine"] == "flask"
    assert f["config_signature"] == "Config {"
    assert f["config_fields"] == ["DEBUG", "SECRET_KEY", "APPLICATION_ROOT",
                                  "SESSION_COOKIE_HTTPONLY"]
    assert f["config_probe"] == "{{config}}"
    # The arithmetic claim line is unchanged (the gate still parses it).
    assert f["evidence"] == f"ssti: {RENDER}?q=hi param q expr {{{{7*7}}}} result 49"
    assert f["cwe_id"] == "CWE-1336"
    assert f["verification_status"] != "confirmed"
    json.dumps(f)


@rmock.activate
def test_the_secret_value_never_reaches_the_finding_or_its_evidence():
    findings = _scan(_vulnerable(
        lambda v: FLASK_CONFIG if v == "{{config}}" else "<p>ok</p>"))
    f = findings[0]
    assert "abc123xyz" not in json.dumps(f)
    assert "abc123xyz" not in (f["response_body_excerpt"] or "")
    assert "[REDACTED]" in (f["response_body_excerpt"] or "")
    assert "SECRET_KEY" in (f["response_body_excerpt"] or "")


# ── Twig {{_self.env}} and the class-name secondary proof ────────────────────

@rmock.activate
def test_twig_environment_probe_is_recognised():
    findings = _scan(_vulnerable(
        lambda v: TWIG_ENV if v == "{{_self.env}}" else "<p>ok</p>"))
    f = findings[0]
    assert f["proof"] == "ssti_config_access"
    assert f["config_engine"] == "twig"
    assert f["config_signature"] == "Twig_Environment"
    assert f["config_fields"] == ["charset", "debug"]
    assert f["config_probe"] == "{{_self.env}}"


@rmock.activate
def test_class_name_probe_is_the_secondary_proof_without_field_names():
    findings = _scan(_vulnerable(
        lambda v: FLASK_CLASS if v == "{{config.__class__}}" else "<p>ok</p>"))
    f = findings[0]
    assert f["proof"] == "ssti_config_access"
    assert f["config_engine"] == "flask"
    assert f["config_signature"] == "flask.config.Config"
    assert f["config_fields"] == []
    assert f["config_probe"] == "{{config.__class__}}"


# ── False-positive guards: no config markers, no proof ───────────────────────

@rmock.activate
def test_payload_echo_only_yields_no_config_proof():
    findings = _scan(_vulnerable(lambda v: f"<p>you said: {v}</p>"))
    assert len(findings) == 1
    f = findings[0]
    assert "proof" not in f and "config_fields" not in f and "config_signature" not in f


@rmock.activate
def test_config_marker_without_field_names_yields_no_proof():
    findings = _scan(_vulnerable(lambda v: "<p>Config { }</p>"))
    assert len(findings) == 1
    assert "proof" not in findings[0]


@rmock.activate
def test_generic_response_without_config_markers_yields_no_proof():
    findings = _scan(_vulnerable(lambda v: "<p>hello world</p>"))
    assert len(findings) == 1
    f = findings[0]
    assert "proof" not in f
    # The arithmetic evidence attachment is kept when no config proof is found.
    assert "49" in (f["response_body_excerpt"] or "")


def test_config_probes_are_bounded_and_frozen():
    assert 0 < len(CONFIG_PROBES) <= 6
    assert "{{config}}" in CONFIG_PROBES and "{{config.__class__}}" in CONFIG_PROBES
    assert "{{_self.env}}" in CONFIG_PROBES
