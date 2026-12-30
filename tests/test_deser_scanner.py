"""
Software-quality unit tests for modules/deser_scanner.py (Phase 12, §M.4).

Covers the frozen per-engine marker table (Java / Python pickle / PHP / YAML /
JSON type hints), the benign probe construction (malformed or made-up-class
payloads, no gadget chains), the false-positive guards (generic 500 without a
marker, a marker inside the payload, a static baseline), one finding per engine
per URL, bounds and the evidence line. All HTTP is mocked with ``responses``.
"""
import json
import os
import pickle
import pickletools
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import requests
import responses as rmock

from modules.deser_scanner import (DEFAULT_PAYLOADS, DESER_MARKERS, ENGINE_SEVERITY,
                                   JAVA_MAGIC, MAX_PROBES, PROBES, DeserScanner,
                                   java_probe_bytes, match_deser_marker,
                                   pickle_probe_bytes)

TARGET = "http://deser.local"
ENDPOINT = f"{TARGET}/api/upload"


def make_scanner(**kw):
    return DeserScanner(session=requests.Session(), target_url=TARGET, verbose=False, **kw)


def _serve_post(fragment):
    """Callback on POST /api/upload; ``fragment(content_type, body_bytes)`` -> (status, text)."""
    def callback(request):
        body = request.body or b""
        if isinstance(body, str):
            body = body.encode("utf-8")
        ctype = request.headers.get("Content-Type") or ""
        status, text = fragment(ctype, body)
        return (status, {"Content-Type": "text/html"}, text)
    rmock.add_callback(rmock.POST, ENDPOINT, callback=callback)


# ── Frozen tables + benign probes ────────────────────────────────────────────

def test_marker_tables_are_frozen():
    assert set(DESER_MARKERS) == {"java", "pickle", "php", "yaml", "json"}
    assert "java.io.InvalidClassException" in DESER_MARKERS["java"]
    assert "java.io.StreamCorruptedException" in DESER_MARKERS["java"]
    assert "ObjectInputStream" in DESER_MARKERS["java"]
    assert "ClassNotFoundException" in DESER_MARKERS["java"]
    assert "org.apache.commons.collections" in DESER_MARKERS["java"]
    assert "unserialize(): Error at offset" in DESER_MARKERS["php"]
    assert "ConstructorError" in DESER_MARKERS["yaml"]
    assert "InvalidTypeIdException" in DESER_MARKERS["json"]
    assert ENGINE_SEVERITY == {"java": "HIGH", "pickle": "HIGH", "php": "HIGH",
                               "yaml": "HIGH", "json": "MEDIUM"}


def test_java_probe_is_a_benign_stream_naming_a_made_up_class():
    probe = java_probe_bytes()
    assert probe.startswith(JAVA_MAGIC)
    assert b"awptf.probe.NoSuchClass" in probe
    for forbidden in (b"ysoserial", b"InvokerTransformer", b"Runtime", b"TemplatesImpl",
                      b"ProcessBuilder"):
        assert forbidden not in probe


def test_pickle_global_probe_names_a_made_up_module():
    ops = [(op.name, arg) for op, arg, _pos in pickletools.genops(pickle_probe_bytes())]
    assert ("PROTO", 4) == ops[0]
    assert ("GLOBAL", "awptf_probe NoSuchClass") in ops
    assert {name for name, _arg in ops} <= {"PROTO", "GLOBAL", "EMPTY_TUPLE", "REDUCE", "STOP"}


def test_pickle_tuple_probe_is_a_plain_tuple():
    payloads = [body for _engine, _ct, body in PROBES]
    assert pickle.dumps((1, 2, 3)) in payloads
    assert pickle.loads(pickle.dumps((1, 2, 3))) == (1, 2, 3)


def test_builtin_probes_cover_all_engines():
    assert {engine for engine, _ct, _body in PROBES} == {"java", "pickle", "php", "yaml",
                                                          "json"}


def test_match_deser_marker_engine_table():
    assert match_deser_marker("java.io.InvalidClassException: x") == (
        "java", "java.io.InvalidClassException")
    assert match_deser_marker("ModuleNotFoundError: No module named 'awptf_probe'") == (
        "pickle", "No module named 'awptf_probe'")
    assert match_deser_marker("Warning: unserialize(): Error at offset 0") == (
        "php", "unserialize(): Error at offset")
    assert match_deser_marker("yaml.constructor.ConstructorError: x") == (
        "yaml", "yaml.constructor.ConstructorError")
    assert match_deser_marker("InvalidTypeIdException: awptf.probe") == (
        "json", "InvalidTypeIdException")
    assert match_deser_marker("Internal Server Error") is None
    assert match_deser_marker("") is None


def test_match_deser_marker_rejects_payload_and_baseline_matches():
    body = "java.io.InvalidClassException: x"
    assert match_deser_marker(body, payload=b"java.io.InvalidClassException") is None
    assert match_deser_marker(body, baseline=body) is None


def test_default_payloads_are_benign_text_formats_only():
    joined = "\n".join(DEFAULT_PAYLOADS)
    assert 'O:8:"stdClass":0:{}' in joined
    assert "!!python/name:builtins.str" in joined
    for forbidden in ("os.system", "eval(", "!!python/object/apply", "bash", "subprocess"):
        assert forbidden not in joined


# ── Detection per engine ─────────────────────────────────────────────────────

@pytest.mark.parametrize("engine,fragment,expected_marker", [
    ("java", lambda ct, b: (200, "java.io.InvalidClassException: awptf.probe.NoSuchClass")
     if b.startswith(JAVA_MAGIC) else (200, "ok"), "java.io.InvalidClassException"),
    ("pickle", lambda ct, b: (200, "ModuleNotFoundError: No module named 'awptf_probe'")
     if b"awptf_probe" in b else (200, "ok"), "No module named 'awptf_probe'"),
    ("php", lambda ct, b: (200, "Warning: unserialize(): Error at offset 0 of 20 bytes")
     if b'O:8:"stdClass":2:{' in b else (200, "ok"), "unserialize(): Error at offset"),
    ("yaml", lambda ct, b: (200, "yaml.constructor.ConstructorError: could not determine")
     if b"!!python/name" in b else (200, "ok"), "yaml.constructor.ConstructorError"),
    ("json", lambda ct, b: (200, "com.fasterxml.jackson.databind.exc.InvalidTypeIdException")
     if b"@class" in b else (200, "ok"), "InvalidTypeIdException"),
])
@rmock.activate
def test_engine_error_signature_is_a_finding(engine, fragment, expected_marker):
    _serve_post(fragment)
    s = make_scanner()
    s.target = ENDPOINT
    s.scan()

    hits = [f for f in s.findings if f.get("deser_engine") == engine]
    assert len(hits) == 1
    f = hits[0]
    assert f["type"] == "Insecure Deserialization" and f["module"] == "deser"
    assert f["severity"] == ENGINE_SEVERITY[engine]
    assert f["cwe_id"] == "CWE-502" and f["owasp_id"] == "A08:2021"
    assert f["evidence"] == f"deser: {ENDPOINT} engine {engine} marker {expected_marker}"
    assert f["verification_status"] == "unverified" and f["source"] == "native"
    assert f["response_status"] == 200 and f["parameter"] == "request body"
    json.dumps(f)


@rmock.activate
def test_pickle_tuple_echo_is_a_proof():
    _serve_post(lambda ct, b: (200, "<p>value: (1, 2, 3)</p>")
                if b == pickle.dumps((1, 2, 3)) else (200, "ok"))
    s = make_scanner()
    s.target = ENDPOINT
    s.scan()
    assert len(s.findings) == 1
    assert s.findings[0]["deser_engine"] == "pickle"
    assert s.findings[0]["evidence"].endswith("marker (1, 2, 3)")


# ── False-positive guards ────────────────────────────────────────────────────

@rmock.activate
def test_generic_500_without_a_marker_is_not_a_finding():
    _serve_post(lambda ct, b: (500, "<h1>Internal Server Error</h1>"))
    s = make_scanner()
    s.target = ENDPOINT
    s.scan()
    assert s.findings == []


@rmock.activate
def test_marker_inside_the_payload_is_not_a_finding():
    # the server echoes the body; a marker that is part of the payload never counts
    _serve_post(lambda ct, b: (200, b.decode("utf-8", errors="ignore")))
    s = make_scanner(custom_payloads=["PHP Fatal error"])
    s.target = ENDPOINT
    s.scan()
    assert s.findings == []


@rmock.activate
def test_baseline_carrying_the_marker_is_not_a_finding():
    _serve_post(lambda ct, b: (200, "java.io.InvalidClassException: static page"))
    s = make_scanner()
    s.target = ENDPOINT
    s.scan()
    assert s.findings == []


@rmock.activate
def test_response_identical_to_baseline_is_not_a_finding():
    calls = []

    def callback(request):
        calls.append(request)
        return (200, {"Content-Type": "text/html"}, "ok")

    rmock.add_callback(rmock.POST, ENDPOINT, callback=callback)
    s = make_scanner()
    s.target = ENDPOINT
    s.scan()
    assert s.findings == []
    assert len(calls) == 1 + len(s._probes())     # baseline + every probe


@rmock.activate
def test_one_finding_per_engine_per_url():
    _serve_post(lambda ct, b: (200, "java.io.InvalidClassException: x")
                if b.startswith(JAVA_MAGIC)
                else (200, "Warning: unserialize()") if b.startswith(b"O:8:") else (200, "ok"))
    s = make_scanner()
    s.target = ENDPOINT
    s.scan()
    engines = [f["deser_engine"] for f in s.findings]
    assert engines.count("java") == 1              # two Java probes, one finding
    assert engines.count("php") == 1
    assert sorted(set(engines)) == ["java", "php"]


# ── Probe transport, bounds, errors ──────────────────────────────────────────

@rmock.activate
def test_probe_content_types_and_custom_octet_stream_payload():
    seen = []

    def callback(request):
        body = request.body or b""
        if isinstance(body, str):
            body = body.encode("utf-8")
        seen.append((request.headers.get("Content-Type"), body))
        return (200, {"Content-Type": "text/html"}, "ok")

    rmock.add_callback(rmock.POST, ENDPOINT, callback=callback)
    s = make_scanner(custom_payloads=['O:8:"stdClass":0:{}'])
    s.target = ENDPOINT
    s.scan()
    types = {ct for ct, _b in seen}
    assert "application/x-java-serialized-object" in types
    assert "application/x-yaml" in types
    assert "application/json" in types
    assert ("application/octet-stream", b'O:8:"stdClass":0:{}') in seen


@rmock.activate
def test_scan_urls_dedupes_urls():
    calls = []

    def callback(request):
        calls.append(request)
        return (200, {"Content-Type": "text/html"}, "ok")

    rmock.add_callback(rmock.POST, ENDPOINT, callback=callback)
    s = make_scanner()
    s.scan_urls([ENDPOINT, ENDPOINT])
    assert len(calls) == 1 + len(s._probes())


def test_probes_are_bounded():
    s = make_scanner(custom_payloads=[f"O:8:\"X{i}\":0:{{}}" for i in range(100)])
    assert len(s._probes()) == MAX_PROBES


@rmock.activate
def test_request_exception_is_skipped():
    rmock.add(rmock.POST, ENDPOINT, body=requests.ConnectionError("boom"))
    s = make_scanner()
    s.target = ENDPOINT
    s.scan()
    assert s.findings == []

