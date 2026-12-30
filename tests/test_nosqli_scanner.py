"""
Software-quality unit tests for modules/nosqli_scanner.py (Phase 12, §M.1).

Covers the frozen DB error-marker table, the three deterministic paths
(error-based, time-based, boolean contrast), the false-positive guards
(reflection-only, generic 500 without a DB signature, a static baseline that
already carries the marker), GET-only behaviour, payload bounds and the evidence
line. All HTTP is mocked (``responses``) or a loopback server — no live network.
"""
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import requests
import responses as rmock

from modules.nosqli_scanner import (DEFAULT_PAYLOADS, ERROR_MARKERS, FALSE_CONTRAST,
                                    MAX_PAYLOADS, MAX_TIME_PAYLOADS, OPERATOR_PROBES,
                                    TRUE_CONTRAST, NosqliScanner, is_time_payload,
                                    match_error_marker)

TARGET = "http://nosql.local"
ENDPOINT = f"{TARGET}/search?q=abc"


def make_scanner(**kw):
    return NosqliScanner(session=requests.Session(), target_url=TARGET, verbose=False, **kw)


def _serve(fragment):
    """Register a callback on GET /search; ``fragment(unquoted_url)`` -> (status, body)."""
    def callback(request):
        status, body = fragment(unquote_plus(request.url))
        return (status, {"Content-Type": "text/html"}, body)
    rmock.add_callback(rmock.GET, f"{TARGET}/search", callback=callback)


def _url_param(url=ENDPOINT, name="q"):
    return [{"url": url, "param_name": name}]


# ── Frozen marker table + matcher ────────────────────────────────────────────

def test_error_markers_table_is_frozen():
    by_engine = {}
    for engine, marker in ERROR_MARKERS:
        by_engine.setdefault(engine, []).append(marker)
    assert set(by_engine) == {"mongodb", "couchdb", "firestore"}
    assert by_engine["mongodb"] == ["MongoError", "BSON", "Cast to ObjectId",
                                    "cannot cast", "unexpected token"]
    assert by_engine["couchdb"] == ["compilation_error", "query_parse_error"]
    assert by_engine["firestore"] == ["INVALID_ARGUMENT", "failed_precondition"]


def test_match_error_marker_requires_a_db_signature():
    assert match_error_marker("MongoError: bad query") == ("mongodb", "MongoError")
    assert match_error_marker("Internal Server Error") is None
    assert match_error_marker("") is None
    assert match_error_marker("Unexpected token < in JSON") is None      # JS case differs
    assert match_error_marker("MongoError page", baseline="MongoError page") is None
    assert match_error_marker("MongoError", payload="MongoError") is None


def test_is_time_payload_routes_sleep_rows_only():
    assert is_time_payload("' || sleep(5000) || '") is True
    assert is_time_payload('{"$where": "sleep (5000)||true"}') is True
    assert is_time_payload('{"$ne": ""}') is False


# ── Error-based detection ────────────────────────────────────────────────────

@pytest.mark.parametrize("engine,body", [
    ("mongodb", "<p>MongoError: failed to query</p>"),
    ("mongodb", "<p>BSONTypeError: bad value</p>"),
    ("mongodb", "<p>Cast to ObjectId failed for value</p>"),
    ("couchdb", '{"error":"query_parse_error","reason":"bad"}'),
    ("firestore", "INVALID_ARGUMENT: invalid query"),
])
@rmock.activate
def test_error_signature_is_a_high_finding(engine, body):
    _serve(lambda url: (200, body) if "$ne" in url else (200, "<p>ok</p>"))
    s = make_scanner(custom_payloads=['{"$ne": ""}', '{"$where": "1==1"}'])
    s.scan_url_params(_url_param())

    assert len(s.findings) == 1
    f = s.findings[0]
    assert f["type"] == "NoSQL Injection" and f["module"] == "nosqli"
    assert f["db_engine"] == engine
    assert f["severity"] == "HIGH" and f["cwe_id"] == "CWE-943"
    assert f["owasp_id"] == "A03:2021" and f["parameter"] == "q"
    assert f["verification_status"] == "unverified" and f["source"] == "native"
    assert f["evidence"].startswith(f"nosqli: {ENDPOINT} param q marker ")
    assert f["response_status"] == 200
    json.dumps(f)


@rmock.activate
def test_operator_probe_names_the_operator_payload():
    _serve(lambda url: (200, "MongoError: x") if "q[$ne]" in url else (200, "<p>ok</p>"))
    s = make_scanner(custom_payloads=['{"$where": "1==1"}'])
    s.scan_url_params(_url_param())

    assert len(s.findings) == 1
    assert s.findings[0]["payload"] == "q[$ne]="
    assert s.findings[0]["title"] == "NoSQL Injection via URL parameter 'q'"


def test_operator_probe_list_is_frozen():
    assert [op for op, _v in OPERATOR_PROBES] == ["$ne", "$gt", "$regex", "$where",
                                                  "$exists", "$in"]


@rmock.activate
def test_value_payload_error_finding_shape():
    _serve(lambda url: (200, "BSON: bad") if "$ne" in url else (200, "<p>ok</p>"))
    s = make_scanner(custom_payloads=['{"$ne": ""}'])
    # without send_op the value payload is the probe
    s._probe(ENDPOINT, "q", False,
             lambda v: s.session.get(f"{TARGET}/search", params={"q": v}, timeout=5), None)
    assert len(s.findings) == 1
    f = s.findings[0]
    assert f["payload"] == '{"$ne": ""}'
    assert f["db_engine"] == "mongodb" and f["evidence"].endswith("marker BSON")


@rmock.activate
def test_generic_500_without_db_signature_is_not_a_finding():
    _serve(lambda url: (500, "<h1>Internal Server Error</h1>"))
    s = make_scanner(custom_payloads=['{"$ne": ""}'])
    s.scan_url_params(_url_param())
    assert s.findings == []


@rmock.activate
def test_reflection_only_is_not_a_finding():
    _serve(lambda url: (200, f"<p>you sent: {url}</p>"))
    s = make_scanner(custom_payloads=['{"$ne": ""}'])
    s.scan_url_params(_url_param())
    assert s.findings == []


@rmock.activate
def test_static_baseline_carrying_marker_is_not_a_finding():
    _serve(lambda url: (200, "<p>MongoError documentation page</p>"))
    s = make_scanner(custom_payloads=['{"$ne": ""}'])
    s.scan_url_params(_url_param())
    assert s.findings == []


# ── Boolean contrast ─────────────────────────────────────────────────────────

@rmock.activate
def test_boolean_contrast_is_a_medium_finding():
    big = "x" * 200
    _serve(lambda url: (200, big) if TRUE_CONTRAST in url else (200, "<p>ok</p>"))
    s = make_scanner(custom_payloads=['{"$ne": ""}'])
    s.scan_url_params(_url_param())

    assert len(s.findings) == 1
    f = s.findings[0]
    assert f["type"] == "NoSQL Injection" and f["severity"] == "MEDIUM"
    assert f["title"] == "NoSQL Injection (Boolean-Based) via URL parameter 'q'"
    assert f["payload"] == TRUE_CONTRAST and f["cwe_id"] == "CWE-943"
    assert f["evidence"].endswith(f"boolean contrast {TRUE_CONTRAST} {FALSE_CONTRAST}")


@rmock.activate
def test_boolean_contrast_control_also_changing_is_not_a_finding():
    _serve(lambda url: (200, "x" * 200) if (TRUE_CONTRAST in url or FALSE_CONTRAST in url)
           else (200, "<p>ok</p>"))
    s = make_scanner(custom_payloads=['{"$ne": ""}'])
    s.scan_url_params(_url_param())
    assert s.findings == []


@rmock.activate
def test_boolean_contrast_reflection_is_not_a_finding():
    _serve(lambda url: (200, f"<p>{TRUE_CONTRAST}</p>" + "x" * 200) if TRUE_CONTRAST in url
           else (200, "<p>ok</p>"))
    s = make_scanner(custom_payloads=['{"$ne": ""}'])
    s.scan_url_params(_url_param())
    assert s.findings == []


@rmock.activate
def test_boolean_contrast_below_threshold_is_not_a_finding():
    _serve(lambda url: (200, "x" * 20) if TRUE_CONTRAST in url else (200, "<p>ok</p>"))
    s = make_scanner(custom_payloads=['{"$ne": ""}'])
    s.scan_url_params(_url_param())
    assert s.findings == []


# ── GET-only behaviour, bounds, errors ───────────────────────────────────────

@rmock.activate
def test_get_form_is_scanned_and_finding_says_form():
    _serve(lambda url: (200, "MongoError") if "$ne" in url else (200, "<p>ok</p>"))
    s = make_scanner(custom_payloads=['{"$ne": ""}'])
    s.scan_forms([{"action": f"{TARGET}/search", "method": "GET",
                   "inputs": [{"name": "q", "type": "text", "value": ""}]}])
    assert len(s.findings) == 1
    assert s.findings[0]["title"] == "NoSQL Injection via GET form"


@rmock.activate
def test_post_form_is_never_submitted():
    posted = []

    def callback(request):
        posted.append(request)
        return (200, "MongoError")

    rmock.add_callback(rmock.POST, f"{TARGET}/search", callback=callback)
    s = make_scanner(custom_payloads=['{"$ne": ""}'])
    s.scan_forms([{"action": f"{TARGET}/search", "method": "POST",
                   "inputs": [{"name": "q", "type": "text", "value": ""}]}])
    assert posted == [] and s.findings == []


@rmock.activate
def test_scan_uses_the_targets_own_query_parameters():
    _serve(lambda url: (200, "MongoError") if "$ne" in url else (200, "<p>ok</p>"))
    s = make_scanner(custom_payloads=['{"$ne": ""}'])
    s.target = ENDPOINT
    s.scan()
    assert len(s.findings) == 1 and s.findings[0]["parameter"] == "q"


def test_payload_partitioning_and_caps():
    s = make_scanner()
    values = s._payloads
    timing = s._time_payloads
    assert values and timing
    assert not any(is_time_payload(p) for p in values)
    assert all(is_time_payload(p) for p in timing)
    assert len(timing) <= MAX_TIME_PAYLOADS
    custom = make_scanner(custom_payloads=[f"' || {i} || '" for i in range(80)]
                          + ["a: sleep(1)"])
    assert len(custom._payloads) == MAX_PAYLOADS
    assert len(custom._time_payloads) == 1


def test_default_payload_list_has_operator_and_time_rows():
    assert any("$ne" in p for p in DEFAULT_PAYLOADS)
    assert any(is_time_payload(p) for p in DEFAULT_PAYLOADS)


@rmock.activate
def test_request_exception_is_skipped():
    rmock.add(rmock.GET, f"{TARGET}/search", body=requests.ConnectionError("boom"))
    s = make_scanner(custom_payloads=['{"$ne": ""}'])
    s.scan_url_params(_url_param())
    assert s.findings == []


@rmock.activate
def test_the_parameter_is_probed_once():
    calls = []

    def callback(request):
        calls.append(request)
        body = "MongoError" if "ne" in request.url else "ok"
        return (200, {"Content-Type": "text/html"}, body)

    rmock.add_callback(rmock.GET, f"{TARGET}/search", callback=callback)
    s = make_scanner(custom_payloads=['{"$ne": ""}'])
    s.scan_url_params(_url_param())
    s.scan_url_params(_url_param())
    assert len(s.findings) == 1


# ── Time-based detection (loopback server, real response elapsed) ────────────

@pytest.fixture
def loopback():
    servers = []

    def start(behaviour):
        state = {"calls": 0}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def do_GET(self):
                value = (parse_qs(urlsplit(self.path).query).get("q") or [""])[0]
                state["calls"] += 1
                delay, body = behaviour(value, state)
                if delay:
                    time.sleep(delay)
                data = str(body).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        servers.append(httpd)
        return f"http://127.0.0.1:{httpd.server_address[1]}"

    yield start
    for httpd in servers:
        httpd.shutdown()
        httpd.server_close()


def _sleeps(value, delay, body="<p>ok</p>"):
    if "sleep" in value.lower():
        return (delay, body)
    return (0.0, "<p>ok</p>")


def _time_scanner(base, monkeypatch):
    monkeypatch.setattr(NosqliScanner, "TIME_THRESHOLD", 0.3)
    return NosqliScanner(session=requests.Session(), target_url=base, verbose=False,
                         custom_payloads=["' || sleep(5000) || '"])


def test_time_based_delay_is_a_finding_with_the_delay_fields(loopback, monkeypatch):
    base = loopback(lambda v, s: _sleeps(v, 0.4))
    url = f"{base}/search?q=abc"
    s = _time_scanner(base, monkeypatch)
    s.scan_url_params([{"url": url, "param_name": "q"}])

    assert len(s.findings) == 1
    f = s.findings[0]
    assert f["type"] == "NoSQL Injection" and f["module"] == "nosqli"
    assert f["title"] == "NoSQL Injection (Time-Based) via URL parameter 'q'"
    assert f["severity"] == "HIGH" and f["cwe_id"] == "CWE-943"
    assert f["payload"] == "' || sleep(5000) || '"
    assert f["evidence"].startswith(
        f"nosqli: {url} param q time ' || sleep(5000) || ' delay ")
    assert isinstance(f["measured_delay_seconds"], float)
    assert isinstance(f["delay_threshold_seconds"], float)
    assert f["delay_threshold_seconds"] == 0.3
    assert f["measured_delay_seconds"] >= f["delay_threshold_seconds"]
    assert f["verification_status"] == "suspected"
    assert "baseline" in f["verification_reason"]
    json.dumps(f)


def test_time_based_slow_control_rejects_the_finding(loopback, monkeypatch):
    # the control value "hello" is as slow as the payload -> not a NoSQL delay
    base = loopback(lambda v, s: (0.4 if ("sleep" in v.lower() or v == "hello") else 0.0,
                                  "<p>ok</p>"))
    s = _time_scanner(base, monkeypatch)
    s.scan_url_params([{"url": f"{base}/search?q=abc", "param_name": "q"}])
    assert s.findings == []


def test_time_based_non_repeating_delay_is_rejected(loopback, monkeypatch):
    sleeps = []

    def behaviour(value, state):
        if "sleep" in value.lower():
            sleeps.append(value)
            return (0.4 if len(sleeps) == 1 else 0.0, "<p>ok</p>")
        return (0.0, "<p>ok</p>")

    base = loopback(behaviour)
    s = _time_scanner(base, monkeypatch)
    s.scan_url_params([{"url": f"{base}/search?q=abc", "param_name": "q"}])
    assert s.findings == []


def test_time_based_threshold_not_reached_is_not_a_finding(loopback, monkeypatch):
    base = loopback(lambda v, s: _sleeps(v, 0.05))
    s = _time_scanner(base, monkeypatch)
    s.scan_url_params([{"url": f"{base}/search?q=abc", "param_name": "q"}])
    assert s.findings == []


def test_time_based_reflected_payload_is_not_a_finding(loopback, monkeypatch):
    base = loopback(lambda v, s: (0.4, f"<p>you sent: {v}</p>")
                    if "sleep" in v.lower() else (0.0, "<p>ok</p>"))
    s = _time_scanner(base, monkeypatch)
    s.scan_url_params([{"url": f"{base}/search?q=abc", "param_name": "q"}])
    assert s.findings == []


def test_time_based_baseline_timeout_disables_the_probe(loopback, monkeypatch):
    base = loopback(lambda v, s: (0.5, "<p>ok</p>"))
    monkeypatch.setattr(NosqliScanner, "TIME_THRESHOLD", 0.3)
    s = NosqliScanner(session=requests.Session(), target_url=base, verbose=False,
                      timeout=0.2, custom_payloads=["' || sleep(5000) || '"])
    s.scan_url_params([{"url": f"{base}/search?q=abc", "param_name": "q"}])
    assert s.findings == []


