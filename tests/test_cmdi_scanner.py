"""
Software-quality unit tests for modules/cmdi_scanner.py (Phase 8, §L.1.4).

Output-based tests use ``responses`` (mocked HTTP); the time-based tests use a
real loopback HTTP server that answers after a controlled delay — the delay is
measured from the response ``elapsed`` values, exactly as in production, with
the threshold lowered for the test. No external network.
"""
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import requests
import responses as rmock

from modules.cmdi_scanner import (DEFAULT_PAYLOADS, MAX_OUTPUT_PAYLOADS, MAX_TIME_PAYLOADS,
                                  OUTPUT_MARKERS, CmdiScanner, is_time_payload,
                                  match_cmdi_output)

TARGET = "http://cmdi.local"
ID_OUTPUT = "uid=33(www-data) gid=33(www-data) groups=33(www-data)\n"
URL = f"{TARGET}/ping?host=127.0.0.1"


def make_scanner(**kw):
    return CmdiScanner(session=requests.Session(), target_url=TARGET, verbose=False, **kw)


def _param(request, name="host"):
    query = parse_qs(urlsplit(request.url).query, keep_blank_values=True)
    return (query.get(name) or [""])[0]


def _serve(body_for, path="/ping", name="host", headers=None):
    def callback(request):
        return (200, headers or {"Content-Type": "text/html"}, body_for(_param(request, name)))
    rmock.add_callback(rmock.GET, f"{TARGET}{path}", callback=callback)


# ── Pure logic ───────────────────────────────────────────────────────────────

def test_output_markers_are_frozen():
    assert OUTPUT_MARKERS == ("uid=", "gid=", "groups=")


def test_match_cmdi_output_requires_the_pair():
    assert match_cmdi_output(ID_OUTPUT) == "uid="
    assert match_cmdi_output("uid=33(www-data) groups=33(www-data)") == "groups="
    # a page that merely documents `uid=` is not a finding, and a bare `uid=`
    # without the numeric id format is rejected
    assert match_cmdi_output("documentation: the uid= field identifies a user") is None
    assert match_cmdi_output("uid=abc gid=def") is None
    assert match_cmdi_output("gid=33(www-data)") is None
    assert match_cmdi_output("") is None


def test_time_payloads_route_to_the_time_path():
    assert is_time_payload(";sleep 5") is True
    assert is_time_payload("| sleep 5") is True
    assert is_time_payload(";ping -c 1 cmditest9b2f.invalid") is True
    assert is_time_payload(";id") is False
    assert is_time_payload("$(id)") is False


def test_payload_partitioning_and_caps():
    s = make_scanner()
    assert all(not is_time_payload(p) for p in s._output_payloads)
    assert all(is_time_payload(p) for p in s._time_payloads)
    assert "sleep" in s._time_payloads[0].lower()                  # sleep rows first

    pool = [f";id{i}" for i in range(40)] + [f";sleep {i}" for i in range(9)]
    s = make_scanner(custom_payloads=pool)
    assert len(s._output_payloads) == MAX_OUTPUT_PAYLOADS
    assert len(s._time_payloads) == MAX_TIME_PAYLOADS


# ── Output-based detection ──────────────────────────────────────────────────

@rmock.activate
def test_id_output_is_a_finding():
    _serve(lambda v: f"<pre>{ID_OUTPUT}</pre>" if "id" in v else "<p>host ok</p>")
    s = make_scanner(custom_payloads=[";id"])
    s.scan_url_params([{"url": URL, "param_name": "host"}])

    assert len(s.findings) == 1
    f = s.findings[0]
    assert f["type"] == "Command Injection"
    assert f["title"] == "Command Injection via 'host'"
    assert f["severity"] == "CRITICAL" and f["cwe_id"] == "CWE-78"
    assert f["owasp_id"] == "A03:2021" and f["parameter"] == "host"
    assert f["payload"] == ";id" and f["module"] == "cmdi"
    assert f["evidence"] == f"cmdi: {URL} param host marker uid="
    assert f["verification_status"] == "unverified" and f["source"] == "native"
    assert f["response_status"] == 200 and f["payload_sent"] == ";id"
    assert "uid=" in (f["response_body_excerpt"] or "")
    json.dumps(f)


@rmock.activate
def test_groups_pair_uses_the_groups_marker():
    _serve(lambda v: "<pre>uid=0(root) groups=0(root)</pre>" if v != "1" else "<p>ok</p>")
    s = make_scanner(custom_payloads=[";id"])
    s.scan_url_params([{"url": URL, "param_name": "host"}])
    assert len(s.findings) == 1
    assert s.findings[0]["evidence"] == f"cmdi: {URL} param host marker groups="


@rmock.activate
def test_reflection_only_response_is_not_a_finding():
    _serve(lambda v: f"<p>you sent: {v}</p>")
    s = make_scanner(custom_payloads=[";id"])
    s.scan_url_params([{"url": URL, "param_name": "host"}])
    assert s.findings == []


@rmock.activate
def test_error_page_is_not_a_finding_even_with_id_output():
    rmock.add(rmock.GET, f"{TARGET}/ping", status=500, body=f"<pre>{ID_OUTPUT}</pre>")
    s = make_scanner(custom_payloads=[";id"])
    s.scan_url_params([{"url": URL, "param_name": "host"}])
    assert s.findings == []


@rmock.activate
def test_not_found_body_and_documentation_page_are_not_findings():
    _serve(lambda v: "404 Not Found — no such host")
    s = make_scanner(custom_payloads=[";id"])
    s.scan_url_params([{"url": URL, "param_name": "host"}])
    assert s.findings == []

    rmock.reset()
    _serve(lambda v: "<p>The uid= field identifies a user; gid= the group</p>"
                     if v != "1" else "<p>docs</p>")
    s = make_scanner(custom_payloads=[";id"])
    s.scan_url_params([{"url": URL, "param_name": "host"}])
    assert s.findings == []


@rmock.activate
def test_static_baseline_output_is_not_a_finding():
    _serve(lambda v: f"<pre>{ID_OUTPUT}</pre>")
    s = make_scanner(custom_payloads=[";id"])
    s.scan_url_params([{"url": URL, "param_name": "host"}])
    assert s.findings == []


@rmock.activate
def test_baseline_is_sent_first_and_output_list_is_bounded():
    _serve(lambda v: "<p>host ok</p>")
    pool = [f";id{i}" for i in range(40)]
    s = make_scanner(custom_payloads=pool)
    s.scan_url_params([{"url": URL, "param_name": "host"}])
    assert _param(rmock.calls[0].request) == "1"
    # baseline + capped output payloads (+ the bounded timing probes)
    assert len(rmock.calls) <= 1 + MAX_OUTPUT_PAYLOADS + 4 * MAX_TIME_PAYLOADS
    assert s.findings == []


# ── GET-only, entry points ──────────────────────────────────────────────────

@rmock.activate
def test_post_form_is_never_submitted():
    _serve(lambda v: f"<pre>{ID_OUTPUT}</pre>")
    s = make_scanner(custom_payloads=[";id"])
    s.scan_forms([{"action": f"{TARGET}/ping", "method": "POST",
                   "inputs": [{"name": "host", "type": "text"}]}])
    assert len(rmock.calls) == 0
    assert s.findings == []


@rmock.activate
def test_get_form_is_scanned():
    _serve(lambda v: f"<pre>{ID_OUTPUT}</pre>" if v != "1" else "<p>ok</p>")
    s = make_scanner(custom_payloads=[";id"])
    s.scan_forms([{"action": f"{TARGET}/ping", "method": "GET",
                   "inputs": [{"name": "host", "type": "text"}]}])
    assert len(s.findings) == 1
    assert s.findings[0]["title"] == "Command Injection via GET form"


@rmock.activate
def test_scan_uses_the_targets_own_query_parameters():
    _serve(lambda v: f"<pre>{ID_OUTPUT}</pre>" if "id" in v else "<p>host ok</p>")
    s = CmdiScanner(session=requests.Session(), target_url=URL, verbose=False,
                    custom_payloads=[";id"])
    s.scan()
    assert len(s.findings) == 1
    assert s.findings[0]["evidence"].startswith(f"cmdi: {URL} param host ")


@rmock.activate
def test_request_exception_is_skipped():
    def boom(request):
        raise requests.ConnectionError("down")

    rmock.add_callback(rmock.GET, f"{TARGET}/ping", callback=boom)
    s = make_scanner(custom_payloads=[";id"])
    s.scan_url_params([{"url": URL, "param_name": "host"}])
    assert s.findings == []


def test_default_payload_list_has_output_and_time_rows():
    s = make_scanner()
    assert any(p == ";id" for p in s._output_payloads)
    assert any("sleep 5" in p for p in s._time_payloads)
    assert len(list(DEFAULT_PAYLOADS)) > 0


# ── Time-based detection (real loopback server, real response elapsed) ─────

@pytest.fixture
def loopback():
    """Factory: ``start(behaviour)`` → base URL; behaviour(value, state) → (delay, body)."""
    servers = []

    def start(behaviour):
        state = {"calls": 0}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def do_GET(self):
                value = (parse_qs(urlsplit(self.path).query).get("host") or [""])[0]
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
        return f"http://127.0.0.1:{httpd.server_address[1]}", state

    yield start
    for httpd in servers:
        httpd.shutdown()
        httpd.server_close()


def _sleeps(value, delay, body="<p>ok</p>"):
    if "sleep" in value.lower():
        return (delay, body)
    return (0.0, "<p>ok</p>")


def _time_scanner(base, monkeypatch, **kw):
    monkeypatch.setattr(CmdiScanner, "TIME_THRESHOLD", 0.3)
    return CmdiScanner(session=requests.Session(), target_url=base, verbose=False,
                       custom_payloads=[";sleep 5"], **kw)


def test_time_based_delay_is_a_finding_with_the_delay_fields(loopback, monkeypatch):
    base, state = loopback(lambda v, s: _sleeps(v, 0.4, "<p>ok</p>"))
    url = f"{base}/ping?host=127.0.0.1"
    s = _time_scanner(base, monkeypatch)
    s.scan_url_params([{"url": url, "param_name": "host"}])

    assert len(s.findings) == 1
    f = s.findings[0]
    assert f["type"] == "Command Injection"
    assert f["title"] == "Command Injection (Time-Based) via 'host'"
    assert f["severity"] == "CRITICAL" and f["cwe_id"] == "CWE-78"
    assert f["owasp_id"] == "A03:2021" and f["module"] == "cmdi"
    assert f["payload"] == ";sleep 5" and f["payload_sent"] == ";sleep 5"
    assert f["evidence"].startswith(f"cmdi: {url} param host time ;sleep 5 delay ")
    # the §L.5 time-based schema: two numeric fields, read directly by the gate
    assert isinstance(f["measured_delay_seconds"], float)
    assert 0.3 <= f["measured_delay_seconds"] < 3.0
    assert isinstance(f["delay_threshold_seconds"], float)
    assert f["delay_threshold_seconds"] == 0.3
    assert f["measured_delay_seconds"] >= f["delay_threshold_seconds"]
    assert f["verification_status"] == "suspected"
    assert "baseline" in f["verification_reason"]
    assert f["response_status"] == 200
    json.dumps(f)
    assert state["calls"] == 4              # baseline, payload, repeat, control


def test_a_slow_control_rejects_the_finding(loopback, monkeypatch):
    # the control value is as slow as the payload -> not a command delay
    base, state = loopback(lambda v, s: (0.0 if v == "1" else 0.4, "<p>ok</p>"))
    s = _time_scanner(base, monkeypatch)
    s.scan_url_params([{"url": f"{base}/ping?host=127.0.0.1", "param_name": "host"}])
    assert s.findings == []
    assert state["calls"] == 4


def test_a_delay_that_does_not_repeat_is_rejected(loopback, monkeypatch):
    sleeps = []

    def behaviour(value, state):
        if "sleep" in value.lower():
            sleeps.append(value)
            return (0.4 if len(sleeps) == 1 else 0.0, "<p>ok</p>")
        return (0.0, "<p>ok</p>")

    # the first timing request is slow, the repeat is fast -> no finding
    base, state = loopback(behaviour)
    s = _time_scanner(base, monkeypatch)
    s.scan_url_params([{"url": f"{base}/ping?host=127.0.0.1", "param_name": "host"}])
    assert s.findings == []
    assert state["calls"] == 4              # baseline, payload, repeat, control


def test_threshold_not_reached_is_not_a_finding(loopback, monkeypatch):
    base, _ = loopback(lambda v, s: _sleeps(v, 0.05, "<p>ok</p>"))
    s = _time_scanner(base, monkeypatch)
    s.scan_url_params([{"url": f"{base}/ping?host=127.0.0.1", "param_name": "host"}])
    assert s.findings == []


def test_reflected_payload_is_not_a_time_finding(loopback, monkeypatch):
    base, _ = loopback(lambda v, s: (0.4, f"<p>you sent: {v}</p>")
                       if "sleep" in v.lower() else (0.0, "<p>ok</p>"))
    s = _time_scanner(base, monkeypatch)
    s.scan_url_params([{"url": f"{base}/ping?host=127.0.0.1", "param_name": "host"}])
    assert s.findings == []


def test_baseline_timeout_disables_the_time_check(loopback, monkeypatch):
    base, state = loopback(lambda v, s: (0.5, "<p>ok</p>"))
    s = _time_scanner(base, monkeypatch, timeout=0.2)
    s.scan_url_params([{"url": f"{base}/ping?host=127.0.0.1", "param_name": "host"}])
    assert s.findings == []
    assert state["calls"] == 1              # the slow baseline ends the probe
