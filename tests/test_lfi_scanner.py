"""
Software-quality unit tests for modules/lfi_scanner.py (Phase 8, §L.1.1).

Covers the frozen marker table, the false-positive guards (error pages,
reflection-only responses, a signature without its confirm string, a static
baseline that already carries file content), GET-only behaviour (a POST form is
never submitted), payload bounds, the gate claim line and the response context.
All HTTP is mocked with ``responses`` — no live network.
"""
import json
import os
import sys
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import requests
import responses as rmock

from modules.lfi_scanner import (DEFAULT_PAYLOADS, FILE_MARKERS, MAX_PAYLOADS,
                                 LfiScanner, match_file_marker)

TARGET = "http://lfi.local"
PASSWD = ("root:x:0:0:root:/root:/bin/bash\n"
          "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
          "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n")
WININI = "[fonts]\r\n[extensions]\r\n"
ENVIRON = "PATH=/usr/local/bin:/usr/bin\nHOME=/root\nPWD=/var/www\n"
SYSTEMD = "[Unit]\nDescription=Test\n"


def make_scanner(**kw):
    return LfiScanner(session=requests.Session(), target_url=TARGET, verbose=False, **kw)


def _param(request, name="file"):
    query = parse_qs(urlsplit(request.url).query, keep_blank_values=True)
    return (query.get(name) or [""])[0]


def _serve(body_for):
    """Register a callback on /show: ``body_for(value)`` returns the response body."""
    def callback(request):
        return (200, {"Content-Type": "text/html"}, body_for(_param(request)))
    rmock.add_callback(rmock.GET, f"{TARGET}/show", callback=callback)


def _url_param(url=f"{TARGET}/show?file=index", name="file"):
    return [{"url": url, "param_name": name}]


# ── Frozen marker table ──────────────────────────────────────────────────────

def test_file_markers_table_is_frozen():
    assert [row[0] for row in FILE_MARKERS] == ["passwd", "win_ini", "environ", "systemd"]
    by_id = {row[0]: row for row in FILE_MARKERS}
    assert by_id["passwd"][1] == "root:x:0:0:" and by_id["passwd"][3] == "HIGH"
    assert "/bin/" in by_id["passwd"][2]
    assert by_id["win_ini"][1] == "[fonts]" and "[extensions]" in by_id["win_ini"][2]
    assert by_id["environ"][1] == "PATH=" and by_id["environ"][3] == "CRITICAL"
    assert by_id["systemd"][1] == "[Unit]" and by_id["systemd"][3] == "MEDIUM"


def test_match_file_marker_requires_signature_and_confirm():
    assert match_file_marker(PASSWD) == ("passwd", "root:x:0:0:", "HIGH")
    assert match_file_marker("root:x:0:0: truncated") is None      # no confirm string
    assert match_file_marker("listing /bin/ and /sbin/") is None   # no signature
    assert match_file_marker(WININI) == ("win_ini", "[fonts]", "HIGH")
    assert match_file_marker(ENVIRON) == ("environ", "PATH=", "CRITICAL")
    assert match_file_marker(SYSTEMD) == ("systemd", "[Unit]", "MEDIUM")
    assert match_file_marker("") is None


def test_highest_severity_marker_wins():
    assert match_file_marker(PASSWD + ENVIRON)[0] == "environ"


# ── Detection + finding shape ────────────────────────────────────────────────

@rmock.activate
def test_url_param_marker_pair_is_a_finding():
    _serve(lambda v: PASSWD if "etc/passwd" in v else "not found")
    s = make_scanner(custom_payloads=["../../etc/passwd"])
    s.scan_url_params(_url_param())

    assert len(s.findings) == 1
    f = s.findings[0]
    assert f["type"] == "Local File Inclusion"
    assert f["title"] == "Local File Inclusion via URL parameter 'file'"
    assert f["severity"] == "HIGH" and f["cwe_id"] == "CWE-22"
    assert f["owasp_id"] == "A01:2021" and f["parameter"] == "file"
    assert f["payload"] == "../../etc/passwd"
    assert f["evidence"] == (f"lfi: {TARGET}/show?file=index param file "
                             "file passwd marker root:x:0:0:")
    assert f["verification_status"] == "unverified" and f["source"] == "native"
    # attach_response_context captured the triggering response
    assert f["response_status"] == 200
    assert f["payload_sent"] == "../../etc/passwd"
    assert "root:x:0:0:" in (f["response_body_excerpt"] or "")
    json.dumps(f)


@rmock.activate
@pytest.mark.parametrize("body,file_id,severity", [
    (WININI, "win_ini", "HIGH"),
    (ENVIRON, "environ", "CRITICAL"),
    (SYSTEMD, "systemd", "MEDIUM"),
])
def test_each_marker_family_is_recognised(body, file_id, severity):
    _serve(lambda v: body if v != "1" else "not found")
    s = make_scanner(custom_payloads=["../../probe"])
    s.scan_url_params(_url_param())

    assert len(s.findings) == 1
    f = s.findings[0]
    assert f["severity"] == severity
    assert f"file {file_id} marker " in f["evidence"]


# ── False-positive guards ────────────────────────────────────────────────────

@rmock.activate
def test_reflection_only_response_is_not_a_finding():
    _serve(lambda v: f"<p>File not found: {v}</p>")
    s = make_scanner(custom_payloads=["../../etc/passwd"])
    s.scan_url_params(_url_param())
    assert s.findings == []


@rmock.activate
def test_error_page_is_not_a_finding_even_with_marker_content():
    rmock.add(rmock.GET, f"{TARGET}/show", status=404, body=PASSWD)
    s = make_scanner(custom_payloads=["../../etc/passwd"])
    s.scan_url_params(_url_param())
    assert s.findings == []


@rmock.activate
def test_not_found_body_is_not_a_finding():
    _serve(lambda v: "404 Not Found — no such file")
    s = make_scanner(custom_payloads=["../../etc/passwd"])
    s.scan_url_params(_url_param())
    assert s.findings == []


@rmock.activate
def test_signature_without_confirm_and_confirm_without_signature_are_not_findings():
    _serve(lambda v: "root:x:0:0: truncated" if v != "1" else "not found")
    s = make_scanner(custom_payloads=["../../etc/passwd"])
    s.scan_url_params(_url_param())
    assert s.findings == []

    rmock.reset()
    _serve(lambda v: "listing /bin/ and /sbin/" if v != "1" else "not found")
    s = make_scanner(custom_payloads=["../../etc/passwd"])
    s.scan_url_params(_url_param())
    assert s.findings == []


@rmock.activate
def test_static_baseline_content_is_not_a_finding():
    # The harmless baseline (value "1") already carries the same file's content.
    _serve(lambda v: PASSWD)
    s = make_scanner(custom_payloads=["../../etc/passwd"])
    s.scan_url_params(_url_param())
    assert s.findings == []


@rmock.activate
def test_baseline_uses_a_harmless_value_first():
    _serve(lambda v: PASSWD if "etc/passwd" in v else "not found")
    s = make_scanner(custom_payloads=["../../etc/passwd"])
    s.scan_url_params(_url_param())
    assert len(rmock.calls) == 2
    assert _param(rmock.calls[0].request) == "1"
    assert _param(rmock.calls[1].request) == "../../etc/passwd"


# ── GET-only: POST forms are never submitted ────────────────────────────────

@rmock.activate
def test_post_form_is_never_submitted():
    _serve(lambda v: PASSWD)
    s = make_scanner(custom_payloads=["../../etc/passwd"])
    forms = [{"action": f"{TARGET}/show", "method": "POST",
              "inputs": [{"name": "file", "type": "text"}]}]
    s.scan_forms(forms)
    assert len(rmock.calls) == 0
    assert s.findings == []


@rmock.activate
def test_get_form_is_scanned_and_reported_as_a_form_finding():
    _serve(lambda v: PASSWD if "etc/passwd" in v else "not found")
    s = make_scanner(custom_payloads=["../../etc/passwd"])
    forms = [{"action": f"{TARGET}/show", "method": "GET",
              "inputs": [{"name": "file", "type": "text"}]}]
    s.scan_forms(forms)

    assert len(s.findings) == 1
    f = s.findings[0]
    assert f["title"] == "Local File Inclusion via GET form"
    assert f["parameter"] == "file"
    assert f["evidence"] == (f"lfi: {TARGET}/show param file "
                             "file passwd marker root:x:0:0:")


# ── Entry points, bounds, failures ──────────────────────────────────────────

@rmock.activate
def test_scan_uses_the_targets_own_query_parameters():
    _serve(lambda v: PASSWD if "etc/passwd" in v else "not found")
    s = LfiScanner(session=requests.Session(), target_url=f"{TARGET}/show?file=index",
                   custom_payloads=["../../etc/passwd"])
    s.scan()
    assert len(s.findings) == 1
    assert s.findings[0]["evidence"].startswith(f"lfi: {TARGET}/show?file=index param file ")


@rmock.activate
def test_payload_list_is_bounded():
    _serve(lambda v: "not found")
    payloads = [f"../../{i}/etc/passwd" for i in range(40)]
    s = make_scanner(custom_payloads=payloads)
    s.scan_url_params(_url_param())
    assert len(rmock.calls) == 1 + MAX_PAYLOADS     # baseline + capped payloads


@rmock.activate
def test_custom_payloads_override_the_defaults():
    _serve(lambda v: "not found")
    s = make_scanner(custom_payloads=["../../only/this"])
    s.scan_url_params(_url_param())
    assert [_param(c.request) for c in rmock.calls[1:]] == ["../../only/this"]


def test_default_payloads_exist_when_no_file_is_passed():
    s = make_scanner()
    assert s._payloads == list(DEFAULT_PAYLOADS)
    assert all("passwd" in p or "win.ini" in p for p in s._payloads)


@rmock.activate
def test_one_finding_per_parameter():
    _serve(lambda v: PASSWD if "etc/passwd" in v else "not found")
    s = make_scanner(custom_payloads=["../../etc/passwd", "../../../etc/passwd"])
    s.scan_url_params(_url_param())
    assert len(s.findings) == 1
    assert len(rmock.calls) == 2                    # baseline + the first match only


@rmock.activate
def test_request_exception_is_skipped():
    def boom(request):
        raise requests.ConnectionError("down")

    rmock.add_callback(rmock.GET, f"{TARGET}/show", callback=boom)
    s = make_scanner(custom_payloads=["../../etc/passwd"])
    s.scan_url_params(_url_param())
    assert s.findings == []
