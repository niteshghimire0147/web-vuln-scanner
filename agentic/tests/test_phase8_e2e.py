"""Phase 8d — end-to-end detection per new module (real loopback HTTP).

One deterministic loopback server, one controlled endpoint per module:
``/lfi`` returns ``/etc/passwd`` markers for a traversal payload, ``/ssti``
evaluates a numeric product, ``/api/xml`` returns ``/etc/passwd`` markers for
an external-entity document, ``/ping`` returns ``id`` output for a ``;id``
payload and ``/slow`` answers 0.4 s late for a timing payload. Each module
runs through the agentic wrapper (real payloads from its default list, no step
payloads) and the finding is routed through the §0.6 gate:

* module runs and produces a finding (real detection, real HTTP);
* finding carries the module tag, the expected CWE and an ``evidence_ref``;
* ``admit()`` admits it at ``suspected`` with the module's extractor.

A benign endpoint proves the false-positive guards hold end to end.
"""
import os
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import pytest
import requests

from agentic.anti_hallucination import SUSPECTED, admit
from agentic.evidence_store import EvidenceStore
from agentic.tools.awptf_scan_tool import AwptfScanTool
from agentic.tools.base_tool import ExecutionContext
from modules.cmdi_scanner import CmdiScanner

PASSWD = ("root:x:0:0:root:/root:/bin/bash\n"
          "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
          "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n")
ID_OUTPUT = "uid=33(www-data) gid=33(www-data) groups=33(www-data)"
TIME_DELAY = 0.4
TIME_THRESHOLD = 0.3
PRODUCT = re.compile(r"(\d+)\s*\*\s*(\d+)")


class _App(BaseHTTPRequestHandler):
    def log_message(self, *_a):
        pass

    def _send(self, body, content_type="text/html"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlsplit(self.path)
        query = parse_qs(parsed.query)
        if parsed.path == "/lfi":
            value = (query.get("file") or [""])[0]
            return self._send(PASSWD if "etc/passwd" in value else "not found")
        if parsed.path == "/ssti":
            value = (query.get("q") or [""])[0]
            match = PRODUCT.search(value)
            if match:
                return self._send(
                    f"<p>answer: {int(match.group(1)) * int(match.group(2))}</p>")
            return self._send("<p>hello</p>")
        if parsed.path == "/api/xml":
            value = (query.get("xml") or [""])[0]
            body = (f'<?xml version="1.0"?><r>{PASSWD}</r>' if "etc/passwd" in value
                    else '<?xml version="1.0"?><r>ok</r>')
            return self._send(body, "text/xml")
        if parsed.path == "/ping":
            value = (query.get("host") or [""])[0]
            return self._send(f"<pre>{ID_OUTPUT}</pre>" if "id" in value
                              else "<p>host ok</p>")
        if parsed.path == "/slow":
            value = (query.get("host") or [""])[0]
            if "sleep" in value.lower():
                time.sleep(TIME_DELAY)          # a simulated command delay
            return self._send("<p>ok</p>")
        return self._send("<p>benign page</p>")


@pytest.fixture
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _App)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{httpd.server_address[1]}"
    finally:
        httpd.shutdown()
        httpd.server_close()


def _run(tool: str, url: str, base: str, store: EvidenceStore, run_id: str):
    ctx = ExecutionContext(run_id=run_id, session=requests.Session(), scope_list=[base],
                           evidence_store=store, timeout=5, delay=0.0, step=1,
                           action_kind="get_inject")
    return AwptfScanTool(tool).run({"url": url, "action_kind": "get_inject"}, ctx)


def _detect(tool, url, base, tmp_path, *, cwe, extractor, run_id=None):
    run_id = run_id or f"run-p8d-{tool}"
    store = EvidenceStore(run_id, output_dir=str(tmp_path))
    result = _run(tool, url, base, store, run_id)

    assert result["status"] == "ok", result.get("error")
    assert result["findings"], f"{tool}: the module reported nothing"
    finding = result["findings"][0]
    assert finding["module"] == tool and finding["source"] == "agentic"
    assert finding["cwe_id"] == cwe
    assert finding["evidence_ref"]

    decision = admit(finding, store, run_id)
    assert decision.admitted is True, decision.reason
    assert decision.extractor == extractor
    assert decision.verification_status_hint == SUSPECTED
    return finding, decision


# ── One detection per module ────────────────────────────────────────────────

def test_lfi_detection_end_to_end(server, tmp_path):
    finding, _decision = _detect(
        "lfi", f"{server}/lfi?file=index", server, tmp_path,
        cwe="CWE-22", extractor="lfi")
    assert finding["type"] == "Local File Inclusion"
    assert "file passwd marker root:x:0:0:" in finding["evidence"]
    assert "root:x:0:0:" in finding["response_body_excerpt"]


def test_ssti_detection_end_to_end(server, tmp_path):
    finding, _decision = _detect(
        "ssti", f"{server}/ssti?q=hi", server, tmp_path,
        cwe="CWE-1336", extractor="ssti")
    assert finding["type"] == "Server-Side Template Injection"
    assert finding["payload"] == "{{7*7}}" and finding["template_result"] == "49"
    assert finding["evidence"].endswith("result 49")


def test_xxe_detection_end_to_end(server, tmp_path):
    finding, _decision = _detect(
        "xxe", f"{server}/api/xml?xml=1", server, tmp_path,
        cwe="CWE-611", extractor="xxe")
    assert finding["type"] == "XML External Entity Injection"
    assert "<!ENTITY" in finding["payload"] and "SYSTEM" in finding["payload"]
    assert "file passwd marker root:x:0:0:" in finding["evidence"]


def test_cmdi_output_detection_end_to_end(server, tmp_path):
    finding, _decision = _detect(
        "cmdi", f"{server}/ping?host=127.0.0.1", server, tmp_path,
        cwe="CWE-78", extractor="command_injection")
    assert finding["type"] == "Command Injection"
    assert finding["evidence"].endswith(" param host marker uid=")
    assert "uid=33(www-data)" in finding["response_body_excerpt"]


def test_cmdi_time_detection_end_to_end(server, tmp_path, monkeypatch):
    """The baseline/payload/repeat/control pattern against a really delayed server."""
    monkeypatch.setattr(CmdiScanner, "TIME_THRESHOLD", TIME_THRESHOLD)
    finding, decision = _detect(
        "cmdi", f"{server}/slow?host=127.0.0.1", server, tmp_path,
        cwe="CWE-78", extractor="command_injection", run_id="run-p8d-cmdi-time")

    assert finding["type"] == "Command Injection"
    assert "(Time-Based)" in finding["title"]
    assert isinstance(finding["measured_delay_seconds"], float)
    assert isinstance(finding["delay_threshold_seconds"], float)
    assert finding["delay_threshold_seconds"] == TIME_THRESHOLD
    assert TIME_THRESHOLD <= finding["measured_delay_seconds"] < 3.0
    assert finding["verification_status"] == "suspected"
    assert " time " in finding["evidence"] and " delay " in finding["evidence"]
    assert "not re-measured" in decision.reason


# ── Benign target: no finding, no admission ────────────────────────────────

def test_a_benign_endpoint_yields_no_findings(server, tmp_path):
    url = f"{server}/benign?file=1&q=1&xml=1&host=127.0.0.1"
    for tool in ("lfi", "ssti", "xxe", "cmdi"):
        run_id = f"run-p8d-benign-{tool}"
        store = EvidenceStore(run_id, output_dir=str(tmp_path))
        result = _run(tool, url, server, store, run_id)
        assert result["status"] == "ok", result.get("error")
        assert result["findings"] == [], f"{tool} reported on a benign page"
