"""Phase 12d — end-to-end detection per new module (real loopback HTTP).

One deterministic loopback server, one controlled endpoint per module:
``/items`` answers a ``Cast to ObjectId`` NoSQL error for any probe other than the
harmless baseline, ``/dir`` answers an ``ldap_search:`` marker pair, ``/api/import``
answers ``java.io.InvalidClassException`` for a Java serialization stream,
``/books`` answers an engine-specific ``Invalid XPath`` signature **with status
200** (the Phase 12c ruling end to end) and ``/graphql`` answers an introspection
document. Each module runs through the agentic wrapper (its own default payload
list) and the finding is routed through the §0.6 gate:

* module runs and produces a finding (real detection, real HTTP);
* finding carries the module tag, the expected CWE and an ``evidence_ref``;
* ``admit()`` admits it at ``suspected`` with the module's extractor.

A benign endpoint proves the false-positive guards hold end to end for all five.
"""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import pytest
import requests

from agentic.anti_hallucination import SUSPECTED, admit
from agentic.evidence_store import EvidenceStore
from agentic.tools.awptf_scan_tool import AwptfScanTool
from agentic.tools.base_tool import ExecutionContext

JAVA_MAGIC = b"\xac\xed\x00\x05"
NOSQLI_ERROR = '{"error": "Cast to ObjectId failed for value \\"x\\" at path _id"}'
LDAP_ERROR = "<b>ldap_search: Invalid DN syntax (34) additional info</b>"
XPATH_BODY = "<p>Invalid XPath expression near '1' (XPath handler)</p>"
DESER_JAVA = "java.io.InvalidClassException: awptf.probe.NoSuchClass"
GQL_SCHEMA = {"data": {"__schema": {"types": [{"name": "Query"}, {"name": "User"}]}}}


class _App(BaseHTTPRequestHandler):
    def log_message(self, *_a):
        pass

    def _send(self, body, content_type="text/html", status=200):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    @staticmethod
    def _off_baseline(query, name):
        """True unless the request is the harmless baseline (``<name>=1`` only)."""
        return any(key != name or value != ["1"] for key, value in query.items())

    def do_GET(self):
        parsed = urlsplit(self.path)
        query = parse_qs(parsed.query, keep_blank_values=True)
        if parsed.path == "/items":
            if self._off_baseline(query, "q"):
                return self._send(NOSQLI_ERROR, "application/json")
            return self._send("[]", "application/json")
        if parsed.path == "/dir":
            if self._off_baseline(query, "uid"):
                return self._send(LDAP_ERROR)
            return self._send("<p>directory ok</p>")
        if parsed.path == "/books":
            if self._off_baseline(query, "title"):
                return self._send(XPATH_BODY)          # status 200 on purpose
            return self._send("<p>book 1</p>")
        return self._send("<p>benign page</p>")

    def do_POST(self):
        parsed = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        if parsed.path == "/api/import":
            if body.startswith(JAVA_MAGIC):
                return self._send(DESER_JAVA, "text/plain")
            return self._send("ok", "text/plain")
        if parsed.path == "/graphql":
            return self._send(json.dumps(GQL_SCHEMA), "application/json")
        return self._send("ok", "text/plain")


@pytest.fixture
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _App)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{httpd.server_address[1]}"
    finally:
        httpd.shutdown()
        httpd.server_close()


def _run(tool: str, url: str, base: str, store: EvidenceStore, run_id: str,
         action_kind: str):
    ctx = ExecutionContext(run_id=run_id, session=requests.Session(), scope_list=[base],
                           evidence_store=store, timeout=5, delay=0.0, step=1,
                           action_kind=action_kind)
    return AwptfScanTool(tool).run({"url": url, "action_kind": action_kind}, ctx)


def _detect(tool, url, base, tmp_path, *, cwe, extractor, action_kind="get_inject",
            run_id=None):
    run_id = run_id or f"run-p12d-{tool}"
    store = EvidenceStore(run_id, output_dir=str(tmp_path))
    result = _run(tool, url, base, store, run_id, action_kind)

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
    return finding, decision, store, run_id


# ── One detection per module ────────────────────────────────────────────────

def test_nosqli_detection_end_to_end(server, tmp_path):
    finding, _decision, _store, _run_id = _detect(
        "nosqli", f"{server}/items?q=1", server, tmp_path,
        cwe="CWE-943", extractor="nosqli")
    assert finding["type"] == "NoSQL Injection"
    assert finding["evidence"].endswith(" param q marker Cast to ObjectId")
    assert finding["db_engine"] == "mongodb"
    assert "Cast to ObjectId" in finding["response_body_excerpt"]


def test_ldap_detection_end_to_end(server, tmp_path):
    finding, _decision, _store, _run_id = _detect(
        "ldap", f"{server}/dir?uid=1", server, tmp_path,
        cwe="CWE-90", extractor="ldap")
    assert finding["type"] == "LDAP Injection"
    assert finding["evidence"].endswith(" param uid engine openldap marker ldap_search:")
    assert finding["ldap_engine"] == "openldap"
    assert "Invalid DN syntax" in finding["response_body_excerpt"]


def test_deser_detection_end_to_end(server, tmp_path):
    finding, _decision, _store, _run_id = _detect(
        "deser", f"{server}/api/import", server, tmp_path,
        cwe="CWE-502", extractor="deser", action_kind="post_probe",
        run_id="run-p12d-deser")
    assert finding["type"] == "Insecure Deserialization"
    assert finding["deser_engine"] == "java"
    assert finding["evidence"] == (
        f"deser: {server}/api/import engine java marker java.io.InvalidClassException")
    assert "java.io.InvalidClassException" in finding["response_body_excerpt"]
    # the probe body is the benign Java stream naming a made-up class (no gadget)
    assert b"awptf.probe.NoSuchClass".decode() in finding["payload_sent"]


def test_xpath_detection_end_to_end(server, tmp_path):
    """The engine-specific signature answered with status 200 is admitted (§M.3 ruling)."""
    finding, decision, _store, _run_id = _detect(
        "xpath", f"{server}/books?title=1", server, tmp_path,
        cwe="CWE-643", extractor="xpath")
    assert finding["type"] == "XPath Injection"
    assert finding["evidence"].endswith(" param title marker Invalid XPath")
    assert finding["xpath_engine"] == "java"
    assert finding["response_status"] == 200               # a 200 response, not an error status
    assert "Invalid XPath" in finding["response_body_excerpt"]
    assert "engine-specific XPath marker" in decision.reason


def test_graphql_detection_end_to_end(server, tmp_path):
    run_id = "run-p12d-graphql"
    store = EvidenceStore(run_id, output_dir=str(tmp_path))
    result = _run("graphql", server, server, store, run_id, "query_probe")
    assert result["status"] == "ok", result.get("error")
    findings = result["findings"]
    assert findings, "graphql: the module reported nothing"
    by_issue = {f.get("graphql_issue"): f for f in findings}

    intro = by_issue["introspection"]
    assert intro["module"] == "graphql" and intro["source"] == "agentic"
    assert intro["type"] == "GraphQL Introspection Enabled"
    assert intro["cwe_id"] == "CWE-200"
    assert intro["evidence"] == f"graphql: {server}/graphql introspection types 2"
    assert intro["evidence_ref"]
    assert '"__schema"' in intro["response_body_excerpt"]
    decision = admit(intro, store, run_id)
    assert decision.admitted is True, decision.reason
    assert decision.extractor == "graphql"
    assert decision.verification_status_hint == SUSPECTED

    # the same loopback answer also proves the depth claim through the gate
    depth = by_issue.get("depth")
    assert depth is not None and depth["evidence"].endswith(" depth 10")
    decision = admit(depth, store, run_id)
    assert decision.admitted is True, decision.reason
    assert decision.extractor == "graphql"


# ── Benign target: no finding, no admission ────────────────────────────────

def test_a_benign_endpoint_yields_no_findings(server, tmp_path):
    targets = (
        ("nosqli", f"{server}/benign?q=1", "get_inject"),
        ("ldap", f"{server}/benign?uid=1", "get_inject"),
        ("xpath", f"{server}/benign?title=1", "get_inject"),
        ("deser", f"{server}/benign", "post_probe"),
        ("graphql", f"{server}/benign", "query_probe"),
    )
    for tool, url, action_kind in targets:
        run_id = f"run-p12d-benign-{tool}"
        store = EvidenceStore(run_id, output_dir=str(tmp_path))
        result = _run(tool, url, server, store, run_id, action_kind)
        assert result["status"] == "ok", result.get("error")
        assert result["findings"] == [], f"{tool} reported on a benign page"
