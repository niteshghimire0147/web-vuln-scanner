"""Phase 8 wiring tests (batch 8a) — ``lfi`` and ``ssti`` (§L.4).

Proves the wiring the design names: the ``classify_action`` rows (get_inject
read_only, post_form state_changing), ``TOOL_ACTION_KINDS`` (+ description),
the ``MODULE_SPECS`` entries (instantiate the new modules; no step payloads),
the non-interactive approval refusal of ``post_form``, and the ``main.py``
registration. Two loopback end-to-end checks run the native path
(``main.run_scan --modules lfi``) and the agentic path (``AwptfScanTool`` +
the §0.6 gate) against a local test server — no external network.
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

import main
from agentic.anti_hallucination import SUSPECTED, admit
from agentic.approval import NEEDS_APPROVAL, ApprovalController, ApprovalQueue
from agentic.classify_action import classify_action
from agentic.evidence_store import EvidenceStore
from agentic.plan import TOOL_ACTION_KINDS, _TOOL_DESCRIPTIONS
from agentic.tools.awptf_scan_tool import (MODULE_SPECS, PAYLOAD_MODULES,
                                           AwptfScanTool)
from agentic.tools.base_tool import ExecutionContext
from modules.lfi_scanner import LfiScanner
from modules.ssti_scanner import SstiScanner
from utils.payload_loader import resolve_payloads

URL = "http://x.test/show?file=index"
PASSWD = ("root:x:0:0:root:/root:/bin/bash\n"
          "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")


# ── classify_action + plan ──────────────────────────────────────────────────

def test_get_inject_is_read_only_for_both_modules():
    assert classify_action("lfi", "get_inject", URL) == "read_only"
    assert classify_action("ssti", "get_inject", URL) == "read_only"


def test_post_form_is_state_changing_and_every_kind_is_classified():
    for tool in ("lfi", "ssti"):
        assert classify_action(tool, "post_form", URL) == "state_changing"
        for kind in TOOL_ACTION_KINDS[tool]:
            assert classify_action(tool, kind, URL) != "deny"


def test_tool_action_kinds_and_descriptions_cover_the_new_modules():
    for tool in ("lfi", "ssti"):
        assert TOOL_ACTION_KINDS[tool] == ("get_inject", "post_form")
        description = _TOOL_DESCRIPTIONS[tool]
        assert "data/" in description and "custom payloads not supported" in description


def test_admin_path_is_still_denied_for_the_new_modules():
    deny = classify_action("lfi", "get_inject", "http://x.test/wp-admin/admin.php")
    assert deny == "deny"


# ── MODULE_SPECS + the agentic wrapper ──────────────────────────────────────

def test_module_specs_entries_are_registered_with_state_changing():
    for tool, cls in (("lfi", LfiScanner), ("ssti", SstiScanner)):
        assert MODULE_SPECS[tool]["cls"] is cls
        assert MODULE_SPECS[tool]["side_effect"] == "state_changing"
        assert AwptfScanTool(tool).side_effect == "state_changing"


def test_payload_modules_are_unchanged():
    # Phase 12c (§M.10): the tuple gained the five Phase 12 detection-depth modules
    # (sqli/xss unchanged); see agentic/tests/test_phase12c_payloads.py.
    assert PAYLOAD_MODULES == ("sqli", "xss", "nosqli", "ldap", "deser", "xpath", "graphql")


def test_get_inject_accepts_a_url_without_payloads():
    for tool in ("lfi", "ssti"):
        AwptfScanTool(tool).validate_inputs({"url": URL, "action_kind": "get_inject"})


def test_step_payloads_are_refused_for_the_new_modules():
    for tool in ("lfi", "ssti"):
        with pytest.raises(ValueError, match="only accepted for"):
            AwptfScanTool(tool).validate_inputs(
                {"url": URL, "action_kind": "get_inject", "payloads": ["../../etc/passwd"]})


# ── post_form: the non-interactive approval gate refuses it ─────────────────

def test_post_form_on_the_new_modules_needs_approval(tmp_path):
    gate_ = ApprovalController("run-p8-post", interactive=False,
                               output_dir=str(tmp_path))
    action = {"tool": "lfi", "action_kind": "post_form", "url": URL,
              "method": "POST", "payload": "file=x",
              "expected_effect": "submits one form POST",
              "reversibility": "reversible", "step": 1}
    assert classify_action("lfi", "post_form", URL) == "state_changing"
    assert gate_.request(action) is False
    assert gate_.decisions[-1].approval_decision == NEEDS_APPROVAL
    entries = ApprovalQueue("run-p8-post", output_dir=str(tmp_path)).read_entries()
    assert len(entries) == 1 and entries[0]["tool"] == "lfi"
    assert entries[0]["action_kind"] == "post_form"


# ── main.py registration ────────────────────────────────────────────────────

def test_main_registers_the_new_modules():
    assert "lfi" in main.ALL_MODULES and "ssti" in main.ALL_MODULES
    assert main.MODULE_LABELS["lfi"] == "Local File Inclusion (A01:2021)"
    assert main.MODULE_LABELS["ssti"] == "Server-Side Template Injection (A03:2021)"
    assert main._resolve_module_list("headers,lfi,ssti") == ["headers", "lfi", "ssti"]
    enabled = main.enabled_modules()
    assert "lfi" in enabled and "ssti" in enabled


def test_payload_files_are_wired_through_resolve_payloads():
    lfi_payloads = resolve_payloads(None, "lfi")
    ssti_payloads = resolve_payloads(None, "ssti")
    assert lfi_payloads and any("passwd" in p for p in lfi_payloads)
    assert ssti_payloads and any("7*7" in p for p in ssti_payloads)


# ── Loopback end-to-end: native run_scan + agentic tool + gate ─────────────

INDEX = (b"<html><body><a href='/show?file=index'>show</a> "
         b"<a href='/render?q=hi'>r</a></body></html>")


class _App(BaseHTTPRequestHandler):
    def log_message(self, *_a):
        pass

    def do_GET(self):
        parsed = urlsplit(self.path)
        query = parse_qs(parsed.query)
        if parsed.path == "/show":
            value = (query.get("file") or [""])[0]
            body = PASSWD.encode() if "etc/passwd" in value else b"not found"
        elif parsed.path == "/render":
            value = (query.get("q") or [""])[0]
            import re
            match = re.search(r"(\d+)\s*\*\s*(\d+)", value)
            body = (f"<p>answer: {int(match.group(1)) * int(match.group(2))}</p>".encode()
                    if match else b"<p>hello</p>")
        else:
            body = INDEX
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _App)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_address[1]}"
    finally:
        httpd.shutdown()
        httpd.server_close()


def _ctx(base, store, run_id):
    return ExecutionContext(run_id=run_id, session=requests.Session(), scope_list=[base],
                            evidence_store=store, timeout=5, delay=0.0, step=1,
                            action_kind="get_inject")


def test_native_run_scan_with_lfi_wires_payloads_and_reports(server, tmp_path, monkeypatch):
    monkeypatch.setattr(main, "_output_dir", lambda: str(tmp_path / "out"))
    args = main.build_parser().parse_args(
        ["--url", server + "/", "--modules", "lfi", "--threads", "1", "--delay", "0",
         "--json", "-o", str(tmp_path / "r")])
    args.modules = main._resolve_module_list("lfi")
    assert args.modules == ["lfi"]

    assert main.run_scan(args) in (0, 1)
    report = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    lfi = [f for f in report["findings"] if f.get("type") == "Local File Inclusion"]
    assert lfi, "the lfi module did not report the injected passwd content"
    assert lfi[0]["module"] == "lfi" and lfi[0]["cwe_id"] == "CWE-22"
    assert lfi[0]["verification_status"] == "unverified"


def test_agentic_lfi_step_finding_is_admitted_by_the_gate(server, tmp_path):
    run_id = "run-p8-agentic-lfi"
    store = EvidenceStore(run_id, output_dir=str(tmp_path))
    result = AwptfScanTool("lfi").run(
        {"url": f"{server}/show?file=index", "action_kind": "get_inject"},
        _ctx(server, store, run_id))

    assert result["status"] == "ok", result.get("error")
    assert result["findings"], "the lfi tool step reported nothing"
    finding = result["findings"][0]
    assert finding["source"] == "agentic" and finding["evidence_ref"]

    decision = admit(finding, store, run_id)
    assert decision.admitted is True and decision.extractor == "lfi"
    assert decision.verification_status_hint == SUSPECTED
    assert decision.reason.startswith("lfi extractor:")


def test_agentic_ssti_step_finding_is_admitted_by_the_gate(server, tmp_path):
    run_id = "run-p8-agentic-ssti"
    store = EvidenceStore(run_id, output_dir=str(tmp_path))
    result = AwptfScanTool("ssti").run(
        {"url": f"{server}/render?q=hi", "action_kind": "get_inject"},
        _ctx(server, store, run_id))

    assert result["status"] == "ok", result.get("error")
    assert result["findings"], "the ssti tool step reported nothing"
    finding = result["findings"][0]
    assert finding["payload"] == "{{7*7}}" and finding["template_result"] == "49"

    decision = admit(finding, store, run_id)
    assert decision.admitted is True and decision.extractor == "ssti"
    assert decision.verification_status_hint == SUSPECTED
