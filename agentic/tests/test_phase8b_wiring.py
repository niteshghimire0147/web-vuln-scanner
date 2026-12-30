"""Phase 8b wiring tests — ``xxe`` and ``cmdi`` (§L.4).

Classify/plan rows, the two ``MODULE_SPECS`` entries, the wrapper's
``finding.setdefault("module", self.name)`` tag, the non-interactive approval
refusal of ``post_form``, the ``main.py`` registration (``xxe`` crawls,
``cmdi`` does not) and loopback end-to-end checks: the agentic ``xxe`` step,
the agentic ``cmdi`` **time-based** step (live delayed server — the first real
exercise of the ``measured_delay_seconds`` schema through the gate) and a
native ``main.run_scan --modules cmdi`` run.
"""
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import pytest
import requests

import main
from agentic.anti_hallucination import SUSPECTED, admit
from agentic.approval import NEEDS_APPROVAL, ApprovalController
from agentic.classify_action import classify_action
from agentic.evidence_store import EvidenceStore
from agentic.plan import TOOL_ACTION_KINDS, _TOOL_DESCRIPTIONS
from agentic.tools.awptf_scan_tool import (MODULE_SPECS, PAYLOAD_MODULES,
                                           AwptfScanTool)
from agentic.tools.base_tool import ExecutionContext
from modules.cmdi_scanner import CmdiScanner
from modules.xxe_scanner import XxeScanner
from utils.payload_loader import resolve_payloads

URL = "http://x.test/ping?host=127.0.0.1"
PASSWD = ("root:x:0:0:root:/root:/bin/bash\n"
          "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
ID_OUTPUT = "uid=33(www-data) gid=33(www-data) groups=33(www-data)"


# ── classify_action + plan ──────────────────────────────────────────────────

def test_get_inject_is_read_only_for_xxe_and_cmdi():
    assert classify_action("xxe", "get_inject", URL) == "read_only"
    assert classify_action("cmdi", "get_inject", URL) == "read_only"


def test_post_form_is_state_changing_and_every_kind_is_classified():
    for tool in ("xxe", "cmdi"):
        assert classify_action(tool, "post_form", URL) == "state_changing"
        for kind in TOOL_ACTION_KINDS[tool]:
            assert classify_action(tool, kind, URL) != "deny"
    assert classify_action("xxe", "get_inject", "http://x.test/wp-admin/a.php") == "deny"


def test_tool_action_kinds_and_descriptions_cover_the_new_modules():
    for tool, payload_file in (("xxe", "data/xxe.txt"), ("cmdi", "data/cmdi.txt")):
        assert TOOL_ACTION_KINDS[tool] == ("get_inject", "post_form")
        description = _TOOL_DESCRIPTIONS[tool]
        assert payload_file in description
        assert "custom payloads not supported" in description


# ── MODULE_SPECS + the agentic wrapper ──────────────────────────────────────

def test_module_specs_entries_are_registered_with_state_changing():
    for tool, cls in (("xxe", XxeScanner), ("cmdi", CmdiScanner)):
        assert MODULE_SPECS[tool]["cls"] is cls
        assert MODULE_SPECS[tool]["side_effect"] == "state_changing"
        assert AwptfScanTool(tool).side_effect == "state_changing"
    # Phase 12c (§M.10): the tuple gained the five Phase 12 detection-depth modules.
    assert PAYLOAD_MODULES == ("sqli", "xss", "nosqli", "ldap", "deser", "xpath", "graphql")


def test_validate_inputs_accepts_get_inject_and_refuses_step_payloads():
    for tool in ("xxe", "cmdi"):
        AwptfScanTool(tool).validate_inputs({"url": URL, "action_kind": "get_inject"})
        with pytest.raises(ValueError, match="only accepted for"):
            AwptfScanTool(tool).validate_inputs(
                {"url": URL, "action_kind": "get_inject", "payloads": [";id"]})


def test_post_form_on_the_new_modules_needs_approval(tmp_path):
    controller = ApprovalController("run-p8b-post", interactive=False,
                                    output_dir=str(tmp_path))
    action = {"tool": "cmdi", "action_kind": "post_form", "url": URL,
              "method": "POST", "payload": "host=x",
              "expected_effect": "submits one form POST",
              "reversibility": "reversible", "step": 1}
    assert classify_action("cmdi", "post_form", URL) == "state_changing"
    assert controller.request(action) is False
    assert controller.decisions[-1].approval_decision == NEEDS_APPROVAL


# ── main.py registration ────────────────────────────────────────────────────

def test_main_registers_the_new_modules():
    assert "xxe" in main.ALL_MODULES and "cmdi" in main.ALL_MODULES
    assert main.MODULE_LABELS["xxe"] == "XML External Entity Injection (A05:2021)"
    assert main.MODULE_LABELS["cmdi"] == "Command Injection (A03:2021)"
    assert main._resolve_module_list("headers,xxe,cmdi") == ["headers", "xxe", "cmdi"]
    enabled = main.enabled_modules()
    assert "xxe" in enabled and "cmdi" in enabled


def test_payload_files_are_wired_through_resolve_payloads():
    xxe_payloads = resolve_payloads(None, "xxe")
    cmdi_payloads = resolve_payloads(None, "cmdi")
    assert xxe_payloads and all("<!ENTITY" in p for p in xxe_payloads[:5])
    assert cmdi_payloads and any("sleep" in p for p in cmdi_payloads)


# ── Loopback end-to-end (real HTTP, controlled pages) ───────────────────────

PATHS = []
INDEX = (b"<html><body><a href='/api/xml?xml=1'>xml</a> "
         b"<a href='/ping?host=127.0.0.1'>ping</a></body></html>")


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
        PATHS.append(parsed.path)
        query = parse_qs(parsed.query)
        if parsed.path == "/api/xml":
            value = (query.get("xml") or [""])[0]
            body = (f'<?xml version="1.0"?><r>{PASSWD}</r>' if "etc/passwd" in value
                    else '<?xml version="1.0"?><r>ok</r>')
            return self._send(body, "text/xml")
        if parsed.path == "/slow":
            value = (query.get("host") or [""])[0]
            if "sleep" in value.lower():
                time.sleep(0.4)             # a simulated command delay
            return self._send("<p>ok</p>")
        if parsed.path == "/ping":
            value = (query.get("host") or [""])[0]
            if "id" in value:
                return self._send(f"<pre>{ID_OUTPUT}</pre>")
            return self._send("<p>host ok</p>")
        return self._send(INDEX)


@pytest.fixture
def server():
    PATHS.clear()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _App)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{httpd.server_address[1]}"
    finally:
        httpd.shutdown()
        httpd.server_close()


def _ctx(base, store, run_id):
    return ExecutionContext(run_id=run_id, session=requests.Session(), scope_list=[base],
                            evidence_store=store, timeout=5, delay=0.0, step=1,
                            action_kind="get_inject")


def test_agentic_xxe_step_finding_is_admitted_by_the_gate(server, tmp_path):
    run_id = "run-p8b-agentic-xxe"
    store = EvidenceStore(run_id, output_dir=str(tmp_path))
    result = AwptfScanTool("xxe").run(
        {"url": f"{server}/api/xml?xml=1", "action_kind": "get_inject"},
        _ctx(server, store, run_id))

    assert result["status"] == "ok", result.get("error")
    assert result["findings"], "the xxe tool step reported nothing"
    finding = result["findings"][0]
    assert finding["module"] == "xxe" and finding["source"] == "agentic"
    assert finding["type"] == "XML External Entity Injection"
    assert finding["evidence_ref"]

    decision = admit(finding, store, run_id)
    assert decision.admitted is True and decision.extractor == "xxe"
    assert decision.verification_status_hint == SUSPECTED


def test_agentic_cmdi_time_step_is_admitted_by_the_gate(server, tmp_path, monkeypatch):
    """Live time-based path: the real module measures a delayed loopback server."""
    monkeypatch.setattr(CmdiScanner, "TIME_THRESHOLD", 0.3)
    run_id = "run-p8b-agentic-cmdi-time"
    store = EvidenceStore(run_id, output_dir=str(tmp_path))
    result = AwptfScanTool("cmdi").run(
        {"url": f"{server}/slow?host=127.0.0.1", "action_kind": "get_inject"},
        _ctx(server, store, run_id))

    assert result["status"] == "ok", result.get("error")
    assert result["findings"], "the cmdi tool step reported nothing"
    finding = result["findings"][0]
    assert finding["module"] == "cmdi" and finding["type"] == "Command Injection"
    assert "(Time-Based)" in finding["title"]
    assert isinstance(finding["measured_delay_seconds"], float)
    assert finding["measured_delay_seconds"] >= finding["delay_threshold_seconds"]
    assert finding["delay_threshold_seconds"] == 0.3
    assert finding["verification_status"] == "suspected"
    assert finding["evidence"].startswith(
        f"cmdi: {server}/slow?host=127.0.0.1 param host time ")

    decision = admit(finding, store, run_id)
    assert decision.admitted is True and decision.extractor == "command_injection"
    assert decision.verification_status_hint == SUSPECTED
    assert "not re-measured" in decision.reason


def test_agentic_cmdi_output_step_finding_is_admitted_by_the_gate(server, tmp_path):
    run_id = "run-p8b-agentic-cmdi-output"
    store = EvidenceStore(run_id, output_dir=str(tmp_path))
    result = AwptfScanTool("cmdi").run(
        {"url": f"{server}/ping?host=127.0.0.1", "action_kind": "get_inject"},
        _ctx(server, store, run_id))

    assert result["status"] == "ok", result.get("error")
    assert result["findings"]
    finding = result["findings"][0]
    assert finding["evidence"].endswith(" param host marker uid=")
    decision = admit(finding, store, run_id)
    assert decision.admitted is True and decision.extractor == "command_injection"
    assert decision.verification_status_hint == SUSPECTED


def test_native_run_scan_with_cmdi_needs_no_crawler(server, tmp_path, monkeypatch):
    monkeypatch.setattr(main, "_output_dir", lambda: str(tmp_path / "out"))
    args = main.build_parser().parse_args(
        ["--url", f"{server}/ping?host=127.0.0.1", "--modules", "cmdi",
         "--threads", "1", "--delay", "0", "--json", "-o", str(tmp_path / "r")])
    args.modules = main._resolve_module_list("cmdi")
    assert args.modules == ["cmdi"]

    assert main.run_scan(args) in (0, 1)
    report = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    cmdi = [f for f in report["findings"] if f.get("type") == "Command Injection"]
    assert cmdi, "the cmdi module did not report the injected id output"
    assert cmdi[0]["module"] == "cmdi" and cmdi[0]["cwe_id"] == "CWE-78"
    assert cmdi[0]["verification_status"] == "unverified"
    assert "/" not in PATHS, "cmdi must not trigger the crawler (needs_crawl)"
