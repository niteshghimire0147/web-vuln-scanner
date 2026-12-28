"""End-to-end on 127.0.0.1: mock target + mock LLM, through the real CLI.

A deterministic HTTP target (fixed page, fixed ``Server`` header, no ``Date``
header) and an OpenAI-compatible mock LLM endpoint (canned planner + evaluator
replies) are served on loopback. ``main()`` then runs a full ``--agentic`` scan:
native scan first, then the orchestrator (real planner / evaluator over real
HTTP to the mock LLM, real executor + tool + evidence store + gate), the report
with ``agentic_usage``, the run record and ``state.json``. The same recorded run
is then replayed through ``--agentic-replay``: no provider call, no target
request, the recorded run is not rewritten.
"""
import contextlib
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import main as awptf_main
from agentic.tools.base_tool import make_result

TARGET_BODY = b"<html><head><title>e2e target</title></head><body><p>hello</p></body></html>"
LLM_PROMPT_TOKENS = 21
LLM_COMPLETION_TOKENS = 9


class _TargetHandler(BaseHTTPRequestHandler):
    """The deterministic mock target: one fixed page, no Date header."""

    protocol_version = "HTTP/1.1"

    def do_GET(self):                                    # noqa: N802 - http.server API
        self.server.requests.append(("GET", self.path))
        self.send_response_only(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(TARGET_BODY)))
        self.send_header("Server", "e2e-target")
        self.end_headers()
        self.wfile.write(TARGET_BODY)

    def do_HEAD(self):                                   # noqa: N802 - http.server API
        self.server.requests.append(("HEAD", self.path))
        self.send_response_only(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(TARGET_BODY)))
        self.send_header("Server", "e2e-target")
        self.end_headers()

    def log_message(self, *_args):
        pass


class _LLMHandler(BaseHTTPRequestHandler):
    """An OpenAI-compatible ``/v1/chat/completions`` endpoint with canned replies."""

    protocol_version = "HTTP/1.1"

    def do_POST(self):                                   # noqa: N802 - http.server API
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        request = json.loads(raw or b"{}")
        self.server.requests.append({"path": self.path, "body": request})
        messages = request.get("messages") or [{}]
        system = str(messages[0].get("content") or "")
        if "You are the planner" in system:
            steps = self.server.plan_step
            if isinstance(steps, dict):
                steps = [steps]
            content = json.dumps({"steps": list(steps)})
        else:
            content = json.dumps({"decision": "stop", "stop_reason": "goal_proven",
                                  "rationale": "the gate-bound findings are all we need"})
        body = json.dumps({
            "choices": [{"message": {"role": "assistant", "content": content}}],
            "usage": {"prompt_tokens": LLM_PROMPT_TOKENS,
                      "completion_tokens": LLM_COMPLETION_TOKENS,
                      "total_tokens": LLM_PROMPT_TOKENS + LLM_COMPLETION_TOKENS},
        }).encode("utf-8")
        self.send_response_only(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


@contextlib.contextmanager
def _serve(handler, **attrs):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.requests = []
    for key, value in attrs.items():
        setattr(server, key, value)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.fixture
def loopback():
    """A loopback target plus a loopback OpenAI-compatible LLM endpoint."""
    with _serve(_TargetHandler) as (target_srv, target_url):
        step = {"step": 1, "tool": "headers",
                "inputs": {"url": target_url + "/", "action_kind": "get"},
                "side_effect": "read_only", "rationale": "check the headers",
                "depends_on": []}
        with _serve(_LLMHandler, plan_step=step) as (llm_srv, llm_url):
            yield SimpleNamespace(target=target_srv, target_url=target_url,
                                  llm=llm_srv, llm_url=llm_url)


def _profile(tmp_path, llm_url, *, extra="", max_steps=4, max_tool_calls=6):
    path = tmp_path / "agentic-e2e.yaml"
    path.write_text(
        f"max_steps: {max_steps}\n"
        f"max_tool_calls: {max_tool_calls}\n"
        "max_wall_seconds: 60\n"
        "max_llm_tokens: 50000\n"
        f"base_url: {llm_url}/v1\n"
        "model: mock-model\n"
        "api_key_env: AGENTIC_E2E_KEY\n"
        "pricing:\n"
        "  input_per_1m: 0.5\n"
        "  output_per_1m: 1.5\n" + extra, encoding="utf-8")
    return str(path)


def _run(argv, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["awptf"] + argv)
    code = awptf_main.main()
    capsys.readouterr()
    return code


def test_full_agentic_run_on_loopback_and_replay(tmp_path, monkeypatch, capsys, loopback):
    out_dir = tmp_path / "out"
    monkeypatch.setattr(awptf_main, "_output_dir", lambda: str(out_dir))
    monkeypatch.setenv("AGENTIC_E2E_KEY", "e2e-test-key")
    profile = _profile(tmp_path, loopback.llm_url)

    code = _run(["--url", loopback.target_url + "/", "--modules", "headers",
                 "--json", "--threads", "1", "--delay", "0",
                 "-o", str(tmp_path / "report"),
                 "--agentic", "--agentic-profile", profile], monkeypatch, capsys)

    # ── the run completed and the exit code reflects the native findings ─────
    report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    native_high = [f for f in report["findings"]
                   if f.get("source") == "native" and f.get("severity") in ("CRITICAL", "HIGH")]
    assert code == (1 if native_high else 0), "the exit code reflects the findings, not 2"

    # ── the mock LLM answered exactly one planner and one evaluator turn ─────
    assert len(loopback.llm.requests) == 2
    assert {r["path"] for r in loopback.llm.requests} == {"/v1/chat/completions"}
    body = loopback.llm.requests[0]["body"]
    assert body["model"] == "mock-model" and body["temperature"] == 0.0
    assert "messages" in body

    # ── agentic_usage carries the real numbers (§E) ──────────────────────────
    prompt = LLM_PROMPT_TOKENS * 2
    completion = LLM_COMPLETION_TOKENS * 2
    assert report["agentic_usage"] == {
        "llm_calls": 2,
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "total_tokens": prompt + completion,
        "estimated_cost": round(prompt / 1e6 * 0.5 + completion / 1e6 * 1.5, 6),
        "provider": "openai_compatible",
        "model": "mock-model",
    }

    # ── the run record and the state ledger are written ──────────────────────
    runs_dir = out_dir / ".agentic" / "runs"
    records = sorted(p.name for p in runs_dir.iterdir() if p.name.endswith(".json"))
    assert len(records) == 1
    run_id = records[0][:-5]
    assert run_id.startswith("run-")
    record_path = runs_dir / records[0]
    record = json.loads(record_path.read_text(encoding="utf-8"))
    assert record["run_id"] == run_id and record["target"] == loopback.target_url + "/"
    assert record["stop_reason"] == "goal_proven"
    assert record["scope"] == [loopback.target_url]
    assert [e["kind"] for e in record["llm_exchanges"]] == ["planner", "evaluator"]
    assert record["plan"]["run_id"] == run_id and len(record["plan"]["steps"]) == 1
    assert record["tool_calls"][0]["tool"] == "headers"
    assert record["tool_calls"][0]["status"] == "ok"
    assert record["tool_calls"][0]["evidence_refs"], "the tool call is evidence-bound"

    # ── every agentic finding went through the deterministic gate (§0.6) ─────
    # Phase 4 (§I.1): the header extractor verifies each "missing <header>" claim
    # against the complete full-traffic capture, so the loopback target's
    # missing-header findings are admitted — always as `suspected` only.
    summary = record["findings_summary"]
    assert summary["admitted"] >= 1, "the headers module returned findings"
    assert summary["dropped"] == 0
    assert summary["modules"]["headers"]["admitted"] == summary["admitted"]
    assert summary["dropped_reasons"] == []
    assert summary["verification"]["suspected"] == summary["admitted"]
    assert summary["verification"].get("confirmed", 0) == 0, "the gate never confirms"
    assert record["agentic_usage"]["llm_calls"] == 2

    state = json.loads((out_dir / ".agentic" / "state.json").read_text(encoding="utf-8"))
    assert [r["run_id"] for r in state["runs"]] == [run_id]
    assert state["runs"][0]["stop_reason"] == "goal_proven"
    assert state["runs"][0]["target"] == loopback.target_url + "/"
    assert state["runs"][0]["agentic_usage"]["model"] == "mock-model"

    # ── replay: no provider call, no target request, nothing rewritten ───────
    with open(record_path, "rb") as fh:
        record_before = fh.read()
    with open(out_dir / ".agentic" / "state.json", "rb") as fh:
        state_before = fh.read()
    target_before = len(loopback.target.requests)
    llm_before = len(loopback.llm.requests)

    replay_code = _run(["--agentic", "--agentic-replay", run_id,
                        "--url", loopback.target_url + "/"], monkeypatch, capsys)

    assert replay_code == 0
    assert len(loopback.llm.requests) == llm_before, "a replay makes no provider call"
    assert len(loopback.target.requests) == target_before, "a replay makes no target request"
    with open(record_path, "rb") as fh:
        assert fh.read() == record_before
    with open(out_dir / ".agentic" / "state.json", "rb") as fh:
        assert fh.read() == state_before


def test_the_replay_refuses_a_scope_mismatch_on_loopback(tmp_path, monkeypatch, capsys, loopback):
    out_dir = tmp_path / "out"
    monkeypatch.setattr(awptf_main, "_output_dir", lambda: str(out_dir))
    monkeypatch.setenv("AGENTIC_E2E_KEY", "e2e-test-key")
    profile = _profile(tmp_path, loopback.llm_url)
    _run(["--url", loopback.target_url + "/", "--modules", "headers", "--json",
          "--threads", "1", "--delay", "0", "-o", str(tmp_path / "report"),
          "--agentic", "--agentic-profile", profile], monkeypatch, capsys)
    run_id = next(p.name for p in (out_dir / ".agentic" / "runs").iterdir())[:-5]
    llm_before = len(loopback.llm.requests)

    code = _run(["--agentic", "--agentic-replay", run_id, "--url", "https://other.test/"],
                monkeypatch, capsys)

    assert code == 2
    assert len(loopback.llm.requests) == llm_before


# ── an admitted finding reaches the report through the real CLI ──────────────

class _StubTool:
    """A stand-in engine: one tool call, one finding bound to the evidence store."""

    def __init__(self):
        self.name = "headers"
        self.side_effect = "read_only"
        self.estimated_cost = {"requests": 1, "tokens": 0}
        self.calls = 0

    def validate_inputs(self, inputs):
        if not inputs.get("url"):
            raise ValueError("inputs['url'] (str) is required")

    def run(self, inputs, ctx):
        self.calls += 1
        trace = "Traceback (most recent call last): ValueError: invalid literal"
        eid = ctx.evidence_store.record(
            step=ctx.step, method="GET", url=str(inputs.get("url")),
            response_status=200, response_body=f"<html><pre>{trace}</pre></html>")
        finding = {"title": "Verbose Error Message: Python traceback",
                   "url": str(inputs.get("url")), "severity": "HIGH", "cwe_id": "CWE-200",
                   "evidence": trace, "payload": "", "module": self.name,
                   "source": "agentic", "agentic_run_id": ctx.run_id,
                   "agentic_step": ctx.step, "evidence_ref": eid}
        return make_result(findings=[finding], requests=[eid], status="ok")


class _StubRegistry:
    def __init__(self, tool):
        self._tool = tool

    def names(self):
        return [self._tool.name]

    def get(self, name):
        if name != self._tool.name:
            raise KeyError(name)
        return self._tool

    def __contains__(self, name):
        return name == self._tool.name

    def __len__(self):
        return 1


def test_an_admitted_finding_reaches_the_json_report_as_suspected(
        tmp_path, monkeypatch, capsys, loopback):
    out_dir = tmp_path / "out"
    stub = _StubTool()
    monkeypatch.setattr(awptf_main, "_output_dir", lambda: str(out_dir))
    monkeypatch.setattr(awptf_main, "_agentic_registry", lambda _args: _StubRegistry(stub))
    monkeypatch.setenv("AGENTIC_E2E_KEY", "e2e-test-key")
    profile = _profile(tmp_path, loopback.llm_url)
    # the native path would need the real modules; the loop is what is under test
    monkeypatch.setattr(awptf_main, "run_jobs", lambda *_a, **_k: [])

    code = _run(["--url", loopback.target_url + "/", "--modules", "headers", "--json",
                 "--threads", "1", "--delay", "0", "-o", str(tmp_path / "report"),
                 "--agentic", "--agentic-profile", profile], monkeypatch, capsys)

    report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert code == 0, "a suspected agentic finding never fails --fail-on (§C)"
    assert stub.calls == 1
    assert report["total_findings"] == 1
    finding = report["findings"][0]
    assert finding["source"] == "agentic"
    assert finding["verification_status"] == "suspected", "the gate only ever admits as suspected"
    assert finding["verification_reason"].startswith("generic extractor:")
    assert finding["agentic_run_id"].startswith("run-")
    assert finding["evidence_ref"] and "cvss" in finding
    assert report["summary"]["verification_counts"] == {"confirmed": 0, "suspected": 1,
                                                       "unverified": 0}
    assert report["summary"]["total_findings"] == 1
    assert report["agentic_usage"]["llm_calls"] == 2
    assert report["agentic_usage"]["total_tokens"] == (LLM_PROMPT_TOKENS +
                                                       LLM_COMPLETION_TOKENS) * 2
    record = json.loads(next((out_dir / ".agentic" / "runs").iterdir())
                        .read_text(encoding="utf-8"))
    assert record["findings_summary"]["admitted"] == 1
    assert record["findings_summary"]["verification"]["suspected"] == 1
    assert record["findings_summary"]["verification"]["confirmed"] == 0


# ── Phase 4 (4d): the four reconnaissance tools end to end on loopback ───────

PHASE4_BODY = (
    b"<html><head><meta name=\"generator\" content=\"MockGen 1.0\">"
    b"<link rel=\"stylesheet\" href=\"/wp-content/style.css\"></head>"
    b"<body>phase4</body></html>"
)
NMAP_XML = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<nmaprun scanner="nmap" args="nmap -oX - -sT -Pn 127.0.0.1">'
    '<host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>'
    "<hostnames/><ports>"
    '<port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/>'
    '<service name="http" product="mock-nginx" version="1.20.0"/></port>'
    "</ports></host></nmaprun>\n"
)


class _Phase4TargetHandler(BaseHTTPRequestHandler):
    """A deterministic target with a version banner, generator meta and marker."""

    protocol_version = "HTTP/1.1"

    def _respond(self, body):
        self.send_response_only(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(PHASE4_BODY)))
        self.send_header("Server", "mock-nginx/1.20.0")
        self.end_headers()
        if body:
            self.wfile.write(PHASE4_BODY)

    def do_GET(self):                                    # noqa: N802 - http.server API
        self.server.requests.append(("GET", self.path))
        self._respond(body=True)

    def do_HEAD(self):                                   # noqa: N802 - http.server API
        self.server.requests.append(("HEAD", self.path))
        self._respond(body=False)

    def log_message(self, *_args):
        pass


def _fake_binary(tmp_path, name, stdout_text):
    """A tiny executable that prints *stdout_text* whatever its arguments are."""
    script = tmp_path / (name + "-impl.py")
    script.write_text(f"import sys\nsys.stdout.write({stdout_text!r})\n",
                      encoding="utf-8")
    if os.name == "nt":
        wrapper = tmp_path / (name + ".cmd")
        wrapper.write_text(f'@echo off\r\n"{sys.executable}" "{script}" %*\r\n',
                           encoding="utf-8")
        return str(wrapper)
    wrapper = tmp_path / name
    wrapper.write_text(f"#!{sys.executable}\nimport sys\n"
                       f"sys.stdout.write({stdout_text!r})\n", encoding="utf-8")
    wrapper.chmod(0o755)
    return str(wrapper)


def _phase4_steps(target_url):
    """Five planner steps: the four Phase 4 tools, then an out-of-scope step."""
    def _step(number, tool, inputs):
        return {"step": number, "tool": tool, "inputs": inputs,
                "side_effect": "read_only", "rationale": "phase 4 recon",
                "depends_on": []}

    return [
        _step(1, "server_analysis", {"url": target_url + "/", "action_kind": "get"}),
        _step(2, "vuln_lookup", {"url": target_url + "/", "action_kind": "lookup",
                                 "product": "mock-nginx", "version": "1.20.0"}),
        _step(3, "nmap", {"url": target_url + "/", "action_kind": "port_scan"}),
        _step(4, "subdomains", {"url": "https://example.test/", "action_kind": "enumerate"}),
        _step(5, "headers", {"url": "https://api.example.test/", "action_kind": "get"}),
    ]


def test_phase4_tools_end_to_end_and_a_discovered_subdomain_stays_out_of_scope(
        tmp_path, monkeypatch, capsys):
    """The four Phase 4 tools run through the real CLI on loopback (§I.4, 4d).

    nmap / subfinder are tiny stand-in executables (they print a canned XML
    document / hostname); the agentic-only tools are enabled by naming them in
    ``--modules``; the operator-widened scope (loopback + ``example.test``) is
    monkeypatched in. The discovered ``api.example.test`` becomes a coverage
    asset but is **not** in scope: the next step against it is refused.
    """
    out_dir = tmp_path / "out"
    monkeypatch.setattr(awptf_main, "_output_dir", lambda: str(out_dir))
    monkeypatch.setenv("AGENTIC_E2E_KEY", "e2e-test-key")
    db = tmp_path / "vuln_db.json"
    db.write_text(json.dumps({"version": 1, "entries": [
        {"product": "mock-nginx", "versions": ["1.20.0"], "cve_id": "CVE-2024-0001",
         "cvss_score": 9.8}]}), encoding="utf-8")
    nmap_bin = _fake_binary(tmp_path, "fake-nmap", NMAP_XML)
    subfinder_bin = _fake_binary(tmp_path, "fake-subfinder", "api.example.test\n")
    modules = "headers,server_analysis,vuln_lookup,nmap,subdomains"

    with _serve(_Phase4TargetHandler) as (target, target_url):
        steps = _phase4_steps(target_url)
        with _serve(_LLMHandler, plan_step=steps) as (llm, llm_url):
            profile = _profile(
                tmp_path, llm_url, max_steps=8, max_tool_calls=10,
                extra=(f"nmap_path: {nmap_bin.replace(os.sep, '/')}\n"
                       f"subfinder_path: {subfinder_bin.replace(os.sep, '/')}\n"
                       f"vuln_db_path: {db.as_posix()}\n"
                       "subdomain_cap: 50\n"
                       "subdomain_dns_fallback: false\n"))
            # The operator authorised the loopback origin and example.test.
            monkeypatch.setattr(awptf_main, "_agentic_scope",
                                lambda _args: [target_url, "https://example.test"])
            monkeypatch.setattr(awptf_main, "_agentic_replay_scope",
                                lambda _args: [target_url, "https://example.test"])

            code = _run(["--url", target_url + "/", "--modules", modules, "--json",
                         "--threads", "1", "--delay", "0",
                         "-o", str(tmp_path / "report"),
                         "--agentic", "--agentic-profile", profile], monkeypatch, capsys)

            assert code == 0, "the exit code reflects the (non-high) native findings"
            assert len(llm.requests) == 2
            report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
            assert report["agentic_usage"]["llm_calls"] == 2

            record_path = next((out_dir / ".agentic" / "runs").glob("*.json"))
            record = json.loads(record_path.read_text(encoding="utf-8"))
            run_id = record["run_id"]
            assert record["stop_reason"] == "goal_proven"
            calls = record["tool_calls"]
            assert [c["tool"] for c in calls] == [
                "server_analysis", "vuln_lookup", "nmap", "subdomains", "headers"]
            assert [c["status"] for c in calls[:4]] == ["ok"] * 4, calls[:4]
            # the discovered subdomain is a coverage asset, NOT in scope
            assert calls[4]["status"] == "skipped"
            assert calls[4]["error"] == "target out of scope: https://api.example.test/"
            assert calls[4]["result"]["meta"]["reason"] == "out_of_scope"

            summary = record["findings_summary"]
            assert summary["verification"]["confirmed"] == 0
            assert summary["modules"]["server_analysis"]["admitted"] == 3
            assert summary["modules"]["vuln_lookup"]["admitted"] == 1
            assert summary["modules"]["nmap"]["admitted"] == 2
            assert summary["modules"]["subdomains"]["admitted"] == 1
            assert summary["dropped"] == 0

            ledger = json.loads((out_dir / ".agentic" / "coverage"
                                 / f"{run_id}.json").read_text(encoding="utf-8"))
            assets = {asset["url"] for asset in ledger["assets"]}
            assert "https://api.example.test" in assets, "recorded as an asset"
            assert "https://example.test/" in assets
            state = json.loads((out_dir / ".agentic" / "state.json")
                               .read_text(encoding="utf-8"))
            assert [row["run_id"] for row in state["runs"]] == [run_id]

            agentic_findings = [f for f in report["findings"]
                                if f.get("source") == "agentic"]
            # 7 findings were admitted (3 server_analysis + 1 vuln_lookup + 2 nmap
            # + 1 subdomains); the report shows 6 because the collector's
            # (type, url, parameter) fingerprint collapses the two
            # ``tech_fingerprint`` findings of the same URL into one. The run
            # record keeps every admitted finding.
            assert summary["admitted"] == 7
            assert len(agentic_findings) == 6, [f["title"] for f in agentic_findings]
            for finding in agentic_findings:
                assert finding["verification_status"] == "suspected"
                assert finding["evidence_ref"], "every admitted finding is evidence-bound"
                assert finding["verification_reason"].split(" extractor:")[0] in {
                    "server_analysis", "vuln_lookup", "nmap", "subdomains"}

            # ── replay: no provider call, no target request, nothing rewritten ──
            record_before = record_path.read_bytes()
            target_before, llm_before = len(target.requests), len(llm.requests)
            replay_code = _run(["--url", target_url + "/", "--modules", modules,
                                "--agentic", "--agentic-profile", profile,
                                "--agentic-replay", run_id], monkeypatch, capsys)

            assert replay_code == 0, "the recorded Phase 4 run replays cleanly"
            assert len(llm.requests) == llm_before, "a replay makes no provider call"
            assert len(target.requests) == target_before, "a replay makes no target request"
            assert record_path.read_bytes() == record_before


# ── Phase 6 (6b): the read-only browser tool end to end on loopback ──────────

BROWSER_SECRET = "abcd1234abcd1234abcd"
BROWSER_TEMPLATE = (
    '<form action="/submit" method="post"><input name="q"></form>'
    "<span>el.innerHTML = location.hash;</span>"
)
BROWSER_BUNDLE = (
    f"window.tpl = '{BROWSER_TEMPLATE}';\n"
    f"window.cfg = {{ api_key: '{BROWSER_SECRET}' }};\n"
).encode("utf-8")
BROWSER_SPA = (
    b"<!doctype html><html><body><div id='root'></div>"
    b"<script src='/app.js'></script>"
    b"<script>document.getElementById('root').innerHTML = window.tpl;</script>"
    b"</body></html>"
)


class _BrowserTargetHandler(BaseHTTPRequestHandler):
    """A deterministic SPA: the form and the DOM sink exist only after JS ran."""

    protocol_version = "HTTP/1.1"

    def _respond(self, body, content_type):
        self.send_response_only(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "e2e-browser")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):                                    # noqa: N802 - http.server API
        self.server.requests.append(("GET", self.path))
        if self.path.split("?")[0] == "/app.js":
            self._respond(BROWSER_BUNDLE, "application/javascript")
        else:
            self._respond(BROWSER_SPA, "text/html")

    def do_HEAD(self):                                   # noqa: N802 - http.server API
        self.server.requests.append(("HEAD", self.path))
        self._respond(b"", "text/html")

    def log_message(self, *_args):
        pass


def _chromium_ready():
    """True when Playwright + a Chromium build can actually launch here (§K.5)."""
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            browser.close()
        return True
    except Exception:
        return False


CHROMIUM_READY = _chromium_ready()
needs_chromium = pytest.mark.skipif(not CHROMIUM_READY,
                                    reason="playwright chromium is not installed (§K.5)")


def _browser_step(target_url):
    return {"step": 1, "tool": "browser",
            "inputs": {"url": target_url + "/", "action_kind": "render"},
            "side_effect": "read_only", "rationale": "render the SPA", "depends_on": []}


def _evidence(out_dir, run_id, eid):
    path = out_dir / ".agentic" / "evidence" / run_id / (eid + ".json")
    return json.loads(path.read_text(encoding="utf-8"))


def _browser_finding(findings, prefix):
    for finding in findings:
        if str(finding.get("title", "")).startswith(prefix):
            return finding
    raise AssertionError(f"no finding titled {prefix!r}: {[f.get('title') for f in findings]}")


@needs_chromium
def test_phase6_browser_render_end_to_end_on_loopback(tmp_path, monkeypatch, capsys):
    """§K / 6b: one ``browser:render`` step against a JS-rendered SPA.

    The planner schedules ``browser:render``; the tool renders the SPA in
    headless Chromium, collects the JS-rendered form, the DOM-XSS signal and
    the secret in the same-origin bundle; the gate admits all three as
    ``suspected``; they reach the run record, the JSON report and the coverage
    ledger.
    """
    out_dir = tmp_path / "out"
    monkeypatch.setattr(awptf_main, "_output_dir", lambda: str(out_dir))
    monkeypatch.setenv("AGENTIC_E2E_KEY", "e2e-test-key")

    with _serve(_BrowserTargetHandler) as (target, target_url):
        with _serve(_LLMHandler, plan_step=_browser_step(target_url)) as (llm, llm_url):
            profile = _profile(tmp_path, llm_url)
            code = _run(["--url", target_url + "/", "--modules", "browser", "--json",
                         "--threads", "1", "--delay", "0",
                         "-o", str(tmp_path / "report"),
                         "--agentic", "--agentic-profile", profile], monkeypatch, capsys)

            # ── the run completed: 2 provider turns, no native findings ──────
            assert code == 0, "a suspected finding never fails --fail-on"
            assert len(llm.requests) == 2
            report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
            assert report["agentic_usage"]["llm_calls"] == 2
            prompt, completion = LLM_PROMPT_TOKENS * 2, LLM_COMPLETION_TOKENS * 2
            assert report["agentic_usage"]["total_tokens"] == prompt + completion

            record_path = next((out_dir / ".agentic" / "runs").glob("*.json"))
            record = json.loads(record_path.read_text(encoding="utf-8"))
            run_id = record["run_id"]
            assert record["stop_reason"] == "goal_proven"

            # ── the browser:render step ran and reported ok ──────────────────
            calls = record["tool_calls"]
            assert [c["tool"] for c in calls] == ["browser"]
            assert calls[0]["status"] == "ok" and calls[0]["error"] is None
            admitted = calls[0]["findings_admitted"]
            assert len(admitted) == 3 and calls[0]["findings_dropped"] == []
            titles = sorted(str(entry["title"]).split(":")[0] for entry in admitted)
            assert titles == ["DOM XSS pattern in rendered page",
                              "Form in rendered DOM", "Hard-coded secret in JavaScript"]

            # ── the gate admitted all three, as suspected only ───────────────
            summary = record["findings_summary"]
            assert summary["modules"]["browser"]["admitted"] == 3
            assert summary["dropped"] == 0
            assert summary["verification"]["suspected"] == 3
            assert summary["verification"].get("confirmed", 0) == 0

            agentic_findings = [f for f in report["findings"]
                                if f.get("source") == "agentic"]
            assert len(agentic_findings) == 3
            for finding in agentic_findings:
                assert finding["module"] == "browser"
                assert finding["verification_status"] == "suspected"
                assert finding["verification_reason"].startswith("browser extractor:")
                assert finding["agentic_run_id"] == run_id
                assert finding["evidence_ref"]
            assert BROWSER_SECRET not in json.dumps(report)
            assert BROWSER_SECRET not in json.dumps(calls)

            # ── the form's evidence_ref is the *rendered* HTML excerpt ───────
            form = _browser_finding(agentic_findings, "Form in rendered DOM:")
            form_entry = _evidence(out_dir, run_id, form["evidence_ref"])
            assert form_entry["request"]["url"] == target_url + "/"
            assert '<form action="/submit" method="post">' in \
                form_entry["response"]["body_excerpt"]

            # ── the DOM-XSS evidence is the rendered snippet's window ────────
            dom = _browser_finding(agentic_findings, "DOM XSS pattern in rendered page:")
            dom_entry = _evidence(out_dir, run_id, dom["evidence_ref"])
            assert dom_entry["request"]["url"] == target_url + "/"
            assert "innerHTML = location.hash;" in dom_entry["response"]["body_excerpt"]

            # ── the secret's evidence_ref is the redacted context ────────────
            secret = _browser_finding(agentic_findings,
                                      "Hard-coded secret in JavaScript:")
            secret_entry = _evidence(out_dir, run_id, secret["evidence_ref"])
            assert secret_entry["request"]["url"] == target_url + "/app.js"
            secret_body = secret_entry["response"]["body_excerpt"]
            assert "[REDACTED]" in secret_body
            assert BROWSER_SECRET not in secret_body

            # ── the raw (pre-JS) page capture has no form element ────────────
            traffic = calls[0]["result"]["meta"]["traffic_refs"]
            page_traffic = [_evidence(out_dir, run_id, ref) for ref in traffic]
            page_traffic = [entry for entry in page_traffic
                            if entry["request"]["url"] == target_url + "/"]
            assert page_traffic, "the pre-flight page capture is in the traffic refs"
            assert all('<form action="/submit"' not in entry["response"]["body_excerpt"]
                       for entry in page_traffic)
            assert any("document.getElementById('root').innerHTML = window.tpl;" in
                       entry["response"]["body_excerpt"] for entry in page_traffic), \
                "the pre-flight capture holds the raw, non-JS page"

            # ── the coverage ledger carries the browser:render row ───────────
            ledger = json.loads((out_dir / ".agentic" / "coverage"
                                 / f"{run_id}.json").read_text(encoding="utf-8"))
            rows = [row for asset in ledger["assets"] for row in asset["modules_run"]
                    if row["module"] == "browser"]
            assert len(rows) == 1
            assert rows[0]["action_kind"] == "render" and rows[0]["status"] == "ok"
            assert rows[0]["finding_count"] == 3 and rows[0]["evidence_refs"]
            rendered_asset = next(asset for asset in ledger["assets"]
                                  if asset["url"] == target_url + "/")
            assert rendered_asset["modules_run"][0]["module"] == "browser"

            # ── replay: no provider call, no target request, nothing rewritten ─
            record_before = record_path.read_bytes()
            target_before, llm_before = len(target.requests), len(llm.requests)
            replay_code = _run(["--url", target_url + "/", "--modules", "browser",
                                "--agentic", "--agentic-profile", profile,
                                "--agentic-replay", run_id], monkeypatch, capsys)

            assert replay_code == 0, "the recorded browser run replays cleanly"
            assert len(llm.requests) == llm_before, "a replay makes no provider call"
            assert len(target.requests) == target_before, "a replay makes no target request"
            assert record_path.read_bytes() == record_before

