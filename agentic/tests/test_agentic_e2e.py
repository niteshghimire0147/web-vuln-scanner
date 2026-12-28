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
            content = json.dumps({"steps": [self.server.plan_step]})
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


def _profile(tmp_path, llm_url):
    path = tmp_path / "agentic-e2e.yaml"
    path.write_text(
        "max_steps: 4\n"
        "max_tool_calls: 6\n"
        "max_wall_seconds: 60\n"
        "max_llm_tokens: 50000\n"
        f"base_url: {llm_url}/v1\n"
        "model: mock-model\n"
        "api_key_env: AGENTIC_E2E_KEY\n"
        "pricing:\n"
        "  input_per_1m: 0.5\n"
        "  output_per_1m: 1.5\n", encoding="utf-8")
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
    summary = record["findings_summary"]
    assert summary["admitted"] == 0, "header findings are not verbatim body signals"
    assert summary["dropped"] >= 1, "the headers module returned findings"
    assert summary["modules"]["headers"]["dropped"] == summary["dropped"]
    assert all(row["reason"] and row["module"] == "headers"
               for row in summary["dropped_reasons"])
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

