"""CLI wiring tests for the Phase-3 agentic plane in main.py.

Covers: the run-start LLM config guard (exit 2 before any target request), the
config precedence CLI > --agentic-profile > config.yaml agentic: block > schema
defaults, the orchestrator wiring (registry, budget, scope, evidence store,
approval gate, coverage, native evidence summary), the merge of admitted
findings into the report (§D: native wins on collision), --fail-on-include
(§C) and the replay CLI (exit 0 on completion, exit 2 on refusal).
"""
import argparse
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import main as awptf_main
from agentic.profile import AgenticProfile
from core.scanner_engine import JobResult
from utils.config import Config

PROFILE = """\
max_steps: 9
max_tool_calls: 5
base_url: http://llm.invalid/v1
model: cli-model
api_key_env: AGENTIC_TEST_KEY
pricing:
  input_per_1m: 1.0
  output_per_1m: 2.0
"""


def _parse(argv):
    return awptf_main.build_parser().parse_args(argv)


def _run(argv, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["awptf"] + argv)
    return awptf_main.main()


def _profile_file(tmp_path, text=PROFILE):
    path = tmp_path / "agentic.yaml"
    path.write_text(text, encoding="utf-8")
    return str(path)


class FakeResult:
    def __init__(self, findings=(), usage=None, stop_reason="goal_proven", errors=(),
                 summary=None, run_id="run-test"):
        self.run_id = run_id
        self.stop_reason = stop_reason
        self.findings = list(findings)
        self.errors = list(errors)
        self.findings_summary = summary or {"admitted": len(self.findings), "dropped": 0}
        self.agentic_usage = usage or {
            "llm_calls": 2, "prompt_tokens": 11, "completion_tokens": 7,
            "total_tokens": 18, "estimated_cost": None,
            "provider": "openai_compatible", "model": "cli-model"}


class FakeOrchestrator:
    """Captures the constructor kwargs and returns a scripted result."""

    calls = []
    raise_on_init = None
    result = None

    def __init__(self, **kwargs):
        FakeOrchestrator.calls.append(kwargs)
        if FakeOrchestrator.raise_on_init is not None:
            raise FakeOrchestrator.raise_on_init
        self.kwargs = kwargs

    def run(self):
        return FakeOrchestrator.result


@pytest.fixture(autouse=True)
def _reset_fakes():
    FakeOrchestrator.calls = []
    FakeOrchestrator.raise_on_init = None
    FakeOrchestrator.result = FakeResult()
    yield
    FakeOrchestrator.calls = []


# ── the run-start LLM config guard (exit 2 before any target request) ────────

def test_llm_config_requires_base_url_model_and_the_api_key(monkeypatch):
    monkeypatch.delenv("AGENTIC_TEST_KEY", raising=False)
    with pytest.raises(awptf_main.LLMConfigError, match="base_url"):
        awptf_main._agentic_llm_config(argparse.Namespace(
            _agentic_profile=AgenticProfile(model="m")))
    with pytest.raises(awptf_main.LLMConfigError, match="model"):
        awptf_main._agentic_llm_config(argparse.Namespace(
            _agentic_profile=AgenticProfile(base_url="http://llm.invalid/v1")))

    profile = AgenticProfile(base_url="http://llm.invalid/v1", model="m",
                             api_key_env="AGENTIC_TEST_KEY")
    with pytest.raises(awptf_main.LLMConfigError, match="AGENTIC_TEST_KEY"):
        awptf_main._agentic_llm_config(argparse.Namespace(_agentic_profile=profile))

    monkeypatch.setenv("AGENTIC_TEST_KEY", "secret-value")
    config = awptf_main._agentic_llm_config(argparse.Namespace(_agentic_profile=profile))
    assert config.base_url == "http://llm.invalid/v1" and config.model == "m"
    assert config.api_key_env == "AGENTIC_TEST_KEY"
    assert config.chat_completions_url() == "http://llm.invalid/v1/chat/completions"


def test_missing_api_key_exits_2_before_any_target_request(tmp_path, monkeypatch):
    monkeypatch.delenv("AGENTIC_TEST_KEY", raising=False)

    def _boom(*_args, **_kwargs):
        raise AssertionError("the scan must not start without an LLM API key")

    monkeypatch.setattr(awptf_main, "run_scan", _boom)
    rc = _run(["--url", "http://127.0.0.1:9/", "--agentic",
               "--agentic-profile", _profile_file(tmp_path)], monkeypatch)
    assert rc == 2


def test_missing_base_url_exits_2_at_run_start(tmp_path, monkeypatch):
    def _boom(*_args, **_kwargs):
        raise AssertionError("the scan must not start without base_url / model")

    monkeypatch.setattr(awptf_main, "run_scan", _boom)
    rc = _run(["--url", "http://127.0.0.1:9/", "--agentic",
               "--agentic-profile", _profile_file(tmp_path, "model: m\n")], monkeypatch)
    assert rc == 2


# ── config precedence ────────────────────────────────────────────────────────

def test_config_precedence_defaults_then_config_then_file_then_cli(tmp_path, monkeypatch):
    # 1. schema defaults (an empty config.yaml)
    monkeypatch.setattr(awptf_main, "load_config", lambda *a, **k: Config({}))
    profile = awptf_main._agentic_profile(_parse(["--agentic"]))
    assert profile.max_steps == 20 and profile.base_url is None and profile.model is None
    assert profile.block_hosts == list(AgenticProfile().block_hosts)

    # 2. the config.yaml agentic: block supplies the effective profile
    cfg = Config({"agentic": {"max_steps": 7, "base_url": "http://cfg.invalid/v1",
                              "model": "cfg-model", "block_hosts": [],
                              "pricing": {"input_per_1m": 1.5, "output_per_1m": None}}})
    monkeypatch.setattr(awptf_main, "load_config", lambda *a, **k: cfg)
    profile = awptf_main._agentic_profile(_parse(["--agentic"]))
    assert profile.max_steps == 7
    assert profile.base_url == "http://cfg.invalid/v1" and profile.model == "cfg-model"
    assert profile.block_hosts == [] and profile.pricing == {"input_per_1m": 1.5,
                                                             "output_per_1m": None}

    # 3. --agentic-profile is the whole profile and wins over the config block
    path = _profile_file(tmp_path, "max_steps: 5\n")
    profile = awptf_main._agentic_profile(_parse(["--agentic", "--agentic-profile", path]))
    assert profile.max_steps == 5
    assert profile.base_url is None, "the file is the whole profile — config is not merged"

    # 4. a CLI flag beats the file
    profile = awptf_main._agentic_profile(
        _parse(["--agentic", "--agentic-profile", path, "--agentic-max-steps", "3"]))
    assert profile.max_steps == 3


def test_an_unsafe_config_block_is_rejected_at_run_start(monkeypatch):
    cfg = Config({"agentic": {"approved_actions": ["sqli"]}})
    monkeypatch.setattr(awptf_main, "load_config", lambda *a, **k: cfg)
    with pytest.raises(awptf_main.AgenticProfileError, match="approved_actions"):
        awptf_main._agentic_profile(_parse(["--agentic"]))


# ── the orchestrator wiring ──────────────────────────────────────────────────

class FakeLLMClient:
    """Captures the LLMConfig the client was built from."""

    configs = []

    def __init__(self, config, **_kwargs):
        self.config = config
        FakeLLMClient.configs.append(config)


def _wire_args(tmp_path, monkeypatch, *extra):
    monkeypatch.setenv("AGENTIC_TEST_KEY", "secret-value")
    monkeypatch.setattr(awptf_main, "Orchestrator", FakeOrchestrator)
    monkeypatch.setattr(awptf_main, "OpenAICompatibleClient", FakeLLMClient)
    monkeypatch.setattr(awptf_main, "_output_dir", lambda: str(tmp_path / "out"))
    args = _parse(["--agentic", "--url", "http://127.0.0.1:9999/page?x=1",
                   "--modules", "headers,info", "--agentic-max-steps", "3",
                   "--agentic-profile", _profile_file(tmp_path)] + list(extra))
    args._agentic_profile = awptf_main._agentic_profile(args)
    return args


def test_run_agentic_plane_wires_the_orchestrator(tmp_path, monkeypatch):
    FakeLLMClient.configs = []
    args = _wire_args(tmp_path, monkeypatch)
    session, limiter = object(), object()
    native = [{"title": "Missing Security Header: X-Frame-Options"},
              {"title": "Verbose Error Message: Python traceback"}]

    result = awptf_main._run_agentic_plane(args, native, session, rate_limiter=limiter)

    assert result is FakeOrchestrator.result
    assert len(FakeOrchestrator.calls) == 1
    kw = FakeOrchestrator.calls[0]
    assert kw["run_id"].startswith("run-") and args._agentic_run_id == kw["run_id"]
    assert kw["goal"] == awptf_main.AGENTIC_GOAL
    assert kw["target"] == "http://127.0.0.1:9999/page?x=1"
    assert kw["scope"] == ["http://127.0.0.1:9999"], "CLI runs are origin-only (§F.1)"
    assert kw["registry"].names() == ["headers", "info"]
    assert kw["budget"].max_steps == 3, "--agentic-max-steps overrides the profile"
    assert kw["budget"].max_tool_calls == 5
    assert isinstance(kw["llm_client"], FakeLLMClient)
    assert FakeLLMClient.configs[-1].model == "cli-model"
    assert FakeLLMClient.configs[-1].base_url == "http://llm.invalid/v1"
    assert FakeLLMClient.configs[-1].api_key_env == "AGENTIC_TEST_KEY"
    assert FakeLLMClient.configs[-1].pricing == {"input_per_1m": 1.0, "output_per_1m": 2.0}
    assert kw["profile"] is args._agentic_profile
    assert kw["evidence_store"].run_id == kw["run_id"]
    assert kw["coverage"].run_id == kw["run_id"]
    assert kw["approval_gate"].run_id == kw["run_id"]
    assert kw["approval_gate"].interactive is False
    assert kw["session"] is session and kw["rate_limiter"] is limiter
    assert kw["output_dir"] == str(tmp_path / "out")
    assert kw["interactive"] is False
    assert kw["evidence_summary"]["findings_total"] == 2
    assert kw["evidence_summary"]["titles"] == [
        "Missing Security Header: X-Frame-Options", "Verbose Error Message: Python traceback"]


def test_agentic_interactive_is_passed_to_the_approval_gate(tmp_path, monkeypatch):
    args = _wire_args(tmp_path, monkeypatch, "--agentic-interactive")

    awptf_main._run_agentic_plane(args, [], object())

    kw = FakeOrchestrator.calls[0]
    assert kw["interactive"] is True and kw["approval_gate"].interactive is True


def test_the_agentic_plane_never_breaks_the_scan_when_it_cannot_start(tmp_path, monkeypatch):
    args = _wire_args(tmp_path, monkeypatch)
    FakeOrchestrator.raise_on_init = RuntimeError("cannot start")

    assert awptf_main._run_agentic_plane(args, [], object()) is None


# ── the merge (§D) and --fail-on-include (§C) ────────────────────────────────

def _agentic_finding(title="Verbose Error Message: Python traceback", severity="HIGH",
                     status="suspected", url="http://127.0.0.1:9999/", parameter=""):
    return {"title": title, "url": url, "severity": severity, "cwe_id": "CWE-200",
            "evidence": "Traceback (most recent call last)", "module": "info",
            "source": "agentic", "verification_status": status,
            "verification_reason": "generic extractor: verbatim", "parameter": parameter,
            "agentic_run_id": "run-test", "agentic_step": 1,
            "evidence_ref": "ev-000001-0123456789abcdef"}


def _native_finding(title="Verbose Error Message: Python traceback", severity="LOW",
                    url="http://127.0.0.1:9999/", parameter=""):
    from core.result_collector import ResultCollector
    collector = ResultCollector()
    collector.add({"title": title, "severity": severity, "url": url, "evidence": "native",
                   "source": "native", "parameter": parameter}, module="info")
    return collector.all()[0]


def test_an_agentic_finding_enters_the_report_and_the_summary():
    merged = awptf_main._merge_agentic_findings([], [_agentic_finding()])

    assert len(merged) == 1
    finding = merged[0]
    assert finding["source"] == "agentic"
    assert finding["verification_status"] == "suspected"
    assert finding["fp"] and "cvss" in finding, "normalised + CVSS-scored (§C)"
    assert finding["agentic_run_id"] == "run-test"

    summary: dict = {}
    awptf_main._recount_summary(summary, merged)
    assert summary["total_findings"] == 1
    assert summary["verification_counts"] == {"confirmed": 0, "suspected": 1, "unverified": 0}
    assert summary["severity_counts"] == {"HIGH": 1}


def test_the_native_finding_wins_on_a_fingerprint_collision():
    native = _native_finding(severity="LOW")
    agentic = _agentic_finding(severity="CRITICAL")          # same title/url/parameter

    merged = awptf_main._merge_agentic_findings([native], [agentic])

    assert len(merged) == 1 and merged[0] is native
    assert merged[0]["source"] == "native" and merged[0]["evidence"] == "native"


def test_the_merged_report_is_ordered_by_fingerprint():
    native = [_native_finding(title="A finding", severity="LOW"),
              _native_finding(title="B finding", severity="CRITICAL")]
    merged = awptf_main._merge_agentic_findings(native, [_agentic_finding(parameter="q")])

    assert len(merged) == 3
    assert [f["fp"] for f in merged] == sorted(f["fp"] for f in merged)


def test_the_merge_strips_internal_fields_from_agentic_findings():
    agentic = _agentic_finding()
    agentic["_response_body_full"] = "<html>a captured body excerpt</html>"
    agentic["response_body_excerpt"] = "<html>a captured body excerpt</html>"

    merged = awptf_main._merge_agentic_findings([], [agentic])

    assert len(merged) == 1
    assert not [k for k in merged[0] if str(k).startswith("_")], "no internal key leaks"
    assert "_response_body_full" not in merged[0]
    assert merged[0]["evidence_ref"], "the provenance stays"


def test_fail_on_include_selects_findings_per_design_c():
    native = {"title": "n", "source": "native", "severity": "HIGH"}
    imported = {"title": "i", "source": "imported", "severity": "HIGH"}
    agentic_suspected = {"title": "as", "source": "agentic", "severity": "CRITICAL",
                         "verification_status": "suspected"}
    agentic_confirmed = {"title": "ac", "source": "agentic", "severity": "CRITICAL",
                         "verification_status": "confirmed"}
    findings = [native, imported, agentic_suspected, agentic_confirmed]

    def selected(include):
        return [f["title"] for f in awptf_main._fail_on_findings(
            argparse.Namespace(fail_on_include=include), findings)]

    assert selected("native") == ["n", "i"]                  # default: agentic never counts
    assert selected("agentic") == ["ac"]                     # only confirmed agentic
    assert selected("both") == ["n", "i", "ac"]


def test_an_agentic_only_finding_does_not_fail_the_run_by_default():
    args = argparse.Namespace(fail_on_include="native")
    findings = [_agentic_finding(severity="CRITICAL", status="suspected")]
    assert awptf_main._fail_on_findings(args, findings) == []
    confirmed = [_agentic_finding(severity="CRITICAL", status="confirmed")]
    args_agentic = argparse.Namespace(fail_on_include="agentic")
    assert len(awptf_main._fail_on_findings(args_agentic, confirmed)) == 1
    assert awptf_main._fail_on_findings(args_agentic, findings) == []


# ── run_scan: the agentic result reaches the report and the exit code ────────

def _scan_args(tmp_path, name="report", *extra):
    return _parse(["--url", "http://127.0.0.1:9999/", "--modules", "headers", "--json",
                   "-o", str(tmp_path / name), "--agentic"] + list(extra))


def _fake_jobs(findings=()):
    """A run_jobs double: no requests, canned findings per job name."""
    def _run(jobs_map, *_args, **_kwargs):
        return [JobResult(name=name, findings=list(findings), elapsed=0.0) for name in jobs_map]
    return _run


def test_run_scan_merges_agentic_findings_and_reports_real_usage(tmp_path, monkeypatch):
    FakeOrchestrator.result = FakeResult(findings=[_agentic_finding()])
    args = _scan_args(tmp_path)
    args._agentic_profile = AgenticProfile()
    monkeypatch.setattr(awptf_main, "_output_dir", lambda: str(tmp_path / "out"))
    monkeypatch.setattr(awptf_main, "run_jobs", _fake_jobs())
    monkeypatch.setattr(awptf_main, "_install_rate_limit", lambda *_a, **_k: None)
    monkeypatch.setattr(awptf_main, "_run_agentic_plane",
                        lambda *_a, **_k: FakeOrchestrator.result)

    rc = awptf_main.run_scan(args)

    report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert rc == 0, "an agentic finding never counts toward --fail-on by default (§C)"
    assert report["total_findings"] == 1
    finding = report["findings"][0]
    assert finding["source"] == "agentic" and finding["verification_status"] == "suspected"
    assert finding["agentic_run_id"] == "run-test" and finding["evidence_ref"]
    assert report["summary"]["total_findings"] == 1
    assert report["summary"]["verification_counts"]["suspected"] == 1
    assert report["agentic_usage"] == FakeOrchestrator.result.agentic_usage
    assert report["agentic_usage"]["llm_calls"] == 2
    assert report["agentic_usage"]["total_tokens"] == 18


def test_run_scan_without_agentic_has_no_agentic_usage(tmp_path, monkeypatch):
    args = _parse(["--url", "http://127.0.0.1:9999/", "--modules", "headers", "--json",
                   "-o", str(tmp_path / "plain")])
    monkeypatch.setattr(awptf_main, "run_jobs", _fake_jobs())
    monkeypatch.setattr(awptf_main, "_install_rate_limit", lambda *_a, **_k: None)

    awptf_main.run_scan(args)

    report = json.loads((tmp_path / "plain.json").read_text(encoding="utf-8"))
    assert "agentic_usage" not in report and "agentic_delta" not in report


def test_a_provider_error_exits_with_the_findings_code_not_2(tmp_path, monkeypatch):
    args = _scan_args(tmp_path, "err")
    args._agentic_profile = AgenticProfile()
    FakeOrchestrator.result = FakeResult(stop_reason="error",
                                         errors=["planner provider error: HTTP 503"])
    monkeypatch.setattr(awptf_main, "_output_dir", lambda: str(tmp_path / "out"))
    monkeypatch.setattr(awptf_main, "run_jobs", _fake_jobs())
    monkeypatch.setattr(awptf_main, "_install_rate_limit", lambda *_a, **_k: None)
    monkeypatch.setattr(awptf_main, "_run_agentic_plane",
                        lambda *_a, **_k: FakeOrchestrator.result)

    rc = awptf_main.run_scan(args)

    assert rc == 0, "a provider error never turns into exit 2"
    report = json.loads((tmp_path / "err.json").read_text(encoding="utf-8"))
    assert report["agentic_usage"]["llm_calls"] == 2     # the error run still reports usage

    native_high = [{"title": "High native finding", "severity": "HIGH",
                    "url": "http://127.0.0.1:9999/", "evidence": "x"}]
    monkeypatch.setattr(awptf_main, "run_jobs", _fake_jobs(findings=native_high))
    args2 = _scan_args(tmp_path, "err2")
    args2._agentic_profile = AgenticProfile()
    assert awptf_main.run_scan(args2) == 1, "the exit code reflects the native findings"


def test_fail_on_include_agentic_counts_only_confirmed_agentic_findings(tmp_path, monkeypatch):
    monkeypatch.setattr(awptf_main, "_output_dir", lambda: str(tmp_path / "out"))
    monkeypatch.setattr(awptf_main, "run_jobs", _fake_jobs())
    monkeypatch.setattr(awptf_main, "_install_rate_limit", lambda *_a, **_k: None)

    suspected = FakeResult(findings=[_agentic_finding(severity="CRITICAL")])
    monkeypatch.setattr(awptf_main, "_run_agentic_plane", lambda *_a, **_k: suspected)
    args = _scan_args(tmp_path, "sus", "--fail-on", "critical", "--fail-on-include", "agentic")
    args._agentic_profile = AgenticProfile()
    assert awptf_main.run_scan(args) == 0, "suspected agentic findings do not fail the run"

    confirmed = FakeResult(findings=[_agentic_finding(severity="CRITICAL", status="confirmed")])
    monkeypatch.setattr(awptf_main, "_run_agentic_plane", lambda *_a, **_k: confirmed)
    args2 = _scan_args(tmp_path, "conf", "--fail-on", "critical", "--fail-on-include", "agentic")
    args2._agentic_profile = AgenticProfile()
    assert awptf_main.run_scan(args2) == 1


# ── the replay CLI ───────────────────────────────────────────────────────────

class FakeReplayTool:
    """A registry tool that must NEVER be executed during a replay."""

    def __init__(self, name="headers"):
        self.name = name
        self.side_effect = "read_only"
        self.estimated_cost = {"requests": 1, "tokens": 0}
        self.calls = []

    def validate_inputs(self, inputs):
        if not inputs.get("url"):
            raise ValueError("inputs['url'] (str) is required")

    def run(self, inputs, ctx):                  # pragma: no cover - must not be called
        self.calls.append(inputs)
        raise AssertionError("a replay must not execute a tool")


class FakeRegistry:
    def __init__(self, *tools):
        self._tools = {tool.name: tool for tool in tools}

    def names(self):
        return list(self._tools)

    def get(self, name):
        return self._tools[name]

    def __contains__(self, name):
        return name in self._tools

    def __len__(self):
        return len(self._tools)


def _recorded_run(tmp_path, run_id="run-cli-replay"):
    from agentic.replay import RunRecord, RunStore
    step = {"step": 1, "tool": "headers",
            "inputs": {"url": "https://x.test/", "action_kind": "get"},
            "side_effect": "read_only", "rationale": "r", "depends_on": []}
    record = RunRecord(
        run_id=run_id, target="https://x.test", scope=["https://x.test"],
        plan={"run_id": run_id, "goal": "check the target", "seed": 4, "steps": [step]},
        llm_exchanges=[
            {"kind": "planner", "request": {"kind": "planner"},
             "response": {"content": json.dumps({"steps": [step]}),
                          "usage": {"prompt_tokens": 20, "completion_tokens": 10,
                                    "total_tokens": 30}}},
            {"kind": "evaluator", "request": {"kind": "evaluator"},
             "response": {"content": json.dumps({"decision": "stop",
                                                 "stop_reason": "goal_proven"}),
                          "usage": {"prompt_tokens": 20, "completion_tokens": 10,
                                    "total_tokens": 30}}},
        ],
        tool_calls=[{"step": 1, "tool": "headers", "status": "ok",
                     "result": {"status": "ok", "error": None, "requests": []}}],
        approvals=[], decisions=[], stop_reason="goal_proven",
        findings_summary={"admitted": 0, "dropped": 0}, evidence_refs=[],
        agentic_usage={}, created_at="2026-01-01T00:00:00Z")
    return RunStore(str(tmp_path)).save(record)


def test_replay_cli_runs_the_orchestrator_and_exits_0(tmp_path, monkeypatch, capsys):
    path = _recorded_run(tmp_path)
    with open(path, "rb") as fh:
        before = fh.read()
    tool = FakeReplayTool()
    captured = {}
    real_orchestrator = awptf_main.Orchestrator

    def _no_provider(*_args, **_kwargs):
        raise AssertionError("the replay path must not construct a provider client")

    def _capture(**kwargs):
        captured.update(kwargs)
        return real_orchestrator(**kwargs)

    monkeypatch.setattr(awptf_main, "_output_dir", lambda: str(tmp_path))
    monkeypatch.setattr(awptf_main, "_agentic_registry", lambda _args: FakeRegistry(tool))
    monkeypatch.setattr(awptf_main, "OpenAICompatibleClient", _no_provider)
    monkeypatch.setattr(awptf_main, "Orchestrator", _capture)

    rc = _run(["--agentic", "--agentic-replay", "run-cli-replay", "--url", "https://x.test"],
              monkeypatch)

    assert rc == 0
    stderr = capsys.readouterr().err
    assert "Agentic replay" in stderr and "stop goal_proven" in stderr
    assert tool.calls == [], "the replay registry never executes a tool"
    assert captured["persist"] is False
    assert captured["evidence_store"] is None and captured["coverage"] is None
    assert captured["goal"] == "check the target" and captured["seed"] == 4
    assert type(captured["approval_gate"]).__name__ == "ReplayApprovalGate"
    assert type(captured["registry"]).__name__ == "ReplayToolRegistry"
    assert type(captured["llm_client"]).__name__ == "ReplayClientAdapter"
    with open(path, "rb") as fh:
        assert fh.read() == before, "the recorded run is not rewritten"


def test_replay_cli_refuses_a_mismatch_and_an_unknown_run(tmp_path, monkeypatch):
    _recorded_run(tmp_path)
    monkeypatch.setattr(awptf_main, "_output_dir", lambda: str(tmp_path))
    assert _run(["--agentic", "--agentic-replay", "run-cli-replay",
                 "--url", "https://other.test"], monkeypatch) == 2
    assert _run(["--agentic", "--agentic-replay", "nope", "--url", "https://x.test"],
                monkeypatch) == 2




