"""Tests: real ``agentic_usage`` numbers in the JSON report and in SARIF (§E).

The numbers come from a real orchestrator run (recording client -> aggregated
exchanges), not from a hand-written dict: ``llm_calls``, token counts and
``estimated_cost`` (from the operator price table, ``null`` when absent). With
``--agentic`` off the block is omitted entirely, so JSON and SARIF stay
byte-identical to the pre-Phase-3 baseline.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import main as awptf_main
from agentic.budget import Budget
from agentic.llm_client import LLMResult
from agentic.orchestrator import Orchestrator
from agentic.profile import AgenticProfile
from agentic.tools.base_tool import make_result

RUN = "run-usage"
TARGET = "http://127.0.0.1:9999/"
URL = TARGET


class FakeTool:
    def __init__(self, name="headers"):
        self.name = name
        self.side_effect = "read_only"
        self.estimated_cost = {"requests": 1, "tokens": 0}
        self.calls = []

    def validate_inputs(self, inputs):
        if not inputs.get("url"):
            raise ValueError("inputs['url'] (str) is required")

    def run(self, inputs, ctx):
        self.calls.append(inputs)
        return make_result(status="ok", meta={"count": 0})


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


class ScriptedClient:
    def __init__(self, replies):
        self._replies = list(replies)
        self.requests = []

    def complete(self, request):
        self.requests.append(request)
        return self._replies.pop(0)


def _reply(obj, prompt, completion):
    return LLMResult(ok=True, content=json.dumps(obj),
                     usage={"prompt_tokens": prompt, "completion_tokens": completion,
                            "total_tokens": prompt + completion})


def _real_agentic_result(tmp_path, profile):
    """Run a real Orchestrator (2 LLM calls) and return its result."""
    step = {"step": 1, "tool": "headers",
            "inputs": {"url": URL, "action_kind": "get"},
            "side_effect": "read_only", "rationale": "r", "depends_on": []}
    client = ScriptedClient([
        _reply({"steps": [step]}, prompt=100, completion=40),
        _reply({"decision": "stop", "stop_reason": "goal_proven"}, prompt=150, completion=20),
    ])
    orch = Orchestrator(
        run_id=RUN, goal="check the target", target=TARGET, scope=[TARGET],
        registry=FakeRegistry(FakeTool()),
        budget=Budget(max_steps=5, max_tool_calls=5, max_wall_seconds=60,
                      max_llm_tokens=100000),
        llm_client=client, profile=profile, output_dir=str(tmp_path / "out"))
    return orch.run()


def _scan(tmp_path, monkeypatch, agentic_result, name):
    argv = ["--url", TARGET, "--modules", "headers", "--json", "--sarif",
            "-o", str(tmp_path / name)]
    if agentic_result is not None:
        argv.append("--agentic")
    args = awptf_main.build_parser().parse_args(argv)
    if agentic_result is not None:
        args._agentic_profile = AgenticProfile(model="usage-model")
    monkeypatch.setattr(awptf_main, "_output_dir", lambda: str(tmp_path / "out"))
    monkeypatch.setattr(awptf_main, "run_jobs", lambda *_a, **_k: [])
    monkeypatch.setattr(awptf_main, "_install_rate_limit", lambda *_a, **_k: None)
    monkeypatch.setattr(awptf_main, "_run_agentic_plane", lambda *_a, **_k: agentic_result)
    awptf_main.run_scan(args)
    report = json.loads((tmp_path / f"{name}.json").read_text(encoding="utf-8"))
    sarif = json.loads((tmp_path / f"{name}.sarif").read_text(encoding="utf-8"))
    return report, sarif


def test_json_and_sarif_carry_the_real_agentic_usage_numbers(tmp_path, monkeypatch):
    pricing = {"input_per_1m": 2.0, "output_per_1m": 4.0}
    result = _real_agentic_result(tmp_path, AgenticProfile(model="usage-model",
                                                           pricing=pricing))

    report, sarif = _scan(tmp_path, monkeypatch, result, "agentic")

    expected = {
        "llm_calls": 2,
        "prompt_tokens": 250,                     # 100 (planner) + 150 (evaluator)
        "completion_tokens": 60,                  # 40 + 20
        "total_tokens": 310,
        "estimated_cost": 0.00074,                # 250/1e6*2 + 60/1e6*4
        "provider": "openai_compatible",
        "model": "usage-model",
    }
    assert report["agentic_usage"] == expected
    assert sarif["runs"][0]["properties"]["agenticUsage"] == expected
    # The JSON and SARIF blocks come from the same numbers.
    assert sarif["runs"][0]["properties"]["agenticUsage"] == report["agentic_usage"]


def test_estimated_cost_is_null_without_a_price_table(tmp_path, monkeypatch):
    result = _real_agentic_result(tmp_path, AgenticProfile(model="usage-model"))

    report, sarif = _scan(tmp_path, monkeypatch, result, "nopricing")

    assert report["agentic_usage"]["estimated_cost"] is None, "never fabricated (§E)"
    assert report["agentic_usage"]["total_tokens"] == 310
    assert sarif["runs"][0]["properties"]["agenticUsage"]["estimated_cost"] is None
    assert report["agentic_usage"]["model"] == "usage-model"


def test_agentic_usage_is_omitted_entirely_when_agentic_is_off(tmp_path, monkeypatch):
    report, sarif = _scan(tmp_path, monkeypatch, None, "plain")

    assert "agentic_usage" not in report and "agentic_delta" not in report
    properties = sarif["runs"][0].get("properties") or {}
    assert "agenticUsage" not in properties


def test_the_zeroed_block_remains_the_schema_placeholder_when_no_loop_ran(tmp_path, monkeypatch):
    """--agentic on but the orchestrator could not start: zeros, not omitted."""
    args = argparse.Namespace(**vars(awptf_main.build_parser().parse_args(
        ["--url", TARGET, "--modules", "headers", "--json", "-o", str(tmp_path / "zero"),
         "--agentic"])))
    args._agentic_profile = AgenticProfile(model="usage-model")
    monkeypatch.setattr(awptf_main, "_output_dir", lambda: str(tmp_path / "out"))
    monkeypatch.setattr(awptf_main, "run_jobs", lambda *_a, **_k: [])
    monkeypatch.setattr(awptf_main, "_install_rate_limit", lambda *_a, **_k: None)
    monkeypatch.setattr(awptf_main, "_run_agentic_plane", lambda *_a, **_k: None)

    awptf_main.run_scan(args)

    report = json.loads((tmp_path / "zero.json").read_text(encoding="utf-8"))
    assert report["agentic_usage"] == {
        "llm_calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0,
        "estimated_cost": None, "provider": "openai_compatible", "model": "usage-model",
    }
