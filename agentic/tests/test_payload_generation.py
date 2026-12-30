"""Tests for the bounded payload generation in ``AwptfScanTool`` (§I.5, 4c).

Covers: the bounds (≤5 payloads, ≤120 printable chars, single line), the
exploit-class denylist, the "only sqli/xss get_inject" rule, forwarding to the
module's ``scan_url_params`` over the URL's query parameters (module code
unchanged), plan-level validation, and one end-to-end SQLi GET step through the
executor where the bounded payload reaches the gate as ``suspected``.
"""
import os
import re
import sys

import pytest
import requests
import responses as resp_mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from agentic.budget import Budget
from agentic.classify_action import classify_action
from agentic.coverage import CoverageLedger
from agentic.evidence_store import EvidenceStore
from agentic.executor import Executor
from agentic.plan import PlanError, PlanStep, plan_from_dict
from agentic.tool_registry import ToolRegistry
from agentic.tools.awptf_scan_tool import (MAX_STEP_PAYLOADS, MODULE_SPECS,
                                           PAYLOAD_DENY, PAYLOAD_MAX_CHARS,
                                           AwptfScanTool, validated_payloads)
from agentic.tools.base_tool import ExecutionContext
from modules.sql_injection import UNION_PROBES

RUN = "run-payloads"
TARGET = "https://x.test"
URL = TARGET + "/item?id=1"


def _ctx(store=None, action_kind="get_inject"):
    return ExecutionContext(
        run_id=RUN, session=requests.Session(), scope_list=[TARGET], evidence_store=store,
        step=1, action_kind=action_kind, timeout=5, tool_timeout=5.0,
    )


# ── bounds and the denylist ──────────────────────────────────────────────────

def test_validated_payloads_accepts_bounded_values():
    payloads = ["'", "' OR 1=1--", "<script>alert(1)</script>", "1' ORDER BY 2--",
                "a" * PAYLOAD_MAX_CHARS]
    assert validated_payloads(payloads) == payloads
    assert validated_payloads(None) == []
    assert validated_payloads([]) == []
    assert MAX_STEP_PAYLOADS == 5


@pytest.mark.parametrize("value, message", [
    (["p1", "p2", "p3", "p4", "p5", "p6"], "at most 5 payloads"),
    (["a" * (PAYLOAD_MAX_CHARS + 1)], "longer than 120 characters"),
    (["line1\nline2"], "single printable line"),
    (["tab\there"], "single printable line"),
    ([""], "non-empty string"),
    ([123], "non-empty string"),
    ("'", "list of strings"),
])
def test_validated_payloads_rejects_out_of_bound_values(value, message):
    with pytest.raises(ValueError, match=message):
        validated_payloads(value)


@pytest.mark.parametrize("payload", [
    "1 UNION SELECT 1 INTO OUTFILE '/tmp/x'",
    "' OR 1=1 INTO DUMPFILE '/tmp/y'--",
    "' UNION SELECT LOAD_FILE('/etc/passwd')--",
    "'; EXEC xp_cmdshell 'whoami'--",
    "'; DROP TABLE users--",
    "' OR 1=1; DELETE FROM users--",
    "' OR 1=1; INSERT INTO users VALUES ('a')--",
    "'; GRANT ALL ON *.* TO 'x'@'%'--",
    "'; SHUTDOWN--",
    "sqlmap --os-shell",
    "upload a webshell",
])
def test_exploit_class_payloads_are_rejected(payload):
    with pytest.raises(ValueError, match="exploit-class payload"):
        validated_payloads([payload])


def test_the_denylist_is_a_bounded_fixed_tuple():
    assert isinstance(PAYLOAD_DENY, tuple) and 10 <= len(PAYLOAD_DENY) <= 20
    assert all(isinstance(marker, str) and marker for marker in PAYLOAD_DENY)


def test_payloads_are_only_accepted_for_injection_get_steps():
    with pytest.raises(ValueError, match="only accepted"):
        AwptfScanTool("headers").validate_inputs(
            {"url": URL, "action_kind": "get", "payloads": ["'"]})
    with pytest.raises(ValueError, match="only accepted"):
        AwptfScanTool("sqli").validate_inputs(
            {"url": URL, "action_kind": "post_form", "payloads": ["'"]})
    with pytest.raises(ValueError, match="only accepted"):
        AwptfScanTool("crypto").validate_inputs(
            {"url": URL, "action_kind": "get", "payloads": ["'"]})
    for tool in ("sqli", "xss"):
        AwptfScanTool(tool).validate_inputs(
            {"url": URL, "action_kind": "get_inject", "payloads": ["'"]})


def test_plan_validation_enforces_the_payload_bounds():
    registry = ToolRegistry(["sqli"])

    def _plan(payloads):
        return {"steps": [{"step": 1, "tool": "sqli",
                           "inputs": {"url": URL, "action_kind": "get_inject",
                                      "payloads": payloads},
                           "side_effect": "read_only", "rationale": "inject",
                           "depends_on": []}]}

    ok = plan_from_dict(_plan(["'", "<x>"]), run_id=RUN, goal="g", seed=0, registry=registry)
    assert ok.steps[0].inputs["payloads"] == ["'", "<x>"]
    with pytest.raises(PlanError, match="invalid inputs"):
        plan_from_dict(_plan(["p"] * 6), run_id=RUN, goal="g", seed=0, registry=registry)
    with pytest.raises(PlanError, match="invalid inputs"):
        plan_from_dict(_plan(["'; DROP TABLE t--"]), run_id=RUN, goal="g", seed=0,
                       registry=registry)
    assert classify_action("sqli", "get_inject", URL) == "read_only"
    assert classify_action("sqli", "post_form", URL) == "state_changing"


# ── forwarding into the module's existing get-injection check ────────────────

class _FakeInjectionModule:
    """Stand-in for the sqli/xss module: records what the tool forwards to it."""

    instances = []

    def __init__(self, session, target_url, verbose=False, timeout=5, delay=0.0,
                 custom_payloads=None):
        self.session = session
        self.target = target_url
        self.custom_payloads = list(custom_payloads or [])
        self.scan_calls = 0
        self.url_param_calls = []
        _FakeInjectionModule.instances.append(self)

    def scan(self):
        self.scan_calls += 1
        return []

    def scan_url_params(self, url_params):
        self.url_param_calls.append(list(url_params))
        if not self.custom_payloads:
            return []
        return [{"title": "SQL Injection (Error-Based) in URL Parameter 'id'",
                 "type": "sqli", "url": self.target, "severity": "CRITICAL",
                 "cwe_id": "CWE-89", "parameter": "id", "payload": self.custom_payloads[0],
                 "evidence": "you have an error in your sql syntax", "source": "agentic"}]


def _fake_sqli_tool(monkeypatch):
    _FakeInjectionModule.instances = []
    monkeypatch.setitem(MODULE_SPECS, "sqli",
                        {"cls": _FakeInjectionModule, "side_effect": "state_changing"})
    return AwptfScanTool("sqli")


def test_payloads_are_forwarded_to_scan_url_params(monkeypatch):
    tool = _fake_sqli_tool(monkeypatch)

    result = tool.run({"url": URL, "action_kind": "get_inject",
                       "payloads": ["'", "' OR 1=1--"]},
                      _ctx(action_kind="get_inject"))

    module = _FakeInjectionModule.instances[0]
    assert module.custom_payloads == ["'", "' OR 1=1--"]
    assert module.url_param_calls == [[{"url": URL, "param_name": "id"}]]
    assert result["status"] == "ok"
    assert [f["payload"] for f in result["findings"]] == ["'"]


def test_without_payloads_the_tool_calls_only_scan(monkeypatch):
    tool = _fake_sqli_tool(monkeypatch)

    result = tool.run({"url": URL, "action_kind": "get_inject"},
                      _ctx(action_kind="get_inject"))

    module = _FakeInjectionModule.instances[0]
    assert module.custom_payloads == []
    assert module.scan_calls == 1 and module.url_param_calls == []
    assert result["findings"] == []


def test_no_query_parameters_means_no_payload_scan(monkeypatch):
    tool = _fake_sqli_tool(monkeypatch)

    tool.run({"url": TARGET + "/item", "action_kind": "get_inject", "payloads": ["'"]},
             _ctx(action_kind="get_inject"))

    module = _FakeInjectionModule.instances[0]
    assert module.custom_payloads == ["'"]
    assert module.url_param_calls == [], "nothing to inject into without query params"


def test_query_parameters_are_capped_and_deduplicated(monkeypatch):
    tool = _fake_sqli_tool(monkeypatch)
    query = "&".join(f"p{i}=1" for i in range(30)) + "&p0=2"

    tool.run({"url": f"{TARGET}/item?{query}", "action_kind": "get_inject",
              "payloads": ["'"]}, _ctx(action_kind="get_inject"))

    names = [item["param_name"] for item in
             _FakeInjectionModule.instances[0].url_param_calls[0]]
    assert len(names) == 20 and names[0] == "p0" and len(set(names)) == 20


# ── end-to-end: a bounded payload through the real sqli module + executor ────

@resp_mock.activate
def test_a_bounded_payload_runs_through_the_real_sqli_module_and_the_gate(tmp_path):
    resp_mock.add(resp_mock.GET, re.compile(r"https://x\.test/item.*"), status=200,
                  body="<html>You have an error in your SQL syntax near ''</html>",
                  content_type="text/html")
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    coverage = CoverageLedger(RUN, output_dir=str(tmp_path))
    executor = Executor(
        run_id=RUN, registry=ToolRegistry(["sqli"]),
        budget=Budget(max_steps=5, max_tool_calls=5, max_wall_seconds=60,
                      max_llm_tokens=1000, tool_timeout_seconds=5.0),
        scope=[TARGET], evidence_store=store, coverage=coverage,
        session=requests.Session())
    step = PlanStep(step=1, tool="sqli",
                    inputs={"url": URL, "action_kind": "get_inject", "payloads": ["'"]},
                    side_effect="read_only", rationale="inject", depends_on=[])

    record = executor.execute(step)

    assert record.status == "ok" and record.classification == "read_only"
    # The custom payload list bounds the error probes (one request for the one custom
    # payload); after the detection hit the bounded §M.6 UNION SELECT DB-metadata
    # probes follow (they find no DB version in this mocked body).
    assert len(resp_mock.calls) == 1 + len(UNION_PROBES)
    assert len(record.admitted_findings) == 1
    finding = record.admitted_findings[0]
    assert finding["payload"] == "'"
    assert finding["verification_status"] == "suspected"
    assert finding["verification_reason"].startswith("sqli extractor:")
    assert finding["source"] == "agentic" and finding["evidence_ref"]