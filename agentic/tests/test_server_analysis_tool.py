"""Tests for agentic/tools/server_analysis_tool.py — one GET, local parse (4c).

Covers: exactly one GET (no redirect chasing, no extra paths), the four banner
headers, the frozen technology markers + meta generator, scope/host-policy
refusals before any request, the error path, evidence entries (per-finding
allowlist + complete traffic refs), the ``server_analysis`` gate extractor, the
executor integration and that the tool is agentic-only.
"""
import os
import sys

import pytest
import requests
import responses as resp_mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from agentic.anti_hallucination import admit, finding_class
from agentic.budget import Budget
from agentic.classify_action import classify_action
from agentic.coverage import CoverageLedger
from agentic.evidence_store import EvidenceStore
from agentic.executor import Executor
from agentic.plan import TOOL_ACTION_KINDS, PlanError, PlanStep, plan_from_dict, tool_catalog
from agentic.tool_registry import ToolRegistry
from agentic.tools.base_tool import ExecutionContext
from agentic.tools.server_analysis_tool import (ACTION_KINDS, BANNER_HEADERS, NAME,
                                                TECH_MARKERS, ServerAnalysisTool)

RUN = "run-server"
TARGET = "https://app.example.test"
URL = TARGET + "/"

PAGE = (
    "<html><head><meta name=\"generator\" content=\"WordPress 6.1\">"
    "<link rel=\"stylesheet\" href=\"/wp-content/themes/x/style.css\"></head>"
    "<body>hello</body></html>"
)


def _ctx(store=None, *, coverage=None, scope=None, allow_hosts=None, block_hosts=None):
    return ExecutionContext(
        run_id=RUN, session=requests.Session(), scope_list=list(scope or [TARGET]),
        evidence_store=store, step=1, action_kind="get", coverage=coverage,
        timeout=5, allow_hosts=allow_hosts, block_hosts=block_hosts, tool_timeout=5.0,
    )


def _mock_page(**overrides):
    kwargs = dict(body=PAGE, status=200, content_type="text/html",
                  headers={"Server": "nginx/1.20.0", "X-Powered-By": "PHP/8.1.2",
                           "X-AspNet-Version": "4.0.30319", "Via": "1.1 proxy"})
    kwargs.update(overrides)
    resp_mock.add(resp_mock.GET, URL, **kwargs)


def _by_type(findings):
    grouped = {}
    for finding in findings:
        grouped.setdefault(finding["type"], []).append(finding)
    return grouped


@resp_mock.activate
def test_one_get_yields_banner_and_tech_findings():
    _mock_page()

    result = ServerAnalysisTool().run({"url": URL, "action_kind": "get"}, _ctx())

    assert len(resp_mock.calls) == 1, "exactly one request per call"
    assert result["status"] == "ok" and result["error"] is None
    grouped = _by_type(result["findings"])
    assert [f["evidence"] for f in grouped["server_banner"]] == [
        "server: Server: nginx/1.20.0",
        "server: X-Powered-By: PHP/8.1.2",
        "server: X-AspNet-Version: 4.0.30319",
        "server: Via: 1.1 proxy",
    ]
    assert [f["evidence"] for f in grouped["tech_fingerprint"]] == [
        "tech: generator=WordPress 6.1",
        "tech: marker=wp-content/",
    ]
    assert all(f["target"] == "app.example.test" and f["url"] == URL
               for f in result["findings"])
    assert result["meta"]["count"] == len(result["findings"])
    assert result["meta"]["status"] == 200


@resp_mock.activate
def test_only_the_four_banner_headers_are_reported():
    resp_mock.add(resp_mock.GET, URL, body="<html>plain</html>", status=200,
                  headers={"Server": "nginx", "X-Custom-Header": "secret-thing"})

    result = ServerAnalysisTool().run({"url": URL, "action_kind": "get"}, _ctx())

    assert [f["evidence"] for f in result["findings"]] == ["server: Server: nginx"]
    assert BANNER_HEADERS == ("Server", "X-Powered-By", "X-AspNet-Version", "Via")


@resp_mock.activate
def test_redirects_are_not_followed():
    resp_mock.add(resp_mock.GET, URL, status=302,
                  headers={"Location": "https://elsewhere.invalid/", "Server": "nginx"})

    result = ServerAnalysisTool().run({"url": URL, "action_kind": "get"}, _ctx())

    assert len(resp_mock.calls) == 1, "no redirect chasing"
    assert result["status"] == "ok"
    assert [f["evidence"] for f in result["findings"]] == ["server: Server: nginx"]


@resp_mock.activate
def test_a_plain_page_yields_no_findings():
    resp_mock.add(resp_mock.GET, URL, body="<html>nothing here</html>", status=200)

    result = ServerAnalysisTool().run({"url": URL, "action_kind": "get"}, _ctx())

    assert result["status"] == "ok" and result["findings"] == []
    assert result["requests"] == []


@resp_mock.activate
def test_a_request_failure_is_an_error_result(tmp_path):
    resp_mock.add(resp_mock.GET, URL, body=requests.ConnectionError("boom"))
    store = EvidenceStore(RUN, output_dir=str(tmp_path))

    result = ServerAnalysisTool().run({"url": URL, "action_kind": "get"},
                                      _ctx(store))

    assert result["status"] == "error" and "ConnectionError" in result["error"]
    assert result["findings"] == []


@resp_mock.activate
def test_out_of_scope_and_blocked_targets_make_no_request():
    out_of_scope = ServerAnalysisTool().run(
        {"url": "https://other.test/", "action_kind": "get"}, _ctx())
    blocked = ServerAnalysisTool().run(
        {"url": "https://app.example.gov/", "action_kind": "get"},
        _ctx(scope=["https://app.example.gov"]))

    assert out_of_scope["status"] == "skipped"
    assert out_of_scope["meta"]["reason"] == "out_of_scope"
    assert blocked["status"] == "skipped"
    assert blocked["meta"]["reason"] == "host_blocked"
    assert len(resp_mock.calls) == 0


@resp_mock.activate
def test_each_finding_has_an_allowlist_entry_and_the_complete_traffic_capture(tmp_path):
    _mock_page()
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    ledger = CoverageLedger(RUN, output_dir=str(tmp_path))

    result = ServerAnalysisTool().run({"url": URL, "action_kind": "get"},
                                      _ctx(store, coverage=ledger))

    traffic = result["meta"]["traffic_refs"]
    assert len(traffic) == 1
    assert store.get(traffic[0])["response"]["headers_scope"] == "complete"
    for finding in result["findings"]:
        entry = store.get(finding["evidence_ref"])
        assert entry["response"]["headers_scope"] == "allowlist"
        assert entry["response"]["headers"]["Server"] == "nginx/1.20.0"
        assert finding["evidence_refs"] == traffic
    rows = [run for asset in ledger.snapshot()["assets"]
            for run in asset["modules_run"]]
    assert len(rows) == 1
    assert rows[0]["module"] == "server_analysis" and rows[0]["action_kind"] == "get"
    assert rows[0]["status"] == "ok" and rows[0]["finding_count"] == 6


# ── the server_analysis gate extractor ───────────────────────────────────────

@resp_mock.activate
def test_the_gate_admits_banner_and_tech_findings(tmp_path):
    _mock_page()
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    findings = ServerAnalysisTool().run({"url": URL, "action_kind": "get"},
                                        _ctx(store))["findings"]

    assert finding_class(dict(findings[0], module="server_analysis")) == "server_analysis"
    for finding in findings:
        verdict = admit(dict(finding, module="server_analysis"), store, RUN)
        assert verdict.admitted is True, (finding["evidence"], verdict.reason)
        assert verdict.extractor == "server_analysis"
        assert verdict.verification_status_hint == "suspected"


@resp_mock.activate
def test_the_gate_refuses_claims_that_are_not_in_the_capture(tmp_path):
    _mock_page()
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    findings = ServerAnalysisTool().run({"url": URL, "action_kind": "get"},
                                        _ctx(store))["findings"]
    banner_ref = findings[0]["evidence_ref"]
    tech_ref = findings[-1]["evidence_ref"]

    def _admit(ref, evidence):
        return admit({"title": "x", "url": URL, "severity": "LOW",
                      "module": "server_analysis", "evidence": evidence,
                      "evidence_ref": ref}, store, RUN)

    wrong_value = _admit(banner_ref, "server: Server: Apache/2.4.1")
    missing_marker = _admit(tech_ref, "tech: marker=wp-admin/")

    assert wrong_value.admitted is False
    assert "does not match the claim" in wrong_value.reason
    assert missing_marker.admitted is False
    assert "does not appear in the captured body" in missing_marker.reason


def test_a_banner_header_not_kept_by_the_store_is_refused(tmp_path):
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    ref = store.record(step=1, method="GET", url=URL, response_status=200,
                       response_headers={"Server": "nginx/1.20.0"})

    verdict = admit({"title": "x", "url": URL, "severity": "LOW",
                     "module": "server_analysis",
                     "evidence": "server: X-Custom: nope", "evidence_ref": ref}, store, RUN)

    assert verdict.admitted is False
    assert "not on the response-header retention list" in verdict.reason


# ── executor integration ─────────────────────────────────────────────────────

class _Registry:
    """A one-tool registry double: the native ToolRegistry holds AWPTF modules."""

    def __init__(self, *tools):
        self._tools = {tool.name: tool for tool in tools}

    def names(self):
        return list(self._tools)

    def get(self, name):
        if name not in self._tools:
            raise KeyError(name)
        return self._tools[name]

    def __contains__(self, name):
        return name in self._tools

    def __len__(self):
        return len(self._tools)


@resp_mock.activate
def test_the_executor_runs_server_analysis_and_admits_findings_as_suspected(tmp_path):
    _mock_page()
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    coverage = CoverageLedger(RUN, output_dir=str(tmp_path))
    executor = Executor(
        run_id=RUN, registry=_Registry(ServerAnalysisTool()),
        budget=Budget(max_steps=5, max_tool_calls=5, max_wall_seconds=60,
                      max_llm_tokens=1000, tool_timeout_seconds=5.0),
        scope=[TARGET], evidence_store=store, coverage=coverage,
        session=requests.Session())
    step = PlanStep(step=1, tool="server_analysis",
                    inputs={"url": URL, "action_kind": "get"},
                    side_effect="read_only", rationale="recon", depends_on=[])

    record = executor.execute(step)

    assert len(resp_mock.calls) == 1
    assert record.status == "ok" and record.classification == "read_only"
    assert len(record.admitted_findings) == 6 and record.dropped_findings == []
    for finding in record.admitted_findings:
        assert finding["verification_status"] == "suspected"
        assert finding["verification_reason"].startswith("server_analysis extractor:")
        assert finding["module"] == "server_analysis"


# ── isolation ────────────────────────────────────────────────────────────────

def test_the_tool_is_not_registered_and_not_in_the_native_catalogue():
    with pytest.raises(ValueError):
        ToolRegistry([NAME])
    native = ToolRegistry(["headers"])
    assert NAME not in native.names()
    assert all(entry["tool"] != NAME for entry in tool_catalog(native))
    plan = {"steps": [{"step": 1, "tool": NAME,
                       "inputs": {"url": URL, "action_kind": "get"},
                       "side_effect": "read_only", "rationale": "recon",
                       "depends_on": []}]}
    with pytest.raises(PlanError, match="unknown or disabled tool"):
        plan_from_dict(plan, run_id=RUN, goal="g", seed=0, registry=native)
    accepted = plan_from_dict(plan, run_id=RUN, goal="g", seed=0,
                              registry=_Registry(ServerAnalysisTool()))
    assert accepted.steps[0].tool == NAME


def test_classify_action_and_plan_rows_for_server_analysis():
    assert TOOL_ACTION_KINDS[NAME] == ACTION_KINDS == ("get",)
    assert classify_action(NAME, "get", URL) == "read_only"
    assert classify_action(NAME, "post_form", URL) == "deny"
    assert classify_action(NAME, "get", TARGET + "/admin/") == "deny"


@pytest.mark.parametrize("inputs", [
    {"action_kind": "get"},
    {"url": "ftp://app.example.test/", "action_kind": "get"},
    {"url": URL, "action_kind": "lookup"},
    {"url": URL},
    "not-an-object",
])
def test_validate_inputs_rejects_bad_inputs(inputs):
    with pytest.raises(ValueError):
        ServerAnalysisTool().validate_inputs(inputs)


def test_the_frozen_marker_table_is_a_fixed_list():
    assert len(TECH_MARKERS) == 7
    assert all(isinstance(label, str) and tokens for label, tokens in TECH_MARKERS)
    assert NAME == "server_analysis"