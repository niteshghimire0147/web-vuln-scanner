"""Tests for agentic/tools/awptf_scan_tool.py using mocked HTTP.

Verifies: a wrapped module returns a well-formed ToolResult; findings are tagged
source="agentic" with run id / step / evidence_ref; evidence is registered; an
out-of-scope target is skipped with no requests; bad inputs raise.
"""
import os
import re
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import pytest
import requests
import responses as resp_mock

from agentic.evidence_store import EvidenceStore
from agentic.tools.awptf_scan_tool import AwptfScanTool
from agentic.tools.base_tool import ExecutionContext

TARGET = "http://testapp.local"
_ANY = re.compile(r"http://testapp\.local.*")


def _ctx(scope=None, store=None, allow_hosts=None, block_hosts=None):
    return ExecutionContext(
        run_id="run-test",
        session=requests.Session(),
        scope_list=scope if scope is not None else [TARGET],
        evidence_store=store,
        timeout=5,
        step=3,
        allow_hosts=allow_hosts,
        block_hosts=block_hosts,
    )


def _result_is_well_formed(result):
    assert set(result.keys()) == {"findings", "requests", "status", "error", "meta"}
    assert isinstance(result["findings"], list)
    assert isinstance(result["requests"], list)
    assert result["status"] in ("ok", "error", "skipped", "needs_approval")


@resp_mock.activate
def test_headers_tool_ok_and_tags_findings(tmp_path):
    resp_mock.add(resp_mock.GET, _ANY, body="<html>hi</html>",
                  status=200, content_type="text/html")
    store = EvidenceStore("run-test", output_dir=str(tmp_path))
    tool = AwptfScanTool("headers")
    result = tool.run({"url": TARGET}, _ctx(store=store))

    _result_is_well_formed(result)
    assert result["status"] == "ok"
    assert result["findings"], "missing-header findings expected on a plain HTTP response"
    for f in result["findings"]:
        assert f["source"] == "agentic"
        assert f["agentic_run_id"] == "run-test"
        assert f["agentic_step"] == 3
        assert f["evidence_ref"] in store.ids()
    assert len(result["requests"]) == len(result["findings"])
    assert tool.side_effect == "read_only"


@resp_mock.activate
def test_out_of_scope_is_skipped_with_no_requests():
    # No responses registered: if the tool tried to request, it would error.
    tool = AwptfScanTool("headers")
    result = tool.run({"url": TARGET}, _ctx(scope=["http://other.local"]))
    _result_is_well_formed(result)
    assert result["status"] == "skipped"
    assert result["requests"] == []
    assert result["findings"] == []
    assert result["meta"].get("reason") == "out_of_scope"


def test_validate_inputs_rejects_missing_url():
    tool = AwptfScanTool("headers")
    with pytest.raises(ValueError):
        tool.validate_inputs({})
    with pytest.raises(ValueError):
        tool.validate_inputs({"url": 123})


def test_unknown_module_rejected():
    with pytest.raises(ValueError):
        AwptfScanTool("nope")


@resp_mock.activate
def test_runs_without_evidence_store():
    resp_mock.add(resp_mock.GET, _ANY, body="<html>hi</html>", status=200)
    tool = AwptfScanTool("headers")
    result = tool.run({"url": TARGET}, _ctx(store=None))
    _result_is_well_formed(result)
    assert result["status"] == "ok"
    assert result["requests"] == []          # nothing recorded without a store
    for f in result["findings"]:
        assert "evidence_ref" not in f


# ── H.3 per-task host policy (block -> allow -> scope) ───────────────────────

@resp_mock.activate
def test_blocked_in_scope_host_is_skipped_before_any_request():
    # No responses registered: a request would error, so this proves none is made.
    tool = AwptfScanTool("headers")
    result = tool.run({"url": TARGET}, _ctx(block_hosts=["testapp.local"]))
    _result_is_well_formed(result)
    assert result["status"] == "skipped"
    assert result["meta"].get("reason") == "host_blocked"
    assert result["requests"] == [] and result["findings"] == []


@resp_mock.activate
def test_default_block_list_applies_to_the_tool_target():
    target = "https://www.whitehouse.gov/"
    tool = AwptfScanTool("headers")
    result = tool.run({"url": target}, _ctx(scope=[target]))
    assert result["status"] == "skipped"
    assert result["meta"].get("reason") == "host_blocked"


@resp_mock.activate
def test_allow_hosts_must_include_the_target():
    tool = AwptfScanTool("headers")
    result = tool.run({"url": TARGET}, _ctx(allow_hosts=["other.local"]))
    _result_is_well_formed(result)
    assert result["status"] == "skipped"
    assert result["meta"].get("reason") == "host_not_allowed"
    assert result["requests"] == []


@resp_mock.activate
def test_allow_hosts_matching_the_target_runs():
    resp_mock.add(resp_mock.GET, _ANY, body="<html>hi</html>", status=200)
    tool = AwptfScanTool("headers")
    result = tool.run({"url": TARGET}, _ctx(allow_hosts=["testapp.local"]))
    assert result["status"] == "ok"


@resp_mock.activate
def test_explicit_empty_block_list_lets_the_target_run():
    resp_mock.add(resp_mock.GET, _ANY, body="<html>hi</html>", status=200)
    tool = AwptfScanTool("headers")
    result = tool.run({"url": TARGET}, _ctx(block_hosts=[]))
    assert result["status"] == "ok"


@resp_mock.activate
def test_block_list_wins_over_allow_list():
    tool = AwptfScanTool("headers")
    result = tool.run({"url": TARGET},
                      _ctx(allow_hosts=["testapp.local"], block_hosts=["testapp.local"]))
    assert result["status"] == "skipped"
    assert result["meta"].get("reason") == "host_blocked"
