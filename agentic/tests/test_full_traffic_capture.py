"""Tests for H.4 — full-traffic capture per tool call (awptf_scan_tool).

docs/AGENTIC_DESIGN.md §H.4: every request/response exchange of a tool call is
captured in the evidence store (not only the one behind a finding); clones of
the session inherit the recorder; the extra ids are additive
(``finding["evidence_refs"]``, ``ToolResult.meta["traffic_refs"]``, coverage
ledger) while ``ToolResult.requests`` keeps its Phase 1 meaning.
"""
import json
import os
import re
import sys

import responses as resp_mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from agentic.coverage import CoverageLedger
from agentic.evidence_store import EvidenceStore
from agentic.tools.awptf_scan_tool import MODULE_SPECS, AwptfScanTool, _body_text
from agentic.tools.base_tool import ExecutionContext
from core import scanner_engine
import requests

TARGET = "http://testapp.local"
_ANY = re.compile(r"http://testapp\.local.*")


class _MultiModule:
    """Makes three requests and reports one finding (only the last is 'its' response)."""

    def __init__(self, session, target_url, verbose=False, timeout=5, delay=0.0):
        self.session = session
        self.target = target_url

    def scan(self):
        self.session.get(self.target + "/one")
        self.session.get(self.target + "/two")
        self.session.post(self.target + "/three", data="password=hunter2&x=1")
        return [{"type": "demo", "title": "demo finding", "url": self.target,
                 "severity": "LOW", "response_status": 200,
                 "response_body_excerpt": "ok"}]


class _CloneModule:
    """Clones the session first, like api_scanner / broken_auth_scanner do."""

    def __init__(self, session, target_url, verbose=False, timeout=5, delay=0.0):
        self.session = session
        self.target = target_url

    def scan(self):
        clone = scanner_engine.clone_session(self.session)
        clone.get(self.target + "/via-clone")
        return []


class _BoomModule:
    def __init__(self, session, target_url, verbose=False, timeout=5, delay=0.0):
        self.session = session
        self.target = target_url

    def scan(self):
        self.session.get(self.target + "/before-boom")
        raise RuntimeError("module exploded")


def _tool(monkeypatch, name, cls):
    monkeypatch.setitem(MODULE_SPECS, name, {"cls": cls, "side_effect": "read_only"})
    return AwptfScanTool(name)


def _ctx(scope=None, store=None, coverage=None, action_kind="", step=2):
    return ExecutionContext(
        run_id="run-test", session=requests.Session(),
        scope_list=scope if scope is not None else [TARGET],
        evidence_store=store, timeout=5, step=step,
        coverage=coverage, action_kind=action_kind,
    )


@resp_mock.activate
def test_multi_request_module_captures_every_exchange(tmp_path, monkeypatch):
    resp_mock.add(resp_mock.GET, _ANY, status=200, body="ok")
    resp_mock.add(resp_mock.POST, _ANY, status=200, body="ok")
    tool = _tool(monkeypatch, "multi", _MultiModule)
    store = EvidenceStore("run-test", output_dir=str(tmp_path))

    result = tool.run({"url": TARGET}, _ctx(store=store))

    assert result["status"] == "ok"
    traffic = result["meta"]["traffic_refs"]
    assert len(traffic) == 3
    for eid in traffic:
        assert eid in store.ids()
    assert [store.get(eid)["request"]["url"] for eid in traffic] == [
        TARGET + "/one", TARGET + "/two", TARGET + "/three"]
    assert [store.get(eid)["request"]["method"] for eid in traffic] == ["GET", "GET", "POST"]
    assert [store.get(eid)["response"]["status"] for eid in traffic] == [200, 200, 200]


@resp_mock.activate
def test_traffic_refs_are_additive_to_the_finding_context(tmp_path, monkeypatch):
    resp_mock.add(resp_mock.GET, _ANY, status=200, body="ok")
    resp_mock.add(resp_mock.POST, _ANY, status=200, body="ok")
    tool = _tool(monkeypatch, "multi", _MultiModule)
    store = EvidenceStore("run-test", output_dir=str(tmp_path))

    result = tool.run({"url": TARGET}, _ctx(store=store))

    finding = result["findings"][0]
    # attach_response_context's own record is unchanged ...
    assert finding["evidence_ref"] in store.ids()
    # ... and the full-traffic ids are attached to the same finding
    assert finding["evidence_refs"] == result["meta"]["traffic_refs"]
    # ToolResult.requests keeps the Phase 1 meaning: the finding evidence refs
    assert result["requests"] == [finding["evidence_ref"]]


@resp_mock.activate
def test_the_finding_carries_an_allowlist_entry_and_complete_traffic_entries(
        tmp_path, monkeypatch):
    """§I.1/§I.2: the per-finding record is an allowlist capture, traffic refs complete."""
    resp_mock.add(resp_mock.GET, _ANY, status=200, body="ok",
                  headers={"X-Frame-Options": "DENY", "Set-Cookie": "session=xyz"})
    resp_mock.add(resp_mock.POST, _ANY, status=200, body="ok")
    tool = _tool(monkeypatch, "multi", _MultiModule)
    store = EvidenceStore("run-test", output_dir=str(tmp_path))

    result = tool.run({"url": TARGET}, _ctx(store=store))

    finding = result["findings"][0]
    per_finding = store.get(finding["evidence_ref"])
    assert per_finding["response"]["headers_scope"] == "allowlist"
    assert "X-Frame-Options" not in per_finding["response"]["headers"]
    assert finding["evidence_refs"] == result["meta"]["traffic_refs"]
    for eid in finding["evidence_refs"]:
        assert store.get(eid)["response"]["headers_scope"] == "complete"
    captured = store.get(finding["evidence_refs"][0])["response"]["headers"]
    assert captured["X-Frame-Options"] == "DENY"
    assert "Set-Cookie" not in captured


@resp_mock.activate
def test_every_captured_exchange_is_redacted(tmp_path, monkeypatch):
    resp_mock.add(resp_mock.GET, _ANY, status=200, body="token=SUPERSECRET")
    resp_mock.add(resp_mock.POST, _ANY, status=200,
                  body="Authorization: Bearer abc.def.ghi")
    tool = _tool(monkeypatch, "multi", _MultiModule)
    store = EvidenceStore("run-test", output_dir=str(tmp_path))

    result = tool.run({"url": TARGET}, _ctx(store=store))

    traffic = result["meta"]["traffic_refs"]
    for eid in traffic:
        raw = json.dumps(store.get(eid))
        assert "SUPERSECRET" not in raw and "abc.def.ghi" not in raw
    assert "hunter2" not in json.dumps(store.get(traffic[2]))   # POST body scrubbed
    assert "[REDACTED]" in store.get(traffic[0])["response"]["body_excerpt"]


@resp_mock.activate
def test_clone_session_traffic_is_captured_and_the_patch_is_restored(tmp_path, monkeypatch):
    resp_mock.add(resp_mock.GET, _ANY, status=200, body="ok")
    tool = _tool(monkeypatch, "clone", _CloneModule)
    store = EvidenceStore("run-test", output_dir=str(tmp_path))
    original = scanner_engine.clone_session

    result = tool.run({"url": TARGET}, _ctx(store=store))

    assert result["status"] == "ok"
    traffic = result["meta"]["traffic_refs"]
    assert len(traffic) == 1
    assert store.get(traffic[0])["request"]["url"] == TARGET + "/via-clone"
    assert scanner_engine.clone_session is original       # restored in finally


@resp_mock.activate
def test_clone_session_is_restored_even_when_the_module_raises(tmp_path, monkeypatch):
    resp_mock.add(resp_mock.GET, _ANY, status=200, body="ok")
    tool = _tool(monkeypatch, "boom", _BoomModule)
    store = EvidenceStore("run-test", output_dir=str(tmp_path))
    original = scanner_engine.clone_session

    result = tool.run({"url": TARGET}, _ctx(store=store))

    assert result["status"] == "error" and "module exploded" in result["error"]
    assert scanner_engine.clone_session is original
    assert len(store.ids()) == 1                          # the exchange before the raise


def test_no_evidence_store_means_no_capture(tmp_path, monkeypatch):
    tool = _tool(monkeypatch, "multi", _MultiModule)
    result = tool.run({"url": TARGET}, _ctx(store=None, scope=["http://other.local"]))
    assert result["status"] == "skipped"
    assert "traffic_refs" not in result["meta"]


# ── coverage ledger wiring (§H.1) ────────────────────────────────────────────

@resp_mock.activate
def test_coverage_ledger_records_the_tool_call(tmp_path, monkeypatch):
    resp_mock.add(resp_mock.GET, _ANY, status=200, body="ok")
    resp_mock.add(resp_mock.POST, _ANY, status=200, body="ok")
    tool = _tool(monkeypatch, "multi", _MultiModule)
    store = EvidenceStore("run-test", output_dir=str(tmp_path))
    ledger = CoverageLedger("run-test", output_dir=str(tmp_path))

    result = tool.run({"url": TARGET, "parameter": "id"},
                      _ctx(store=store, coverage=ledger, action_kind="get"))

    doc = json.loads((tmp_path / ".agentic" / "coverage" / "run-test.json")
                     .read_text(encoding="utf-8"))
    assert len(doc["assets"]) == 1
    asset = doc["assets"][0]
    assert asset["url"] == TARGET and asset["endpoint"] == "/" and asset["parameter"] == "id"
    run = asset["modules_run"][0]
    assert run["module"] == "multi" and run["action_kind"] == "get"
    assert run["status"] == "ok" and run["finding_count"] == 1
    assert run["evidence_refs"] == result["meta"]["traffic_refs"] + result["requests"]


@resp_mock.activate
def test_coverage_ledger_records_skipped_and_error_calls(tmp_path, monkeypatch):
    ledger = CoverageLedger("run-test", output_dir=str(tmp_path))
    tool = _tool(monkeypatch, "multi", _MultiModule)

    skipped = tool.run({"url": TARGET},
                       _ctx(scope=["http://other.local"], coverage=ledger))
    assert skipped["status"] == "skipped"
    asset = ledger.asset(TARGET, endpoint="/")
    assert asset["modules_run"][-1]["status"] == "skipped"
    assert asset["modules_run"][-1]["evidence_refs"] == []

    boom = _tool(monkeypatch, "boom", _BoomModule)
    with resp_mock.RequestsMock() as rsps:
        rsps.add(resp_mock.GET, _ANY, status=200, body="ok")
        errored = boom.run({"url": TARGET}, _ctx(coverage=ledger))
    assert errored["status"] == "error"
    assert ledger.asset(TARGET, endpoint="/")["modules_run"][-1]["status"] == "error"


def test_body_text_renders_str_bytes_and_dicts():
    assert _body_text(None) is None
    assert _body_text("a=1") == "a=1"
    assert _body_text(b"a=1") == "a=1"
    assert _body_text({"a": 1}) == '{"a": 1}'
