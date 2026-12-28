"""Tests for agentic/tools/vuln_lookup_tool.py — offline CVE lookup (4c).

Covers: product (case-insensitive) / version (exact) matching, the finding shape,
one evidence entry per match, the ``vuln_lookup`` gate extractor (CVE id and
version verbatim in the recorded line — ``suspected`` only), **zero outbound
HTTP** (``responses`` asserts no calls), the ``vuln_db_not_configured`` paths and
that the tool is agentic-only.
"""
import ast
import json
import os
import sys

import pytest
import responses as resp_mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from agentic.anti_hallucination import admit, finding_class
from agentic.coverage import CoverageLedger
from agentic.evidence_store import EvidenceStore
from agentic.tools import vuln_lookup_tool
from agentic.tools.base_tool import ExecutionContext
from agentic.tools.vuln_lookup_tool import (ACTION_KINDS, ERROR_DB_NOT_CONFIGURED,
                                            MAX_MATCHES, VulnLookupTool)

RUN = "run-lookup"
TARGET = "https://app.example.test"
URL = TARGET + "/"

DB = {
    "version": 1,
    "entries": [
        {"product": "nginx", "versions": ["1.20.0", "1.21.0"],
         "cve_id": "CVE-2021-23017", "cvss_score": 9.8},
        {"product": "nginx", "versions": ["1.20.0"], "cve_id": "CVE-2021-23016",
         "cvss_score": 7.5},
        {"product": "apache httpd", "versions": ["2.4.51"], "cve_id": "CVE-2021-44790",
         "cvss_score": 9.8},
    ],
}


def _db(tmp_path, doc=None):
    """Write a local CVE database file and return its path."""
    path = tmp_path / "vuln_db.json"
    path.write_text(json.dumps(doc if doc is not None else DB), encoding="utf-8")
    return str(path)


def _ctx(store=None, *, coverage=None, session=None):
    return ExecutionContext(
        run_id=RUN, session=session, scope_list=[TARGET], evidence_store=store, step=1,
        action_kind="lookup", coverage=coverage, timeout=5, tool_timeout=5.0,
    )


def _inputs(**over):
    base = {"url": URL, "action_kind": "lookup", "product": "nginx", "version": "1.20.0"}
    base.update(over)
    return base


class _SpySession:
    """A session double that fails loudly if the tool touches it (no HTTP at all)."""

    def __getattr__(self, name):
        raise AssertionError(f"vuln_lookup must not use the run's session ({name})")


def test_a_match_yields_a_known_vulnerability_finding_with_no_network(tmp_path):
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    ledger = CoverageLedger(RUN, output_dir=str(tmp_path))
    tool = VulnLookupTool(vuln_db_path=_db(tmp_path))
    with resp_mock.RequestsMock(assert_all_requests_are_fired=False) as mock:

        result = tool.run(_inputs(), _ctx(store, coverage=ledger, session=_SpySession()))

        # NB: ``responses.CallList`` has no ``__eq__`` — compare ``len()`` or a list.
        seen = [(c.request.method, str(c.request.url)) for c in mock.calls]
        assert seen == [], f"vuln_lookup must make no HTTP request: {seen}"
    rows = [run for asset in ledger.snapshot()["assets"] for run in asset["modules_run"]]
    assert len(rows) == 1
    assert rows[0]["module"] == "vuln_lookup" and rows[0]["action_kind"] == "lookup"
    assert rows[0]["status"] == "ok" and rows[0]["finding_count"] == 2
    assert result["status"] == "ok" and result["error"] is None
    assert [f["cve_id"] for f in result["findings"]] == ["CVE-2021-23017",
                                                         "CVE-2021-23016"]
    first = result["findings"][0]
    assert first["type"] == "known_vulnerability"
    assert first["evidence"] == "lookup: CVE-2021-23017 matched 1.20.0"
    assert first["target"] == "app.example.test" and first["url"] == URL
    assert first["product"] == "nginx" and first["version"] == "1.20.0"
    assert first["cvss_score"] == 9.8 and first["severity"] == "CRITICAL"
    assert result["findings"][1]["severity"] == "HIGH"
    assert result["meta"]["matched"] == 2 and result["meta"]["truncated"] is False
    entry = store.get(first["evidence_ref"])
    assert entry["request"]["method"] == "LOOKUP"
    line = entry["response"]["body_excerpt"]
    assert "CVE-2021-23017" in line and "1.20.0" in line and "nginx" in line


@resp_mock.activate
def test_the_product_match_is_case_insensitive_and_the_version_is_exact(tmp_path):
    tool = VulnLookupTool(vuln_db_path=_db(tmp_path))

    upper = tool.run(_inputs(product="NGINX"), _ctx())
    prefix = tool.run(_inputs(version="1.20"), _ctx())
    other = tool.run(_inputs(product="apache httpd", version="2.4.51"), _ctx())
    none = tool.run(_inputs(version="1.99.0"), _ctx())

    assert [f["cve_id"] for f in upper["findings"]] == ["CVE-2021-23017",
                                                        "CVE-2021-23016"]
    assert prefix["status"] == "ok" and prefix["findings"] == [], "1.20 != 1.20.0"
    assert [f["cve_id"] for f in other["findings"]] == ["CVE-2021-44790"]
    assert none["status"] == "ok" and none["findings"] == []


@resp_mock.activate
def test_a_match_count_over_the_cap_is_truncated_and_flagged(tmp_path):
    entries = [{"product": "nginx", "versions": ["1.20.0"],
                "cve_id": f"CVE-2021-{i:05d}", "cvss_score": 5.0}
               for i in range(MAX_MATCHES + 5)]
    tool = VulnLookupTool(vuln_db_path=_db(tmp_path, {"version": 1, "entries": entries}))

    result = tool.run(_inputs(), _ctx())

    assert len(result["findings"]) == MAX_MATCHES
    assert result["meta"]["truncated"] is True


@pytest.mark.parametrize("doc", [
    {"version": 2, "entries": []},             # unsupported version
    {"entries": []},                           # no version
    {"version": 1, "entries": "nope"},         # entries not a list
    {"version": 1},                            # no entries
    ["not", "a", "mapping"],
])
def test_a_malformed_database_is_vuln_db_not_configured(tmp_path, doc):
    tool = VulnLookupTool(vuln_db_path=_db(tmp_path, doc))

    result = tool.run(_inputs(), _ctx())

    assert result["status"] == "error" and result["error"] == ERROR_DB_NOT_CONFIGURED
    assert result["findings"] == []


def test_an_unset_or_missing_database_path_is_vuln_db_not_configured(tmp_path):
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not json", encoding="utf-8")
    with resp_mock.RequestsMock(assert_all_requests_are_fired=False) as mock:
        results = [
            VulnLookupTool().run(_inputs(), _ctx(session=_SpySession())),
            VulnLookupTool(vuln_db_path=str(tmp_path / "absent.json")).run(
                _inputs(), _ctx(session=_SpySession())),
            VulnLookupTool(vuln_db_path=str(bad_json)).run(
                _inputs(), _ctx(session=_SpySession())),
        ]
        assert len(mock.calls) == 0, "no HTTP request at all on the error paths"

    for result in results:
        assert result["status"] == "error"
        assert result["error"] == ERROR_DB_NOT_CONFIGURED
        assert result["findings"] == []


def test_the_tool_source_imports_no_network_library():
    source = open(vuln_lookup_tool.__file__, encoding="utf-8").read()
    modules = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
    roots = {module.split(".")[0] for module in modules}
    assert not (roots & {"requests", "socket", "http", "urllib3", "httpx", "aiohttp"})
    assert "urllib.parse" in modules, "only the URL parser is imported"
    assert "ctx.session" not in source, "the run's HTTP session is never touched"
    assert ACTION_KINDS == ("lookup",)


# ── the vuln_lookup gate extractor (suspected only) ──────────────────────────

def test_the_gate_admits_a_match_as_suspected_and_never_confirmed(tmp_path):
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    findings = VulnLookupTool(vuln_db_path=_db(tmp_path)).run(
        _inputs(), _ctx(store))["findings"]

    finding = dict(findings[0], module="vuln_lookup")
    assert finding_class(finding) == "vuln_lookup"
    verdict = admit(finding, store, RUN)

    assert verdict.admitted is True and verdict.extractor == "vuln_lookup"
    assert verdict.verification_status_hint == "suspected"
    assert verdict.verification_status_hint != "confirmed"


def test_the_gate_refuses_a_cve_or_version_not_in_the_recorded_line(tmp_path):
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    ref = VulnLookupTool(vuln_db_path=_db(tmp_path)).run(
        _inputs(), _ctx(store))["findings"][0]["evidence_ref"]

    def _admit(evidence):
        return admit({"title": "x", "url": URL, "severity": "HIGH",
                      "module": "vuln_lookup", "evidence": evidence,
                      "evidence_ref": ref}, store, RUN)

    other_cve = _admit("lookup: CVE-2021-99999 matched 1.20.0")
    other_version = _admit("lookup: CVE-2021-23017 matched 1.21.0")
    short_version = _admit("lookup: CVE-2021-23017 matched 1.20")

    assert other_cve.admitted is False and "does not appear in the recorded" in other_cve.reason
    assert other_version.admitted is False
    assert short_version.admitted is False, "1.20 must not match inside 1.20.0"


def test_a_lookup_entry_without_output_is_refused(tmp_path):
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    ref = store.record(step=1, method="LOOKUP", url=URL, response_body="")

    verdict = admit({"title": "x", "url": URL, "severity": "HIGH",
                     "module": "vuln_lookup",
                     "evidence": "lookup: CVE-2021-23017 matched 1.20.0",
                     "evidence_ref": ref}, store, RUN)

    assert verdict.admitted is False
    assert "no lookup output recorded" in verdict.reason


# ── isolation ────────────────────────────────────────────────────────────────

def test_the_tool_is_not_registered_and_not_in_the_native_catalogue():
    from agentic.plan import TOOL_ACTION_KINDS, PlanError, plan_from_dict, tool_catalog
    from agentic.tool_registry import ToolRegistry

    with pytest.raises(ValueError):
        ToolRegistry(["vuln_lookup"])
    native = ToolRegistry(["headers"])
    assert all(entry["tool"] != "vuln_lookup" for entry in tool_catalog(native))
    plan = {"steps": [{"step": 1, "tool": "vuln_lookup",
                       "inputs": _inputs(), "side_effect": "read_only",
                       "rationale": "lookup", "depends_on": []}]}
    with pytest.raises(PlanError, match="unknown or disabled tool"):
        plan_from_dict(plan, run_id=RUN, goal="g", seed=0, registry=native)
    assert TOOL_ACTION_KINDS["vuln_lookup"] == ACTION_KINDS


def test_classify_action_marks_lookup_read_only():
    from agentic.classify_action import classify_action

    assert classify_action("vuln_lookup", "lookup", URL) == "read_only"
    assert classify_action("vuln_lookup", "post_form", URL) == "deny"
    assert classify_action("vuln_lookup", "lookup", TARGET + "/admin/") == "deny"


@pytest.mark.parametrize("inputs", [
    {"action_kind": "lookup", "product": "nginx", "version": "1.20.0"},
    {"url": URL, "action_kind": "lookup", "version": "1.20.0"},
    {"url": URL, "action_kind": "lookup", "product": "nginx"},
    {"url": URL, "action_kind": "lookup", "product": "", "version": "1.20.0"},
    {"url": URL, "action_kind": "get", "product": "nginx", "version": "1.20.0"},
    {"url": "ftp://app.example.test/", "action_kind": "lookup", "product": "nginx",
     "version": "1.20.0"},
])
def test_validate_inputs_rejects_bad_inputs(inputs):
    with pytest.raises(ValueError):
        VulnLookupTool().validate_inputs(inputs)