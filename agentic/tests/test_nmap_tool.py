"""Tests for agentic/tools/nmap_tool.py — the read-only nmap tool (Batch 4b-1).

Covers: argv is a list and never a shell (no ``shell=True``, no ``shlex``),
scope = exactly one host (CIDR / ranges / lists / wildcards / option-looking
hosts rejected), the frozen safe-category NSE allow-list (no vuln / exploit /
brute / dos / intrusive script), missing binary -> ``nmap_not_installed`` without
raising, XML parsing into open_port / service_version / nmap_script findings,
one bounded, redacted evidence capture per finding, the ``nmap`` gate extractor,
and that the tool is not registered, not in the catalogue and never part of a
native registry.
"""
import ast
import os
import sys

import pytest
import requests

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from agentic import anti_hallucination
from agentic.anti_hallucination import admit, finding_class
from agentic.budget import Budget
from agentic.classify_action import classify_action
from agentic.coverage import CoverageLedger
from agentic.evidence_store import EvidenceStore
from agentic.executor import Executor
from agentic.plan import PlanError, PlanStep, plan_from_dict, tool_catalog
from agentic.tool_registry import ToolRegistry
from agentic.tools import nmap_tool
from agentic.tools.base_tool import ExecutionContext
from agentic.tools.nmap_tool import ACTION_KINDS, SAFE_SCRIPTS, NmapTool

RUN = "run-nmap"
TARGET = "https://scanme.example"
URL = TARGET + "/"

SCAN_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -oX - -sT -Pn 127.0.0.1">
  <host starttime="1700000000" endtime="1700000001">
    <status state="up" reason="user-set"/>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <hostnames><hostname name="localhost" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="nginx" version="1.20.0" method="probed"/>
        <script id="http-title" output="Welcome to nginx!"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="closed" reason="reset"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack"/>
        <service name="ssl/https" method="table"/>
      </port>
    </ports>
    <hostscript>
      <script id="smb-os-discovery" output="OS: Linux 5.15"/>
    </hostscript>
  </host>
</nmaprun>
"""


class _Proc:
    """A ``subprocess.CompletedProcess`` stand-in."""

    def __init__(self, stdout="", returncode=0, stderr=""):
        self.stdout = stdout
        self.returncode = returncode
        self.stderr = stderr


def _ctx(store=None, *, action_kind="port_scan", tool_timeout=5.0, step=1):
    return ExecutionContext(
        run_id=RUN, session=requests.Session(), scope_list=[TARGET],
        evidence_store=store, step=step, action_kind=action_kind,
        coverage=None, tool_timeout=tool_timeout,
    )


def _fake_run(monkeypatch, proc=None, *, exc=None):
    """Replace ``subprocess.run`` inside the tool; return the list of calls."""
    calls = []

    def fake(argv, **kwargs):
        calls.append({"argv": argv, "kwargs": kwargs})
        if exc is not None:
            raise exc
        return proc if proc is not None else _Proc(SCAN_XML)

    monkeypatch.setattr(nmap_tool.subprocess, "run", fake)
    return calls


# ── argv: a list, never a shell ──────────────────────────────────────────────

def test_port_scan_argv_is_a_list_and_never_a_shell(monkeypatch):
    calls = _fake_run(monkeypatch)
    tool = NmapTool(nmap_path="nmap")

    result = tool.run({"url": URL, "action_kind": "port_scan"}, _ctx())

    assert result["status"] == "ok"
    call = calls[0]
    argv = call["argv"]
    assert isinstance(argv, list) and all(isinstance(a, str) for a in argv)
    assert argv == ["nmap", "-oX", "-", "-sT", "-Pn", "scanme.example"]
    assert call["kwargs"].get("shell") in (None, False)
    assert call["kwargs"]["timeout"] == 5.0, "the per-call timeout reaches the child"


def test_version_scan_adds_sv_and_safe_script_passes_only_the_frozen_list(monkeypatch):
    calls = _fake_run(monkeypatch)
    tool = NmapTool(nmap_path="nmap")

    tool.run({"url": URL, "action_kind": "version_scan"}, _ctx())
    tool.run({"url": URL, "action_kind": "safe_script"}, _ctx())

    assert "-sV" in calls[0]["argv"] and calls[0]["argv"][-1] == "scanme.example"
    script_argv = calls[1]["argv"]
    assert script_argv[-3:] == ["--script", ",".join(SAFE_SCRIPTS), "scanme.example"]
    assert script_argv.count("--script") == 1


def test_the_safe_script_allow_list_is_the_frozen_safe_set():
    assert SAFE_SCRIPTS == (
        "http-title", "http-headers", "http-server-header", "http-date", "banner",
        "ssl-cert", "ssl-enum-ciphers", "ssl-dh-params", "ssh-hostkey",
        "ssh2-enum-algos", "smb-os-discovery", "nbstat",
    )
    assert len(SAFE_SCRIPTS) == 12 and len(set(SAFE_SCRIPTS)) == 12
    for script in SAFE_SCRIPTS:
        for word in nmap_tool.FORBIDDEN_SCRIPT_WORDS:
            assert word not in script.lower(), f"{script!r} contains {word!r}"


def test_the_tool_source_never_uses_a_shell_and_imports_no_llm():
    source = open(nmap_tool.__file__, encoding="utf-8").read()
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for keyword in node.keywords:
                if keyword.arg == "shell":
                    assert isinstance(keyword.value, ast.Constant)
                    assert keyword.value.value is not True
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [getattr(alias, "name", "") for alias in node.names]
            module = getattr(node, "module", "") or ""
            for banned in ("shlex", "llm_client", "planner", "evaluator",
                           "orchestrator"):
                assert banned not in module
                assert all(banned not in name for name in names)
    assert "shell=True" not in source


# ── scope = exactly one host ─────────────────────────────────────────────────

def test_validate_inputs_accepts_one_host_per_action_kind():
    tool = NmapTool()
    for action_kind in ACTION_KINDS:
        tool.validate_inputs({"url": URL, "action_kind": action_kind})
    tool.validate_inputs({"url": "http://127.0.0.1:8080/x", "action_kind": "port_scan"})
    tool.validate_inputs({"url": "https://[2001:db8::1]/", "action_kind": "port_scan"})


@pytest.mark.parametrize("url", [
    "https://10.0.0.0/24",                       # CIDR
    "https://10.0.0.1-10.0.0.5/",                # IP range
    "https://192.168.0.1-254/",                  # IP range, last octet
    "https://a.example,b.example/",              # host list
    "https://*.example.com/",                    # wildcard
    "https://-oN/tmp/out/",                      # option-looking host
    "https://user:pass@example.com/",            # credentials in the URL
    "ftp://example.com/",                        # not http(s)
    "not a url",
    "",
    None,
])
def test_validate_inputs_rejects_anything_but_one_http_host(url):
    with pytest.raises(ValueError):
        NmapTool().validate_inputs({"url": url, "action_kind": "port_scan"})


@pytest.mark.parametrize("inputs", [
    {"url": URL},
    {"url": URL, "action_kind": "vuln_scan"},
    {"url": URL, "action_kind": "post_form"},
    {"url": URL, "action_kind": "port_scan", "target": "other.example"},
    {"url": URL, "action_kind": "port_scan", "host": "10.0.0.9"},
])
def test_validate_inputs_rejects_bad_action_kinds_and_mismatched_hosts(inputs):
    with pytest.raises(ValueError):
        NmapTool().validate_inputs(inputs)


def test_a_mismatched_host_input_is_accepted_when_it_is_the_url_host():
    NmapTool().validate_inputs({"url": URL, "action_kind": "port_scan",
                                "target": "scanme.example"})


# ── failure paths: never raise, always a well-formed error result ────────────

def test_a_missing_binary_is_an_error_result_and_never_raises(tmp_path):
    tool = NmapTool(nmap_path="definitely-not-an-nmap-binary-4b1")

    result = tool.run({"url": URL, "action_kind": "port_scan"}, _ctx())

    assert result["status"] == "error"
    assert result["error"] == "nmap_not_installed"
    assert result["findings"] == [] and result["requests"] == []
    assert result["meta"]["host"] == "scanme.example"


def test_a_timeout_is_reported_as_nmap_timeout(monkeypatch):
    import subprocess

    _fake_run(monkeypatch, exc=subprocess.TimeoutExpired(cmd="nmap", timeout=5.0))

    result = NmapTool().run({"url": URL, "action_kind": "port_scan"}, _ctx())

    assert result["status"] == "error" and result["error"] == "nmap_timeout"
    assert result["findings"] == []


@pytest.mark.parametrize("stdout", ["", "not xml at all", "<nmaprun></wrong>",
                                    "<other/>"])
def test_unparsable_output_is_an_error_and_never_raises(monkeypatch, stdout):
    _fake_run(monkeypatch, proc=_Proc(stdout=stdout, returncode=1, stderr="boom"))

    result = NmapTool().run({"url": URL, "action_kind": "port_scan"}, _ctx())

    assert result["status"] == "error" and result["error"] == "nmap_failed"
    assert result["findings"] == []


# ── XML parse → findings ─────────────────────────────────────────────────────

def test_xml_is_parsed_into_open_port_service_and_script_findings(monkeypatch):
    _fake_run(monkeypatch)

    result = NmapTool().run({"url": URL, "action_kind": "safe_script"}, _ctx())

    findings = result["findings"]
    assert [f["type"] for f in findings] == [
        "open_port", "service_version", "nmap_script", "open_port", "nmap_script"]
    assert [f["evidence"] for f in findings] == [
        "nmap: 127.0.0.1 80/tcp open",
        "nmap: 127.0.0.1 80/tcp open nginx 1.20.0",
        "nmap: 127.0.0.1 80/tcp open script http-title",
        "nmap: 127.0.0.1 443/tcp open",
        "nmap: 127.0.0.1 host script smb-os-discovery",
    ]
    assert all(f["target"] == "127.0.0.1" and f["url"] == URL for f in findings)
    assert all(f["module"] if "module" in f else True for f in findings)
    assert findings[0]["port"] == "80" and findings[0]["protocol"] == "tcp"
    assert findings[1]["product"] == "nginx" and findings[1]["version"] == "1.20.0"
    assert findings[2]["script"] == "http-title"
    assert "22/tcp" not in " ".join(f["evidence"] for f in findings), "closed port skipped"
    assert all(f["cwe_id"] == "" for f in findings)
    assert findings[0]["source"] == "agentic" and findings[0]["agentic_step"] == 1


# ── one bounded, redacted evidence capture per finding ───────────────────────

def test_each_finding_gets_its_own_bounded_redacted_capture(tmp_path, monkeypatch):
    secret_xml = SCAN_XML.replace("Welcome to nginx!",
                                  "key AKIAIOSFODNN7EXAMPLE here")
    _fake_run(monkeypatch, proc=_Proc(stdout=secret_xml))
    store = EvidenceStore(RUN, output_dir=str(tmp_path))

    result = NmapTool().run({"url": URL, "action_kind": "safe_script"},
                            _ctx(store, action_kind="safe_script"))

    findings = result["findings"]
    refs = [f["evidence_ref"] for f in findings]
    assert all(refs) and len(set(refs)) == len(refs) == len(findings)
    assert result["requests"] == refs, "every capture is listed in ToolResult.requests"
    for ref in refs:
        entry = store.get(ref)
        assert entry["run_id"] == RUN and entry["request"]["method"] == "NMAP"
        assert entry["request"]["url"] == URL
        capture = entry["response"]["body_excerpt"]
        assert len(capture) <= 512, "the capture fits the store's excerpt cap"
        assert capture.startswith("<nmap_host>")
    script_capture = store.get(findings[2]["evidence_ref"])["response"]["body_excerpt"]
    assert "AKIAIOSFODNN7EXAMPLE" not in script_capture, "secrets are redacted"
    assert "REDACTED" in script_capture
    assert 'portid="80"' in store.get(findings[0]["evidence_ref"])["response"][
        "body_excerpt"]


def test_a_finding_without_an_evidence_store_carries_no_ref(monkeypatch):
    _fake_run(monkeypatch)

    result = NmapTool().run({"url": URL, "action_kind": "port_scan"}, _ctx(None))

    assert result["status"] == "ok" and len(result["findings"]) == 5
    assert all("evidence_ref" not in f for f in result["findings"])
    assert result["requests"] == []


# ── the nmap gate extractor ──────────────────────────────────────────────────

def _admit_nmap(store, ref, evidence, **extra):
    finding = {"title": "Open port", "url": URL, "severity": "INFO", "module": "nmap",
               "evidence": evidence, "evidence_ref": ref}
    finding.update(extra)
    return admit(finding, store, RUN)


def test_the_gate_admits_nmap_claims_that_match_the_capture(tmp_path, monkeypatch):
    _fake_run(monkeypatch)
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    result = NmapTool().run({"url": URL, "action_kind": "safe_script"}, _ctx(store))
    findings = result["findings"]

    assert finding_class(dict(findings[0], module="nmap")) == "nmap"
    for finding in findings:
        verdict = admit(dict(finding, module="nmap"), store, RUN)
        assert verdict.admitted is True, (finding["evidence"], verdict.reason)
        assert verdict.extractor == "nmap"
        assert verdict.verification_status_hint == "suspected"
        assert verdict.evidence_ref == finding["evidence_ref"]


def test_the_gate_refuses_nmap_claims_that_are_not_in_the_capture(tmp_path, monkeypatch):
    _fake_run(monkeypatch)
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    capture = NmapTool().run({"url": URL, "action_kind": "safe_script"},
                             _ctx(store))["findings"][1]["evidence_ref"]

    cases = {
        "nmap: 127.0.0.1 8080/tcp open nginx 1.20.0": "port 8080/tcp is not in the nmap capture",
        "nmap: 127.0.0.1 22/tcp open": "port 22/tcp is not in the nmap capture",
        "nmap: 127.0.0.1 80/udp open": "port 80/udp is not in the nmap capture",
        "nmap: 127.0.0.1 80/tcp open Apache 2.4.51": "does not match the captured",
        "nmap: 10.0.0.9 80/tcp open": "is not a host of the nmap capture",
        "nmap: 127.0.0.1 443/tcp open nginx": "port 443/tcp is not in the nmap capture",
        "nmap: 127.0.0.1 80/tcp open script vhosts": "script 'vhosts' is not in",
    }
    for evidence, expected in cases.items():
        verdict = _admit_nmap(store, capture, evidence)
        assert verdict.admitted is False, evidence
        assert verdict.extractor == "nmap"
        assert expected in verdict.reason
        assert verdict.verification_status_hint == "unverified"


def test_a_port_that_is_not_open_in_the_capture_is_refused(tmp_path):
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    ref = store.record(
        step=1, method="NMAP", url=URL,
        response_body='<nmap_host><address addr="127.0.0.1" addrtype="ipv4" />'
                      '<port protocol="tcp" portid="22"><state state="closed" />'
                      "</port></nmap_host>")

    verdict = _admit_nmap(store, ref, "nmap: 127.0.0.1 22/tcp open")

    assert verdict.admitted is False
    assert "port 22/tcp is not open in the nmap capture" in verdict.reason


def test_a_capture_that_is_not_xml_is_refused(tmp_path):
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    ref = store.record(step=1, method="NMAP", url=URL, response_body="<html>not xml")

    verdict = _admit_nmap(store, ref, "nmap: 127.0.0.1 80/tcp open")

    assert verdict.admitted is False
    assert "not parsable XML" in verdict.reason


def test_a_host_script_claim_is_verified_against_the_capture(tmp_path, monkeypatch):
    _fake_run(monkeypatch)
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    findings = NmapTool().run({"url": URL, "action_kind": "safe_script"},
                              _ctx(store))["findings"]
    capture = findings[-1]["evidence_ref"]

    good = _admit_nmap(store, capture, "nmap: 127.0.0.1 host script smb-os-discovery")
    bad = _admit_nmap(store, capture, "nmap: 127.0.0.1 host script http-shellshock")

    assert good.admitted is True and "smb-os-discovery" in good.reason
    assert bad.admitted is False and "http-shellshock" in bad.reason


def test_the_gate_imports_no_llm_client_and_the_ast_test_still_holds():
    from agentic.tests.test_anti_hallucination import _LLM_MODULES
    tree = ast.parse(open(anti_hallucination.__file__, encoding="utf-8").read())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    assert not (imported & _LLM_MODULES)


# ── executor integration: the gate admits every nmap finding as suspected ───

class _Registry:
    """A one-tool registry double: the native ToolRegistry holds AWPTF modules only."""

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


def _budget(**over):
    base = dict(max_steps=5, max_tool_calls=5, max_wall_seconds=60, max_llm_tokens=1000,
                tool_timeout_seconds=7.5)
    base.update(over)
    return Budget(**base)


def test_the_executor_runs_the_nmap_tool_and_admits_findings_as_suspected(
        tmp_path, monkeypatch):
    calls = _fake_run(monkeypatch)
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    coverage = CoverageLedger(RUN, output_dir=str(tmp_path))
    executor = Executor(
        run_id=RUN, registry=_Registry(NmapTool(nmap_path="nmap")),
        budget=_budget(), scope=[TARGET], evidence_store=store, coverage=coverage,
        session=requests.Session())
    step = PlanStep(step=1, tool="nmap",
                    inputs={"url": URL, "action_kind": "port_scan"},
                    side_effect="read_only", rationale="recon", depends_on=[])

    record = executor.execute(step)

    assert record.status == "ok" and record.classification == "read_only"
    assert calls[0]["kwargs"]["timeout"] == 7.5, "the budget's per-call timeout is used"
    assert len(record.admitted_findings) == 5 and record.dropped_findings == []
    assert record.evidence_refs, "the tool call is evidence-bound"
    for finding in record.admitted_findings:
        assert finding["verification_status"] == "suspected", "the gate only suspects"
        assert finding["verification_reason"].startswith("nmap extractor:")
        assert finding["module"] == "nmap"
    runs = [run for asset in coverage.snapshot()["assets"]
            for run in asset["modules_run"]]
    assert len(runs) == 1
    assert runs[0]["module"] == "nmap" and runs[0]["action_kind"] == "port_scan"
    assert runs[0]["status"] == "ok"


def test_the_executor_keeps_running_when_nmap_is_not_installed(tmp_path):
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    executor = Executor(
        run_id=RUN, registry=_Registry(NmapTool(nmap_path="no-such-nmap-binary-4b1")),
        budget=_budget(), scope=[TARGET], evidence_store=store,
        session=requests.Session())
    step = PlanStep(step=1, tool="nmap",
                    inputs={"url": URL, "action_kind": "port_scan"},
                    side_effect="read_only", rationale="recon", depends_on=[])

    record = executor.execute(step)

    assert record.status == "error" and record.error == "nmap_not_installed"
    assert record.admitted_findings == [] and record.dropped_findings == []
    assert executor.budget.stop_reason is None, "the run itself is not stopped"


# ── isolation: agentic-only, never in the native registry or catalogue ───────

def test_the_tool_is_not_registered_and_not_in_the_native_catalogue():
    with pytest.raises(ValueError):
        ToolRegistry(["nmap"])
    native = ToolRegistry(["headers", "sqli"])
    assert "nmap" not in native.names()
    assert all(entry["tool"] != "nmap" for entry in tool_catalog(native))
    plan = {"steps": [{"step": 1, "tool": "nmap",
                       "inputs": {"url": URL, "action_kind": "port_scan"},
                       "side_effect": "read_only", "rationale": "recon",
                       "depends_on": []}]}
    with pytest.raises(PlanError, match="unknown or disabled tool"):
        plan_from_dict(plan, run_id=RUN, goal="g", seed=0, registry=native)
    # … and it is accepted when the run's own registry holds the tool (§I.4).
    accepted = plan_from_dict(plan, run_id=RUN, goal="g", seed=0,
                              registry=_Registry(NmapTool()))
    assert accepted.steps[0].tool == "nmap"


def test_the_nmap_action_kinds_match_the_plan_catalogue_and_are_read_only():
    from agentic.plan import TOOL_ACTION_KINDS
    assert TOOL_ACTION_KINDS["nmap"] == ACTION_KINDS
    for action_kind in ACTION_KINDS:
        assert classify_action("nmap", action_kind, URL) == "read_only"
    assert classify_action("nmap", "post_form", URL) == "deny"
    assert classify_action("nmap", "port_scan", TARGET + "/admin/") == "deny"