"""Tests for agentic/tools/subdomain_tool.py — the read-only subdomains tool (4b-2).

Covers: the frozen label list, the subfinder argv path, the DNS fallback
(DNS only — no HTTP), the ``subfinder_not_installed`` / ``dns_failed`` /
``subfinder_failed`` / ``subdomain_cap_exceeded`` error paths, the registered
domain derivation, the documented **scope exception** (``subdomains/enumerate``
runs against the registered domain; a later step against a discovered subdomain
is refused ``out_of_scope``), evidence + coverage assets, the ``subdomains`` gate
extractor, and that the tool is not registered, not in the catalogue and never
part of a native registry.
"""
import ast
import os
import socket
import sys

import pytest
import requests

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from agentic.anti_hallucination import admit, finding_class
from agentic.budget import Budget
from agentic.classify_action import classify_action
from agentic.coverage import CoverageLedger
from agentic.domain_scope import (in_registered_scope, registered_domain,
                                  registered_domains_of)
from agentic.evidence_store import EvidenceStore
from agentic.executor import Executor
from agentic.plan import TOOL_ACTION_KINDS, PlanError, PlanStep, plan_from_dict, tool_catalog
from agentic.tool_registry import ToolRegistry
from agentic.tools import subdomain_tool
from agentic.tools.awptf_scan_tool import AwptfScanTool
from agentic.tools.base_tool import ExecutionContext
from agentic.tools.subdomain_tool import (ACTION_KINDS, DEFAULT_SUBDOMAIN_CAP,
                                          SUBDOMAIN_LABELS, SubdomainTool)

RUN = "run-subdomains"
TARGET = "https://app.example.com"
APEX = "https://example.com/"


class _Proc:
    """A ``subprocess.CompletedProcess`` stand-in."""

    def __init__(self, stdout="", returncode=0, stderr=""):
        self.stdout = stdout
        self.returncode = returncode
        self.stderr = stderr


def _ctx(store=None, *, scope=None, coverage=None, action_kind="enumerate",
         tool_timeout=5.0, allow_hosts=None, block_hosts=None):
    return ExecutionContext(
        run_id=RUN, session=None, scope_list=list(scope or [TARGET]),
        evidence_store=store, step=1, action_kind=action_kind, coverage=coverage,
        tool_timeout=tool_timeout, allow_hosts=allow_hosts, block_hosts=block_hosts,
    )


def _fake_subfinder(monkeypatch, proc=None, *, exc=None):
    """Replace ``subprocess.run`` inside the tool; return the list of calls."""
    calls = []

    def fake(argv, **kwargs):
        calls.append({"argv": argv, "kwargs": kwargs})
        if exc is not None:
            raise exc
        return proc if proc is not None else _Proc(stdout="")

    monkeypatch.setattr(subdomain_tool.subprocess, "run", fake)
    return calls


class _Resolver:
    """A DNS resolver double: records the hosts it was asked for."""

    def __init__(self, answers=None, error=None):
        self.answers = dict(answers or {})
        self.error = error
        self.asked = []

    def __call__(self, host):
        self.asked.append(host)
        if self.error is not None:
            raise self.error
        return list(self.answers.get(host, []))


def _gaierror(errno):
    return socket.gaierror(errno, os.strerror(errno) if errno > 0 else "name error")


# ── registered-domain derivation (the scope exception's basis) ───────────────

@pytest.mark.parametrize("host, expected", [
    ("app.example.com", "example.com"),
    ("example.com", "example.com"),
    ("a.b.c.example.com", "example.com"),
    ("example.co.uk", "example.co.uk"),
    ("api.example.co.uk", "example.co.uk"),
    ("127.0.0.1", None),
    ("::1", None),
    ("localhost", None),
    ("", None),
    (None, None),
])
def test_registered_domain_derivation(host, expected):
    assert registered_domain(host) == expected


def test_registered_scope_is_derived_from_the_authorised_target():
    scope = ["https://app.example.com"]
    assert registered_domains_of(scope) == {"example.com"}
    assert in_registered_scope("https://example.com/", scope) is True
    assert in_registered_scope("https://admin.example.com/", scope) is True
    assert in_registered_scope("https://example.net/", scope) is False
    assert in_registered_scope("https://127.0.0.1/", scope) is False
    assert in_registered_scope("https://example.com/", ["https://127.0.0.1"]) is False


# ── the frozen label list ────────────────────────────────────────────────────

def test_the_frozen_label_list_is_the_documented_twenty():
    assert SUBDOMAIN_LABELS == (
        "www", "mail", "api", "admin", "dev", "staging", "test", "beta", "m", "app",
        "cdn", "static", "docs", "blog", "portal", "secure", "vpn", "git", "ci", "v2",
    )
    assert len(SUBDOMAIN_LABELS) == 20 and len(set(SUBDOMAIN_LABELS)) == 20
    assert DEFAULT_SUBDOMAIN_CAP == 50
    assert ACTION_KINDS == ("enumerate",)


def test_the_tool_source_never_uses_a_shell_and_makes_no_http():
    source = open(subdomain_tool.__file__, encoding="utf-8").read()
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for keyword in node.keywords:
                if keyword.arg == "shell":
                    assert isinstance(keyword.value, ast.Constant)
                    assert keyword.value.value is not True
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    assert "shell=True" not in source
    for banned in ("requests", "urllib.request", "http.client", "httpx", "shlex",
                   "llm_client", "planner", "evaluator", "orchestrator"):
        assert all(banned not in name for name in imported), banned
    assert "socket.getaddrinfo" in source, "the fallback is pure DNS"


# ── subfinder path ───────────────────────────────────────────────────────────

def test_subfinder_is_invoked_with_an_argv_list_for_the_registered_domain(monkeypatch):
    calls = _fake_subfinder(monkeypatch, _Proc(stdout="api.example.com\nwww.example.com\n"))
    tool = SubdomainTool(subfinder_path="subfinder")

    result = tool.run({"url": TARGET, "action_kind": "enumerate"}, _ctx())

    assert result["status"] == "ok"
    argv = calls[0]["argv"]
    assert argv == ["subfinder", "-d", "example.com", "-silent"]
    assert calls[0]["kwargs"].get("shell") in (None, False)
    assert calls[0]["kwargs"]["timeout"] == 5.0
    assert [f["target"] for f in result["findings"]] == [
        "api.example.com", "www.example.com"]
    assert result["meta"]["source"] == "subfinder"
    assert result["meta"]["domain"] == "example.com"


def test_subfinder_output_is_filtered_to_hosts_strictly_under_the_domain(monkeypatch):
    stdout = "\n".join([
        "api.example.com",
        "API.example.com.",          # duplicate of the first, different case/dot
        "example.com",               # the apex is not a subdomain
        "evil.com",                  # not under the domain at all
        "x.example.com.evil.net",    # suffix confusion attempt
        "   ",                       # blank line
        "_-bad-.example.com",        # malformed host
        "www.example.com",
        "",
    ])
    _fake_subfinder(monkeypatch, _Proc(stdout=stdout))

    result = SubdomainTool().run({"url": TARGET, "action_kind": "enumerate"}, _ctx())

    assert [f["target"] for f in result["findings"]] == ["api.example.com",
                                                         "www.example.com"]
    assert result["meta"]["count"] == 2


def test_a_broken_or_timing_out_subfinder_is_an_error_not_a_dns_fallback(monkeypatch):
    import subprocess

    _fake_subfinder(monkeypatch, _Proc(stdout="", returncode=1, stderr="boom"))
    failed = SubdomainTool(resolver=_Resolver()).run(
        {"url": TARGET, "action_kind": "enumerate"}, _ctx())

    _fake_subfinder(monkeypatch, exc=subprocess.TimeoutExpired(cmd="subfinder", timeout=5))
    timed_out = SubdomainTool(resolver=_Resolver()).run(
        {"url": TARGET, "action_kind": "enumerate"}, _ctx())

    assert failed["status"] == "error" and failed["error"] == "subfinder_failed"
    assert timed_out["status"] == "error" and timed_out["error"] == "subfinder_failed"


def test_a_nonzero_exit_with_output_still_reports_the_hosts(monkeypatch):
    _fake_subfinder(monkeypatch, _Proc(stdout="api.example.com\n", returncode=1))

    result = SubdomainTool().run({"url": TARGET, "action_kind": "enumerate"}, _ctx())

    assert result["status"] == "ok"
    assert [f["target"] for f in result["findings"]] == ["api.example.com"]


def test_subfinder_is_invoked_even_when_the_url_is_the_apex(monkeypatch):
    calls = _fake_subfinder(monkeypatch, _Proc(stdout="api.example.com\n"))

    SubdomainTool().run({"url": APEX, "action_kind": "enumerate"}, _ctx())

    assert calls[0]["argv"] == ["subfinder", "-d", "example.com", "-silent"]


# ── DNS fallback path (Item 2 of the 4b-2 brief) ─────────────────────────────

def test_missing_subfinder_uses_the_dns_fallback(tmp_path):
    resolver = _Resolver({"www.example.com": ["93.184.216.34"],
                          "api.example.com": ["93.184.216.35"]})
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    tool = SubdomainTool(subfinder_path="definitely-not-subfinder-4b2",
                         resolver=resolver)

    result = tool.run({"url": TARGET, "action_kind": "enumerate"}, _ctx(store))

    assert result["status"] == "ok" and result["error"] is None
    assert result["meta"]["source"] == "dns"
    assert [f["target"] for f in result["findings"]] == ["www.example.com",
                                                         "api.example.com"]
    assert result["findings"][0]["evidence"] == (
        "subdomains: www.example.com listed in example.com output")
    for finding in result["findings"]:
        entry = store.get(finding["evidence_ref"])
        assert entry["request"]["method"] == "DNS"
        assert entry["request"]["url"] == "https://" + finding["target"]
    first = store.get(result["findings"][0]["evidence_ref"])
    assert first["response"]["body_excerpt"] == "www.example.com 93.184.216.34"


def test_the_fallback_resolves_only_the_frozen_label_list(monkeypatch):
    _fake_subfinder(monkeypatch, exc=FileNotFoundError("no subfinder"))
    resolver = _Resolver()

    result = SubdomainTool(resolver=resolver).run(
        {"url": TARGET, "action_kind": "enumerate"}, _ctx())

    assert resolver.asked == [f"{label}.example.com" for label in SUBDOMAIN_LABELS]
    assert len(resolver.asked) == 20
    assert result["status"] == "ok" and result["findings"] == []


def test_missing_subfinder_with_the_fallback_disabled_is_subfinder_not_installed():
    resolver = _Resolver({"www.example.com": ["93.184.216.34"]})
    tool = SubdomainTool(subfinder_path="definitely-not-subfinder-4b2",
                         dns_fallback=False, resolver=resolver)

    result = tool.run({"url": TARGET, "action_kind": "enumerate"}, _ctx())

    assert result["status"] == "error" and result["error"] == "subfinder_not_installed"
    assert result["findings"] == []
    assert resolver.asked == [], "the fallback is disabled: no DNS lookup is made"


def test_a_resolver_failure_with_no_answers_is_dns_failed(monkeypatch):
    _fake_subfinder(monkeypatch, exc=FileNotFoundError("no subfinder"))
    resolver = _Resolver(error=_gaierror(socket.EAI_AGAIN))

    result = SubdomainTool(resolver=resolver).run(
        {"url": TARGET, "action_kind": "enumerate"}, _ctx())

    assert result["status"] == "error" and result["error"] == "dns_failed"
    assert result["findings"] == []


def test_name_not_found_is_a_normal_empty_result(monkeypatch):
    _fake_subfinder(monkeypatch, exc=FileNotFoundError("no subfinder"))
    resolver = _Resolver(error=_gaierror(socket.EAI_NONAME))

    result = SubdomainTool(resolver=resolver).run(
        {"url": TARGET, "action_kind": "enumerate"}, _ctx())

    assert result["status"] == "ok" and result["error"] is None
    assert result["findings"] == [] and result["meta"]["count"] == 0


# ── cap ──────────────────────────────────────────────────────────────────────

def test_more_than_the_cap_is_subdomain_cap_exceeded_and_nothing_is_recorded(
        tmp_path, monkeypatch):
    _fake_subfinder(monkeypatch,
                    _Proc(stdout="a.example.com\nb.example.com\nc.example.com\n"))
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    ledger = CoverageLedger(RUN, output_dir=str(tmp_path))

    result = SubdomainTool(cap=2).run({"url": TARGET, "action_kind": "enumerate"},
                                      _ctx(store, coverage=ledger))

    assert result["status"] == "error" and result["error"] == "subdomain_cap_exceeded"
    assert result["findings"] == [] and result["requests"] == []
    assert result["meta"]["discovered"] == 3 and result["meta"]["cap"] == 2
    assert store.ids() == [], "no partial, silently truncated discovery"
    runs = [run for asset in ledger.snapshot()["assets"] for run in asset["modules_run"]]
    assert len(runs) == 1 and runs[0]["status"] == "error"


def test_exactly_the_cap_is_accepted(monkeypatch):
    _fake_subfinder(monkeypatch, _Proc(stdout="a.example.com\nb.example.com\n"))

    result = SubdomainTool(cap=2).run({"url": TARGET, "action_kind": "enumerate"},
                                      _ctx())

    assert result["status"] == "ok" and len(result["findings"]) == 2


# ── findings, evidence entries and coverage assets ───────────────────────────

def test_each_discovery_gets_an_evidence_entry_and_a_coverage_asset(
        tmp_path, monkeypatch):
    _fake_subfinder(monkeypatch, _Proc(stdout="api.example.com\nwww.example.com\n"))
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    ledger = CoverageLedger(RUN, output_dir=str(tmp_path))

    result = SubdomainTool().run({"url": TARGET, "action_kind": "enumerate"},
                                 _ctx(store, coverage=ledger))

    findings = result["findings"]
    assert [f["type"] for f in findings] == ["subdomain_discovery"] * 2
    assert [f["target"] for f in findings] == ["api.example.com", "www.example.com"]
    assert findings[0]["evidence"] == "subdomains: api.example.com listed in example.com output"
    assert findings[0]["url"] == "https://api.example.com"
    assert findings[0]["severity"] == "INFO" and findings[0]["cwe_id"] == ""
    refs = [f["evidence_ref"] for f in findings]
    assert all(refs) and len(set(refs)) == 2
    assert result["requests"] == refs
    for ref, host in zip(refs, ("api.example.com", "www.example.com")):
        entry = store.get(ref)
        assert entry["request"]["method"] == "SUBFINDER"
        assert entry["request"]["url"] == "https://" + host
        assert entry["response"]["body_excerpt"] == host
    assets = {asset["url"]: asset for asset in ledger.snapshot()["assets"]}
    assert "https://api.example.com" in assets and "https://www.example.com" in assets
    discovered = assets["https://api.example.com"]["modules_run"][0]
    assert discovered["module"] == "subdomains"
    assert discovered["action_kind"] == "enumerate"
    assert discovered["evidence_refs"] == [refs[0]]
    call_rows = [run for asset in assets.values() for run in asset["modules_run"]
                 if asset["url"] == TARGET]
    assert len(call_rows) == 1 and call_rows[0]["finding_count"] == 2


# ── the subdomains gate extractor ────────────────────────────────────────────

def _admit_subdomain(store, ref, evidence):
    finding = {"title": "Subdomain discovered", "url": APEX, "severity": "INFO",
               "module": "subdomains", "evidence": evidence, "evidence_ref": ref}
    return admit(finding, store, RUN)


def test_the_gate_admits_subdomain_findings_that_match_the_capture(tmp_path, monkeypatch):
    _fake_subfinder(monkeypatch, _Proc(stdout="api.example.com\n"))
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    findings = SubdomainTool().run({"url": TARGET, "action_kind": "enumerate"},
                                   _ctx(store))["findings"]

    finding = dict(findings[0], module="subdomains")
    assert finding_class(finding) == "subdomains"
    verdict = admit(finding, store, RUN)

    assert verdict.admitted is True and verdict.extractor == "subdomains"
    assert verdict.verification_status_hint == "suspected"
    assert verdict.evidence_ref == findings[0]["evidence_ref"]


def test_the_gate_refuses_subdomain_claims_that_are_not_in_the_capture(tmp_path, monkeypatch):
    _fake_subfinder(monkeypatch, _Proc(stdout="api.example.com\n"))
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    ref = SubdomainTool().run({"url": TARGET, "action_kind": "enumerate"},
                              _ctx(store))["findings"][0]["evidence_ref"]

    cases = {
        "subdomains: www.example.com listed in example.com output":
            "does not appear in the captured discovery output",
        "subdomains: api.example.com listed in evil.com output":
            "is not under the claimed domain",
        "subdomains: api.example.com listed in example.com.evil.net output":
            "is not under the claimed domain",
    }
    for evidence, expected in cases.items():
        verdict = _admit_subdomain(store, ref, evidence)
        assert verdict.admitted is False, evidence
        assert verdict.extractor == "subdomains"
        assert expected in verdict.reason
        assert verdict.verification_status_hint == "unverified"


def test_a_substring_of_a_longer_captured_name_does_not_verify(tmp_path):
    """``api.example.com`` is not 'in' ``api.example.com.evil.net``."""
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    ref = store.record(step=1, method="SUBFINDER", url="https://api.example.com",
                       response_body="api.example.com.evil.net")

    verdict = _admit_subdomain(store, ref,
                               "subdomains: api.example.com listed in example.com output")

    assert verdict.admitted is False
    assert "does not appear in the captured discovery output" in verdict.reason


def test_a_claim_whose_capture_is_empty_is_refused(tmp_path):
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    ref = store.record(step=1, method="DNS", url="https://api.example.com",
                       response_body="")

    verdict = _admit_subdomain(store, ref,
                               "subdomains: api.example.com listed in example.com output")

    assert verdict.admitted is False
    assert "no discovery output captured" in verdict.reason


# ── the scope exception (docs §I.4 amendment) ───────────────────────────────

class _Registry:
    """A registry double: the native ToolRegistry holds AWPTF modules only."""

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


def _executor(tmp_path, registry, *, scope=None, allow_hosts=None, block_hosts=None):
    store = EvidenceStore(RUN, output_dir=str(tmp_path))
    ledger = CoverageLedger(RUN, output_dir=str(tmp_path))
    executor = Executor(
        run_id=RUN, registry=registry,
        budget=Budget(max_steps=5, max_tool_calls=5, max_wall_seconds=60,
                      max_llm_tokens=1000, tool_timeout_seconds=5.0),
        scope=list(scope or [TARGET]), evidence_store=store, coverage=ledger,
        session=requests.Session(), allow_hosts=allow_hosts, block_hosts=block_hosts)
    return executor, store, ledger


def _step(number, tool, url, action_kind):
    return PlanStep(step=number, tool=tool, inputs={"url": url, "action_kind": action_kind},
                    side_effect="read_only", rationale="recon", depends_on=[])


def test_enumerate_runs_against_the_registered_domain_despite_origin_scope(
        tmp_path, monkeypatch):
    """Scope is ``https://app.example.com``; the tool is pointed at the apex."""
    _fake_subfinder(monkeypatch, _Proc(stdout="api.example.com\nadmin.example.com\n"))
    executor, store, ledger = _executor(
        tmp_path, _Registry(SubdomainTool(), AwptfScanTool("sqli")))

    record = executor.execute(_step(1, "subdomains", APEX, "enumerate"))

    assert record.status == "ok" and record.classification == "read_only"
    assert record.classification == classify_action("subdomains", "enumerate", APEX)
    assert [f["target"] for f in record.admitted_findings] == ["api.example.com",
                                                               "admin.example.com"]
    for finding in record.admitted_findings:
        assert finding["verification_status"] == "suspected"
        assert finding["verification_reason"].startswith("subdomains extractor:")
        assert finding["module"] == "subdomains"
    assert record.dropped_findings == []
    assert record.evidence_refs, "the discoveries are evidence-bound"


def test_a_later_step_against_a_discovered_subdomain_is_out_of_scope(
        tmp_path, monkeypatch):
    """Discovered subdomains are NOT in scope — even once listed in the ledger."""
    _fake_subfinder(monkeypatch, _Proc(stdout="admin.example.com\n"))
    executor, _store, ledger = _executor(
        tmp_path, _Registry(SubdomainTool(), AwptfScanTool("sqli")))
    first = executor.execute(_step(1, "subdomains", APEX, "enumerate"))
    assert first.status == "ok"
    assets = {asset["url"] for asset in ledger.snapshot()["assets"]}
    assert "https://admin.example.com" in assets, "the host is a ledger asset"

    later = executor.execute(_step(2, "sqli", "https://admin.example.com/", "get_inject"))

    assert later.status == "skipped"
    assert later.error == "target out of scope: https://admin.example.com/"
    assert later.admitted_findings == [] and later.dropped_findings == []
    assert later.result["meta"]["reason"] == "out_of_scope"


def test_the_exception_applies_only_to_subdomains_enumerate(tmp_path, monkeypatch):
    _fake_subfinder(monkeypatch, _Proc(stdout="api.example.com\n"))
    executor, _store, _ledger = _executor(
        tmp_path, _Registry(SubdomainTool(), AwptfScanTool("headers"),
                            AwptfScanTool("sqli")))

    headers = executor.execute(_step(1, "headers", APEX, "get"))
    sqli = executor.execute(_step(2, "sqli", "https://api.example.com/", "get_inject"))
    other_domain = executor.execute(
        _step(3, "subdomains", "https://example.net/", "enumerate"))

    assert headers.status == "skipped"
    assert headers.result["meta"]["reason"] == "out_of_scope"
    assert sqli.status == "skipped"
    assert sqli.result["meta"]["reason"] == "out_of_scope"
    assert other_domain.status == "skipped"
    assert other_domain.result["meta"]["reason"] == "out_of_scope"


def test_the_tool_refuses_a_direct_call_outside_the_registered_scope(tmp_path):
    resolver = _Resolver({"www.example.com": ["93.184.216.34"]})
    tool = SubdomainTool(resolver=resolver)
    ctx = _ctx(scope=["https://app.example.com"])

    out_of_scope = tool.run({"url": "https://example.net/", "action_kind": "enumerate"}, ctx)
    blocked = tool.run({"url": "https://app.gov/", "action_kind": "enumerate"}, ctx)

    assert out_of_scope["status"] == "skipped"
    assert out_of_scope["error"] == "out_of_scope"
    assert blocked["status"] == "skipped" and "host blocked" in blocked["meta"]["reason"]
    assert resolver.asked == [], "a refused call makes no DNS lookup"


def test_allow_and_block_lists_still_apply_to_the_scope_exception(tmp_path, monkeypatch):
    _fake_subfinder(monkeypatch, _Proc(stdout="api.example.com\n"))
    not_allowed, _s, _l = _executor(
        tmp_path, _Registry(SubdomainTool()), allow_hosts=["other.example.com"])
    blocked, _s, _l = _executor(
        tmp_path, _Registry(SubdomainTool()), block_hosts=["example.com"])

    refused_allow = not_allowed.execute(_step(1, "subdomains", APEX, "enumerate"))
    refused_block = blocked.execute(_step(1, "subdomains", APEX, "enumerate"))

    assert refused_allow.status == "skipped"
    assert refused_allow.result["meta"]["reason"] == "host_not_allowed"
    assert refused_block.status == "skipped"
    assert refused_block.result["meta"]["reason"] == "host_blocked"


# ── input contract and isolation ─────────────────────────────────────────────

@pytest.mark.parametrize("inputs", [
    {"url": "http://127.0.0.1/", "action_kind": "enumerate"},     # IP: no domain
    {"url": "http://localhost/", "action_kind": "enumerate"},     # single label
    {"url": TARGET, "action_kind": "port_scan"},                  # wrong action kind
    {"url": TARGET},                                              # no action kind
    {"url": "ftp://app.example.com/", "action_kind": "enumerate"},
    {"url": "https://user:pass@app.example.com/", "action_kind": "enumerate"},
    {"action_kind": "enumerate"},
])
def test_validate_inputs_rejects_what_cannot_be_enumerated(inputs):
    with pytest.raises(ValueError):
        SubdomainTool().validate_inputs(inputs)


def test_validate_inputs_accepts_a_registered_domain():
    tool = SubdomainTool()
    tool.validate_inputs({"url": TARGET, "action_kind": "enumerate"})
    tool.validate_inputs({"url": APEX, "action_kind": "enumerate"})
    tool.validate_inputs({"url": "https://app.example.co.uk/", "action_kind": "enumerate"})


def test_the_tool_is_not_registered_and_not_in_the_native_catalogue():
    with pytest.raises(ValueError):
        ToolRegistry(["subdomains"])
    native = ToolRegistry(["headers"])
    assert "subdomains" not in native.names()
    assert all(entry["tool"] != "subdomains" for entry in tool_catalog(native))
    plan = {"steps": [{"step": 1, "tool": "subdomains",
                       "inputs": {"url": TARGET, "action_kind": "enumerate"},
                       "side_effect": "read_only", "rationale": "recon",
                       "depends_on": []}]}
    with pytest.raises(PlanError, match="unknown or disabled tool"):
        plan_from_dict(plan, run_id=RUN, goal="g", seed=0, registry=native)
    # … and it is accepted when the run's own registry holds the tool (§I.4).
    accepted = plan_from_dict(plan, run_id=RUN, goal="g", seed=0,
                              registry=_Registry(SubdomainTool()))
    assert accepted.steps[0].tool == "subdomains"


def test_classify_action_and_plan_rows_for_subdomains():
    assert TOOL_ACTION_KINDS["subdomains"] == ACTION_KINDS
    assert classify_action("subdomains", "enumerate", APEX) == "read_only"
    assert classify_action("subdomains", "enumerate", TARGET) == "read_only"
    assert classify_action("subdomains", "post_form", APEX) == "deny"
    assert classify_action("subdomains", "enumerate", APEX + "admin/") == "deny"