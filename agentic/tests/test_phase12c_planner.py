"""Phase 12c (§M.8) — planner prompt guidance + deeper bounded context.

Covers: the attack-type suggestion block, the chain-discovery block, the coverage-driven
next-step guidance, wider goal decomposition (5-10 diverse steps accepted), the bounded
``evidence_refs`` / ``finding_types`` context inside the untrusted block, and a scripted
LLM that picks untried attack types after the coverage shows a prior tool run.
"""
import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from agentic.budget import Budget
from agentic.coverage import CoverageLedger
from agentic.llm_client import LLMResult
from agentic.planner import (EVIDENCE_REFS_MAX, FINDING_TYPES_MAX, _SYSTEM_PROMPT, Planner,
                             planner_deep_context)
from agentic.tool_registry import ToolRegistry

RUN = "run-12c"
URL = "https://x.test/item"


class FakeClient:
    """Scripted LLM client: pops canned LLMResults and records every request."""

    def __init__(self, replies):
        self._replies = list(replies)
        self.requests = []

    def complete(self, request):
        self.requests.append(request)
        if not self._replies:
            return LLMResult(ok=False, error="no reply scripted", error_kind="protocol")
        return self._replies.pop(0)


def _reply(obj, total=30):
    return LLMResult(ok=True, content=json.dumps(obj),
                     usage={"prompt_tokens": 20, "completion_tokens": 10, "total_tokens": total})


def _step(number=1, tool="headers", action_kind="get", url=URL):
    return {"step": number, "tool": tool,
            "inputs": {"url": url, "action_kind": action_kind},
            "side_effect": "read_only", "rationale": "because", "depends_on": []}


def _budget(**over):
    base = dict(max_steps=12, max_tool_calls=20, max_wall_seconds=100, max_llm_tokens=100000)
    base.update(over)
    return Budget(**base)


def _planner(client, *, registry, budget=None):
    return Planner(client, run_id=RUN, registry=registry, budget=budget or _budget(),
                   scope=["https://x.test"])


def _untrusted(request):
    user = request["messages"][1]["content"]
    return user, json.loads(user.split("<<<TARGET DATA\n", 1)[1].split("\nDATA>>>", 1)[0])


def _system(request):
    return request["messages"][0]["content"]


_DIVERSE = [_step(1, "headers", "get"), _step(2, "sqli", "get_inject"),
            _step(3, "xss", "get_inject"), _step(4, "nosqli", "get_inject"),
            _step(5, "ldap", "get_inject"), _step(6, "xpath", "get_inject"),
            _step(7, "lfi", "get_inject")]
_DIVERSE_TOOLS = ("headers", "sqli", "xss", "nosqli", "ldap", "xpath", "lfi")


# ── the prompt carries the Phase 12c guidance ─────────────────────────────────

def test_planner_prompt_contains_the_attack_type_suggestions():
    client = FakeClient([_reply({"steps": []})])
    planner = _planner(client, registry=ToolRegistry(["headers"]))
    planner.plan()
    system = _system(client.requests[0])
    assert system == _SYSTEM_PROMPT
    for line in ("ATTACK-TYPE SUGGESTIONS", "login form: sqli, nosqli, ldap, auth, bac",
                 "JSON API: nosqli, graphql, deser, api", "XML endpoint: xxe, xpath",
                 "file upload: deser, lfi",
                 "URL parameter: sqli, lfi, ssrf, cmdi, ssti, nosqli, xpath",
                 "URL with file= or path=: lfi, xpath",
                 "endpoint with .json or JSON body: nosqli, graphql, deser",
                 "endpoint with ?search= or ?q=: sqli, xss, nosqli",
                 "Only choose tools that exist in TOOL CATALOG"):
        assert line in system, line


def test_planner_prompt_contains_the_chain_discovery_block():
    client = FakeClient([_reply({"steps": []})])
    planner = _planner(client, registry=ToolRegistry(["headers"]))
    planner.plan()
    system = _system(client.requests[0])
    for line in ("CHAIN DISCOVERY",
                 "SQLi found: the UNION SELECT DB-version proof runs automatically",
                 "LFI found: try additional file paths (proof only — never /etc/shadow)",
                 "SSTI found: the {{config}} field-name proof runs automatically",
                 "any finding: look at similar-named parameters (id -> user_id, post_id)",
                 "NoSQLi found: look at similar parameters with $ operators",
                 "Follow-ups are still detection probes only"):
        assert line in system, line


def test_planner_prompt_contains_the_coverage_driven_next_step_guidance():
    client = FakeClient([_reply({"steps": []})])
    planner = _planner(client, registry=ToolRegistry(["headers"]))
    planner.plan()
    system = _system(client.requests[0])
    assert "COVERAGE-DRIVEN NEXT STEP" in system
    assert "coverage shows which tools have already run against each asset" in system
    assert "pick UNTRIED attack types appropriate to the asset type" in system
    assert "GOAL DECOMPOSITION" in system
    assert "plan 5-10 steps per iteration" in system
    assert "several distinct attack types (diversity)" in system


# ── goal decomposition: 5-10 diverse steps are accepted ───────────────────────

def test_planner_accepts_a_seven_step_diverse_plan():
    client = FakeClient([_reply({"steps": _DIVERSE})])
    planner = _planner(client, registry=ToolRegistry(list(_DIVERSE_TOOLS)))
    plan = planner.plan()
    assert [s.tool for s in plan.steps] == list(_DIVERSE_TOOLS)
    assert 5 <= len(plan.steps) <= 10
    assert all(s.side_effect == "read_only" for s in plan.steps)


def test_a_plan_over_the_remaining_budget_is_still_refused():
    from agentic.planner import PlanInvalid

    client = FakeClient([_reply({"steps": _DIVERSE}), _reply({"steps": _DIVERSE})])
    planner = _planner(client, registry=ToolRegistry(list(_DIVERSE_TOOLS)),
                       budget=_budget(max_steps=4))
    try:
        planner.plan()
        raise AssertionError("an over-budget plan must be refused")
    except PlanInvalid as exc:
        assert any("step(s) of budget remain" in error for error in exc.errors)


# ── deeper context: bounded evidence_refs + finding_types inside TARGET DATA ──

def test_planner_context_carries_bounded_evidence_refs_and_finding_types():
    client = FakeClient([_reply({"steps": []})])
    planner = _planner(client, registry=ToolRegistry(["headers"]))
    evidence = {"agentic_run": {
        "admitted": [], "dropped": 0,
        "evidence_refs": [f"ev-{i}" for i in range(25)],
        "finding_types": [f"type-{i}" for i in range(40)] + ["sqli"]}}
    planner.plan(evidence_summary=evidence)
    user, payload = _untrusted(client.requests[0])
    assert payload["evidence_refs"] == [f"ev-{i}" for i in range(EVIDENCE_REFS_MAX)]
    assert len(payload["finding_types"]) == FINDING_TYPES_MAX == 20
    assert user.index("<<<TARGET DATA") < user.index('"evidence_refs"') < user.index("DATA>>>")


def test_planner_deep_context_bounds_dedupes_and_tolerates_malformed_input():
    bounded = planner_deep_context({"agentic_run": {"evidence_refs": ["x" * 500] * 30,
                                                    "finding_types": ["", "t", "t", 7]}})
    assert bounded["evidence_refs"] == ["x" * 120]            # clipped + deduplicated
    assert bounded["finding_types"] == ["t", "7"]
    assert planner_deep_context({}) == {}
    assert planner_deep_context({"agentic_run": 5}) == {}


def test_a_request_without_an_agentic_run_has_no_deep_context_keys():
    client = FakeClient([_reply({"steps": []})])
    planner = _planner(client, registry=ToolRegistry(["headers"]))
    planner.plan()
    _, payload = _untrusted(client.requests[0])
    assert "evidence_refs" not in payload and "finding_types" not in payload


# ── coverage-driven: the prompt shows the prior run, the plan picks others ────

def test_planner_sees_coverage_and_picks_untried_attack_types(tmp_path):
    ledger = CoverageLedger(RUN, output_dir=str(tmp_path))
    ledger.record(url=f"{URL}?id=1", parameter="id", endpoint="/item", module="headers",
                  action_kind="get", status="ok", finding_count=0, evidence_refs=[])
    client = FakeClient([_reply({"steps": [
        _step(1, "sqli", "get_inject", f"{URL}?id=1"),
        _step(2, "xss", "get_inject", f"{URL}?id=1")]})])
    planner = _planner(client, registry=ToolRegistry(["headers", "sqli", "xss"]))
    plan = planner.plan(coverage=ledger)
    user, payload = _untrusted(client.requests[0])
    assets = payload["coverage"]["assets"]
    assert assets and assets[0]["modules_run"][0]["module"] == "headers"
    assert "headers" in user and "sqli" not in json.dumps(payload["coverage"])
    assert [s.tool for s in plan.steps] == ["sqli", "xss"]   # untried attack types chosen
