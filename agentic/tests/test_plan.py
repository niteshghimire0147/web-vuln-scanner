"""Tests for agentic/plan.py — the §0.5 plan schema and its validation.

Every rule is a rejection (never coercion): unknown tool, side_effect
downgrade, dependency cycles / forward / unknown references, inputs that fail
`validate_inputs`, non-contiguous step numbers, empty goal, over-budget plans.
"""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from agentic.classify_action import classify_action
from agentic.plan import (SIDE_EFFECTS, TOOL_ACTION_KINDS, Plan, PlanError, PlanStep,
                          parse_plan, plan_from_dict, tool_catalog, validate_plan)
from agentic.tool_registry import ToolRegistry

RUN = "run-1"
URL = "https://x.test/item"
GOAL = "find issues"


def _registry(*names):
    return ToolRegistry(names or ("headers", "sqli", "ai"))


def _step(number=1, tool="headers", url=URL, action_kind="get", side_effect="read_only",
          depends_on=None, rationale="why"):
    return {
        "step": number, "tool": tool,
        "inputs": {"url": url, "action_kind": action_kind},
        "side_effect": side_effect, "rationale": rationale,
        "depends_on": [] if depends_on is None else list(depends_on),
    }


def _plan(*steps):
    return {"steps": list(steps)}


def _errors(data, registry=None, **kw):
    registry = registry or _registry()
    try:
        plan_from_dict(data, run_id=RUN, goal=GOAL, seed=1, registry=registry, **kw)
    except PlanError as exc:
        return exc.errors
    return []


def _one(errors):
    return " | ".join(errors)


# ── accepted plans ───────────────────────────────────────────────────────────

def test_valid_plan_is_accepted_and_round_trips():
    plan = plan_from_dict(_plan(_step()), run_id=RUN, goal=GOAL, seed=7,
                          registry=_registry(), max_steps=20)
    assert isinstance(plan, Plan)
    assert plan.run_id == RUN and plan.goal == GOAL and plan.seed == 7
    assert plan.steps[0] == PlanStep(
        step=1, tool="headers", inputs={"url": URL, "action_kind": "get"},
        side_effect="read_only", rationale="why", depends_on=[])
    doc = plan.to_dict()
    assert json.loads(json.dumps(doc)) == doc
    assert doc["steps"][0]["inputs"]["url"] == URL
    assert doc["seed"] == 7


def test_an_empty_step_list_is_valid():
    plan = plan_from_dict({"steps": []}, run_id=RUN, goal=GOAL, seed=1, registry=_registry())
    assert plan.steps == []


def test_backward_dependency_is_accepted():
    plan = plan_from_dict(_plan(_step(1), _step(2, depends_on=[1])), run_id=RUN, goal=GOAL,
                          seed=1, registry=_registry())
    assert plan.steps[1].depends_on == [1]


def test_state_changing_step_declared_honestly_is_accepted():
    plan = plan_from_dict(
        _plan(_step(tool="sqli", action_kind="post_form", side_effect="state_changing")),
        run_id=RUN, goal=GOAL, seed=1, registry=_registry())
    assert plan.steps[0].side_effect == "state_changing"


def test_read_only_action_kind_on_a_state_changing_tool_is_accepted():
    # ai's worst case is state_changing, but chat_probe itself is read_only (§B)
    plan = plan_from_dict(
        _plan(_step(tool="ai", action_kind="chat_probe", side_effect="read_only")),
        run_id=RUN, goal=GOAL, seed=1, registry=_registry())
    assert plan.steps[0].tool == "ai"


# ── tool identity and side_effect policy ─────────────────────────────────────

def test_unknown_tool_is_rejected():
    errors = _errors(_plan(_step(tool="nope")))
    assert "unknown or disabled tool" in _one(errors)


def test_disabled_tool_is_rejected():
    errors = _errors(_plan(_step(tool="sqli", action_kind="get_inject")),
                     registry=_registry("headers"))
    assert "unknown or disabled tool" in _one(errors)


def test_state_changing_action_cannot_be_downgraded_to_read_only():
    errors = _errors(_plan(_step(tool="sqli", action_kind="post_form",
                                side_effect="read_only")))
    joined = _one(errors)
    assert "downgrade rejected" in joined and "state_changing" in joined


def test_unknown_action_pair_is_denied():
    errors = _errors(_plan(_step(tool="sqli", action_kind="write_verb")))
    assert "denied by policy" in _one(errors)


def test_admin_path_is_always_denied():
    errors = _errors(_plan(_step(tool="headers", url="https://x.test/wp-admin/x")))
    assert "admin paths are always denied" in _one(errors)


def test_missing_action_kind_is_rejected():
    step = _step()
    del step["inputs"]["action_kind"]
    errors = _errors(_plan(step))
    assert "action_kind is required" in _one(errors)


def test_inputs_failing_validate_inputs_are_rejected():
    step = {"step": 1, "tool": "headers", "inputs": {"action_kind": "get"},
            "side_effect": "read_only", "rationale": "why", "depends_on": []}
    errors = _errors(_plan(step))
    assert "invalid inputs" in _one(errors)


# ── dependencies and numbering ───────────────────────────────────────────────

def test_depends_on_cycle_is_rejected():
    errors = _errors(_plan(_step(1, depends_on=[2]), _step(2, depends_on=[1])))
    assert "depends_on" in _one(errors)


@pytest.mark.parametrize("deps", [[1], [2], [9]])
def test_depends_on_must_reference_an_earlier_existing_step(deps):
    errors = _errors(_plan(_step(1, depends_on=deps)))
    assert "depends_on" in _one(errors)


@pytest.mark.parametrize("numbers", [[1, 3], [0, 1], [1, 1], [2, 1]])
def test_step_numbers_must_be_contiguous(numbers):
    errors = _errors(_plan(*[_step(n) for n in numbers]))
    assert "numbered" in _one(errors)


def test_goal_must_be_non_empty():
    plan = parse_plan(_plan(), run_id=RUN, goal="   ", seed=1)
    errors = validate_plan(plan, registry=_registry())
    assert "goal" in _one(errors)


def test_seed_must_be_an_integer():
    plan = parse_plan(_plan(), run_id=RUN, goal=GOAL, seed="seven")   # type: ignore[arg-type]
    errors = validate_plan(plan, registry=_registry())
    assert "seed" in _one(errors)


def test_run_id_must_match_the_run():
    plan = Plan(run_id="other", goal=GOAL, seed=1, steps=[])
    errors = validate_plan(plan, registry=_registry(), expected_run_id=RUN)
    assert "run_id" in _one(errors)


def test_plan_cannot_exceed_the_remaining_step_budget():
    errors = _errors(_plan(_step(1), _step(2)), max_steps=1)
    assert "budget" in _one(errors)


def test_run_id_goal_and_seed_come_from_the_orchestrator():
    data = {"run_id": "evil", "goal": "forged", "seed": 99, "steps": [_step()]}
    plan = plan_from_dict(data, run_id=RUN, goal=GOAL, seed=3, registry=_registry())
    assert plan.run_id == RUN and plan.goal == GOAL and plan.seed == 3


# ── structural rejections ────────────────────────────────────────────────────

@pytest.mark.parametrize("data", [
    [], "nope", {}, {"steps": "x"}, {"steps": [1]}, {"steps": [{"step": "1"}]},
])
def test_structurally_invalid_plans_are_rejected(data):
    with pytest.raises(PlanError):
        parse_plan(data, run_id=RUN, goal=GOAL, seed=1)


def test_bad_side_effect_and_depends_on_types_are_rejected():
    with pytest.raises(PlanError, match="side_effect"):
        parse_plan(_plan(_step(side_effect="readonly")), run_id=RUN, goal=GOAL, seed=1)
    with pytest.raises(PlanError, match="depends_on"):
        parse_plan(_plan(_step(depends_on=["1"])), run_id=RUN, goal=GOAL, seed=1)


# ── catalogue ────────────────────────────────────────────────────────────────

def test_tool_catalog_lists_enabled_tools_with_action_kinds():
    catalog = tool_catalog(_registry("headers", "sqli"))
    assert [entry["tool"] for entry in catalog] == ["headers", "sqli"]
    assert catalog[0]["declared_side_effect"] == "read_only"
    assert catalog[1]["declared_side_effect"] == "state_changing"
    assert catalog[1]["action_kinds"] == ["get_inject", "post_form"]


def test_action_kind_catalogue_matches_the_policy_table():
    for tool, kinds in TOOL_ACTION_KINDS.items():
        for kind in kinds:
            assert classify_action(tool, kind, "https://x.test/") != "deny", (tool, kind)
    assert set(SIDE_EFFECTS) == {"read_only", "state_changing"}


def test_every_module_has_a_catalogue_entry():
    from agentic.tools.awptf_scan_tool import MODULE_SPECS
    assert set(MODULE_SPECS) <= set(TOOL_ACTION_KINDS)
