"""Plan object schema for the agentic plane (Layer 2) — §0.5.

Typed and schema-validated; **invalid plans are rejected, not coerced**
(docs/AGENTIC_DESIGN.md §0.5)::

    Plan{run_id, goal, seed, steps[]}
    PlanStep{step, tool, inputs, side_effect, rationale, depends_on[]}

Rules enforced by :func:`validate_plan`:

* the tool must be enabled in the run's tool registry (restricted to the
  operator-enabled module set);
* a step's ``side_effect`` may not be lower than the authoritative
  ``classify_action(tool, action_kind, endpoint)``: a ``state_changing``
  action — or an admin path / unknown action pair, which classify as
  ``deny`` — is rejected, so the planner can never downgrade a state-changing
  tool. A tool whose *worst case* is state-changing may still declare
  ``read_only`` for an action kind that is itself classified ``read_only``
  (e.g. ``ai`` / ``chat_probe``);
* ``depends_on`` must reference earlier steps only (backward-referencing and
  therefore acyclic) and every referenced step must exist;
* ``inputs`` must pass the tool's ``validate_inputs``;
* step numbers are contiguous ``1..N``, in order;
* ``goal`` is a non-empty string and ``seed`` is an int;
* the plan cannot ask for more steps than the remaining ``max_steps`` budget.

``run_id``, ``goal`` and ``seed`` are owned by the orchestrator: only the
``steps`` list is read from untrusted model output.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from agentic.classify_action import classify_action, is_admin_path

SIDE_EFFECTS: Tuple[str, ...] = ("read_only", "state_changing")

# Action kinds each tool may declare (docs/AGENTIC_DESIGN.md §B). The planner
# offers these in the catalogue; validate_plan() rejects anything that
# classify_action() denies. test_plan.py asserts this table never drifts from
# the policy table.
TOOL_ACTION_KINDS: Dict[str, Tuple[str, ...]] = {
    "headers": ("get",),
    "info":    ("get",),
    "crypto":  ("get",),
    "sqli":    ("get_inject", "post_form"),
    "xss":     ("get_inject", "post_form"),
    "ssrf":    ("get_probe", "metadata_probe"),
    "api":     ("get", "bola_enum", "write_verb"),
    "bac":     ("get_browse", "verb_tamper"),
    "auth":    ("login_attempt",),
    "ai":      ("chat_probe", "live_post"),
    # Phase 4 (§I.4): agentic-only tools; not in the native module registry.
    "nmap":       ("port_scan", "version_scan", "safe_script"),
    "subdomains": ("enumerate",),
    "server_analysis": ("get",),
    "vuln_lookup": ("lookup",),
    # Phase 6 (§K.1): agentic-only, read-only browser render.
    "browser":    ("render",),
    # Phase 8 (§L.4): native injection modules, GET-only in this release.
    "lfi":        ("get_inject", "post_form"),
    "ssti":       ("get_inject", "post_form"),
    "xxe":        ("get_inject", "post_form"),
    "cmdi":       ("get_inject", "post_form"),
    # Phase 12 (§M): detection-depth modules (detection only).
    "nosqli":     ("get_inject", "post_form"),
    "ldap":       ("get_inject", "post_form"),
    "xpath":      ("get_inject", "post_form"),
    "deser":      ("post_probe",),
    "graphql":    ("query_probe",),
    # Phase 12c (§M.11): optional local payload-list lookup helper (not registered in
    # ToolRegistry in this batch) — read-only policy pair, local files only.
    "payload_lookup": ("lookup",),
}

_TOOL_DESCRIPTIONS: Dict[str, str] = {
    "headers": "security response header audit (HSTS, CSP, X-Frame-Options, ...)",
    "info":    "information disclosure / exposed sensitive paths",
    "crypto":  "cryptographic failures (TLS, weak algorithms, insecure cookies)",
    "sqli":    "SQL injection scan over forms and URL parameters",
    "xss":     "cross-site scripting scan over forms and URL parameters",
    "ssrf":    "server-side request forgery probes",
    "api":     "API security checks (BOLA, broken auth, write verbs)",
    "bac":     "broken access control / IDOR",
    "auth":    "broken authentication (default credentials, JWT)",
    "ai":      "AI/LLM surface checks (chat probe, live post)",
    "nmap":    "read-only port / service scan of the single in-scope host (agentic-only)",
    "subdomains": ("DNS-only subdomain enumeration of the target's registered domain "
                   "(agentic-only; discovered hosts are NOT in scope)"),
    "server_analysis": ("one GET: server banner headers + technology markers "
                        "(agentic-only)"),
    "vuln_lookup": ("offline lookup of a product/version in the operator-supplied "
                    "CVE database (agentic-only, no network)"),
    "browser": ("render one in-scope URL in headless Chromium and inspect the rendered "
                "page — HTML, same-origin JS secrets, third-party scripts, DOM-XSS "
                "signals, forms, cookie names (agentic-only, read-only, needs Playwright)"),
    "lfi": ("local file inclusion (path traversal) over URL parameters and GET forms — "
            "uses built-in payloads from data/lfi.txt; custom payloads not supported in "
            "this release"),
    "ssti": ("server-side template injection (arithmetic probe + cross-check) over URL "
             "parameters and GET forms — uses built-in payloads from data/ssti.txt; "
             "custom payloads not supported in this release"),
    "xxe": ("XML external entity injection (query-parameter XML only, file-read markers) "
            "over XML-suggestive URL parameters and GET forms — uses built-in payloads "
            "from data/xxe.txt; custom payloads not supported in this release"),
    "cmdi": ("OS command injection — output markers (uid=/gid=/groups=) and timing "
             "probes (sleep / ping) over URL parameters and GET forms — uses built-in "
             "payloads from data/cmdi.txt; custom payloads not supported in this release"),
    "nosqli": ("NoSQL injection — operator payloads ($ne/$gt/$regex/$where/$exists/$in), "
               "$where timing probes and a $ne/$eq boolean contrast over URL parameters "
               "and GET forms (detection only)"),
    "ldap": ("LDAP injection — filter metacharacter payloads with an error-marker pair "
             "over URL parameters and GET forms (detection only)"),
    "deser": ("insecure deserialization — benign malformed / made-up-class bodies for "
              "Java, Python pickle, PHP serialize, YAML and JSON type hints (detection only)"),
    "xpath": ("XPath injection — XPath syntax payloads with frozen error markers over "
              "URL parameters and GET forms (detection only)"),
    "graphql": ("GraphQL testing — endpoint discovery, introspection, query depth / alias "
                "/ batching abuse and verbose error disclosure (all informational)"),
}


class PlanError(ValueError):
    """A plan was rejected (§0.5). ``errors`` lists every problem found."""

    def __init__(self, errors: Sequence[str]) -> None:
        self.errors: List[str] = [str(e) for e in errors] or ["invalid plan"]
        super().__init__("; ".join(self.errors))


@dataclass(frozen=True)
class PlanStep:
    """One planned tool call (§0.5)."""

    step: int
    tool: str
    inputs: Dict[str, Any]
    side_effect: str
    rationale: str = ""
    depends_on: List[int] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """JSON-serialisable step."""
        return {
            "step": self.step,
            "tool": self.tool,
            "inputs": dict(self.inputs),
            "side_effect": self.side_effect,
            "rationale": self.rationale,
            "depends_on": list(self.depends_on),
        }


@dataclass(frozen=True)
class Plan:
    """A validated plan (§0.5): ``run_id``, ``goal``, ``seed`` and ordered steps."""

    run_id: str
    goal: str
    seed: int
    steps: List[PlanStep] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """JSON-serialisable plan (the run-record representation)."""
        return {
            "run_id": self.run_id,
            "goal": self.goal,
            "seed": self.seed,
            "steps": [step.to_dict() for step in self.steps],
        }


def _is_int(value: Any) -> bool:
    """True for a real int (``bool`` is not accepted as an int here)."""
    return isinstance(value, int) and not isinstance(value, bool)


def parse_plan(data: Any, *, run_id: str, goal: str, seed: int) -> Plan:
    """Build a :class:`Plan` from untrusted model output (structural checks only).

    Only ``data["steps"]`` is read: ``run_id``, ``goal`` and ``seed`` come from
    the orchestrator. Structural problems raise :class:`PlanError`; the policy
    checks live in :func:`validate_plan`.
    """
    if not isinstance(data, dict):
        raise PlanError(["plan must be a JSON object"])
    raw_steps = data.get("steps")
    if not isinstance(raw_steps, list):
        raise PlanError(["plan.steps must be a list"])
    errors: List[str] = []
    steps: List[PlanStep] = []
    for index, raw in enumerate(raw_steps):
        where = f"steps[{index}]"
        if not isinstance(raw, dict):
            errors.append(f"{where} must be an object")
            continue
        number = raw.get("step")
        if not _is_int(number):
            errors.append(f"{where}.step must be an integer")
            continue
        tool = raw.get("tool")
        if not isinstance(tool, str) or not tool.strip():
            errors.append(f"{where}.tool must be a non-empty string")
            continue
        inputs = raw.get("inputs")
        if not isinstance(inputs, dict):
            errors.append(f"{where}.inputs must be an object")
            continue
        side_effect = raw.get("side_effect")
        if side_effect not in SIDE_EFFECTS:
            errors.append(
                f"{where}.side_effect must be one of {list(SIDE_EFFECTS)}, "
                f"got {side_effect!r}")
            continue
        rationale = raw.get("rationale", "")
        if not isinstance(rationale, str):
            errors.append(f"{where}.rationale must be a string")
            continue
        depends_on = raw.get("depends_on", [])
        if not isinstance(depends_on, list) or not all(_is_int(d) for d in depends_on):
            errors.append(f"{where}.depends_on must be a list of integers")
            continue
        steps.append(PlanStep(step=number, tool=tool, inputs=dict(inputs),
                              side_effect=side_effect, rationale=rationale,
                              depends_on=list(depends_on)))
    if errors:
        raise PlanError(errors)
    return Plan(run_id=run_id, goal=goal, seed=seed, steps=steps)


def validate_plan(
    plan: Plan,
    *,
    registry: Any,
    max_steps: Optional[int] = None,
    expected_run_id: Optional[str] = None,
) -> List[str]:
    """Return every §0.5 violation in *plan*; an empty list means it is valid."""
    errors: List[str] = []
    if not isinstance(plan.goal, str) or not plan.goal.strip():
        errors.append("plan.goal must be a non-empty string")
    if not _is_int(plan.seed):
        errors.append("plan.seed must be an integer")
    if expected_run_id is not None and plan.run_id != expected_run_id:
        errors.append(
            f"plan.run_id {plan.run_id!r} does not match the run {expected_run_id!r}")
    steps = list(plan.steps or [])
    if max_steps is not None and len(steps) > int(max_steps):
        errors.append(
            f"plan has {len(steps)} step(s) but only {int(max_steps)} step(s) of "
            "budget remain")
    numbers = [step.step for step in steps]
    if numbers != list(range(1, len(steps) + 1)):
        errors.append(
            f"plan.steps must be numbered 1..{len(steps)} in order, got {numbers}")
    known = set(numbers)
    for step in steps:
        where = f"step {step.step} ({step.tool})"
        if step.side_effect not in SIDE_EFFECTS:
            errors.append(f"{where}: side_effect must be one of {list(SIDE_EFFECTS)}")
        if step.tool not in registry:
            errors.append(f"{where}: unknown or disabled tool {step.tool!r}")
            continue
        tool = registry.get(step.tool)
        action_kind = step.inputs.get("action_kind")
        endpoint = step.inputs.get("url")
        endpoint = endpoint if isinstance(endpoint, str) else ""
        if not isinstance(action_kind, str) or not action_kind.strip():
            errors.append(
                f"{where}: inputs.action_kind is required (docs/AGENTIC_DESIGN.md §B)")
        else:
            verdict = classify_action(step.tool, action_kind, endpoint)
            if verdict == "deny":
                why = ("admin paths are always denied" if is_admin_path(endpoint)
                       else f"{step.tool}/{action_kind} is not an allowed action pair")
                errors.append(f"{where}: denied by policy — {why}")
            elif verdict == "state_changing" and step.side_effect != "state_changing":
                errors.append(
                    f"{where}: side_effect downgrade rejected — "
                    f"{step.tool}/{action_kind} is classified state_changing")
        try:
            tool.validate_inputs(step.inputs)
        except ValueError as exc:
            errors.append(f"{where}: invalid inputs: {exc}")
        for dep in step.depends_on:
            if dep not in known:
                errors.append(f"{where}: depends_on references unknown step {dep}")
            elif dep >= step.step:
                errors.append(
                    f"{where}: depends_on must reference an earlier step (got {dep}); "
                    "the dependency graph is backward-referencing and acyclic")
    return errors


def plan_from_dict(
    data: Any,
    *,
    run_id: str,
    goal: str,
    seed: int,
    registry: Any,
    max_steps: Optional[int] = None,
) -> Plan:
    """Parse *data* and validate it; raises :class:`PlanError` on any violation."""
    plan = parse_plan(data, run_id=run_id, goal=goal, seed=seed)
    errors = validate_plan(plan, registry=registry, max_steps=max_steps,
                           expected_run_id=run_id)
    if errors:
        raise PlanError(errors)
    return plan


# Bounds for the bounded coverage summary offered to the planner / evaluator (§H.1).
_MAX_COVERAGE_ASSETS = 40
_MAX_RUNS_PER_ASSET = 10


def coverage_summary(coverage: Any) -> Dict[str, Any]:
    """A bounded, JSON-serialisable summary of the coverage ledger (§H.1).

    The ledger is a **planning** input only: this never alters a finding. Both
    the planner and the evaluator read the same summary.
    """
    if coverage is None:
        return {"assets": []}
    doc: Any = coverage
    if hasattr(coverage, "snapshot"):
        try:
            doc = coverage.snapshot()
        except Exception:                    # pragma: no cover - defensive
            doc = None
    if not isinstance(doc, dict):
        return {"assets": []}
    assets: List[Dict[str, Any]] = []
    for asset in list(doc.get("assets") or [])[:_MAX_COVERAGE_ASSETS]:
        if not isinstance(asset, dict):
            continue
        runs: List[Dict[str, Any]] = []
        for run in list(asset.get("modules_run") or [])[-_MAX_RUNS_PER_ASSET:]:
            if not isinstance(run, dict):
                continue
            runs.append({
                "module": run.get("module"),
                "action_kind": run.get("action_kind"),
                "status": run.get("status"),
                "finding_count": int(run.get("finding_count", 0) or 0),
            })
        assets.append({"url": asset.get("url"), "parameter": asset.get("parameter"),
                       "endpoint": asset.get("endpoint"), "modules_run": runs})
    return {"assets": assets}


def tool_catalog(registry: Any) -> List[Dict[str, Any]]:
    """The catalogue offered to the planner: enabled tools, kinds, worst-case effect."""
    catalog: List[Dict[str, Any]] = []
    for name in registry.names():
        tool = registry.get(name)
        catalog.append({
            "tool": name,
            "description": _TOOL_DESCRIPTIONS.get(name, name),
            "declared_side_effect": getattr(tool, "side_effect", "state_changing"),
            "action_kinds": list(TOOL_ACTION_KINDS.get(name, ())),
            "inputs": {
                "url": "string, required, inside the authorised scope",
                "action_kind": "one of action_kinds",
            },
        })
    return catalog
