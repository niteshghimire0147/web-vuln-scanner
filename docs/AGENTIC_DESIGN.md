# AWPTF Hybrid Platform — Approved Design (Layers 1–3)

Status: **Phase 0 approved.** This file is the single source of truth. Later
phases cite it (e.g. "per `docs/AGENTIC_DESIGN.md` §B") instead of re-deriving
from the original brief. Scope of the current build: **Phases 0–3 only**;
Phases 4–5 are deferred to v2.

## 0.1 Clean-room statement

Every line of code in this project is original. No ARTEX (AGPL-3.0) source — or
any other project's source — is copied, paraphrased, or vendored. Only public
architectural *patterns* (planner/executor/evaluator separation, evidence-bound
findings, approval gates, budget caps) are used; patterns are not copyrightable.
If an artifact starts to resemble a specific implementation, work stops and the
operator is asked. A `docs/CLEANROOM.md` attestation ships with the code.

## 0.2 Design principle

Layer 1 (AWPTF) stays authoritative and deterministic. Layer 2 (agentic) may
*propose and gather* but cannot *decide truth*: its findings are routed through
the existing `core/verification.py` and reach `confirmed` only on the same
evidence criteria as native findings. The agentic layer is a client of the
core, never a peer that can overrule it. It is off by default; with `--agentic`
off, behavior, reports, exit codes, and all 526 tests are unchanged.

## A. Approval gate (safety-critical)

- **No configuration-based pre-approval.** `agentic.approved_actions` and
  `--agentic-approve` do not exist and are rejected by the profile schema.
- Approval is **interactive-only**, via `--agentic-interactive` (off by
  default) — extended by the **per-action** approval queue of §H.2 (one exact
  `action_id`, never a pattern). When on, each `state_changing` action prompts
  on **stderr** with: tool, URL, method, redacted payload, expected effect,
  reversibility.
- Response timeout → **deny**.
- Non-interactive runs (default): every `state_changing` action is **denied
  with no prompt**; the tool returns `ToolResult(status="needs_approval",
  error=<reason>, findings=[])` (see §G.3) and the run continues.
- `approval_decision` is recorded in the run ledger for every gated action.
- **Admin paths are always denied**, regardless of mode or prompt.
- `--agentic-interactive` with `--schedule` → **exit 2 at run start**.

## B. Side-effect classification

The table is the policy source; `classify_action(tool_name, action_kind,
endpoint) -> "read_only" | "state_changing" | "deny"` enforces it. **Unknown
`(tool, action_kind)` → `deny`. Admin-path endpoint → `deny`**, overriding tool
and action kind.

| Tool (module) | action_kind | Classification |
|---|---|---|
| headers | get | read_only |
| info | get | read_only |
| crawler | get | read_only |
| crypto | get | read_only |
| sqli | get_inject | read_only |
| sqli | post_form | state_changing |
| xss | get_inject | read_only |
| xss | post_form | state_changing |
| ssrf | get_probe | read_only |
| ssrf | metadata_probe | state_changing |
| api | get | read_only |
| api | bola_enum | read_only |
| api | write_verb (POST/PUT/PATCH/DELETE) | state_changing |
| rate | paced | read_only |
| rate | burst (flood) | state_changing — **NOT implemented (deny in practice)** |
| bac | get_browse | read_only |
| bac | verb_tamper | state_changing |
| auth | login_attempt | state_changing |
| ai | chat_probe | read_only — **only if stateless** (see caveat) |
| *any* | endpoint is admin path | deny |
| *any* | unknown action_kind | deny |

**`ai` chat_probe caveat (confirmed).** `read_only` holds only if the probe is
actually stateless: single turn, no target session-cookie reuse, no write to a
stored-history endpoint. Phase 1 must verify this against the real
`modules/ai_scanner.py`. If the probe reuses the session, is multi-turn, or
persists history, it is `state_changing` and requires interactive approval. The
classification is never taken from the table alone.

**`rate` burst (confirmed).** Paced observation is `read_only` and routed
through the existing per-host `RateLimitManager`. Burst/flood is `state_changing`
and **explicitly not implemented** — the row exists to stop anyone later adding
a flood probe and assuming it is allowed.

## C. `--fail-on` interaction

`--fail-on-include native|agentic|both`, **default `native`**. An agentic
finding counts toward `--fail-on` only if (a) included by `--fail-on-include`
**and** (b) promoted to `confirmed` by the existing verification pipeline;
severity comes from the existing CVSS pipeline. `--fail-on-include agentic` (or
`both`) **without** `--agentic` → **exit 2 at run start**.

## D. `--delta` interaction

Agentic and native findings dedup by the **existing `(type, normalized_url,
parameter)` fingerprint**; **native evidence wins on collision**; report
ordering is by fingerprint; separate ledgers are read. In delta, an agentic
finding absent from a later run is **"not observed," never "resolved."** A
capability-level rollup may be added as a *supplementary* section but never
replaces the finding-level fingerprint.

## E. Flags, storage, scope, coexistence

- `--agentic` — enable Layer 2 (default off).
- `--agentic-profile <path>` — declarative YAML, data-only, same validation as
  automation profiles.
- `--agentic-max-steps <N>` — budget override.
- `--agentic-interactive` — see §A.
- `--agentic-replay <run_id>` — reuse recorded LLM responses and approval
  decisions, revalidate scope, make **no requests to the target**.
- `--fail-on-include native|agentic|both` — see §C.
- `--compliance eu_ai_act|nist_ai_rmf|iso_42001|all` — Layer 3 (v2).
- **`agentic_usage` block** `{llm_calls, prompt_tokens, completion_tokens,
  total_tokens, estimated_cost, provider, model}` — **omitted entirely when
  `--agentic` is off**; JSON/SARIF then byte-identical to v2.1.3. Present in
  SARIF run properties when on; `verification_status` of agentic findings is
  unchanged in SARIF. **Implemented (Phase 3):** the block now carries the real
  numbers, aggregated from the run's recorded LLM exchanges by the orchestrator
  (`agentic/orchestrator.py`); `estimated_cost` is computed from the operator
  price table `agentic.pricing` and is `null` when that table is absent or
  incomplete (never fabricated); with `--agentic` on and no orchestrator run the
  block stays present with zeros. A replay computes its block from the replayed
  exchanges with the replay run's own profile (§0.5/§0.6 notes,
  docs/AGENTIC.md §13.8).
- **`estimated_cost`** — from an operator-configured price table; **`null` when
  not configured**; never fabricated.
- **Per-tool-call timeout**, independent of the wall-clock budget; on timeout →
  `ToolResult(status="error", error="timeout")`, run continues.
- **Scope derivation** — CLI `--agentic --url` → origin only, same-origin;
  automation profile + `agentic_profile` → `authorization.scope` list, **not
  widenable**; `--modules` restricts the registry further.
- **Tool registry restricted to the enabled module set.**
- **Interrupt handling** — cooperative stop, `stop_reason="interrupted"`,
  atomic report write, existing exit code preserved.
- **Storage** — per-request evidence files under
  `output/.agentic/evidence/<run_id>/`; run record at
  `output/.agentic/runs/<run_id>.json`; summary in `output/.agentic/state.json`
  (**separate from automation state**). (File persistence lands in Phase 2;
  Phase 1 keeps evidence in memory with the same schema and redaction.)
- **`--llm-verify` coexistence** — separate provider config (`llm_verify.*` vs
  `agentic.*`). `--llm-verify` may review agentic findings (they enter as
  `suspected`); `--llm-promote` cannot promote past evidence-based `confirmed`.
- **Automation profile `agentic:` block** — data-only; `agentic_profile` is a
  path string resolved relative to the automation profile directory;
  `approved_actions`, execution-shaped keys, and scope expansion are **rejected
  with exit 2**.

## F. Settled design answers

1. **Scope predicate** — self-contained `core/scope.py` with `is_in_scope(url,
   scope_list)`, normalizing scheme/host/port (mirroring
   `core/result_collector.normalise_url`'s netloc/default-port logic), called
   per action. No dependency on the console validator.
2. **LLM provider** — OpenAI-compatible only: `agentic.base_url`,
   `agentic.api_key_env` (default `AGENTIC_API_KEY`), `agentic.model`. No
   Anthropic.
3. **Target type** — the agentic-only probes (v2) assume an AI/agent target; a
   minimal local mock agent (chat + tool + retrieval endpoints on 127.0.0.1) is
   built in Phase 7.
4. **Build scope** — Phases 0–3 first; Phases 4–5 deferred to v2.

## G. Restored amendments (detail)

### G.1 Evidence store security
Generated, traversal-safe request IDs (never built from user input); restricted
file permissions on `output/.agentic/evidence/<run_id>/`; total-size cap;
documented retention policy; redaction applies to **both** request and response
headers and bodies; cookies never stored in full; excerpts bounded (default 512
chars, matching `core/llm_verifier`). PII redaction is **out of scope for v1**;
evidence retention and residual PII risk are the operator's responsibility and
are documented in `docs/COMPLIANCE.md`. An optional `--evidence-redact-pii`
flag is deferred (not implemented in v1).

**Implemented (Phase 2).** `agentic/evidence_store.py` (shared helpers in
`agentic/storage.py`): one file per exchange at
`output/.agentic/evidence/<run_id>/<id>.json`; `id = ev-<6 digits>-<16 hex>`
generated internally (never from a URL or user input); `run_id` validated
(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`); symlink / Windows reparse-point and
containment checks; directories `0o700`, files `0o600` (atomic write);
per-run cap `agentic.evidence_max_bytes` (default 100 MB) →
`EvidenceCapExceeded` + `stop_reason="evidence_cap"`; retention
`agentic.evidence_retention_days` (default 30) pruned at run start; redaction
through `core.llm_verifier.redact` (scrub-then-truncate, 512 chars) **before**
persistence on both request and response headers and bodies;
`Cookie`/`Set-Cookie`/`Authorization` are never stored. No PII redaction and
no `--evidence-redact-pii` flag (docs/COMPLIANCE.md).

### G.2 Rate-limit integration
Every agentic tool call routes through the existing per-host
`RateLimitManager`. A paused host stops agentic actions; the run records
`stop_reason: "host_paused"` and continues with other hosts if any. The agentic
layer **never** calls `authorize_resume(host)` automatically. Budget
accounting: a request rejected because the host is paused **does not** consume
request budget (it never left the client).

**Implemented (Phase 2).** `agentic/budget.py::Budget.record_paused_request()`
counts a request refused because its host is paused and does not consume the
request budget; the tool call that was invoked still counts as one step and one
tool call, and a pause alone is not a `stop_reason` (C1 ruling). The agentic
run uses the same `RateLimitManager`-guarded session; the agentic layer never
calls `authorize_resume(host)`. The executor records
`stop_reason: "host_paused"` when a paused host stops the remaining actions
(Phase 3).

### G.3 `ToolResult` status consistency
A denied `state_changing` action returns `ToolResult(status="needs_approval",
error=<reason>, findings=[])` — status is `needs_approval`, not `skipped`; the
reason goes in `error`. An out-of-scope target returns `status="skipped"`. A
module exception or per-call timeout returns `status="error"`.

**Implemented (Phase 2).** `agentic/approval.py` → `needs_approval` for a
denied state-changing action (interactive or not);
`agentic/tools/awptf_scan_tool.py` → `skipped` for a blocked / not-allowed /
out-of-scope host; `agentic/budget.py::run_tool_call` →
`ToolResult(status="error", error="timeout")` for a per-call timeout and
`error` for a module exception.

## H. Clean-room feature amendments (Phase 2)

Status: **approved and implemented in Phase 2.** Four clean-room additions that
extend the approved baseline (§A–§G) without changing it. They are original
work — no ARTEX source, no paraphrase, no vendored code; only public
architectural patterns (per-run coverage bookkeeping, a per-action approval
queue, a host block list, a recording HTTP transport wrapper). All four are
inert when `--agentic` is off: no directory is created and no report, exit code
or ledger changes.

### H.1 Coverage ledger

Per-run JSON at `output/.agentic/coverage/<run_id>.json` recording, for each
discovered asset (URL / parameter / endpoint), which modules have been run
against it and with what outcome. It sits on top of the evidence store and the
tool registry — no new engine, no new probe, no new decision.

```json
{
  "version": 1,
  "run_id": "<run_id>",
  "assets": [
    {
      "asset_id": "as-000001-0123456789abcdef",
      "url": "https://example.test/item?id=1",
      "parameter": "id",
      "endpoint": "/item",
      "modules_run": [
        {"module": "sqli", "action_kind": "get_inject", "status": "ok",
         "finding_count": 1,
         "evidence_refs": ["ev-000001-0123456789abcdef"]}
      ],
      "last_updated": "2026-12-28T10:00:00Z"
    }
  ]
}
```

- `asset_id` is generated internally (`as-<6-digit sequence>-<16 hex>`) and is
  traversal-safe; it is never derived from a URL or any user-supplied text.
  Assets are deduplicated by `(url, parameter, endpoint)`.
- `modules_run` is appended once per tool call: `module` is the tool name,
  `action_kind` the classified action, `status` the `ToolResult.status`,
  `finding_count` the number of findings returned, and `evidence_refs` the
  evidence-store ids for that call (§H.4).
- `last_updated` refreshes on each write.
- The ledger is a **planning** input only (Phase 3). It never creates, alters,
  promotes or suppresses a finding; verification stays in
  `core/verification.py`.
- Written atomically with the same `0o600`/`0o700` permissions as the evidence
  store. A corrupt ledger is treated as empty (never fatal).
- Retention follows `agentic.evidence_retention_days` (default 30): pruned at
  run start alongside the evidence files.

### H.2 Approval queue file

`output/.agentic/approvals/<run_id>.jsonl` — append-only JSON Lines, one object
per pending or decided `state_changing` action:

```json
{"action_id": "ap-0123456789abcdef", "tool": "sqli",
 "url": "https://example.test/item", "method": "POST",
 "redacted_payload": "id=1&q=[REDACTED]",
 "expected_effect": "submits one form POST", "reversibility": "reversible",
 "requested_at": "2026-12-28T10:00:00Z", "decision": "pending",
 "decided_at": null, "operator_response": null, "reason": null}
```

- `redacted_payload` is redacted with the evidence-store rules (§G.1) before it
  is written; the raw payload is never stored.
- `action_id` is generated internally and is traversal-safe; it is never
  derived from a path. A decision is a second line with the same `action_id`
  and `decision` `"approved"` or `"denied"` plus `decided_at`,
  `operator_response` and `reason`.
- **Non-interactive runs** (default, CI, `--schedule`, `--agentic-interactive`
  off) append a `pending` entry and deny: `ToolResult(status="needs_approval",
  ...)` per §G.3; the run continues.
- **Out-of-band approval is per-action only.** `--agentic-approve-action
  <action_id> <run_id>` records `decision="approved"` for that exact
  `action_id` in that run's queue and exits. It is not a configuration
  mechanism: no patterns, no wildcards, no host/path globs, no list in
  `config.yaml` or in a profile. `--agentic-approve` and
  `agentic.approved_actions` do not exist (the flag is rejected by the parser;
  the key is rejected by the profile schema).
- The executor re-reads the queue before every `state_changing` action and
  honours an approval only for the exact `action_id` it is about to perform
  (matched on tool + method + url + payload fingerprint). An approval is
  single-use and never transfers to another action.
- **Admin paths are always denied** regardless of queue decision or prompt
  (§B). `classify_action` is not changed.
- `approval_decision` is still recorded in the run ledger for every gated
  action (§A).
- This amends §A's "interactive-only" wording: approval is interactive **or**
  a per-action queue decision (§H.2). The "no configuration-based pre-approval"
  rule of §A is unchanged.

### H.3 Per-task allow/block lists

- `agentic.allow_hosts` and `agentic.block_hosts` — data-only lists of hostnames
  in the agentic profile schema (also accepted in the `agentic:` block of an
  automation profile).
- `block_hosts` is checked **before** the scope check: a blocked host is denied
  even when it is in scope. A denied host yields
  `ToolResult(status="skipped", error="host blocked",
  meta={"reason": "host_blocked"})`.
- `allow_hosts`, when set, is an **additional** restriction on top of scope
  (intersection): the host must be in scope **and** match `allow_hosts`.
- Default `block_hosts` for v1: `.gov`, `.gov.cn`, `.edu`, `.edu.cn`
  (case-insensitive DNS-label suffix match). An explicit empty list is valid and
  means "no block list"; `allow_hosts: []` means "no extra restriction".
- Profile-schema validation rejects unknown keys, execution-shaped keys
  (`run`, `command`, `exec`, `shell`, `script`, `hooks`, …), `approved_actions`
  and any scope expansion (exit 2).
- Native scanning is unchanged: the lists only gate agentic actions.

### H.4 Full-traffic capture per tool call

- `awptf_scan_tool` wraps the session handed to the module so that **every**
  request/response exchange made by the tool call is recorded into the evidence
  store — not only the response that triggered a finding. Multi-request modules
  (time-based SQLi baseline + repeat, SSRF probes, auth lockout checks) are
  captured in full.
- A session clone (`clone_session`) made by a module inherits the same recorder
  for the duration of the call, so clone traffic is captured too.
- Redaction and the 512-char excerpt rule apply to every captured exchange.
- `attach_response_context` continues to work unchanged for the finding it
  produces; the additional captures are additive: `finding["evidence_refs"]`
  (list) plus the ids on the tool-call record
  (`ToolResult.meta["traffic_refs"]` and the coverage ledger's
  `modules_run[].evidence_refs`). `ToolResult.requests` keeps its Phase 1
  meaning (the finding evidence refs) so existing behaviour is unchanged.
- When no evidence store is supplied, no capture is recorded.

## 0.5 Plan object schema (planner output, Phase 3)
Typed and schema-validated; invalid plans are rejected, not coerced:
`Plan{run_id, goal, seed, steps[]}`, `PlanStep{step, tool, inputs, side_effect,
rationale, depends_on[]}`. The planner cannot downgrade a tool's `side_effect`;
`depends_on` must be acyclic and backward-referencing; `inputs` must pass the
tool's `validate_inputs`.

**Implemented (Phase 3).** `agentic/plan.py` (`Plan`, `PlanStep`, `parse_plan`,
`validate_plan`, `tool_catalog`, `coverage_summary`), `agentic/planner.py`
(`Planner`: prompt with a `<<<TARGET DATA … DATA>>>` untrusted block, one
retry with the validation errors fed back, `PlanInvalid` on the second
failure, `BudgetExceeded` when the LLM token budget is spent,
`LLMProviderError` from the client), `agentic/evaluator.py` (its optional
`next_plan` goes through the same `plan_from_dict`/`validate_plan`) and
`agentic/llm_client.py` (`LLMConfig.from_profile`: `base_url` + `model`
required → `LLMConfigError` at run start; `api_key_env` default
`AGENTIC_API_KEY`, read from the environment only; `estimate_cost` → `None`
unless both price entries are configured). Only `steps` is read from the model
reply; `run_id`/`goal`/`seed` are filled by the orchestrator. `validate_plan`
rejects: unknown/disabled tool, admin path or unknown action pair
(`classify_action` → `deny`), a `side_effect` downgrade against
`classify_action`, invalid `inputs`, self/forward/unknown `depends_on`,
non-contiguous steps, an empty goal, a non-int seed and more steps than the
remaining `max_steps`.

## 0.6 Anti-hallucination gate (Phase 3)
A finding is admitted only if a deterministic extractor locates the claimed
signal verbatim (or via a fixed parse) inside a real evidence entry for that
run. Pass → handed to `core/verification.py` as `suspected`; verification may
raise to `confirmed` only by its existing criteria. Fail → dropped or
`unverified`, never `confirmed`. No LLM assertion ever becomes a finding on its
own; the LLM only selects the next tool.

**Implemented (Phase 3).** `agentic/anti_hallucination.py` (`admit`,
`admit_all`, `AdmitResult{admitted, reason, verification_status_hint,
extractor, evidence_ref}`). It imports no LLM client / planner / evaluator and
makes no call of any kind: an LLM verdict — even a mocked "confirmed" — cannot
admit a finding (proven by `agentic/tests/test_anti_hallucination.py`, including
an AST import scan). The evidence entry is read by `evidence_ref` then
`evidence_refs`, must exist and must carry the same `run_id`; only the stored
`response.body_excerpt` is inspected. Extractors: `sqli` →
`modules.false_positive_filter.FalsePositiveFilter.evaluate_sqli` (DB error
signature in the body), `xss` → `FalsePositiveFilter.evaluate_xss` (payload
unencoded in the body), `generic` → the finding's `evidence` field verbatim in
the body — the existing validators are reused, not re-implemented. The hint is
only ever `suspected` or `unverified`. The executor applies the gate to every
finding a tool returns before it enters the finding set: admitted findings are
set to `suspected` and handed to `core/verification.py`; refused findings are
recorded as `unverified` with the reason (the run record's `findings_summary`
keeps per-module admitted/dropped counts and drop reasons). Because the shipped
modules put a human-readable proof line in `evidence`, only SQLi/XSS findings
are admitted in Phase 3; per-class extractors for the other classes (parsing
the `evidence` claim) are Phase 4 work inside `agentic/` only. The 512-char
redacted `body_excerpt` cap (§G.1) still bounds what an extractor can see.

## Data model (extend, don't replace)
Findings keep the existing schema and add optional fields: `source`
(`native|agentic|imported`), `agentic_run_id`, `agentic_step`, `evidence_ref`,
`evidence_refs` (the additive full-traffic exchange ids, §H.4),
`compliance_refs`. Verification taxonomy is unchanged and authoritative.

## Package layout
`agentic/` — Phase 1: `tools/base_tool`, `tools/awptf_scan_tool`,
`tool_registry`, `classify_action`, `evidence_store`. Phase 2:
`approval` (gate + §H.2 queue), `budget`, `profile`, `storage`,
`coverage` (§H.1), `replay` (run records, state ledger, replay/§D delta,
`agentic_usage`). Phase 3: `llm_client`, `plan`, `planner`, `anti_hallucination`,
`executor`, `evaluator`, `orchestrator` (the loop, the replay adapters and
`OrchestratorResult`), plus the additive CLI wiring and the `--fail-on-include`
filter in `main.py`.
`compliance/` (v2), `core/scope.py` (new), and additive flags in `main.py`. No
existing directory is reorganized; no existing schema, exit code, or report
changes when the new features are off (with `--agentic` off, JSON and SARIF are
byte-identical to `fdcebde` after normalising wall-clock fields —
docs/AGENTIC.md §13.9).
