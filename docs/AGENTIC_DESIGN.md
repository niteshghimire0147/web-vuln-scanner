# AWPTF Hybrid Platform — Approved Design (Layers 1–3)

Status: **Phase 0 approved.** This file is the single source of truth. Later
phases cite it (e.g. "per `docs/AGENTIC_DESIGN.md` §B") instead of re-deriving
from the original brief. Scope of the current build: **Phases 0–12** (§I:
4a–4d implemented — Phase 4 complete; **§J: 5a–5c implemented and approved —
Phase 5 complete** (§J.6 catalogs ship as `0.1-proposed` pending legal
review); **§K: Phase 6 6a + 6b implemented, tagged `v2.1.3-agentic-phase6`**
(the Phase 7 console is a separate repository, not part of this file);
**§L: Phase 8 8a–8d implemented and approved — Phase 8 complete** (four new
native modules `lfi` / `ssti` / `xxe` / `cmdi`, the three payload-file
extensions, four new finding kinds and the four additive catalog mappings;
`docs/AGENTIC.md` §13.15, `docs/CLEANROOM.md` Phase 8 coverage);
**§M: Phase 12 12a–12d implemented — Phase 12 complete** (five detection-depth
modules `nosqli` / `ldap` / `deser` / `xpath` / `graphql`, the SQLi UNION SELECT
and SSTI `{{config}}` proofs, five gate extractors, the bounded crawler
discovery sources, planner guidance, payload generation for seven modules,
seven `PAYLOAD_DENY` deser markers, five new finding kinds and their additive
catalog mappings; `docs/AGENTIC.md` §13.16, `docs/CLEANROOM.md` Phase 12
coverage)).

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
- `--compliance eu_ai_act|nist_ai_rmf|iso_42001|all` — Layer 3; **Phase 5, see
  §J** (frameworks may also name an operator-supplied catalog).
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
Phase 4 (§I.2) adds one additive evidence-entry field:
`response.headers_scope` — `"complete"` for a §H.4 full-traffic capture,
`"allowlist"` for a partial per-finding record (the default; entries written
before Phase 4 lack the field and count as `"allowlist"`).

## Package layout
`agentic/` — Phase 1: `tools/base_tool`, `tools/awptf_scan_tool`,
`tool_registry`, `classify_action`, `evidence_store`. Phase 2:
`approval` (gate + §H.2 queue), `budget`, `profile`, `storage`,
`coverage` (§H.1), `replay` (run records, state ledger, replay/§D delta,
`agentic_usage`). Phase 3: `llm_client`, `plan`, `planner`, `anti_hallucination`,
`executor`, `evaluator`, `orchestrator` (the loop, the replay adapters and
`OrchestratorResult`), plus the additive CLI wiring and the `--fail-on-include`
filter in `main.py`. Phase 4: `tools/nmap_tool`, `tools/subdomain_tool`,
`tools/server_analysis_tool`, `tools/vuln_lookup_tool`, `domain_scope`
(registered-domain scope exception), the per-class extractors and the
`headers_scope` marker in `anti_hallucination` / `evidence_store`, the
`findings_by_module` view in `planner` / `orchestrator`, and the registry /
profile / CLI wiring in `tool_registry`, `profile` and `main.py`.
Phase 5 (§J): `compliance/data_model`, `compliance/finding_kinds`,
`compliance/catalog`, `compliance/engine`, `compliance/report_block` and the
versioned `compliance/catalogs/*.yaml`. `core/scope.py` (new), and additive flags
in `main.py`. Phase 6 (§K): `tools/browser_tool` (the read-only Playwright
`browser` tool; Playwright imported lazily, never vendored), the `browser`
gate class in `anti_hallucination`, `agentic/tests/test_browser_tool.py` and
`tests/test_browser_byte_identical.py`, and the registry / profile / CLI
wiring in `tool_registry`, `profile`, `config.yaml` and `main.py`.
Phase 12 (§M): `modules/nosqli_scanner`, `modules/ldap_scanner`,
`modules/deser_scanner`, `modules/xpath_scanner`, `modules/graphql_scanner` with
`data/{nosqli,ldap,deser,xpath,graphql}.txt`, the UNION SELECT proof in
`modules/sql_injection`, the `{{config}}` proof in `modules/ssti_scanner`, the
five gate extractors in `agentic/anti_hallucination`, the bounded discovery
sources in `modules/crawler`, the guidance + deeper context in
`agentic/planner` / `agentic/orchestrator`, the extended
`agentic/tools/awptf_scan_tool` payload generation, the local
`agentic/tools/payload_lookup_tool` helper, the five finding kinds in
`compliance/finding_kinds` (26 kinds / 25 mappable) and the additive catalog
rows.
No existing directory is reorganized; no existing schema, exit
code, or report changes when the new features are off (with `--agentic` off,
JSON and SARIF are byte-identical to the Phase 3 tag `v2.1.3-agentic-phase3`
after normalising wall-clock fields — docs/AGENTIC.md §13.9; with
`--compliance` off they are byte-identical to tag `v2.1.3-agentic-phase4`).

## I. Phase 4 — read-only reconnaissance and per-class extractors (approved)

Status: **approved** (operator sign-off 2026-12-28) with two clarifications
written in below: I.1 — an absence check must iterate `evidence_refs` for a
`headers_scope == "complete"` entry (the finding carries both an `"allowlist"`
`evidence_ref` and the `"complete"` traffic refs); I.2 — entries written before
Phase 4 carry no `headers_scope` field and are treated as `"allowlist"`
(absence checks refuse on them). **Batches 4a–4d are implemented — Phase 4 is
complete** (see I.8 for what landed in each batch).

Phase 4 adds read-only reconnaissance tools to Layer 2 and closes the §0.6 gap
left by Phase 3 (only SQLi/XSS findings were admitted). It is additive and
stays inside `agentic/` plus the additive profile keys and registry wiring: no
`modules/`, `core/verification.py`, `core/result_collector.py`,
`core/scanner_engine.py` or `reporter/*` change. None of the new tools is
registered or run when `--agentic` is off; with `--agentic` off the report is
byte-identical to tag `v2.1.3-agentic-phase3` (`cc646f9`) after normalising
wall-clock fields.

### I.0 Explicitly not in Phase 4

**No autonomous exploitation**, and no exploit action of any kind: no
`exploit*` tool, no "attempt every possible exploit", no `nmap --script vuln`
(or any exploit-class / brute / dos / intrusive NSE script), no
sqlmap/hydra/Metasploit, no persistence, web shells or post-exploitation. **No
live internet lookups** for CVE data — the vulnerability lookup is offline and
operator-fed. Payloads are detection-only and bounded (I.5). Not in Phase 4
either: the compliance layer (Phase 5), web-console changes, MCP adapter, live
steering, retest mode, packet capture (tcpdump/tshark).

### I.1 Per-class anti-hallucination extractors (§0.6 extended)

The gate stays deterministic: no LLM call, and `agentic/anti_hallucination.py`
still imports no LLM client / planner / evaluator / orchestrator (the Phase 3
AST import test stays green; a mocked "confirmed" verdict still cannot admit an
unsupported finding). Each class gets a **fixed parse of the finding's own
`evidence` text** into a claim, and the claim is then verified against the
finding's real evidence entry. Hints remain `suspected` / `unverified` only.

| class (`finding_class`) | claim parsed from `evidence` | verified against | admitted when |
|---|---|---|---|
| `sqli` (unchanged) | — | body | FPF `evaluate_sqli`: DB error signature present |
| `xss` (unchanged) | payload | body | FPF `evaluate_xss`: payload reflected unencoded |
| `header` (new) | `GET <url> → Response missing: <H>` | response headers | `<H>` absent from a **complete** response-header capture (I.2) |
| `header` | `<H>: <value>` | response headers | `<H>` present and its stored value contains `<value>` verbatim |
| `header` | `Content-Security-Policy: <csp>` | response headers | stored CSP value contains the claimed text |
| `crypto` (new) | `Target scheme: <scheme>` | `request.url` | scheme of the entry's request URL equals the claim |
| `crypto` | `HTTP GET <url> → <status>` | `request.url`, `response.status` | both match the claim |
| `crypto` | `No '<H>' header found` | response headers | `<H>` absent from a complete capture (HSTS) |
| `crypto` | `Strict-Transport-Security: <value>` | response headers | HSTS present, value contains the claim |
| `crypto` | `Pattern matched near: '<snippet>'` | body | snippet verbatim in the body excerpt |
| `crypto` | `URL: <url>` | `request.url` | the claimed URL is a substring of the request URL |
| `crypto` | `Set-Cookie: <masked>` | — | **refused** — cookies are never stored (§G.1) |
| `info` (new) | `GET <url> → HTTP <status> (<n> bytes) — content validated` | `request.url`, `response.status`, body | URL and status match and the body excerpt is non-empty |
| `info` | `GET <url> → HTTP 403 Forbidden…` | `request.url`, `response.status` | URL matches and status is 403 |
| `info` | `GET <url> → HTTP 200; Disallow: <a, b, …>` | `response.status`, body | status 200 and every listed path appears in the body |
| `info` | `GET <url> → Response contains: '<sig>'` | body | `sig` verbatim in the body excerpt |
| `generic` (unchanged) | the whole `evidence` string | body | verbatim in the body excerpt |
| `nmap` / `subdomains` / `server_analysis` / `vuln_lookup` (4b/4c) | the claimed port / product+version / hostname / banner substring / CVE id | the tool's recorded output capture (I.4) | the claim appears verbatim in that capture |

Rules (all classes):

* `finding_class` resolves by the finding's `module` tag first (`sqli`, `xss`,
  `headers` → `header`, `crypto`, `info`, `nmap`, `subdomains`,
  `server_analysis`, `vuln_lookup`), then by `cwe_id` / title heuristics as in
  Phase 3, else `generic`.
* The parse reads only the finding's own `evidence` text — never target
  content — and the verification reads only the stored evidence entry
  (`evidence_ref` first, then `evidence_refs`, same `run_id`). Both must exist.
* **Absence checks (clarified at approval).** The finding carries both kinds of
  reference: `evidence_ref` — the per-finding record `attach_response_context`
  writes from the four context headers, an `"allowlist"` capture — and
  `evidence_refs` — the §H.4 full-traffic captures, `"complete"`. An absence
  claim (`header` `… Response missing: <H>`, `crypto` `No '<H>' header found`)
  **must iterate `evidence_refs` looking for an entry with
  `response.headers_scope == "complete"` and matching `run_id`**; if only
  `"allowlist"` entries are available the claim is **refused** with a reason —
  absence is never concluded from a partial header map. An entry written before
  Phase 4 has no `headers_scope` field and counts as `"allowlist"` (I.2), so it
  cannot support an absence claim either. An absence check also refuses when the
  header is in fact present, when the header name is not on the response-header
  retention list (I.2), or when the claimed URL is not the entry's
  `request.url`. A claim whose evidence text carries no URL — `crypto`
  `No '<H>' header found` — is anchored to the **finding's own `url`** (found by
  the 4a probe: without that anchor the claim could be "verified" against the
  module's plain-HTTP probe capture, which can never carry HSTS); a finding
  without a `url` is refused.
* A claim that needs data the evidence entry does not retain (e.g. `Set-Cookie`)
  is **refused** with a stated reason (fail closed). Nothing is admitted by
  "no contradiction found". Consequence, documented in docs/AGENTIC.md §13.5:
  crypto findings about cookie flags (`Secure` / `HttpOnly` / `SameSite`) stay
  dropped. **TODO (future extension, not in Phase 4):** record cookie *flags
  only* (name + flag set, never the value) so those claims become verifiable.
* **Implementation note (4a, flagged for review).** When a `header` / `crypto` /
  `info` finding's `evidence` text is not in any claim shape of its class, the
  gate falls back to the `generic` verbatim-in-body rule (the Phase 3 behaviour:
  the whole `evidence` string must appear verbatim in the captured body) and
  reports `extractor: "generic"`, rather than refusing outright. A claim that
  *does* parse is final: a failed verification never falls back. This keeps the
  Phase 3 synthetic gate tests (module `info` / `headers` with traceback
  evidence) green without admitting anything Phase 3 would not have admitted.
  On request the unparsed case becomes a hard refusal; the affected fixtures
  would then need a class-less module tag.
* The gate is applied by the executor to every finding of every tool, unchanged
  (same order, same `suspected` hint, never `confirmed`). A lookup match on a
  version string is **not** proof the vulnerability is present (the version may
  be backported-patched): it stays `suspected`, and confirmation would need
  evidence in the target's own response, which the planner may investigate in a
  follow-up step.

### I.2 Response-header retention for verifiable absence (additive, `agentic/evidence_store.py`)

Phase 2 retains only four response headers (`Content-Type`, `Content-Length`,
`Location`, `Server`; `request_headers` / `response_headers` allow-list in the
evidence store, and the same four from `attach_response_context`). Testing
"`X-Frame-Options` is missing" against a map that can never contain it would be
vacuously true for every response — a hallucination hole, not a check.

Change (inside `agentic/` only):

* the evidence store's **response**-header retention list grows to the audited
  set: the four current headers plus `X-Frame-Options`,
  `Content-Security-Policy`, `X-Content-Type-Options`, `Referrer-Policy`,
  `Permissions-Policy`, `Strict-Transport-Security`, `X-XSS-Protection`,
  `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, `Via`; values are
  still redacted (scrub, 512-char cap); `Cookie`, `Set-Cookie`, `Authorization`
  are still never stored; **request** headers keep their current allow-list;
* an entry recorded from a *complete* response header mapping — the §H.4
  full-traffic capture (`RecordingSession` passes `dict(resp.headers)`) — is
  marked `response.headers_scope: "complete"`. A per-finding record (built from
  the four context headers) is marked `"allowlist"`. The header/crypto
  extractor's **absence** check requires `"complete"`, so an absence claim is
  admitted only from a real full-traffic capture of that exchange; on an
  allow-list capture the absence check is refused with a reason. Presence /
  value claims work on either.
* No `modules/` change is needed: the complete mapping already reaches the store
  through the §H.4 recorder. Phase 2 evidence-store tests do not pin the narrow
  list (they assert cookies/auth are absent and that `Server`/`Content-Type`
  are kept).
* **Conservative default (clarified at approval).** Entries recorded before
  Phase 4 carry no `response.headers_scope` field. The gate treats a missing
  field as `"allowlist"` (`anti_hallucination.headers_scope_of` returns
  `"complete"` only for an explicit `"complete"`), so an absence check refuses
  on them.
* Only the per-run `record(...)` path marks scope: `RecordingSession` (the §H.4
  full-traffic capture) passes `response_headers_complete=True`; the per-finding
  record keeps the default `False`.

### I.3 Planner visibility of dropped findings (4a)

The run's per-module drop data (already in `findings_summary`: `modules` and
`dropped_reasons`) is surfaced to the planner as `findings_by_module` **inside
the `<<<TARGET DATA … DATA>>>` untrusted-data block**:

```json
{"headers": {"admitted": 0, "dropped": 7,
             "dropped_reasons": ["generic extractor: evidence field does not appear verbatim …",
                                 "…"]}}
```

* per module: `admitted`, `dropped`, and up to **3** distinct drop reasons
  (bounded, deduplicated, each ≤ 200 chars); at most 10 modules listed;
* sourced from `findings_summary` (the orchestrator computes it from the same
  accumulator the run record uses), so the prompt and the run record agree;
* the planner system prompt gains one line: `findings_by_module` shows why a
  tool's findings are being dropped — do not re-plan the same tool call for the
  same reason;
* target-derived text (titles / reasons) stays inside the untrusted block; no
  finding is altered, promoted or suppressed by this (it is a planning input
  only).

### I.4 New read-only tools (4b, 4c)

`classify_action` entries (all `read_only`; unknown pairs stay `deny`; admin
paths still `deny` regardless): `("nmap", "port_scan")`, `("nmap",
"version_scan")`, `("nmap", "safe_script")`, `("subdomains", "enumerate")`,
`("server_analysis", "get")`, `("vuln_lookup", "lookup")`. `TOOL_ACTION_KINDS`
in `agentic/plan.py` gains the same rows (the drift test keeps them equal).
All four tools are agentic-only: they are **not** registered, not in the
catalogue and never run when `--agentic` is off.

| tool | action_kind(s) | inputs | what it does → capture → findings | limits / error codes |
|---|---|---|---|---|
| `nmap` | `port_scan` (TCP connect scan), `version_scan` (`-sV`), `safe_script` (a fixed **safe**-category NSE allow-list) | `url` — its host must be the in-scope target host | runs `nmap` with XML output (`-oX -`), parses the XML with `xml.etree` (no shell string building: argv list); one evidence entry per finding holding the bounded, redacted `<port>` block; findings `{type: "open_port" / "service_version" / "nmap_script", target, port, protocol, product, version, cwe_id: "", severity, evidence: "nmap: <host> <port>/<proto> open <product> <version>"}` | scope = single host (the target's host, re-validated by the executor as usual); `--script` restricted to the safe allow-list (`--script vuln`, `exploit`, `brute`, `dos`, `intrusive` never passed); per-call timeout from the budget; missing binary → `status="error", error="nmap_not_installed"` (run continues) |
| `subdomains` | `enumerate` | `url` (the in-scope target; the registered domain is derived from it) | runs `subfinder -d <domain> -silent` when the binary exists, else a **pure-Python fallback**: DNS resolution of a fixed small label list (≤ 20 labels) — no HTTP; discovered hosts are appended to the **coverage ledger** as new assets (`url = https://<host>`) and returned as `INFORMATIONAL` findings `{type: "subdomain_discovery", target: <host>, evidence: "subdomains: <host> listed in <domain> output"}` whose evidence entry holds the bounded output line | **discovered subdomains are NOT in scope**: the executor's scope re-validation refuses any later step against them (`status="skipped"`, `reason="out_of_scope"`) unless the operator has widened scope; per-target cap `agentic.subdomain_cap` (default 50); binary + fallback unavailable → `status="error", error="subfinder_not_installed"` |
| `server_analysis` | `get` | `url` (in scope) | one GET through the rate-limit-guarded session (captured by §H.4); parses headers + body of that one response: version disclosure from `Server`/`X-Powered-By`/`X-AspNet-Version`/`Via` and technology markers (e.g. `<meta name="generator">`, framework cookies names) → findings `{type: "server_banner" / "tech_fingerprint", target, evidence: "server: Server: nginx/1.20.0" / "tech: generator=WordPress 6.1"}` | single request per call, no extra paths, no crawling; agentic-only (no native module counterpart); findings go through the gate like any other |
| `vuln_lookup` | `lookup` | `url`/`target`, `product`, `version` | **offline only**: reads the operator-supplied database at `agentic.vuln_db_path` (local JSON, `{"version": 1, "entries": [{"product": "nginx", "versions": ["1.20.0"], "cve_id": "CVE-2021-23017", "cvss_score": 9.8}]}`); product match is case-insensitive equality, version match is exact string equality; each match → finding `{type: "known_vulnerability", target, cve_id, cvss_score, evidence: "lookup: <cve_id> matched <version>"}` and one evidence entry holding the matched lookup line | no outbound HTTP at all (a test asserts zero calls); missing key, unset path or missing file → `status="error", error="vuln_db_not_configured"` (run continues); **`suspected` only, never `confirmed`** — the gate checks the CVE id appears verbatim in the recorded lookup output |

All four return well-formed `ToolResult`s, record their capture in the
evidence store (bounded text; redacted through the §G.1 rules) and set
`evidence_ref` on every finding so the executor's gate can verify the claim.
Registry: the run's registry is the enabled AWPTF modules (`--modules`-limited,
unchanged) **plus** these four tools when `--agentic` is on.

**Frozen NSE allow-list (4b-1 — `agentic/tools/nmap_tool.py` `SAFE_SCRIPTS`).**
The only script ids `safe_script` may pass to `--script`; all safe/default
category, none from the vuln / exploit / brute / dos / intrusive / auth
families:

`http-title`, `http-headers`, `http-server-header`, `http-date`, `banner`,
`ssl-cert`, `ssl-enum-ciphers`, `ssl-dh-params`, `ssh-hostkey`,
`ssh2-enum-algos`, `smb-os-discovery`, `nbstat`.

`agentic/tests/test_nmap_tool.py` pins this exact list and asserts no forbidden
word appears in any id. Optional future additions (not now): `http-robots.txt`,
`ssl-date`.

**4b-1 implementation notes (`nmap` tool + `nmap` gate extractor).** `run()`
executes one nmap argv list (`[<nmap_path>, "-oX", "-", "-sT", "-Pn", …]`, plus
`-sV` for `version_scan` or `--script <12 ids>` for `safe_script`, then the one
host) with `subprocess.run(..., timeout=budget tool timeout)` — never a shell
string. The host is `urlsplit(url).hostname`, validated as a single hostname/IP
literal (CIDR, IP ranges, host lists, wildcards, option-looking hosts and
credentials in the URL are rejected in `validate_inputs`). Per finding the tool
records a bounded, rebuilt `<nmap_host>` XML block (`<address>`, `<hostname>`,
`<port><state/><service/><script/></port>`; values clipped to stay inside the
512-char excerpt cap) and an evidence claim `nmap: <host> <port>/<proto> open
[<product> <version> | script <id>]` or `nmap: <host> host script <id>`; the
`nmap` extractor re-parses that block and admits only on an exact host / port /
state / service / script match. Errors: `nmap_not_installed`, `nmap_timeout`,
`nmap_failed` — `status="error"`, the run continues. The tool records its own
coverage-ledger entry (§H.1) and is **not** in `MODULE_SPECS`/`ToolRegistry`.

**Scope exception for `subdomains/enumerate` (amendment, 4b-2).** The
`subdomains:enumerate` tool is an explicit scope exception: its scope is the
**registered domain derived from the target's host** (`app.example.com` ->
`example.com`), not the origin scope. The executor's scope re-validation for this
one action kind uses the registered-domain scope (`agentic/domain_scope.py`);
for every other action kind the origin scope applies as usual. Discovered
subdomains are **not** in-scope — any later step against them is refused
(`status="skipped"`, `reason="out_of_scope"`) unless the operator has widened
`authorization.scope` or `allow_hosts`. The block list and `allow_hosts` are
still checked before the exception; the scope is that registered domain, never a
wildcard. Hosts with no registered domain (IP literals, `localhost`) get no
exception (plain origin scope), and the derivation keeps the registrable label
for a fixed list of two-part public suffixes (`example.co.uk`).

**Frozen DNS-fallback label list (4b-2 — `agentic/tools/subdomain_tool.py`
`SUBDOMAIN_LABELS`).** The only names the pure-Python fallback ever resolves
(one DNS lookup each, no HTTP):

`www`, `mail`, `api`, `admin`, `dev`, `staging`, `test`, `beta`, `m`, `app`,
`cdn`, `static`, `docs`, `blog`, `portal`, `secure`, `vpn`, `git`, `ci`, `v2`.

**Discovery order and error codes (4b-2, `subdomains`).** (1) `subfinder`
present -> `subfinder -d <domain> -silent` (argv list, no shell), stdout lines
are the discoveries; (2) `subfinder` cannot be executed **and** the DNS fallback
is enabled (default; `agentic.subdomain_dns_fallback: false` disables it) -> the
frozen label list above via `socket.getaddrinfo`, DNS only; (3) `subfinder`
cannot be executed **and** the fallback is disabled ->
`status="error"`, `error="subfinder_not_installed"`; (4) the fallback ran, no
host resolved and every lookup failed with a *resolver* error (not "no such
name") -> `status="error"`, `error="dns_failed"` (lookups that merely answer "no
such name" are a normal `status="ok"` with zero findings). A `subfinder` that is
present but broken (timeout, non-zero exit with no output) -> `subfinder_failed`
(never a silent DNS fallback). More than `agentic.subdomain_cap` (default 50)
distinct hosts -> `status="error"`, `error="subdomain_cap_exceeded"` with nothing
recorded. Only hosts strictly under the domain (never the apex, never a suffix
confusion) become findings; each has its own evidence entry holding the bounded
output line and its own coverage-ledger asset (`https://<host>`). The `subdomains`
gate extractor admits `subdomains: <host> listed in <domain> output` only when
the host appears as a whole token in that line and lies under the claimed domain.

**`subdomain_cap_exceeded` (fail closed).** When a `subdomains` call discovers
more than `agentic.subdomain_cap` distinct hosts the call ends with
`status="error"`, `error="subdomain_cap_exceeded"` and **nothing is recorded** —
no findings, no evidence entries, no coverage assets (a partial, silently
truncated discovery would misrepresent coverage). The operator either raises
`agentic.subdomain_cap` or narrows the target. (`subdomain_cap_mode:
"error"|"truncate"` is an optional future knob, not implemented.)

**4c implementation notes (`server_analysis`, `vuln_lookup`).**
`agentic/tools/server_analysis_tool.py` makes exactly one GET
(`allow_redirects=False` — no redirect chasing, no extra paths) through the
run's session, captured by §H.4 as a `complete` header capture plus one
`allowlist` record per finding (`evidence_ref`), reports `server_banner`
findings for the four banner headers (`server: <Header>: <value>`) and
`tech_fingerprint` findings for a `<meta name="generator">` value
(`tech: generator=<value>`) or one of the frozen body markers `TECH_MARKERS`
(`tech: marker=<token>`); cookie-name markers are **not** emitted because
`Set-Cookie` is never stored (§G.1). `agentic/tools/vuln_lookup_tool.py` reads
the local database at `agentic.vuln_db_path` only — it imports no network
library and never touches `ctx.session` (a test asserts zero HTTP calls and a
spy session) — matches product case-insensitively and version by exact string,
and records one evidence entry per match holding the lookup line. Both gate
extractors are deterministic: `server_analysis` checks a banner value against
the stored response headers (`_header_present`) or a tech value verbatim in the
captured body; `vuln_lookup` checks the CVE id and the version (delimited, never
a substring of a longer version) in the recorded lookup line, so a match is
`suspected` at most and never `confirmed`.

### I.5 Bounded payload generation (4c)

No new tool and no new action kind. The planner (or the evaluator's next plan)
may include `"payloads": ["…"]` in a step's `inputs` for the injection tools:
`sqli` / `xss` with `action_kind: "get_inject"`, `ssrf` with `get_probe`.

* **Bound:** at most **5** payload strings per step, each ≤ 120 printable
  characters, no newlines, non-empty. Anything else is rejected by the tool's
  `validate_inputs` (the step is refused; nothing is sent). The cap is a
  constant (`PAYLOAD_MAX = 5`), not a profile knob.
* **Plumbing:** `AwptfScanTool.validate_inputs` accepts the optional bounded
  `payloads` list; `AwptfScanTool.run` passes it to the wrapped module as
  `custom_payloads` — the same parameter the native `-w` path feeds, so the
  module's own scanner logic sends them, unchanged.
* **Governance unchanged:** `classify_action` still decides the action kind
  (GET-parameter injection `read_only`; `post_form` submission `state_changing`
  → approval gate; admin path `deny`). The executor re-classifies regardless of
  the plan. The planner cannot obtain an action it was not already allowed to
  plan — payload generation only fills the `inputs` of an allowed step.
* **No exploit semantics:** payloads are detection probes; the prompt asks the
  model only for payloads for the stated parameter context and action kind;
  there is no `exploit` action, no "dump", no shell/RCE payload path.
* The planner prompt documents the `payloads` input (bounded, injection tools
  only) in the tool catalogue.
* **Resolved in 4c (implementation notes).** `AwptfScanTool.validate_inputs`
  calls `validated_payloads()` (`agentic/tools/awptf_scan_tool.py`): ≤ 5
  (`MAX_STEP_PAYLOADS`), ≤ 120 (`PAYLOAD_MAX_CHARS`) printable single-line
  strings, none matching the fixed exploit-class denylist `PAYLOAD_DENY`
  (`into outfile`, `into dumpfile`, `load_file`, `xp_cmdshell`, `drop table`,
  `truncate table`, `delete from`, `insert into`, `grant `, `shutdown`,
  `--os-shell`, `webshell`, `web shell`) — anything else raises `ValueError`
  (the plan / step is refused, nothing is sent). `payloads` is accepted **only**
  for `sqli` / `xss` steps with `action_kind: "get_inject"` (`PAYLOAD_MODULES`);
  another tool or action kind is refused. `AwptfScanTool.run` passes the list to
  the module as `custom_payloads` (the parameter the native `-w` path already
  feeds) and, when the URL carries query parameters, calls the module's own
  `scan_url_params([{url, param_name}, …])` for up to 20 distinct parameters
  (`MAX_URL_PARAMS`) — no crawling, no new paths, and **no change to
  `modules/sql_injection.py` / `modules/xss_scanner.py`**. With no `payloads`
  input the wrapper behaves exactly as before. `ssrf` payloads are not wired in
  4c (documented follow-up).

### I.6 Additive profile keys (4d)

New keys in the agentic profile schema (and its `config.yaml` `agentic:`
block); unknown keys are still rejected and the schema stays the only
validation path:

| key | type / default | meaning |
|---|---|---|
| `vuln_db_path` | string or null, default `null` | operator-supplied offline CVE/version database file for `vuln_lookup` (I.4) |
| `subdomain_cap` | int 1..10000, default `50` | per-target cap on hosts recorded by `subdomains` (default 50 is the safety guarantee; the 10000 ceiling lets the operator raise it for large domains — exceeding the cap fails closed, see §I.4) |
| `nmap_path` | string or null, default `null` | optional absolute path of the `nmap` binary (else `nmap` on `PATH`) |
| `subfinder_path` | string or null, default `null` | optional absolute path of the `subfinder` binary (else `subfinder` on `PATH`, else the pure-Python fallback) |

No other key is added; `approved_actions`, execution-shaped keys and scope
expansion remain rejected (exit 2).

**Status (4d).** All five keys are parsed by `agentic/profile.py` (additive keys
in `_ALLOWED_KEYS`; defaults `vuln_db_path=null`, `subdomain_cap=50`,
`subdomain_dns_fallback=true`, `nmap_path=null`, `subfinder_path=null`;
`subdomain_cap` is accepted **1..10000** — the default 50 is the safety
guarantee, the ceiling lets the operator raise it — and
`subdomain_dns_fallback` must be a real boolean; the path keys are non-empty
strings or null) with placeholder entries in the `config.yaml` `agentic:`
block. An invalid value raises `ProfileError` → **exit 2 at run start**, before
any scan or target request (precedence unchanged: CLI > `--agentic-profile` >
`config.yaml` `agentic:` > schema defaults).

**Registry and CLI wiring (4d).** `agentic/tool_registry.py` gains
`PHASE4_TOOLS = ("nmap", "subdomains", "server_analysis", "vuln_lookup")` and
`ToolRegistry(enabled, agentic_tools=True, tool_options=…)`: the four names are
accepted **only** in a registry built for an agentic run, and only when named in
the run's enabled module set; `build_phase4_tool` turns the profile options into
the tool instances (`nmap_path`, `subfinder_path`, `vuln_db_path`,
`subdomain_cap`, `subdomain_dns_fallback`). `main.py`:
`--modules` accepts the four names **only with `--agentic` on**
(`_resolve_module_list`), `--modules all` still means the native module set, and
`_agentic_registry(args)` passes the effective profile's options into the
registry. With `--agentic` off the valid module set, the registry and the
catalogue are exactly the native ones — verified by test and by the
byte-identical check against the tag.

### I.7 Invariants (unchanged by Phase 4)

Executor order, budget, approval gate and the per-action queue are unchanged:
`budget.reserve_step → registry → host policy (block → allow → scope) →
classify_action → approval gate → validate_inputs → reserve_tool_call →
run_tool_call → gate`. Every new tool action is `read_only`; nothing in Phase 4
is `state_changing` (payloads ride on the existing action kinds). No
configuration-based pre-approval is added. `authorize_resume` is never called
automatically. The new tools never run with `--agentic` off. No `modules/` /
`core/` / `reporter/` change; with `--agentic` off the report is
byte-identical to tag `v2.1.3-agentic-phase3` after normalising wall-clock
fields (checked with `git worktree add --detach <tmp>/baseline
v2.1.3-agentic-phase3`).

### I.8 Implementation batches (each stops for approval)

* **4a** — per-class extractors (`header`, `crypto`, `info`) + the I.2
  response-header retention/`headers_scope` + I.3 planner `findings_by_module`.
  **Implemented**: `agentic/anti_hallucination.py` (`EXTRACTORS` =
  `sqli, xss, header, crypto, info, generic`; claim parsers + `headers_scope_of`),
  `agentic/evidence_store.py` (`_RESPONSE_HEADER_ALLOW`,
  `RESPONSE_HEADER_RETENTION`, `HEADERS_SCOPE_COMPLETE|ALLOWLIST`,
  `record(response_headers_complete=…)`),
  `agentic/tools/awptf_scan_tool.py` (`_Recorder` forwards the flag; the §H.4
  recorder passes `True`), `agentic/orchestrator.py` (`_module_rows()`,
  `findings_by_module` in `_planner_evidence()`), `agentic/planner.py`
  (`findings_by_module()` + the prompt line). With `--agentic` off nothing in
  the report path changes.
* **4b** — `nmap` and `subdomains` tools, `classify_action`/catalogue rows,
  gate extractors for their findings. **Implemented** (4b-1 `nmap`:
  `agentic/tools/nmap_tool.py`; 4b-2 `subdomains`:
  `agentic/tools/subdomain_tool.py` + `agentic/domain_scope.py`, the registered
  domain scope exception in `agentic/executor.py`); tests
  `agentic/tests/test_nmap_tool.py`, `test_subdomain_tool.py`.
* **4c** — `server_analysis` and `vuln_lookup` tools, bounded payload
  generation (I.5), gate extractors for their findings. **Implemented**:
  `agentic/tools/server_analysis_tool.py`, `agentic/tools/vuln_lookup_tool.py`,
  the bounded payload path in `agentic/tools/awptf_scan_tool.py`
  (`validated_payloads`, `PAYLOAD_DENY`, `_query_params`), `classify_action` /
  `TOOL_ACTION_KINDS` rows, the `server_analysis` / `vuln_lookup` gate
  extractors, the `vuln_db_path` / `subdomain_cap` / `subdomain_dns_fallback`
  profile keys + `config.yaml` placeholders; tests
  `agentic/tests/test_server_analysis_tool.py`, `test_vuln_lookup_tool.py`,
  `test_payload_generation.py`.
* **4d** — registry wiring for the new tools, the I.6 profile keys, loopback
  e2e, byte-identical check against the tag, docs (AGENTIC.md, this file,
  CLEANROOM.md). **Implemented**: `agentic/tool_registry.py` (`PHASE4_TOOLS`,
  `build_phase4_tool`, `ToolRegistry(agentic_tools=…, tool_options=…)`),
  `main.py` (`_valid_module_names` / `_resolve_module_list` — Phase 4 names only
  with `--agentic`; `_agentic_tool_options` / `_agentic_registry`),
  `agentic/profile.py` (`nmap_path`, `subfinder_path` + range/type validation)
  and `config.yaml` placeholders; tests
  `agentic/tests/test_phase4_wiring.py` and the loopback Phase 4 e2e in
  `agentic/tests/test_agentic_e2e.py`. Byte-identical check with `--agentic`
  off against a real `git worktree add --detach <tmp> v2.1.3-agentic-phase3`
  checkout: identical after zeroing wall-clock fields only (see
  docs/AGENTIC.md §13.9 / §13.12).

## J. Phase 5 — compliance layer (Layer 3) (implemented)

Status: **implemented — batches 5a, 5b and 5c approved and shipped.** What
ships: `compliance/` (data model, kind vocabulary, catalog parser/validator,
engine, report block, the three built-in catalogs), the `--compliance` /
`--compliance-catalog` flags and `config.yaml` `compliance:` block in
`main.py`, the additive compliance block in the JSON / SARIF / HTML / Markdown
reporters, and the tests (`compliance/tests/`,
`tests/test_compliance_cli.py`, `tests/test_compliance_reporter.py`,
`tests/test_compliance_e2e.py`, `tests/test_compliance_byte_identical.py`).
The byte-identical check with `--compliance` off was re-run after 5c against
tag `v2.1.3-agentic-phase4`: identical after normalising wall-clock fields
only (§J.7). Phase 5
adds a deterministic compliance layer on top of the existing findings: every
finding is mapped to the obligations of the operator-selected framework (EU AI
Act, NIST AI RMF, ISO/IEC 42001, or an operator-supplied catalog) and every
control in the catalog is accounted for in the report — either by findings or by
"no finding — evidence collected". It changes no safety or verification
behaviour (§0.2, §A, §B, §0.6) and is inert when `--compliance` is off: reports,
exit codes and finding dicts are byte-identical to tag
`v2.1.3-agentic-phase4` (`abc4e02`).

The catalogs are **legally sensitive** (§J.6): the built-in catalogs ship as
**proposed** mappings (`version: "0.1-proposed"`), carry a "not legal advice"
disclaimer, and are never represented as legally reviewed. No mapping is ever
fabricated (§J.7).

### J.0 Explicitly not in Phase 5

No legal advice and no compliance certification. No parsing of the target
system's own documentation. **No LLM in the mapping path** — a catalog lookup,
not an inference (§J.3). No new probe, no new tool, no change to scanning,
verification, the approval gate, scope or the evidence store. No PII redaction
(§G.1 stands). No CVE data in catalogs. No report-schema change when
`--compliance` is off. No web-console change. No retest mode, no MCP adapter, no
live steering.

### J.1 Compliance data model (`compliance/data_model.py`, new package)

* `ComplianceRef` — frozen dataclass `{framework: str, control_id: str | None,
  rationale: str}` with `to_dict()` → `{"framework", "control_id", "rationale"}`.
  `control_id` is `None` **only** together with a "no direct obligation"
  rationale (§J.3). `framework` is the catalog's framework slug; `rationale` is
  non-empty.
* `NOT_LEGAL_ADVICE` — the single disclaimer string used by every compliance
  report block (and mirrored in every catalog's own `disclaimer`): *"This report
  is not legal advice. Compliance determination requires independent legal
  review. A control reported as 'no finding' was assessed by this scan only: it
  may still be non-compliant for reasons this scan cannot observe."*
* `ControlResult` / `FrameworkReport` — the typed shapes of §J.4.

Findings gain **one optional field**: `compliance_refs: [ {framework,
control_id, rationale}, … ]`, populated **only** when `--compliance` is on.
When off the key is absent — the finding dict is byte-identical to Phase 4.

### J.2 Catalog format (data-only, versioned; `compliance/catalog.py`)

YAML or JSON (`.yaml`, `.yml`, `.json`), read with `yaml.safe_load` (JSON is a
subset). Every key is required; no other key is accepted:

```yaml
framework: eu_ai_act            # slug [a-z0-9_]{1,64}
version: "0.1-proposed"         # non-empty string (semver or date-suffixed)
effective_date: "2024-08-01"    # ISO date of the instrument / edition cited
source: "Regulation (EU) 2024/1689"
disclaimer: "Not legal advice. …"   # non-empty, must mention legal review
controls:
  - id: "Art.15"                # unique within the catalog
    title: "Robustness, accuracy and cybersecurity"
    description: "…"
    finding_types:
      - type: "sql_injection"   # MUST be a kind of the closed vocabulary (§J.3)
        rationale: "…"
```

Validation — every failure raises `CatalogError` → **exit 2 at run start**,
before any target request:

* **unknown keys rejected** at every level; **execution-shaped keys rejected
  anywhere** (`run`, `command`, `exec`, `execute`, `shell`, `script`, `hooks`,
  `hook`, `cmd`, `webhook`, `callback`, `post_to`, `notify_url`, …);
* `framework` matches `^[a-z0-9_]{1,64}$`; `version`, `effective_date`, `source`
  non-empty strings (≤ 120 chars); `disclaimer` non-empty (≤ 500 chars) and
  **must contain the substring "not legal advice"** (case-insensitive) — a
  catalog without it is rejected (`CatalogError` → exit 2);
* `controls` a non-empty list of ≤ 200 controls; `id` unique, non-empty, ≤ 64
  chars; `title` ≤ 200 chars; `description` ≤ 1000 chars; `finding_types` a
  list of ≤ 500 entries — **it may be empty** (amended in 5c): a control that
  no finding kind defensibly maps (an obligation a web scan cannot evidence)
  must then carry a non-empty `description` saying why, and is still assessed —
  always `no_finding`, with the scan's `evidence_collected`;
* `finding_types[].type` must be a member of `FINDING_KINDS` **and not
  `"other"`** (the fallback kind is never mapped — that is the fail-closed
  "no direct obligation" path); `rationale` non-empty, ≤ 500 chars; the same
  `type` may not appear twice inside one control (the same `type` under
  *several* controls is a legitimate multi-mapping and is kept);
* catalog file ≤ 256 KB; unreadable file or malformed YAML/JSON → `CatalogError`.

Loading and precedence: built-ins ship at `compliance/catalogs/<framework>.yaml`
(§J.6); operator catalogs come from `--compliance-catalog <path>` (repeatable) or
`config.yaml` `compliance.catalog_paths: [ … ]`. **An operator catalog overrides
the built-in with the same `framework` name** — the whole catalog is replaced,
never merged (a catalog is a versioned document; a partial merge would be
ambiguous). Load order: built-ins → `config.yaml` paths → `--compliance-catalog`
paths, later wins. The selected catalog's `framework`, `version` and
`effective_date` are recorded in the report (§J.4) for the audit trail.

### J.3 Mapping engine (deterministic, no LLM; `compliance/engine.py`)

A finding's `type` field is not a stable vocabulary — the native modules usually
leave it to the finding's title, while the Phase 4 tools set slugs
(`open_port`, `known_vulnerability`, …). So the engine first derives one
**finding kind** per finding, deterministically, from the finding's own fields
(the same style as `agentic/anti_hallucination.finding_class`: module tag first,
then explicit `type`, then CWE id / title keywords, else `"other"`), and then
looks that kind up in the catalog. `compliance/finding_kinds.py`:

`FINDING_KINDS` (closed vocabulary; **module tag first**, then the explicit
`type`, then the secondary keyword rules, else `"other"`):

**Module-first dispatch table** (ruled at §J approval — the module decides, then
the title/type refines within that module):

| module | kind |
|---|---|
| `sqli` | `sql_injection` |
| `xss` | `xss` |
| `ssrf` | `ssrf` |
| `bac` | `access_control` |
| `auth` | `authentication` |
| `api` | `api_security` — **one kind** for all API findings (BOLA, missing auth, rate limit, CORS, admin API, docs, shadow version, verbose error) |
| `ai` | `ai_risk` |
| `headers` | `missing_security_header` (incl. HSTS missing); title "Weak Content-Security-Policy…" → `weak_security_configuration`; title "Information Disclosure via …" → `information_disclosure` |
| `crypto` | `transport_security` — cleartext HTTP, no-HTTPS-redirect, TLS and the HSTS findings **including** "Missing Security Header: Strict-Transport-Security" and "HSTS max-age Too Short"; title "…Exposed in HTTP Response" → `secret_exposure`; title "Insecure Cookie…" or "Sensitive Parameter … Transmitted in URL" → `weak_security_configuration` |
| `info` | `information_disclosure` — **always**; `info` never yields `secret_exposure` (`secret_exposure` is only the `crypto` "…Exposed in HTTP Response" finding) |
| `nmap` | dispatch on the finding `type`: `open_port` → `open_port`; `service_version` / `nmap_script` → `service_version` |
| `server_analysis` | `information_disclosure` — both `server_banner` and `tech_fingerprint` (version / technology disclosure); `server_analysis` never yields `weak_security_configuration` |
| `subdomains` | `subdomain_discovery` |
| `vuln_lookup` | `known_vulnerability` |

HSTS is deliberately split by module: `headers` HSTS-missing →
`missing_security_header`; `crypto` HSTS findings (missing **or** short max-age)
→ `transport_security`. The same title can therefore carry a different kind
depending on the module that produced it; a catalog maps both kinds to the same
control where appropriate.

**Secondary rules** (findings without a known `module` tag — e.g. imported
reports): explicit `type` first (`open_port` → `open_port`; `service_version` /
`nmap_script` → `service_version`; `server_banner` / `tech_fingerprint` →
`information_disclosure`; `subdomain_discovery` → `subdomain_discovery`;
`known_vulnerability` → `known_vulnerability`), then `cwe_id` (CWE-89 →
`sql_injection`; CWE-79 with a payload → `xss`), then title keywords
("sql injection" → `sql_injection`; "reflected xss" / "cross-site scripting" →
`xss`; "ssrf" → `ssrf`; "missing security header" → `missing_security_header`;
"weak content-security-policy" / "insecure cookie" / "sensitive parameter" →
`weak_security_configuration`; "verbose error" / "sensitive file" /
"sensitive path" / "robots.txt" / "stack trace" / "documentation exposed" /
"information disclosure" → `information_disclosure`; "idor" / "path traversal" /
"restricted path" / "method override" → `access_control`; "lockout" /
"session token" / "jwt" → `authentication`; `api\d` / "bola" / "cors" →
`api_security`; `llm\d\d` → `ai_risk`), else `"other"`.

Reachability from the shipped modules (every kind below is produced today —
a parametrized test asserts module → kind for each; **Phase 8 raised the count
from 16 to 20 mappable kinds**): `sql_injection` (`sqli`),
`xss` (`xss`), `ssrf` (`ssrf`), `lfi` (`lfi`, 8a), `ssti` (`ssti`, 8a),
`xxe` (`xxe`, 8b), `command_injection` (`cmdi`, 8b), `access_control` (`bac`),
`authentication` (`auth`), `api_security` (`api`), `ai_risk` (`ai`),
`missing_security_header` (`headers`), `weak_security_configuration` (`headers`
weak CSP; `crypto` insecure cookie / URL parameter), `transport_security`
(`crypto`), `secret_exposure` (`crypto`), `information_disclosure` (`info`,
`headers` disclosure titles, `server_analysis`), `open_port` / `service_version`
(`nmap` finding types), `subdomain_discovery`
(`subdomains`), `known_vulnerability` (`vuln_lookup`). `"other"` is the
fail-closed fallback and is never mappable.

Algorithm, per requested framework:

1. `kind = finding_kind(finding)` for every finding of the report (native,
   agentic and imported; the compliance layer does not care where a finding
   came from).
2. Index the catalog: `kind -> [(control_id, rationale), …]` (a kind listed
   under several controls yields one ref per control).
3. Per finding: for each control that lists its kind, append a `ComplianceRef`
   `{framework, control_id, rationale}`. If **no** control lists the kind, append
   `{framework, control_id: None, rationale: "no direct obligation for finding
   kind '<kind>' in <framework> <version>"}` — the fail-closed fallback; a
   finding is never left without a ref for a requested framework.
4. Per catalog control: the findings mapped to it (ordered by fingerprint) ->
   `status = "finding"`; a control with no mapped finding -> `status =
   "no_finding"` (it was still assessed: the catalog control was evaluated
   against the run's findings). Every control of the catalog appears exactly
   once — no control is omitted.

Determinism: the lookup is a pure function of the finding dicts and the
catalog; no LLM, no network, no clock, no randomness; findings ordered by
fingerprint, evidence ids sorted, controls in catalog order.

### J.4 Compliance report block (`compliance/report_block.py`)

Top-level `compliance` object of the JSON report (SARIF carries the same
structure as a run property), one framework block per requested framework:

```json
"compliance": {
  "disclaimer": "<NOT_LEGAL_ADVICE>",
  "frameworks": [
    {"framework": "eu_ai_act", "catalog_version": "0.1-proposed",
     "effective_date": "2024-08-01", "source": "Regulation (EU) 2024/1689",
     "controls_assessed": [
       {"control_id": "Art.15", "title": "Robustness, accuracy and cybersecurity",
        "status": "finding",
        "findings": [{"finding_fingerprint": "…", "title": "…", "severity": "HIGH",
                      "verification_status": "suspected", "evidence_ref": "ev-…",
                      "rationale": "…"}],
        "evidence_collected": ["ev-…", "ev-…"]},
       {"control_id": "Art.11", "title": "Technical documentation",
        "status": "no_finding", "findings": [],
        "evidence_collected": ["ev-…"]}
     ],
     "disclaimer": "<NOT_LEGAL_ADVICE>",
     "evidence_note": "…",
     "findings_without_control": [
       {"finding_fingerprint": "…", "finding_kind": "subdomain_discovery",
        "rationale": "no direct obligation for finding kind 'subdomain_discovery' in eu_ai_act 0.1-proposed"}
     ]}
  ]
}
```

* `findings_without_control` — **every finding assessed against this framework
  whose kind maps to no control of the catalog** (`control_id: None`, §J.3 step
  3), sorted by fingerprint (≤ 200 entries): the operator sees in one place
  "these findings were assessed against <framework>; none of its controls
  defensibly map to them". Such a finding's own `compliance_refs` still carries
  `{framework, control_id: None, rationale: "no direct obligation …"}` (§J.1);
  it is **not** listed under any `controls_assessed` row (no control matched).

* `status` is `"finding"` or `"no_finding"`. **`no_finding` means "no finding
  was raised for this control during this scan"** — never "compliant", never
  "satisfied". The disclaimer states that a control may still be non-compliant
  for reasons the scan cannot observe.
* `evidence_collected` — sorted unique evidence ids (`evidence_ref` +
  `evidence_refs`, §H.4) of the findings assessed against that framework: for a
  `finding` row the ids of the findings mapped to it; for a `no_finding` row the
  ids referenced by the findings that were assessed for that framework, so every
  row shows what was collected (possibly `[]`). When the run captured no
  evidence ids at all — e.g. a native-only run without `--agentic`, whose
  findings carry no evidence ids — the **framework block** carries
  `"evidence_note": "no evidence ids were captured for this run (evidence refs
  require --agentic); findings were mapped from the scan results"`. The rows are
  still present and still `no_finding`; the block never claims evidence that does
  not exist.
* `finding_fingerprint` = the finding's `fp` (set by `core/result_collector`) or
  `core.result_collector._fingerprint(finding)` (read-only import, no core
  change).
* Bounds: ≤ 50 findings listed per control (plus `"findings_total"`), ≤ 200
  evidence ids per row; rationales clipped to 500 chars.
* `disclaimer` is a **required** field of the compliance block **and** of every
  framework block (`NOT_LEGAL_ADVICE`, §J.1) — a test asserts presence and
  non-emptiness.
* No timestamps in the block: the output is a pure function of the findings and
  the catalogs (deterministic, reproducible).

### J.5 CLI flag and reporter integration (`main.py`, `reporter/*`)

* `--compliance <names|all>` — comma-separated framework slugs, or `all`.
  Default `None` (off). Valid names = the built-in frameworks (§J.6) **plus**
  every framework provided by a loaded catalog; an unknown name is
  **exit 2 at run start**, before any target request. `all` = every loaded
  framework, sorted by slug.
* `--compliance-catalog <path>` — operator-supplied catalog, repeatable
  (`action="append"`), overrides a built-in with the same `framework` (§J.2).
  Unreadable / malformed -> exit 2 at run start.
* `config.yaml`: additive `compliance:` block with `catalog_paths: []` (list of
  non-empty strings; unknown keys rejected; malformed -> exit 2). Precedence:
  built-ins -> `config.yaml` `compliance.catalog_paths` -> `--compliance-catalog`
  paths, later wins.
* **When `--compliance` is on** (after the finding set is final, before the
  reports are written): the compliance block is computed once (§J.3/§J.4);
  every finding dict gains `compliance_refs` (§J.1); then
  * **JSON** — top-level `"compliance"` key (the reporter dumps the report dict;
    the key is added to the report data only when compliance is on);
  * **SARIF** — `runs[0].properties.compliance` (the same block) and
    `runs[0].properties.compliance_catalog` = `[{"framework", "catalog_version",
    "effective_date"}, ...]` for the audit trail;
  * **HTML** — a compliance section: per-framework header (version, effective
    date, source), a controls table (control id, title, status, findings,
    evidence collected), the "no finding - evidence collected" rows, and the
    disclaimer;
  * **Markdown** — the same content as a Markdown section.
* **When `--compliance` is off**: no compliance code runs, no compliance key in
  any report, no `compliance_refs` on any finding — JSON, SARIF, HTML and
  Markdown are **byte-identical** to tag `v2.1.3-agentic-phase4` (`abc4e02`)
  after normalising wall-clock fields (real `git worktree add --detach` diff).
* Compliance does not require the agentic plane: a native-only run
  (`--agentic` off) still gets the compliance block, with the `evidence_note`
  of §J.4 (native findings carry no evidence ids).
* Exit codes are unchanged: `--compliance` never changes `--fail-on` (§C) — a
  compliance mapping is not a finding.

### J.6 Built-in catalogs (`compliance/catalogs/*.yaml`, implemented in 5c)

Three versioned, data-only YAML catalogs ship with the code. Each carries
`framework`, `version`, `effective_date`, `source`, its own `disclaimer` and
`controls` (§J.2):

| catalog | framework | version | effective_date | source |
|---|---|---|---|---|
| `eu_ai_act.yaml` | `eu_ai_act` | `0.1-proposed` | `2024-08-01` | Regulation (EU) 2024/1689 |
| `nist_ai_rmf.yaml` | `nist_ai_rmf` | `0.1-proposed` | `2023-01-26` | NIST AI RMF 1.0 (NIST AI 100-1) |
| `iso_42001.yaml` | `iso_42001` | `0.1-proposed` | `2023-12-01` | ISO/IEC 42001:2023 |

* **EU AI Act** — obligations relevant to a scanner: Art. 9 (risk management),
  Art. 10 (data governance), Art. 11 + Annex IV (technical documentation),
  Art. 12 (record-keeping), Art. 14 (human oversight), Art. 15 (robustness,
  accuracy, cybersecurity), Art. 17 (quality management). Example: a
  `sql_injection` / `xss` finding maps to Art. 15 (the cybersecurity
  requirement) with a rationale saying so; a `service_version` /
  `information_disclosure` finding maps to Art. 11 / Annex IV or Art. 15 only
  where that is defensible.
  **Phase-in dates (ruled at §J approval).** `effective_date` in the catalog is
  the regulation's **entry into force (2024-08-01)** and stays so; the control
  `rationale`s must state **when the obligation becomes enforceable**:
  prohibited practices + AI literacy from **2025-02-02**; general-purpose AI
  models and governance from **2025-08-02**; high-risk Annex III systems from
  **2026-08-02**; high-risk Annex I systems from **2027-08-02** (e.g. Art. 15
  for Annex III high-risk systems: from 2026-08-02).
* **NIST AI RMF** — AI RMF 1.0 Core elements in their official id form:
  category ids where the category text is the closest fit (`GV.6` third-party /
  supply-chain risk policies, `MP.4` risks mapped for all components including
  third-party, `ME.2` evaluated for trustworthy characteristics, `ME.3`
  tracking identified risks over time) and the subcategory `MG.1.3` (responses
  to high-priority risks, quoted verbatim from the AI RMF 1.0 tables). The AI
  RMF is voluntary guidance; the catalog records the version it maps against
  (1.0, NIST AI 100-1) and that it is not re-checked against any later draft.
* **ISO/IEC 42001** — clauses of the harmonized management-system structure as
  used by ISO/IEC 42001:2023: `6.1.2` AI risk assessment and `6.1.4` AI system
  impact assessment (planning), `8.3` AI risk treatment and `8.4` AI system
  impact assessment (operation), `9.1` monitoring, measurement, analysis and
  evaluation and `9.2` internal audit (performance evaluation).

Rules for the shipped mappings:

* a mapping is only listed where it is **defensible**; where the link is
  uncertain the `rationale` says so ("proposed mapping — legal review
  required"); where nothing maps, the kind is simply absent from the catalog and
  the finding is reported with `control_id: None` (§J.3 step 3) — *no forced
  mapping*;
* `"other"` is never mapped; no CVE ids, no thresholds, no CVE data in a
  catalog;
* **legal review is a prerequisite for commercial release.** The shipped
  catalogs stay `version: "0.1-proposed"` (and say so in their `disclaimer`)
  until an operator or domain expert has reviewed the mappings; the reviewed
  catalog becomes `1.0` (the operator's signed-off artifact — internal
  consistency and defensibility are what `0.1-proposed` claims, not legal
  accuracy);
* a corrected mapping bumps the catalog version; catalogs are never silently
  changed in place.

**Shipped mappings (5c).** Each catalog lists the obligations of the control
list and maps only what a web scan can evidence; an obligation with no
defensible finding kind carries `finding_types: []` plus a `description` saying
why (§J.2) and is always reported `no_finding`:

| catalog | controls | controls with mapped finding kinds |
|---|---|---|
| `eu_ai_act` | `Art.9`, `Art.10`, `Art.11`, `Art.12`, `Art.14`, `Art.15`, `Art.17` | **Art.9** (`open_port`, `known_vulnerability`); **Art.15** (17 kinds — the exploitable flaws, hardening and disclosure kinds). Art.10/11/12/14/17 are not observable by a web scan |
| `nist_ai_rmf` | `GV.6`, `MP.4`, `ME.2`, `ME.3`, `MG.1.3` | **GV.6** (`known_vulnerability`, `service_version`); **ME.2** (17 kinds); **ME.3** (`known_vulnerability`, `service_version`); **MG.1.3** (14 exploitable kinds). `MP.4` has no observable finding kind |
| `iso_42001` | `6.1.2`, `6.1.4`, `8.3`, `8.4`, `9.1`, `9.2` | **8.3** (14 exploitable kinds); **8.4** (`information_disclosure`, `secret_exposure`); **9.1** (`known_vulnerability`, `service_version`). `6.1.2`/`6.1.4`/`9.2` have no observable finding kind |

**Phase 8 (batch 8c) — additive extension, same version.** The four new
injection kinds (`lfi`, `ssti`, `xxe`, `command_injection`) are added to the
four "exploitable kinds" controls — EU AI Act **Art.15** (13 → 17), NIST
**ME.2** (13 → 17) and **MG.1.3** (10 → 14), ISO **8.3** (10 → 14) — with the
same rationale style as the existing `sql_injection` / `xss` / `ssrf` rows.
No other control, no existing rationale text and no version changes: per
operator ruling C4 an *additive extension of an unreviewed draft* keeps
`version: "0.1-proposed"` (a correction after review bumps the version).

`subdomain_discovery` is mapped by none of the three built-ins — it falls back
to `control_id: None` with a "no direct obligation" rationale and appears in
each framework's `findings_without_control`. Every EU AI Act finding-type
rationale (and every control `description`) states the phase-in date:
2026-08-02 for Annex III high-risk systems, 2027-08-02 for Annex I.

### J.7 Invariants (unchanged by Phase 5)

* **No fabricated mappings.** Every `ComplianceRef` either names a real control
  of the loaded catalog (with its rationale) or has `control_id: None` with a
  "no direct obligation" rationale. No invented control ids, no tangential
  mappings, no wildcard kinds.
* **"Not legal advice"** disclaimer in every compliance report block (and every
  framework block) and in every catalog — asserted by tests.
* **Byte-identical when `--compliance` is off**: JSON, SARIF, HTML and Markdown
  reports, finding dicts (no `compliance_refs`) and exit codes; verified with a
  real `git worktree add --detach <tmp>/baseline v2.1.3-agentic-phase4`
  (`abc4e02`) diff, wall-clock fields normalised only. For **HTML and Markdown**
  the check first enumerates every field/line that differs and reports it; only
  wall-clock fields (e.g. the rendered generation timestamp) may be normalised —
  a content difference (ordering, counts, escaping, …) is a bug to fix before
  approval, never a normalisation candidate.
* **"No finding — evidence collected" is not "compliant"**: the block says "no
  finding was raised for this control during this scan"; the disclaimer says a
  control may still be non-compliant for reasons the scan cannot observe.
* **Every control is accountable**: every control of the loaded catalog appears
  exactly once in `controls_assessed`, with either findings (each with its
  evidence ref when one exists) or an `evidence_collected` list; a control is
  never omitted or left unaccounted for.
* **Catalogs are data-only and versioned**: `yaml.safe_load`, unknown keys and
  execution-shaped keys rejected, malformed catalogs exit 2 at run start, and
  the catalog's version + effective date are recorded in the report.
* **Operator-supplied catalogs override built-ins** by framework slug (§J.2).
* **Safety model unchanged**: §0.2 (Layer 1 authoritative), §0.6 (deterministic
  gate), §A (approval gate), §B (classify_action) — untouched. No new tool, no
  new action kind, no scanning change, no LLM in the mapping path.
* **Native core frozen**: no change to `modules/`, `core/verification.py`,
  `core/result_collector.py`, `core/scanner_engine.py`; `reporter/*` is extended
  additively (compliance block only when `--compliance` is on); no CVE data in
  catalogs; no ARTEX source (§0.1; docs/CLEANROOM.md).

### J.8 Implementation batches (each stops for approval)

* **5a** — `compliance/data_model.py` (`ComplianceRef`, `NOT_LEGAL_ADVICE`),
  `compliance/catalog.py` (parse + validate, data-only, execution-shaped keys
  rejected), `compliance/finding_kinds.py` + `compliance/engine.py` (kind
  vocabulary, mapping, "no direct obligation" fallback, per-control rows,
  "no finding" semantics), `compliance/report_block.py`; tests under
  `compliance/tests/`. **Implemented and approved**: `compliance/__init__.py`,
  `data_model.py`, `finding_kinds.py` (17-kind vocabulary, module-first
  dispatch), `catalog.py`, `report_block.py`, `engine.py`, `compliance/tests/`
  (180 tests), `pyproject.toml` (`testpaths` + packaging `include`).
* **5b** — CLI wiring in `main.py` (`--compliance`, `--compliance-catalog`,
  `config.yaml` `compliance:` block), `compliance_refs` on findings,
  `reporter/json_reporter.py`, `reporter/sarif_reporter.py`,
  `reporter/html_reporter.py`, `reporter/markdown_reporter.py` (additive
  compliance block only), tests incl. the byte-identical check against tag
  `v2.1.3-agentic-phase4` with `--compliance` off. **Implemented and approved**:
  `_compliance_catalog_paths` / `_compliance_frameworks` + the run-start guard
  in `main()` (exit 2 on a malformed catalog, an unknown framework or
  `--compliance all` with no catalog loaded), `compliance_refs` on findings,
  `data["compliance"]` in `_write_output`, SARIF `properties.compliance` +
  `properties.compliance_catalog`, the HTML/Markdown sections, `config.yaml`
  `compliance.catalog_paths`; 40 tests (`test_compliance_cli.py`,
  `test_compliance_reporter.py`, `test_compliance_byte_identical.py` — JSON 13
  timing leaves, SARIF `endTimeUtc`, one HTML line, one Markdown line, 0
  non-timing diffs). `catalog.py` also accepts an unquoted YAML date for
  `effective_date`.
* **5c** — built-in catalogs (`eu_ai_act.yaml`, `nist_ai_rmf.yaml`,
  `iso_42001.yaml`, `0.1-proposed`), the `--compliance all` e2e, the final
  byte-identical check, and docs (`docs/COMPLIANCE.md`, `docs/AGENTIC.md`,
  `docs/CLEANROOM.md`, this file). **Implemented and approved**: the three
  catalogs (§J.6 table + shipped mappings), §J.2 amended so `finding_types` may
  be empty (mandatory `description`), `compliance/tests/test_builtin_catalogs.py`
  (39 tests), `tests/test_compliance_e2e.py` (5 tests: `--compliance all` with
  and without `--agentic`), the final byte-identical re-check, `docs/COMPLIANCE.md`
  rewritten, `docs/AGENTIC.md` §13.13, `docs/CLEANROOM.md`. Full suite at
  completion: **1506 passed, 5 skipped**.

## K. Phase 6 — Playwright browser tool (SPA coverage) (approved; 6a implemented; 6b implemented in this batch)

Status: **proposed — written for approval before any Phase 6 code.** Phase 6
closes the JavaScript-rendered SPA gap recorded in README.md ("JavaScript-
rendered SPAs (React, Vue, Angular) require supplemental tooling
(Playwright/Selenium)"): `modules/crawler.py` is requests-based, so a SPA shell
returns an empty container and everything behind the client-side router is
invisible. Phase 6 adds one **read-only** agentic tool — `browser`, action kind
`render` — that loads a URL in headless Chromium through Playwright, inspects
the rendered page (rendered HTML, inline `<script>` blocks and same-origin JS
bundles, the page's network requests, forms in the rendered DOM, cookie names,
console errors) and proposes evidence-bound findings through the unchanged §0.6
gate. Playwright is an **optional** dependency (§K.5) and the tool is
**agentic-only**: it is not registered, not catalogued and never runs when
`--agentic` is off, where the report stays byte-identical to tag
`v2.1.3-agentic-phase5` (`caccbde`) after normalising wall-clock fields (§K.7).
No safety or verification behaviour changes (§0.2, §A, §B, §0.6); no
`modules/`, `core/` or `reporter/` change (§K.7).

### K.0 Explicitly not in Phase 6

No form submission, no clicking a state-changing button, no credential typing,
no stored-XSS (two-phase submit/retrieve) testing, no browser-authenticated
write operation — all deferred. No JavaScript evaluation of the tool's own: the
page's own scripts run; the tool injects and evaluates nothing. No screenshots
(evidence is text: HTML excerpt, script excerpt, network summary, form
summary). No DOM-XSS taint analysis (source→sink tracking) —
`browser_dom_xss_signal` is a frozen pattern table (§K.3). No link crawling:
one navigation per call; the planner decides what else to render. No
compliance-layer change (§J untouched; browser findings map through the
unchanged Phase 5 engine, §K.7), no reporter change, no web-console change, no
MCP adapter, no live steering, no retest mode, no packet capture. No LLM in
the tool or in the gate.

### K.1 Tool spec (`agentic/tools/browser_tool.py`, new)

* `name = "browser"`, `side_effect = "read_only"`,
  `estimated_cost = {"requests": 1, "tokens": 0}` (advisory, like the Phase 4
  tools; `Budget` counts steps, tool calls, wall seconds and tokens).
* Action kind **`(browser, render)` → `read_only`**: a `classify_action`
  entry plus `TOOL_ACTION_KINDS["browser"] = ("render",)` (the drift test keeps
  them equal), documented here as §I.4 documented the Phase 4 entries.
* **Admin paths stay `deny`** (§B): `classify_action("browser", "render",
  <admin path>)` is `deny` **before the tool runs**, so an admin URL is never
  rendered — a `browser:render` step for `/admin…` cannot exist (also §K.7).
* `validate_inputs`: `inputs` an object; `inputs["url"]` an absolute `http(s)`
  URL with a host; **no credentials in the URL** (`username`/`password`
  refused); `inputs["action_kind"] == "render"`; no other input keys (a
  `browser` step carries a URL and nothing else).
* Scope at run: `is_blocked` → `allow_hosts` → `is_in_scope` on the pre-flight
  URL (the host-policy order of §H.3, as in the Phase 4 tools) **plus** the
  route handler enforcing the same order on every request the browser makes
  (§K.2). Refusals are `status="skipped"` with `meta.reason` ∈
  {`host_blocked`, `host_not_allowed`, `out_of_scope`, `host_paused`}.
* Error codes (`status="error"`, run continues, coverage row `status="error"`):
  `browser_not_installed` (§K.5), `browser_timeout` (launch/close beyond
  `browser_timeout`), `page_load_timeout` (`page.goto` beyond
  `browser_page_timeout`), `browser_failed` (any other launch/render
  exception; `error` = `"<ExceptionType>: <message>"`).
* Registry: `agentic/tool_registry.py` gains `PHASE6_TOOLS = ("browser",)`
  (the `PHASE4_TOOLS` tuple and its tests are untouched), accepted only in a
  registry built with `agentic_tools=True` and only when named in the run's
  enabled module set. `main.py`: `_valid_module_names(agentic=True)` gains
  `browser`; `--modules browser` **without** `--agentic` is the existing
  "Unknown modules" error (byte-identical message); `--modules all` still
  means the native module set — the browser tool needs explicit
  `--agentic --modules browser`. Not in `MODULE_SPECS`; not in the catalogue
  when `--agentic` is off.
* Coverage: the tool records its own ledger row (§H.1, pattern of
  `ServerAnalysisTool`): `module="browser"`, `action_kind="render"`, `status`,
  `finding_count`, `evidence_refs` (traffic ids + per-finding refs).
* Gate: every finding goes through `admit()` as the new `browser` class
  (§K.3); the executor's gate application is unchanged.

### K.2 What Playwright does

Per call, in order — **no request is fetched before it has passed the route
handler**:

1. **Pre-flight on the guarded session.** One `GET` of the target URL on
   `ctx.session` with `allow_redirects=False`, wrapped by the §H.4
   `RecordingSession` (the raw, non-JS HTML is captured as a `complete` header
   capture). This is the call the per-host `RateLimitManager` gates: a paused
   host raises `RateLimitPaused` inside the guarded session →
   `status="skipped", error="host paused", meta={"reason": "host_paused"}` and
   **no browser is launched**. A blocked / non-allowed / out-of-scope host is
   refused before this (K.1). **Any HTTP status is accepted**: a 404/500/503
   pre-flight still launches Chromium — a 404 page can carry a JS-rendered
   body — only a transport exception (connection refused, DNS, TLS) is
   `browser_failed` (asserted by test for 404/500/503).
2. **Launch + context.** `sync_playwright().start()` →
   `chromium.launch(headless=True)` → `browser.new_context(...)` →
   `new_page()`. The context is seeded with the run session's cookies so an
   authenticated SPA renders: `ctx.session.cookies` (the `--cookie` jar of
   `main.py build_session`) is copied as `{name, value, url}` per cookie for
   the target origin — the jar's `<host>.local` convention for dotless hosts is
   mapped back to the bare host. Cookie **values** are never logged, printed or
   recorded (names only, step 9).
3. **Route interception, registered BEFORE navigation** —
   `page.route("**/*", handler)`. For **every** request the page attempts —
   navigation, redirect hops, subresources, XHR/fetch, beacons — before it is
   sent:
   * `is_blocked(url, block_hosts)` or (`allow_hosts` and not `is_allowed`) or
     not `is_in_scope(url, scope_list)` → **`route.abort()`**; the attempt is
     recorded (bounded: the `browser_network_cap` list + a counter) and
     surfaced as an informational **`browser_out_of_scope_request`** finding
     (§K.3). The browser never receives that response: a 302 from the in-scope
     origin to an out-of-scope host, a cross-origin `<script src>`, a
     third-party beacon are all aborted **before** the request leaves, so no
     out-of-scope content can reach the page;
   * host **paused** in the `RateLimitManager` (reachable through the guarded
     session: `session._awptf_guard[0].is_paused(host)`,
     `core/rate_limit_manager.py`; a no-op when no manager is attached) →
     **`route.abort()`**, recorded as an informational **`browser_host_paused`**
     finding — a paused host therefore also stops the browser mid-render;
   * otherwise → **`route.continue_()`**.
   The handler always enforces scope and pause; only its *record* is capped.
   **The landed-URL check is subsumed**: a navigation that would leave the
   origin is aborted before its response is fetched, so `page.url` after the
   load is in scope by construction. The handler is bounded and side-effect
   free otherwise (no `route.fulfill` with bodies).
   **WebSocket scope enforcement (amendment B).** `page.route` covers
   HTTP/HTTPS only; WebSockets go through `context.on("websocket", handler)`.
   When the page creates a WebSocket, its URL is checked (block → allow →
   scope; a `ws://` URL is checked as its `http://` origin and `wss://` as
   `https://`) and an out-of-scope socket is **`ws.close()`d immediately** — the
   handler runs on WebSocket creation, before any WebSocket frames are sent —
   and recorded as an informational `browser_out_of_scope_websocket` finding.
   An in-scope socket is left open (the page may use it; Phase 6 does not
   inspect WebSocket frames). Playwright exposes no pre-connect interception
   for WebSockets (unlike `page.route` for HTTP), so the upgrade request may
   leave before the close; no frames are read, sent or inspected by the tool.
4. **Navigate.** `page.goto(url, timeout=browser_page_timeout,
   wait_until="domcontentloaded")`, then
   `page.wait_for_load_state("networkidle", timeout=browser_networkidle_timeout)`.
   A `goto` timeout → `page_load_timeout` (`status="error"`); a `networkidle`
   timeout is **not** an error — the step continues with what rendered (a SPA
   with long-polling never goes idle).
5. **Rendered HTML** — `page.content()`. Used for the HTML-based claims
   (§K.3); excerpts are windowed around the matched snippet (≤ 400 chars)
   before they reach the store (512-char cap, §G.1).
6. **JavaScript to scan for secrets** — two sources, the same frozen table and
   the same §K.4 handling:
   * **inline `<script>` blocks** of the rendered HTML (every `<script>`
     without `src` — inline config objects and template literals are the common
     leak site): evidence entry `url` = the page URL, `secret_location` =
     `<page_url>#inline@<offset>`;
   * **same-origin bundles** — the `<script src>` URLs of the rendered DOM plus
     in-scope script responses seen by the route handler. Each bundle is
     downloaded with `ctx.session` (guarded; confined to the origin), read up
     to `browser_js_bundle_cap` (default 1 MiB) and scanned; at most
     `MAX_BUNDLES` (25) bundles per call.
   A **cross-origin `<script src>` is never fetched**: the route handler aborts
   the browser's own fetch of it (step 3) and the tool reports it from the HTML
   as `browser_third_party_script` (§K.3).
7. **Network requests** — the handler's list: `method`, `url`,
   `resource_type`, `status` when known; capped at `browser_network_cap`
   (default 100); no request/response bodies and no headers beyond the §G.1
   allow-list.
8. **Forms in the rendered DOM** — `form` elements: `action`, `method` (GET
   when absent) and **field names only** (never values) — the client-side
   forms the crawler cannot see. At most `MAX_FORMS` (20).
9. **Cookie names** — `context.cookies()`: **names only** (the Phase 4 §I.2
   note precedent: name + flags, never the value); at most `MAX_COOKIE_NAMES`
   (20).
10. **Console errors** — `page.on("console")` for error-level entries and
    `page.on("pageerror")`: message text clipped to 200 chars, redacted through
    the store rules, at most `MAX_CONSOLE` (20); no stack traces.
11. **Close** — `page` / `context` / `browser` / `playwright` are always closed
    in a `finally`; a close failure is swallowed (the findings are already
    captured).

### K.3 Finding types and gate extractors (class `browser`)

Four vulnerability/inventory types plus three informational operational records.
All findings: `module="browser"`, `source="agentic"`; informational severities
are emitted as `INFO` (`core/result_collector.py` normalises `INFO` →
`INFORMATIONAL`); `cwe_id` only where one exists (`CWE-798` hard-coded secret,
`CWE-79` DOM-XSS signal, others `""`); every finding carries `evidence_ref`
(its own redacted record) plus the traffic refs where one exists; every finding
goes through `admit()`. `finding_class` maps the module tag `browser` → class
`browser`; `_MODULE_CLASSES`, `EXTRACTORS`, `_CLAIM_CLASSES` and `_EXTRACTORS`
gain `browser`; the claim is parsed from the finding's own `evidence` text by
the fixed parse below; an unparsed `browser` claim falls back to the generic
verbatim rule like the other claim classes (the 4a note).

| type | severity | `evidence` (claim text) | gate verification (deterministic) |
|---|---|---|---|
| `browser_secret_in_js` | `HIGH` | `browser: secret <secret_type> in <script_url> [REDACTED]` | entry `request.url` == `<script_url>`; `secret_type` ∈ the frozen set; the finding's `secret_context` (the redacted context — it contains `[REDACTED]`) appears verbatim in the stored excerpt → **admit `suspected` with the §K.4 reason; never `confirmed`** |
| `browser_third_party_script` | `INFO` | `browser: third-party script <script_url> on <page_url>` | `<script_url>` verbatim in the captured page-HTML excerpt; `<script_url>` host ≠ `<page_url>` host; entry `request.url` == `<page_url>` |
| `browser_dom_xss_signal` | `MEDIUM` | `browser: dom-xss <pattern_id> in <page_url>` | `pattern_id` ∈ the frozen table; the finding's `dom_pattern` (the exact matched snippet, whitespace-normalised) appears verbatim in the captured rendered-HTML excerpt; entry `request.url` == `<page_url>` |
| `browser_form_discovered` | `INFO` | `browser: form <method> <action> on <page_url>` | the form's opening-tag snippet appears verbatim in the captured HTML excerpt and carries that `action`/`method`; entry `request.url` == `<page_url>` |
| `browser_out_of_scope_request` | `INFO` | `browser: out-of-scope request <url> from <page_url>` | the recorded block line holds `<url>` and `<page_url>` verbatim; entry `request.url` == `<page_url>` |
| `browser_host_paused` | `INFO` | `browser: host paused <host> from <page_url>` | the recorded line holds `<host>` and `<page_url>` verbatim; entry `request.url` == `<page_url>` |
| `browser_out_of_scope_websocket` | `INFO` | `browser: out-of-scope websocket <url> from <page_url>` | the recorded close line holds `<url>` (its host) and `<page_url>` verbatim; entry `request.url` == `<page_url>` |

**Frozen secret table (`SECRET_PATTERNS`)** — original regexes, each with a
`secret_type` id: `aws-access-key-id` (`AKIA[0-9A-Z]{16}`), `private-key`
(`-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----`), `jwt`
(`eyJ…` three dot-separated base64url parts), `bearer` (`Bearer ` plus a 20+
char token), `api-key` (`api[_-]?key` / `apikey` assigned a ≥ 16-char quoted
literal), `token` (`token` / `secret` assigned a ≥ 16-char quoted literal),
`password` (`password` / `passwd` / `pwd` assigned an ≥ 8-char quoted literal).
At most `MAX_SECRET_FINDINGS` (20) secret findings per call, over the inline
`<script>` blocks and the same-origin bundles (§K.2 step 6, §K.4).

**Frozen DOM-XSS pattern table (`DOM_XSS_PATTERNS`)** — frozen source→sink
pairs, heuristic only (no taint analysis): sinks `innerHTML`, `outerHTML`,
`insertAdjacentHTML`, `document.write`, `eval`; sources `location.hash`,
`location.search`, `document.URL`, `document.referrer`. Each pair has a
`pattern_id`; the tool records the exact matched snippet as `dom_pattern`.

Titles (for the operator; none carries a Phase 5 kind keyword): "Hard-coded
secret in JavaScript: <secret_type>", "Third-party script loaded from <host>",
"DOM XSS pattern in rendered page: <pattern_id>", "Form in rendered DOM:
<method> <action>", "Out-of-scope request blocked: <host>", "Browser request
skipped — host paused: <host>".

### K.4 Secret-in-JS evidence handling (the redaction tension) — ruled

The evidence store redacts secrets before persistence (§G.1), so a stored
excerpt never holds the value and the gate can never confirm it. The ruling
(**redacted-context verification, always `suspected`, never `confirmed`**),
applies to **same-origin bundles and inline `<script>` blocks alike**:

* **The value is never stored and never in the finding.** For each regex hit
  the tool builds a **redacted context string** — the matched line with the
  secret value replaced by the fixed marker `[REDACTED]`, clipped to 200 chars
  — and records it as the finding's own evidence entry (the context as
  `response_body`, `url` = `<script url>` — the page URL for an inline script;
  the store scrubs again — a no-op — and caps at 512). The finding carries
  `secret_type`, `secret_context` (the redacted string) and `secret_location`
  (metadata: `<script_url>@<offset>`, or `<page_url>#inline@<offset>`).
* **What the gate verifies** (class `browser`): (a) the evidence entry's
  `request.url` equals the claimed `<script_url>`; (b) `secret_type` is in the
  frozen set; (c) the finding's `secret_context` — which contains the marker —
  appears verbatim in the stored `response.body_excerpt`. All three pass →
  **admit at `suspected`** with the reason: *"the redaction marker and its
  context were located verbatim in the captured script excerpt; the secret
  value is not stored (§G.1) and cannot be independently confirmed from
  redacted evidence — inspect the bundle yourself"*. Any check failing →
  **refuse** (drop) with the specific reason.
* **The byte offset is metadata, not a verified fact**: a windowed excerpt has
  no absolute offset, and the gate does not claim to have checked it.
* **Never `confirmed`.** The gate's hint is `suspected` at most and
  `core/verification.py` has no criterion that can promote a secret-in-JS
  finding (no payload, no reflection, no DB-error signature), so a fabricated
  "confirmed" is impossible — asserted by test (an admitted secret finding
  ends `suspected` with the redaction reason; a claim whose context/marker is
  not in the capture is dropped).
* Rejected alternatives (recorded so nobody re-opens them): storing the value
  (violates §G.1 and turns the store into a credential store); admitting
  without a check (a planner could fabricate the finding, §0.6); refusing
  everything (hides a real leaked key); storing the bundle prefix for a strict
  offset check (only works for secrets in the first ~400 bytes).

### K.5 Optional Playwright dependency

* `playwright` is **not** a hard dependency: `requirements.txt` is unchanged;
  the import lives inside `agentic/tools/browser_tool.py` and happens lazily
  at use time (`from playwright.sync_api import sync_playwright` in a
  try/except). Missing package → `ToolResult(status="error",
  error="browser_not_installed")`, the run continues, the coverage row is
  `status="error"`; the tool never raises.
* Install path (docs/AGENTIC.md): `pip install playwright`, then
  `playwright install chromium`. Whether CI installs it for the Phase 6 e2e is
  the operator's / Claude's call — Phase 6 does **not** touch
  `.github/workflows/ci.yml`.
* The real-browser tests skip cleanly when Playwright or its Chromium binary is
  absent (module-scoped launch probe → `pytest.skip`); the not-installed path
  is tested with the import forced to fail.

### K.6 Timeouts, caps and budget

Additive profile keys (§I.6 pattern: `agentic/profile.py` `_ALLOWED_KEYS` +
the `config.yaml` `agentic:` block; invalid value → `ProfileError` → exit 2 at
run start; precedence CLI > `--agentic-profile` > `config.yaml` > defaults):

| key | type / default | meaning |
|---|---|---|
| `browser_timeout` | int 1..600, default 60 | the tool's own per-call cap (launch + navigate + waits + extraction) |
| `browser_page_timeout` | int 1..300, default 30 | `page.goto` navigation timeout → `page_load_timeout` |
| `browser_networkidle_timeout` | int 1..120, default 15 | `wait_for_load_state("networkidle")` bound; expiry is not an error |
| `browser_js_bundle_cap` | int 1024..16777216, default 1048576 | bytes read from one same-origin bundle |
| `browser_network_cap` | int 1..1000, default 100 | requests recorded by the route handler (scope enforcement is never capped) |

**Effective bound**: the executor already wraps every tool call in
`run_tool_call(..., timeout=tool_timeout_seconds)` (default 60, §E). The
effective per-call bound is `min(browser_timeout, tool_timeout_seconds)` —
raising `browser_timeout` above `tool_timeout_seconds` has **no effect**
unless `tool_timeout_seconds` is raised too. Both are enforced: the tool
returns `browser_timeout`, the executor returns `timeout`.

**One hard cap, not per-phase.** `browser_timeout` is a single deadline fixed
at call start (`start + browser_timeout`) that covers **every** phase —
pre-flight, launch, navigation, the networkidle wait and extraction. It is
never a per-phase allowance: each Playwright timeout and each bundle download
is bounded by `min(its own bound, time left)` (so `chromium.launch`,
`page.goto` and `wait_for_load_state` all shrink as the deadline approaches;
asserted by test with an injected clock), and the deadline is re-checked
before launch and before navigation. Expiry before or during the render →
`status="error", error="browser_timeout"`. Expiry **during extraction** stops
further bundle downloads and returns the findings already collected (nothing
that has already been verified is discarded). The pre-flight itself is bounded
by `min(ctx timeout, time left)` and raises `browser_timeout` when the
deadline has already passed (a zero-length cap therefore fails before any
browser is launched).

Fixed constants (not knobs): `MAX_FINDINGS` 50, `MAX_SECRET_FINDINGS` 20,
`MAX_BUNDLES` 25, `MAX_FORMS` 20, `MAX_COOKIE_NAMES` 20, `MAX_CONSOLE` 20
(200-char clip), 400-char evidence window (512-char store cap); per-type
sub-bounds inside `MAX_FINDINGS`: `MAX_BLOCKED_FINDINGS` 10
(`browser_out_of_scope_request`), `MAX_WEBSOCKET_FINDINGS` 10
(`browser_out_of_scope_websocket`), `MAX_DOM_XSS_FINDINGS` 10
(`browser_dom_xss_signal`); the host-paused records share
`MAX_BLOCKED_FINDINGS`.

Budget: one step and one tool call like any tool; `estimated_cost` declares one
request (the pre-flight); bundle downloads ride the guarded session.

### K.7 Invariants (unchanged by Phase 6 except where stated)

* **Read-only.** `browser:render` is `read_only` in `classify_action` /
  `TOOL_ACTION_KINDS`; admin-path endpoints remain `deny` (§B) — a
  `browser:render` step for `/admin…` is refused before the tool runs. No
  form submission, no clicking, no typing, no `evaluate`, no new
  state-changing action anywhere.
* **Scope is enforced before every request.** Pre-flight host policy
  (block → allow → scope) **plus** the route handler on every browser request
  (navigation, redirect hops, subresources, XHR): out-of-scope →
  `route.abort()` + a `browser_out_of_scope_request` record; no out-of-scope
  response ever reaches the browser; the landed-URL check is subsumed.
  Cross-origin scripts are reported from the HTML but never fetched.
* **CDN scope limitation (amendment A).** SPAs that load JavaScript from a CDN:
  the route handler aborts out-of-scope subresources by design. To render such
  pages, the operator must add the CDN hostnames to `agentic.allow_hosts` (or
  `authorization.scope`). Without this, the page loads but CDN-hosted
  frameworks will not execute, and the rendered DOM will be empty. This is a
  deliberate safety property — the tool does not follow the app's dependencies
  into arbitrary third-party origins without operator authorization. The
  `browser_third_party_script` finding surfaces which CDN was blocked.
* **WebSocket scope enforcement (amendment B).** `context.on("websocket")`
  checks every WebSocket the page creates (block → allow → scope) and closes
  an out-of-scope socket immediately (`ws.close()`), before any frames are
  sent; it is recorded as the informational `browser_out_of_scope_websocket`
  finding (same pattern and audit trail as `browser_out_of_scope_request`:
  INFO, through the gate, appears in `findings_without_control` under
  `--compliance`). In-scope sockets are left open; Phase 6 does not inspect
  WebSocket frames. Playwright offers no pre-connect hook for WebSockets, so
  the upgrade request may leave before the close.
* **Rate limits.** The pre-flight and every bundle download go through the
  guarded `ctx.session` (a paused host → `skipped`, `reason="host_paused"`, no
  browser launched); the route handler additionally aborts the browser's own
  requests to a paused host (`RateLimitManager.is_paused`, when a manager is
  attached). **Documented limitation**: Chromium's subresource loads are not
  individually metered by the limiter — the route handler is the seam for
  future per-request pacing (a `browser_host_paused` record is the visible
  trace). `authorize_resume` is never called.
* **Gate deterministic, no LLM.** The `browser` extractors are regex /
  substring / fixed parse; the AST import test stays green; a mocked
  "confirmed" verdict cannot admit an unsupported browser finding; a
  secret-in-JS finding is never `confirmed` (§K.4).
* **Byte-identical with `--agentic` off** vs tag `v2.1.3-agentic-phase5`
  (`caccbde`): JSON, SARIF, HTML and Markdown, real
  `git worktree add --detach <tmp>/baseline v2.1.3-agentic-phase5` diff,
  wall-clock fields only (differing fields enumerated first, as in §J.7). No
  browser code runs; `--modules browser` without `--agentic` is the existing
  "Unknown modules" error; `--modules all` still means the native module set.
* **Native core frozen**: no change to `modules/`, `core/verification.py`,
  `core/result_collector.py`, `core/scanner_engine.py`, `reporter/`; additive
  only in `agentic/`, `agentic/profile.py`, `config.yaml`, `main.py` (module
  names / options) and docs.
* **No compliance-layer change** (§J untouched): browser findings go through
  the unchanged Phase 5 engine — with the current kind vocabulary they resolve
  to kind `other` → `control_id: None` with a "no direct obligation" rationale
  and appear in `findings_without_control` when `--compliance` is on.
* **Evidence**: every finding carries a redacted per-finding record
  (`evidence_ref`) plus traffic refs where present; cookie **names** only
  (never values); no screenshots; no response bodies beyond the bounded
  excerpts.

### K.8 Implementation batches (each stops for approval)

* **6a — done, approved.** This §K; `agentic/tools/browser_tool.py` (the tool,
  pre-flight, route handler, websocket handler, extraction, the six finding
  types + `browser_out_of_scope_websocket`); the `browser` gate class in
  `agentic/anti_hallucination.py`; the `classify_action` / `TOOL_ACTION_KINDS`
  rows; `agentic/profile.py` + `config.yaml` browser keys; `PHASE6_TOOLS` in
  `agentic/tool_registry.py`; `main.py` `_valid_module_names` /
  `_agentic_tool_options`; `agentic/tests/test_browser_tool.py` (69 tests,
  incl. the not-installed path, the gate tests for every browser type and four
  real-Chromium tests that skip without Playwright).
* **6b — implemented in this batch (awaiting approval; committed and tagged
  `v2.1.3-agentic-phase6` after approval).** The `browser:render` loopback e2e
  in `agentic/tests/test_agentic_e2e.py` (planner schedules the step against a
  127.0.0.1 SPA; findings admitted through the gate as `suspected`; in the run
  record / JSON report / coverage ledger; `agentic_usage` populated); the
  byte-identical check against tag `v2.1.3-agentic-phase5` (`caccbde`) as
  `tests/test_browser_byte_identical.py` (real
  `git worktree add --detach`, timing fields only, differing fields enumerated
  first); docs (`docs/AGENTIC.md` Phase 6 section — install path, profile
  keys, error codes, the §K.4 ruling, CDN limitation, WebSocket scope
  enforcement, read-only vs deferred, byte-identical result; this file — §K
  status lines, §K.6 sub-bounds and the single-hard-cap rule; `docs/CLEANROOM.md`
  Phase 6 coverage). README.md is **not** modified by Phase 6 — the
  SPA-limitation lines (README.md:1116/1126) are a separate operator action
  after the tag.

## L. Phase 8 — detection coverage expansion (implemented)

Status: **approved; batches 8a–8d implemented** (approval of §L at 8a; 8a, 8b,
8c and 8d approved in sequence; the Phase 8 working tree is uncommitted at the
8d STOP — tagged `v2.1.3-agentic-phase8` after approval). Phase 8 is a
native-detection release: four new `ScannerBase` modules close coverage gaps
the scanner never had — local file inclusion (LFI), server-side template
injection (SSTI), XML external entity injection (XXE, in-band file read only)
and OS command injection (cmdi) — and three payload files that shipped unused
since 2.1.0 (`data/bac.txt`, `data/auth.txt`, `data/paths.txt`) are wired up
alongside the four new ones (`data/lfi.txt`, `data/ssti.txt`, `data/xxe.txt`,
`data/cmdi.txt`). **No architecture change**: the Layer 2 wrapper, the
deterministic gate, the compliance layer and every report schema are reused
exactly as approved in §0–§K. `§J.3`'s reachability paragraph and `§J.6`'s
shipped-mappings table are updated in batch 8c to reflect this section.

**Operator rulings baked into this section (approval of §L):** C1 — four
`MODULE_SPECS` entries in `agentic/tools/awptf_scan_tool.py`, `side_effect
"state_changing"`, `PAYLOAD_MODULES` unchanged (§L.4); C2 — additive
registration in `main.py` + four `config.yaml` lines (§L.4); C3 — the two
vocabulary assertions that pin `FINDING_KINDS` are updated (17 → 21, +4
reachability cases, §L.3); C4 — `0.1-proposed` catalogs take additive
extensions without a version bump (§L.6); C5 — the four kinds go to EU
Art. 15, NIST ME.2 **and** MG.1.3, ISO 8.3 (§L.6); C6 — the time-based gate
admission rule, and the SQLi time-based gap stays open (§L.5).

### L.0 Explicitly not in Phase 8

* **No LLM in scanner modules** (§0.6). The new modules are deterministic:
  payload injection plus signature / reflection / arithmetic / timing analysis
  only. No model call, no model assertion anywhere under `modules/` — the
  same rule as every native module since 2.0.0.
* **No POST submissions.** The four new modules are **GET-only**: URL query
  parameters (`scan_url_params`) and GET forms (`scan_forms` skips POST
  forms). POST-form injection for LFI/SSTI/XXE/cmdi — which needs the
  `post_form` flow and the state-changing approval path the SQLi/XSS modules
  have — is deferred to a future phase. The policy rows for `post_form`
  exist (`state_changing`, §L.4) so a planner step that asks for one is
  refused by the approval gate and never executed.
* **No OAST / out-of-band detection.** XXE is in-band file read only: no
  callback listener, no external-entity probe to a third-party URL, no
  parameter-entity or error-based exfiltration tricks.
* **No DoS payloads.** No billion-laughs / quadratic blow-up, no memory or
  CPU exhaustion payloads of any kind (which is also why SSTI's time-based
  fallback is deferred — §L.1).
* **No `PAYLOAD_MODULES` change** (§I.5). Agentic step payloads stay scoped to
  `sqli` and `xss`; the four new tools use their built-in payloads from
  `data/<module>.txt`, and the planner catalogue says so (§L.4).
* **No SQLi time-based gate change** (§L.5 note): pre-existing Phase 4a
  behaviour, out of scope here.
* **No catalog version bump** (§L.6), no new finding kind beyond the four
  (§L.3), no change to any existing native module's detection logic, no
  `core/` or `reporter/` change, no report-schema change, no console change
  (separate repository).
* **Not in Phase 8**: stored XSS, GraphQL, WebSocket testing, retest mode,
  integrations (webhooks, ticketing, CI/CD), custom rule engine, compliance
  legal review.

### L.1 Four new native modules

`modules/lfi_scanner.py` (`LfiScanner`), `modules/ssti_scanner.py`
(`SstiScanner`), `modules/xxe_scanner.py` (`XxeScanner`),
`modules/cmdi_scanner.py` (`CmdiScanner`).

**Implementation status (batch 8d — all four implemented and tested):** module
unit tests `tests/test_lfi_scanner.py` (21), `tests/test_ssti_scanner.py` (17),
`tests/test_xxe_scanner.py` (24), `tests/test_cmdi_scanner.py` (22, incl. six
timing tests against a delayed loopback server); gate tests
`agentic/tests/test_anti_hallucination_phase8.py` (25) and
`..._phase8b.py` (19); wiring + loopback e2e
`agentic/tests/test_phase8_wiring.py` (14), `..._phase8b_wiring.py` (12) and
`agentic/tests/test_phase8_e2e.py` (6 — one real-HTTP detection per module plus
a benign-endpoint negative control).

**Common shape** (the `modules/sql_injection.py` template): a `ScannerBase`
subclass with `self.name` / `self.owasp_id` / `self.description`; payloads
from `self.custom_payloads` when `main.py` passes the resolved list
(`resolve_payloads(w, "<module>")` → `-w` or `data/<module>.txt`, §L.4), else
the module's own small built-in default probe list; `scan()` tests the query
parameters of the target URL itself and returns `self.findings` — that is the
entry point the agentic wrapper calls (``AwptfScanTool.run`` calls
`module.scan()`; a step never carries payloads for these modules because
`PAYLOAD_MODULES` is unchanged, §L.0), while `main.py`'s phase-3 job calls
`scan_forms(forms)` and `scan_url_params(url_params)` directly;
`scan_forms(forms)` tests **GET forms only** (a POST form is
skipped) and `scan_url_params(url_params)` tests URL query parameters; every
request uses `self.session` and honours `self._pause()`; every finding is
wrapped in `attach_response_context(finding, resp, payload)`; each finding
carries its own explicit `type` (e.g. `"Local File Inclusion"`) so the
collector's fingerprint does not key on the title (`core/result_collector.py`
keeps `type` when the module sets it) and its own `module` tag
(`finding["module"] = self.name`, the same value `main.py` setdefaults) so the
§0.6 gate routes it by module tag (`lfi` → the `lfi` class, `ssti` → `ssti`).

**Common false-positive guards** (all four):

* **baseline first** — one request with a harmless value; a marker already in
  the baseline body is static page content, never a finding (the target is
  skipped for that marker); a baseline that times out disables the time-based
  check for that target (the SQLi rule);
* **no error pages** — a response with status ≥ 400 never produces a finding,
  and a body consisting only of a generic "not found" page never matches (a
  marker pair is required, see below);
* **no reflection** — the payload text itself can never satisfy a marker
  check: the markers are file contents / arithmetic results / command output
  that do not occur in the payloads, so an echoed payload is not a finding
  (for SSTI the computed result is compared against the payload too);
* **bounded** — payloads per target capped (`MAX_PAYLOADS = 25`), at most one
  finding per (module, target, parameter) and per (module, target, injectable
  form field).

#### L.1.1 `lfi` — Local File Inclusion (`modules/lfi_scanner.py`)

* **Payloads:** `data/lfi.txt` (119 lines: traversal to `/etc/passwd`,
  Windows `win.ini`/`boot.ini`, `/proc/…`, absolute paths, `php://` filters,
  `/dev/fd/…`), or the module's built-in seed list when no file is passed.
* **Detection — frozen `FILE_MARKERS` table, multi-marker:** a finding needs
  the **signature** and at least one **confirm** string in the response body:

  | `file_id` | signature (required) | confirm (≥ 1) | severity |
  |---|---|---|---|
  | `passwd` | `root:x:0:0:` | `/bin/`, `/sbin/`, `:/home/`, `:/root:` | HIGH |
  | `win_ini` | `[fonts]` | `[extensions]`, `[boot loader]` | HIGH |
  | `environ` | `PATH=` | `HOME=`, `PWD=` | CRITICAL |
  | `systemd` | `[Unit]` | `Description=`, `After=` | MEDIUM |

  The highest-severity match wins; the payload never contains any marker, so
  a reflected payload cannot satisfy the pair.
* **Finding:** `type="Local File Inclusion"`,
  `title="Local File Inclusion via '<param>'"`, `severity` from the table,
  `cwe_id="CWE-22"`, `owasp_id="A01:2021"`, `parameter`, `payload`,
  `evidence` = the claim line `lfi: <url> param <param> file <file_id> marker
  <signature>` (verified by the gate, §L.5).

#### L.1.2 `ssti` — Server-Side Template Injection (`modules/ssti_scanner.py`)

* **Payloads:** `data/ssti.txt` (81 lines: `{{7*7}}`, `${7*7}`,
  `<%= 7*7 %>`, `*{7*7}`, `@{7*7}`, `${{7*7}}`, …) or the module's seed list.
* **Detection — arithmetic reflection with a cross-check.** Only payloads
  that carry a numeric product `A*B` (regex `(\d+)\s*\*\s*(\d+)`) are
  evaluated; other template probes in the list (e.g. `{{.}}`,
  `{{#each …}}`) are skipped. For a payload with `A*B` the expected result is
  `str(A*B)` (e.g. `49`) and the module builds a **cross-check** payload by
  replacing the product with `A*(B-1)` (or `(A-1)*B` when `B<2`), whose
  expected result is `str(...)` (e.g. `42`). A finding requires **both**
  results in their respective responses — one reflected number is not SSTI;
  an echoed payload (`{{7*7}}` verbatim) never matches a computed result.
* **Finding:** `type="Server-Side Template Injection"`,
  `title="Server-Side Template Injection via '<param>'"`, `severity="HIGH"`,
  `cwe_id="CWE-1336"`, `owasp_id="A03:2021"`, `evidence` = the claim line
  `ssti: <url> param <param> expr <expr> result <result>` (the primary probe;
  the cross-check is enforced by the module and the gate re-derives `result`
  from `expr`, §L.5).
* **Time-based SSTI: deferred.** The only sleep-free "long computation"
  template probes are CPU/memory loops, which are resource-exhaustion payloads
  excluded by §L.0; the reflection/cross-check probe covers the arithmetic
  engines `data/ssti.txt` targets. The gate's `ssti` claim parser accepts the
  shared time-based shape (§L.5) so a future time-based SSTI payload set needs
  no gate change; in Phase 8 the time-based path is exercised by `cmdi`.

#### L.1.3 `xxe` — XML External Entity injection (`modules/xxe_scanner.py`)

* **Payloads:** `data/xxe.txt` (34 lines: `<!DOCTYPE foo [<!ENTITY xxe SYSTEM
  "file:///etc/passwd">]><root>&xxe;</root>` and the same document shape for
  `/etc/shadow`, `/etc/hosts`, `/proc/*`, `.env`, `c:/windows/win.ini`,
  `c:/boot.ini`, plus SVG and XInclude variants), or the module's seed list.
* **Candidates (GET-only, targeting heuristic — batch 8b clarification):** a
  URL query parameter / GET-form field is probed only when it is
  XML-suggestive — the parameter name is one of `xml`, `data`, `request`,
  `soap`, `input`, `body`; **or** the URL path contains `/xml`, `.xml`,
  `/soap`, `/api/xml` or `/wsdl`; **or** the endpoint answers with an XML
  `Content-Type` (`application/xml` / `text/xml`); **or** the form `enctype`
  mentions XML. Caps: at most **5 candidate parameters per endpoint** and at
  most **5 payloads per candidate** — XXE is not brute-forced at every URL
  parameter. The XML payload is injected as the parameter value.
* **Detection — frozen `FILE_MARKERS` pair (the LFI table: `passwd`,
  `win_ini`, `environ`, `systemd`) plus an XML-ish response:** status < 400,
  the signature **and** one confirm marker in the body, and the response
  either has an XML content type or contains `<?xml` / an XML element — a
  generic HTML error page is rejected (an HTML content type is only accepted
  with the `<?xml` declaration). The payload text never contains a marker, so
  an echoed document is not a finding.
* **Finding:** `type="XML External Entity Injection"`,
  `title="XML External Entity Injection via '<param>'"`, `severity` from the
  marker table, `cwe_id="CWE-611"`, `owasp_id="A05:2021"`, `evidence` = the
  claim line `xxe: <url> param <param> file <file_id> marker <signature>`.
* **In-band only** (§L.0): no external callback entity, no
  `SYSTEM "http://…"` probe, no parameter entities, no billion-laughs.
* **Limitation (batch 8b clarification):** *Phase 8 XXE tests query-param XML
  injection only. POST-body XXE, SVG-upload XXE, and OAST XXE are deferred to
  a future phase that supports POST flows.* (`Content-Type: application/xml`
  request bodies on GET are not sent either.)

#### L.1.4 `cmdi` — OS command injection (`modules/cmdi_scanner.py`)

* **Payloads:** `data/cmdi.txt` (100 lines: `;id`, `| id`, `|| id`, `& id`,
  `$(…)`, backticks, `sleep`, `ping -c`, env-var probes), or the module's
  seed list.
* **Detection — output-based:** frozen `OUTPUT_MARKERS = ("uid=", "gid=",
  "groups=")`; a finding needs `uid=<digits>(` **and** at least one of
  `gid=<digits>(` / `groups=<digits>(` verbatim in the body (the pair plus the
  numeric `id` format rejects a page that merely documents `uid=` or prints a
  non-`id` pseudo-match), the marker never being part of the payload. The
  claim's marker is `uid=` when `gid=` is present, else `groups=`.
* **Detection — time-based:** payloads that carry a timing command (`sleep`,
  `ping -c`) are routed to the SQLi-style measurement — baseline request with
  a harmless value, then the payload, one repeat and one control that must
  stay fast; the threshold is `TIME_THRESHOLD = 4.0` seconds over the
  baseline, measured from the response `elapsed` values (never wall-clock, so
  the rate-limit guard's wait is not counted), and a baseline that times out
  disables the check. The finding carries `verification_status="suspected"`.
* **Finding:** `type="Command Injection"`,
  `title="Command Injection via '<param>'"` (or the time-based variant),
  `severity="CRITICAL"`, `cwe_id="CWE-78"`, `owasp_id="A03:2021"`;
  output claim `cmdi: <url> param <param> marker <uid=|gid=|groups=>`;
  time claim `cmdi: <url> param <param> time <payload> delay <seconds>`.

### L.2 Payload files wired up: `broken_access_control`, `broken_auth_scanner`, `info_disclosure`

A small additive helper `utils/payload_loader.py::load_payload_lines(name,
cap=200)` returns the non-comment, non-blank, de-duplicated lines of
`data/<name>.txt` (missing file → `[]`; never raises). Each module reads its
file once at construction and **appends** to its hardcoded list — never
replaces, existing entries keep their order and the file entries are
de-duplicated against them:

* `modules/broken_access_control.py` — `data/bac.txt` → appended to
  `ADMIN_PATHS` (dedupe by exact path).
* `modules/broken_auth_scanner.py` — `data/auth.txt` → `user:pass` pairs
  (split on the first `:`; a line without `:` is skipped; an empty password
  is kept as `""`) appended to `DEFAULT_CREDENTIALS`, dedupe on the pair. The
  module attempts at most `MAX_CREDENTIAL_TESTS = 20` merged pairs instead of
  the hard slice `[:8]` (which would otherwise never reach the file entries);
  the stop-on-first-success and invalid-user comparison are unchanged.
* `modules/info_disclosure.py` — `data/paths.txt` → appended to
  `SENSITIVE_PATHS` as `(path, "Path from data/paths.txt", "MEDIUM")`, dedupe
  by path; the existing baseline fingerprint and content validators still
  decide whether a 200 is a real exposure.

The files stay operator-extensible (add entries without touching code); `-w`
is unchanged and still applies to `sqli`, `xss`, `ssrf` only (§I.5).

**Batch 8c implementation notes — the existing false-positive guards apply to
the data-loaded entries too (two rows collide with deliberate carve-outs and
are skipped):**

* `data/paths.txt` lists `/robots.txt` and `/sitemap.xml`. The module
  deliberately never treats them as "sensitive files" (robots.txt is public
  and examined by `_check_robots`), so `info_disclosure.EXTRA_PATH_EXCLUSIONS`
  skips those two rows — the extension cannot reintroduce a finding the
  hardcoded list rejects by design.
* `data/bac.txt` lists query-only rows (`?id=1`, `?user_id=1`, …). They are
  parameter-tamper probes, not forced-browsing paths: appended verbatim they
  requested the site root (`/?id=1`) and turned the home page into a
  "Restricted Path Accessible" finding, so `admin_paths()` skips rows starting
  with `?` (6 path rows are appended: `/admin/users`, `/admin/config`,
  `/admin/settings`, `/admin/panel`, `/manage`, `/control`).
* `data/auth.txt`'s non-`user:pass` rows (JWT samples, `null`, `true`, …) are
  skipped by the `":" in line` rule; `admin:` keeps the empty password.
* **Probe counts change by design (operator ruling at 8c).** A scan that
  selects these modules issues more requests — `info_disclosure` +18
  (20 appended rows − 2 carve-outs), `broken_access_control` +6,
  `broken_auth_scanner` up to 12 more login attempts — so the report's
  `connection_health` request/success counts move with them. `info` is
  therefore **no longer part of the byte-identical argv** (§L.7): the guards and
  the 8d check use `--modules headers,crypto`, the modules Phase 8 does not
  touch.

### L.3 Finding kinds (compliance vocabulary)

* `compliance/finding_kinds.py` — `FINDING_KINDS` gains **`lfi`, `ssti`,
  `xxe`, `command_injection`** (the injection group, after `ssrf`):
  **21 kinds, 20 mappable** (`other` stays the fail-closed, never-mappable
  fallback; `MAPPABLE_KINDS` is derived and unchanged as code).
* `_MODULE_KINDS`: `lfi → lfi`, `ssti → ssti`, `xxe → xxe`,
  `cmdi → command_injection` (module tag `cmdi`, kind `command_injection`).
* `_TYPE_KINDS` (keys lower-case, because `finding_kind()` lower-cases the
  finding's `type`): `"local file inclusion" → lfi`,
  `"server-side template injection" → ssti`,
  `"xml external entity injection" → xxe`,
  `"command injection" → command_injection`; the same four phrases are added
  to `_TITLE_KEYWORDS` for module-less findings.
* `§J.3`'s reachability paragraph (L1045-1054) and `§J.6`'s shipped-mappings
  table are updated in batch 8c: 20 mappable kinds; Art.15 13 → 17 kinds,
  ME.2 13 → 17, MG.1.3 10 → 14, ISO 8.3 10 → 14.
* Two vocabulary assertions change by design (operator ruling C3):
  `compliance/tests/test_finding_kinds.py::test_vocabulary_is_closed_and_unique`
  (`len(FINDING_KINDS) == 17` → `21`) and four new `REACHABLE_CASES`
  entries for
  `test_every_mappable_kind_is_reached_by_a_shipped_module`. One further
  count pin falls with the same ruling in batch 8c:
  `compliance/tests/test_builtin_catalogs.py` asserted
  `len(Art.15.finding_types) == 13` — the C5 additive catalog extension makes
  it 17. No other existing test is edited.

### L.4 Agentic wiring

**`agentic/classify_action.py`** — eight new `_POLICY` entries:

| (tool, action_kind) | classification |
|---|---|
| (`lfi`, `get_inject`), (`ssti`, `get_inject`), (`xxe`, `get_inject`), (`cmdi`, `get_inject`) | `read_only` |
| (`lfi`, `post_form`), (`ssti`, `post_form`), (`xxe`, `post_form`), (`cmdi`, `post_form`) | `state_changing` |

Unknown pairs and admin paths stay `deny` (§B).

**`agentic/plan.py`** — `TOOL_ACTION_KINDS["lfi"] = ("get_inject",
"post_form")` and the same tuple for `ssti`, `xxe`, `cmdi`; one
`_TOOL_DESCRIPTIONS` line each, stating the payload rule: *"uses built-in
payloads from `data/<module>.txt`; custom payloads not supported in this
release"* (so the planner plans `get_inject` steps without `payloads`;
`PAYLOAD_MODULES` is **not** extended, §L.0). The classify_action ↔
TOOL_ACTION_KINDS drift test stays green.

**`agentic/tools/awptf_scan_tool.py`** (operator ruling C1 — the only change
in this file) — four additive `MODULE_SPECS` entries: `lfi → LfiScanner`,
`ssti → SstiScanner`, `xxe → XxeScanner`, `cmdi → CmdiScanner`, each with
`"side_effect": "state_changing"` (conservative declared worst case, the same
reasoning as the `ai` / `sqli` entries: `post_form` is state-changing;
per-action `classify_action` remains authoritative and classifies
`get_inject` as `read_only`). Nothing else in the wrapper changes — `run()`,
`_instantiate()`, evidence recording and the coverage row are reused, plus
(batch 8b, the operator-approved optional systematic module-tag fix)
`finding.setdefault("module", self.name)` in the provenance loop, so every
agentic finding is routed by module tag in the §0.6 gate. Tests
pin: `AwptfScanTool` instantiates the four classes from `MODULE_SPECS`;
`validate_inputs` accepts `get_inject` without `payloads`; `post_form`
classifies `state_changing` (so a non-interactive run records
`needs_approval` and the module's GET-only code is never reached).

**`main.py` + `config.yaml`** (operator ruling C2 — additive registration;
`core/` and `reporter/` are not touched):

* `ALL_MODULES` gains `lfi`, `ssti`, `xxe`, `cmdi`; `MODULE_LABELS` gains one
  label each (OWASP ids as in §L.1);
* `needs_crawl` includes `lfi`, `ssti` and `xxe` (they need the crawler's
  `url_params` and GET `forms`) — **not** `cmdi` (batch 8b ruling: `cmdi` is
  tested on the target URL's own query parameters);
* phase-3 jobs `_lfi` / `_ssti` / `_xxe` instantiate the module with
  `custom_payloads=resolve_payloads(w, "<module>")`, call
  `scan_forms(forms)` and `scan_url_params(url_params)`, and return
  `sc.findings`; `_cmdi` calls `sc.scan()` first (the target URL's own query
  parameters — it runs without the crawler), then `scan_forms(forms)` /
  `scan_url_params(url_params)` for the crawler output when another selected
  module crawled (the module's per-(url, param) `_emitted` set prevents a
  double test);
* `config.yaml`'s `modules:` block gains four `true` lines (same meaning as
  the existing ones: `false` = left out of `--modules all`).

### L.5 Gate extractors (classes `lfi`, `ssti`, `xxe`, `command_injection`)

`agentic/anti_hallucination.py` — four new finding classes following the §I.1
claim pattern: `EXTRACTORS` gains the four names; `_MODULE_CLASSES` maps
`lfi → lfi`, `ssti → ssti`, `xxe → xxe`, `cmdi → command_injection`;
`_CLAIM_CLASSES`, `_CLAIM_PARSERS` and `_EXTRACTORS` gain one entry each. A
claim that does not parse falls back to the `generic` verbatim-in-body rule
(the §I.1 (4a) implementation note); a parsed claim that fails verification
is final. Deterministic only — the AST import test stays green (no LLM
import), a mocked "confirmed" verdict still cannot admit an unsupported
finding, and hints stay `suspected` / `unverified`.

| class | claim (fixed parse of the finding's `evidence`) | verified against |
|---|---|---|
| `lfi` | `lfi: <url> param <param> file <file_id> marker <signature>` | entry `request.url` = `<url>`; `<file_id>` in the frozen `FILE_MARKERS` table; `<signature>` equals that entry's signature; the signature **and** one of its confirm strings verbatim in the captured body (a payload reflection cannot satisfy a pair — the payloads contain no marker) |
| `ssti` | `ssti: <url> param <param> expr <expr> result <result>` | `<url>` matches; `<expr>` equals the finding's payload and carries a numeric product `A*B`; `<result>` equals `str(A*B)` and appears verbatim in the captured body (`result` differs from the payload, so a reflection never matches) |
| `xxe` | `xxe: <url> param <param> file <file_id> marker <signature>` | as `lfi` (url, frozen file table, marker pair in the body), **and** the finding's payload is an XML document carrying an external entity declaration (`<!ENTITY` … `SYSTEM`) |
| `command_injection` | `cmdi: <url> param <param> marker <uid=\|gid=\|groups=>` | `<url>` matches; `<marker>` is one of the frozen `OUTPUT_MARKERS`; the marker verbatim in the captured body; the payload is non-empty and does not contain the marker |
| `ssti` time, `command_injection` time | `ssti: <url> param <param> time <payload> delay <seconds>` · `cmdi: <url> param <param> time <payload> delay <seconds>` | the time-based rule below |

**Time-based finding schema (clarification added at §L approval).** A
time-based finding carries two numeric fields, and the gate reads them
**directly** — the delay is never parsed out of the evidence text:

| field | type | meaning |
|---|---|---|
| `measured_delay_seconds` | float | the module's measured response delta (baseline-subtracted, from the response `elapsed` values) |
| `delay_threshold_seconds` | float | the module's frozen threshold (`TIME_THRESHOLD = 4.0`) |

Both must be present and numeric (a `bool` is not a number). Missing or
non-numeric fields → the time-based admission is refused and the finding is
dropped (fail closed). The evidence text of a time-based claim still names the
URL and the payload (`… time <payload> delay <seconds>`) for the human reader,
but its numeric token is not consulted by the gate.

**Time-based admission (new in Phase 8 — operator ruling C6).** A time-based
claim (`cmdi` / `ssti` `time <payload> …`) is admitted at `suspected` when
**all three** hold:

1. the evidence entry's recorded `request.body_excerpt` contains the claimed
   payload (the wrapper records the finding's `payload_sent` as the request
   body — so *this* payload was really sent in *this* capture);
2. the finding's `measured_delay_seconds` and `delay_threshold_seconds` are
   floats (not bools), `delay_threshold_seconds > 0` and
   `measured_delay_seconds >= delay_threshold_seconds`;
3. the captured response body does **not** contain the payload verbatim
   (no reflection).

`suspected` only, never `confirmed`; the delay itself is **never re-measured**
— the gate reason states that the delay was measured by the module, not
re-measured by the gate. Native time-based SQLi is `suspected` for the same
reason.

**Known gap, deliberately not closed here.** Time-based SQLi findings are
currently *dropped* by the gate (Phase 4a: the `sqli` extractor is the FPF
DB-error-signature check, and a time-only finding has no error signature;
the native verification pipeline rates them `suspected`). Phase 8 introduces
the time-based admission path for `cmdi`/`ssti` only — the `sqli` extractor is
**not** changed. A follow-up (Phase 8.x or 9) could unify time-based admission
across modules. In Phase 8 the path is exercised by `cmdi` (SSTI's time-based
payload set is deferred, §L.1.2) and the `ssti` time parser exists so a future
payload set needs no gate change.

### L.6 Compliance catalog additions (`0.1-proposed`, additive)

The four new kinds (`lfi`, `ssti`, `xxe`, `command_injection`) are added to
every control that already lists the injection / exploitable kinds — same
rationale family, same phase-in wording for the EU catalog
(2026-08-02 Annex III / 2027-08-02 Annex I), operator ruling C5:

| catalog | control | kinds before → after |
|---|---|---|
| `compliance/catalogs/eu_ai_act.yaml` | `Art.15` | 13 → 17 |
| `compliance/catalogs/nist_ai_rmf.yaml` | `ME.2` | 13 → 17 |
| `compliance/catalogs/nist_ai_rmf.yaml` | `MG.1.3` | 10 → 14 |
| `compliance/catalogs/iso_42001.yaml` | `8.3` | 10 → 14 |

No other control changes; every existing kind keeps its mapping; `other` stays
unmapped; the new kinds are mappable in all three frameworks, so a finding of
one of those kinds never lands in `findings_without_control`.

**Version stays `0.1-proposed` (operator ruling C4; the §J.6 rule read
precisely).** §J.6's *"a corrected mapping bumps the catalog version; catalogs
are never silently changed in place"* is about **corrections to an existing
mapping after legal review**. **`0.1-proposed` catalogs may receive additive
extensions (new finding kinds) without a version bump, since they are
unreviewed drafts. Corrections to existing mappings (after legal review)
require a version bump.** Phase 8's change is an additive extension, not a
review: the catalogs stay `0.1-proposed`, keep their disclaimers, and this is
not legal advice.

### L.7 Invariants

* **No LLM in `modules/`** — deterministic payload / signature / reflection /
  arithmetic / timing analysis only (§L.0).
* **False-positive guards are real** — baseline-first, status ≥ 400 and
  "not found"-only rejection, reflection rejection, multi-marker requirement
  (LFI/XXE/CMDi), arithmetic cross-check (SSTI), time-based repeat + control
  (CMDi); every guard has a negative fixture test.
* **GET-only** — no POST submission from the new modules; the `post_form`
  policy rows are `state_changing` and are never executed in Phase 8.
* **Deterministic gate** — claim lines parsed and verified against the stored
  evidence entry (url / body / `request.body_excerpt`); hints are `suspected`
  or `unverified` only; the AST import test stays green; a mocked "confirmed"
  verdict cannot admit an unsupported finding.
* **Frozen surface** — `core/verification.py`, `core/result_collector.py`,
  `core/scanner_engine.py` and `reporter/` unchanged; no report-schema change;
  `PAYLOAD_MODULES` unchanged; no console change (separate repository).
* **Byte-identical with `--agentic off --compliance off`** vs tag
  `v2.1.3-agentic-phase6` (`9301b17`) via a real
  `git worktree add --detach <tmp>/baseline v2.1.3-agentic-phase6`: same fixed
  argv (`--modules headers,crypto --threads 1 --delay 0 --json --sarif
  --markdown`), timing fields only normalised, differing fields enumerated
  first → **0 non-timing diffs** for JSON, SARIF, HTML and Markdown.
  (`--modules all` now includes the four new modules — the intended Phase 8
  change; the fixed-argv check does not run them. **Operator ruling at 8c:**
  `info` is no longer part of the byte-identical argv — §L.2 makes
  `info_disclosure` probe the extra `data/paths.txt` entries, which changes the
  report's `connection_health` request counts (34 → 52 on the guard fixture) by
  design. `headers` and `crypto` are the modules Phase 8 does not touch; the
  two historical Phase 4b/5b/6b guards were re-baselined to the same
  `headers,crypto` argv.)
* **Existing tests**: the pre-Phase-8 suite passes, except the pins that change
  by design: the two §L.3 vocabulary assertions
  (`len(FINDING_KINDS)` 17 → 21, +4 reachability cases), the Art.15 count pin in
  `compliance/tests/test_builtin_catalogs.py` (13 → 17, C5), the pinned
  `EXTRACTORS` set in `agentic/tests/test_anti_hallucination.py`
  (+ `lfi`, `ssti`, `xxe`, `command_injection`), and the two historical
  byte-identical guards' argv (`headers,info,crypto` → `headers,crypto`, the 8c
  ruling above).
* **Clean-room (§0.1)**: payload strings are universal syntax already shipped
  in `data/` or written for this project (`../etc/passwd`, `{{7*7}}`,
  `<!ENTITY … SYSTEM "file:///…">`, `;id`); no vendor payload list, wordlist
  or tool output corpus is copied; module code, marker tables and the gate
  tables are original.

### L.8 Implementation batches (each stops for approval — all four done)

* **8a — done (approved).** `modules/lfi_scanner.py`,
  `modules/ssti_scanner.py`; gate extractors `lfi` and `ssti` (claim parsers,
  the §L.5 time-based rule for `ssti`, the `measured_delay_seconds` /
  `delay_threshold_seconds` schema); `classify_action` + `TOOL_ACTION_KINDS` +
  `MODULE_SPECS` rows; `main.py` registration + `config.yaml` lines for
  `lfi`/`ssti`; tests (`tests/test_lfi_scanner.py`,
  `tests/test_ssti_scanner.py`, `agentic/tests/test_anti_hallucination_phase8.py`,
  `agentic/tests/test_phase8_wiring.py`). The modules tag their findings
  `module = self.name` (the gate routes by module tag).
* **8b — done (approved).** `modules/xxe_scanner.py` (query-parameter XML only,
  XML-suggestive targeting heuristic with the 5-candidate / 5-payload caps,
  limitation documented in §L.1.3), `modules/cmdi_scanner.py` (id-output
  markers + the SQLi-style timing pattern producing the two float delay
  fields); gate extractors `xxe` and `command_injection` (incl. the shared
  time-based rule; `_CMDI_MARKERS` imported from the module); the same wiring
  for `xxe`/`cmdi` (`xxe` in `needs_crawl`, `cmdi` not — its job scans the
  target URL's own query parameters); the wrapper's
  `finding.setdefault("module", self.name)`; tests
  (`tests/test_xxe_scanner.py`, `tests/test_cmdi_scanner.py`,
  `agentic/tests/test_anti_hallucination_phase8b.py`,
  `agentic/tests/test_phase8b_wiring.py`).
* **8c — done (approved; 8c ruling on the byte-identical argv).**
  `utils/payload_loader.py::load_payload_lines`; the three append-only
  extensions (`broken_access_control` ← `data/bac.txt` with the `?`-row skip,
  `broken_auth_scanner` ← `data/auth.txt` with `MAX_CREDENTIAL_TESTS = 20`,
  `info_disclosure` ← `data/paths.txt` with the robots/sitemap carve-out);
  `compliance/finding_kinds.py` (21 kinds / 20 mappable, module/type/title
  tables); the four catalog additions (Art.15 17, ME.2 17, MG.1.3 14, ISO 8.3
  14, version unchanged); the C3 vocabulary pins + the Art.15 count pin; `§J.3`
  and `§J.6` text; tests (`tests/test_payload_extensions.py`,
  `compliance/tests/test_phase8_compliance.py`). Ruling: because `info` now
  probes more paths, the historical byte-identical guards and the 8d check use
  `--modules headers,crypto` (§L.2, §L.7).
* **8d — done (this batch; awaiting approval before the tag).** Loopback e2e
  per module in `agentic/tests/test_phase8_e2e.py` (real HTTP server; LFI,
  SSTI, XXE, CMDi output and CMDi timing — the latter against a server that
  answers 0.4 s late with `TIME_THRESHOLD` at 0.3 — each finding admitted by
  the §0.6 gate at `suspected` with its evidence_ref; plus a benign-endpoint
  negative control); the byte-identical check
  `tests/test_phase8_byte_identical.py` against a real
  `git worktree add --detach <tmp>/baseline v2.1.3-agentic-phase6`
  (`9301b17`) with the fixed argv `--modules headers,crypto --threads 1
  --delay 0 --json --sarif --markdown`; docs — `docs/AGENTIC.md` §13.15,
  `docs/CLEANROOM.md` Phase 8 coverage, this file (§L status, §L.1 status,
  §L.8), `README.md` (module table rows `lfi` / `ssti` / `xxe` / `cmdi`, the
  two payload-file lines in the file tree and Known Limitations).

## M. Phase 12 — detection-depth modules, proofs and discovery (approved; 12a–12d implemented — Phase 12 complete)

Phase 12 widens *detection depth* without widening the safety envelope: five new
native + agentic detection modules (`nosqli`, `ldap`, `deser`, `xpath`, `graphql`),
proof-of-exploitability metadata for two existing modules (`sqli` UNION SELECT DB
metadata, `ssti` `{{config}}` field names), deterministic gate extractors for all of
it, and — in 12c — a bounded crawler, planner guidance, LLM payload generation for the
new modules and a local-only payload lookup helper.

### M.0 Scope and safety rules (apply to every Phase 12 batch)

* **Detection only.** No exploitation, no data extraction, no `/etc/shadow`, no file
  writes, no command shells, no serialization gadget chains. Every module probe is a
  malformed / made-up-class / arithmetic / metadata probe; every finding enters the
  pipeline `suspected` at most (docs §0.6).
* **No model calls in modules or gate extractors.** All five modules are deterministic
  and the five Phase 12 gate extractors import no LLM client (pinned by
  `agentic/tests/test_anti_hallucination_phase12.py`).
* **GET-only parameter modules.** `nosqli`, `ldap`, `xpath` scan URL parameters and GET
  forms only; `post_form` stays `state_changing` in `TOOL_ACTION_KINDS` /
  `classify_action` and is never reached by the module code. `deser` POSTs benign probe
  bodies (`post_probe`, `state_changing`); `graphql` sends read-only query probes
  (`query_probe`, `read_only`).
* **Bounded.** Every module has frozen per-parameter probe caps and payload caps; every
  Phase 12c source has a hard candidate cap (M.9).
* **Unchanged safety controls.** `PAYLOAD_DENY` is extended, never weakened (M.10);
  approval gate, scope validation, budget caps, host policy and the evidence gate are
  untouched.

### M.1 `nosqli` — `modules/nosqli_scanner.py` (+ `data/nosqli.txt`)

Three deterministic probes per parameter: error-based (`NOSQL_MARKERS` frozen
`(engine, marker)` table), time-based (baseline → payload → repeat → control), and a
boolean contrast (`{"$ne": ...}` payload vs the `{"$eq": ...}` control). The boolean
contrast carries its measured delta bytes (`contrast_delta_bytes`,
`contrast_threshold_bytes`) on the finding and is admitted at `suspected`. GET forms
only; bounded probes per parameter.

**Implementation status (12d):** `modules/nosqli_scanner.py` + `data/nosqli.txt`;
unit tests `tests/test_nosqli_scanner.py`; loopback e2e
`agentic/tests/test_phase12_e2e.py::test_nosqli_detection_end_to_end`; finding kind
`nosql_injection` (`compliance/tests/test_phase12_compliance.py`).

### M.2 `ldap` — `modules/ldap_scanner.py` (+ `data/ldap.txt`)

A finding needs **both** an error signature from the frozen `(engine, marker)` table
and a confirm string (the LFI marker-pair rule). Probes are hard-coded sandbox-style
questions — no directory entry is read and no entry is written. GET forms only;
bounded probes per parameter.

**Implementation status (12d):** `modules/ldap_scanner.py` + `data/ldap.txt`; unit
tests `tests/test_ldap_scanner.py`; loopback e2e
`agentic/tests/test_phase12_e2e.py::test_ldap_detection_end_to_end`; finding kind
`ldap_injection`.


### M.3 `xpath` — `modules/xpath_scanner.py` (+ `data/xpath.txt`) and the 12c ruling

The module's frozen rules (`match_xpath_marker`):

* **engine-specific signature** (`XPATH_SPECIFIC_MARKERS`, e.g. `Invalid XPath`,
  `XPathException`, `lxml.etree.XPathEvalError`) — a match in any response, with the
  baseline and payload-reflection guards;
* **generic marker** (`XPATH_GENERIC_MARKERS`: `XPath`, `Invalid expression`) — a match
  only on an error response (`status >= 400`) whose body carries an XPath error-context
  token (`XPATH_CONTEXT_MARKERS = ("XPath", "xpath")`).

**12c ruling — Flag 1 resolved with option (b): the gate is aligned to the module.**
An engine-specific signature on a 200 response **is** evidence (the application
swallowed the error and answered 200 with the message), so `_extract_xpath` admits it
on any status when the captured body carries the XPath error context; a generic marker
keeps the module's stricter rule (status ≥ 400 + context). Both sides read the same
frozen tables: `XPATH_CONTEXT_MARKERS` and the marker tables are imported from the
module — the context tokens are the module's own table (an engine-specific signature
already contains `XPath`, so the context check is satisfiable on 200; a generic marker
without any XPath context is refused even on an error status). The earlier gate rule
(refuse every marker on 200) created a native-finds / agentic-misses coverage gap; that
gap is closed. `agentic/tests/test_anti_hallucination_phase12.py::
test_xpath_module_and_gate_agree_on_every_frozen_marker` proves module filter and gate
admit/refuse identically for every frozen marker × status {200, 403, 500}.

**Implementation status (12d):** `modules/xpath_scanner.py` + `data/xpath.txt`; unit
tests `tests/test_xpath_scanner.py`; loopback e2e
`agentic/tests/test_phase12_e2e.py::test_xpath_detection_end_to_end` (an
engine-specific signature on a **200** response, admitted); finding kind
`xpath_injection`.

### M.4 `deser` — `modules/deser_scanner.py` (+ `data/deser.txt`)

Benign probes only: malformed or made-up-class serialized objects for Java, Python
pickle, PHP serialize, YAML and JSON type hints — never a gadget chain. Each probe run
sends a harmless baseline first and applies the frozen engine-marker table
(`match_deser_marker`); a response identical to the baseline is ignored. Built-in
probes plus the payload lines (`data/deser.txt` or `-w`), capped at `MAX_PROBES`.
`post_probe` is `state_changing` in the policy table.

**Implementation status (12d):** `modules/deser_scanner.py` + `data/deser.txt`; unit
tests `tests/test_deser_scanner.py`; loopback e2e
`agentic/tests/test_phase12_e2e.py::test_deser_detection_end_to_end`; finding kind
`insecure_deserialization`.

### M.5 `graphql` — `modules/graphql_scanner.py` (+ `data/graphql.txt`)

Endpoint discovery over the frozen `GRAPHQL_PATHS`; per endpoint the read-only probes:
introspection enabled (INFORMATIONAL finding), depth, alias, batching abuse and verbose
error disclosure. `graphql` is `read_only` (`query_probe`). The `graphql` gate extractor
(`_extract_graphql`) recognises introspection / depth / alias / batch / error-disclosure
claims; `_extract_nosqli`, `_extract_ldap`, `_extract_deser` and `_extract_xpath` are the
other four deterministic claim parsers added in 12b — no LLM import in any of them, and
`EXTRACTORS` in the gate lists all five (pinned by
`agentic/tests/test_anti_hallucination.py`).

**Implementation status (12d):** `modules/graphql_scanner.py` + `data/graphql.txt`;
unit tests `tests/test_graphql_scanner.py`; loopback e2e
`agentic/tests/test_phase12_e2e.py::test_graphql_detection_end_to_end` (introspection
+ depth claims admitted); finding kind `graphql_issue` (every GraphQL finding type).


### M.6 SQLi UNION SELECT DB-metadata proof — `modules/sql_injection.py` (12b)

After an error-based or time-based candidate the module sends the bounded
`UNION_PROBES` (UNION SELECT of DB version / metadata expressions) and matches the
response against `DB_VERSION_PATTERNS` (`match_db_version`). A match sets
`proof = "union_select_metadata"` plus the matched version string. The gate's
`_extract_sqli` extension admits that proof only when the recorded evidence holds a DB
version string verbatim — DB metadata only, never table data. The committed
`agentic/tests/test_payload_generation.py` request-count assertion was updated
mechanically (1 request → `1 + len(UNION_PROBES)`).

**Implementation status (12d):** tests `tests/test_sqli_union_proof.py`; gate
extension covered by `agentic/tests/test_anti_hallucination_phase12.py`.

### M.7 SSTI `{{config}}` field-name proof — `modules/ssti_scanner.py` (12b)

After the arithmetic proof the module sends the bounded engine-specific `CONFIG_PROBES`
and parses `config_fields()` out of the response — field **names** only; values are
never stored (`redact_config_values`, `_RedactedResponse`). A match sets
`proof = "ssti_config_access"`. The gate's `_extract_ssti_config` verifies the field
names against the redacted evidence and carries a secret-shaped guard: evidence that
looks like an extracted secret refuses the finding instead of admitting it. The
committed `tests/test_ssti_scanner.py` probe-sequence assertion was updated mechanically
(the config probes follow the arithmetic probes).

**Implementation status (12d):** tests `tests/test_ssti_config_proof.py`; gate
extension covered by `agentic/tests/test_anti_hallucination_phase12.py`.

### M.8 Planner guidance and deeper bounded context — `agentic/planner.py` (12c)

The static system prompt (`_SYSTEM_PROMPT = _SYSTEM_PROMPT + _ATTACK_TYPE_GUIDE`) gains:

* **Attack-type suggestions** per asset type (login form, JSON API, XML endpoint, file
  upload, URL parameter, `file=`/`path=` URLs, `.json` endpoints, `?search=`/`?q=`) —
  each lists native module tools only, and only tools in TOOL CATALOG may be chosen;
* **Chain discovery** follow-ups after a finding (SQLi → automatic UNION SELECT proof
  + similar-named parameters; LFI → additional file paths, proof only, never
  `/etc/shadow`; SSTI → automatic `{{config}}` proof; any finding → similar-named
  parameters; NoSQLi → `$` operator variants) — still detection probes only;
* **Coverage-driven next step** — pick UNTRIED attack types appropriate to the asset
  rather than repeating a tool already run there;
* **Goal decomposition** — 5–10 steps per iteration when the budget allows, spanning
  several distinct attack types (the remaining-`max_steps` validation is unchanged).

Deeper context: the orchestrator's `_planner_evidence()` now also carries the run's
`evidence_refs` (last `EVIDENCE_REFS_MAX` = 10) and `finding_types` (distinct types seen
so far, `FINDING_TYPES_MAX` = 20). `planner_deep_context()` re-bounds both (dedupe,
120-char clip, caps) and hoists them to the top of the **untrusted** TARGET DATA block
next to `findings_by_module`; they are never placed in the trusted instruction text.
Coverage summary, `findings_by_module` (module results) and the admitted-finding rows
were already in the untrusted block and are unchanged.


### M.9 Bounded crawler discovery sources — `modules/crawler.py` (12c)

After the page crawl, `WebCrawler.crawl()` runs the bounded discovery sources and adds
their candidates to the returned URL set (`discovery()` exposes the per-source lists;
`discover=False` switches discovery off):

| Source | Rule | Cap |
| --- | --- | --- |
| `robots` | `Disallow:` lines (wildcards / `$` / blanks skipped; `Allow` not added) | 20 |
| `sitemap` | `<loc>` entries of the robots `Sitemap:` URL (same-origin only) or `/sitemap.xml` | 50 |
| `js` | path hints `/api/ /v1/ /v2/ /rest/ /graphql` in same-origin `<script src>` bundles | 30 URLs, ≤ 8 bundles, ≤ 200 000 chars each |
| `comments` | path-like tokens inside HTML comments | 20 |
| `link_header` | `<url>` targets of `Link:` response headers | 10 |
| `error_page_refs` | path mentions in a crawled 404 page body | 10 |
| `numeric_patterns` | `/123` path segments recorded as `/{id}` patterns (not fetchable, not added to the URL set) | 20 |

Candidates are same-origin only, never session-terminating (the v2.1.1 logout guard),
never a URL that was already crawled, and never listed twice: a candidate lands in the
first source that finds it and is then suppressed everywhere else. Hidden form-field
names (cap 40) plus `COMMON_PARAMS` (`id, file, path, name, search, query, url,
redirect, next, cmd, exec, debug, test, user, admin, token, key`) are offered by
`candidate_params()`; URL query parameters continue to come from `extract_url_params()`.
**Rate limits:** every discovery fetch (robots.txt, sitemap.xml, JS bundles) goes
through the crawler's `session`, which `main.py` wraps with
`core.rate_limit_manager.guard_session` — the per-host RateLimitManager and network
monitor govern them like every other scanner request (pinned by
`tests/test_phase12c_crawler.py::test_discovery_requests_flow_through_the_guarded_session`).
No discovery source crawls recursively: one fetch per source, hard caps on candidates.
12c does not change `main.py`'s module fan-out: the candidate params are exposed by
the crawler for callers (and the discovered URLs join the URL set modules receive),
not injected into the native per-module job list as new parameter guesses.

### M.10 LLM payload generation for the Phase 12 modules — `agentic/tools/awptf_scan_tool.py` (12c)

* `PAYLOAD_MODULES = ("sqli", "xss", "nosqli", "ldap", "deser", "xpath", "graphql")`.
* `PAYLOAD_ACTION_KINDS` pins the one action kind per payload module: `get_inject` for
  sqli/xss/nosqli/ldap/xpath, `post_probe` for deser, `query_probe` for graphql.
  `validate_inputs` accepts `inputs['payloads']` only for a module in `PAYLOAD_MODULES`
  on its own payload action kind.
* `run()`: the `scan_url_params()` step is now taken only when the module has it
  (`nosqli`/`ldap`/`xpath` and the older GET-injection modules do; `deser` and
  `graphql` do not). For `deser`/`graphql` the step payloads reach the module through
  `custom_payloads`: deser POSTs them as serialized probe bodies, graphql uses them as
  the query probe text — `scan()` already handles both.
* `PAYLOAD_DENY` is extended from 13 to 19 markers (matched case-insensitively against
  the lower-cased payload) with the deser gadget / exploit-framework markers:
  `!!python/object/apply`, `ro0ab` (Java serialization stream magic `rO0AB`),
  `ysoserial`, `commonscollections`, `invokertransformer`, `templatesimpl`. The original
  13 markers are unchanged and still blocked.
* Bounds unchanged: at most 5 payloads per step, each ≤ 120 printable single-line chars.
* Committed tests updated — three `PAYLOAD_MODULES` pins: the Phase 8
  `agentic/tests/test_phase8_wiring.py::test_payload_modules_are_unchanged`, the Phase 8b
  `agentic/tests/test_phase8b_wiring.py::test_payload_modules_are_unchanged` and the 12a
  `agentic/tests/test_phase12_wiring.py::test_payload_modules_are_unchanged_in_12a` now
  expect the seven-module tuple. New coverage: `agentic/tests/test_phase12c_payloads.py`.


### M.11 Local-only payload lookup helper — `agentic/tools/payload_lookup_tool.py` (12c, optional)

`lookup_payloads(category, max_results=20, directory=None)` reads
`<dir>/<category>.txt` from an operator-configured **local** directory
(`PAYLOAD_LOOKUP_DIR` env var or the `payload_lookup_dir` argument) for the categories
`sqli, xss, nosqli, ldap, deser, xpath, graphql`. Read-only local file access only —
no HTTP, no DNS, no session, no live internet lookup. Blank / `#`-comment lines are
skipped, every line is filtered through `PAYLOAD_DENY` (an exploit-class line is never
returned), de-duplicated, clipped to 200 chars and capped at 100 results (20 by
default). A missing directory, missing file, unknown category or malformed argument
returns `[]` — the helper never raises. `PayloadLookupTool.run()` returns no findings
and no evidence; its audit is the `ToolResult.meta` record (category, count, payloads,
`dir_configured`) plus one `payload_lookup` record appended to the run's coverage
ledger. The policy pair `("payload_lookup", "lookup")` is reserved as `read_only`
(`agentic/classify_action.py` + `TOOL_ACTION_KINDS`); the tool is **not** registered in
`ToolRegistry` and has no profile key in this batch.

### M.12 Status

* **12a — done (approved).** Five detection modules `modules/nosqli_scanner.py`,
  `modules/ldap_scanner.py`, `modules/deser_scanner.py`, `modules/xpath_scanner.py`,
  `modules/graphql_scanner.py` with `data/{nosqli,ldap,deser,xpath,graphql}.txt`;
  `MODULE_SPECS` + `TOOL_ACTION_KINDS` + `classify_action` rows; `main.py`
  registration + `config.yaml`; `agentic/tests/test_phase12_wiring.py`; module tests
  `tests/test_{nosqli,ldap,deser,xpath,graphql}_scanner.py`.
* **12b — done (approved).** SQLi UNION SELECT proof (M.6), SSTI `{{config}}` proof
  (M.7), five gate extractors + the SQLi / SSTI proof extensions (M.5), `nosqli`
  boolean-contrast fields; tests `tests/test_sqli_union_proof.py`,
  `tests/test_ssti_config_proof.py`, `agentic/tests/test_anti_hallucination_phase12.py`;
  mechanically updated committed tests `agentic/tests/test_anti_hallucination.py`
  (EXTRACTORS), `tests/test_ssti_scanner.py` (probe sequence),
  `agentic/tests/test_payload_generation.py` (request count).
* **12c — done (this batch).** XPath gate/module ruling (M.3, option b); crawler
  discovery sources (M.9); planner guidance + deeper context (M.8); payload generation
  extension + `PAYLOAD_DENY` deser markers (M.10); local `payload_lookup` helper
  (M.11); tests `tests/test_phase12c_crawler.py`,
  `agentic/tests/test_phase12c_planner.py`,
  `agentic/tests/test_phase12c_payloads.py`,
  `agentic/tests/test_payload_lookup_tool.py`; 12b gate tests updated for the ruling
  (`agentic/tests/test_anti_hallucination_phase12.py`); the three `PAYLOAD_MODULES`
  pins updated (M.10).
* **12d — done (this batch).** `compliance/finding_kinds.py` gains the five kinds
  (26 kinds / 25 mappable: `nosql_injection`, `ldap_injection`, `xpath_injection`,
  `insecure_deserialization`, `graphql_issue`) with the module, type and title
  dispatch; the three catalogs gain the five additive rows (**Art.15 17 → 22**,
  **ME.2 17 → 22**, **MG.1.3 14 → 19**, **ISO 8.3 14 → 19**; version stays
  `0.1-proposed`); loopback e2e `agentic/tests/test_phase12_e2e.py` (one detection
  per module plus a benign control); `compliance/tests/test_phase12_compliance.py`;
  the compliance count pins updated (`test_finding_kinds.py` 26 / 25,
  `test_phase8_compliance.py` 26 / 25 + `EXPECTED_COUNTS`, `test_builtin_catalogs.py`
  Art.15 22); `docs/AGENTIC.md` §13.16, `docs/CLEANROOM.md` Phase 12 coverage,
  `docs/COMPLIANCE.md` kind count, `README.md` (19 modules, test counts, Known
  Limitations); full-suite run, flake8 gate, bandit on the changed files and the
  byte-identical check. Tag `v2.1.3-agentic-phase12` left to the operator.
