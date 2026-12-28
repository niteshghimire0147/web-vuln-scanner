# AWPTF Hybrid Platform — Approved Design (Layers 1–3)

Status: **Phase 0 approved.** This file is the single source of truth. Later
phases cite it (e.g. "per `docs/AGENTIC_DESIGN.md` §B") instead of re-deriving
from the original brief. Scope of the current build: **Phases 0–5 complete**
(§I: 4a–4d implemented — Phase 4 complete; **§J: 5a–5c implemented and
approved — Phase 5 complete**; the built-in catalogs ship as `0.1-proposed`
pending legal review, §J.6).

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
in `main.py`. No existing directory is reorganized; no existing schema, exit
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
a parametrized test asserts module → kind for each): `sql_injection` (`sqli`),
`xss` (`xss`), `ssrf` (`ssrf`), `access_control` (`bac`),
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
| `eu_ai_act` | `Art.9`, `Art.10`, `Art.11`, `Art.12`, `Art.14`, `Art.15`, `Art.17` | **Art.9** (`open_port`, `known_vulnerability`); **Art.15** (13 kinds — the exploitable flaws, hardening and disclosure kinds). Art.10/11/12/14/17 are not observable by a web scan |
| `nist_ai_rmf` | `GV.6`, `MP.4`, `ME.2`, `ME.3`, `MG.1.3` | **GV.6** (`known_vulnerability`, `service_version`); **ME.2** (13 kinds); **ME.3** (`known_vulnerability`, `service_version`); **MG.1.3** (10 exploitable kinds). `MP.4` has no observable finding kind |
| `iso_42001` | `6.1.2`, `6.1.4`, `8.3`, `8.4`, `9.1`, `9.2` | **8.3** (10 exploitable kinds); **8.4** (`information_disclosure`, `secret_exposure`); **9.1** (`known_vulnerability`, `service_version`). `6.1.2`/`6.1.4`/`9.2` have no observable finding kind |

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
