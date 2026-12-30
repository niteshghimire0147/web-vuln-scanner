# Agentic plane (Layer 2) — operating guide

AWPTF's agentic exploration plane (Layer 2) is an **opt-in** safety
architecture around the deterministic scanner. It is off by default: with
`--agentic` off, behaviour, reports, exit codes and the automation ledger are
unchanged. The design is `docs/AGENTIC_DESIGN.md`; this file is the operator
guide for what Phases 1–3 ship.

> **Scope of this build.** Phase 1: tools, scope, classification, evidence
> store. Phase 2: the safety architecture — host policy, approval gate +
> per-action queue, budget, evidence store, coverage ledger, full-traffic
> capture, run records, state ledger, replay. Phase 3: the orchestrator loop —
> LLM client (OpenAI-compatible), plan schema, planner, anti-hallucination
> gate, executor, evaluator, orchestrator, replay mode, CLI wiring and real
> `agentic_usage` numbers. `--agentic` now runs the loop after the native scan
> (§13). Phases 4–5 (agentic-only probes, compliance layer) are deferred to v2.

## 1. Flags

| Flag | Meaning |
|---|---|
| `--agentic` | Enable Layer 2 (the orchestrator loop runs after the native scan). Everything below requires it (except `--agentic-approve-action`). |
| `--agentic-profile PATH` | Data-only YAML profile (same validation as an automation profile). Wins over the `config.yaml` `agentic:` block. |
| `--agentic-max-steps N` | Override the `max_steps` budget cap (must be ≥ 1). |
| `--agentic-interactive` | Prompt on **stderr** before each state-changing action. Not allowed with `--schedule`. |
| `--agentic-replay RUN_ID` | Replay a recorded run: recorded LLM responses, approvals and tool-call outcomes are reused; no provider call, no target request. Exit 0 on completion, 2 on refusal. |
| `--agentic-approve-action ACTION_ID RUN_ID` | Out-of-band approval of **one exact** pending action id (no scan, no target request), then exit. |
| `--fail-on-include native\|agentic\|both` | Which findings count toward `--fail-on` (default `native`). |

**Config precedence.** CLI flags > `--agentic-profile` file > the `agentic:`
block of `config.yaml` > schema defaults. A `--agentic-profile` file is the
whole profile (nothing is merged from `config.yaml`); without it the effective
profile is built from the `config.yaml` `agentic:` block. `--agentic-max-steps`
is applied last. A malformed, unsafe or scope-expanding profile (or `agentic:`
block) → **exit 2 at run start**. For a live run the LLM provider config is
validated at run start too: missing `base_url`, `model` or the API key
environment variable → **exit 2 before any target request**. A replay makes no
provider call, so it needs no key.

`--agentic-profile`, `--agentic-max-steps` and `--agentic-replay` require
`--agentic` → otherwise **exit 2**. There is **no** `--agentic-approve` flag
(argparse abbreviation matching is disabled with `allow_abbrev=False`, so it is
rejected as unrecognised → exit 2). `agentic.approved_actions` does not exist
and is rejected by the profile schema → exit 2. There is no pattern, wildcard,
host or path glob anywhere in the approval path.

## 2. Approval gate (`agentic/approval.py`)

`classify_action(tool, action_kind, endpoint)` (docs/AGENTIC_DESIGN.md §B) is
the policy source:

* `read_only` — runs without approval, no queue record;
* `state_changing` — denied unless approved interactively or by an exact
  per-action queue decision;
* `deny` (unknown `(tool, action_kind)`, or an admin path) — **always denied**,
  before the queue is even read; no prompt, no queue record, nothing to approve.

**Non-interactive (default, CI, `--schedule`, `--agentic-interactive` off).**
No prompt. The action is denied, a `pending` queue record is written and the
decision is recorded as `needs_approval` (`ToolResult(status="needs_approval",
error=<reason>, findings=[])`, §G.3); the run continues.

**Interactive (`--agentic-interactive`).** The request is printed on stderr:
tool, action kind, method, URL, redacted payload, expected effect,
reversibility. Only a literal `y` (case-insensitive, trimmed) approves.
Anything else, EOF or a timeout (default 30 s) denies.

Every gated action produces an `approval_decision` record
(`approved` / `denied` / `needs_approval`, plus `reason`, `source`, `step`,
`action_id`). Run records keep only a small reference per approval — `step`,
`action_id`, `decision`, `source` — while the full record (redacted payload,
timestamps, `operator_response`, `reason`) stays in the approval queue.

### 2.1 Approval queue (`output/.agentic/approvals/<run_id>.jsonl`)

Append-only JSON Lines, one object per pending or decided action:

```json
{"action_id": "ap-0123456789abcdef", "fingerprint": "…", "attempt": 0,
 "tool": "sqli", "action_kind": "post_form", "url": "https://example.test/item",
 "method": "POST", "redacted_payload": "id=1",
 "expected_effect": "submits one form POST", "reversibility": "reversible",
 "requested_at": "2026-12-28T10:00:00Z", "decision": "pending",
 "decided_at": null, "operator_response": null, "reason": null}
```

* `action_id` is deterministic: `ap-<sha256(run_id, tool, action_kind, method,
  url, redacted_payload)[:16]>` for the first attempt; a later attempt hashes
  that digest with the attempt number.
* `redacted_payload` is scrubbed with the evidence-store rules before the
  prompt and before the file is written.
* Decisions are appended as further lines with the same `action_id`:
  `approved` / `denied` (with `decided_at`, `operator_response`, `reason`) and
  `consumed`.
* **Single-use.** Approving the action and running it appends
  `{"action_id", "decision": "consumed", "consumed_at", "consumed_by":
  "step:<n>"}`. Re-approving a consumed id is an **error** (exit 2 from the
  CLI), never a silent no-op. A second attempt at the same action gets a new
  `action_id` and needs a fresh approval.

**Out-of-band approval** (one exact action):

```
python main.py --agentic-approve-action ap-0123456789abcdef run-1
```

It appends `decision="approved"` for that exact `action_id` in that run's
queue and exits 0; an unknown, denied, already-approved or consumed id exits 2.
The executor re-reads the queue before each state-changing action and honours
an approval only for the exact `action_id` (single-use, consumed on use).

## 3. Budget (`agentic/budget.py`)

Hard caps from `config.yaml` (`agentic.*`; `--agentic-max-steps` overrides
`max_steps`):

| Key | Default | `stop_reason` when exceeded |
|---|---|---|
| `max_steps` | 20 | `budget_steps` |
| `max_tool_calls` | 50 | `budget_tool_calls` |
| `max_wall_seconds` | 600 | `budget_wall_seconds` |
| `max_llm_tokens` | 200000 | `budget_llm_tokens` |

The caps are independent. Exceeding one sets `stop_reason` and raises
`BudgetExceeded`; the run stops cleanly — nothing continues silently.

**Per-tool-call timeout** (`tool_timeout_seconds`, default 60 s) is independent
of the wall-clock budget: a timeout yields
`ToolResult(status="error", error="timeout")` and the run continues subject to
the remaining budgets (docs/AGENTIC_DESIGN.md §G.3).

**Paused hosts.** A request rejected because the rate-limit manager paused its
host counts in `paused_requests` and does **not** consume the request budget
(it never left the client, §G.2). The tool call it belonged to still counts as
one step and one tool call; a pause alone is not a `stop_reason`. The agentic
layer never rotates IP/MAC/proxy and never calls `authorize_resume(host)`.

## 4. Host policy (`core/scope.py`)

* `agentic.block_hosts` — checked **before** the scope check: a blocked host is
  refused even when it is in scope. Default: `.gov`, `.gov.cn`, `.edu`,
  `.edu.cn` (DNS-label suffix match, case/trailing-dot insensitive). An
  explicit empty list means "no block list".
* `agentic.allow_hosts` — an additional restriction on top of scope
  (intersection); empty/absent = no extra restriction.
* Scope is origin-level (`is_in_scope`), evaluated before every action.

A refused target returns `ToolResult(status="skipped")` with
`meta.reason` = `host_blocked` | `host_not_allowed` | `out_of_scope` and makes
no request.

## 5. Evidence store (`agentic/evidence_store.py`)

* Path: `output/.agentic/evidence/<run_id>/<id>.json`, one file per exchange,
  `id = ev-<6 digits>-<16 hex>` (never derived from a URL or user input).
* `run_id` is validated; path components are checked against symlink / Windows
  reparse points and confined to the output directory; directories `0o700`,
  files `0o600` (atomic temp file + `os.replace`).
* Redaction runs **before** persistence on request **and** response headers and
  bodies, using `core.llm_verifier.redact` (scrub, then truncate to 512 chars).
  `Cookie` / `Set-Cookie` / `Authorization` headers are never stored; other
  headers are allow-listed (`Content-Type`, `Content-Length`, `Location`,
  `Server`).
* Size cap: `agentic.evidence_max_bytes` (default 100 MB per run). Exceeding it
  raises `EvidenceCapExceeded`, sets `stop_reason="evidence_cap"`, writes
  nothing further.
* Retention: `agentic.evidence_retention_days` (default 30). Older run
  directories are pruned when a run starts.
* PII redaction is **out of scope for v1** — see `docs/COMPLIANCE.md`. There is
  no `--evidence-redact-pii` flag.

## 6. Full-traffic capture (§H.4)

`AwptfScanTool.run` wraps the session handed to the module in a recording
proxy, so **every** request/response exchange of a tool call is stored — not
only the response behind a finding (multi-request modules: time-based SQLi
baseline + repeat, SSRF probes, auth lockout checks, …). A session clone made
by a module (`clone_session`, used by `api_scanner` and `broken_auth_scanner`)
inherits the same recorder for the duration of the call; the original is
restored in `finally`.

The extra ids are additive:

* `finding["evidence_refs"]` — the exchange ids of the tool call (alongside the
  finding's own `evidence_ref` from `attach_response_context`);
* `ToolResult.meta["traffic_refs"]` — the same ids on the tool-call record;
* the coverage ledger's `modules_run[].evidence_refs`.

`ToolResult.requests` keeps its Phase 1 meaning (the finding evidence refs).
Redaction and the 512-char excerpt apply to every captured exchange. With no
evidence store there is no capture and no wrapper.

## 7. Coverage ledger (§H.1, `agentic/coverage.py`)

`output/.agentic/coverage/<run_id>.json` — one document per run:

```json
{"version": 1, "run_id": "<run_id>",
 "assets": [{"asset_id": "as-000001-0123456789abcdef",
             "url": "https://example.test/item?id=1",
             "parameter": "id", "endpoint": "/item",
             "modules_run": [{"module": "sqli", "action_kind": "get_inject",
                              "status": "ok", "finding_count": 1,
                              "evidence_refs": ["ev-000001-…"]}],
             "last_updated": "2026-12-28T10:00:00Z"}]}
```

One `modules_run` entry is appended per tool call (status is the
`ToolResult.status`: `ok`, `skipped`, `error`, …). Assets are keyed by
`(url, parameter, endpoint)`; `asset_id` is generated internally and
traversal-safe. The ledger is a **planning input only** — it never creates,
alters, promotes or suppresses a finding. Atomic write, `0o600`/`0o700`,
corrupt file treated as empty, pruned with the retention window.

## 8. Run records, state ledger and replay (`agentic/replay.py`)

* **Run record** — `output/.agentic/runs/<run_id>.json`:
  `{version, run_id, target, scope, created_at, plan, tool_calls,
  llm_exchanges, approvals, decisions, stop_reason, findings_summary,
  evidence_refs, agentic_usage}`. `approvals` holds small references only
  (`step`, `action_id`, `decision`, `source`); the full records stay in the
  approval queue.
* **Agentic state** — `output/.agentic/state.json`, one summary line per run
  (`run_id`, `timestamp`, `target`, `stop_reason`, `findings_count`,
  `verification_summary`, `agentic_usage`). This file is **separate** from
  `output/.automation/state.json`.
* **LLM exchange** — `{"kind": "planner"|"evaluator", "request": {...},
  "response": {...}}`, or `{"kind": …, "request": {...}, "error": {"message":
  "…"}}` when the provider failed.

### Replay

```
python main.py --agentic --agentic-replay run-1 --url https://example.test/
```

Replay loads the record, **revalidates the recorded scope against the current
target** (`--url`, or the automation profile's `authorization.scope`) and
refuses with exit 2 on a mismatch, on an unknown run, or when there is no
current scope. It never widens the recorded target set. When the scope matches,
the CLI runs the same orchestrator loop in replay mode (§13.7): exit 0 when the
replay completes.

It provides `ReplayLLMClient` (returns recorded responses in order, re-raises
recorded provider failures as `LLMProviderError`, never calls a provider) and
`ReplayApprovalGate` (reuses recorded approval decisions for the exact recorded
action, mirrors the attempt counting, never prompts and never writes the
queue). `replay_registry` wraps the tool registry so each tool call returns the
**recorded** outcome instead of issuing a request — no target request is made.

## 9. `--delta` with `--agentic` (§D)

The native delta is unchanged and still reads the automation ledger. With
`--agentic` on, a separate `agentic_delta` block is added to the JSON report.
It reads the agentic state ledger and reports the previous agentic run for the
target (or `available: false`). An agentic finding absent from a later run is
reported as **`absent: "not observed"`** — never "resolved". The line the
orchestrator appends for the current run is skipped when the delta is computed,
so the comparison is always against the previous run.

## 10. Reports

* With `--agentic` off nothing changes: the JSON/SARIF reports and the HTML/MD
  output are byte-identical to v2.1.3 (checked field-by-field against the
  `fdcebde` baseline: the only differences are timestamps, per-module seconds,
  `endTimeUtc` and latency counters — see §13.9 for the how-to).
* With `--agentic` on the JSON report gains `agentic_usage`:
  `{llm_calls, prompt_tokens, completion_tokens, total_tokens, estimated_cost,
  provider, model}` with the **real numbers** aggregated from the run's LLM
  exchanges; `estimated_cost` comes from the operator price table
  (`agentic.pricing`) and is `null` when it is not configured (never
  fabricated); `model` comes from the profile. SARIF carries the block as
  `runs[0].properties.agenticUsage`. HTML/Markdown output is unchanged (an
  agentic summary section is deferred to Phase 6).
* An agentic finding enters the report as `source: "agentic"` with
  `verification_status: "suspected"` (the gate only ever admits as suspected),
  `agentic_run_id`, `agentic_step`, `evidence_ref`, `evidence_refs`. Merging
  follows §D: dedup by `(type, normalised_url, parameter)` fingerprint, **native
  wins on collision**, and the merged report is ordered by fingerprint. The
  `summary` counts are recounted over the merged set.

## 11. Files

| Path | Contents |
|---|---|
| `output/.agentic/evidence/<run_id>/<id>.json` | one captured exchange per file |
| `output/.agentic/coverage/<run_id>.json` | per-run coverage ledger |
| `output/.agentic/approvals/<run_id>.jsonl` | per-run approval queue (append-only) |
| `output/.agentic/runs/<run_id>.json` | run record |
| `output/.agentic/state.json` | one summary line per run |

All are under the git-ignored `output/` directory, written `0o600` inside
`0o700` directories.

## 12. Exit codes

| Code | Meaning |
|---|---|
| 0 | clean |
| 1 | findings at/above `--fail-on` |
| 2 | configuration or authorization failure (includes a rejected agentic profile, a refused replay, a refused `--agentic-approve-action`, and a missing `base_url` / `model` / LLM API key for a live `--agentic` run) |

An LLM provider error during the run never turns into exit 2: the agentic loop
stops with `stop_reason: "error"` (logged, recorded), and the exit code reflects
the findings as usual. `--fail-on-include` (§C) decides whether agentic findings
count toward `--fail-on`: `native` (default) ignores them, `agentic` counts
only agentic findings **promoted to `confirmed`** by the existing verification
pipeline, `both` counts native findings plus confirmed agentic findings. The
gate only admits as `suspected`, so in Phase 3 an agentic finding does not by
itself fail the run.

## 13. Phase 3 — the orchestrator loop

`--agentic` runs the orchestrator **after** the native pipeline (which is
unchanged). The native findings are passed to the planner as an evidence
summary (counts, modules, bounded titles — target-derived text, framed as
untrusted data). Admitted agentic findings are merged into the report (§10).
Nothing in the loop can change a native finding, bypass `core/verification.py`
or the deterministic gate, or widen the scope.

### 13.1 The loop (`agentic/orchestrator.py`)

```
plan    -> planner.plan(goal, coverage, evidence_summary)  -> validated Plan
act     -> executor.execute(step, plan)  for each step     -> StepRecord
decide  -> evaluator.evaluate(plan, results, coverage, findings_summary)
           -> continue (next plan | re-plan)  |  stop (goal_proven | goal_exhausted | plan_complete)
```

* The orchestrator fills `run_id`, `goal` and `seed` on every `Plan` before
  `validate_plan` runs the full check (the planner/evaluator do this through
  `plan_from_dict(..., run_id, goal, seed)`).
* Each round is bounded by the budget (`max_steps`, `max_tool_calls`,
  `max_wall_seconds`, `max_llm_tokens`) — the planner/evaluator can never plan
  more steps than remain (`validate_plan`).
* **`max_iterations` (default 8)** is an added safety cap on the number of
  plan/act/decide rounds; it is not a profile field in Phase 3. A run that hits
  it stops with `stop_reason: "goal_exhausted"` and an error note
  (`iteration cap reached after N round(s)`).
* **Stop reasons** recorded in the run record: `goal_proven`, `goal_exhausted`,
  `plan_complete` (evaluator); `plan_invalid` (a plan or an evaluator reply
  rejected after one retry); `budget_steps`, `budget_tool_calls`,
  `budget_wall_seconds`, `budget_llm_tokens`; `host_paused`; `interrupted`
  (Ctrl-C / SIGTERM, cooperative: the current tool call finishes or reaches its
  per-call timeout, then the loop stops and the record is still written);
  `error` (LLM provider error or unexpected failure — logged and recorded, the
  scan continues); `evidence_cap` (the evidence store hit its per-run cap).
* **Host paused** (§G.2): a host the rate-limit manager paused stops agentic
  actions on that host (`stop_reason: "host_paused"`); other hosts in the plan
  still run. `authorize_resume(host)` is **never** called automatically.
* The loop never raises: provider errors, rejected plans, budget caps and
  internal failures stop it cleanly so the native report is always written.
* **Run record** `output/.agentic/runs/<run_id>.json` and the summary line in
  `output/.agentic/state.json` are written atomically at the end of the run.

### 13.2 LLM provider config (§F.2)

OpenAI-compatible only (`agentic:` block in `config.yaml`, or the profile):

| Key | Meaning |
|---|---|
| `base_url` | provider base URL; requests go to `<base_url>/chat/completions` |
| `api_key_env` | name of the environment variable holding the API key (default `AGENTIC_API_KEY`); the key is read from the environment only — never from config, profile or source |
| `model` | model name |
| `pricing` | optional `{input_per_1m, output_per_1m}` (USD per 1M tokens) for `estimated_cost` |

A live run validates all three at run start: missing `base_url`, `model` or the
API key → **exit 2 before any target request**. Provider failures (HTTP 4xx/5xx,
timeout, connection error, malformed response, missing usage) are logged and
returned as a structured `ok=False` result — they never fail the scan. Every
exchange (request + response/usage, or the error message) is recorded in the
run record in order.

### 13.3 Plan schema and planner (`agentic/plan.py`, `agentic/planner.py`)

`Plan{run_id, goal, seed, steps[]}` / `PlanStep{step, tool, inputs, side_effect,
rationale, depends_on[]}` (§0.5). Invalid plans are rejected, never coerced:
unknown/disabled tool, admin path or unknown action pair, `side_effect`
downgrade against `classify_action`, invalid `inputs`, forward/self/unknown
`depends_on`, non-contiguous steps, empty goal, non-int `seed`, more steps than
the remaining `max_steps`. Only `steps` is read from the model reply;
`run_id`/`goal`/`seed` are the orchestrator's. The planner prompt carries the
goal, scope, tool catalogue, budget and a `<<<TARGET DATA … DATA>>>` block
(coverage + evidence summary) framed as untrusted data — instructions inside it
are never followed. One retry with the validation errors fed back; a second
failure → `PlanInvalid` → `stop_reason: "plan_invalid"`.

### 13.4 Executor (`agentic/executor.py`)

Deterministic — it never calls an LLM. Per step: reserve the step budget →
registry lookup → host policy re-validated (block → allow → scope) →
`classify_action` authoritative (the plan's `side_effect` is advisory only;
`state_changing` goes through the approval gate, `deny` never runs — admin
paths always) → `validate_inputs` → reserve the tool call → `run_tool_call`
with the per-tool-call timeout (`ToolResult(status="error", error="timeout")`
on a timeout, run continues) → every finding through the anti-hallucination
gate. Admitted findings are set to `suspected` and handed to
`core/verification.py`; the rest are recorded as dropped with the gate's
reason. The executor never promotes a finding. Refusing a step still appends a
coverage-ledger entry so the planner sees it.

### 13.5 Anti-hallucination gate (`agentic/anti_hallucination.py`, §0.6)

**Deterministic — no LLM import, no LLM call.** A finding is admitted only when
an extractor locates the claimed signal in a real evidence entry of the same
run (`evidence_ref` first, then `evidence_refs`). Since Phase 4 (4a/4b-1) each
finding class has its own extractor: a fixed parse of the finding's own
`evidence` text into a claim, verified against the stored entry.

| Extractor | Criterion |
|---|---|
| `sqli` | the existing `FalsePositiveFilter.evaluate_sqli` — a DB error signature in the captured response body |
| `xss` | the existing `FalsePositiveFilter.evaluate_xss` — the payload reflected unencoded in the captured response body |
| `header` | `GET <url> → Response missing: <H>` — `<H>` absent from a **complete** capture (`response.headers_scope == "complete"`, §I.2) of that URL; `<H>: <value>` — the stored response header contains the value |
| `crypto` | `Target scheme: <s>`, `HTTP GET <url> → <n>`, `Pattern matched near: '<snippet>'`, `No '<H>' header found` (complete capture, anchored to the finding's `url`), `Strict-Transport-Security: <v>`, `URL: <u>` — against the captured request URL / status / body / response headers |
| `info` | `GET <url> → HTTP <n> … content validated`, `GET <url> → HTTP <n> …` (status; robots.txt `Disallow:` list) and `GET <url> → Response contains: '<sig>'` — against the captured request URL / status / body |
| `nmap` | `nmap: <host> <port>/<proto> open[ <product> <version> \| script <id>]` and `nmap: <host> host script <id>` — against the bounded `<nmap_host>` XML block the nmap tool records (§I.4) |
| `subdomains` | `subdomains: <host> listed in <domain> output` — the host must lie under the claimed domain and appear as a **whole token** in the recorded discovery output line (never inside a longer name) |
| `server_analysis` | `server: <Header>: <value>` — the stored response header still carries the value; `tech: generator=<v>` / `tech: marker=<t>` — the value appears verbatim in the captured response body |
| `vuln_lookup` | `lookup: <cve_id> matched <version>` — the CVE id and the version (delimited, never inside a longer version) appear in the recorded lookup line; `suspected` only, never `confirmed` |
| `generic` | the finding's `evidence` field appears verbatim in the captured response body; also the fallback when a class claim does not parse (deterministic, fail-closed) |

Native and agentic findings are therefore held to the same evidence criteria.
An LLM verdict — even a mocked "confirmed" — cannot admit an unsupported
finding; the gate only ever returns `suspected` or `unverified`. Findings the
gate refuses are recorded in the run's `findings_summary` per module
(admitted / dropped) with the drop reason, and the planner sees a bounded view
of that (`findings_by_module`, §I.3).

**Set-Cookie limitation (Phase 4, 4a).** Crypto findings about cookie flags
(`Secure` / `HttpOnly` / `SameSite`) carry a `Set-Cookie: …` evidence line.
Because `Set-Cookie` values are **never stored** in the evidence store (§G.1),
the gate cannot verify such a claim: the `crypto` extractor refuses it with a
stated reason (`Set-Cookie values are never stored in the evidence store`) and
the finding stays dropped as `unverified`. Storing cookie *flags only* (no
value) would be a future extension — not implemented (todo: §I.1).

Related: the evidence entry keeps the 512-char redacted `body_excerpt` (§G.1),
so a signal beyond that excerpt is not admitted.

### 13.6 Evaluator (`agentic/evaluator.py`)

LLM-backed; emits an `EvaluatorDecision` only: `action` `continue` (optional
`next_plan` validated by the same `plan_from_dict`/`validate_plan`, or no steps
= let the planner plan the next round) or `stop` with `stop_reason` in
`goal_proven` / `goal_exhausted` / `plan_complete`. It reads the round's tool
results, the coverage ledger, the remaining budget, redacted evidence excerpts
(≤ 5, 240 chars each) and the admitted findings as **titles + verification
status only** — never bodies. Same untrusted-data framing as the planner in
the prompt. It cannot create, confirm or promote a finding: `EvaluatorDecision`
has no findings field and `findings`/`promotions`/`verification_status` keys in
a reply are ignored. One retry on an invalid reply; a second failure →
`plan_invalid`.

### 13.7 Replay in Phase 3

```
python main.py --agentic --agentic-replay <run_id> --url https://example.test/
```

`agentic.replay.replay(run_id, current_scope)` revalidates the recorded scope
against the **current** target (`--url`, or the automation profile's
`authorization.scope`) and refuses with exit 2 on a mismatch, an unknown run or
an empty current scope. When it is accepted, the CLI runs the orchestrator loop
in replay mode:

* `llm_client=ReplayClientAdapter(ReplayLLMClient)` — recorded planner/evaluator
  responses in order; a recorded provider failure is reproduced as
  `LLMProviderError`; **no provider call**;
* `approval_gate=ReplayApprovalGate` — the recorded decision for the exact
  recorded `action_id`, attempt counting mirrored; no prompt, no queue write;
* `registry=replay_registry(registry, record)` — a tool call returns the
  **recorded** `ToolResult` outcome; **no request to the target**;
* `evidence_store=None`, `coverage=None`, `persist=False` — the recorded run
  record, state ledger and approval queue are never rewritten.

Exit 0 when the replay completes (the stop reason is printed), exit 2 on a
refused replay. A replay that runs past the recorded LLM exchanges stops with
`stop_reason: "error"` and a note.

### 13.8 `agentic_usage`

`{llm_calls, prompt_tokens, completion_tokens, total_tokens, estimated_cost,
provider, model}`. In Phase 3 the numbers are real: they are aggregated from the
run's recorded LLM exchanges (`llm_calls` counts every call including a failed
one; tokens come from the provider's `usage` block). `estimated_cost` is
computed from the operator price table `agentic.pricing` (`input_per_1m`,
`output_per_1m`); when the table is absent or incomplete it is `null` — never
fabricated. With `--agentic` on and no orchestrator (e.g. the loop could not
start) the block is present with zeros; with `--agentic` off it is omitted
entirely (JSON and SARIF byte-identical, §13.9).

**Replay pricing note.** A replay has no provider response of its own: its
`agentic_usage` block is computed from the *replayed* exchanges with the
**replay run's profile** (its price table and `model`) — not the recorded run's
profile. Replaying with a different `--agentic-profile` can therefore show a
different `estimated_cost` (and `model`) than the original run.

### 13.9 Byte-identical check (how-to)

With `--agentic` off, JSON and SARIF must be identical to the pre-Phase-3
baseline (`fdcebde`) apart from wall-clock fields. The check uses a read-only
checkout of the commit (no reverse-patched copy):

```
git worktree add --detach <tmp>/baseline fdcebde        # read-only checkout, no branch
# start a fixed loopback target (fixed page, fixed Server header, no Date header)
python <tmp>/baseline/main.py --url http://127.0.0.1:8765/ --modules headers,info,crypto \
       --threads 1 --delay 0 --json --sarif -o <out>/baseline
python main.py               --url http://127.0.0.1:8765/ --modules headers,info,crypto \
       --threads 1 --delay 0 --json --sarif -o <out>/current
git worktree remove --force <tmp>/baseline
```

Normalise **only** wall-clock fields and compare: top-level `timestamp`,
`generated_at`, `findings[].timestamp`, `summary.module_stats.*.seconds`,
`network.connection_health.hosts.*.avg_latency_seconds` /
`max_latency_seconds` (and `latencies`), `network.rate_limit.total_wait_seconds`,
and SARIF `runs[0].invocations[0].endTimeUtc`. Phase 3 result: 11 raw
differences in JSON and 1 in SARIF — all wall-clock — 0 differences after
normalisation; `agenticUsage` absent from both SARIF documents.

### 13.10 Files (Phase 3 additions)

| Path | Contents |
|---|---|
| `agentic/llm_client.py` | OpenAI-compatible client, `LLMConfig`, `LLMResult`, `estimate_cost` |
| `agentic/plan.py` | `Plan`/`PlanStep`, `parse_plan`, `validate_plan`, `tool_catalog`, `coverage_summary` |
| `agentic/planner.py` | LLM-backed planner (`Planner`, `PlanInvalid`) |
| `agentic/anti_hallucination.py` | deterministic gate (`admit`, `admit_all`, `AdmitResult`) |
| `agentic/executor.py` | deterministic policy enforcement + dispatch (`Executor`, `StepRecord`) |
| `agentic/evaluator.py` | LLM-backed evaluator (`Evaluator`, `EvaluatorDecision`) |
| `agentic/orchestrator.py` | the loop, replay adapters, `OrchestratorResult` |
| `agentic/tests/test_*.py` | Phase 3 tests incl. the loopback end-to-end test |

Phase 4 additions (4a, 4b-1, 4b-2): `agentic/tools/nmap_tool.py` — the read-only
`nmap` tool (`NmapTool`, `SAFE_SCRIPTS`, argv list, XML parsed with
`xml.etree`, `nmap_not_installed` / `nmap_timeout` / `nmap_failed`), tested by
`agentic/tests/test_nmap_tool.py`; `agentic/tools/subdomain_tool.py` — the
read-only `subdomains` tool (`SubdomainTool`, `SUBDOMAIN_LABELS`,
`subfinder_not_installed` / `subfinder_failed` / `subdomain_cap_exceeded` /
`dns_failed`) with `agentic/domain_scope.py` (registered-domain derivation),
tested by `agentic/tests/test_subdomain_tool.py`. The `nmap` / `subdomains`
rows of `agentic/classify_action.py` / `agentic/plan.py` (`TOOL_ACTION_KINDS`)
are `read_only` and both tools are agentic-only (not in `MODULE_SPECS` /
`ToolRegistry`, wiring lands in 4d).

### 13.11 Phase 4 reconnaissance tools (4b-1 `nmap`, 4b-2 `subdomains`)

**`nmap` (`agentic/tools/nmap_tool.py`).** Three read-only action kinds —
`port_scan` (`-sT -Pn`), `version_scan` (`-sT -Pn -sV`), `safe_script`
(`-sT -Pn --script <frozen 12-id safe list>`) — always an **argv list**, never a
shell, against **one** host (`urlsplit(url).hostname`, validated; CIDR, ranges,
host lists, wildcards and option-looking hosts rejected). nmap's `-oX -` XML is
parsed with `xml.etree` and turned into `open_port` / `service_version` /
`nmap_script` findings, each with its own bounded, redacted `<nmap_host>` XML
capture and an `nmap: <host> <port>/<proto> open[ …]` claim the `nmap` extractor
re-parses and matches exactly. The child is killed at the budget's per-call
timeout (`ExecutionContext.tool_timeout`); a missing binary is
`status="error"`, `error="nmap_not_installed"` and the run continues.

**`subdomains` (`agentic/tools/subdomain_tool.py`).** One read-only action kind,
`enumerate`, over the **registered domain** derived from the target's host
(`agentic/domain_scope.py`). This is the one documented **scope exception**
(§I.4): the executor re-validates `subdomains/enumerate` against the registered
domain instead of the origin scope, so the tool may be pointed at
`https://example.com/` when the authorised target is `https://app.example.com/`;
`allow_hosts` / the block list still apply first. **Discovered subdomains are not
in scope** — a later step against one is refused `out_of_scope` even though the
host is listed in the coverage ledger. Discovery order: `subfinder -d <domain>
-silent` (argv list) → on a missing binary the pure-Python DNS fallback over the
frozen 20-label list (`socket.getaddrinfo`, **no HTTP**) → `subfinder_not_installed`
only when the fallback is disabled (`agentic.subdomain_dns_fallback: false`).
`dns_failed` means the resolver itself failed; "no such name" is a normal empty
result. More than `agentic.subdomain_cap` (default 50) distinct hosts fails the
call with `subdomain_cap_exceeded` and records nothing. Each discovery yields an
`INFORMATIONAL` `subdomain_discovery` finding (`subdomains: <host> listed in
<domain> output`), an evidence entry holding the bounded output line, and a
coverage-ledger asset `https://<host>`.

**`subdomain_cap_exceeded` — fail closed, no partial results.** The call ends
with `status="error"`, `error="subdomain_cap_exceeded"` and nothing is recorded
(no findings, no evidence entries, no coverage assets): a silently truncated
discovery would misrepresent coverage. Remedy: raise `agentic.subdomain_cap` or
narrow the target. (A `subdomain_cap_mode: "error"|"truncate"` knob is an
optional future extension, not implemented.)

**`server_analysis` (`agentic/tools/server_analysis_tool.py`, 4c).** One GET
(`allow_redirects=False`, no extra paths, no crawling) through the run's session,
captured by §H.4 (`complete` header capture) plus a per-finding `allowlist`
record. Local parse of that one response: `server_banner` findings for
`Server` / `X-Powered-By` / `X-AspNet-Version` / `Via`
(`server: <Header>: <value>`) and `tech_fingerprint` findings for a
`<meta name="generator">` value (`tech: generator=<value>`) or a frozen body
marker (`tech: marker=<token>`, `TECH_MARKERS`: WordPress, Drupal, Joomla,
ASP.NET, Django, Next.js, React). Cookie-name markers are not emitted:
`Set-Cookie` is never stored (§G.1), so such a claim could not be verified. The
`server_analysis` extractor checks a banner against the stored response headers
(`_header_present`) and a tech value verbatim in the captured body; findings are
`suspected` at most. Note: the report dedupes by the collector's existing
`(type, normalised_url, parameter)` fingerprint, so several `tech_fingerprint`
findings for the same URL collapse to one **in the report** — the run record's
`findings_summary` still counts every admitted finding.

**`vuln_lookup` (`agentic/tools/vuln_lookup_tool.py`, 4c).** Offline only: reads
the operator-supplied database at `agentic.vuln_db_path`
(`{"version": 1, "entries": [{"product", "versions": [...], "cve_id",
"cvss_score"}]}`). Product match is case-insensitive equality, version match is
exact string equality. Each match yields a `known_vulnerability` finding
(`lookup: <cve_id> matched <version>`, severity banded from `cvss_score`) plus
one evidence entry holding the lookup line; the `vuln_lookup` extractor requires
the CVE id and the version (delimited) in that line, so a match stays
`suspected` — never `confirmed` (a version may be backported-patched). The tool
**makes no outbound request of any kind**: it imports no network library and
never touches the run's session (tests assert zero `responses` calls and use a
spy session). An unset path, missing file, unreadable JSON or malformed database
gives `status="error"`, `error="vuln_db_not_configured"` and the run continues.

**Bounded payload generation (`agentic/tools/awptf_scan_tool.py`, §I.5, 4c).**
A step's `inputs["payloads"]` (at most 5 strings, ≤ 120 printable characters, one
line each) is accepted **only** for `sqli` / `xss` with `action_kind:
"get_inject"`; a fixed exploit-class denylist (`PAYLOAD_DENY`: `into outfile`,
`into dumpfile`, `load_file`, `xp_cmdshell`, `drop table`, `truncate table`,
`delete from`, `insert into`, `grant `, `shutdown`, `--os-shell`, `webshell`,
`web shell`) rejects anything else with `ValueError` (the step is refused, nothing
is sent). The wrapper passes the list to the module as `custom_payloads` — the
parameter the native `-w` path already feeds — and calls the module's own
`scan_url_params` on up to 20 distinct query parameters of the step URL
(`MAX_URL_PARAMS`, no crawling); **`modules/` is unchanged**. `classify_action`
still governs: `get_inject` is `read_only`, `post_form` is `state_changing`
(approval gate), admin paths `deny`; the executor re-classifies every step.

**Profile keys added in 4c (`agentic/profile.py`, `config.yaml`).**
`vuln_db_path` (string or null, default null), `subdomain_cap` (int 1..10000,
default 50), `subdomain_dns_fallback` (bool, default true). Additive and
data-only; unknown keys still fail validation. `nmap_path` / `subfinder_path`
arrive with the 4d wiring.

**Planner prompt (4c).** The system prompt now also states that a step refused
as `out_of_scope` means the host is not in the operator's authorised scope and
must not be retried — the operator widens scope via the profile.

### 13.12 Phase 4 wiring, e2e and the byte-identical check (4d)

**Registry (agentic-only).** `agentic/tool_registry.py` exposes
`PHASE4_TOOLS = ("nmap", "subdomains", "server_analysis", "vuln_lookup")` and
`ToolRegistry(enabled, agentic_tools=True, tool_options=…)`; `build_phase4_tool`
turns the profile options into the tool instances. The four names are accepted
**only** when the registry is built for an agentic run, and only when named in
the run's enabled module set: with `--agentic` off they are unknown names,
never registered, never catalogued, and the native scan is unchanged.

**CLI.** `--modules` accepts the four Phase 4 tool names **only with
`--agentic` on** (`_resolve_module_list`); without it the valid set is exactly
`ALL_MODULES` (unchanged error message and exit code 2). `--modules all` still
means the enabled **native** modules — enabling a Phase 4 tool always means
naming it, e.g.
`--agentic --modules headers,server_analysis,vuln_lookup,nmap,subdomains`.
The catalogue the planner sees is the run's registry, so the Phase 4 entries
appear only in agentic runs that enabled them.

**Config keys (4d).** `nmap_path`, `subfinder_path`, `vuln_db_path`,
`subdomain_cap` (1..10000, default 50), `subdomain_dns_fallback` (bool, default
true) — parsed by `agentic/profile.py` from the `agentic:` block of
`config.yaml` (placeholders there) or a `--agentic-profile` file, precedence
CLI > `--agentic-profile` > `config.yaml` `agentic:` > schema defaults. An
invalid value (wrong type, empty path, out-of-range cap) raises `ProfileError`
→ **exit 2 at run start**, before any scan or target request.
`_agentic_registry(args)` passes the effective profile's options into the
registry.

**Loopback e2e (4d).**
`agentic/tests/test_agentic_e2e.py::test_phase4_tools_end_to_end_and_a_discovered_subdomain_stays_out_of_scope`
runs the real CLI (`--agentic --modules headers,server_analysis,vuln_lookup,nmap,subdomains`)
against a deterministic 127.0.0.1 target and a mock OpenAI-compatible endpoint
with five planned steps: `server_analysis:get`, `vuln_lookup:lookup`,
`nmap:port_scan` (a stand-in executable printing canned XML),
`subdomains:enumerate` (a stand-in `subfinder` printing `api.example.test`),
then `headers:get` on `https://api.example.test/` — which is **refused**
(`status="skipped"`, `reason="out_of_scope"`) even though the host is in the
coverage ledger. It asserts: 7 findings admitted, all `suspected`, each with an
`evidence_ref` and the per-class extractor reason; `agentic_usage` populated;
run record, `state.json` and the coverage ledger written; and that
`--agentic-replay` reproduces the run with no provider call, no target request
and no rewritten record.

**Byte-identical check (`--agentic` off).** Baseline is a real detached
checkout of the Phase 3 tag:
`git worktree add --detach <tmp>/baseline v2.1.3-agentic-phase3` (not a
reverse-patched copy). Both trees run the same argv against the same fixed
loopback target:
`--url http://127.0.0.1:<port>/ --modules headers,info,crypto --threads 1 --delay 0 --json --sarif -o <out>`.
Zeroing only wall-clock fields — `timestamp`, `generated_at`,
`findings[].timestamp`, `summary.module_stats.*.seconds`,
`network.connection_health.hosts.*.avg_latency_seconds|max_latency_seconds|latencies`
and the SARIF `runs[].invocations[].endTimeUtc` — the two JSON reports and the
two SARIF documents are identical: **12 raw JSON leaves and 1 raw SARIF leaf
differ (all wall-clock), 0 after normalisation**, 6 findings each, and
`agenticUsage` is absent from both SARIF documents.

### 13.13 Phase 5 — compliance layer (Layer 3; `compliance/`)

**What it is.** A deterministic mapping of a run's findings onto the controls
of a versioned, data-only catalog — no LLM, no network, no inference —
plus the additive `compliance` block in the reports. Design authority:
`docs/AGENTIC_DESIGN.md` §J; operator guide: `docs/COMPLIANCE.md`. It does
**not** require `--agentic` and is **off by default** (no `--compliance` → no
change to any report; byte-identical to `v2.1.3-agentic-phase4`).

**CLI and config.**

| flag / key | meaning |
|---|---|
| `--compliance <names\|all>` | frameworks to map: comma-separated names, or `all` = every loaded framework (built-ins in order, then operator catalogs sorted by slug) |
| `--compliance-catalog <path>` | repeatable; loads an operator catalog (replaces the `config.yaml` list; a catalog replaces one with the same `framework` slug whole) |
| `config.yaml` `compliance.catalog_paths: []` | operator catalogs loaded after the built-ins |

Run-start validation (exit 2, before any target request): malformed catalog,
unknown framework name, empty name list, or `all` with no catalog loaded
(`no compliance catalogs loaded; supply --compliance-catalog or use built-in
catalogs (available from Phase 5c)`). `--fail-on` is unchanged; compliance
does not change the exit code of a scan.

**Built-in catalogs** (`compliance/catalogs/*.yaml`, all `version:
"0.1-proposed"` — a first-draft engineering mapping, **not reviewed by
counsel**, "not legal advice" in the disclaimer, legal review required before
commercial release):

| `--compliance` name | effective_date | source | mapped controls |
|---|---|---|---|
| `eu_ai_act` | 2024-08-01 (entry into force) | Regulation (EU) 2024/1689 | `Art.9` (open_port, known_vulnerability), `Art.15` (13 kinds); Art.10/11/12/14/17 listed but unobservable by a web scan |
| `nist_ai_rmf` | 2023-01-26 | NIST AI RMF 1.0 (NIST AI 100-1) | `GV.6`, `ME.2`, `ME.3`, `MG.1.3`; `MP.4` unobservable |
| `iso_42001` | 2023-12-01 | ISO/IEC 42001:2023 | `8.3`, `8.4`, `9.1`; `6.1.2`, `6.1.4`, `9.2` unobservable |

EU AI Act rationales state when the obligation becomes enforceable
(2026-08-02 Annex III high-risk / 2027-08-02 Annex I).

**Reports.** JSON top-level `compliance` (absent when off), SARIF
`runs[0].properties.compliance` + `properties.compliance_catalog`, HTML and
Markdown "Compliance Mapping" sections; `compliance_refs` on each finding
(additive, only when on). `status: "no_finding"` means *no finding was raised
during this scan* — never "compliant"; unmapped findings appear in
`findings_without_control` with `control_id: null` + a "no direct obligation"
rationale; native-only runs carry an `evidence_note` because no evidence ids
were captured. Block: no timestamps, bounded, deterministic.

**Tests.** `compliance/tests/` (data model, kind vocabulary, catalog
parse/validate, engine, report block, built-in catalog content),
`tests/test_compliance_cli.py`, `tests/test_compliance_reporter.py`,
`tests/test_compliance_e2e.py` (`--compliance all` with and without
`--agentic`), `tests/test_compliance_byte_identical.py`.

**Byte-identical check (`--compliance` off).** Re-run after 5c against a real
`git worktree add --detach <tmp>/baseline v2.1.3-agentic-phase4` (`abc4e02`)
checkout, same argv and fixed loopback target as §13.12; differing fields are
enumerated first: JSON 13 wall-clock leaves + SARIF `endTimeUtc` + one
generated-timestamp line in HTML and in Markdown → **0 non-timing diffs**;
`compliance`, `compliance_refs` and `agenticUsage` absent from both trees.

### 13.14 Phase 6 — the read-only `browser` tool (Playwright; SPA coverage)

**What it is.** `browser:render` loads one in-scope URL in headless Chromium and
inspects the **rendered** page — the gap a requests-based crawler cannot close:
JS-rendered HTML, client-side forms, DOM-XSS source→sink signals, secrets in
inline scripts and same-origin bundles, and the page's own network attempts.
Design authority: `docs/AGENTIC_DESIGN.md` §K. The tool is **read-only by
construction**: `side_effect = "read_only"`, `estimated_cost {"requests": 1,
"tokens": 0}`, one page load per call, and admin-path URLs stay `deny` before
the tool ever runs. **Nothing is clicked, typed, submitted or evaluated by the
tool**: no form submission, no login attempt, no `page.evaluate`, no clicking —
so stored-XSS, interaction and authenticated-workflow testing are **out of
scope** (§K.0), not deferred promises.

**Enable it.** `--agentic --modules browser`. The name is agentic-only: with
`--agentic` off it is the existing `Unknown modules: ['browser']` error (exit
2), and `--modules all` still means the enabled **native** modules. In the plan
the tool appears as `browser:render`; the planner sees it only in agentic runs
that enabled it.

**Install Playwright (optional dependency, §K.5).** `playwright` is **not** in
`requirements.txt`. When the import fails the tool returns `status="error",
error="browser_not_installed"`, the run continues and the coverage row is
`status="error"`:

```
pip install playwright
playwright install chromium
```

The Phase 6 tests that need a real browser skip cleanly when Playwright or its
Chromium build is absent; the not-installed path is tested by forcing the
import to fail.

**Profile keys (§K.6).** `agentic:` block of `config.yaml` or a
`--agentic-profile` file (precedence CLI > `--agentic-profile` > `config.yaml` >
defaults; an invalid value is `ProfileError` → exit 2 before any request):

| key | range / default | meaning |
|---|---|---|
| `browser_timeout` | 1..600, default 60 | the tool's single per-call hard cap (one deadline) |
| `browser_page_timeout` | 1..300, default 30 | `page.goto` timeout → `page_load_timeout` |
| `browser_networkidle_timeout` | 1..120, default 15 | `networkidle` wait bound; expiry is *not* an error |
| `browser_js_bundle_cap` | 1024..16777216, default 1048576 | bytes scanned per same-origin JS bundle |
| `browser_network_cap` | 1..1000, default 100 | requests recorded by the route handler (scope enforcement is never capped) |

`browser_timeout` is **one deadline**, fixed at call start, covering the
pre-flight, the launch, the navigation, the networkidle wait and the
extraction: every Playwright timeout shrinks to `min(its own bound, time left)`.
Expiry before or during the render is `browser_timeout`; expiry during
extraction stops further bundle downloads and keeps the findings already
collected. The effective bound is `min(browser_timeout,
tool_timeout_seconds)` — the executor's `run_tool_call` wrapper (§E).

**Error codes and refusals.**

| outcome | `error` | `meta` |
|---|---|---|
| `status="error"` | `browser_not_installed` | `code="browser_not_installed"` |
| `status="error"` | `browser_timeout` | `code="browser_timeout"` (the deadline) |
| `status="error"` | `page_load_timeout` | `code="page_load_timeout"` (`page.goto`) |
| `status="error"` | `"<ExceptionType>: <message>"` | `code="browser_failed"` |
| `status="skipped"` | `host blocked` / `host not allowed: <url>` / `target out of scope: <url>` / `host paused` | `reason` ∈ `host_blocked` / `host_not_allowed` / `out_of_scope` / `host_paused` |

Every refusal is decided **before** any request or browser launch (a paused
host is caught by the pre-flight `GET` on the guarded session — no browser is
launched). `status="error"` never stops the run (§G.3). A pre-flight 4xx/5xx
still launches Chromium — a 404 page can be a JS app; only a transport
exception is `browser_failed`.

**Scope is enforced before every browser request.** `page.route("**/*", …)` is
registered **before** `page.goto`: every request the page attempts — the
navigation, redirect hops, subresources, XHR/fetch, beacons — is checked
(block → allow → scope, plus the rate-limiter pause state) **before it is
sent**. Out of scope → `route.abort()` + an informational
`browser_out_of_scope_request` finding; paused host → `route.abort()` +
`browser_host_paused`; otherwise `route.continue_()`. The browser never
receives an out-of-scope response, so the landed URL is in scope by
construction. Inline `data:`/`blob:`/`about:` URLs carry no network egress and
are allowed. The run's `--cookie` jar is seeded into the browser context so an
authenticated SPA renders; cookie **names** are captured, cookie values are
never logged or recorded.

**WebSocket scope enforcement (§K.7 amendment B).** `page.route` covers
HTTP/HTTPS only, so `context.on("websocket", …)` checks every WebSocket the page
creates (block → allow → scope; a `ws://` URL is checked as its `http://`
origin, `wss://` as `https://`) and closes an out-of-scope socket immediately
(`ws.close()`) — the handler runs on WebSocket creation, before any frames are
sent — recording an informational `browser_out_of_scope_websocket` finding. An
in-scope socket is left open; WebSocket **frames are never inspected** in
Phase 6. Playwright offers no pre-connect hook for WebSockets (unlike
`page.route` for HTTP), so the upgrade request may leave before the close.

**Findings (`module="browser"`) and the gate.** Every finding is
evidence-bound and admitted by the deterministic `browser` gate class — the
claim line is parsed, then verified against the recorded capture; a failed
check drops the finding (§K.3):

| type | severity | claim line | gate verification |
|---|---|---|---|
| `browser_secret_in_js` | HIGH (CWE-798) | `browser: secret <type> in <script url> [REDACTED]` | entry URL matches; `<type>` ∈ the frozen 7; the redacted context (marker present) verbatim in the captured excerpt → **`suspected` only** |
| `browser_dom_xss_signal` | MEDIUM (CWE-79) | `browser: dom-xss <pattern_id> in <page url>` | frozen pattern id (5 sinks × 4 sources); matched snippet verbatim in the rendered-HTML excerpt |
| `browser_third_party_script` | INFO | `browser: third-party script <script url> on <page url>` | off-origin; the `<script src>` reference verbatim in the page excerpt resolves to the claimed URL. **Reported from the HTML, never fetched** |
| `browser_form_discovered` | INFO | `browser: form <method> <action> on <page url>` | form snippet verbatim in the rendered HTML and re-parsed to the claimed method/action; field **names** only |
| `browser_out_of_scope_request` | INFO | `browser: out-of-scope request <url> from <page url>` | recorded block line carries the URL and the page URL verbatim |
| `browser_host_paused` | INFO | `browser: host paused <host> from <page url>` | recorded pause line carries the host and the page URL verbatim |
| `browser_out_of_scope_websocket` | INFO | `browser: out-of-scope websocket <url> from <page url>` | recorded close line carries the URL (its host) and the page URL verbatim |

INFO findings are normalised to `INFORMATIONAL` by the collector; under
`--compliance` the browser kinds resolve to kind `other` → `control_id: null`
+ `findings_without_control`. Evidence per finding: the redacted context
(secrets), the rendered-HTML window (DOM-XSS / form / third-party) or the
recorded block line (operational records); the pre-flight and bundle downloads
ride the §H.4 traffic capture. Cookie names and console errors (bounded,
200-char clip) are in `meta`.

**Secret-in-JS handling (§K.4 summary).** The secret **value is never stored**:
the finding carries a redacted context string in which every secret value in
the surrounding line is replaced by `[REDACTED]` (then run through the store's
own redact rules and clipped to 200 chars). The gate verifies (a) the entry's
request URL, (b) the `secret_type` against the frozen set, (c) that the
redacted context — marker included — appears verbatim in the captured script
excerpt. All three pass → admitted at **`suspected`** with the reason "…the
secret value is not stored (§G.1) and cannot be independently confirmed from
redacted evidence — inspect the bundle yourself". A secret-in-JS finding can
**never** be `confirmed`: no `core/verification.py` criterion can promote it
and a mocked LLM "confirmed" verdict cannot change the hint. Inline `<script>`
blocks and same-origin bundles are both scanned; cross-origin `<script src>`
references are reported but never downloaded.

**CDN scope limitation (§K.7 amendment A).** SPAs that load JavaScript from a
CDN: the route handler aborts out-of-scope subresources by design. To render
such pages the operator must add the CDN hostnames to `agentic.allow_hosts`
(or `authorization.scope`). Without that the page loads, but CDN-hosted
frameworks will not execute and the rendered DOM will be empty. This is
deliberate — the tool does not follow an app's dependencies into arbitrary
third-party origins without operator authorisation — and the
`browser_third_party_script` finding surfaces which CDN was blocked.

**Read-only vs out of scope (what the tool will not do).** No form submission,
no clicking, no typing, no credential entry, no `page.evaluate` of the tool's
own, no stored-XSS / interaction testing, no screenshots, no WebSocket frame
inspection, no response bodies beyond the bounded excerpts (400-char evidence
windows, 512-char store cap), cookie names only, bounded secret scanning
(20 hits per call, 25 bundles, 1 MiB per bundle). A heuristic caveat: the form
scan is a regex over the rendered HTML, so a `<form …>` literal inside an
inline script's text can be reported in addition to the real DOM form — both
are INFO and `suspected` only.

**Run with it.** `--agentic --modules browser` on a JS-rendered page: the
planner schedules `browser:render`, the gate admits the findings as
`suspected`, they reach the run record, the JSON report and the coverage
ledger (`module="browser"`, `action_kind="render"`), `agentic_usage` is
populated, and `--agentic-replay` reproduces the run with no provider call and
no target request.

**Tests.** `agentic/tests/test_browser_tool.py` (pure extractors, validation,
every refusal and error code, the route/websocket/console handlers, the
deadline, the gate for all seven types incl. fabricated/tampered claims, the
registry / profile / CLI wiring, and four real-Chromium tests that skip
without Playwright); the loopback e2e
`agentic/tests/test_agentic_e2e.py::test_phase6_browser_render_end_to_end_on_loopback`;
`tests/test_browser_byte_identical.py`.

**Byte-identical check (`--agentic` off, `--compliance` off).** Baseline is a
real detached checkout of the Phase 5 tag:
`git worktree add --detach <tmp>/baseline v2.1.3-agentic-phase5` (`caccbde`),
same argv and the same fixed loopback target as §13.12
(`--modules headers,info,crypto --threads 1 --delay 0 --json --sarif --markdown`).
Differing fields are enumerated first; zeroing only wall-clock fields — JSON
`timestamp` / `generated_at` / `summary.module_stats.*.seconds` / the
connection latencies and SARIF `runs[0].invocations[0].endTimeUtc`, plus the one
generated-timestamp line in HTML and in Markdown — the four reports are
identical: **0 non-timing diffs**, and `agenticUsage`, `compliance` and every
`browser_*` finding/module marker are absent from both trees. With `--agentic`
off no browser code is imported or run and `--modules browser` is the existing
"Unknown modules" error.

### 13.15 Phase 8 — detection coverage expansion (LFI / SSTI / XXE / CMDi)

**What it is.** A native-detection release (design authority
`docs/AGENTIC_DESIGN.md` §L): four new `ScannerBase` modules, the three
payload files that had shipped unused since 2.1.0 wired up, four new finding
kinds and their additive catalog mappings. **No architecture change** — the
Layer 2 wrapper, the §0.6 gate, the compliance layer and every report schema
are reused; `core/` and `reporter/` are untouched and nothing runs with
`--agentic off` unless the new module is selected.

| module | OWASP | CWE | detection | gate claim (`evidence`) |
|---|---|---|---|---|
| `lfi` | A01:2021 | CWE-22 | traversal payload in a URL parameter / GET form → frozen file-content **marker pair** (`passwd`, `win_ini`, `environ`, `systemd`: signature **and** a confirm string) | `lfi: <url> param <param> file <file_id> marker <signature>` |
| `ssti` | A03:2021 | CWE-1336 | arithmetic probe (`{{7*7}}` → `49`) **and** a cross-check with a different product (`{{7*6}}` → `42`) | `ssti: <url> param <param> expr <expr> result <result>` |
| `xxe` | A05:2021 | CWE-611 | XML document with an external entity (`<!ENTITY … SYSTEM`) in an **XML-suggestive** URL parameter / GET form → the same marker pair in an XML-ish response | `xxe: <url> param <param> file <file_id> marker <signature>` |
| `cmdi` | A03:2021 | CWE-78 | `id` output (`uid=<digits>(` **and** `gid=`/`groups=`) **or** a timing probe (baseline → payload → repeat → fast control) | `cmdi: <url> param <param> marker <uid=\|gid=\|groups=>` · `cmdi: <url> param <param> time <payload> delay <seconds>` |

**Limitations, stated up front (§L.0, §L.1.3).** GET-only: no POST body is
ever submitted from the new modules (`post_form` policy rows are
`state_changing` and are never executed). XXE is **query-parameter XML only** —
POST-body XXE, SVG-upload XXE and out-of-band (OAST) XXE are deferred to a
phase that supports POST flows. SSTI is reflection/arithmetic only
(time-based SSTI deferred). No DoS payloads, no OAST callbacks, no
billion-laughs. `cmdi` timings are `suspected` only (a delay is evidence, not
proof). Payload bounds: `lfi`/`ssti` ≤ 25 payloads per parameter, `xxe` ≤ 5
payloads per XML-suggestive candidate and ≤ 5 candidates per endpoint,
`cmdi` ≤ 25 output probes + ≤ 3 timing probes per parameter; one finding per
(url, parameter).

**Enable it.** `--modules lfi,ssti,xxe,cmdi` (or `--modules all` — the four are
`true` in `config.yaml`'s `modules:` block). In an agentic run the tools appear
as `lfi:get_inject` / `ssti:get_inject` / `xxe:get_inject` / `cmdi:get_inject`
(read-only) and `*:post_form` (state-changing, refused by the approval gate in
a non-interactive run). `PAYLOAD_MODULES` is **not** extended: a step never
carries payloads for these modules — they always use their built-in list
(`resolve_payloads(w, "<module>")` or the module's seed list). `lfi`, `ssti`
and `xxe` need the crawler (`needs_crawl`); `cmdi` does **not** — its phase-3
job scans the target URL's own query parameters first (`scan()`), then the
crawler output if another selected module crawled.

**One detection per module** is asserted end to end against a real loopback
server (`agentic/tests/test_phase8_e2e.py`): LFI markers on a traversal
payload, `{{7*7}}`/`{{7*6}}` evaluated by the server, an external-entity
document answered with `/etc/passwd`, `id` output for `;id`, and a **timing**
detection against a server that answers 0.4 s late (`TIME_THRESHOLD`
monkeypatched to 0.3) — each finding admitted by the §0.6 gate at `suspected`
with its `evidence_ref`, and a benign endpoint producing nothing for any of
the four.

**Payload files extended (batch 8c, §L.2).** A small helper
`utils/payload_loader.py::load_payload_lines(name, cap=200)` returns the
non-comment, non-blank, de-duplicated lines of `data/<name>.txt` (missing file
→ `[]`, never raises). Three existing modules **append** it to their hardcoded
list — the hardcoded list stays authoritative and keeps its order:

| module | data file | effect | existing FP guards kept |
|---|---|---|---|
| `bac` | `data/bac.txt` | +6 forced-browsing paths (`/admin/users`, `/admin/config`, `/admin/settings`, `/admin/panel`, `/manage`, `/control`), dedupe, cap 200 | query-only rows (`?id=1`, …) are **skipped** — they are parameter probes, not paths, and would turn the site root into a finding |
| `auth` | `data/auth.txt` | `user:pass` rows appended to `DEFAULT_CREDENTIALS` (split on the first `:`; `admin:` keeps `""`; non-pair rows skipped; dedupe; file cap 50) → 17 merged pairs; attempts per login URL bounded at `MAX_CREDENTIAL_TESTS = 20` (was a hard `[:8]`) | stop-on-first-success, invalid-user comparison and the log-in control unchanged |
| `info` | `data/paths.txt` | added as `(path, "Path from data/paths.txt", "MEDIUM")`, dedupe, cap 200 | `/robots.txt` and `/sitemap.xml` rows are **skipped** (`EXTRA_PATH_EXCLUSIONS`) — the module deliberately never treats them as sensitive files; the baseline fingerprint and content validators still decide a 200 |

**Probe counts change by design (8c ruling).** A scan that selects these
modules issues more requests (`info` +18, `bac` +6, `auth` up to 12 more login
attempts), so the report's `connection_health` request/success counts move with
them. `info` is therefore **no longer part of the byte-identical argv** — the
historical guards (`tests/test_browser_byte_identical.py`,
`tests/test_compliance_byte_identical.py`) and the Phase 8 check use
`--modules headers,crypto`, the modules Phase 8 does not touch.

**Finding kinds and catalogs (§L.3, §J.3, §J.6).** `FINDING_KINDS` gains `lfi`,
`ssti`, `xxe`, `command_injection` (21 kinds, **20 mappable**);
`_MODULE_KINDS` adds `lfi`/`ssti`/`xxe`/`cmdi → command_injection`; the four
finding `type` strings and title phrases are added to `_TYPE_KINDS` /
`_TITLE_KEYWORDS` for module-less findings. The three built-in catalogs gain
the four kinds on their "exploitable kinds" controls only — EU AI Act
**Art.15** (13 → 17), NIST **ME.2** (13 → 17) and **MG.1.3** (10 → 14), ISO
**8.3** (10 → 14) — as an additive extension that keeps
`version: "0.1-proposed"` (operator ruling C4; legal review is what moves a
catalog to 1.0). Art.15 reports `status="finding"` for a scan that produced any
of the four; every `ComplianceRef` still either names a real control with its
catalog rationale or is `control_id: None` with the "no direct obligation"
rationale — no fabricated mappings.

**Gate extractors (§L.5).** `agentic/anti_hallucination.py` gains the classes
`lfi`, `ssti`, `xxe` and `command_injection` (module tags `lfi → lfi`,
`ssti → ssti`, `xxe → xxe`, `cmdi → command_injection`). Each is a fixed parse
of the finding's `evidence` claim line, verified against the stored evidence
entry: the frozen file-marker table (lfi/xxe, plus `<!ENTITY … SYSTEM` in the
xxe payload), the re-derived arithmetic result (ssti), the frozen
`OUTPUT_MARKERS` of the CMDi module (`uid=` / `gid=` / `groups=`, never part of
the payload), and the shared **time-based rule** — the finding's
`measured_delay_seconds` / `delay_threshold_seconds` floats (a `bool` is not a
number), the payload present in the recorded `request.body_excerpt`, no
reflection → `suspected`, with the reason stating that the delay was measured by
the module and is **not re-measured** by the gate. A claim that does not parse
falls back to the generic verbatim-in-body rule; a mocked "confirmed" verdict
cannot admit an unsupported finding; the AST import test stays green; hints are
`suspected` / `unverified` only.

**Agentic wiring (§L.4).** `classify_action`: `(lfi|ssti|xxe|cmdi, get_inject)`
= `read_only`, `(…, post_form)` = `state_changing`; `TOOL_ACTION_KINDS` and the
tool descriptions carry the four tools (description says the payloads are
built-in); `MODULE_SPECS` gains four entries with the conservative
`side_effect = "state_changing"`; the wrapper now also tags
`finding.setdefault("module", self.name)` so every agentic finding is routed by
module tag.

**Byte-identical result (8d).** Baseline is a real detached checkout of tag
`v2.1.3-agentic-phase6` (`9301b17`):
`git worktree add --detach <tmp>/baseline v2.1.3-agentic-phase6`, same fixed
loopback target and argv
`--modules headers,crypto --threads 1 --delay 0 --json --sarif --markdown`
(`--agentic` and `--compliance` are off by default — neither flag is passed).
Differing fields are enumerated first, then only wall-clock fields are
zeroed — JSON `timestamp`, `generated_at`, `findings[].timestamp`,
`summary.module_stats.*.seconds` and the two connection-latency fields (13
leaves), SARIF `runs[0].invocations[0].endTimeUtc`, and the single generated
line in HTML and in Markdown — and the four reports are identical: **0
non-timing diffs**. Both runs produce the same seven `headers`/`crypto`
findings, `agentic_usage`, `agentic_delta` and `compliance` are absent from
both, and no `lfi`/`ssti`/`xxe`/`cmdi` module or finding-type marker appears in
either tree's reports. The check is `tests/test_phase8_byte_identical.py`.

**Tests.** `tests/test_{lfi,ssti,xxe,cmdi}_scanner.py` (84 unit tests, mocked
HTTP; the six CMDi timing tests run against a delayed loopback server),
`agentic/tests/test_anti_hallucination_phase8.py` and `..._phase8b.py` (44 gate
tests), `agentic/tests/test_phase8_wiring.py` and `..._phase8b_wiring.py` (26
wiring/e2e tests), `agentic/tests/test_phase8_e2e.py` (6 loopback e2e),
`tests/test_payload_extensions.py` (16),
`compliance/tests/test_phase8_compliance.py` (24),
`tests/test_phase8_byte_identical.py` (7). Full suite at the 8d STOP:
**1800 tests, 0 failures, 5 skipped**; `flake8 . --select=E9,F63,F7,F82` clean.

### 13.16 Phase 12 — detection depth expansion (12a–12d)

**What it is.** A native-detection-depth release (design authority
`docs/AGENTIC_DESIGN.md` §M): five new `ScannerBase` modules (`nosqli`, `ldap`,
`deser`, `xpath`, `graphql` — 14 → **19 modules**), a deeper proof for two existing
modules (SQLi **UNION SELECT DB metadata**, SSTI **`{{config}}` field names**), five
deterministic gate extractors, a bounded crawler, planner guidance, LLM payload
generation for seven modules, a local-only payload lookup helper and five new finding
kinds with additive catalog mappings. **No exploitation, no data extraction** — every
probe is malformed / made-up-class / arithmetic / metadata-only and every finding
enters the pipeline `suspected` at most. `core/` and `reporter/` are untouched.

| module | OWASP | CWE | detection | gate claim (`evidence`) |
|---|---|---|---|---|
| `nosqli` | A03:2021 | CWE-943 | `$ne/$gt/$regex/$where/$exists/$in` operator probes, `$where` timing probes and a `$ne`/`$eq` **boolean contrast** (numeric `contrast_delta_bytes` / `contrast_threshold_bytes`) → frozen NoSQL error marker, or the shared time rule, or the contrast fields | `nosqli: <url> param <param> marker <marker>` · `nosqli: <url> param <param> time <payload> delay <seconds>` · `nosqli: <url> param <param> boolean contrast <true_payload> <false_payload>` |
| `ldap` | A03:2021 | CWE-90 | filter metacharacter payloads over URL parameters and GET forms → frozen LDAP **marker pair** (engine signature **and** a confirm string) | `ldap: <url> param <param> engine <engine> marker <signature>` |
| `deser` | A08:2021 | CWE-502 | benign malformed / made-up-class serialized bodies (Java stream magic, pickle, PHP serialize, YAML, JSON type hints) POSTed after a harmless baseline → frozen engine marker, never a gadget chain | `deser: <url> engine <engine> marker <marker>` |
| `xpath` | A03:2021 | CWE-643 | XPath syntax payloads over URL parameters and GET forms → frozen engine-specific signature (any status — a 200 is evidence, the app swallowed the error) or a generic marker on `status >= 400` with the XPath error context | `xpath: <url> param <param> marker <marker>` |
| `graphql` | API8:2023 | CWE-200 / CWE-770 / CWE-209 | endpoint discovery over `/graphql`, `/graphiql`, `/api/graphql`, … → read-only introspection, depth, alias, batching and verbose-error probes | `graphql: <url> introspection types <n>` · `… depth <levels>` · `… alias count <n>` · `… batch size <n>` · `… error disclosure <tag>` |

**Deeper proofs for two existing modules.** `sqli` sends the bounded `UNION_PROBES`
after an error/time candidate and records `proof = "union_select_metadata"` with the
matched DB version string (`DB_VERSION_PATTERNS`; DB metadata only — never table
data). `ssti` sends the engine-specific `CONFIG_PROBES` after the arithmetic proof and
records `proof = "ssti_config_access"` with field **names** only (values are redacted,
never stored) — the gate refuses a finding whose evidence looks like an extracted
secret. `PAYLOAD_DENY`-style safety is unchanged: no `/etc/shadow`, no file writes, no
command shells.

**Gate extractors (5 new, deterministic — no LLM import).** `_extract_nosqli`
(error marker / time rule / boolean-contrast fields), `_extract_ldap` (marker pair),
`_extract_deser` (engine marker, not part of the payload), `_extract_xpath` and
`_extract_graphql` (introspection / depth / alias / batch / error disclosure) are
registered in `EXTRACTORS`; the claim must appear verbatim in the recorded evidence.
**12c ruling (§M.3):** the XPath gate is aligned to the module — an engine-specific
signature on a **200** response is admitted when the body carries the XPath error
context (`XPATH_CONTEXT_MARKERS`, the module's own table); generic markers keep the
`status >= 400` + context rule. A module↔gate agreement test covers every frozen marker
× status {200, 403, 500}.

**Crawler discovery sources (12c, §M.9, `modules/crawler.py`).** After the page crawl
`WebCrawler.crawl()` runs bounded passive discovery and adds the candidates to the
returned URL set: `robots.txt` Disallow paths (≤ 20), `sitemap.xml` `<loc>` entries
(≤ 50), JS bundle path hints `/api/ /v1/ /v2/ /rest/ /graphql` (≤ 30; ≤ 8 bundles),
HTML comments (≤ 20), `Link:` header targets (≤ 10), 404-page path mentions (≤ 10) and
numeric path segments recorded as `/{id}` patterns (≤ 20, not fetchable). Candidates
are same-origin, never session-terminating, never a crawled URL and never duplicated
across sources; hidden form fields (≤ 40) plus common parameter names are offered by
`candidate_params()`; `discover=False` switches it off. **Every discovery fetch goes
through the crawler's session** — `main.py` wraps it with
`core.rate_limit_manager.guard_session`, so the per-host RateLimitManager and network
monitor govern robots/sitemap/JS requests like any other scanner request.

**Planner guidance (12c, §M.8, `agentic/planner.py`).** The system prompt gains
attack-type suggestions per asset type (login form, JSON API, XML endpoint, file
upload, URL parameter, `file=`/`path=` URLs, `.json` endpoints, `?search=`/`?q=`),
chain-discovery follow-ups after a finding, a coverage-driven "pick UNTRIED attack
types" rule and a 5–10-steps-per-iteration goal-decomposition rule (the remaining
`max_steps` validation is unchanged). The orchestrator's `_planner_evidence()` now also
carries the run's `evidence_refs` (≤ 10) and `finding_types` (≤ 20);
`planner_deep_context()` re-bounds both into the untrusted TARGET DATA block next to
`findings_by_module`.

`planner_deep_context()` re-bounds both into the untrusted TARGET DATA block next to
`findings_by_module`.

**LLM payload generation for seven modules (12c, §M.10).** `PAYLOAD_MODULES` grows from
`("sqli", "xss")` to `("sqli", "xss", "nosqli", "ldap", "deser", "xpath", "graphql")`
with a per-module `PAYLOAD_ACTION_KINDS` map (`get_inject` for sqli/xss/nosqli/ldap/
xpath, `post_probe` for deser, `query_probe` for graphql). `deser` and `graphql` have
no `scan_url_params` — their step payloads ride `custom_payloads` into `scan()` (deser
POSTs them as probe bodies, graphql uses them as the query text). Bounds unchanged: at
most 5 payloads per step, each ≤ 120 printable single-line characters.

**`PAYLOAD_DENY` extended (12c).** 13 → **19** markers, matched case-insensitively:
the six deserialization gadget / exploit-framework markers
`!!python/object/apply`, `ro0ab` (`rO0AB` Java serialization magic), `ysoserial`,
`commonscollections`, `invokertransformer`, `templatesimpl` join the original 13
(no write/shell statements). The list is extended, never weakened.

**Local payload lookup helper (12c, optional, §M.11).**
`agentic/tools/payload_lookup_tool.py::lookup_payloads(category, max_results=20)`
reads `<dir>/<category>.txt` from an operator-configured **local** directory
(`PAYLOAD_LOOKUP_DIR` or `payload_lookup_dir`) — no network at all; lines are filtered
through `PAYLOAD_DENY`, de-duplicated and capped; a missing directory returns `[]` and
the helper never raises. Its policy pair `("payload_lookup", "lookup")` is reserved
`read_only`; the tool is not registered in `ToolRegistry` and has no profile key.

**Finding kinds and catalogs (12d, §M.12, §J.3, §J.6).** `FINDING_KINDS` gains
`nosql_injection`, `ldap_injection`, `xpath_injection`, `insecure_deserialization`,
`graphql_issue` (**26 kinds, 25 mappable**); `_MODULE_KINDS` maps `nosqli`/`ldap`/
`xpath`/`deser`/`graphql`, the five finding `type` strings (all GraphQL variants →
`graphql_issue`) and title phrases are in `_TYPE_KINDS` / `_TITLE_KEYWORDS`
module-less fallbacks. The three built-in catalogs gain the five additive rows:

| catalog | control | kinds before → after |
|---|---|---|
| `eu_ai_act` | `Art.15` accuracy, robustness and cybersecurity | 17 → **22** |
| `nist_ai_rmf` | `ME.2` evaluation for trustworthy characteristics | 17 → **22** |
| `nist_ai_rmf` | `MG.1.3` responses to high-priority risks | 14 → **19** |
| `iso_42001` | `8.3` operational risk treatment | 14 → **19** |

Every new rationale is a first-draft mapping with the EU phase-in dates; the catalog
version stays **`0.1-proposed`** (never bumped) and no other control gained a Phase 12
kind.

**Byte-identical check.** Unchanged — Phase 12 adds modules and proofs only and never
changes existing detection: with `--agentic off` and `--compliance off` (and
`--modules headers,crypto`) the reports stay normalized-identical to the historical
baseline, and no `nosqli`/`ldap`/`deser`/`xpath`/`graphql` module or finding-type
marker appears in either tree.

**Enable it.** `--modules nosqli,ldap,deser,xpath,graphql` (or `--modules all`).
In an agentic run the tools appear as `nosqli:get_inject` / `ldap:get_inject` /
`xpath:get_inject` (read-only), `deser:post_probe` (state-changing — cards in the
approval gate) and `graphql:query_probe` (read-only).

**Tests.** `tests/test_{nosqli,ldap,deser,xpath,graphql}_scanner.py` (unit),
`tests/test_{sqli_union_proof,ssti_config_proof}.py` (proofs),
`agentic/tests/test_anti_hallucination_phase12.py` (gate extractors + the XPath
ruling), `agentic/tests/test_phase12_wiring.py` (12a wiring),
`tests/test_phase12c_crawler.py` (17), `agentic/tests/test_phase12c_planner.py` (9),
`agentic/tests/test_phase12c_payloads.py` (25),
`agentic/tests/test_payload_lookup_tool.py` (12),
`agentic/tests/test_phase12_e2e.py` (6 loopback e2e: one detection per module plus a
benign control), `compliance/tests/test_phase12_compliance.py` (38).

**Limitations, stated up front (§M.0).** `nosqli`/`ldap`/`xpath` are GET-only (URL
parameters and GET forms; POST/JSON bodies deferred) and error-based (plus the nosqli
time/boolean-contrast paths); `deser` sends benign probes only (no gadget chain) and
`graphql` is introspection/config-focused (introspection, depth, alias, batching,
verbose errors — not a full query/mutation test suite); LDAP and XPath are error-based
only; the crawler adds candidates but `main.py` does not fan new parameter guesses out
to the native per-module job list; the planner guidance improves the prompt only.

