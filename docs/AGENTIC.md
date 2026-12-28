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
run (`evidence_ref` first, then `evidence_refs`):

| Extractor | Criterion |
|---|---|
| `sqli` | the existing `FalsePositiveFilter.evaluate_sqli` — a DB error signature in the captured response body |
| `xss` | the existing `FalsePositiveFilter.evaluate_xss` — the payload reflected unencoded in the captured response body |
| `generic` | the finding's `evidence` field appears verbatim in the captured response body |

Native and agentic findings are therefore held to the same evidence criteria.
An LLM verdict — even a mocked "confirmed" — cannot admit an unsupported
finding; the gate only ever returns `suspected` or `unverified`.

**Current limitation (documented, Phase 4 work).** The shipped modules put a
human-readable proof line in `evidence` (e.g. `GET url → Response missing:
X-Frame-Options`), which is not a verbatim body substring, so in Phase 3 only
SQLi/XSS findings (and any finding whose evidence string literally occurs in the
body) are admitted; header/info/crypto findings are **dropped as `unverified`
with the reason recorded** and are not reported as agentic findings. The
`findings_summary` of the run record holds per-module admitted/dropped counts
and the drop reasons. Phase 4 will add per-class extractors in `agentic/` only
(parsing the finding's `evidence` claim: "missing → verify absence", "present →
verify presence", "contains → verify substring") — no `modules/` change is
needed. Related: the evidence entry keeps the 512-char redacted
`body_excerpt` (§G.1), so a signal beyond that excerpt is not admitted.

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
