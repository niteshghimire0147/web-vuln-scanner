# Agentic plane (Layer 2) — operating guide

AWPTF's agentic exploration plane (Layer 2) is an **opt-in** safety
architecture around the deterministic scanner. It is off by default: with
`--agentic` off, behaviour, reports, exit codes and the automation ledger are
unchanged. The design is `docs/AGENTIC_DESIGN.md`; this file is the operator
guide for what Phase 2 ships.

> **Scope of this build.** Phase 2 implements the safety architecture — host
> policy, approval gate + per-action queue, budget, evidence store, coverage
> ledger, full-traffic capture, run records, state ledger, replay and the
> `agentic_usage` block. The orchestrator (planner/evaluator loop) is Phase 3,
> so `--agentic` is inert until then: it validates the profile, attaches it to
> the run and adds the `agentic_usage` placeholder block to the report.
> Phases 4–5 (agentic-only probes, compliance layer) are deferred to v2.

## 1. Flags

| Flag | Meaning |
|---|---|
| `--agentic` | Enable Layer 2. Everything below requires it (except `--agentic-approve-action`). |
| `--agentic-profile PATH` | Data-only YAML profile (same validation as an automation profile). |
| `--agentic-max-steps N` | Override the `max_steps` budget cap (must be ≥ 1). |
| `--agentic-interactive` | Prompt on **stderr** before each state-changing action. Not allowed with `--schedule`. |
| `--agentic-replay RUN_ID` | Revalidate and prepare the replay of a recorded run (no provider call, no target request). |
| `--agentic-approve-action ACTION_ID RUN_ID` | Out-of-band approval of **one exact** pending action id (no scan, no target request), then exit. |
| `--fail-on-include native\|agentic\|both` | Which findings count toward `--fail-on` (default `native`). |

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
current scope. It never widens the recorded target set.

It provides `ReplayLLMClient` (returns recorded responses in order, re-raises
recorded provider failures as `LLMProviderError`, never calls a provider) and
`ReplayApprovalGate` (reuses recorded approval decisions for the exact recorded
action, mirrors the attempt counting, never prompts and never writes the
queue). No target request is made.

## 9. `--delta` with `--agentic` (§D)

The native delta is unchanged and still reads the automation ledger. With
`--agentic` on, a separate `agentic_delta` block is added to the JSON report.
It reads the agentic state ledger and reports the previous agentic run for the
target (or `available: false`). An agentic finding absent from a later run is
reported as **`absent: "not observed"`** — never "resolved".

## 10. Reports

* With `--agentic` off nothing changes: the JSON/SARIF reports and the HTML/MD
  output are byte-identical to v2.1.3 (checked field-by-field against a
  pre-Phase-2 build: the only differences are timestamps, per-module seconds
  and latency counters).
* With `--agentic` on the JSON report gains `agentic_usage`:
  `{llm_calls, prompt_tokens, completion_tokens, total_tokens, estimated_cost,
  provider, model}`. Until the Phase 3 orchestrator runs the numbers are zeros
  and `estimated_cost` is `null` (never fabricated); `model` comes from the
  profile. SARIF carries the block as `runs[0].properties.agenticUsage`.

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
| 2 | configuration or authorization failure (includes a rejected agentic profile, a refused replay, and a refused `--agentic-approve-action`) |
