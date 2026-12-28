# Clean-room attestation

**Scope:** AWPTF v2.1.3 hybrid platform, Layer 2 (agentic plane), Phases 1
and 2 — `agentic/`, `core/scope.py`, the additive agentic hooks in `main.py`,
`automation/profile_loader.py`, `reporter/sarif_reporter.py`, the `agentic:`
block in `config.yaml` and the tests under `agentic/tests/`.

**Author:** the AWPTF implementation (this change set).
**Date:** 2026-12-28.
**Updated per phase:** Phase 1 — initial attestation; Phase 2 — extended to
cover the safety architecture (approval gate/queue, budget, evidence store,
coverage ledger, full-traffic capture, run records/replay, `agentic_usage`).

## Attestation

I attest that **no ARTEX source was read, copied, paraphrased, or vendored**
in this work. No code, prose, comment or configuration from ARTEX (or from any
other third-party agent framework) appears in the files listed above. Every
line of code in this change set is original work written for this project.

Where an idea corresponds to a known concept, only the **architectural pattern**
was used — patterns are not copyrightable — and each is listed below with its
public origin. If any future artefact starts to resemble a specific
implementation, work stops and the operator is asked (docs/AGENTIC_DESIGN.md
§0.1).

## Patterns used and their public origin

| Pattern used here | Where it lives | Public-literature origin |
|---|---|---|
| Planner / executor / evaluator separation, tool calls with typed results | `agentic/tools/base_tool.py`, `agentic/replay.py` (Phase 3 uses them) | general agent-architecture literature (e.g. the ReAct style of interleaving reasoning and acting; public LLM-agent papers and API docs) |
| Least-privilege capability policy, fail-closed defaults | `agentic/classify_action.py`, `agentic/approval.py` | classic capability / least-privilege security literature (Saltzer & Schroeder; capability-based security) |
| Human-in-the-loop approval gate | `agentic/approval.py` | standard workflow / HITL approval pattern from automation and CI systems |
| Per-action approval queue, append-only decision log | `agentic/approval.py` | ubiquitous audit-log / approval-ticket pattern (append-only logs, JSON Lines) |
| Deterministic action identity by content hash | `agentic/approval.py` (`derive_action_id`) | common content-addressing / idempotency-key pattern in distributed systems |
| Hard budget caps and per-call timeouts in an agent loop | `agentic/budget.py` | standard resource-governance pattern (budgets, deadlines, watchdogs) in job schedulers and agent frameworks |
| Per-asset coverage bookkeeping as a planner input | `agentic/coverage.py` | generic coverage / work-list bookkeeping used by fuzzers and crawlers |
| Evidence store with redaction and fixed-size excerpts | `agentic/evidence_store.py` | standard secure-logging practice (allow-list fields, redact-before-write, secret scrubbing) |
| Record/replay of model interactions without a provider call | `agentic/replay.py` | classic record/replay testing pattern (e.g. HTTP record-replay libraries; deterministic test doubles) |
| Recording HTTP client wrapper | `agentic/tools/awptf_scan_tool.py` (`RecordingSession`) | standard decorator / proxy pattern over an HTTP session |
| Host block list checked before an allow list | `core/scope.py` | standard deny-first network egress policy |
| SARIF 2.1.0 run properties for run-level metadata | `reporter/sarif_reporter.py` | OASIS SARIF 2.1.0 specification (public standard) |

## Provenance of the design document

`docs/AGENTIC_DESIGN.md` (Phase 0 baseline plus the approved §H amendments and
§G implementation notes) was written for this project from the operator's brief
and the public sources above. It is not derived from any vendor document.

## Verification

* All new code lives under `agentic/`, `core/scope.py` (created in Phase 1) and
  the additive hooks named at the top; no existing deterministic-core file was
  reorganised and no report schema changed with `--agentic` off.
* The new modules and tests are original: unit tests use `pytest` + `responses`
  and a local fixed HTTP target for the report-identity check; no third-party
  test fixtures were copied.
* Dependencies are unchanged: the standard library, `requests`,
  `beautifulsoup4`, `PyYAML` (and `pytest`, `responses` for the tests).
