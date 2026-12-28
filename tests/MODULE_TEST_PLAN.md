# Module-Level Test Plan & Coverage Notes

**Scope:** independent, non-operational *software-quality* unit tests for the six
previously-untested scanner modules. Every test uses mocked HTTP responses
(`responses` library) and synthetic fixtures. **No test performs a live scan,
contacts an external host, or sends an attack payload to a real system.**

> **Code coverage ≠ detection effectiveness.** These tests show that the code
> parses input, builds findings, serializes results, and handles errors
> correctly. They do **not** measure whether the scanner actually detects real
> vulnerabilities. Detection accuracy (precision/recall) must be evaluated
> separately against labelled, authorized lab targets and reported on its own.

## Line coverage before → after

| Module | Before | After | New test file |
|---|---|---|---|
| `modules/broken_access_control.py` | 18% | **64%** | `test_broken_access_control.py` |
| `modules/broken_auth_scanner.py` | 16% | **62%** | `test_broken_auth.py` |
| `modules/ssrf_scanner.py` | 21% | **91%** | `test_ssrf_scanner.py` |
| `modules/api_scanner.py` | 12% | **35%** | `test_api_scanner.py` |
| `modules/ai_scanner.py` | 14% | **38%** | `test_ai_scanner.py` |
| `modules/crawler.py` | 15% | **93%** | `test_crawler_module.py` |
| **Project total** | 42% | **55%** | 65 new tests (200 total) |

## What was tested (per module)

- **BAC** — `_body_hash` determinism; `_matches_baseline` SPA/404 fingerprint
  logic; IDOR integer-input validation and finding structure; path-traversal
  signature detection; `scan_url_params` routing by parameter name; verb-tampering
  restricted-resource guard; connection-error handling; JSON serialization.
- **Authentication** — JWT header/claim parsing (`alg=none`, HS256 confusion,
  missing `exp`), malformed/undecodable token handling, login-endpoint discovery,
  JWT-in-cookie inspection, and no-lockout result formatting (with `time.sleep`
  patched). Synthetic non-secret tokens only.
- **SSRF** — probe-list selection (default vs `custom_payloads` override),
  signature-match finding structure/serialization, clean-response negative case,
  baseline + probe timeout/connection-error handling, `scan` parameter routing,
  `scan_url_params` dedup, header-injection signature detection.
- **API** — CORS logic (wildcard+credentials = critical; reflected origin with /
  without credentials), verbose-error signature detection, endpoint discovery and
  content-type/size gating, connection-error handling, serialization.
- **AI** — endpoint discovery by response signature, `_send_ai_prompt` request-
  format fallback (OpenAI → simple → GET) and response parsing, header-based
  model-disclosure detection, error handling, serialization.
- **Crawler** — same-origin scope enforcement, fragment stripping, duplicate
  collapsing, HTML form/link parsing from fixtures, content-type gating,
  `max_pages` limit, connection-error robustness, URL-parameter extraction.

## Functions deliberately NOT unit-tested, and why

These are the *active probe* methods. Asserting on their behavior would mean
driving the attack-generation / payload-submission paths, which is outside the
agreed scope (software quality only, no offensive-capability work). Their
supporting logic — discovery, parsing, result formatting, error handling — **is**
covered above, which is why `api_scanner` and `ai_scanner` remain lower.

| Module | Excluded function(s) | Reason |
|---|---|---|
| BAC | `_check_forced_browsing`, `scan` | Bulk live-probe loops over ~50 sensitive paths; the decision helper `_matches_baseline` is tested instead. |
| Auth | `_test_default_credentials`, `_check_password_reset`, `scan` | Submit credential pairs / probe reset endpoints (operational auth testing). |
| SSRF | `scan` full orchestration | Drives probe submission end-to-end; individual probe/signature logic is tested directly. |
| API | `_test_api1_bola`, `_test_api2_broken_auth`, `_test_api4_rate_limiting`, `_test_api5_bfla`, `_test_api9_inventory` | Object-ID enumeration, auth-bypass, request flooding, function-level-auth probing. |
| AI | `_test_llm01`…`_test_llm10` | Send prompt-injection / model-DoS / disclosure payloads. |

## Not testable — function does not exist

The request listed **sitemap.xml and robots.txt parsing** for the crawler.
`modules/crawler.py` does **not** implement these, so there is nothing to unit-test.
This is noted as a Phase 2 feature candidate, not a coverage gap in existing code.

## Running

```bash
pip install -r requirements-dev.txt
pytest --cov                 # coverage config is in pyproject.toml
```

## Phase 7 — automation & ingestion test coverage

New suites (mocked / fixtures only, no network):

- `test_phase7_ingest_dedup.py` — SARIF + native JSON import, malformed rejection,
  suspected/imported invariants, basename-only provenance, sorted `sources`,
  idempotent re-import, native-occurrence preservation, deterministic serialization.
- `test_phase7_delta.py` — new/resolved/unchanged/severity/verification deltas,
  URL-normalised matching, empty-previous, deterministic ordering, repeat-run stability.
- `test_phase7_automation.py` — profile validation (authz/scope/modules/limits/formats,
  forbidden execution keys), atomic state ledger + corrupt recovery + no-absolute-paths,
  runner scope enforcement, bounded scheduler (interval parse, max-runs cap, cancellation,
  stop-on-config-failure, worst-exit-code).
- `test_phase7_cli.py` — flag parsing, `--url` optional with `--automation`, bad profile → exit 2,
  `--schedule` without `--schedule-max-runs` → exit 2.

### Phase 7 — follow-up confirmation tests

Three review items, each turned into an explicit regression test (no network):

- **Delta detects a verification-status change across runs** (`test_phase7_delta_promote.py`).
  End-to-end: run 1 imports a `suspected` finding (heuristic only); run 2 re-runs the
  same input with `--llm-promote` and a *stubbed* LLM provider that returns a
  high-confidence `true_positive`, so the real promotion path flips the finding to
  `confirmed`. The delta of run 2 vs. run 1 must report it as `verification_changed`
  (count 1), never `unchanged`. This makes the paper's heuristic-only vs. +promotion
  comparison automatic instead of a manual two-report diff.
- **A profile with no `target` is rejected by the validator** — `test_missing_target_rejected`
  (loader level, asserts a target-specific message) and `test_automation_missing_target_returns_2`
  (CLI level, exit 2 with the rejection logged to stderr).
- **The schedule reports the worst exit code across runs, not the last** —
  `test_schedule_reports_worst_exit_code_not_last` (sequence `[1, 0]` → aggregate 1)
  and `test_run_automation_returns_worst_exit_code` (exercises `main.run_automation`'s
  aggregation, clean final run does not mask an earlier failure).

## Phase 9 — rate-limit detection & network management

All deterministic (injected `sleep_fn`/`clock`); HTTP is mocked with `responses`; no
live network. 48 tests across five suites:

- `test_phase9_rate_limit.py` — Retry-After parsing (seconds, HTTP-date/UTC, past-date
  clamp, invalid, excessive→bounded); deterministic bounded backoff; detector classification
  (429/403/503/200, explicit Retry-After, transport exceptions); the manager — honour
  Retry-After once, backoff growth, per-host isolation, pause after max-retries, authorized
  resume, no silent resume, cancel, max-wait→pause (never over-wait), 503≠backoff, 403
  escalation, **event redaction** (only safe keys), bounded ledger with full count, thread
  safety, disabled no-op.
- `test_phase9_network_monitor.py` — latency averaging, timeout/reset counting, recovery
  flag, deterministic host ordering, thread safety.
- `test_phase9_integration.py` — the session guard observes real (mocked) requests with
  **zero extra requests**, records a 429 as confirmed with its Retry-After, applies the
  polite delay, shares a host **pause across cloned sessions** (threads) and refuses to send,
  treats timeouts/resets as network events (never findings), and resumes after authorization.
- `test_phase9_reporting.py` — the `network` block flows into JSON/HTML/Markdown and a SARIF
  run `properties.rateLimit` that **still validates against the structural schema**; reports
  without rate-limit activity are unchanged (backward compatible); no secret-shaped keys leak.
- `test_phase9_cli.py` — flag parsing/defaults; `run_scan` wires the `network` block into the
  report; disabling `rate_limit` in config removes the block.

**Not covered (out of scope, deliberately absent):** there are no tests for IP/MAC/proxy
rotation or block-bypass because no such functionality exists — AWPTF records and pauses on a
block and requires an authorized resume.
