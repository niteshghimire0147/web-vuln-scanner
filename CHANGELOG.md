# Changelog

All notable changes to this project will be documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Fixed
- **Docker image** now copies `compliance/` into the image (after `agentic/`). `main.py` imports
  `compliance`, so the container previously crashed with `No module named 'compliance'`.
- **Packaging:** `pip install .` failed with `No module named 'agentic'`; `agentic*` is now in the
  setuptools package list. `requires-python` is raised to `>=3.10` and the mypy `python_version` to
  `3.10`, matching the 3.10–3.13 CI matrix and the README.
- **False positive:** `/.well-known/security.txt` is public by design (RFC 9116) and is no longer
  reported as a `Sensitive File Exposed` finding (added to the info module's path exclusions).
- **Flaky test:** the byte-identical SARIF test now tolerates two runs that finish in the same
  second (identical `endTimeUtc`), accepting either no field differences or only `endTimeUtc`.

### Changed
- **Account-lockout safety:** the `auth` module's default number of credential pairs tried per
  login URL is back to **8** (it had risen to 20), which can lock real user accounts. It is now
  configurable via `auth.max_credential_tests` in `config.yaml` (raise it only against systems you
  control or with authorization that accepts the lockout risk; `0` skips the default-credential
  attempts entirely, and a missing, non-numeric or negative value falls back to 8).

## [2.1.3] - 2026-12-26

Correctness and safety release from a line-by-line review of v2.1.2. No new modules or flags.
Precision and recall have not been re-measured on DVWA or a production site.

### Security (what the scanner does to a target)
- **No state-changing requests to admin paths.** The API5 check sent real `POST`, `PUT`, `DELETE`
  and `PATCH` requests to paths such as `/api/users/delete`. It now sends `GET` only and lists the
  methods the server advertises. Verb-tampering checks use safe override values only.
- **Scope.** Forms that post to another origin, logout forms, and pages reached through an
  off-origin redirect are no longer collected or tested.
- **Cookies** given with `--cookie` are bound to the target host. They had no domain, so a redirect
  to another host carried the operator's session with it.
- **The anonymous API2 request** now goes through `--proxy`, the TLS settings and the rate-limit
  guard, which it bypassed.
- **Secrets.** Evidence for a secret found in a page no longer holds any part of the value, and
  sensitive URL parameters are written as `REDACTED`, in the finding URL too.

### Fixed
- **Forms (SQLi, XSS):** hidden fields, submit buttons and checkboxes keep their values. SQLi put
  the payload in every field, including the anti-CSRF token, so protected forms were never tested.
- **SQLi:** time-based checks run in a default scan. They compare with a baseline, must repeat, and
  need a fast control request; hits are HIGH and `suspected`. Generic error words are gone. 12
  payloads are tried per target instead of 5 or 6.
- **Path traversal:** evidence is file content that the normal page lacks. The words `localhost`,
  `HTTP_HOST` and `DOCUMENT_ROOT` used to count, which made DVWA's `/instructions.php` a false
  CRITICAL finding at every level. Pre-encoded payloads are no longer encoded twice.
- **IDOR:** tries neighbouring IDs and ignores parameters without effect and "not found" pages.
- **Verb tampering** was never called; it now runs on paths that answer 403 or 405.
- **SSRF:** a probe URL echoed by the page is not evidence, signatures are compared with a baseline,
  and a connection-error message is MEDIUM ("Potential"). The matching attack-chain rule no longer
  accepts the echoed metadata host name.
- **Authentication:** default credentials go through the real login form (field names, hidden
  values, action) in a fresh session. CRITICAL needs a log-out control that a failed login lacks.
  Common HMAC secrets are tested offline against JWTs already seen. Session-token entropy, listed
  but never implemented, is checked. An HS256 token alone is INFORMATIONAL.
- **API:** the unauthenticated-endpoint finding is HIGH only when the same data comes back without
  credentials, otherwise LOW and `suspected`. Verbose-error patterns match real stack traces.
- **AI:** model-theft, supply-chain and plugin checks need model configuration keys, model files or
  tool definitions, not any large 200 response. Model files are not downloaded. The model-DoS time
  covers one request.
- **Headers:** `X-AspNet-Version` and `X-AspNetMvc-Version` were never matched (header case).
- **Info disclosure:** lower-case doctypes are recognised; `/server-status`, `/server-info` and
  `/console` are validated by content.
- **Crawler:** links resolve against the redirected URL; `exit` matches only a whole path segment.
- **Rate limits:** backoff resets after a normal response. One 429 used to slow the whole scan.
- **`--delay`** is honoured by the header, info, SQLi and XSS modules.
- **CLI:** verbose module output goes to stderr. An unknown module exits with 2. `config.yaml`
  supplies the defaults for `scan.*` and the module switches, as its header always said.
- **Reports:** `|` and line breaks no longer break Markdown tables; the ledger records the real
  start time.

### Removed
- The unused legacy engine: `core/auth.py`, `crawler.py`, `report.py`, `utils.py`, `target.py`,
  `endpoint_manager.py` and the `ScannerEngine` class. The CLI never called them.
- Unused `config.yaml` keys: `output.*`, `user_agent`, `false_positive.error_keywords`.

### Changed
- `scan.threads` in `config.yaml` is 4 (it said 10, but the value was never read).

### Tests
- `tests/test_v213_regressions.py`, including an end-to-end scan of a local server. Six tests that
  encoded the old behaviour were updated or removed. Suite: 526 passed, 1 skipped.

## [2.1.2] - 2026-12-21

Precision release. A scan of the author's own production site (a Laravel shop behind
Cloudflare) produced about 30 false positives and 3 invalid attack chains. Detection logic is
tightened so those patterns are no longer reported. No new attack payloads, modules or flags; the
only new requests are cheap baselines (a random sibling path, the homepage, a neutral "Hello"
prompt) used to tell a real hit from a catch-all response.

### Fixed
- **XSS:** a finding now requires the exact payload reflected verbatim (unencoded). An encoded
  reflection, or the bare marker alone, is no longer XSS. The old "script context" check fired on
  any page that had a `<script>` tag. Findings carry a public `reflection_excerpt`.
- **False-positive filter:** XSS is confirmed only when the payload itself is unencoded (the
  `reflection_excerpt` is checked first, so reflections past the 64 KB body cap count). Unrelated
  `<script>` tags no longer confirm a finding, and encoded text elsewhere on the page no longer
  vetoes one.
- **API scanner:** soft-404 detection (JSON "not found"/"Invalid Route" envelopes served with
  HTTP 200, catch-all routes matching a random path, URLs that return the homepage) applies to
  discovery, BOLA, BFLA, rate-limit and shadow-version checks. Discovery and the rate-limit check
  require an API content type. BOLA also requires the two objects to differ, and BFLA skips login
  pages. API-doc detection uses specific fingerprints: an OpenAPI spec key, a doc-UI marker, or
  XML with a WSDL `definitions` root. The generic words "schema" and "authorize" are gone.
- **Info disclosure:** a 403 on a sensitive path is reported only when a random sibling with the
  same shape (directory, leading dot, extension) is not also 403, so blanket deny rules are
  ignored. Verbose-error signatures match real runtime formats (`... in file.php on line N`,
  `ORA-NNNNN`, `mysql_*()`), not bare words like "Warning: ". sitemap.xml is no longer reported.
  robots.txt is reported (INFORMATIONAL) only when its Disallow rules name sensitive-looking paths.
- **Cookies:** CSRF double-submit cookies (XSRF-TOKEN, csrftoken, ...) are exempt from the
  HttpOnly check only. Secure and SameSite still apply.
- **Headers:** HSTS is checked only on HTTPS targets, at MEDIUM. Missing HSTS from the header and
  crypto modules merges into one finding (shared title). The `Server` header is reported only when
  it carries a version number.
- **AI scanner:** an endpoint counts as AI only when it returns AI-shaped JSON (`choices`,
  `generated_text`, `finish_reason`, `*_tokens`, `embedding`) or a 405 on an AI-specific path.
  Ordinary HTML pages and generic paths like `/search` no longer qualify. Full HTML documents are
  not treated as model replies. LLM01/LLM06 match only the reply text and ignore words the
  endpoint also returns for a neutral prompt. Besides removing false positives, this sharply cuts
  AI-module run time on non-AI sites (it was 28 minutes on the site above).
- **Attack chains:** XSS chains ignore XSS findings the filter downgraded to `suspected`. Session
  hijacking needs a missing-HttpOnly cookie that is not a CSRF token. "Stored XSS" needs a
  stored/persistent XSS finding. The cleartext-transport chain no longer matches the bare word
  "http" (which hit any "HTTP 200" in evidence) and needs a cookie missing its Secure flag.

### Security
- **Cookie values are no longer written into reports.** The cookie-flag check put the full
  `Set-Cookie` header in its evidence, so a report could carry a usable session cookie. This is
  especially risky on authenticated scans of frameworks that re-issue the session on every
  response. Evidence now keeps the cookie name and attributes only (`name=<redacted>; path=/`).

### Tests
- 45 regression tests built from the real responses (soft-404 JSON body, homepage HTML, Apache
  403, encoded reflections, 64 KB truncation, shop search page). Several tests that encoded the
  old behaviour (a bare marker counted as XSS, HSTS on plain HTTP) were updated.
  Suite: 471 passed, 1 skipped.

## [2.1.1] - 2026-12-12

Narrow bug-fix release. Two behavioural defects found during the DVWA laboratory evaluation
of v2.1.0 are fixed so the released scanner actually exercises its injection-detection
capability on authenticated targets. No new flags, modules, or detection-logic changes.

### Fixed
- **Crawler no longer follows logout paths.** The crawler skips same-origin URLs whose path
  (or a query-parameter *name*) matches `logout`, `log-out`, `logoff`, `signout`, `sign-out`,
  `session/destroy` or `exit` (case-insensitive); a token appearing only in a parameter *value*
  (e.g. `/search?q=logout`) is still followed. Previously the crawler followed `logout.php` and
  de-authenticated its own session before the endpoint-level modules (sqli/xss/bac/ssrf) ran, so
  authenticated endpoints were never tested. Skips are logged once per URL to stderr at `-v`.
- **Auto-pause no longer triggers on 403.** The rate-limit manager auto-pauses a host only on a
  genuine server rate-limit signal — HTTP 429, or HTTP 503 with a `Retry-After` header. HTTP
  403/401, a bare 503, a `Retry-After` on any other status, and repeated timeouts no longer
  pause (403 is the expected response to probing `/admin`, `/.env`, `/.git`, …). A `Retry-After`
  on any response is still honoured as a backoff hint. Previously 4× 403 paused the host, which
  starved the crawler and made `bac` results unreliable.

Tests: +4 (two crawler, two rate-limit) — suite 421 → 425 passing. Only `modules/crawler.py` and
`core/rate_limit_manager.py` changed (plus version/CHANGELOG/tests). v2.1.0 tag is untouched.

## [2.1.0] - 2026-12-11

AWPTF v2.1.0 upgrades the v2.0.0 scanner, across nine independently reviewed phases, into an
evidence-based assessment framework with deterministic reporting, standardized output, optional
AI-assisted review, external report ingestion and responsible rate-limit management. It remains
independently developed — no wrapper around another scanner, no external scanner dependency.

**Release summary**
- Response-context capture feeding the false-positive verification pipeline (Phase 1).
- Verification-status taxonomy — `confirmed` / `suspected` / `unverified`, each with a reason (Phase 2).
- Existing-response evidence capture wired across six modules (Phase 2.1).
- Per-module evidence classification of captured responses (Phase 2.2).
- Evidence-based attack-chain correlation with per-step predicates and confirmed-step gating (Phase 4).
- Optional advisory LLM verification and opt-in LLM promotion — both off by default (Phases 5, 6.5).
- Native SARIF 2.1.0 reporting (Phase 6).
- Native declarative automation profiles (data-only), bounded scheduling and delta reporting (Phase 7).
- External SARIF and native-JSON ingestion with finding provenance and idempotent deduplication (Phase 7).
- Native rate-limit detection, Retry-After handling (seconds + HTTP-date), bounded exponential backoff,
  network monitoring, and automatic scan pausing with authorized resume (Phase 9).

Deterministic findings output, the stdout-silent/stderr-logging contract, the output directory and
report filenames, the exit-code contract, and all existing CLI flags are preserved; new flags are
additive. **By design there is no IP/MAC/proxy rotation or block-bypass functionality.** Tests: 421
passing, 1 skipped.

**Known limitations**
- SARIF output is validated against a documented **structural subset** of SARIF 2.1.0. Full
  official-schema validation is a skipped test that runs only once
  `tests/fixtures/sarif-2.1.0.official.schema.json` is provided; the subset is never presented as
  complete official compliance.
- Rate-limit activity is runtime **diagnostics** in the report's `network` block — it is not a finding,
  carries no `verification_status`, and does not participate in `--delta`.
- Authorized resume is a programmatic API (`RateLimitManager.authorize_resume`); this release adds no
  CLI resume flag or prompt, so within a single CLI run a paused host stays paused for that run.
- The legacy `core/` components (`ScannerEngine`, `EndpointManager`, `core/crawler.py`,
  `core/report.py`, `core/auth.py`) remain unused by `main.py`; the live execution path is `run_jobs`.
- Detection effectiveness (precision/recall) is not measured by the test suite and must be evaluated
  separately against labelled, authorized lab targets. The synthetic per-module distribution below is a
  regression fixture, not a research result.

### Added (2.1.0)
- **Phase 1 — response capture & false-positive pipeline.** `ScannerBase.attach_response_context()`
  captures status/allowlisted headers/body-excerpt/payload on SQLi and XSS findings; the FP stage runs
  after collection and labels them from the response body, downgrading unconfirmable candidates to
  `suspected` instead of dropping them. Internal `_`-prefixed fields are stripped before reporting.
  Config: `false_positive.response_body_max_bytes`, `excerpt_max_chars`.
- **Phase 2 — verification-status taxonomy.** Every finding carries `verification_status`
  (`confirmed`/`suspected`/`unverified`), `verification_reason` and `source`. `core/verification.py`
  marks deterministic modules (`headers`, `crypto`) confirmed, preserves FP labels, and leaves the rest
  `unverified` with a reason. Surfaced in HTML (badge + legend), Markdown (column + summary table), JSON
  (fields), and the stderr summary (`Confirmed N · Suspected M · Unverified K`). No new probes added.
- **Phase 2.1 — existing-response evidence capture.** `broken_access_control`, `ssrf_scanner`,
  `broken_auth_scanner`, `api_scanner`, `ai_scanner` and `info_disclosure` now attach the HTTP response
  they already hold (status, allowlisted headers, body excerpt) to each finding via
  `attach_response_context`. Evidence capture only — no new requests, probes or detection changes, and
  classification is unchanged (these findings remain `unverified`; capture enables Phase 4 predicates and
  richer reports). Findings built from derived strings (AI prompt replies, decoded JWTs) have no response
  object and are left as-is.
- **Phase 4 — evidence-based attack-chain correlation.** `core/attack_chain.py` adds
  `EvidencePredicate` (field, substring/regex match, case sensitivity, negation) and two `ChainRule`
  fields: `step_predicates` (per-step evidence conditions) and `require_confirmed_steps` (steps whose
  finding must be `verification_status == "confirmed"`). A positive predicate is never satisfied by
  missing evidence; negated predicates require absence. Emitted chains gain an additive `evidence`
  explanation (title/url/verification_status per contributing finding). Rules without predicates behave
  exactly as before. The SSRF→cloud-metadata rule now requires real metadata content in the captured
  body, and the SQLi→auth-bypass rule requires a confirmed SQLi step.
- **Phase 2.2 — per-module evidence classification.** `core/verification.py` adds classifiers for the
  six modules that previously stayed `unverified` (`bac`, `ssrf`, `auth`, `api`, `ai`, `info`), applying
  the Phase 2 table to the evidence captured in Phase 2.1. Classification only — no new requests or
  probes; each classifier reads recorded fields (title/CWE/captured response). Two `confirmed` criteria
  that would require new detection are carved out and kept `suspected` with a stated reason: BAC
  non-traversal (needs sensitive-content-marker extraction) and API BOLA (needs multi-role / a second
  identity). FP-set and deterministic statuses are preserved.

  Representative per-module distribution (synthetic corpus; no live DVWA in CI), confirmed / suspected / unverified:

  | module  | confirmed | suspected | unverified |
  |---------|-----------|-----------|------------|
  | headers | 2 | 0 | 0 |
  | crypto  | 2 | 0 | 0 |
  | sqli    | 1 | 1 | 0 |
  | xss     | 1 | 1 | 0 |
  | bac     | 1 | 3 | 0 |
  | ssrf    | 2 | 1 | 0 |
  | auth    | 1 | 4 | 0 |
  | api     | 4 | 2 | 0 |
  | ai      | 5 | 2 | 0 |

  Reading: `bac` and `auth` skew to `suspected` by design — their findings are divergence/indicator-based
  and genuinely hard to confirm from a single response — whereas `api`/`ai` confirm where the response
  directly shows the issue. The distribution is reported per module, not as an aggregate.

  This synthetic corpus is a **regression fixture** that locks in classifier behaviour; it is not a
  research result. The paper's evaluation will report per-module counts from live scans against a
  known-vulnerable fixture, run separately.
- **Phase 5 — optional advisory LLM finding verification (`core/llm_verifier.py`).** Off by default;
  enable with `--llm-verify` or `llm_verify.enabled`. Reviews `suspected`/`unverified` findings via a
  user-configured OpenAI-compatible endpoint (`base_url` + API-key env var; no key in config/source) and
  records advisory fields (`llm_verdict`, `llm_confidence`, `llm_reasoning`, `llm_model`,
  `llm_review_timestamp`). It is **not authoritative**: it never changes `verification_status` /
  `verification_reason`, never promotes to confirmed, never deletes false positives, never creates chains.
  No mandatory LLM SDK (HTTP via the existing `requests`, imported lazily and injectable for tests); zero
  calls and no provider import when disabled. Before sending it removes headers/cookies/credentials,
  scrubs secret-shaped content, truncates the excerpt and never sends the full body; evidence is framed as
  untrusted data. Provider/validation errors are logged and skipped, never failing the scan. CLI
  `--llm-verify`; config block under `llm_verify`. 24 tests. Suite 264 -> 288.
- **Phase 6 — native SARIF 2.1.0 reporting (`reporter/sarif_reporter.py`).** `--sarif` writes
  `output/<name>.sarif`: a single-run log with one `reportingDescriptor` per rule id, results mapping
  severity → level (error/warning/note), and `properties` carrying CVSS, CWE, OWASP, MITRE,
  verification status/reason, source and any advisory LLM fields. Findings are URL-level, so no source
  `region` / line numbers are invented. Validated in tests against a vendored SARIF 2.1.0 structural
  schema (`tests/fixtures/sarif-2.1.0.structural.schema.json`, a faithful subset of the official
  requirements). SARIF generation does not mutate the data other reporters consume and does not change
  HTML/JSON/Markdown output. README adds a `github/codeql-action/upload-sarif` snippet. 11 tests.
  Suite 288 -> 299.
- **LLM promotion mode (opt-in, default off).** `--llm-promote` / `llm_verify.promote` lets a
  high-confidence advisory verdict change the authoritative status (`true_positive`≥0.7 → `confirmed`;
  `false_positive`≥0.7 → `false_positive: true`), recording `verification_status_before_llm` and
  `llm_promoted` for audit. Advisory-only remains the default so the deterministic taxonomy stays
  reproducible; both conditions are directly comparable. +7 tests (suite 306, 1 skipped).
- Renamed the finding `source` default `scanner` → `native` (external-import sources will be distinct;
  Phase 7 dedup depends on it). `cvss.source` (preset provenance) is unrelated and unchanged.
- SARIF: `endTimeUtc` now emits a UTC `Z` timestamp; added an official-schema validation test
  (`tests/test_phase6_sarif.py::test_sarif_validates_against_official_schema`) that runs once
  `tests/fixtures/sarif-2.1.0.official.schema.json` is present. Until then, validation is against the
  **structural subset** only — this limitation stays explicit.
- **Phase 7 — native automation & external report ingestion.** New `automation/` package
  (`profile_loader`, `state`, `runner`, `scheduler`, `execution_history`) and `ingest/` package
  (`validation`, `normalization`, `sarif_importer`, `native_json_importer`, `external_import`), plus
  `core/delta.py`. CLI: `--automation`, `--schedule`, `--schedule-max-runs`, `--delta`,
  `--import-report` (repeatable). All additive; default CLI behaviour unchanged.
  - **Automation profiles** are declarative data only (`yaml.safe_load`, every value validated, any
    execution-shaped key such as `on_complete`/`command`/`webhook` rejected). Require explicit
    authorization and in-scope target; modules validated against the real registry; thread/delay/page
    limits bounded.
  - **Scheduling** is opt-in and bounded — `--schedule` requires `--schedule-max-runs` (hard-capped in
    code); scope re-checked each run; clean cancellation; stops on config failure.
  - **State ledger** `output/.automation/state.json`: atomic writes, corrupt-file recovery, relative
    report refs only (no absolute paths/secrets), per (profile, normalized target).
  - **Delta** (`--delta`) diffs against the previous completed run from the ledger with no extra target
    requests; deterministic ordering; new/resolved/unchanged/severity-changed/verification-changed.
  - **Ingestion** (`--import-report`) accepts SARIF 2.1.0 and AWPTF native JSON; imported findings →
    `source=imported`, `verification_status=suspected` (never auto-confirmed), basename-only provenance.
    Dedup fingerprint `(type, normalized_url, parameter)` with a **sorted** `sources` list; imports are
    idempotent (no occurrence inflation) while native repeats still increment `occurrences`; native
    evidence wins on merge. SARIF export now carries canonical `type`/`parameter` in properties so a
    re-import matches its native finding.
  - **Exit codes** 0/1/2 (2 = authorization/config/import failure); scheduling returns the worst code.
  - +62 tests (suite 306 → 368, 1 skipped). SARIF ingestion uses the documented structural subset
    until the official schema is vendored.
  - **Phase 7 follow-up (+5 tests, suite 368 → 373):** test-only hardening for three review items —
    `--delta` reports an `--llm-promote` suspected→confirmed change as `verification_changed` end-to-end
    (stubbed provider, no network); a profile missing `target` is rejected by the validator and exits 2;
    the schedule's returned exit code is the worst across runs, not the last. No behaviour change.
- **Phase 9 — native rate-limit detection & network management.** New `core/rate_limit_manager.py`,
  `core/network_monitor.py` and `modules/rate_limit_detector.py`. AWPTF observes the responses the
  authorized assessment already produces and backs off politely; it is **not** an evasion feature — there
  is **no IP/MAC/proxy rotation** and no block bypass. A blocked host is recorded, paused and surfaced for
  an authorized decision.
  - **Detection (passive, no extra requests):** the detector classifies each already-received response —
    `429` = confirmed rate-limit; an explicit `Retry-After` = confirmed server-requested restriction;
    `403` alone = *suspected* blocking (not auto-confirmed); `503` alone = service error (not throttling);
    connection reset / repeated timeouts = network events, never vulnerabilities.
  - **Retry-After parsing** supports delay-seconds and HTTP-date (UTC); past dates clamp to 0, invalid
    values are rejected, and an absurd value is bounded. If a required wait exceeds the configured window
    the host is **paused** (the restriction is never ignored to resume early).
  - **Per-host manager:** thread-safe shared state so every concurrent module honours one host's backoff/
    pause; deterministic bounded exponential backoff; configurable polite delay; auto-pause after repeated
    blocking; explicit **authorized resume** (never silent); cancellation; a bounded, **redacted** event
    ledger (no headers/cookies/auth/tokens/bodies ever stored).
  - **Integration without touching modules:** a session-level guard wraps `session.request`, re-installed
    on each `clone_session` clone sharing one manager/monitor, so all threads coordinate. `run_jobs`
    tags events with the owning module.
  - **Network monitor:** per-host request/latency/timeout/reset/recovery aggregation, kept strictly
    separate from findings.
  - **Reporting:** an additive `network` block in JSON; a *Network & Rate-Limit* section in HTML/Markdown
    (clearly labelled diagnostics, not vulnerabilities); a SARIF run-level `properties.rateLimit` (still
    validates against the structural schema). Reports without rate-limit activity are unchanged.
  - **Config** `rate_limit` block (enabled, delay, backoff factor, max backoff/wait/retries/events,
    respect_retry_after, auto_pause, require_authorized_resume), all bounds-validated; CLI
    `--rate-limit-delay` / `--rate-limit-max-wait` / `--rate-limit-max-events` (additive; defaults keep
    existing timing — a clean scan adds no latency and no events). **Deliberately omitted:** `--rotate-ip`,
    `--rotate-mac`, `--proxy-pool`, `--rotate-on-block` and any identity rotation / block bypass.
  - +48 tests (suite 373 → 421, 1 skipped). bandit: no high-severity; flake8 E9/F clean.

### Fixed
- **CVSS scoring and attack-chain correlation now run.** `main.py` passes all findings through
  `core.result_collector.ResultCollector` (dedup + CVSS v3.1) and `core.attack_chain.AttackChainEngine`;
  previously the `core/` layer was never called. Reports (HTML/JSON/Markdown) now include CVSS
  score/vector per finding, a summary block and an Attack Chains section.
- **CVSS preset selection** is CWE-first, then ordered title keywords, then a severity-based fallback.
  Previously every "header" finding got the HSTS score and every title containing "api" got the BOLA
  score. Each score records its `preset` and `source` (`cwe` / `keyword` / `severity`).
- **ResultCollector** keeps module-specific fields (`title`, `url`, `mitre`, ...) instead of dropping them.
- **Attack-chain false positives.** Keywords now match on word boundaries ("ai" no longer matches
  "contains"), rules match title/type/evidence/CWE/OWASP rather than generic description prose, and each
  step of a chain must come from a different finding. A plain static page previously produced a
  Critical "AI Prompt Injection" chain.
- **MITRE mapping.** SSRF, IDOR, JWT, API and LLM findings were all mapped to "Information Disclosure".
  Added SSRF (T1190), cleartext transport (T1040) and LLM prompt injection (MITRE ATLAS AML.T0051);
  unmapped findings are left without a technique instead of a wrong one.
- **HTML report XSS.** All finding values are now HTML-escaped, non-http(s) links are dropped and the
  report carries a restrictive CSP. Previously captured payloads in evidence executed when the report
  was opened.
- **Cookie CWE IDs.** Missing HttpOnly is CWE-1004 and missing SameSite is CWE-1275 (all were CWE-614);
  flags are parsed from cookie attributes only, so a cookie *named* `secure_*` no longer hides a
  missing Secure flag.
- Report footers show the real scanner version (HTML said v1.0); removed deprecated `datetime.utcnow()`.

### Changed
- **TLS certificate verification is on by default.** Use `-k` / `--insecure` to disable it
  (e.g. self-signed lab certificates). The API scanner now follows the session setting.

### Added
- **Concurrent module execution.** `core.scanner_engine.run_jobs()` runs modules in parallel
  (`--threads`, default 4, max 16) with one cloned session per job. A module that raises is reported in
  `summary.module_errors` and the scan continues (previously one exception aborted the whole scan).
  Results merge in job order, so output is identical for any thread count.
- **Deduplication:** URLs are normalised (scheme/host case, default ports, fragment, trailing slash,
  query order) before fingerprinting; duplicates increment `occurrences`; a higher-severity duplicate
  replaces the stored finding; output ordering is deterministic.
- Report summary includes `module_stats` (findings + seconds per module) and `raw_findings`.
- `pyproject.toml` (packaging, `web-vuln-scanner` entry point, pytest/coverage/bandit/mypy config).
- `Dockerfile` (non-root) and `.dockerignore`.
- `.github/workflows/ci.yml`: tests on Python 3.9–3.13 with coverage, bandit, Docker build + smoke test.
- Tests: `test_post_processing.py`, `test_attack_chain.py`, `test_engine_and_dedup.py` (70 tests; suite now 135).
- Software-quality unit tests for the six previously-untested scanner modules
  (`broken_access_control`, `broken_auth_scanner`, `ssrf_scanner`, `api_scanner`,
  `ai_scanner`, `crawler`) — 65 tests, all using mocked HTTP and synthetic
  fixtures with no live scanning. Suite now 200. Coverage of these modules rose
  from 12–21% to 35–93% (project total 42% → 55%). Scope, method-by-method
  exclusions, and the coverage-vs-effectiveness caveat are documented in
  `tests/MODULE_TEST_PLAN.md`.

### Fixed (engine)
- `core.scanner_engine._eps_to_url_params()` returned `{url, params}` but modules read `param_name`,
  so URL-parameter testing through `ScannerEngine` silently never ran.

### Documentation
- README corrected to match the implementation: removed four OWASP modules that do not exist, marked
  unimplemented API/LLM checks, fixed the pipeline diagram and MITRE table, documented that the CLI does
  not feed response bodies to the FP filter, removed references to the missing `examples/` directory.

## [2.0.0] - 2026-04-26

### Added
- **Broken Access Control scanner** (A01:2021) - IDOR, path traversal, forced browsing, HTTP verb tampering
- **Cryptographic Failures scanner** (A02:2021) - HTTP transmission, cookie flags, HSTS validation, credential leakage
- **Broken Authentication scanner** (A07:2021) - Default credentials, account lockout bypass, JWT misconfiguration
- **SSRF scanner** (A10:2021) - Cloud metadata endpoints, loopback injection, header-based SSRF
- **API Security scanner** (API Top 10 2023) - BOLA, broken auth, rate limiting, CORS, shadow API versioning
- **AI/LLM Security scanner** (AI Top 10 2025) - Prompt injection, insecure output handling, model theft, supply chain
- **MITRE ATT&CK mapping** for all findings with technique IDs and tactic classification
- **False-positive filter** with configurable thresholds for SQL error matching and XSS reflection validation
- **YAML configuration** (`config.yaml`) for scan parameters, module selection, and output settings
- **Structured logging** with configurable verbosity via `utils/logger.py`
- **Markdown report format** alongside existing HTML and JSON
- **SECURITY.md** responsible disclosure policy
- **GitHub Issue Templates** for bug reports and feature requests

### Changed
- Expanded module count from 4 to 10 (full OWASP coverage)
- Improved crawler with configurable depth, max pages, and delay between requests
- Enhanced CLI with `--proxy`, `--header`, `--cookie`, `--delay`, `--max-pages` options
- Upgraded HTML report with severity color coding and structured finding cards

### Fixed
- Resolved merge conflicts from v1/v2 branch integration
- Fixed Unicode character encoding issues in CLI banner

## [1.0.0] - 2025-04-15

### Added
- Web crawler with same-origin policy enforcement, form extraction, URL parameter extraction
- Header auditor: 6 required headers + 4 dangerous info-leaking headers
- SQL injection scanner: error-based (20+ DB signatures) + time-based blind
- Reflected XSS scanner with 8 payload variants and unescaped reflection detection
- Information disclosure scanner: 25 sensitive paths + verbose error detection
- HTML report with inline SVG severity bar chart
- JSON and text report formats
- GitHub Actions CI workflow
- DVWA demo environment in `examples/`
