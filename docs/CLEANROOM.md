# Clean-room attestation

**Scope:** AWPTF v2.1.3 hybrid platform, Layer 2 (agentic plane) and Layer 3
(compliance), Phases 1–6 — `agentic/`, `core/scope.py`, the additive agentic
hooks in `main.py`, `automation/profile_loader.py`, `reporter/sarif_reporter.py`,
the `agentic:` block in `config.yaml` and the tests under `agentic/tests/`;
for Phase 5, `compliance/` (including `compliance/catalogs/*.yaml`), the
`compliance:` block in `config.yaml`, the additive `--compliance` wiring in
`main.py`, the additive compliance block in `reporter/*`, and the tests under
`compliance/tests/` and `tests/test_compliance_*.py`; and, for Phase 6,
`agentic/tools/browser_tool.py`, the `browser` gate class and its extractors in
`agentic/anti_hallucination.py`, the five `browser_*` keys in
`agentic/profile.py` / `config.yaml`, the `PHASE6_TOOLS` wiring in
`agentic/tool_registry.py` and `main.py`, `agentic/tests/test_browser_tool.py`,
the Phase 6 loopback e2e in `agentic/tests/test_agentic_e2e.py`, and
`tests/test_browser_byte_identical.py`.

**Third-party library (Phase 6) — imported, never vendored.** The `browser`
tool drives headless Chromium through **Playwright** (`playwright`, the Python
package and its Chromium build), an external open-source library distributed
under the Apache License 2.0. Playwright is **not** copied, modified or
vendored into this repository: it is an optional runtime dependency, imported
lazily at use time (`from playwright.sync_api import sync_playwright`), not
listed in `requirements.txt`, and its absence degrades gracefully
(`error="browser_not_installed"`, the run continues). No Playwright source,
test, example or documentation text is reproduced here. Everything the tool
*does* with it — the host-policy route handler, the WebSocket scope handler,
the cookie seeding, the extractors, the frozen secret and DOM-XSS tables, the
finding types and the gate verification — is original code written for this
project and listed below with its public origin where a pattern applies.

**Author:** the AWPTF implementation (this change set).
**Date:** 2026-12-28.
**Updated per phase:** Phase 1 — initial attestation; Phase 2 — extended to
cover the safety architecture (approval gate/queue, budget, evidence store,
coverage ledger, full-traffic capture, run records/replay, `agentic_usage`);
Phase 3 — extended to cover the orchestrator loop (LLM client, plan schema,
planner, anti-hallucination gate, executor, evaluator, orchestrator, replay
mode, CLI wiring); Phase 4 — extended to cover the read-only reconnaissance
plane: per-class gate extractors, the evidence-store `response.headers_scope`
marker, the planner `findings_by_module` view (4a), the `nmap` tool (4b-1), the
`subdomains` tool with its registered-domain scope exception (4b-2), the
`server_analysis` / `vuln_lookup` tools with bounded payload generation (4c) and
the registry / profile / CLI wiring with the loopback e2e and the
byte-identical check (4d); Phase 5 — extended to cover the compliance layer:
the data model, finding-kind vocabulary, catalog parser/validator, mapping
engine and report block (`compliance/`), the three built-in catalogs
(`compliance/catalogs/*.yaml`), the `--compliance` / `--compliance-catalog` CLI
and `config.yaml` `compliance:` block, and the additive compliance block in the
four reporters; Phase 6 — extended to cover the read-only Playwright `browser`
tool: `agentic/tools/browser_tool.py` (pre-flight, route and WebSocket
handlers, cookie seeding, the frozen `SECRET_PATTERNS` / `DOM_XSS_PATTERNS`
tables, the seven finding types), the `browser` gate class in
`agentic/anti_hallucination.py` (claim parsing + verbatim verification, the
secret-in-JS redacted-context rule), the registry / profile / CLI wiring, the
unit tests, the loopback e2e and the byte-identical check — with Playwright
itself an external Apache-2.0 dependency that is imported, not vendored.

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
| Requiring machine-checkable support before an automated claim is accepted (claims located verbatim in captured evidence) | `agentic/anti_hallucination.py` | general verification / grounded-claim checking practice in natural-language and security-tooling literature (a claim must be supported by the recorded evidence; the checker is deterministic) |
| Re-deriving authorisation at the enforcement point instead of trusting an upstream plan | `agentic/executor.py` | classic defence-in-depth / reference-monitor practice (check the capability at use, not only at request) |
| Marking target-derived text as untrusted data with explicit delimiters in a model prompt | `agentic/planner.py`, `agentic/evaluator.py` | prompt-injection mitigation guidance (OWASP Top 10 for LLM Applications, LLM01: delimiting and labelling untrusted input) |
| Cooperative cancellation by signal flag (finish the in-flight operation, then stop) | `agentic/orchestrator.py` | standard POSIX signal-handling / graceful-shutdown pattern |
| Schema-validated, retried model output (reject, feed the errors back once, then fail closed) | `agentic/planner.py`, `agentic/evaluator.py` | common structured-output validation pattern (schema validation with a bounded retry) |
| Gating every browser subresource request against the host policy before it is sent (request interception) | `agentic/tools/browser_tool.py` (`_Call.decide`, `_Call._on_route`) | standard egress-proxy / request-interception practice; `page.route` is a public API of the Apache-2.0 Playwright library (imported, not vendored) |
| Closing an out-of-scope WebSocket on creation | `agentic/tools/browser_tool.py` (`_Call._on_websocket`) | standard deny-by-default egress policy for WebSocket upgrades; `context.on("websocket")` is a public Playwright API |
| Reporting a detected secret's location while masking the value (`[REDACTED]` + surrounding context, never the credential) | `agentic/tools/browser_tool.py` (`_mask_secrets`, `_secret_context`) | standard secret-scanning redaction practice (report the finding, never echo the credential) |

## Provenance of the design document

`docs/AGENTIC_DESIGN.md` (Phase 0 baseline plus the approved §H amendments and
§G implementation notes) was written for this project from the operator's brief
and the public sources above. It is not derived from any vendor document.

## Verification

* All new code lives under `agentic/`, `core/scope.py` (created in Phase 1) and
  the additive hooks named at the top (`main.py`, `automation/profile_loader.py`,
  `reporter/sarif_reporter.py`, `config.yaml`); no existing deterministic-core
  file was reorganised and no report schema changed with `--agentic` off.
* Phase 3 adds the modules `agentic/llm_client.py`, `plan.py`, `planner.py`,
  `anti_hallucination.py`, `executor.py`, `evaluator.py`, `orchestrator.py`
  (all under `agentic/`) and the additive CLI wiring in `main.py`; the
  deterministic core (`core/verification.py`, `core/result_collector.py`,
  `core/scanner_engine.py`, `modules/`, `reporter/*`) is unchanged.
* Phase 4 (batches 4a, 4b-1, 4b-2, 4c) adds `agentic/tools/nmap_tool.py` (the
  read-only nmap tool: argv list, no shell, the frozen safe-category NSE
  allow-list, XML parsed with `xml.etree`), `agentic/tools/subdomain_tool.py`
  (the read-only subdomains tool: `subfinder` argv list or a pure-DNS fallback
  over a frozen 20-label list) with `agentic/domain_scope.py` (registered-domain
  derivation for the documented scope exception), `agentic/tools/
  server_analysis_tool.py` (one GET + a local banner/technology parse with a
  frozen 7-entry marker table), `agentic/tools/vuln_lookup_tool.py` (offline
  lookup in the operator-supplied local JSON database — no network code at all)
  and the bounded payload path in `agentic/tools/awptf_scan_tool.py`, plus the
  per-class gate extractors, the evidence-store `response.headers_scope` marker,
  the planner `findings_by_module` view and the registry / profile / CLI wiring
  (`agentic/tool_registry.py`, `agentic/profile.py`, `main.py`) — again under
  `agentic/`, `config.yaml` and the additive `main.py` hooks only; `modules/`,
  `core/verification.py`, `core/result_collector.py`, `core/scanner_engine.py`
  and `reporter/*` are unchanged. Nothing from nmap or subfinder (no source, NSE
  script library, subdomain wordlist or output corpus) is vendored: the tools
  run the operator's installed binaries and parse their output; the allow-list
  of script ids, the 20 fallback labels and the 7 technology markers are short
  lists of public names written for this project, not copied datasets. No CVE
  data is bundled: `vuln_lookup` reads only the operator's own database file.
* With `--agentic` off, the JSON and SARIF reports are byte-identical to the
  Phase 3 tag `v2.1.3-agentic-phase3` (`cc646f9`) after normalising wall-clock
  fields only — verified in 4d against a real
  `git worktree add --detach <tmp> v2.1.3-agentic-phase3` checkout (12 raw
  JSON leaves + 1 raw SARIF leaf differ, all wall-clock; 0 after normalisation;
  `agenticUsage` absent from both SARIF documents).
* The new modules and tests are original: unit tests use `pytest` + `responses`,
  scripted in-memory model clients and a local fixed HTTP target; the Phase 3
  end-to-end test runs a mock target and a mock OpenAI-compatible endpoint on
  127.0.0.1. No third-party test fixtures were copied.
* With `--agentic` off, the JSON and SARIF reports are byte-identical to the
  pre-Phase-3 commit `fdcebde` after normalising wall-clock fields only (checked
  against a read-only `git worktree` checkout of that commit —
  docs/AGENTIC.md §13.9).
* Dependencies are unchanged: the standard library, `requests`,
  `beautifulsoup4`, `PyYAML` (and `pytest`, `responses` for the tests).
* Phase 5 adds `compliance/__init__.py`, `data_model.py`, `finding_kinds.py`,
  `catalog.py`, `report_block.py`, `engine.py`, `compliance/catalogs/*.yaml`
  and `compliance/tests/`, plus the additive `--compliance` wiring in `main.py`,
  the `compliance:` block in `config.yaml` and the additive compliance block in
  `reporter/sarif_reporter.py`, `reporter/html_reporter.py` and
  `reporter/markdown_reporter.py`; `modules/`, `core/verification.py`,
  `core/result_collector.py`, `core/scanner_engine.py` and `agentic/` are
  unchanged. With `--compliance` off the JSON, SARIF, HTML and Markdown reports
  are byte-identical to the Phase 4 tag `v2.1.3-agentic-phase4` (`abc4e02`)
  after normalising wall-clock fields only — verified after 5c against a real
  `git worktree add --detach` checkout (13 raw JSON leaves + 1 SARIF leaf + one
  timestamp line each in HTML and Markdown differ; 0 after normalisation).
* **Phase 5 catalog content is originally authored.** No third-party compliance
  toolkit, mapping spreadsheet, template or dataset was copied. Control ids
  (`Art.9`, `Art.15`, `GV.6`, `MP.4`, `ME.2`, `ME.3`, `MG.1.3`, `6.1.2`,
  `6.1.4`, `8.3`, `8.4`, `9.1`, `9.2`) are public identifiers of the cited
  instruments (Regulation (EU) 2024/1689; NIST AI 100-1; ISO/IEC 42001:2023).
  Control titles, descriptions, disclaimers and every rationale were written for
  this project; the standard texts are not reproduced beyond short identifiers
  and paraphrased obligations, and ISO/IEC 42001 itself must be obtained from
  ISO/IEC. The catalogs bundle **no CVE data**, carry no thresholds, and ship as
  `0.1-proposed` draft mappings that explicitly say "not legal advice" —
  the mapping logic is a fixed catalog lookup (no LLM, no inference, no
  network), and the built-in content was checked against the public framework
  structures (control ids and titles) when the catalogs were authored.
* Phase 6 adds `agentic/tools/browser_tool.py`, the `browser` gate class and its
  seven extractors/parsers in `agentic/anti_hallucination.py`, the `browser`
  entries in `agentic/classify_action.py` / `agentic/plan.py`, the five
  `browser_*` keys in `agentic/profile.py` and `config.yaml`, `PHASE6_TOOLS` /
  `build_phase6_tool` in `agentic/tool_registry.py`, the additive
  `_valid_module_names` / `_agentic_tool_options` wiring in `main.py`,
  `agentic/tests/test_browser_tool.py`, the Phase 6 loopback e2e in
  `agentic/tests/test_agentic_e2e.py` and `tests/test_browser_byte_identical.py`;
  `modules/`, `core/verification.py`, `core/result_collector.py`,
  `core/scanner_engine.py`, `reporter/*` and `.github/workflows/ci.yml` are
  unchanged. **Playwright is an external, optional, Apache-2.0 dependency that is
  imported lazily, never vendored** (not in `requirements.txt`); the frozen
  secret table (7 pattern types) and DOM-XSS table (5 sinks × 4 sources) are
  original patterns written for this project, not copied from any scanner's rule
  set. With `--agentic` off and `--compliance` off the JSON, SARIF, HTML and
  Markdown reports are byte-identical to the Phase 5 tag
  `v2.1.3-agentic-phase5` (`caccbde`) after normalising wall-clock fields only —
  verified against a real `git worktree add --detach` checkout (differing fields
  enumerated first; 0 non-timing diffs; `agenticUsage`, `compliance` and every
  `browser_*` marker absent from both trees). No browser code is imported or run
  with `--agentic` off.
* Phase 8 (batches 8a–8d) adds `modules/lfi_scanner.py`, `modules/ssti_scanner.py`,
  `modules/xxe_scanner.py`, `modules/cmdi_scanner.py`; the append-only payload
  extensions in `modules/broken_access_control.py`,
  `modules/broken_auth_scanner.py` and `modules/info_disclosure.py` plus
  `utils/payload_loader.py::load_payload_lines`; the `lfi` / `ssti` / `xxe` /
  `command_injection` gate classes and their claim parsers/extractors in
  `agentic/anti_hallucination.py`; the `lfi` / `ssti` / `xxe` / `cmdi` rows in
  `agentic/classify_action.py`, `agentic/plan.py`,
  `agentic/tools/awptf_scan_tool.py` (incl. the `module`-tag
  `setdefault`), the additive registration in `main.py` and the four
  `config.yaml` lines; the four new finding kinds in
  `compliance/finding_kinds.py` and the additive mapping rows in the three
  built-in catalogs; and the Phase 8 tests
  (`tests/test_{lfi,ssti,xxe,cmdi}_scanner.py`,
  `agentic/tests/test_anti_hallucination_phase8.py` / `..._phase8b.py`,
  `agentic/tests/test_phase8_wiring.py` / `..._phase8b_wiring.py`,
  `agentic/tests/test_phase8_e2e.py`, `tests/test_payload_extensions.py`,
  `compliance/tests/test_phase8_compliance.py`,
  `tests/test_phase8_byte_identical.py`). `core/verification.py`,
  `core/result_collector.py`, `core/scanner_engine.py`, `reporter/*`,
  `.github/workflows/ci.yml` and the console repository are unchanged.
  **Payload content:** the seven files under `data/` were already in the
  repository before Phase 8 (last touched in commit `9f65ab9`, 2026-12-11, and
  `git diff -- data/` is empty in the Phase 8 working tree) — Phase 8 authored
  no payload file. The module code, the frozen marker tables (`FILE_MARKERS`,
  `OUTPUT_MARKERS`), the XML-suggestive targeting heuristic, the claim grammars
  in `agentic/anti_hallucination.py` and the catalog rationales are original
  work written for this project; the payload strings they act on are universal
  injection syntax (`../etc/passwd`, `{{7*7}}`,
  `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///…">]>`, `;id`, `sleep 5`) — no
  vendor payload list, wordlist, scanner rule set or tool output corpus was
  copied, and no ARTEX source was read or used (§0.1, attestation above).
  With `--agentic` off and `--compliance` off the JSON, SARIF, HTML and
  Markdown reports are byte-identical to tag `v2.1.3-agentic-phase6`
  (`9301b17`) for the fixed argv `--modules headers,crypto --threads 1 --delay 0
  --json --sarif --markdown` — verified against a real
  `git worktree add --detach` checkout (differing fields enumerated first; 13
  JSON wall-clock leaves, one SARIF `endTimeUtc` leaf and one generated line
  each in HTML and Markdown; 0 non-timing diffs; `agentic_usage`, `compliance`
  and every Phase 8 module/finding-type marker absent from both trees). `info`
  is not part of that argv: its `data/paths.txt` extension changes the request
  counts by design (the 8c ruling recorded in `docs/AGENTIC_DESIGN.md` §L.2 /
  §L.7).
* Phase 12 (batches 12a–12d) adds `modules/nosqli_scanner.py`,
  `modules/ldap_scanner.py`, `modules/deser_scanner.py`,
  `modules/xpath_scanner.py` and `modules/graphql_scanner.py`; the UNION SELECT
  proof in `modules/sql_injection.py` and the `{{config}}` field-name proof in
  `modules/ssti_scanner.py`; the five gate extractors and the SQLi / SSTI proof
  extensions in `agentic/anti_hallucination.py`; the bounded discovery sources in
  `modules/crawler.py`; the planner guidance and deeper context in
  `agentic/planner.py` / `agentic/orchestrator.py`; the extended payload
  generation and `PAYLOAD_DENY` rows in `agentic/tools/awptf_scan_tool.py`; the
  local-only `agentic/tools/payload_lookup_tool.py` helper; the five new finding
  kinds in `compliance/finding_kinds.py` and the additive mapping rows in the
  three built-in catalogs; and the Phase 12 tests
  (`tests/test_{nosqli,ldap,deser,xpath,graphql}_scanner.py`,
  `tests/test_{sqli_union_proof,ssti_config_proof}.py`,
  `agentic/tests/test_anti_hallucination_phase12.py`,
  `agentic/tests/test_phase12_wiring.py`,
  `tests/test_phase12c_crawler.py`,
  `agentic/tests/test_phase12c_planner.py`,
  `agentic/tests/test_phase12c_payloads.py`,
  `agentic/tests/test_payload_lookup_tool.py`,
  `agentic/tests/test_phase12_e2e.py`,
  `compliance/tests/test_phase12_compliance.py`).
  **Payload content:** the five `data/{nosqli,ldap,deser,xpath,graphql}.txt`
  files were authored for this project in batch 12a (new files; not present in
  the repository before). Every line is universal injection / probe syntax
  (`' || 1==1 || '`, `*)(uid=*))(|(uid=*`, `O:8:"stdClass":0:{}`,
  `{ __schema { types { name } } }`, …); no vendor payload list, wordlist,
  SecLists content, scanner rule set or tool output corpus was copied, and the
  optional local payload lookup helper ships **no** payload data — it only reads
  an operator-supplied local directory. The frozen marker tables, the claim
  grammars, the denial markers (`PAYLOAD_DENY`: format / gadget identifiers such
  as `rO0AB`, `ysoserial`, `CommonsCollections`) and the catalog rationales are
  original work written for this project; no ARTEX source was read or used
  (§0.1, attestation above). No exploitation, data extraction or file-write
  payload is added: the deserialization probes are benign malformed /
  made-up-class bodies and the SQLi / SSTI proofs read DB metadata and config
  field **names** only. With `--agentic` off and `--compliance` off the JSON,
  SARIF, HTML and Markdown reports stay byte-identical to the Phase 6 / Phase 8
  baseline for the fixed argv `--modules headers,crypto --threads 1 --delay 0
  --json --sarif --markdown` (`tests/test_phase8_byte_identical.py`; no Phase 12
  module or finding-type marker appears in either tree).
