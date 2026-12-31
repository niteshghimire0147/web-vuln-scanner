# 🛡️ AWPTF — Web Vulnerability Scanner v2.1.3

[![CI](https://github.com/niteshghimire0147/web-vuln-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/niteshghimire0147/web-vuln-scanner/actions)
[![Version](https://img.shields.io/badge/Version-2.1.3-blue)]()
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)](https://python.org)
[![OWASP](https://img.shields.io/badge/OWASP-Top%2010%20%7C%20API%20%7C%20AI-red)](https://owasp.org)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK%20Mapped-orange)](https://attack.mitre.org)
[![Tests](https://img.shields.io/badge/Tests-2134%20passing%2C%205%20skipped-brightgreen)]()
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)
[![Authorized Use Only](https://img.shields.io/badge/Use-Authorized%20Testing%20Only-yellow)]()

> **AWPTF (Authorized Web Penetration Testing Framework)** — a modular, CI-ready Web + API + AI
> security testing framework for modern penetration testing and DevSecOps pipelines.

AWPTF is one CLI that performs a deterministic, evidence-based assessment of a web application —
**OWASP Web Top 10 (2021)**, **API Security Top 10 (2023)** and **AI/LLM Top 10 (2025)** — and
writes HTML, JSON, Markdown and SARIF reports. Two opt-in layers sit around that deterministic
core and never change the default behaviour: an **agentic exploration plane** (Layer 2,
`--agentic …`) and a **compliance mapping layer** (Layer 3, `--compliance …`).

| | |
|---|---|
| Version / commit | **2.1.3** (`python main.py --version`) · `main` at `d96b024` (tag `v2.1.3-agentic-phase12`) |
| Runtime | Python 3.10+ (CI matrix 3.10–3.13) · `requests`, `beautifulsoup4`, `urllib3`, `colorama`, `PyYAML` |
| Tests | **2134 passed, 5 skipped** (`pytest`, 2026-12-31) across `tests/`, `agentic/tests/`, `compliance/tests/` |
| License / use | MIT · **authorized testing only** |
| Web console | Separate app (FastAPI + React) pinned to this commit — [§20](#20-awptf-web-console) |

## Contents

1. [What AWPTF is](#1-what-awptf-is)
2. [Quick start](#2-quick-start)
3. [Command-line reference](#3-command-line-reference)
4. [Detection coverage](#4-detection-coverage)
5. [Payload system](#5-payload-system)
6. [Reports](#6-reports)
7. [Rate limit and network management](#7-rate-limit-and-network-management)
8. [CI/CD integration](#8-cicd-integration)
9. [Automation, scheduling, delta and report ingestion](#9-automation-scheduling-delta-and-report-ingestion)
10. [Optional LLM finding verification](#10-optional-llm-finding-verification)
11. [Agentic exploration plane (Layer 2)](#11-agentic-exploration-plane-layer-2)
12. [Compliance layer (Layer 3)](#12-compliance-layer-layer-3)
13. [Safety model](#13-safety-model)
14. [Architecture](#14-architecture)
15. [Testing and QA status](#15-testing-and-qa-status)
16. [Evaluation results (DVWA)](#16-evaluation-results-dvwa)
17. [Known limitations](#17-known-limitations)
18. [Releases and phase history](#18-releases-and-phase-history)
19. [Roadmap](#19-roadmap)
20. [AWPTF Web Console](#20-awptf-web-console)
21. [Safe testing environment](#21-safe-testing-environment)
22. [Tech stack and contributing](#22-tech-stack-and-contributing)
23. [Security policy, disclaimer and license](#23-security-policy-disclaimer-and-license)

## 1. What AWPTF is

AWPTF has three layers. Layer 1 is always on; Layers 2 and 3 are opt-in and, when off, the four
reports are byte-identical to the pre-layer baseline (verified by byte-identical tests against a
real git checkout).

| Layer | What it does | How to enable |
|---|---|---|
| **Layer 1 — native scan** | 19 scanner modules over OWASP Web/API/AI Top 10, crawl + endpoint testing, false-positive filtering, evidence-based verification labels, CVSS v3.1 scoring, attack-chain correlation, MITRE ATT&CK mapping, HTML/JSON/Markdown/SARIF reports, rate-limit and network management, CI exit codes | default |
| **Layer 2 — agentic plane** (`agentic/`) | an opt-in LLM-driven exploration loop after the native scan: planner → anti-hallucination gate → executor → evaluator, with an approval gate for state-changing actions, a hard step/tool/time budget, host policy, evidence store, coverage ledger, 7 tools (scan, payload lookup, nmap, subdomain, server analysis, vuln lookup, Playwright browser), run records and replay | `--agentic` (+ `--agentic-profile`, …) |
| **Layer 3 — compliance mapping** (`compliance/`) | deterministic mapping of findings onto controls of a framework catalog (built-in AI-governance catalogs + operator-supplied data-only catalogs), a `compliance` block in every report, explicit "no finding is not compliant" semantics, not-legal-advice disclaimer | `--compliance <names|all>` (+ `--compliance-catalog`) |

Around the CLI there is a **separate web console** (own repository) that runs the released CLI
as a subprocess and never imports scanner code — see [§20](#20-awptf-web-console).

**Authorized testing only.** Use AWPTF against systems you own or have explicit written
permission to test. See [§23](#23-security-policy-disclaimer-and-license).

## 2. Quick start

```bash
git clone https://github.com/niteshghimire0147/web-vuln-scanner.git
cd web-vuln-scanner

python -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt   # runtime; add requirements-dev.txt for tests/lint

# First scan — HTML report written to output/scan_<host>_<ts>.html
python main.py --url http://localhost:8080 -v

# All report formats, named output
python main.py --url http://localhost:8080 -o report --json --markdown --sarif

# Optional development install: `web-vuln-scanner` console command
pip install -e ".[dev]"
```

**Docker** (`Dockerfile`: `python:3.12-slim`, non-root user `scanner` uid 10001, reports to
`/app/output`):

```bash
docker build -t web-vuln-scanner .
docker run --rm -v "$PWD/output:/app/output" web-vuln-scanner \
  --url http://host.docker.internal:8080 --json
```

Where things live:

| Path | Contents |
|---|---|
| `output/` | generated reports (`scan_<host>_<ts>.html` by default; `-o NAME` to name it) |
| `output/.automation/state.json` | automation ledger (per profile + target) |
| `config.yaml` | defaults for `scan`, `modules`, `auth`, `false_positive`, `llm_verify`, `agentic`, `rate_limit`, `compliance` |
| `data/*.txt` | OWASP-mapped payload files, loaded automatically per module |

More examples (DVWA, authenticated session, proxy, rate-limited crawl, CI gate, SARIF upload)
are in the sections below and in [§21](#21-safe-testing-environment).

## 3. Command-line reference

```
python main.py --url <TARGET> [OPTIONS]
```

`--url` is required unless `--automation` is used. All human-readable output (banner, progress,
summary) goes to **stderr**; **stdout stays silent** — machine-readable data is written to files.

### 3.1 Target, session and crawling

| Flag | Meaning |
|---|---|
| `--url, -u URL` | Target URL (required unless `--automation`) |
| `--modules MODULES` | Comma-separated module list; `all` (default) = every module enabled in `config.yaml`. Naming a disabled module still runs it. Options: `headers,info,sqli,xss,bac,crypto,auth,ssrf,api,ai,lfi,ssti,xxe,cmdi,nosqli,ldap,deser,xpath,graphql` |
| `--depth N` | Crawler depth (default 2) |
| `--max-pages N` | Maximum pages to crawl (default 50) |
| `--timeout N` | HTTP timeout in seconds (default 10) |
| `--delay S` | Delay between requests in seconds (default 0.0) |
| `--threads N` | Maximum modules run concurrently (default 4, max 16; 1 = sequential). Each module's own requests stay sequential and honour `--delay` |
| `--cookie "a=b; c=d"` | Session cookies (sent to the target host only) |
| `--header "Name: Value"` | Extra HTTP header (repeatable) |
| `--proxy URL` | HTTP/HTTPS proxy (e.g. `http://127.0.0.1:8080`) — fixed operator config; never rotated |
| `-k, --insecure` | Disable TLS certificate verification (off by default) |
| `-v, --verbose` | Verbose progress output |

### 3.2 Reports and payloads

| Flag | Meaning |
|---|---|
| `-o, --output NAME` | Report base name inside `output/` (default `scan_<host>_<ts>`) |
| `--json` | Also write `output/<name>.json` |
| `--markdown` | Also write `output/<name>.md` |
| `--sarif` | Also write a SARIF 2.1.0 report `output/<name>.sarif` |
| `-w, --wordlist PATH_OR_STRING` | Custom payload source: a `.txt` file, a directory of `.txt` files, or a literal payload string — overrides `data/` defaults for the active payload-driven modules |

### 3.3 Gates, rate limits, LLM review

| Flag | Meaning |
|---|---|
| `--fail-on {critical,high,medium,none}` | Exit-code-1 threshold (default `high`); `none` = audit-only, always exit 0 |
| `--fail-on-include {native,agentic,both}` | Which findings count toward `--fail-on` (default `native`); `agentic`/`both` require `--agentic` |
| `--rate-limit-delay S` | Polite fixed delay before each request per host (overrides config; 0 = off) |
| `--rate-limit-max-wait S` | Maximum single wait honoured before the host is paused for an authorized resume |
| `--rate-limit-max-events N` | Maximum rate-limit events recorded in the report ledger |
| `--llm-verify` | Enable the optional advisory LLM review of findings (needs `llm_verify.base_url` + API-key env var) — never changes scanner verdicts |
| `--llm-promote` | Opt-in: a high-confidence LLM verdict (≥ 0.7) may change `verification_status`; implies `--llm-verify`; prior status recorded |

### 3.4 Automation, delta, ingestion

| Flag | Meaning |
|---|---|
| `--automation PROFILE.yaml` | Run a declarative automation profile (data-only YAML; explicit authorization + scope) |
| `--schedule INTERVAL` | With `--automation`: run on an interval (`15m`, `1h`, `24h`); requires `--schedule-max-runs` |
| `--schedule-max-runs N` | Mandatory hard cap on scheduled runs |
| `--delta` | Compare with the previous completed run for the same target/profile (no extra target requests) |
| `--import-report PATH` | Merge findings from an external SARIF 2.1.0 or AWPTF native-JSON report (repeatable) |

### 3.5 Agentic plane and compliance

| Flag | Meaning |
|---|---|
| `--agentic` | Enable Layer 2 — the orchestrator loop runs after the native scan |
| `--agentic-profile PATH` | Declarative agentic profile (data-only YAML, same validation as an automation profile); wins over the `config.yaml` `agentic:` block |
| `--agentic-max-steps N` | Override the `max_steps` budget cap |
| `--agentic-interactive` | Prompt on stderr before each state-changing agentic action (timeout = deny); not allowed with `--schedule` |
| `--agentic-replay RUN_ID` | Replay a recorded run (recorded LLM responses, approvals and tool outcomes; no provider call, no target request) |
| `--agentic-approve-action ACTION_ID RUN_ID` | Approve **one exact** pending action id in `RUN_ID`'s queue and exit (no patterns/wildcards/globs) |
| `--compliance NAMES` | Map findings onto compliance framework controls: comma-separated names or `all`; does **not** require `--agentic`; unknown name / malformed catalog = exit 2 |
| `--compliance-catalog PATH` | Load an operator compliance catalog (data-only YAML/JSON; repeatable; replaces `compliance.catalog_paths` and same-slug catalogs) |

`--version` prints the scanner version.

### 3.6 Exit codes and precedence

| Code | Meaning |
|---|---|
| `0` | Scan complete — no findings at or above the `--fail-on` threshold |
| `1` | Findings at or above the threshold (security alert) |
| `2` | Configuration / authorization failure (unknown module, rejected profile, malformed imported report, `--schedule` without `--schedule-max-runs`, malformed compliance catalog) |

**Precedence.** CLI flags > profile file (`--automation` / `--agentic-profile`) > `config.yaml`
section > built-in schema defaults. `--depth`, `--max-pages`, `--timeout`, `--delay` and
`--threads` default from `config.yaml` (`scan:`); a flag always overrides the file. A module set
to `false` under `modules:` is left out of `all` but still runs when named. For the agentic plane:
`--agentic-max-steps` is applied last, and a malformed, unsafe or scope-expanding profile or
`agentic:` block is exit 2 at run start.

## 4. Detection coverage

### 4.1 The 19 native modules

| Module | OWASP reference | Detection technique |
|---|---|---|
| `headers` | A05:2021 | Missing CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy |
| `info` | A05:2021 | 25+ sensitive path probes (baseline-fingerprinted, content-validated), stack trace and verbose error detection |
| `sqli` | A03:2021 | Error-based (database-specific signatures) + time-based blind (baseline, repeat, control) + bounded UNION SELECT DB-version proof |
| `xss` | A03:2021 | Reflected XSS, payload variants, unencoded-reflection validation |
| `bac` | A01:2021 | IDOR, path traversal, forced browsing, HTTP verb tampering (baseline-fingerprinted) |
| `crypto` | A02:2021 | Plaintext HTTP, cookie flags, absent HSTS, credential leakage |
| `auth` | A07:2021 | Default credentials through the real login form, missing lockout, unsigned/weakly-signed JWTs, session-token entropy (credential pairs capped by `auth.max_credential_tests`, default 8) |
| `ssrf` | A10:2021 | Cloud metadata (AWS/GCP/Azure), loopback injection, header-based SSRF; content-based evidence |
| `api` | API Top 10 (2023) | BOLA, broken auth, rate-limit absence, CORS misconfiguration, shadow APIs, soft-404 handling |
| `ai` | AI Top 10 (2025) | Prompt injection, insecure output handling, model theft, supply-chain exposure |
| `lfi` | A01:2021 | Local file inclusion / path traversal over URL parameters and GET forms; frozen file-content marker pairs, baseline-diff |
| `ssti` | A03:2021 | Server-side template injection: arithmetic probe + second-probe cross-check + `{{config}}` field-name proof |
| `xxe` | A05:2021 | XML external entity injection (in-band file read; query-parameter XML only) |
| `cmdi` | A03:2021 | OS command injection: `id`-output markers plus timing probes measured against a baseline, repeated, with a fast control |
| `nosqli` | A03:2021 | NoSQL operator probes (`$ne`/`$gt`/`$regex`/`$where`/`$exists`/`$in`), `$where` timing, `$ne`/`$eq` boolean contrast |
| `ldap` | A03:2021 | LDAP injection over URL parameters and GET forms — frozen engine marker pair (signature + confirm string) |
| `deser` | A08:2021 | Insecure deserialization: benign malformed / made-up-class serialized probes (Java, pickle, PHP, YAML, JSON type hints) POSTed after a baseline — **no gadget chain** |
| `xpath` | A03:2021 | XPath injection over URL parameters and GET forms — frozen engine-specific error signatures (a 200 response counts) |
| `graphql` | API8:2023 | Endpoint discovery + read-only introspection, depth, alias, batching and verbose-error probes |

Supporting components (not `--modules` entries): `crawler`, `rate_limit_detector`,
`false_positive_filter`. Agentic-only tools (`nmap`, `subdomains`, `server_analysis`,
`vuln_lookup`, `browser`) belong to Layer 2 — see [§11](#11-agentic-exploration-plane-layer-2).

### 4.2 OWASP Web Application Top 10 (2021)

| Risk | Module(s) |
|---|---|
| A01 Broken Access Control | `bac`, `lfi` |
| A02 Cryptographic Failures | `crypto` |
| A03 Injection | `sqli`, `xss`, `ssti`, `cmdi`, `ldap`, `nosqli`, `xpath` |
| A04 Insecure Design | *no dedicated module* |
| A05 Security Misconfiguration | `headers`, `info`, `xxe` |
| A06 Vulnerable and Outdated Components | partially surfaced by `headers` / `info` as information disclosure |
| A07 Identification and Authentication Failures | `auth` |
| A08 Software and Data Integrity Failures | `deser` (insecure deserialization) |
| A09 Logging and Monitoring Failures | *no dedicated module* |
| A10 Server-Side Request Forgery | `ssrf` |

### 4.3 OWASP API Security Top 10 (2023)

| Risk | Detection |
|---|---|
| API1 BOLA | Object-ID manipulation, unauthorized-access validation (`api`) |
| API2 Broken Authentication | Token bypass, session validation failure (`api`, `auth`) |
| API3 Broken Object Property Level Authorization | *not implemented* |
| API4 Unrestricted Resource Consumption | Rate-limit bypass, request flooding (`api`, `rate_limit_detector`) |
| API5 Broken Function Level Authorization | Admin functions that answer a GET — state-changing methods are never sent |
| API6 Unrestricted Access to Business Flows | *not implemented* |
| API7 SSRF | covered by `ssrf` |
| API8 Security Misconfiguration | CORS misconfig, debug exposure; GraphQL introspection/depth/alias/batching/verbose errors (`graphql`) |
| API9 Improper Inventory Management | Shadow / deprecated API discovery |
| API10 Unsafe API Consumption | *not implemented* |

### 4.4 OWASP AI / LLM Top 10 (2025)

| Risk | Detection (`ai` module) |
|---|---|
| LLM01 Prompt Injection | Jailbreak attempts, instruction-override payloads |
| LLM02 Insecure Output Handling | XSS/SSTI payloads in model output |
| LLM03 Training Data Poisoning | *not implemented* (not observable from a black-box scan) |
| LLM04 Model Denial of Service | Token flooding, resource exhaustion |
| LLM05 Supply Chain Vulnerabilities | Unsafe model/API dependencies |
| LLM06 Sensitive Information Disclosure | Prompt-based data-leakage attempts |
| LLM07 Insecure Plugin Design | Plugin/tool execution abuse |
| LLM08 Excessive Agency | *not implemented* |
| LLM09 Overreliance | *not implemented* (process risk, not observable from a scan) |
| LLM10 Model Theft | Extraction attempts, model probing |

### 4.5 MITRE ATT&CK mapping

| Vulnerability | Technique | Name | Tactic |
|---|---|---|---|
| SQL Injection | T1190 | Exploit Public-Facing Application | Initial Access |
| XSS | T1059.007 | Command and Scripting Interpreter: JavaScript | Execution |
| SSRF | T1190 | Exploit Public-Facing Application | Initial Access |
| Path Traversal | T1083 | File and Directory Discovery | Discovery |
| IDOR / BOLA / access control | T1078 | Valid Accounts | Defense Evasion |
| JWT signature bypass | T1550.001 | Application Access Token | Defense Evasion |
| Missing rate limiting | T1110 | Brute Force | Credential Access |
| Default credentials / no lockout | T1110 | Brute Force | Credential Access |
| Cleartext HTTP / missing HSTS | T1040 | Network Sniffing | Credential Access |
| Information Disclosure / headers | T1592 | Gather Victim Host Information | Reconnaissance |
| LLM Prompt Injection | AML.T0051 | LLM Prompt Injection (MITRE ATLAS) | Initial Access |

`utils/mitre.py:classify()` maps CWE first, then ordered title keywords. Findings with no
confident match are left **without** a technique rather than given a wrong one.

### 4.6 Verification status

Every finding carries `verification_status` and `verification_reason`, assigned by
`core/verification.py` from evidence the scan already captured — no extra probes are issued to
raise a status, and nothing is silently dropped.

| Status | Meaning | Typical assignments |
|---|---|---|
| `confirmed` | directly observed in recorded evidence | `headers`/`crypto` (deterministic); SQLi DB-error signature; XSS unencoded reflection; `info` validated file exposure; `ssrf` internal-resource signature; `auth` default-credential success; `bac` path-traversal signature; `api` CORS / verbose-error / no-auth / exposed-doc; `ai` injection reflection / echoed output; `lfi`, `ssti`, `xxe`, `cmdi`, `nosqli`, `ldap`, `xpath` marker/signature proofs; `graphql` introspection |
| `suspected` | indicator exists but evidence is inconclusive, or confirmation needs capability out of scope | inconclusive SQLi/XSS bodies; `bac` IDOR/forced-browsing/verb-tampering; `api` BOLA and rate-limit absence; `auth` lockout/JWT/reset indicators; `ssrf` response anomalies; `ai` model-DoS; time-based SQLi and `$where` timing |
| `unverified` | no classifier applies | default fallback only |

Reports show the status (HTML badge + legend, Markdown column + summary, JSON
`verification_status` / `verification_reason`), and the summary prints
`Confirmed N · Suspected M · Unverified K`. A verification status is the scanner's confidence
in its **own** evidence — it is not a severity rating and not proof of exploitability.

### 4.7 False-positive reduction

**Baseline fingerprinting** — before probing paths, `bac`/`info` fetch a guaranteed-non-existent
URL and record body hash and size; any path whose response matches (within 2% body size) is
discarded (kills SPA/Next.js "200 for every route" false positives). `info` additionally
validates content type and content shape (`.env` must look like `KEY=VALUE`, `.git/HEAD` like
`ref: refs/heads/`). `/.well-known/security.txt` is public by design (RFC 9116) and excluded.

**Post-scan signature validation** (`modules/false_positive_filter.py`) — SQLi needs a
recognisable DB error signature; XSS needs the payload reflected **unencoded**. Since v2.1.0 the
active modules attach the triggering response (`ScannerBase.attach_response_context`: status,
allow-listed headers, bounded body excerpt) so the filter validates from captured context instead
of re-requesting; a candidate it cannot confirm is downgraded to `suspected`, never dropped.
Thresholds live in `config.yaml` (`false_positive.*`: `enabled`, `min_body_diff_bytes`,
`reflection_threshold`).

### 4.8 Attack chain correlation

`core/attack_chain.py` evaluates the deduplicated finding set against a rule registry
(`CHAIN_RULES`). Rules match on title, type, evidence, CWE and OWASP ID with whole-word keywords;
each step of a chain must be satisfied by a different finding. Modelled chains include
`info disclosure → broken auth → account takeover`, `SQLi → auth bypass → data exfiltration`,
`XSS → session hijack → privilege escalation`, `SSRF → cloud metadata → credential leakage`,
`API misconfiguration → BOLA → unauthorized exfiltration` and
`prompt injection → LLM output abuse`. Adding a correlation is one `ChainRule` entry.

## 5. Payload system

Payload-driven modules load `data/<module>.txt` automatically; `-w` overrides:

| Module | Default file | Contents |
|---|---|---|
| `sqli` | `data/sqli.txt` | error-based, time-based blind, union-based payloads |
| `xss` | `data/xss.txt` | reflected payloads with reflection marker |
| `ssrf` | `data/ssrf.txt` | loopback, IPv6, cloud-metadata probe URLs |
| `lfi` | `data/lfi.txt` | path-traversal / file-inclusion payloads |
| `ssti` | `data/ssti.txt` | template-arithmetic and config-field probes |
| `xxe` | `data/xxe.txt` | in-band external-entity XML bodies |
| `cmdi` | `data/cmdi.txt` | command-output markers and timing probes |
| `nosqli` | `data/nosqli.txt` | operator and `$where` probes |
| `ldap` | `data/ldap.txt` | LDAP filter metacharacter payloads |
| `deser` | `data/deser.txt` | benign malformed serialized bodies (no gadget chain) |
| `xpath` | `data/xpath.txt` | XPath syntax payloads |
| `graphql` | `data/graphql.txt` | introspection / malformed / depth / alias / batch probes |

`data/bac.txt`, `data/auth.txt`, `data/paths.txt` are appended to the hardcoded lists of
`bac` / `auth` / `info` (the hardcoded lists remain authoritative; `robots.txt` / `sitemap.xml`
rows and query-only rows are skipped to keep the existing false-positive guards).
`data/payloads.txt` / `data/wordlist.txt` exist for custom `-w` use.

At most 12 error-based and 12 time-based SQLi payloads are sent per target; a custom list
without a time-based payload turns the time-based check off. `-w` accepts a `.txt` file, a
directory (all `*.txt` loaded) or a literal payload string. When no `-w` is given and no
`data/<module>.txt` exists, the module falls back to its built-in list. In the agentic plane the
planner can also generate module-targeted payload candidates for 7 modules (Phase 12c), always
through the payload-deny list and the same allow-lists.

## 6. Reports

Reports are written to `output/`. **HTML is always generated**; JSON, Markdown and SARIF are
extras:

| Format | Flag | Primary use |
|---|---|---|
| HTML | always on | client deliverables: severity dashboard, CVSS, attack chains, verification badges, network/rate-limit section (all content HTML-escaped) |
| JSON | `--json` | SIEM ingestion, CI/CD, custom automation (includes `network`, `rate_limit`, `compliance`, `agentic` blocks when applicable) |
| Markdown | `--markdown` | documentation, tickets, peer review |
| SARIF 2.1.0 | `--sarif` | GitHub Code Scanning, IDE viewers |

Screenshots (in `docs/images/`):

![Scanner dashboard](docs/images/dashboard.png)
*HTML report — severity breakdown, finding cards, CVSS scores, attack chains, MITRE ATT&CK context*

![Report output](docs/images/output.png)
*Sample findings grouped by severity with evidence and remediation guidance*

`-o myreport` writes `output/myreport.html` (+ `.json` / `.md` / `.sarif` with the flags). Cookie
and session values are never written to reports. SARIF is validated against a structural-subset
schema in `tests/fixtures/` (the official SARIF 2.1.0 schema is not vendored).

## 7. Rate limit and network management

AWPTF **passively observes** the responses an authorized scan already produces (no extra probes
to discover thresholds) and backs off politely when a server signals throttling.

| Signal | Classification |
|---|---|
| HTTP `429` | confirmed rate limit |
| Explicit `Retry-After` (seconds or HTTP-date) | confirmed server-requested restriction |
| HTTP `403` alone | *suspected* blocking (not auto-confirmed) |
| HTTP `503` alone | service error (not throttling) |
| Connection reset / repeated timeouts | network event — **never** a vulnerability |

- **Per-host, thread-shared state**: every concurrent module honours the same host's backoff and
  pause.
- **Bounded exponential backoff** with a configurable cap; a `Retry-After` is honoured, but if
  the required wait exceeds `maximum_wait_seconds` the host is **paused** rather than the
  restriction being ignored.
- **Automatic pause + authorized resume**: a paused host is reported (stderr + report) and never
  resumed silently. Resume is a programmatic API (`RateLimitManager.authorize_resume(host)`);
  within one non-interactive CLI run a paused host stays paused (further requests fail fast) and
  re-running the scan starts fresh. No CLI flag or interactive prompt exists for resume.
- **Network diagnostics** (latency, timeouts, resets, recovery) are tracked separately from
  findings and summarised in the report (JSON `network` block, HTML/Markdown *Network &
  Rate-Limit* section, SARIF run `properties.rateLimit`). Events are redacted — no headers,
  cookies, credentials or bodies are stored.

Configure under `rate_limit:` in `config.yaml`; override with `--rate-limit-delay`,
`--rate-limit-max-wait`, `--rate-limit-max-events`.

> **Not an evasion tool.** AWPTF has **no** IP rotation, MAC spoofing, proxy hopping or
> block-bypass behaviour. A fixed operator-configured `--proxy` is ordinary network configuration
> and never changes automatically when a target blocks traffic.

## 8. CI/CD integration

All human-readable output goes to **stderr**; **stdout is silent** — ideal for pipelines.

| Code | Meaning |
|---|---|
| `0` | scan complete, no findings at/above threshold |
| `1` | findings at/above threshold (security alert) |
| `2` | configuration/authorization failure |

```bash
python main.py -u https://staging.app.com --json --fail-on none      # audit-only, always exit 0
python main.py -u https://staging.app.com --json --fail-on critical  # block only on CRITICAL
python main.py -u https://staging.app.com --json --fail-on high      # default
python main.py -u https://staging.app.com --json --fail-on medium
```

GitHub Actions example:

```yaml
- name: Security Scan
  id: scan
  run: python main.py --url ${{ vars.STAGING_URL }} --json --sarif -o scan --fail-on critical
  continue-on-error: true

- name: Upload Report
  uses: actions/upload-artifact@v4
  with: { name: security-report, path: output/scan.* }

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: output/scan.sarif }
```

Other platforms: GitLab CI (`allow_failure: true` + JSON artifact), Jenkins
(`catchError(buildResult: 'UNSTABLE')`), Azure DevOps (`continueOnError: true`). With
`--agentic`, `--fail-on-include native|agentic|both` chooses which findings count toward the
gate (default `native`).

## 9. Automation, scheduling, delta and report ingestion

**Automation profiles** (`--automation profile.yaml`) are **declarative data only** — parsed
with `yaml.safe_load`, every value validated, and any execution-shaped key (`on_complete`,
`command`, `webhook`, `hook`, `exec`, …) is rejected. A profile cannot run a shell command, call
a webhook or execute code.

```yaml
profile:
  name: authorized-lab-assessment
  target: https://lab.example.test
  authorization:
    explicitly_authorized: true        # required; runs are refused without it
    scope: [https://lab.example.test]  # target must fall inside scope
  execution:
    modules: [headers, xss, sqli]      # validated against the real registry
    threads: 4                         # bounded (1..16)
    delay: 1.0                         # bounded (0..60s)
    max_pages: 100                     # bounded (1..10000)
    fail_on: high
  reporting:
    formats: [html, json, sarif]
```

**Scheduling** is opt-in and bounded: `--schedule <15m|1h|24h>` requires
`--schedule-max-runs <N>` (mandatory, hard-capped in code). Single execution is the default;
authorization/scope are re-checked every run and the schedule stops cleanly on cancellation or a
configuration failure.

**State ledger** (`output/.automation/state.json`) records per (profile, normalized target):
run/completion timestamps, last exit code, execution count, previous/last report references and
findings/verification summaries. Writes are atomic; a corrupt ledger is backed up and recovered;
only output-relative report paths are stored (no absolute paths, no secrets).

**Delta** (`--delta`) compares the current run with the previous completed run for the same
target/profile from the stored report — **no extra target requests** — reporting new / resolved /
unchanged / severity-changed / verification-changed findings. Deterministic ordering means a
repeat run on unchanged input yields zero new findings.

**External report ingestion** (`--import-report`, repeatable) merges findings from **SARIF
2.1.0** or **AWPTF native JSON** into the same pipeline. Imported findings are normalised, always
marked `source="imported"` and `verification_status="suspected"` (original status kept in
`imported_verification_status`) — an external report can never make a finding `confirmed` on its
own, and the reason records only the file's basename. Fingerprint:
`(type, normalized_url, parameter)`; provenance in a sorted `sources` list (`["imported",
"native"]`). Imports are idempotent; native evidence wins when both exist.

## 10. Optional LLM finding verification

An optional, operator-enabled second opinion. When on, AWPTF sends a minimal, redacted summary of
`suspected` / `unverified` findings to a user-configured OpenAI-compatible endpoint and records
the verdict **alongside** — never in place of — the scanner's own classification.

- **Off by default.** Nothing is transmitted unless enabled; no provider code is imported while
  off.
- **Enable:** `--llm-verify` (or `llm_verify.enabled: true`). Provider: `llm_verify.base_url`
  plus the API key in the env var named by `llm_verify.api_key_env` (default
  `LLM_VERIFY_API_KEY`). Keys are never read from config or source.

```yaml
llm_verify:
  enabled: false
  provider: openai_compatible
  model: null
  api_key_env: LLM_VERIFY_API_KEY
  base_url: null                 # e.g. https://your-host/v1
  max_findings: 50
  apply_to: [suspected, unverified]
  timeout_seconds: 30
  excerpt_max_chars: 512
```

**Privacy.** Before sending, AWPTF removes response headers, cookies and credentials, scrubs
secret-shaped content (Authorization/Bearer tokens, JWTs, API keys, `password=`/`token=` values,
AWS key IDs), truncates the excerpt (default 512 chars) and never sends the full body. Evidence
is framed as untrusted data so target text cannot act as instructions to the model.

**Advisory only.** Verdicts are stored in separate fields (`llm_verdict`, `llm_confidence`,
`llm_reasoning`, `llm_model`, `llm_review_timestamp`); the evidence-based engine remains the
source of truth. The reviewer never changes `verification_status`/`verification_reason`, never
deletes a finding and never creates an attack chain. Provider errors/timeouts/missing keys are
logged and skipped — they never fail the scan.

**Promotion mode (opt-in, default off).** `--llm-promote` (or `llm_verify.promote: true`, which
implies the reviewer) lets a high-confidence verdict change the authoritative status:
`true_positive` ≥ 0.7 → `confirmed`; `false_positive` ≥ 0.7 → flagged `false_positive: true`.
The pre-promotion status is kept in `verification_status_before_llm` with `llm_promoted: true`,
so every change is auditable and reversible.

## 11. Agentic exploration plane (Layer 2)

An **opt-in** safety architecture around the deterministic scanner: with `--agentic` off,
behaviour, reports, exit codes and the automation ledger are unchanged (byte-identical tests
against a real git checkout). Operator guide: [`docs/AGENTIC.md`](docs/AGENTIC.md); design:
[`docs/AGENTIC_DESIGN.md`](docs/AGENTIC_DESIGN.md).

**How a run goes.** `--agentic` enables the orchestrator loop that runs **after** the native scan:
an OpenAI-compatible LLM client plans (structured plan object, validated against the tool
catalogue), the **anti-hallucination gate** checks every claim against recorded evidence, the
executor runs the selected tool through the approval gate and budget, and the evaluator decides
whether to continue; the loop ends at the step cap, when the planner stops, or when the budget is
exhausted. The planner's attack-type suggestions, chain discovery and coverage-driven guidance are
prompt text only — the plan is still validated against the tool catalogue, budget and scope.

**Approval gate** (`agentic/approval.py`, `classify_action.py`). Every tool call is classified;
read-only actions run inline, **state-changing actions are denied by default**. Approval paths:
`--agentic-interactive` (prompt on stderr before each state-changing action; timeout = deny), an
out-of-band per-action queue (approve **one exact** `ACTION_ID` for a `RUN_ID` with
`--agentic-approve-action ACTION_ID RUN_ID` — no patterns, wildcards or globs), or an
`agentic-profile` that pre-approves named actions. Decisions and who made them are recorded.

**Budget** (`agentic/budget.py`). Hard caps from the effective profile: `max_steps` (default 20),
`max_tool_calls` (50), `max_wall_seconds` (600) — overridable with `--agentic-max-steps N` and
the profile. When a cap is reached the loop stops cleanly and records why.

**Host policy and scope** (`core/scope.py`, `agentic/domain_scope.py`). `allow_hosts` /
`block_hosts` in the profile; every tool request is checked against host policy and the declared
scope before it leaves the process; scope-expanding or malformed profiles are exit 2 at run start.

**Evidence store** (`agentic/evidence_store.py`). Every tool outcome is stored with an id;
report findings can cite evidence ids. Bounded, permission-checked, redacted, with optional
full-traffic capture (§H.4) under the same rules.

**Coverage ledger** (`agentic/coverage.py`). Tracks which vulnerability classes/points were
probed and which were not, so the report can state coverage instead of implying completeness.

**Tools** (`agentic/tools/` — the shipped set is read-only; any state-changing action goes
through the approval gate above):
`awptf_scan_tool` (wrapper for any `ScannerBase` module — findings pass through unchanged with
`source="agentic"`, run id, step and `evidence_ref`), `payload_lookup_tool` (offline lookup in an
operator-configured local payload directory — no network), `nmap_tool` (local `nmap` binary via
argv list, one host, `-oX` XML parsed to findings), `subdomain_tool` (enumeration of the
registered domain — the one explicit scope exception, re-validated against the authorised
target), `server_analysis_tool` (one GET, banners/version disclosure parsed locally),
`vuln_lookup_tool` (offline product/version lookup in the operator's local DB — no outbound
request) and `browser_tool` (headless Chromium via Playwright — optional dependency — for
rendered pages, with route interception and WebSocket scope). Tools whose binaries are missing
are reported as unavailable, never installed. No tool may bypass `core/verification.py`:
agentic findings enter the pipeline as `suspected` at most.

**Run records, state ledger and replay** (`agentic/storage.py`, `replay.py`). Each run is recorded
under the agentic run store (plan, steps, tool calls, model calls, evaluator decisions, approvals,
usage counters); `--agentic-replay RUN_ID` replays a recorded run using the recorded LLM responses,
approvals and tool outcomes — no provider call, no target request. `--delta` works with
`--agentic` and includes the agentic findings.

**Reports.** With `--agentic`, the reports gain an `agentic` block (run id, steps, coverage,
approvals, usage) and agentic findings go through the same normalisation, CVSS, verification,
attack-chain and MITRE pipeline as native findings. `--fail-on-include native|agentic|both`
controls whether agentic findings count toward the exit code.

**Exit codes.** Same contract (0/1/2); `--agentic-replay` returns 0 on completion and 2 on
refusal; a rejected profile is exit 2 before any request.

**Prompt-injection testing** (Phase 8s). The agentic plane is tested against a hostile HTML
target, a mocked out-of-scope planner, admin-path denial, the state-changing approval gate and
the anti-hallucination gate (`agentic/tests/test_prompt_injection_phase8s.py`).

## 12. Compliance layer (Layer 3)

Deterministic mapping of findings onto framework controls — **no LLM, no inference, no network**.
Operator guide: [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md).

```bash
python main.py -u https://app.example --json --compliance all            # every loaded catalog
python main.py -u https://app.example --json --compliance nist_ai_rmf,iso_42001
python main.py -u https://app.example --compliance acme_internal \
  --compliance-catalog ./acme-catalog.yaml                              # operator catalog
```

**Built-in catalogs** (`compliance/catalogs/*.yaml`, shipped as data — all currently version
`0.1-proposed`, a draft label surfaced in the report):

| `--compliance` name | Scope |
|---|---|
| `nist_ai_rmf` | NIST AI Risk Management Framework control mapping |
| `iso_42001` | ISO/IEC 42001 AI management-system control mapping |
| `eu_ai_act` | EU AI Act obligation mapping |

**What it does:** maps each finding to the selected framework's controls by a fixed lookup
(`compliance/engine.py`, finding kinds in `compliance/finding_kinds.py`), adds one
`compliance_refs` entry per finding/control, and writes a `compliance` block into JSON, SARIF,
HTML and Markdown. Every control of the catalog appears exactly once: with its findings, or as
`no_finding` with the evidence ids the run collected.

**What it does not do:** give legal advice, certify compliance, interpret the target's own
documentation or invent a control id. **"No finding" is not "compliant"** — it means no finding
was raised for that control during this scan. Every compliance block carries `NOT_LEGAL_ADVICE`,
and a catalog without a disclaimer containing "not legal advice" is rejected by the loader.

**Operator catalogs** (`--compliance-catalog PATH`, or `compliance.catalog_paths` in
`config.yaml`): data-only YAML/JSON validated like the built-ins (key allow-lists,
execution-shaped keys rejected, closed finding-kind vocabulary, disclaimer required); a catalog
with the same framework slug replaces the built-in for that run.

**Off by default:** without `--compliance` nothing in `compliance/` runs and the four reports are
byte-identical to the pre-compliance baseline (`tests/test_compliance_byte_identical.py`).

## 13. Safety model

| Control | Behaviour |
|---|---|
| Authorization | every entry point states the target is authorized; automation profiles require `explicitly_authorized: true` and a matching `scope`; the CLI requires `--url` or a profile |
| Scope and host policy | every request is bound to the target host/scope; `allow_hosts`/`block_hosts` in agentic profiles; scope-expanding profiles are exit 2 |
| No state-changing requests to admin paths | the `api` module only probes admin functions that answer a GET; state-changing HTTP methods are never sent for those checks |
| Off-origin forms | crawler never submits forms that post to another origin, and never follows logout/sign-out URLs |
| Cookie handling | `--cookie` values are sent to the target host only, never written to reports |
| Approval gate (Layer 2) | state-changing agentic actions denied unless explicitly approved (interactive, out-of-band per-action, or pre-approved in the profile) |
| Budget | hard step / tool-call / wall-clock caps on the agentic loop |
| Untrusted evidence | target text is framed as data in LLM prompts; prompt-injection tests cover a hostile target |
| LLM review privacy | only redacted excerpts leave the machine, only when the operator enables it, keys from env only |
| Redaction | cookies/credentials/tokens are removed from stored evidence, network events, reports and LLM payloads |
| Rate-limit etiquette | passive observation, bounded backoff, pause-and-wait; **no** IP rotation, MAC spoofing, proxy hopping or block evasion |
| Clean-room design | the agentic/compliance design's provenance and public-origin patterns are documented in [`docs/CLEANROOM.md`](docs/CLEANROOM.md) |

## 14. Architecture

### 14.1 How a scan runs

```
CLI (main.py) --url / --modules / --cookie / --header / --proxy / --threads
      |
      v
Session setup (cookies, headers, proxy, TLS verify, rate-limit guard)
      |
      +-- [1/3] target-level modules (concurrent, --threads):
      |         headers, info, bac, crypto, auth, ssrf, api, ai
      |
      +-- [2/3] crawler (same-origin, depth/page limited; forms + URL params;
      |         robots.txt / sitemap.xml / JS hints / comments / Link / 404 pages;
      |         never logout URLs, never off-origin forms)
      |
      +-- [3/3] endpoint-level modules (concurrent):
                sqli, xss, lfi, ssti, xxe, cmdi, nosqli, ldap, deser, xpath, graphql
                (+ bac:params, ssrf:params, crypto:params)
      |
      v
MITRE ATT&CK / ATLAS mapping (utils/mitre.py)
      |
      v
False-positive filter (baseline fingerprinting + captured-response signatures)
      |
      v
Result collector (normalise, dedupe by type + normalised URL + parameter,
                  keep highest severity, occurrence count, deterministic order)
      |
      v
Verification taxonomy (confirmed / suspected / unverified + reason)
      |
      v
CVSS v3.1 scoring (CWE -> title keyword -> severity fallback)
      |
      v
Attack chain correlation (rule registry; distinct finding per step)
      |
      +--> optional: --llm-verify / --llm-promote (advisory or promotion)
      +--> optional: --agentic (Layer 2 loop, after the native scan)
      +--> optional: --compliance (Layer 3 mapping, before reporting)
      +--> optional: --delta / --import-report (ledger-based comparison, ingestion)
      |
      v
Reports: HTML (always) | JSON | Markdown | SARIF 2.1.0
```

A module that raises is reported in the summary (`module_errors`) and the scan continues.
Results are merged in a fixed order, so the same target produces the same report regardless of
`--threads`. Test-side: `tests/test_engine_and_dedup.py`, `tests/test_v213_regressions.py`.

### 14.2 Package layout

```
web-vuln-scanner/
├── main.py                 CLI entry point and scan orchestrator
├── config.yaml             defaults: scan, modules, auth, false_positive, llm_verify,
│                           agentic, rate_limit, compliance
├── core/                   engine layer
│   ├── scanner_engine.py   ThreadPoolExecutor module runner with per-job isolation
│   ├── result_collector.py normalisation, dedup, occurrence counts, CVSS, ordering
│   ├── attack_chain.py     rule-based chain correlation
│   ├── cvss.py             CVSS v3.1 base score calculator
│   ├── verification.py     confirmed/suspected/unverified taxonomy + classifiers
│   ├── llm_verifier.py     optional advisory LLM review (off by default)
│   ├── delta.py            run-to-run comparison
│   ├── rate_limit_manager.py per-host backoff, Retry-After, pause + authorized resume
│   ├── network_monitor.py  connection-health diagnostics (never findings)
│   └── scope.py            host policy / scope checks
├── modules/                19 scanner modules + crawler.py, scanner_base.py,
│                           rate_limit_detector.py, false_positive_filter.py
├── reporter/               html_reporter.py, json_reporter.py, markdown_reporter.py,
│                           sarif_reporter.py
├── ingest/                 SARIF / native-JSON import, normalisation, validation
├── automation/             profile_loader.py, scheduler.py, state.py, runner.py,
│                           execution_history.py
├── agentic/                orchestrator.py, planner.py, plan.py, anti_hallucination.py,
│   │                       evaluator.py, executor.py, llm_client.py, approval.py,
│   │                       classify_action.py, budget.py, coverage.py, evidence_store.py,
│   │                       replay.py, storage.py, profile.py, domain_scope.py,
│   │                       tool_registry.py, tools/ (7 tools), tests/
│   └── tools/              awptf_scan, payload_lookup, nmap, subdomain, server_analysis,
│                           vuln_lookup, browser (Playwright)
├── compliance/             catalog.py, data_model.py, engine.py, finding_kinds.py,
│   │                       report_block.py, catalogs/*.yaml (3 built-ins), tests/
├── utils/                  logger.py, config.py, mitre.py, payload_loader.py
├── data/                   payload files per module (+ bac/auth/paths/payloads/wordlist)
├── docs/                   AGENTIC.md, AGENTIC_DESIGN.md, COMPLIANCE.md, CLEANROOM.md,
│                           images/
├── tests/                  52 test modules + fixtures/ + MODULE_TEST_PLAN.md
├── output/                 generated reports + .automation ledger (gitignored)
├── .github/workflows/ci.yml  CI: tests (Py 3.10–3.13), flake8 gate, bandit, Docker build
├── Dockerfile              python:3.12-slim, non-root user, /app/output volume
├── pyproject.toml          packaging + pytest/coverage/bandit/mypy config
├── requirements.txt / requirements-dev.txt
├── CHANGELOG.md, CONTRIBUTING.md, SECURITY.md, DISCLAIMER.md, LICENSE
```

### 14.3 Component responsibilities and module interaction

| Component | Responsibility |
|---|---|
| `main.py` | CLI parsing, session construction, rate-limit guard, scan phase orchestration, ingestion, LLM review, delta, agentic/compliance wiring, report dispatch |
| `core/scanner_engine.py` | `run_jobs()` — concurrent job runner with per-job session and error isolation |
| `core/result_collector.py` | Finding normalisation, URL-normalised dedup, occurrence counts, CVSS scoring, deterministic ordering |
| `core/verification.py` | Assigns `verification_status` / `verification_reason` from evidence already captured |
| `core/attack_chain.py` | Rule-based correlation into multi-step chains |
| `core/cvss.py` | CVSS v3.1 base score; preset chosen by CWE → keyword → severity, source recorded |
| `core/rate_limit_manager.py` | Per-host backoff, `Retry-After`, pause + `authorize_resume` |
| `modules/scanner_base.py` | Standardised finding schema, response-context capture, shared logging |

**Target-level modules** (`headers`, `info`, `bac`, `crypto`, `auth`, `ssrf`, `api`, `ai`) run
against the target origin without crawl results. **Endpoint-level modules** consume forms and
URL parameters from `modules/crawler.py`; forms keep the values a browser would send (hidden
fields, submit buttons and checkboxes are never overwritten with a payload), and POST-origins
outside the target and logout forms are not tested. A new module subclasses `ScannerBase` and
registers in `main.py` — no engine changes (see `CONTRIBUTING.md`).

## 15. Testing and QA status

```
2134 passed, 5 skipped     scanner (pytest, 2026-12-31; tests/ + agentic/tests/ + compliance/tests/)
460 passed, 2 skipped      AWPTF Web Console backend (pytest, 2026-12-31)
179 passed                 AWPTF Web Console frontend (vitest, 32 files, 2026-12-31)
```

```bash
pip install -r requirements-dev.txt
pytest                 # testpaths: tests, agentic/tests, compliance/tests
pytest --cov           # coverage settings in pyproject.toml (source: core, modules, reporter, utils)
```

The last recorded coverage figure was 86% of the scanner's statements and branches. Unit-test
coverage measures code correctness, **not** detection accuracy — see [§16](#16-evaluation-results-dvwa)
for the lab measurements and `tests/MODULE_TEST_PLAN.md` for per-module notes.

**Why 5 tests skip:** the official SARIF 2.1.0 schema is not vendored (a structural-subset schema
in `tests/fixtures/` is checked instead); byte-identical tests skip when the baseline git tag is
unavailable; POSIX permission-bit / symlink tests skip on Windows; Playwright/Chromium tests skip
when no browser is installed.

**Where the tests live:**

| Area | Test modules |
|---|---|
| Modules | `test_sql_injection`, `test_xss_scanner`, `test_lfi_scanner`, `test_ssti_scanner`, `test_ssti_config_proof`, `test_xxe_scanner`, `test_cmdi_scanner`, `test_nosqli_scanner`, `test_ldap_scanner`, `test_deser_scanner`, `test_xpath_scanner`, `test_graphql_scanner`, `test_sqli_union_proof`, `test_header_auditor`, `test_info_disclosure`, `test_broken_access_control`, `test_broken_auth`, `test_ssrf_scanner`, `test_api_scanner`, `test_ai_scanner`, `test_crawler_module`, `test_phase12c_crawler` |
| Post-processing | `test_false_positive_filter`, `test_phase1_response_context`, `test_phase21_evidence_capture`, `test_phase2_verification`, `test_phase22_classification`, `test_post_processing`, `test_attack_chain`, `test_phase4_predicates` |
| Engine / ingest | `test_engine_and_dedup`, `test_phase7_ingest_dedup`, `test_payload_extensions` |
| LLM review | `test_phase5_llm_verifier` |
| Reporting | `test_phase6_sarif`, `test_phase9_reporting` |
| Automation / CLI | `test_phase7_automation`, `test_phase7_cli`, `test_phase7_delta`, `test_phase7_delta_promote`, `test_phase9_cli`, `test_v213_regressions` |
| Rate limits / network | `test_phase9_rate_limit`, `test_phase9_network_monitor`, `test_phase9_crawler_logout`, `test_phase9_integration` |
| Compliance | `compliance/tests/*` (catalog, engine, finding kinds, built-ins, phase 8/12 mappings) + `tests/test_compliance_*` (CLI, reporter, e2e, byte-identical) |
| Agentic plane | `agentic/tests/*` (orchestrator, planner, plan, anti-hallucination incl. phase 8/12, approval, budget, coverage, evidence store, executor, evaluator, tools, replay, storage, scope, profiles, e2e, wiring, payload generation, prompt-injection phase 8s) |

Tests use HTTP response mocking (`responses`); end-to-end tests start a local server on
`127.0.0.1`. No external network is required.

## 16. Evaluation results (DVWA)

Recorded scans of a local DVWA container at its three security levels (authenticated session
passed with `--cookie`; reports in `output/dvwa_<level>.{html,json,sarif}`), made with scanner
**v2.1.1**:

| Measure | Low | Medium | High |
|---|---|---|---|
| Findings | 24 | 22 | 15 |
| Confirmed / suspected | 17 / 7 | 16 / 6 | 13 / 2 |
| SQL injection (confirmed) | 2 | 1 | 0 |
| Attack chains | 1 | 1 | 1 |

One finding per level is a known false positive: v2.1.1 reported a CRITICAL confirmed path
traversal on `/instructions.php?doc=` because it matched the word `localhost` in the page text
(no file content). The traversal on `/vulnerabilities/fi/` (low and medium) is real, with
`/etc/passwd` lines in the evidence. v2.1.3 matches file-content patterns absent from a baseline
and has a regression test for this case. **DVWA has not been re-scanned since v2.1.1**, so
v2.1.2/v2.1.3 precision and recall are not yet measured; a production-site scan with v2.1.1
measured about 26% precision, which drove the v2.1.2 precision fixes. Precision on DVWA is not
scored (extra positives need ground-truth labels); Juice Shop and WebGoat have not been scanned.

## 17. Known limitations

| Area | Limitation |
|---|---|
| SQLi | Time-based findings are always `suspected` (a delay is evidence, not proof); at most 12 payloads of each kind are tried per target |
| Session token entropy | Estimated from one cookie's length and alphabet — finds short tokens, not long predictable ones |
| Default credentials | Needs an HTML login form or conventional field names; a JavaScript-only login is not driven. Credential pairs per login URL are capped (`auth.max_credential_tests`, default 8) to avoid locking real accounts |
| Measured accuracy | v2.1.2 and v2.1.3 have not been re-run on DVWA or the production site, so their precision and recall are unknown |
| BAC / BOLA confirmation | `bac` IDOR/forced-browsing/verb-tampering and `api` BOLA stay `suspected`: `confirmed` would need sensitive-content-marker extraction (BAC) or a second identity/baseline (BOLA) — out of scope; reported honestly rather than inflated |
| NoSQLi / LDAP / XPath | GET-only over URL parameters and GET forms; error-based (NoSQLi also has a `$where` timing probe and a `$ne`/`$eq` boolean contrast). POST / JSON request bodies are not tested |
| Deserialization | Benign malformed / made-up-class probes only — no gadget chain is ever sent; JSON type-hint errors are an indicator, not RCE |
| GraphQL | Introspection / configuration-focused (introspection, depth, alias, batching, verbose errors) — not a full query or mutation test suite |
| Crawler discovery | Candidate endpoints come from `robots.txt`, `sitemap.xml`, JS path hints, HTML comments, `Link` headers and 404 pages (each source capped, same-origin, never session-terminating); candidate parameter names are exposed but not fanned out as new native per-module requests |
| Agentic planner | Attack-type suggestions, chain discovery and coverage-driven guidance are prompt text only — the plan is still validated against the tool catalogue, budget and scope |
| Crawling | Depth-limited; JS-rendered SPAs need the `browser` tool (Playwright) or external tooling |
| XSS | Reflection-based detection only; DOM-based and stored XSS need runtime execution or two-phase retrieval |
| Authentication | Session cookie passthrough only: the scanner does not log in for an authenticated scan, renew tokens or handle MFA |
| CSRF / Stored XSS | Out of scope (browser-context execution; two-phase submit-retrieve carries persistence risk on production targets) |
| Payload files | `data/bac.txt`, `auth.txt`, `paths.txt` are appended to the hardcoded lists of `bac`/`auth`/`info` (hardcoded lists authoritative); `robots.txt`/`sitemap.xml` rows and query-only `?…` rows are skipped to keep false-positive guards. `--modules all` includes all 19 modules |
| Console | Login throttling is per client address (guessing spread over many addresses is not stopped); an access token stays valid up to 15 minutes after logout; the session cookie appears in the scanner's argv while a scan runs |

## 18. Releases and phase history

| Release / tag | Highlights |
|---|---|
| **2.1.0** | response-context capture and verification taxonomy; attack-chain rules with evidence predicates; optional advisory LLM review; SARIF 2.1.0; automation profiles, scheduling, report import, delta; rate-limit and network management |
| **2.1.1** | crawler no longer follows logout/sign-out URLs; auto-pause only on 429 or 503 with `Retry-After` (not 403) |
| **2.1.2** | precision release: exact unencoded reflection for XSS, soft-404 detection, 403-sibling baseline for info disclosure, stricter PHP-error / AI-endpoint / HSTS / cookie rules, attack-chain false-chain fixes, cookie values never written to reports |
| **2.1.3** (`b899754`, merge of PR #2) | correctness and safety from a line-by-line review: no state-changing requests to admin paths, no off-origin forms, cookies to target only, `--proxy` honoured by API checks, CSRF tokens preserved, time-based SQLi with baseline, content-based traversal/SSRF evidence, real login forms, legacy engine removed (see `CHANGELOG.md`) |
| `v2.1.3-agentic-phase3` | agentic orchestration: LLM client, plan schema, planner, anti-hallucination gate, executor, evaluator, orchestrator, replay, CLI wiring, real `agentic_usage` numbers |
| `v2.1.3-agentic-phase4` | read-only reconnaissance tools and per-class extractors |
| `v2.1.3-agentic-phase5` | compliance layer (Layer 3): data model, catalog format, finding kinds, mapping engine, CLI wiring, reporter integration, built-in catalogs (`0.1-proposed`), byte-identical check |
| `v2.1.3-agentic-phase6` | Playwright `browser` tool for SPAs: route interception, WebSocket scope, gate extractors, profile keys |
| `v2.1.3-agentic-phase8` (`48616aa`) | detection coverage: `lfi`, `ssti`, `xxe`, `cmdi`; payload-file extensions; finding kinds 17 → 21; catalog additions |
| — security phase 8s | prompt-injection test coverage (hostile target, mocked out-of-scope planner, admin-path denial, state-changing approval gate, anti-hallucination proofs) |
| **`v2.1.3-agentic-phase12`** (`d96b024`, current `main`) | detection depth: `nosqli`, `ldap`, `deser`, `xpath`, `graphql` (19 native modules); UNION SELECT DB-version proof; SSTI `{{config}}` field-name proof; crawler discovery enhancements; planner improvements; LLM payload generation for 7 modules; payload-deny extension; compliance finding kinds; docs |

**Unreleased fixes (in `CHANGELOG.md`):** Docker image copies `compliance/` (container crashed
without it); packaging includes `agentic*` and `requires-python >=3.10`; `/.well-known/security.txt`
is no longer reported as an exposed sensitive file; the byte-identical SARIF test tolerates
same-second runs; `auth` credential pairs back to **8** by default and configurable via
`auth.max_credential_tests` (`0` skips default-credential attempts).

## 19. Roadmap

- [x] SARIF output for GitHub Code Scanning (v2.1.0)
- [x] Run-to-run delta reporting (v2.1.0)
- [x] Time-based SQLi with a baseline; unused legacy engine removed (v2.1.3)
- [x] GraphQL introspection and enumeration module (v2.1.3, Phase 12)
- [x] LFI / SSTI / XXE / command-injection modules wired to their payload files (Phase 8, Phase 12)
- [ ] Re-scan DVWA and the production site with v2.1.3 to measure precision and recall
- [ ] Vendor the official SARIF 2.1.0 schema so the skipped schema test can run
- [ ] YAML-defined custom scan rule engine (no Python required)
- [ ] Stored XSS detection via a sandboxed two-phase approach
- [ ] WebSocket security testing module
- [ ] JavaScript-rendered SPA support without the agentic browser tool

## 20. AWPTF Web Console

A **separate application** (FastAPI + React/TypeScript, own repository) that runs this scanner
unmodified as a subprocess (`python scanner/main.py …`) and never imports scanner code, so
detection is identical in a pipeline and in the console. It is pinned to this commit:
**`d96b024` (tag `v2.1.3-agentic-phase12`)** via its `scanner/` git submodule and
`SCANNER_EXPECTED_VERSION` / `SCANNER_EXPECTED_COMMIT`.

Beyond multi-user access, targets, live scan log, findings, reports (JSON/HTML/Markdown/SARIF),
comparison, the agentic run panel + approval queue, compliance viewer + catalog uploads and an
audit trail, the console adds:

- **exposure graph + cases + case chat + preflight** decision engine;
- **assistant** — ChatGPT-style chat threads with 25 console tools (read tools inline, write
  tools as approval cards; `launch_scan` pinned to the target the operator registered);
- **Autopilot missions** — an engagement style (`quick_triage`, `standard`, `deep`, `api_first`,
  `ai_llm`, `compliance_audit`, `polite_lowprofile`, `lab_local`) + objective → planner phases →
  approve plan → phase-by-phase run inside a hard budget, with pause/resume checkpoints, an
  approval card for any write outside the plan, a grounding guard that rejects narration-only
  phase summaries and a retry for an empty report;
- **Autonomous Analysis Mode** — per-mission, off by default, typed confirmation; auto-approves
  only `console_state` actions while `target_state` and preflight decisions stay human;
- security: Argon2id, short-lived JWTs with rotating refresh tokens, TOTP MFA, HIBP password
  policy, login throttling, RBAC (admin / operator / viewer), server-side scope validation that
  refuses private/loopback/link-local/metadata targets, encrypted-at-rest session cookies and
  LLM keys, secret redaction in stored findings and downloads, production boot guard.

Console test counts: backend **460 passed, 2 skipped**, frontend **179 passed** (2026-12-31).
See the console repository's README, `docs/SECURITY.md` and `docs/ARCHITECTURE.md`.

## 21. Safe testing environment

Use intentionally vulnerable applications for authorized lab testing:

```bash
# DVWA (Damn Vulnerable Web Application) — low security level
python main.py -u http://localhost:8080 --cookie "security=low; PHPSESSID=test" -v

# With all report formats
python main.py -u http://localhost:8080 --cookie "security=low; PHPSESSID=test" \
  --json --markdown --sarif -v

# Run DVWA locally in Docker, then scan it
docker run --rm -d -p 8080:80 vulnerables/web-dvwa
python main.py -u http://localhost:8080 --json --markdown -v
```

Other recommended lab targets: [DVWA](http://dvwa.co.uk/), [WebGoat](https://owasp.org/www-project-webgoat/),
[Juice Shop](https://owasp.org/www-project-juice-shop/).

Scanning through a proxy (Burp, ZAP) for inspection:

```bash
python main.py -u http://target.com --proxy http://127.0.0.1:8080 -v
```

Agentic + compliance example (bring your own OpenAI-compatible provider; key from env):

```bash
export AGENTIC_API_KEY=...          # or LLM_VERIFY_API_KEY for --llm-verify
python main.py -u https://lab.example --modules all --agentic --agentic-max-steps 20 \
  --compliance all --json --sarif -o lab_report
```

## 22. Tech stack and contributing

| Component | Technology |
|---|---|
| Language | Python 3.10+ (CI matrix 3.10–3.13) |
| HTTP / parsing | `requests` ≥ 2.31, `beautifulsoup4` ≥ 4.12, `urllib3` ≥ 2.0 |
| Config / output | `PyYAML` ≥ 6.0, `colorama` ≥ 0.4.6 |
| Testing | `pytest`, `pytest-cov`, `responses` (HTTP mocking), `jsonschema` |
| Static analysis | `flake8` (CI gate: `E9,F63,F7,F82`), `bandit -ll`, `mypy` config |
| Packaging | `pyproject.toml` (setuptools), `Dockerfile` (python:3.12-slim, non-root) |
| CI/CD | GitHub Actions: tests (Py 3.10–3.13, coverage), bandit, Docker build + smoke test |

Contributions: see [`CONTRIBUTING.md`](CONTRIBUTING.md) — development setup, the module authoring
guide (subclass `ScannerBase`, register in `main.py`, add `data/<module>.txt`, tests), and the PR
process. Before opening a PR: `pytest` and
`flake8 . --select=E9,F63,F7,F82 --show-source --statistics`.

Design documents: [`docs/AGENTIC.md`](docs/AGENTIC.md) (operator guide),
[`docs/AGENTIC_DESIGN.md`](docs/AGENTIC_DESIGN.md) (design authority, §A–§M),
[`docs/COMPLIANCE.md`](docs/COMPLIANCE.md), [`docs/CLEANROOM.md`](docs/CLEANROOM.md).

## 23. Security policy, disclaimer and license

- **Security policy / disclosure:** [`SECURITY.md`](SECURITY.md).
- **Disclaimer:** [`DISCLAIMER.md`](DISCLAIMER.md). **Authorized testing only.** This tool is
  intended for use against systems you own or have explicit written authorization to test.
  Unauthorized use against third-party systems is illegal. Compliance output is **not legal
  advice**; "no finding" does not mean "compliant".
- **License:** [MIT](LICENSE).

---

**Author:** Nitesh Ghimire — Security Researcher · GitHub:
[@niteshghimire0147](https://github.com/niteshghimire0147)

