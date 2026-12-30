# 🛡️ Web Vulnerability Scanner (AWPTF) v2.1.3

> **A modular, CI-ready Web + API + AI Security Testing Framework built for modern penetration testing and DevSecOps pipelines.**

[![CI](https://github.com/niteshghimire0147/web-vuln-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/niteshghimire0147/web-vuln-scanner/actions)
[![Version](https://img.shields.io/badge/Version-2.1.3-blue)]()
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)](https://python.org)
[![OWASP](https://img.shields.io/badge/OWASP-Top%2010%20%7C%20API%20%7C%20AI-red)](https://owasp.org)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK%20Mapped-orange)](https://attack.mitre.org)
[![Tests](https://img.shields.io/badge/Tests-2134%20passing%2C%205%20skipped-brightgreen)]()
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)
[![Authorized Use Only](https://img.shields.io/badge/Use-Authorized%20Testing%20Only-yellow)]()

---

## ⚡ Key Capabilities

| | Capability |
|---|---|
| 🔍 | Web Vulnerability Scanning — OWASP Top 10 (2021) |
| 🌐 | API Security Testing — OWASP API Top 10 (2023) |
| 🤖 | AI / LLM Security Testing — OWASP AI Top 10 (2025) |
| 🧠 | Attack Chain Correlation Engine |
| 📊 | CVSS v3.1 Severity Scoring — per finding, automatically applied |
| ⚡ | Concurrent module execution (`--threads`, default 4) with per-module error isolation and reproducible, deduplicated output |
| 🧾 | HTML Report (always) + optional JSON / Markdown / SARIF output |
| 🐢 | Responsible rate-limit management — honours `Retry-After`, bounded backoff, per-host pause + authorized resume (no IP/MAC/proxy rotation) |
| 🔐 | CI/CD Security Gate Support — configurable exit code threshold (`0` clean · `1` findings · `2` configuration error) |
| ✅ | Evidence-based verification label on every finding (`confirmed` / `suspected` / `unverified`) with a recorded reason |
| 🔁 | Declarative automation profiles, bounded scheduling, delta between runs and SARIF / JSON report import |
| 🧑‍⚖️ | Optional, off-by-default advisory LLM review of uncertain findings (bring your own OpenAI-compatible provider) |
| 🖥️ | [AWPTF Web Console](#awptf-web-console) — multi-user browser front end that runs this scanner unmodified |

---

## Table of Contents

- [Why This Project Matters](#why-this-project-matters)
- [Attack Chain Intelligence](#-attack-chain-intelligence)
- [Security Coverage Matrix](#security-coverage-matrix)
- [MITRE ATT&CK Mapping](#mitre-attck-mapping)
- [Security Methodology](#security-methodology)
- [Architecture Overview](#architecture-overview)
- [Installation](#installation)
- [Usage](#usage)
- [CI/CD Integration](#cicd-integration)
- [Scanner Modules](#scanner-modules)
- [Payload System](#payload-system)
- [False-Positive Filtering](#false-positive-filtering)
- [Report Output](#report-output)
- [Verification Status](#verification-status)
- [Automation, Delta & Report Ingestion](#automation-delta--report-ingestion)
- [Optional LLM Finding Verification](#optional-llm-finding-verification-bring-your-own-provider)
- [Rate-Limit & Network Management](#rate-limit--network-management)
- [Evaluation Results (DVWA)](#evaluation-results-dvwa)
- [AWPTF Web Console](#awptf-web-console)
- [Testing](#-testing)
- [Safe Testing Environment](#safe-testing-environment)
- [Tech Stack](#tech-stack)
- [Changes Since 2.0](#changes-since-20)
- [Known Limitations](#known-limitations)
- [Roadmap](#roadmap)
- [Key Highlights](#-key-highlights)
- [Disclaimer](#disclaimer)

---

## Why This Project Matters

### The Attacker's Perspective

Real-world intrusions rarely exploit a single vulnerability in isolation. Attackers chain discoveries: an exposed `.git/config` leaks credentials, which enables authenticated access to an admin endpoint with broken authorization, which exposes a SQL injection vector. Scanners that report individual findings without modeling these relationships underrepresent actual organizational risk.

This tool is built around **attack chain correlation** — it identifies how vulnerabilities compound, not just that they exist. Every finding is cross-referenced against adjacent findings to surface exploitable paths that a flat, line-item report would miss.

### Why CVSS v3.1 Scoring

[CVSS v3.1](https://www.first.org/cvss/v3.1/specification-document) provides a vendor-neutral, standardized severity score (0.0–10.0) derived from attack vector, complexity, privileges required, user interaction, and impact scope. Severity labels alone (High/Medium/Low) are insufficient for prioritization across heterogeneous findings. CVSS scores enable:

- Consistent severity comparison across vulnerability classes
- Risk-based remediation prioritization
- Alignment with industry-standard vulnerability databases (NVD, CVE)
- CI/CD gate logic based on numeric thresholds

### Why Attack Chains Matter

Vulnerability correlation transforms isolated findings into actionable threat models. An information disclosure finding (CVSS 5.3) combined with an authentication bypass (CVSS 7.5) may collectively enable full account takeover — a combined risk profile that neither finding expresses alone. The `core/attack_chain.py` engine models these relationships explicitly.

---

## 🔥 Attack Chain Intelligence

Traditional scanners report vulnerabilities in isolation. This framework correlates findings into **multi-step attack chains** that reflect how real adversaries operate.

### Attack Chain Flow Diagram

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                        ADVERSARY ENTRY POINTS                               │
├──────────────┬──────────────────┬──────────────────┬────────────────────────┤
│  Info Leak   │   SQL Injection  │   XSS / CSRF     │   API / SSRF           │
│  A05:2021    │   A03:2021       │   A03:2021        │   A10:2021             │
└──────┬───────┴────────┬─────────┴────────┬──────────┴──────────┬────────────┘
       │                │                  │                     │
       ▼                ▼                  ▼                     ▼
┌──────────────┐ ┌─────────────┐ ┌────────────────┐ ┌───────────────────────┐
│ .git exposed │ │ DB dump /   │ │ Session cookie │ │ Cloud metadata fetch  │
│ .env leaked  │ │ auth bypass │ │ theft via JS   │ │ 169.254.169.254       │
│ stack trace  │ │ UNION SELECT│ │ DOM injection  │ │ Internal port scan    │
└──────┬───────┘ └──────┬──────┘ └───────┬────────┘ └──────────┬────────────┘
       │                │                │                      │
       └────────┬───────┘                └──────────┬───────────┘
                │                                   │
                ▼                                   ▼
     ┌──────────────────────┐           ┌───────────────────────┐
     │  CREDENTIAL ACCESS   │           │   SESSION HIJACKING   │
     │  T1110 · A07:2021    │           │   T1539 · A07:2021    │
     │  Default creds       │           │   Cookie theft        │
     │  JWT alg confusion   │           │   Token replay        │
     └──────────┬───────────┘           └──────────┬────────────┘
                │                                   │
                └──────────────┬────────────────────┘
                               │
                               ▼
                  ┌────────────────────────┐
                  │   PRIVILEGE ESCALATION │
                  │   T1078 · A01:2021     │
                  │   IDOR · Forced Browse │
                  │   Verb Tampering       │
                  └────────────┬───────────┘
                               │
                ┌──────────────┼──────────────┐
                ▼              ▼              ▼
     ┌──────────────┐ ┌──────────────┐ ┌────────────────┐
     │  DATA THEFT  │ │   LATERAL    │ │  PERSISTENCE   │
     │  T1041       │ │   MOVEMENT   │ │  T1505         │
     │  PII · Keys  │ │  API abuse   │ │  Backdoor user │
     │  DB records  │ │  BOLA chain  │ │  Token plant   │
     └──────────────┘ └──────────────┘ └────────────────┘
```

### Chain Examples — Modeled by the Engine

```
[INFO DISCLOSURE]──────► [BROKEN AUTH]──────────────► [ACCOUNT TAKEOVER]
  .env exposes JWT          Weak secret cracks token      Full admin access

[SQL INJECTION]────────► [AUTH BYPASS]──────────────► [DATA EXFILTRATION]
  UNION SELECT leaks        Password hash exposed          DB dump via API

[XSS]──────────────────► [SESSION HIJACK]────────────► [PRIVILEGE ESCALATION]
  Payload reflected         Cookie stolen via JS           IDOR to admin panel

[SSRF]─────────────────► [CLOUD METADATA]────────────► [CREDENTIAL LEAKAGE]
  URL param injected        AWS IMDSv1 reached             IAM keys extracted

[API MISCONFIGURATION]─► [BOLA]──────────────────────► [UNAUTHORIZED EXFIL]
  No rate limit / auth      Object ID enumerated           All user records dumped

[PROMPT INJECTION]─────► [LLM OUTPUT ABUSE]──────────► [DATA LEAKAGE via AI]
  Instruction override      Unsafe content rendered        Sensitive data in reply
```

**MITRE ATT&CK adversary movement modeled:**
```
Reconnaissance ──► Initial Access ──► Execution ──► Privilege Escalation ──► Exfiltration
   T1592               T1190            T1059             T1078                  T1041
```

Each chain is mapped to MITRE ATT&CK tactics and OWASP categories. The `core/attack_chain.py` engine evaluates all findings against a rule registry at scan completion — a new correlation rule requires only a single `ChainRule` entry, no code changes.

---

## Security Coverage Matrix

### OWASP Web Application Top 10 (2021)

| Module | OWASP Category | Detection Technique |
|---|---|---|
| `bac` | A01: Broken Access Control | IDOR, path traversal, forced browsing, HTTP verb tampering |
| `lfi` | A01: Broken Access Control | Local file inclusion / path traversal over URL parameters and GET forms; frozen file-content marker pairs |
| `crypto` | A02: Cryptographic Failures | HTTP usage, insecure cookies, missing HSTS, credential leakage |
| `sqli` | A03: Injection | Error-based SQLi; time-based blind SQLi measured against a baseline and repeated |
| `xss` | A03: Injection | Reflected XSS, payload injection, reflection validation |
| `ssti` | A03: Injection | Server-side template injection: arithmetic probe plus a second-probe cross-check |
| `cmdi` | A03: Injection | OS command injection: `id`-output markers, and timing probes measured against a baseline, repeated, with a fast control |
| `ldap` | A03: Injection | LDAP injection over URL parameters and GET forms — frozen engine marker **pair** (signature + confirm string) |
| `nosqli` | A03: Injection | NoSQL injection: `$ne`/`$gt`/`$regex`/`$where`/`$exists`/`$in` operator probes, `$where` timing probes and a `$ne`/`$eq` boolean contrast |
| `xpath` | A03: Injection | XPath injection over URL parameters and GET forms — frozen engine-specific error signatures (a 200 response counts) |
| `headers` | A05: Security Misconfiguration | Missing security headers (CSP, HSTS, X-Frame-Options, XCTO) |
| `xxe` | A05: Security Misconfiguration | XML external entity injection (in-band file read, query-parameter XML only) |
| `auth` | A07: Identification & Authentication Failures | Default credentials through the real login form, missing lockout, unsigned or weakly signed JWTs, short session tokens |
| `deser` | A08: Software & Data Integrity Failures | Insecure deserialization: benign malformed / made-up-class serialized bodies (Java, pickle, PHP, YAML, JSON type hints) — no gadget chain |
| `ssrf` | A10: Server-Side Request Forgery | Cloud metadata abuse, loopback, URL injection |

**Not covered:** A04 Insecure Design and A09 Logging & Monitoring Failures have no dedicated module. (A06 version leakage is partially surfaced by `headers`/`info` as information disclosure; A08 is partially covered by `deser`.)

---

### OWASP API Security Top 10 (2023)

| API Risk | Detection Technique |
|---|---|
| API1: BOLA | Object ID manipulation, unauthorized access validation |
| API2: Broken Authentication | Token bypass, session validation failure |
| API3: Broken Object Property Level Authorization | *Not implemented* |
| API4: Unrestricted Resource Consumption | Rate limit bypass, request flooding |
| API5: Broken Function Level Authorization | Admin functions that answer a GET (state-changing methods are never sent) |
| API6: Unrestricted Access to Business Flows | *Not implemented* |
| API7: SSRF | Covered by the `ssrf` module |
| API8: Security Misconfiguration | CORS misconfig, debug exposure; GraphQL introspection / depth / alias / batching / verbose errors (`graphql` module) |
| API9: Improper Inventory Management | Shadow / deprecated API discovery |
| API10: Unsafe API Consumption | *Not implemented* |

---

### OWASP AI Security Top 10 (2025)

| AI Risk | Detection Technique |
|---|---|
| LLM01: Prompt Injection | Jailbreak attempts, instruction override payloads |
| LLM02: Insecure Output Handling | XSS/SSTI payloads in model output |
| LLM03: Training Data Poisoning | *Not implemented* (not observable from a black-box scan) |
| LLM04: Model Denial of Service | Token flooding, resource exhaustion |
| LLM05: Supply Chain Vulnerabilities | Unsafe model/API dependencies |
| LLM06: Sensitive Information Disclosure | Prompt-based data leakage attempts |
| LLM07: Insecure Plugin Design | Plugin/tool execution abuse |
| LLM08: Excessive Agency | *Not implemented* |
| LLM09: Overreliance | *Not implemented* (process risk, not observable from a scan) |
| LLM10: Model Theft | Extraction attempts / model probing |

---

## MITRE ATT&CK Mapping

| Vulnerability | Technique ID | Technique Name | Tactic |
|---|---|---|---|
| SQL Injection | T1190 | Exploit Public-Facing Application | Initial Access |
| XSS | T1059.007 | Command and Scripting Interpreter: JavaScript | Execution |
| SSRF | T1190 | Exploit Public-Facing Application | Initial Access |
| Path Traversal | T1083 | File and Directory Discovery | Discovery |
| IDOR / BOLA / access control | T1078 | Valid Accounts | Defense Evasion |
| JWT signature bypass | T1550.001 | Use Alternate Authentication Material: Application Access Token | Defense Evasion |
| Missing rate limiting | T1110 | Brute Force | Credential Access |
| Default credentials / no lockout | T1110 | Brute Force | Credential Access |
| Cleartext HTTP / missing HSTS | T1040 | Network Sniffing | Credential Access |
| Information Disclosure / headers | T1592 | Gather Victim Host Information | Reconnaissance |
| LLM Prompt Injection | AML.T0051 | LLM Prompt Injection (MITRE ATLAS) | Initial Access |

Mapping is done by `utils/mitre.py:classify()` — CWE first, then ordered title keywords. Findings with no
confident match are left **without** a technique rather than given a wrong one.

---

## Security Methodology

### Scan Phase Architecture

```
CLI Entry Point (main.py)
        │
        ▼
Session Setup ──────── cookies, custom headers, proxy, TLS verification (-k to disable)
        │
        ▼
[1/3] Target-level modules  ── run concurrently (--threads), one session per module
      headers, info, bac, crypto, auth, ssrf, api, ai
        │
        ▼
[2/3] Web Crawler  ── same-origin, depth/page limited (only if sqli/xss/bac/ssrf selected)
        │
        ▼
[3/3] Endpoint-level modules  ── run concurrently
      sqli, xss (forms + URL params); bac, ssrf, crypto (URL params)
        │
        ▼
MITRE ATT&CK / ATLAS mapping   (utils/mitre.py)
        │
        ▼
False-Positive Filter          (drops findings already marked false_positive — see below)
        │
        ▼
Result Collector               (normalise, deduplicate by type + normalised URL + parameter,
        │                       keep highest severity, count occurrences)
        ▼
CVSS v3.1 Scoring              (CWE → title keyword → severity fallback)
        │
        ▼
Attack Chain Correlation       (rule registry; each chain step must be a distinct finding)
        │
        ▼
Report Generator               HTML (always) | JSON | Markdown | SARIF 2.1.0
```

Between the false-positive stage and attack-chain correlation, `core/verification.py` guarantees every
finding an explicit `verification_status` and reason (see [Verification Status](#verification-status)).

A module that raises an exception is reported in the summary (`module_errors`) and the scan continues.
Results are merged in a fixed order, so the same target produces the same report regardless of
`--threads`.

### Module Interaction Model

**Target-level modules** run against the target origin. They inspect server responses, headers,
cookies and well-known paths and do not need crawl results.

**Endpoint-level modules** consume the forms and URL parameters discovered by `modules/crawler.py`.
Forms keep the values a browser would send: hidden fields (anti-CSRF tokens), submit buttons and
checkboxes are never overwritten with a payload. Forms that post to another origin, and logout forms,
are not tested.

**Vulnerability correlation** in `core/attack_chain.py` evaluates the deduplicated finding set against
a rule registry (`CHAIN_RULES`). Rules match on a finding's title, type, evidence, CWE and OWASP ID
using whole-word keywords; each step of a chain must be satisfied by a different finding. Adding a
correlation only requires a new `ChainRule` entry.

### False-Positive Reduction Strategy

`modules/false_positive_filter.py` implements two validators, both unit-tested:

1. **Signature confirmation** — SQLi findings require a recognisable database error pattern; generic
   error pages are rejected.
2. **Reflection validation** — XSS findings require the payload to appear unencoded; HTML-entity-encoded
   reflections (`&lt;script&gt;`) are rejected.

Since v2.1.0 the active modules attach the response that triggered a finding
(`ScannerBase.attach_response_context`: status, allow-listed headers, a bounded body excerpt), so the filter
validates SQLi/XSS findings from that captured context instead of re-requesting the page. A candidate it
cannot confirm is downgraded to `suspected` with a reason and is never silently dropped. Thresholds and
body caps live in `config.yaml` (`false_positive.*`).

---

## Architecture Overview

### Data Flow

```
                         ┌──────────────────────────────┐
                         │     CLI  ·  main.py           │
                         │  URL · modules · auth · proxy │
                         └──────────────┬───────────────┘
                                        │
                         ┌──────────────▼───────────────┐
                         │        Session Setup          │
                         │  cookies · headers · proxy    │
                         └──────────────┬───────────────┘
                                        │
               ┌────────────────────────┴──────────────────────┐
               │                                               │
   ┌───────────▼────────────┐                  ┌──────────────▼──────────────┐
   │    Passive Modules      │                  │       Active Crawler         │
   │  headers  ·  info       │                  │  depth-limited · scoped      │
   │  crypto   ·  auth       │                  │  form extraction             │
   │  api      ·  ai         │                  │  URL param discovery         │
   └───────────┬─────────────┘                  └──────────────┬──────────────┘
               │                                               │
               │                                ┌──────────────▼──────────────┐
               │                                │       Active Modules         │
               │                                │  sqli · xss · bac · ssrf    │
               │                                └──────────────┬──────────────┘
               │                                               │
               └───────────────────────┬───────────────────────┘
                                       │
                         ┌─────────────▼────────────────┐
                         │       Result Collector        │
                         │  deduplicate · normalize      │
                         └─────────────┬────────────────┘
                                       │
                         ┌─────────────▼────────────────┐
                         │     CVSS v3.1 Scoring         │
                         │  0.0 – 10.0  per finding      │
                         └─────────────┬────────────────┘
                                       │
                         ┌─────────────▼────────────────┐
                         │   Attack Chain Correlation    │
                         │  model adversary paths        │
                         │  MITRE ATT&CK · OWASP refs   │
                         └─────────────┬────────────────┘
                                       │
                         ┌─────────────▼────────────────┐
                         │    False-Positive Filter      │
                         │  signature · reflection check │
                         └──────┬──────────┬────────────┘
                                │          │
              ┌─────────────────┘          └─────────────────┐
              │                                              │
   ┌──────────▼──────────┐                     ┌────────────▼────────────┐
   │      HTML Report     │                     │  JSON Report · Markdown  │
   │  visual dashboard    │                     │  SIEM · CI/CD · tickets  │
   └─────────────────────┘                     └─────────────────────────┘
```

### File Structure

```
web-vuln-scanner/
│
├── main.py                       CLI entry point and scan orchestrator
│
├── core/                         Engine layer
│   ├── scanner_engine.py         ThreadPoolExecutor-based module runner
│   ├── result_collector.py       Thread-safe finding aggregator with dedup and CVSS
│   ├── attack_chain.py           Vulnerability correlation and chain modeling
│   ├── cvss.py                   CVSS v3.1 base score calculator
│   ├── verification.py           confirmed / suspected / unverified taxonomy + per-module classifiers
│   ├── llm_verifier.py           Optional advisory LLM review (off by default)
│   ├── delta.py                  Run-to-run comparison (new / resolved / changed)
│   ├── rate_limit_manager.py     Per-host backoff, Retry-After handling, pause + authorized resume
│   └── network_monitor.py        Connection-health diagnostics (never findings)
│
├── modules/                      Scanner modules (one per vulnerability class)
│   ├── scanner_base.py           Abstract base class — standardizes finding schema
│   ├── header_auditor.py         A05:2021 — Security header analysis
│   ├── info_disclosure.py        A05:2021 — Sensitive path and error detection
│   ├── sql_injection.py          A03:2021 — Error-based and time-based blind SQLi
│   ├── xss_scanner.py            A03:2021 — Reflected XSS with reflection validation
│   ├── broken_access_control.py  A01:2021 — IDOR, path traversal, verb tampering
│   ├── cryptographic_failures.py A02:2021 — TLS, cookie flags, HSTS
│   ├── broken_auth_scanner.py    A07:2021 — Default credentials, lockout, JWT
│   ├── ssrf_scanner.py           A10:2021 — Cloud metadata, loopback, header injection
│   ├── api_scanner.py            API Top 10 (2023) — BOLA, rate limits, CORS
│   ├── ai_scanner.py             AI Top 10 (2025) — Prompt injection, model theft
│   ├── crawler.py                Web crawler with form and parameter extraction
│   ├── rate_limit_detector.py    Passive classification of 429 / Retry-After signals
│   └── false_positive_filter.py  Post-scan verification of SQLi / XSS from captured responses
│
├── reporter/                     Output layer
│   ├── html_reporter.py          Interactive HTML dashboard with severity charts
│   ├── json_reporter.py          Machine-readable structured JSON
│   ├── markdown_reporter.py      Human-readable Markdown format
│   └── sarif_reporter.py         SARIF 2.1.0 for GitHub Code Scanning and IDEs
│
├── ingest/                       SARIF / native-JSON report import and normalisation
├── automation/                   Declarative profiles, bounded scheduler, state ledger
├── research/evaluation/          Local DVWA session file (holds a session cookie: do not publish)
├── output/                       Generated reports (and recorded DVWA scans)
│
├── utils/                        Shared infrastructure
│   ├── logger.py                 Structured, color-coded logging (all output to stderr)
│   ├── config.py                 YAML configuration loader
│   ├── mitre.py                  MITRE ATT&CK technique mapping database
│   └── payload_loader.py         OWASP-mapped payload file resolver (-w support)
│
├── data/                         OWASP-mapped payload files (auto-loaded per module)
│   ├── sqli.txt                  SQL injection payloads (error-based, time-based, union)
│   ├── xss.txt                   XSS payloads with reflection marker
│   ├── ssrf.txt                  SSRF probe targets (loopback + cloud metadata)
│   ├── lfi / cmdi / ssti / xxe   Payload files of the lfi / cmdi / ssti / xxe modules (Phase 8)
│   ├── nosqli / ldap / deser / xpath / graphql   Payload files of the five Phase 12 modules
│   └── bac / auth / paths        Appended to the hardcoded lists of bac / auth / info
│
├── tests/                        pytest suite (2139 tests) with HTTP mocking
├── .github/workflows/ci.yml      CI: tests (Py 3.10–3.13), bandit, Docker build
├── pyproject.toml                Packaging + pytest/coverage/bandit/mypy config
├── Dockerfile                    Container image (non-root)
└── config.yaml                   Default scan configuration
```

### Component Responsibilities

| Component | Responsibility |
|---|---|
| `main.py` | CLI argument parsing, session construction, rate-limit guard, scan phase orchestration, ingestion, LLM review, delta, report dispatch |
| `core/verification.py` | Assigns `verification_status` / `verification_reason` to every finding from evidence already captured |
| `core/scanner_engine.py` | `run_jobs()` — concurrent job runner with per-job session and error isolation |
| `core/result_collector.py` | Finding normalisation, URL-normalised deduplication, occurrence counts, CVSS scoring, deterministic ordering |
| `core/attack_chain.py` | Rule-based correlation of findings into multi-step attack chains |
| `core/cvss.py` | CVSS v3.1 base score calculator; preset chosen by CWE → keyword → severity, source recorded per finding |
| `modules/scanner_base.py` | Standardized finding schema factory, shared logging interface |

---

## Installation

```bash
git clone https://github.com/niteshghimire0147/web-vuln-scanner.git
cd web-vuln-scanner

python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

pip install -r requirements.txt

# Optional: development dependencies (testing, linting)
pip install -r requirements-dev.txt

# Or install as a package (adds the `web-vuln-scanner` command)
pip install -e ".[dev]"
```

**Requirement:** Python 3.10+

### Docker

```bash
docker build -t web-vuln-scanner .
docker run --rm -v "$PWD/output:/app/output" web-vuln-scanner \
  --url http://host.docker.internal:8080 --json
```

The image runs as a non-root user and writes reports to `/app/output`.

---

## Usage

```bash
python main.py --url <TARGET> [OPTIONS]

Options:
  --url, -u         Target URL (required)
  --modules         Comma-separated module list (default: all enabled in config.yaml)
                    headers,info,sqli,xss,bac,crypto,auth,ssrf,api,ai (or "all")
  --depth           Crawler recursion depth (default: 2)
  --max-pages       Maximum pages to crawl (default: 50)
  --timeout         HTTP request timeout in seconds (default: 10)
  --delay           Inter-request delay for rate limiting (default: 0)
  --threads         Modules run concurrently (default: 4, max 16; 1 = sequential)
  --cookie          Session cookie string ("PHPSESSID=abc; security=low"); sent to the target host only
  --header          Additional HTTP header — repeatable ("Name: Value")
  --proxy           HTTP/HTTPS proxy URL ("http://127.0.0.1:8080")
  -k, --insecure    Disable TLS certificate verification (verification is ON by default)
  -o, --output      Report base name saved in output/ (default: scan_<host>_<ts>)
  --json            Also save a JSON report  (output/<name>.json)
  --markdown        Also save a Markdown report (output/<name>.md)
  --sarif           Also save a SARIF 2.1.0 report (output/<name>.sarif)
  --import-report   Merge findings from an external report (SARIF/native JSON); repeatable
  --delta           Compare with the previous completed run (no extra requests)
  --automation      Run a declarative automation profile (YAML, data-only)
  --schedule        With --automation: interval (15m/1h/24h); needs --schedule-max-runs
  --schedule-max-runs  Mandatory hard cap on scheduled runs
  --rate-limit-delay   Polite fixed delay (s) before each request per host (overrides config; 0 = off)
  --rate-limit-max-wait  Max single wait (s) before pausing the host for an authorized resume
  --rate-limit-max-events  Max rate-limit events recorded in the report ledger
  -w, --wordlist    Custom payload: file path, folder, or literal string
  --llm-verify      Enable the optional advisory LLM review (off by default)
  --llm-promote     Let a high-confidence LLM verdict change verification_status (implies --llm-verify)
  --fail-on         Exit code 1 threshold: critical / high / medium / none (default: high)
  --version         Print the scanner version
  -v, --verbose     Enable verbose progress output

Exit codes:
  0   No findings at or above --fail-on threshold
  1   Findings detected at or above threshold (security alert, not build failure)
  2   Configuration / authorization failure (unknown module, rejected automation profile,
      malformed imported report, --schedule without --schedule-max-runs)

Defaults for --depth, --max-pages, --timeout, --delay and --threads come from the scan section of
config.yaml; a flag always overrides the file. A module set to false under modules: is left out of
"all", but still runs when it is named in --modules.
```

### Examples

```bash
# Full scan — HTML report auto-saved to output/scan_<host>_<ts>.html
python main.py -u http://testapp.local -v

# Full scan with named report + all formats
python main.py -u http://testapp.local -o report --json --markdown -v

# Injection-focused with authenticated session
python main.py -u http://app.com --modules sqli,xss,bac --cookie "session=abc123"

# Custom payload file override
python main.py -u http://app.com --modules sqli,xss -w custom/my_payloads.txt

# Custom payloads from a folder (loads all .txt files inside)
python main.py -u http://app.com --modules sqli -w custom/sqli-payloads/

# Rate-limited deep crawl
python main.py -u http://app.com --depth 3 --max-pages 200 --delay 0.5

# API and AI security assessment
python main.py -u http://api.target.com --modules api,ai,auth,crypto --json

# Intercept traffic through Burp Suite
python main.py -u http://target.com --proxy http://127.0.0.1:8080 -v

# Polite scan: 0.5s between requests, pause a host if it asks for >30s
python main.py -u http://app.com --rate-limit-delay 0.5 --rate-limit-max-wait 30
```

---

## Rate-Limit & Network Management

AWPTF respects a target's request restrictions. It **passively observes** the responses the
authorized scan already produces (it issues no extra probes to discover thresholds) and, when
a server signals throttling, backs off politely and reports what happened.

| Signal | Classification |
|---|---|
| HTTP `429` | Confirmed rate-limit |
| Explicit `Retry-After` (seconds or HTTP-date) | Confirmed server-requested restriction |
| HTTP `403` alone | *Suspected* blocking (not auto-confirmed) |
| HTTP `503` alone | Service error (not throttling) |
| Connection reset / repeated timeouts | Network event — **never** a vulnerability |

- **Per-host, thread-shared state:** every concurrent module honours the same host's backoff and
  pause, so one thread never keeps hammering a host another thread has paused.
- **Bounded exponential backoff** with a configurable cap; a `Retry-After` is honoured, but if the
  required wait exceeds `maximum_wait_seconds` the host is **paused** rather than the restriction
  being ignored.
- **Automatic pause + authorized resume:** after repeated blocking a host is paused with a recorded
  reason and surfaced to the operator (stderr log + report); it is **never** resumed silently. Resume
  is exposed as a programmatic API — `RateLimitManager.authorize_resume(host)` — for embedding and
  automation. **This release adds no CLI flag, interactive prompt or live-reload for resume:** within a
  single non-interactive CLI run a paused host stays paused for the remainder of that run (its further
  requests fail fast and the pause is reported), and re-running the scan starts fresh.
- **Network diagnostics** (latency, timeouts, resets, recovery) are tracked separately from findings
  and summarised in the report (JSON `network` block, HTML/Markdown *Network & Rate-Limit* section,
  SARIF run `properties.rateLimit`). Events are **redacted** — no headers, cookies, credentials or
  bodies are stored.

Configure under `rate_limit:` in `config.yaml`; override with `--rate-limit-delay`,
`--rate-limit-max-wait`, `--rate-limit-max-events`.

> **Not an evasion tool.** AWPTF deliberately has **no** IP rotation, MAC spoofing, proxy hopping or
> block-bypass behaviour. A fixed operator-configured `--proxy` is ordinary network configuration and
> never changes automatically when a target blocks traffic. If a target blocks access, AWPTF records
> the event, pauses the assessment and waits for an authorized decision.

---

## CI/CD Integration

The scanner is designed as a security gate in automated pipelines. All human-readable output (banner, progress, summary) goes to **stderr**. **stdout** is silent — machine-readable data is written to files only.

### Exit Code Contract

| Code | Meaning |
|---|---|
| `0` | Scan complete — no findings at or above the configured threshold |
| `1` | Security alert — findings detected at or above threshold |
| `2` | Configuration or authorization failure (unknown module, rejected profile, malformed imported report) |

### `--fail-on` Threshold Control

```bash
# Audit-only — always exits 0, findings still reported (never blocks pipeline)
python main.py -u https://staging.app.com --json --fail-on none

# Block only on CRITICAL findings
python main.py -u https://staging.app.com --json --fail-on critical

# Block on HIGH or CRITICAL (default)
python main.py -u https://staging.app.com --json --fail-on high

# Block on MEDIUM and above
python main.py -u https://staging.app.com --json --fail-on medium
```

### Supported CI Platforms

| Platform | Integration Method |
|---|---|
| GitHub Actions | `continue-on-error: true` + `upload-artifact` — see `.github/workflows/ci.yml` |
| GitLab CI | `allow_failure: true` with JSON artifact |
| Jenkins | `catchError(buildResult: 'UNSTABLE')` block |
| Azure DevOps | `continueOnError: true` task flag |

### GitHub Actions Quick Example

```yaml
- name: Security Scan
  id: scan
  run: python main.py --url ${{ vars.STAGING_URL }} --json --fail-on critical
  continue-on-error: true

- name: Upload Report
  uses: actions/upload-artifact@v4
  with:
    name: security-report
    path: output/*.json

- name: Enforce Gate
  if: steps.scan.outcome == 'failure'
  run: echo "CRITICAL findings — review artifact" && exit 1
```

### SARIF → GitHub Code Scanning

```yaml
- name: Security Scan (SARIF)
  run: python main.py --url ${{ vars.STAGING_URL }} --sarif -o scan --fail-on none

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: output/scan.sarif
```

---

## Scanner Modules

| Module | OWASP Reference | Detection Technique |
|---|---|---|
| `headers` | A05:2021 | Missing CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy |
| `info` | A05:2021 | 25+ sensitive path probes, stack trace and verbose error detection |
| `sqli` | A03:2021 | Error-based (18 database-specific signatures) + time-based blind (baseline, repeat and control request) + a bounded UNION SELECT DB-metadata proof |
| `xss` | A03:2021 | Reflected XSS, 8 payload variants, unescaped reflection validation |
| `ldap` | A03:2021 | LDAP injection over URL parameters and GET forms (frozen engine marker pair: signature + confirm string) |
| `nosqli` | A03:2021 | NoSQL operator probes (`$ne`/`$gt`/`$regex`/`$where`/`$exists`/`$in`), `$where` timing, `$ne`/`$eq` boolean contrast |
| `xpath` | A03:2021 | XPath injection over URL parameters and GET forms (frozen engine-specific signatures; a 200 response is evidence) |
| `deser` | A08:2021 | Insecure deserialization: benign malformed / made-up-class probes (Java, pickle, PHP, YAML, JSON type hints) POSTed after a baseline |
| `graphql` | API8:2023 | GraphQL endpoint discovery + read-only introspection, depth, alias, batching and verbose-error probes |
| `bac` | A01:2021 | IDOR, path traversal, forced browsing, HTTP verb tampering |
| `crypto` | A02:2021 | Plaintext HTTP transmission, cookie flag analysis, absent HSTS |
| `auth` | A07:2021 | Default credentials, missing lockout, unsigned JWTs, common HMAC secrets (checked offline), session-token entropy |
| `ssrf` | A10:2021 | Cloud metadata probing (AWS/GCP/Azure), loopback injection, header-based SSRF |
| `api` | API Top 10 (2023) | BOLA, broken auth, rate limiting absence, CORS misconfiguration, shadow APIs |
| `ai` | AI Top 10 (2025) | Prompt injection, insecure output handling, model theft, supply chain exposure |

---

## Payload System

The `sqli`, `xss`, `ssrf`, `nosqli`, `ldap`, `deser`, `xpath` and `graphql` modules load payloads from a matching file in `data/` — no configuration required. The other modules use built-in lists.

| Module | Default file | Contents |
|---|---|---|
| `sqli` | `data/sqli.txt` | Error-based, time-based blind, union-based payloads |
| `xss` | `data/xss.txt` | Reflected XSS payloads with embedded reflection marker |
| `ssrf` | `data/ssrf.txt` | Loopback, IPv6, cloud metadata probe URLs |
| `nosqli` | `data/nosqli.txt` | NoSQL operator and `$where` probe payloads |
| `ldap` | `data/ldap.txt` | LDAP filter metacharacter payloads |
| `deser` | `data/deser.txt` | Benign malformed serialized probe bodies (no gadget chain) |
| `xpath` | `data/xpath.txt` | XPath syntax payloads |
| `graphql` | `data/graphql.txt` | GraphQL introspection / malformed / depth / alias / batch query probes |

At most 12 error-based and 12 time-based SQLi payloads are sent per target. A custom list without a
time-based payload (`SLEEP`, `WAITFOR`, ...) turns the time-based check off.

### Custom Payloads (`-w`)

The `-w` / `--wordlist` flag overrides the default `data/` files for `sqli`, `xss`, `ssrf` and the five Phase 12 modules (`nosqli`, `ldap`, `deser`, `xpath`, `graphql`):

```bash
# Single literal payload (no file needed)
python main.py -u http://target.com --modules sqli -w "' OR 1=1--"

# Single payload file (replaces data/sqli.txt and data/xss.txt for this run)
python main.py -u http://target.com --modules sqli,xss -w custom/my_payloads.txt

# Folder — loads every .txt file inside dynamically
python main.py -u http://target.com --modules sqli -w custom/sqli-payloads/
```

**Priority:** `-w` always overrides `data/` defaults. When no `-w` is given and no `data/<module>.txt` exists, the module falls back to its built-in hardcoded payload list — nothing breaks.

---

## False-Positive Filtering

The scanner applies two-layer false-positive reduction before finalizing findings:

**Pre-scan baseline fingerprinting (per-module)**

- **Broken Access Control**: Before probing any admin/sensitive paths, the scanner fetches a guaranteed-non-existent URL and records its body hash and size. Any path that returns a response identical or near-identical (within 2% body size) to that baseline is silently discarded. This eliminates the most common false positive on SPAs and Next.js / React apps that return HTTP 200 for every route — the client-side router shows a 404 UI, but the server always responds 200.
- **Info Disclosure**: Same baseline fingerprinting — sensitive paths that return the SPA's catch-all `index.html` are suppressed. Content-type validators further confirm that flagged files actually contain the expected content (e.g., `.env` must match `KEY=VALUE` patterns, `.git/HEAD` must match `ref: refs/heads/`).

**Post-scan signature validation** (`modules/false_positive_filter.py`)

- **SQL Injection**: Requires a recognizable database error signature in the response body. HTTP 500 responses not containing DB-specific patterns are suppressed.
- **XSS**: Validates that the injected payload appears *unencoded* in the response. HTML-entity-encoded reflections are classified as non-exploitable and excluded.

Configurable thresholds in `config.yaml`:

```yaml
false_positive:
  enabled: true
  min_body_diff_bytes: 50       # Minimum response delta to flag anomalous behavior
  reflection_threshold: 0.8     # Minimum unencoded reflection match ratio for XSS
```

---

## Report Output

> **Screenshot placeholders** — add your actual screenshots to `docs/images/` and they will render here on GitHub.

### HTML Dashboard

![Scanner Dashboard](docs/images/dashboard.png)
*HTML report — severity breakdown, finding cards, CVSS scores, attack chains, MITRE ATT&CK context*

### Report Output Example

![Report Output](docs/images/output.png)
*Sample scan report showing findings grouped by severity with evidence and remediation guidance*

---

All reports are saved to the `output/` folder automatically. **HTML is always generated.** JSON, Markdown and SARIF are optional extras.

```bash
# Default — HTML only, auto-named
python main.py -u http://target.com
# output/scan_target.com_20260426_153000.html

# Named report
python main.py -u http://target.com -o myreport
# output/myreport.html

# Named report + optional formats
python main.py -u http://target.com -o myreport --json --markdown
# output/myreport.html  +  output/myreport.json  +  output/myreport.md
```

| Format | Flag | Primary Use |
|---|---|---|
| HTML | always on | Client deliverables, severity dashboard, CVSS, attack chains (all content HTML-escaped) |
| JSON | `--json` | SIEM ingestion, CI/CD pipeline integration, custom automation |
| Markdown | `--markdown` | Documentation, ticket creation, peer review |
| SARIF 2.1.0 | `--sarif` | GitHub Code Scanning, IDE viewers |

### Sample Terminal Output

```
  +==================================================================+
  |       Web Application Vulnerability Scanner  v2.1.3             |
  |  OWASP Web Top 10 (2021) · API Top 10 (2023) · AI Top 10 (2025)|
  |  *** AUTHORIZED TESTING ONLY ***                                 |
  +==================================================================+

[1/3] Target-level checks: headers, info, bac, crypto, auth, ssrf, api, ai (threads=4)
      [done] Security Headers (A05:2021): 7 finding(s) in 0.4s
      [done] Cryptographic Failures (A02:2021): 1 finding(s) in 0.3s
      ...
[2/3] Crawler...
      Discovered 24 URL(s), 3 form(s), 9 URL parameter(s)
[3/3] Endpoint-level checks: sqli, xss, bac:params, ssrf:params, crypto:params
      ...

============================================================
  Scan Summary
============================================================
  Total findings : 18
  Elapsed time   : 47.3s

  CRITICAL       3
  HIGH           6
  MEDIUM         5
  LOW            2
  INFORMATIONAL  2
============================================================
```

---

## 🧪 Testing

```
2134 passed, 5 skipped   (scanner)  ·  429 passed, 2 skipped (web console back end)  ·  160 passed (web console front end)
Coverage: 86% of the scanner, statements and branches (pytest --cov)
```

```bash
pip install -r requirements-dev.txt
pytest --cov          # settings in pyproject.toml
```

The one skipped test validates the SARIF output against the official SARIF 2.1.0 schema, which is not
bundled with the repository; a structural-subset schema in `tests/fixtures/` is checked instead.

| Test Module | Coverage |
|---|---|
| `test_sql_injection.py`, `test_xss_scanner.py` | Error-based / time-based SQLi, reflected XSS, verbatim-reflection rules |
| `test_header_auditor.py`, `test_info_disclosure.py` | Header checks, sensitive paths, SPA catch-all suppression |
| `test_broken_access_control.py`, `test_broken_auth.py`, `test_ssrf_scanner.py` | BAC, authentication and SSRF modules (mocked HTTP) |
| `test_api_scanner.py`, `test_ai_scanner.py` | API Top 10 and AI/LLM Top 10 modules, soft-404 and AI-shape discovery |
| `test_false_positive_filter.py`, `test_phase1_response_context.py`, `test_phase21_evidence_capture.py` | SQL signature validation, reflection confirmation, response-context capture |
| `test_phase2_verification.py`, `test_phase22_classification.py` | confirmed / suspected / unverified taxonomy and per-module classifiers |
| `test_post_processing.py`, `test_attack_chain.py`, `test_phase4_predicates.py` | CVSS presets, collector, MITRE mapping, attack-chain rules and evidence predicates |
| `test_engine_and_dedup.py`, `test_phase7_ingest_dedup.py` | Job ordering, error isolation, URL normalisation, dedup, idempotent import |
| `test_phase5_llm_verifier.py` | Redaction, prompt framing, advisory vs. promotion mode, provider failures |
| `test_phase6_sarif.py`, `test_phase9_reporting.py` | SARIF structure, rate-limit / network report blocks |
| `test_phase7_automation.py`, `test_phase7_cli.py`, `test_phase7_delta*.py`, `test_phase9_cli.py` | Profiles, scheduling, ledger, delta, exit codes |
| `test_v213_regressions.py` | One test per defect fixed in v2.1.3, plus an end-to-end scan of a small server on 127.0.0.1 |
| `test_phase9_rate_limit.py`, `test_phase9_network_monitor.py`, `test_phase9_crawler_logout.py`, `test_phase9_integration.py` | Backoff, pause rules, network events, logout-URL skipping |

Tests use HTTP response mocking (`responses` library); one end-to-end test talks to a server it starts on
127.0.0.1. No external network is required.
Unit-test coverage measures code correctness, **not** vulnerability-detection accuracy; see
[Evaluation Results (DVWA)](#evaluation-results-dvwa) for the lab measurements and
[tests/MODULE_TEST_PLAN.md](tests/MODULE_TEST_PLAN.md) for per-module notes (its coverage figures are from
an earlier release).

---

## Safe Testing Environment

Use intentionally vulnerable applications for authorized lab testing:

```bash
# DVWA (Damn Vulnerable Web Application) — low security level
python main.py -u http://localhost:8080 \
  --cookie "security=low; PHPSESSID=test" \
  -v

# With all report formats
python main.py -u http://localhost:8080 \
  --cookie "security=low; PHPSESSID=test" \
  --json --markdown -v

# Run DVWA locally in Docker, then scan it
docker run --rm -d -p 8080:80 vulnerables/web-dvwa
python main.py -u http://localhost:8080 --json --markdown -v
```

Recommended lab targets: [DVWA](http://dvwa.co.uk/), [WebGoat](https://owasp.org/www-project-webgoat/), [Juice Shop](https://owasp.org/www-project-juice-shop/)

---

## Tech Stack

| Component | Technology |
|---|---|
| Language | Python 3.10+ (CI matrix: 3.10 – 3.13) |
| HTTP Client | requests ≥ 2.31.0 |
| HTML Parsing | beautifulsoup4 ≥ 4.12.0 |
| Configuration | PyYAML ≥ 6.0 |
| Terminal Output | colorama ≥ 0.4.6 |
| Testing | pytest + responses (HTTP mocking) |
| Static Analysis | flake8 (linting), bandit (security) |
| Packaging | pyproject.toml (setuptools), Docker |
| CI/CD | GitHub Actions |

---

## Verification Status

Every finding carries a `verification_status` describing how strongly the
scanner's **own** evidence supports it. Classification uses only evidence that
was already collected during the scan — it never issues extra probes to raise a
status, and nothing is silently dropped.

| Status | Meaning | Assigned to (current build) |
|---|---|---|
| `confirmed` | The scanner directly observed the issue in recorded evidence | `headers`/`crypto` (deterministic); SQLi/XSS (DB-error signature / unencoded reflection); `info` validated file exposure; `ssrf` internal-resource signature; `auth` default-credential success; `bac` path-traversal signature; `api` CORS/verbose-error/no-auth/exposed-doc observations; `ai` injection reflection / echoed output / exposed artifact |
| `suspected` | An indicator exists but the evidence is inconclusive, or the `confirmed` criterion needs capability this release excludes | SQLi/XSS inconclusive bodies; `bac` IDOR / forced-browsing / verb-tampering (divergence only); `api` BOLA (needs multi-role) and rate-limit absence; `auth` lockout/JWT/reset indicators; `ssrf` response anomalies; `ai` model-DoS |
| `unverified` | No classifier applies (e.g. a finding class with no evidence-based rule) | Default fallback only |

Per-module classification is **uneven by design** and reported per module, not hidden in an aggregate: some classes (headers, default-credential auth, CORS) verify cleanly from one response, while others (BAC authorization, BOLA) genuinely cannot be confirmed without a baseline/second identity — a capability deliberately out of scope this release. See the Phase 2.2 table in `CHANGELOG.md`.

A `verification_reason` accompanies every finding. Reports show the status
(HTML badge + legend, Markdown column + summary table, JSON fields
`verification_status` / `verification_reason`), and the scan summary prints
`Confirmed N · Suspected M · Unverified K`. A verification status is the
scanner's confidence in its **own** evidence; it is not a severity rating and
not independent proof of exploitability.

## Automation, Delta & Report Ingestion

AWPTF has a native, bounded automation framework (no external scheduler or
scanner dependency) plus standardized report ingestion.

**Automation profiles** (`--automation profile.yaml`) are **declarative data
only** — parsed with `yaml.safe_load`, every value validated, and any
execution-shaped key (`on_complete`, `command`, `webhook`, `hook`, `exec`, …) is
rejected. A profile cannot run a shell command, call a webhook, or execute code.

```yaml
profile:
  name: authorized-lab-assessment
  target: https://lab.example.test
  authorization:
    explicitly_authorized: true        # required; runs are refused without it
    scope: [https://lab.example.test]  # target must fall inside scope
  execution:
    modules: [headers, xss, sqli]      # validated against the real registry
    threads: 4                         # bounded (1–16)
    delay: 1.0                         # bounded (0–60s)
    max_pages: 100                     # bounded (1–10000)
    fail_on: high
  reporting:
    formats: [html, json, sarif]
```

**Scheduling** is opt-in and always bounded: `--schedule <15m|1h|24h>` requires
`--schedule-max-runs <N>` (mandatory, hard-capped in code). Single execution is
the default. Authorization/scope are re-checked every run — no retargeting —
and the schedule stops cleanly on cancellation or a configuration failure.

**State ledger** (`output/.automation/state.json`) records, per
(profile, normalized target): run/completion timestamps, last exit code,
execution count, previous/last report references, and findings/verification
summaries. Writes are atomic; a corrupt ledger is backed up and recovered; only
output-relative report paths are stored (no absolute paths, no secrets).

**Delta** (`--delta`) compares the current run with the previous completed run
for the same target/profile using the stored report — **no extra target
requests** — and reports new / resolved / unchanged / severity-changed /
verification-changed findings. Output ordering is deterministic, so a repeat run
on unchanged input yields zero new findings.

**External report ingestion** (`--import-report <path>`, repeatable) merges
findings from **SARIF 2.1.0** or **AWPTF native JSON** into the same pipeline.
Imported findings are normalised and always marked `source="imported"` and
`verification_status="suspected"` (the original status is kept in
`imported_verification_status`); an external report can **never** make a finding
`confirmed` on its own, and the import reason records only the file's basename.
Deduplication fingerprint is `(type, normalized_url, parameter)`; provenance is
tracked in a **sorted** `sources` list (e.g. `["imported", "native"]`). Imports
are **idempotent** — re-importing the same report does not inflate occurrence
counts — while genuine repeated native observations still increment
`occurrences`. When an import matches a native finding, native evidence wins and
the import only adds provenance.

**Exit codes:** `0` = no findings at/above the `fail_on` threshold; `1` =
findings at/above it; `2` = authorization/configuration failure (e.g. a rejected
profile, `--schedule` without `--schedule-max-runs`, or a malformed imported
report). In bounded scheduling, the worst exit code across runs is returned.

> SARIF ingestion validates against the same **structural subset** documented
> for the SARIF reporter; full official-schema validation stays pending until
> the official schema file is vendored.

## Optional LLM Finding Verification (bring-your-own provider)

An optional, **operator-enabled** second opinion. When turned on, AWPTF sends a
minimal, redacted summary of `suspected` / `unverified` findings to a
user-configured, OpenAI-compatible endpoint and records the model's verdict
**alongside** — never in place of — the scanner's own classification.

- **Off by default.** Nothing is transmitted unless you enable it, and no
  provider code is imported while it is off.
- **Enable:** `--llm-verify` on the CLI, or `llm_verify.enabled: true` in config.
- **Provider:** set `llm_verify.base_url` to your OpenAI-compatible endpoint and
  put the key in the env var named by `llm_verify.api_key_env` (default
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

**Data sharing & privacy.** When enabled, a redacted per-finding summary leaves
your machine and is sent to the endpoint you configure. Before sending, AWPTF
removes response headers, cookies and credentials, scrubs secret-shaped content
(Authorization/Bearer tokens, JWTs, API keys, `password=`/`token=` values, AWS
key IDs), truncates the response excerpt (default 512 chars), and never sends the
full response body. Finding evidence is framed as untrusted data in the prompt so
that text captured from a target cannot act as instructions to the model.

**Advisory only — not authoritative.** The LLM result is stored in separate
fields (`llm_verdict`, `llm_confidence`, `llm_reasoning`, `llm_model`,
`llm_review_timestamp`) and the scanner's evidence-based engine remains the
source of truth. The reviewer **never** changes `verification_status` /
`verification_reason`, never promotes a finding to `confirmed`, never deletes a
false positive, and never creates an attack chain. Changing a finding's
classification on the basis of an LLM verdict requires human review. Provider
errors, timeouts, a missing key or an invalid response are logged and skipped —
they never fail the scan.

**Promotion mode (opt-in, default off).** `--llm-promote` (or `llm_verify.promote:
true`, which implies the reviewer is enabled) lets a high-confidence verdict change
the authoritative status: `true_positive` with confidence ≥ 0.7 → `confirmed`;
`false_positive` with confidence ≥ 0.7 → the finding is flagged
(`false_positive: true`). The pre-promotion status is kept in
`verification_status_before_llm` and `llm_promoted: true` is set, so every change
is auditable and reversible. Leaving it off keeps the deterministic verification
taxonomy fully reproducible; the two modes (advisory-only vs. promotion) can be
compared directly.

## Evaluation Results (DVWA)

Recorded scans of a local DVWA container at its three security levels (authenticated session passed with
`--cookie`; reports in `output/dvwa_<level>.{html,json,sarif}`), made with scanner v2.1.1:

| Measure | Low | Medium | High |
|---|---|---|---|
| Findings | 24 | 22 | 15 |
| Confirmed / suspected | 17 / 7 | 16 / 6 | 13 / 2 |
| SQL injection (confirmed) | 2 | 1 | 0 |
| Attack chains | 1 | 1 | 1 |

**One finding per level is known to be false.** These scans reported a CRITICAL, confirmed path traversal on
`/instructions.php?doc=`. The recorded response holds no file content: v2.1.1 matched the word `localhost`
in the page text. The traversal on `/vulnerabilities/fi/` (low and medium) is real, with `/etc/passwd` lines
in the evidence. v2.1.3 matches file-content patterns that are absent from a baseline page, and a regression
test covers this case. The table shows what v2.1.1 reported; DVWA has not been re-scanned since.

The earlier v2.1.0 run reported the same 13 findings at every level and no SQLi/XSS because the crawler
followed `logout.php` and ended its own session; v2.1.1 fixed that. Precision on DVWA is not yet scored
(the extra positives still need ground-truth labels), and OWASP Juice Shop and WebGoat have not been
scanned yet. A scan of a production site with v2.1.1 measured about 26% precision, which led to the
v2.1.2 precision fixes below.

## Changes Since 2.0

| Release | Highlights |
|---|---|
| **2.1.0** | Response-context capture and verification taxonomy; attack-chain rules with evidence predicates; optional advisory LLM review; SARIF 2.1.0 output; automation profiles, scheduling, report import and delta; rate-limit and network management |
| **2.1.1** | Crawler no longer follows logout / sign-out URLs; rate-limit auto-pause only on HTTP 429 or 503 with `Retry-After` (not on 403) |
| **2.1.2** | Precision release: XSS needs the exact payload reflected unencoded; soft-404 detection for API checks; 403-sibling baseline for info disclosure; stricter PHP error, AI-endpoint, HSTS and cookie rules; attack-chain false-chain fixes; cookie values are never written to reports |
| **2.1.3** | Fixes from a line-by-line code review. Safety: no state-changing requests to admin paths, no off-origin forms, cookies sent to the target only, API check honours `--proxy`. Detection: CSRF tokens preserved, time-based SQLi with a baseline, content-based path traversal and SSRF evidence, real login forms. Unused legacy engine removed. See `CHANGELOG.md` |

## AWPTF Web Console

The **AWPTF Web Console** is a separate application (FastAPI + React), maintained in its own private repository, that adds
multi-user access, shared targets, a live scan log, scan comparison, report downloads and an audit trail
on top of this scanner. It runs the released CLI as a subprocess and never imports scanner code, so
detection is identical in a pipeline and in the console. Security notes: Argon2id password hashes,
short-lived JWTs, roles (admin / operator / viewer), server-side scope validation that refuses private,
loopback, link-local and metadata addresses (re-checked before every scan), encrypted-at-rest session
cookies and redaction of secrets from stored findings and downloads. Failed logins are throttled, refresh
tokens work once and are revoked on logout, self-registration is off in production by default, and a
production instance refuses to start with a default or short signing key. The console is pinned to
scanner **v2.1.3** (commit `48616aa`, tag `v2.1.3-agentic-phase8`); moving the pin means updating its
`scanner/` submodule and the `SCANNER_EXPECTED_VERSION` / `SCANNER_EXPECTED_COMMIT` values.
See its README and `docs/SECURITY.md`.

## Known Limitations

| Area | Limitation |
|---|---|
| SQLi | Time-based findings are always `suspected`: a delay is evidence, not proof. At most 12 payloads of each kind are tried per target |
| Session token entropy | Estimated from one cookie's length and alphabet, so it finds short tokens, not long predictable ones |
| Default credentials | Needs an HTML login form or conventional field names; a JavaScript-only login is not driven |
| Measured accuracy | v2.1.2 and v2.1.3 have not been re-run on DVWA or the production site, so their precision and recall are unknown |
| Console | Pinned to scanner v2.1.3; login throttling is per client address, so guessing spread over many addresses is not stopped; an access token stays valid up to 15 minutes after logout; the session cookie appears in the scanner's argv while a scan runs |
| BAC / BOLA confirmation | `bac` IDOR/forced-browsing/verb-tampering and `api` BOLA stay `suspected`: a `confirmed` verdict needs sensitive-content-marker extraction (BAC) or a second identity/baseline (BOLA), both out of scope this release. Reported honestly rather than inflated to `confirmed` |
| Payload files | `data/lfi.txt`, `cmdi.txt`, `ssti.txt`, `xxe.txt` are the payload files of the `lfi` / `cmdi` / `ssti` / `xxe` modules; `data/nosqli.txt`, `ldap.txt`, `deser.txt`, `xpath.txt`, `graphql.txt` are the payload files of the five Phase 12 modules; `data/bac.txt`, `auth.txt`, `paths.txt` are appended to the hardcoded lists of `bac` / `auth` / `info` (the hardcoded lists stay authoritative; `robots.txt` / `sitemap.xml` rows and query-only `?…` rows are skipped to keep the existing false-positive guards). `--modules all` includes all 19 modules |
| NoSQLi / LDAP / XPath | GET-only over URL parameters and GET forms; error-based (NoSQLi also has a `$where` timing probe and a `$ne`/`$eq` boolean contrast; LDAP and XPath are error-based only). POST / JSON request bodies are not tested |
| Deserialization | Benign malformed / made-up-class probes only — no gadget chain is ever sent; a finding means the endpoint failed to deserialize untrusted input (JSON type-hint errors are an indicator, not RCE) |
| GraphQL | Introspection / configuration-focused (introspection, depth, alias, batching, verbose errors) — not a full query or mutation test suite |
| Crawler discovery | Candidate endpoints come from `robots.txt`, `sitemap.xml`, JS path hints, HTML comments, `Link` headers and 404 pages (each source capped, same-origin, never session-terminating); candidate parameter names are exposed by the crawler but are not fanned out as new native per-module requests |
| Agentic planner | Attack-type suggestions, chain discovery and coverage-driven guidance are prompt text only — the plan is still validated against the tool catalogue, budget and scope |
| Crawling | Depth-limited; JavaScript-rendered SPAs (React, Vue, Angular) require supplemental tooling (Playwright/Selenium) |
| XSS | Reflection-based detection only; DOM-based and stored XSS require runtime execution or two-phase retrieval |
| Authentication | Session cookie passthrough only: the scanner does not log in for an authenticated scan, renew tokens or handle MFA |
| CSRF | Out of scope; requires browser-context execution |
| Stored XSS | Excluded; two-phase submit-retrieve approach carries persistence risk on production targets |

---

## Roadmap

- [ ] JavaScript-rendered SPA support via Playwright integration
- [x] SARIF output format for GitHub Code Scanning native integration (v2.1.0)
- [x] Run-to-run delta reporting (`--delta`, v2.1.0)
- [ ] Vendor the official SARIF 2.1.0 schema so the skipped schema test can run
- [x] Time-based SQLi with a baseline; unused legacy `core/` engine files removed (v2.1.3)
- [ ] Re-scan DVWA and the production site with v2.1.3 to measure precision and recall
- [ ] Wire or remove the unused payload lists (LFI, command injection, SSTI, XXE)
- [ ] YAML-defined custom scan rule engine (no Python required)
- [x] GraphQL introspection and schema enumeration module (v2.1.3, Phase 12)
- [ ] Stored XSS detection via sandboxed two-phase approach
- [ ] Subdomain enumeration for expanded attack surface discovery
- [ ] WebSocket security testing module

---

## 📌 Key Highlights

| | |
|---|---|
| ✔ | Modular plugin-based architecture — add a scanner by subclassing `ScannerBase`, no engine changes |
| ✔ | Real attack chain correlation — not isolated findings, but modeled adversary paths |
| ✔ | Production-ready CI/CD behavior — configurable exit codes, clean stdout/stderr separation |
| ✔ | Three security frameworks in one tool — Web + API + AI, all OWASP-aligned |
| ✔ | Extensible for enterprise workflows — SIEM-ready JSON, MITRE ATT&CK context on every finding |

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, the module authoring guide, and pull request process.

## Security Policy

See [SECURITY.md](SECURITY.md) for the responsible disclosure policy.

## Disclaimer

**Authorized testing only.** This tool is intended for use against systems you own or have explicit written authorization to test. Unauthorized use against third-party systems is illegal. See [DISCLAIMER.md](DISCLAIMER.md).

Licensed under [MIT](LICENSE).

---

**Author:** Nitesh Ghimire — Security Researcher
GitHub: [@niteshghimire0147](https://github.com/niteshghimire0147)
