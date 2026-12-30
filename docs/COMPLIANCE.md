# Compliance layer — operator guide (Phase 5, Layer 3)

Scope: the compliance mapping layer (`compliance/`), its CLI, its catalog
format and its built-in catalogs. Design authority:
`docs/AGENTIC_DESIGN.md` §J. This file is the operator guide; it is **not
legal advice** and makes no compliance claim about any system.

> **Not legal advice.** Every compliance block carries the constant
> `NOT_LEGAL_ADVICE`: *"This report is not legal advice. Compliance
> determination requires independent legal review. A control reported as 'no
> finding' was assessed by this scan only: it may still be non-compliant for
> reasons this scan cannot observe."* Every catalog carries its own
> `disclaimer` that also contains the words "not legal advice" — the loader
> rejects a catalog that does not (§6).

## 1. What the layer does — and does not do

* **Does**: maps each finding of a run to the controls of the
  operator-selected framework catalog (deterministically, by a fixed lookup —
  no LLM, no inference, no network), attaches one `compliance_refs` entry per
  finding and mapped control, and writes a `compliance` block into the JSON /
  SARIF / HTML / Markdown reports. Every control of the catalog appears in the
  report exactly once: with findings, or as `no_finding` with the evidence ids
  the run collected.
* **Does not**: give legal advice, certify compliance, interpret the target's
  own documentation, or invent a control id. No CVE database is bundled. No PII
  redaction (see §8).
* **Off by default.** Without `--compliance` nothing in `compliance/` runs and
  the four reports are byte-identical to tag `v2.1.3-agentic-phase4`
  (`abc4e02`) — verified by `tests/test_compliance_byte_identical.py`, which
  diffs a real `git worktree add --detach` checkout (wall-clock fields only).
* **"No finding" is not "compliant".** `status: "no_finding"` means *no
  finding was raised for this control during this scan*. It does not mean the
  control is satisfied — the disclaimer says so, and §5 explains the
  semantics.

## 2. Supported frameworks (built-in catalogs)

`compliance/catalogs/*.yaml`, shipped as data (§6):

| `--compliance` name | catalog file | version | `effective_date` | `source` |
|---|---|---|---|---|
| `eu_ai_act` | `eu_ai_act.yaml` | `0.1-proposed` | `2024-08-01` | Regulation (EU) 2024/1689 (EU AI Act) |
| `nist_ai_rmf` | `nist_ai_rmf.yaml` | `0.1-proposed` | `2023-01-26` | NIST AI Risk Management Framework (AI RMF 1.0, NIST AI 100-1) |
| `iso_42001` | `iso_42001.yaml` | `0.1-proposed` | `2023-12-01` | ISO/IEC 42001:2023 |

* `effective_date` is the framework's own date: the EU AI Act's **entry into
  force** (2024-08-01, Reg. (EU) 2024/1689 Art. 113), the AI RMF 1.0
  publication date (2023-01-26) and the ISO/IEC 42001:2023 publication date
  (2023-12-01). It is not an "enforceable from" date.
* **EU AI Act phase-in.** The catalog's rationales and control descriptions
  state when each obligation becomes enforceable: prohibited practices + AI
  literacy 2025-02-02; general-purpose AI models and governance 2025-08-02;
  **high-risk Annex III systems 2026-08-02**; high-risk Annex I systems
  2027-08-02. The shipped mappings cover Art. 9 and Art. 15; their rationales
  say "enforceable for high-risk Annex III systems from 2026-08-02 (Annex I:
  2027-08-02)".
* **Version `0.1-proposed`.** A first-draft engineering mapping, **not
  reviewed by counsel**. Legal review is a prerequisite for commercial release
  (§9). Do not present a `0.1-proposed` report as a legal opinion or a
  certification.

## 3. How `--compliance` works

```bash
# every loaded framework (built-ins, then operator-supplied catalogs)
python main.py --url https://target.example --modules all --json --markdown \
    --compliance all

# named frameworks (comma-separated, in the requested order)
python main.py --url https://target.example --compliance eu_ai_act,iso_42001

# operator-supplied catalog(s) — repeatable
python main.py --url https://target.example --compliance inhouse_policy \
    --compliance-catalog ./catalogs/inhouse.yaml \
    --compliance-catalog ./overrides/eu_ai_act.yaml
```

* `--compliance <names|all>` — `all` is every **loaded** framework: the
  built-ins in the order above, then operator-supplied frameworks sorted by
  slug. Named frameworks keep the order given; duplicates collapse. An unknown
  name is a configuration error.
* `--compliance-catalog <path>` — repeatable. Paths are used as given
  (absolute, or relative to the working directory). This flag **replaces** the
  `config.yaml` list entirely; a catalog replaces any loaded catalog with the
  **same `framework` slug** as a whole document (no merge of controls).
* `config.yaml`:

  ```yaml
  compliance:
    catalog_paths:         # loaded after the built-ins
      - ./catalogs/inhouse.yaml
  ```
* **Run-start validation (exit 2, before any target request)**: a malformed
  catalog (bad schema, unknown key, execution-shaped key, a disclaimer without
  "not legal advice", bounds exceeded), an unknown framework name, an empty
  `--compliance` name list, or `--compliance all` with **no catalog loaded at
  all** → `no compliance catalogs loaded; supply --compliance-catalog or use
  built-in catalogs (available from Phase 5c)` and exit code **2**.
* `--compliance-catalog` without `--compliance` is inert (a warning is logged).
* **Compliance does not need `--agentic`.** A native-only run maps its findings
  the same way; because it captured no evidence ids, each framework block
  carries an `evidence_note` saying so and `evidence_collected: []`.
* `--fail-on` is **unchanged**: compliance never changes the exit code of a
  scan (only a configuration error is exit 2).

## 4. Finding kinds and the shipped mappings

A finding's `type` field is not a stable vocabulary (the native modules put
the title there), so a finding is classified into a **kind** from a closed
26-kind vocabulary (`compliance/finding_kinds.py`), **module first**:

| module | kind |
|---|---|
| `sqli` / `xss` / `ssrf` / `bac` / `auth` / `api` / `ai` | `sql_injection` / `xss` / `ssrf` / `access_control` / `authentication` / `api_security` / `ai_risk` |
| `lfi` / `ssti` / `xxe` / `cmdi` | `lfi` / `ssti` / `xxe` / `command_injection` (Phase 8) |
| `nosqli` / `ldap` / `xpath` / `deser` / `graphql` | `nosql_injection` / `ldap_injection` / `xpath_injection` / `insecure_deserialization` / `graphql_issue` (Phase 12) |
| `headers` | `missing_security_header`; "Weak Content-Security-Policy…" → `weak_security_configuration`; "Information Disclosure via …" → `information_disclosure` |
| `crypto` | `transport_security` (incl. both HSTS findings); "…Exposed in HTTP Response" → `secret_exposure`; insecure cookie / URL parameter → `weak_security_configuration` |
| `info` | `information_disclosure` (always) |
| `nmap` | dispatch on finding `type`: `open_port` → `open_port`; `service_version` / `nmap_script` → `service_version` |
| `server_analysis` | `information_disclosure` |
| `subdomains` / `vuln_lookup` | `subdomain_discovery` / `known_vulnerability` |

Findings without a module tag (imported reports) fall back to the explicit
`type`, then `cwe_id`, then title keywords, else `other`. **`other` is never
mappable** — it always yields `control_id: None`.

What each built-in maps (an omitted kind falls back to `control_id: None` with
`no direct obligation for finding kind '<kind>' in <framework> <version>`):

| framework | control | finding kinds mapped |
|---|---|---|
| `eu_ai_act` | `Art.15` accuracy, robustness and cybersecurity | the 22 flaw / hardening / disclosure kinds: the 13 core kinds (`sql_injection`, `xss`, `ssrf`, `access_control`, `authentication`, `api_security`, `ai_risk`, `missing_security_header`, `weak_security_configuration`, `transport_security`, `secret_exposure`, `information_disclosure`, `known_vulnerability`) + the four Phase 8 injection kinds (`lfi`, `ssti`, `xxe`, `command_injection`) + the five Phase 12 kinds (`nosql_injection`, `ldap_injection`, `xpath_injection`, `insecure_deserialization`, `graphql_issue`) |
| `eu_ai_act` | `Art.9` risk management system | `open_port`, `known_vulnerability` |
| `eu_ai_act` | `Art.10`, `Art.11`, `Art.12`, `Art.14`, `Art.17` | *none* — not observable by a web scan (always `no_finding`, §5) |
| `nist_ai_rmf` | `ME.2` evaluated for trustworthy characteristics | the same 22 kinds as Art.15 |
| `nist_ai_rmf` | `MG.1.3` responses to high-priority risks | the 19 exploitable kinds: the 10 core exploitable kinds (`sql_injection`, `xss`, `ssrf`, `access_control`, `authentication`, `api_security`, `ai_risk`, `transport_security`, `secret_exposure`, `known_vulnerability`) + the four Phase 8 kinds + the five Phase 12 kinds |
| `nist_ai_rmf` | `GV.6` third-party / supply-chain risk | `known_vulnerability`, `service_version` |
| `nist_ai_rmf` | `ME.3` tracking identified risks over time | `known_vulnerability`, `service_version` |
| `nist_ai_rmf` | `MP.4` component risk mapping | *none* |
| `iso_42001` | `8.3` AI risk treatment | the same 19 exploitable kinds as MG.1.3 |
| `iso_42001` | `8.4` AI system impact assessment | `information_disclosure`, `secret_exposure` |
| `iso_42001` | `9.1` monitoring, measurement, analysis and evaluation | `known_vulnerability`, `service_version` |
| `iso_42001` | `6.1.2`, `6.1.4`, `9.2` | *none* |

`service_version` is unmapped by `eu_ai_act`; `subdomain_discovery` is unmapped
by **all three** built-ins (it therefore always appears in
`findings_without_control`).

## 5. The report block and what it means

JSON top-level `compliance` (SARIF: `runs[0].properties.compliance`, with
`runs[0].properties.compliance_catalog` carrying `{framework, catalog_version,
effective_date, source}`; HTML and Markdown: a "Compliance Mapping" section):

```json
"compliance": {
  "disclaimer": "<NOT_LEGAL_ADVICE>",
  "frameworks": [
    {"framework": "eu_ai_act", "catalog_version": "0.1-proposed",
     "effective_date": "2024-08-01", "source": "Regulation (EU) 2024/1689 (EU AI Act)",
     "controls_assessed": [
       {"control_id": "Art.15", "title": "Accuracy, robustness and cybersecurity",
        "status": "finding", "findings_total": 3,
        "findings": [{"finding_fingerprint": "…", "title": "…", "severity": "HIGH",
                      "verification_status": "confirmed", "evidence_ref": "ev-…",
                      "rationale": "…"}],
        "evidence_collected": ["ev-…"]},
       {"control_id": "Art.10", "title": "Data and data governance",
        "status": "no_finding", "findings_total": 0, "findings": [],
        "evidence_collected": []}],
     "findings_without_control": [
       {"finding_fingerprint": "…", "finding_kind": "subdomain_discovery",
        "rationale": "no direct obligation for finding kind 'subdomain_discovery' in eu_ai_act 0.1-proposed"}],
     "disclaimer": "<NOT_LEGAL_ADVICE>",
     "evidence_note": "no evidence ids were captured for this run (…)"}
  ]
}
```

* **`status`** is `"finding"` or `"no_finding"`. `no_finding` means *no
  finding was raised for this control during this scan* — never "compliant"
  or "satisfied". The disclaimer states that a control may still be
  non-compliant for reasons the scan cannot observe. Controls listed with no
  mapped finding kind (the "not observable" ones of §4) are `no_finding` on
  every run; their catalog `description` says why.
* **`evidence_collected`** — a control with findings lists the evidence ids of
  those findings; a `no_finding` row lists the evidence ids collected for the
  run. When the run captured no evidence ids at all (e.g. a native-only scan
  without `--agentic`), every list is empty and the framework block carries an
  **`evidence_note`** saying so.
* **`findings_without_control`** — every finding assessed against this
  framework whose kind maps to no control (sorted by fingerprint, ≤ 200). Such
  a finding's own `compliance_refs` carries `control_id: null` + a "no direct
  obligation" rationale; it is not listed under any `controls_assessed` row.
  This is the one place to see "these findings were assessed against
  <framework>; none of its controls defensibly map to them".
* **`compliance_refs`** on each finding (only with `--compliance` on) — one
  entry `{framework, control_id, rationale}` per mapped control, or a single
  `{framework, control_id: null, rationale: "no direct obligation …"}`. A
  control id is **never** invented: it is either a control of the loaded
  catalog with that control's own rationale, or `null`.
* **Bounds**: ≤ 50 findings per control (with `findings_total`), ≤ 200 evidence
  ids per row, ≤ 200 entries in `findings_without_control`, rationales ≤ 500
  characters. The block carries **no timestamps** — the same findings and
  catalogs give the same block.

## 6. Catalog format

A catalog is a **data-only, versioned** YAML or JSON document, parsed with
`yaml.safe_load`. It cannot execute anything: unknown keys and
**execution-shaped keys** (`run`, `command`, `exec`, `shell`, `script`,
`hooks`, `webhook`, `callback`, `post_to`, `notify_url`, `approved_actions`,
`payload`, `args`, `env`, …) are rejected **anywhere** in the document, and
every key must be one of the documented ones.

```yaml
framework: inhouse_policy          # ^[a-z0-9_]{1,64}$ — the --compliance name
version: "0.1-proposed"            # non-empty string (≤ 120)
effective_date: "2026-01-01"       # non-empty string or YAML date (≤ 120)
source: "Internal AI security policy v3"   # non-empty string (≤ 120)
disclaimer: "This is not legal advice. Draft mapping by the platform team."  # ≤ 500, MUST contain "not legal advice"
controls:                          # ≤ 200, unique ids
  - id: SEC-1                      # letters, digits, '.', '_', ':', '-'; ≤ 64
    title: "Web surface hardening" # ≤ 200
    description: "Why this control exists; required when finding_types is empty."  # ≤ 1000
    finding_types:                 # ≤ 500 entries; MAY be empty (see below)
      - type: missing_security_header   # a member of the 17-kind vocabulary, never "other"
        rationale: "Compliance mapping is not legal advice; this is a draft."  # ≤ 500
```

Validation rules (a violation is `CatalogError` → **exit 2 at run start**):

* required top-level fields: `framework`, `version`, `effective_date`,
  `source`, `disclaimer`, `controls`; unknown top-level keys rejected;
* **`disclaimer` must contain the substring "not legal advice"**
  (case-insensitive) — a catalog without it is rejected;
* `controls` non-empty, `id` unique; `finding_types[].type` must be a member
  of the closed vocabulary and **not `"other"`**; the same `type` may not
  appear twice in one control (under *several* controls is a legitimate
  multi-mapping);
* **`finding_types` may be empty** (amended in Phase 5c): a control that no
  finding kind defensibly maps — an obligation a web scan cannot evidence —
  must then carry a non-empty `description` saying why. Such a control is
  still assessed and is always reported `no_finding` with the run's
  `evidence_collected`;
* bounds: ≤ 200 controls, ≤ 500 finding types per control, file ≤ 256 KB,
  `rationale` ≤ 500 chars, `title` ≤ 200, `description` ≤ 1000, `disclaimer`
  ≤ 500, `version`/`effective_date`/`source` ≤ 120;
* unreadable file, malformed YAML/JSON, oversized file → `CatalogError`.

## 7. Supplying your own catalog

1. Write the YAML (or JSON) file following §6. Pick a `framework` slug that
   does not collide — or the same slug as a built-in to **replace** it.
2. Point at it: `--compliance-catalog <path>` (repeatable; replaces the
   `config.yaml` list) or `config.yaml`:

   ```yaml
   compliance:
     catalog_paths:
       - ./catalogs/inhouse_policy.yaml
   ```
3. Select it: `--compliance inhouse_policy` (or `--compliance all`, which
   includes it).
4. If a catalog uses the **same `framework` slug as a built-in** (e.g.
   `eu_ai_act`), the whole document replaces the built-in: no merge of
   controls. That is how an operator signs off a reviewed catalogue — bump
   `version` (e.g. `1.0`), keep the slug, ship the file, load it with
   `--compliance-catalog`.
5. A malformed operator catalog stops the run at startup (exit 2) with the
   reason ("unknown key", "execution-shaped key", "disclaimer must contain
   'not legal advice'", …).

Worked example: `compliance/tests/` and `tests/test_compliance_cli.py` build
throw-away catalogs the same way, and `compliance/catalogs/*.yaml` are the
reference files for a real one.

## 8. Evidence handling and data protection (unchanged from v1)

**PII redaction is out of scope.** The evidence store and the approval queue
scrub **secrets**, not personal data (docs/AGENTIC_DESIGN.md §G.1): there is
no PII detection or redaction and no `--evidence-redact-pii` flag. Captured
request/response excerpts may contain personal data returned by the target;
residual PII risk is the operator's responsibility and is handled under the
operator's own authorisation, retention and data-protection policy. The
compliance layer adds no capture of its own: `compliance_refs` and the
compliance block reference evidence **ids** and finding metadata only.

**What is redacted (secrets)** — before anything is written, with the
`core/llm_verifier` rules (scrub first, then truncate to 512 characters):
authorisation / cookie / API-key header lines, `key=value` secrets
(`password=`, `token=`, `api_key=`, `secret=`), Bearer tokens, JWTs, AWS key
ids. `Cookie`, `Set-Cookie` and `Authorization` headers are never stored at
all; response headers are allow-listed (`Content-Type`, `Content-Length`,
`Location`, `Server`); request **and** response bodies are redacted; redaction
happens before persistence.

**Data at rest** — `output/.agentic/` (git-ignored), directories `0o700` /
files `0o600` (best effort on Windows), internally generated ids, path
confinement, retention `agentic.evidence_retention_days` (default 30), size cap
`agentic.evidence_max_bytes` (default 100 MB per run), corrupt files treated as
empty. Reports and evidence are local artefacts; nothing is uploaded.

**No evasion, no bypass** — no IP/MAC rotation, no proxy hopping, no bypassing
of a block or rate limit; `Retry-After` and bounded backoff are honoured; a
paused host stays paused until an operator authorises resume; every agentic
action is re-validated against scope and the conservative host block list;
`read_only` is the default and state-changing actions need an explicit
approval.

**Authorised use** — AWPTF is for authorised testing only. The operator holds
written permission for every target and is responsible for the scope of a run
and the data captured in it. The LLM provider config (`agentic.base_url`,
`agentic.api_key_env`) is operator-supplied; the API key is read from the
environment, never stored in `config.yaml`.

## 9. From `0.1-proposed` to `1.0` — the legal-review path

The built-in catalogs ship as **`0.1-proposed`**: a first-draft engineering
mapping whose internal consistency and defensibility have been tested
(`compliance/tests/test_builtin_catalogs.py`), but which has **not been reviewed
by counsel**. **Legal review is a prerequisite for commercial release.**

To move a catalog to `1.0`:

1. **Review the mappings** — control by control, finding kind by finding kind —
   against the framework text (Reg. (EU) 2024/1689; NIST AI 100-1; ISO/IEC
   42001:2023). Confirm each control id exists in the claimed version and that
   each rationale is defensible; add or drop kinds; leave an obligation with
   `finding_types: []` + a `description` rather than forcing a mapping.
2. **Bump `version`** to `1.0` (a corrected mapping always bumps the version;
   catalogs are never silently changed in place), update `disclaimer` to state
   who reviewed it and when, keep "not legal advice" in it, and update `source`
   if the framework version changed.
3. **Ship the reviewed file** as an operator catalog with the same `framework`
   slug (`--compliance-catalog ./eu_ai_act_1.0.yaml`), which replaces the
   built-in whole; or, when the built-in itself is signed off, update the file
   in `compliance/catalogs/` and this document (§2 table) in the same change.
4. **Update the docs and tests** in the same change: the §2 table here, the
   mapping table in §4, `docs/AGENTIC_DESIGN.md` §J.6, and the content
   assertions in `compliance/tests/test_builtin_catalogs.py`.

## 10. What this layer does not claim

* It is **not legal advice** and is **not a certification**; it maps findings
  to controls a web scan can evidence and nothing more.
* `no_finding` is **not** "compliant" — it means the scan raised no finding for
  that control; the disclaimer says a control may still be non-compliant.
* No mapping is ever fabricated: a finding with no defensible control gets
  `control_id: null` and a "no direct obligation" rationale.
* No PII redaction, no encryption at rest beyond host filesystem permissions,
  no tamper-evident log, no CVE data in catalogs, no web-console change.
* Obligations a web scan cannot evidence (EU AI Act Art. 10/11/12/14/17, NIST
  MP.4, ISO/IEC 42001 6.1.2/6.1.4/9.2) are listed but never reported as
  evidence-led findings.
