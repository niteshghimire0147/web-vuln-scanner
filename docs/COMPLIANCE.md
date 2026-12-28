# Compliance notes — evidence handling and data protection (v1)

Scope: the agentic plane (Layer 2) and the evidence it stores. This file
records what v1 does — and deliberately does **not** do — so operators can
assess it against their own obligations. It makes no compliance claim and
maps to no framework; a compliance layer (EU AI Act / NIST AI RMF / ISO 42001)
is Phase 5, deferred to v2.

## 1. PII redaction is out of scope for v1

The evidence store and the approval queue scrub **secrets**, not personal data.
This is a deliberate v1 boundary (docs/AGENTIC_DESIGN.md §G.1):

* No PII detection or redaction is implemented; captured request/response
  excerpts may contain personal data returned by the target (names, e-mail
  addresses, identifiers, …).
* There is **no** `--evidence-redact-pii` flag. The optional flag is deferred
  and is not implemented in v1.
* **Residual PII risk is the operator's responsibility.** Evidence retention
  and the handling of anything captured live under the operator's own
  authorisation, retention and data-protection policy. Do not run the scanner
  against data you are not authorised to process.

## 2. What is redacted (secrets)

Every captured exchange and every queued payload is scrubbed **before it is
written**, using the same rules as `core/llm_verifier` (scrub first, then
truncate to 512 characters):

| Pattern | Example |
|---|---|
| Authorisation / cookie / API-key header lines | `Authorization: Bearer abc.def.ghi`, `X-Api-Key: …` |
| `key=value` secrets | `password=…`, `token=…`, `api_key=…`, `secret=…` |
| Bearer tokens | `Bearer abc.def.ghi` |
| JWTs | `eyJhbGciOiJIUzI1NiJ9.…​.…` |
| AWS key ids | `AKIAIOSFODNN7EXAMPLE` |

* `Cookie`, `Set-Cookie` and `Authorization` headers are never stored at all;
  response headers are allow-listed (`Content-Type`, `Content-Length`,
  `Location`, `Server`).
* Request and response **bodies** of every captured exchange are redacted, not
  only the response behind a finding.
* Redaction happens before persistence — nothing is filtered on read.

## 3. Data at rest

| Control | Implementation |
|---|---|
| Location | `output/.agentic/` (git-ignored) — `evidence/`, `coverage/`, `approvals/`, `runs/`, `state.json` |
| Permissions | directories `0o700`, files `0o600` (best effort on Windows filesystems) |
| Path safety | ids generated internally; `run_id` validated; symlink / Windows reparse points refused; paths confined to the output directory |
| Retention | `agentic.evidence_retention_days` (default 30): older evidence run directories and coverage files are pruned when a run starts |
| Size cap | `agentic.evidence_max_bytes` (default 100 MB per run); exceeding it stops at `stop_reason: "evidence_cap"` and writes nothing further |
| Corrupt files | treated as empty; never fatal |

## 4. No evasion, no bypass

* The agentic layer never rotates IP addresses or MAC addresses, never hops
  proxies and never bypasses a block or a rate limit.
* Rate limits are honoured through the existing per-host `RateLimitManager`
  (`Retry-After`, bounded backoff). A paused host stays paused: the agentic
  layer never calls `authorize_resume(host)` automatically.
* Every action is re-validated against the configured scope (origin-level)
  before it runs, and the conservative host block list (`.gov`, `.gov.cn`,
  `.edu`, `.edu.cn`) is checked before scope. `read_only` is the default; a
  state-changing action needs an explicit approval and admin paths are always
  denied.

## 5. Authorised use

AWPTF is for **authorised testing only**. The operator is responsible for
holding written permission for every target, for the scope configured for a run
and for the data captured in it. Reports and evidence are local artefacts; the
LLM provider config (`agentic.base_url`, `agentic.api_key_env`) is
operator-supplied and the API key is read from the environment, never stored in
`config.yaml`.

## 6. What v1 does not claim

* No compliance framework mapping is provided or implied (no fabricated
  mappings). The compliance layer is Phase 5 / v2.
* No PII redaction, no encryption at rest beyond the host filesystem
  permissions, no tamper-evident log.
