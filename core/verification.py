"""
core/verification.py — Verification-status taxonomy (Phase 2).

Every finding carries a ``verification_status`` describing how strongly the
scanner's own evidence supports it:

    confirmed   The scanner directly observed the issue (a deterministic
                configuration fact, or a response-body signature/reflection
                confirmed by the false-positive filter).
    suspected   There is an indicator, but the evidence is not conclusive.
    unverified  No automated verification evidence was captured for this
                finding class in this run.

Principles (per the project rules):
  * Classification uses ONLY evidence the scanner already collected. It never
    issues new probes or payloads to raise a status.
  * Nothing is silently dropped — an unconfirmable finding stays visible as
    ``unverified`` / ``suspected`` with a stated reason.
  * A generic HTTP error never becomes a ``confirmed`` vulnerability on its own.

The SQLi and XSS classes are labelled earlier by the false-positive filter
(from captured response bodies); this module fills in the rest and guarantees
every finding ends with an explicit status and a reason.
"""
from __future__ import annotations

VERIFICATION_STATUSES = ("confirmed", "suspected", "unverified")

# Modules whose findings are deterministic presence/absence checks over a
# response the scanner already fetched (a missing header is a direct fact).
DETERMINISTIC_MODULES = {"headers", "crypto"}

_DETERMINISTIC_REASON = (
    "Deterministic configuration check on an observed response"
)
_DEFAULT_UNVERIFIED_REASON = (
    "No automated verification evidence captured for this finding class"
)


# ── Phase 2.2: per-module classification of already-captured evidence ─────────
#
# These classifiers read ONLY fields the scanner already recorded (title, cwe,
# captured response). They never issue a request or run a probe. Where the
# Phase 2 "confirmed" criterion would require genuinely new detection logic
# (BAC sensitive-content-marker extraction; API BOLA cross-subject proof via
# multi-role testing), that branch is treated as out of scope and the finding
# is classified with its honest "suspected" (divergence/observation) status and
# a reason that says so — rather than fabricating a confirmed result.


def classify_info(f: dict) -> tuple:
    """info_disclosure: the module only emits 'Sensitive File Exposed' after its
    content-type validator passes, so that finding is confirmed; restricted-path
    and verbose-error findings are suspected."""
    t = str(f.get("title", "")).lower()
    if "sensitive file exposed" in t:
        return "confirmed", "Content-type validator passed on an accessible sensitive file"
    return "suspected", "Path returned non-baseline content; exposure not confirmed"


def classify_ssrf(f: dict) -> tuple:
    """ssrf: the CRITICAL findings fire on an internal-resource signature in the
    response (confirmed); 'potential/anomalous' findings are a response anomaly
    only (suspected)."""
    t = str(f.get("title", "")).lower()
    if "potential" in t or "anomalous" in t:
        return "suspected", "SSRF response anomaly only; no internal-resource signature"
    return "confirmed", "Internal-resource signature matched in captured response"


def classify_auth(f: dict) -> tuple:
    """auth: a successful default-credential login is a binary, observed success
    (confirmed); lockout-absence, JWT weaknesses and reset-token exposure are
    indicators without a demonstrated bypass (suspected)."""
    t = str(f.get("title", "")).lower()
    if "default credentials accepted" in t:
        return "confirmed", "Default-credential login succeeded (observed)"
    return "suspected", "Authentication weakness indicator without a demonstrated bypass"


def classify_bac(f: dict) -> tuple:
    """bac: path traversal fires on a system-file signature in the response
    (confirmed). Forced browsing / IDOR / verb tampering are divergence-based;
    the Phase 2 'confirmed' criterion for them needs sensitive-content-marker
    extraction, which is new detection logic — out of scope — so they stay
    suspected."""
    t = str(f.get("title", "")).lower()
    cwe = str(f.get("cwe_id", "")).upper()
    if "path traversal" in t or "directory traversal" in t or cwe == "CWE-22":
        return "confirmed", "System-file signature matched in captured response"
    return "suspected", ("Divergence from baseline without sensitive-content confirmation "
                         "(confirmed requires content-marker extraction - classifier out of scope)")


def classify_api(f: dict) -> tuple:
    """api: CORS, verbose-error, no-auth access and exposed-doc findings are
    direct response observations (confirmed). BOLA needs cross-subject proof via
    multi-role testing (out of scope) and rate-limit findings assert an absence,
    so both are suspected."""
    t = str(f.get("title", "")).lower()
    if "bola" in t or "broken object" in t:
        return "suspected", ("Multiple object IDs returned data; cross-subject ownership not "
                             "verified (confirmed requires multi-role testing - out of scope)")
    if "without authentication" in t:
        return "confirmed", "Unauthenticated request returned structured data (observed)"
    if "cors" in t:
        return "confirmed", "Permissive CORS headers observed in response"
    if "verbose" in t or "stack trace" in t:
        return "confirmed", "Framework error signature observed in response"
    if "documentation exposed" in t or "shadow" in t or "deprecated api" in t:
        return "confirmed", "API surface observed accessible"
    if "rate limit" in t:
        return "suspected", "No rate-limit response observed across probes (absence, not proof)"
    return "suspected", "API observation not independently verified"


def classify_ai(f: dict) -> tuple:
    """ai: prompt-injection reflection and echoed output are observed in the
    model output (confirmed); exposed AI artifacts/headers are observed
    (confirmed); model-DoS and other behaviours are not demonstrated
    (suspected)."""
    t = str(f.get("title", "")).lower()
    if "llm01" in t or "prompt injection" in t:
        return "confirmed", "Injection-success signature present in model output"
    if "llm02" in t or "echoed without sanitisation" in t:
        return "confirmed", "Injected payload echoed verbatim in model output"
    if "disclosed in header" in t:
        return "confirmed", "AI platform/version header observed in response"
    if "exposed" in t and ("model" in t or "plugin" in t or "tool" in t
                           or "documentation" in t or "supply chain" in t
                           or "artifact" in t):
        return "confirmed", "AI artifact/endpoint observed accessible"
    if "model dos" in t or "token limit" in t:
        return "suspected", "Oversized input accepted; resource exhaustion not demonstrated"
    return "suspected", "AI behaviour observed but not independently verified"


MODULE_CLASSIFIERS = {
    "info": classify_info,
    "ssrf": classify_ssrf,
    "auth": classify_auth,
    "bac":  classify_bac,
    "api":  classify_api,
    "ai":   classify_ai,
}


def apply_verification_defaults(findings: list) -> list:
    """
    Ensure every finding has an explicit ``verification_status`` and a
    ``verification_reason``, in place.

    Order of authority (strongest first):
      1. A ``confirmed`` / ``suspected`` status already set by a module or by
         the false-positive filter (SQLi, XSS) is preserved untouched.
      2. Findings from deterministic modules (headers, crypto) are confirmed.
      3. Phase 2.2: a per-module classifier (bac, ssrf, auth, api, ai, info)
         labels the finding from its already-captured evidence.
      4. Anything else is left ``unverified`` with a stated reason.
    """
    for finding in findings:
        status = finding.get("verification_status")

        if status in ("confirmed", "suspected"):
            if not finding.get("verification_reason"):
                finding["verification_reason"] = f"Classified as {status}"
            continue

        module = (finding.get("module") or "").lower()
        if module in DETERMINISTIC_MODULES:
            finding["verification_status"] = "confirmed"
            if not finding.get("verification_reason"):
                finding["verification_reason"] = _DETERMINISTIC_REASON
            continue

        classifier = MODULE_CLASSIFIERS.get(module)
        if classifier is not None:
            new_status, reason = classifier(finding)
            finding["verification_status"] = new_status
            finding["verification_reason"] = finding.get("verification_reason") or reason
            continue

        finding["verification_status"] = "unverified"
        if not finding.get("verification_reason"):
            finding["verification_reason"] = _DEFAULT_UNVERIFIED_REASON

    return findings


def verification_counts(findings: list) -> dict:
    """Return {confirmed, suspected, unverified} counts over *findings*."""
    counts = {s: 0 for s in VERIFICATION_STATUSES}
    for finding in findings:
        status = finding.get("verification_status", "unverified")
        if status not in counts:
            status = "unverified"
        counts[status] += 1
    return counts
