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


def apply_verification_defaults(findings: list) -> list:
    """
    Ensure every finding has an explicit ``verification_status`` and a
    ``verification_reason``, in place.

    Order of authority (strongest first):
      1. A ``confirmed`` / ``suspected`` status already set by a module or by
         the false-positive filter is preserved untouched.
      2. Findings from deterministic modules (headers, crypto) are marked
         ``confirmed``.
      3. Everything else is left ``unverified`` with a stated reason.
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
