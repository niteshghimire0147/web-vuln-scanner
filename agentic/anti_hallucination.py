"""Anti-hallucination gate for the agentic plane (Layer 2) — §0.6.

docs/AGENTIC_DESIGN.md §0.6: a finding is admitted only if a **deterministic**
extractor locates the claimed signal verbatim (or via a fixed parse) inside a
real evidence entry for that run. Pass -> the finding is handed to
``core/verification.py`` as ``suspected``; verification may raise it to
``confirmed`` only on its existing evidence criteria. Fail -> the finding is not
admitted (recorded as ``unverified`` with the reason) and can never become
``confirmed`` (docs/AGENTIC_DESIGN.md §0.2, §0.6).

The gate is deterministic. It imports **no** LLM client (``agentic/llm_client``),
planner or evaluator and makes no call of any kind: an LLM verdict — even a
mocked ``confirmed`` — cannot admit a finding whose claimed signal is not in
the evidence store. The LLM only selects the next tool (§0.6).

Extractors (``EXTRACTORS``):

* ``sqli`` — reuses the existing false-positive-filter validator
  ``modules.false_positive_filter.FalsePositiveFilter.evaluate_sqli``: a
  database error signature must be present in the captured response body;
* ``xss`` — reuses ``FalsePositiveFilter.evaluate_xss``: the payload must
  appear unencoded in the captured response body;
* ``generic`` — the finding's ``evidence`` field must appear verbatim in the
  captured response body.

So native and agentic findings are held to the same evidence criteria. The
evidence entry is read from the run's evidence store (``agentic/evidence_store``)
by the ids the finding carries (``evidence_ref`` first, then ``evidence_refs``)
and must belong to the same run. Nothing here alters a finding: the caller (the
executor) applies the decision.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Literal, Optional, Tuple

from modules.false_positive_filter import FalsePositiveFilter

VerificationHint = Literal["suspected", "unverified"]

# The only two hints the gate can produce: it admits at ``suspected`` at most.
SUSPECTED: VerificationHint = "suspected"
UNVERIFIED: VerificationHint = "unverified"

# Finding classes, in the order they are resolved (see ``finding_class``).
EXTRACTORS: Tuple[str, ...] = ("sqli", "xss", "generic")

# Same default parameters the native path uses (modules/false_positive_filter.py).
_FILTER = FalsePositiveFilter()


@dataclass(frozen=True)
class AdmitResult:
    """The gate's decision for one finding (never ``confirmed``)."""

    admitted: bool
    reason: str
    verification_status_hint: VerificationHint
    extractor: str = ""
    evidence_ref: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        """JSON-serialisable decision (the run record representation)."""
        return {
            "admitted": self.admitted,
            "reason": self.reason,
            "verification_status_hint": self.verification_status_hint,
            "extractor": self.extractor,
            "evidence_ref": self.evidence_ref,
        }


def _payload_of(finding: Dict[str, Any]) -> str:
    """The payload the tool says it sent (``payload_sent`` else ``payload``)."""
    for key in ("payload_sent", "payload"):
        value = finding.get(key)
        if isinstance(value, str) and value:
            return value
    return ""


def _response_body(entry: Any) -> str:
    """The captured response body excerpt of an evidence entry ('' when absent)."""
    if not isinstance(entry, dict):
        return ""
    response = entry.get("response")
    if not isinstance(response, dict):
        return ""
    body = response.get("body_excerpt")
    return body if isinstance(body, str) else ""


def evidence_refs_of(finding: Dict[str, Any]) -> List[str]:
    """Evidence ids the finding points at: ``evidence_ref`` first, then ``evidence_refs``."""
    refs: List[str] = []
    primary = finding.get("evidence_ref")
    if isinstance(primary, str) and primary:
        refs.append(primary)
    extra = finding.get("evidence_refs")
    if isinstance(extra, (list, tuple)):
        for ref in extra:
            if isinstance(ref, str) and ref and ref not in refs:
                refs.append(ref)
    return refs


def finding_class(finding: Dict[str, Any]) -> str:
    """Deterministic finding class: ``sqli``, ``xss`` or ``generic``.

    Decided from the finding's own fields only — the module tag, the CWE id, the
    title/type and whether an XSS finding carries a payload. No content from the
    target and nothing from an LLM is consulted.
    """
    module = str(finding.get("module") or "").lower()
    cwe = str(finding.get("cwe_id") or "").upper()
    text = " ".join(str(finding.get(key) or "") for key in ("type", "title")).lower()
    if module in ("sqli", "xss"):
        return module
    if cwe == "CWE-89" or "sql injection" in text:
        return "sqli"
    if (cwe == "CWE-79" or "reflected xss" in text
            or "cross-site scripting" in text) and _payload_of(finding):
        return "xss"
    return "generic"


def _extract_sqli(finding: Dict[str, Any], body: str) -> Tuple[bool, str]:
    """SQLi: the existing FPF DB-error-signature validator over the captured body."""
    if not body:
        return False, "no response body captured in the evidence entry"
    decision = _FILTER.evaluate_sqli(payload=_payload_of(finding), response_body=body)
    return bool(decision.keep), decision.reason


def _extract_xss(finding: Dict[str, Any], body: str) -> Tuple[bool, str]:
    """XSS: the existing FPF unencoded-reflection validator over the captured body."""
    payload = _payload_of(finding)
    if not payload:
        return False, "no payload recorded on the finding — reflection cannot be verified"
    if not body:
        return False, "no response body captured in the evidence entry"
    decision = _FILTER.evaluate_xss(payload=payload, response_body=body)
    return bool(decision.keep), decision.reason


def _extract_generic(finding: Dict[str, Any], body: str) -> Tuple[bool, str]:
    """Generic fallback: the finding's ``evidence`` field verbatim in the body."""
    signal = finding.get("evidence")
    if not isinstance(signal, str) or not signal.strip():
        return False, "the finding carries no evidence field to verify"
    if not body:
        return False, "no response body captured in the evidence entry"
    if signal in body:
        return True, "evidence field appears verbatim in the captured response"
    return False, "evidence field does not appear verbatim in the captured response"


_EXTRACTORS: Dict[str, Any] = {
    "sqli": _extract_sqli,
    "xss": _extract_xss,
    "generic": _extract_generic,
}


def admit(finding: Any, evidence_store: Any, run_id: str) -> AdmitResult:
    """Decide whether *finding* is evidence-bound (docs/AGENTIC_DESIGN.md §0.6).

    Deterministic and fail-closed: without an evidence store, a run-matching
    evidence entry, or a signal the extractor locates in that entry, the finding
    is not admitted. An admitted finding is only ever hinted ``suspected``.
    """
    if not isinstance(finding, dict):
        return AdmitResult(False, "finding is not an object", UNVERIFIED, "none")
    if evidence_store is None:
        return AdmitResult(
            False, "no evidence store for this run — the claim cannot be evidence-bound",
            UNVERIFIED, "none")
    if not isinstance(run_id, str) or not run_id.strip():
        return AdmitResult(
            False, "no run id — the evidence entry cannot be matched to this run",
            UNVERIFIED, "none")
    klass = finding_class(finding)
    extractor = _EXTRACTORS.get(klass, _extract_generic)
    refs = evidence_refs_of(finding)
    if not refs:
        return AdmitResult(False, "the finding references no evidence entry",
                           UNVERIFIED, klass)
    reasons: List[str] = []
    for eid in refs:
        try:
            entry = evidence_store.get(eid)
        except Exception:                    # noqa: BLE001 - a lookup failure is a miss
            entry = None
        if not isinstance(entry, dict):
            reasons.append(f"{eid}: no such evidence entry")
            continue
        if entry.get("run_id") != run_id:
            reasons.append(f"{eid}: evidence entry belongs to another run")
            continue
        ok, why = extractor(finding, _response_body(entry))
        if ok:
            return AdmitResult(True, f"{klass} extractor: {why}", SUSPECTED, klass, eid)
        reasons.append(f"{eid}: {why}")
    return AdmitResult(
        False, "; ".join(reasons) or "no evidence entry could be checked",
        UNVERIFIED, klass)


def admit_all(findings: Any, evidence_store: Any, run_id: str) -> List[Tuple[Any, AdmitResult]]:
    """Run :func:`admit` over every finding, in order: each one gets its own decision.

    The caller must admit the returned findings and drop the rest — no finding
    reaches the finding set without passing the gate (§0.6).
    """
    if not isinstance(findings, (list, tuple)):
        return []
    return [(finding, admit(finding, evidence_store, run_id)) for finding in findings]
