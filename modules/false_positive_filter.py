"""
modules/false_positive_filter.py — False-positive reduction for web vulnerability findings.

Problem: SQLi and XSS scanners can fire on application behaviours that aren't
actually exploitable — error messages that happen to contain SQL keywords,
form inputs that reflect arbitrary content by design, etc.

This module provides lightweight heuristic filtering applied after scanning
to reduce noise before findings reach the report.

Techniques:
  - Response body diff analysis (too-small diff = likely coincidental)
  - SQL error keyword presence validation (confirm actual DB error vs. app message)
  - XSS reflection confirmation (payload must appear unencoded in response)
  - Baseline response comparison (compare to non-payload request)
"""
from __future__ import annotations

import difflib
import html
import re
from dataclasses import dataclass
from typing import List, Optional
from urllib.parse import quote, quote_plus

# ── SQL error fingerprints (must be present in response to confirm SQLi) ─────

_SQLI_ERROR_PATTERNS: list[re.Pattern] = [
    re.compile(r"you have an error in your sql syntax", re.I),
    re.compile(r"warning:\s*mysql_", re.I),
    re.compile(r"ora-\d{5}", re.I),                            # Oracle
    re.compile(r"pg_query\(\)", re.I),                         # PostgreSQL
    re.compile(r"sqlite3\.operationalerror", re.I),            # SQLite
    re.compile(r"microsoft\s+(?:sql\s+server|ole\s+db)", re.I),
    re.compile(r"unclosed quotation mark", re.I),              # MSSQL
    re.compile(r"jdbc\s+exception", re.I),
    re.compile(r"db2\s+sql\s+error", re.I),
    re.compile(r"supplied argument is not a valid mysql", re.I),
]

# Generic "error occurred" messages that are NOT SQL errors
_GENERIC_ERROR_PATTERNS: list[re.Pattern] = [
    re.compile(r"internal server error", re.I),
    re.compile(r"an error has occurred", re.I),
    re.compile(r"something went wrong", re.I),
    re.compile(r"application error", re.I),
]

# ── XSS confirmation: these HTML-encoded forms mean the app is safe ──────────
_XSS_SAFE_ENCODINGS = [
    "&lt;script&gt;",
    "&lt;Script&gt;",
    "&#x3C;script",
    "\\u003cscript",
    "%3Cscript",
]


def _encoded_variants(payload: str) -> list:
    """Common escaped renderings of *payload* (entity, URL, JSON-unicode)."""
    variants = {
        html.escape(payload, quote=True),
        html.escape(payload, quote=False),
        quote(payload, safe=""),
        quote_plus(payload, safe=""),
        payload.replace("<", "\\u003c").replace(">", "\\u003e"),
        payload.replace("<", "&#x3C;").replace(">", "&#x3E;"),
        payload.replace("<", "&#60;").replace(">", "&#62;"),
    }
    variants.discard(payload)
    return sorted(variants)


@dataclass
class FilterDecision:
    keep: bool              # True = genuine finding; False = likely FP
    reason: str             # Explanation for the decision
    confidence: float       # 0.0–1.0 (1.0 = very confident in decision)


class FalsePositiveFilter:
    """
    Heuristic false-positive filter for web vulnerability findings.

    Usage:
        flt = FalsePositiveFilter(min_body_diff=50, reflection_threshold=0.8)

        # For SQLi findings:
        decision = flt.evaluate_sqli(
            payload="' OR 1=1--",
            response_body=response.text,
            baseline_body=baseline.text,
        )
        if decision.keep:
            findings.append(finding)

        # For XSS findings:
        decision = flt.evaluate_xss(
            payload="<script>alert(1)</script>",
            response_body=response.text,
        )
    """

    def __init__(
        self,
        min_body_diff: int = 50,
        reflection_threshold: float = 0.8,
    ) -> None:
        self.min_body_diff = min_body_diff
        self.reflection_threshold = reflection_threshold

    # ── SQLi ──────────────────────────────────────────────────────────────────

    def evaluate_sqli(
        self,
        payload: str,
        response_body: str,
        baseline_body: Optional[str] = None,
    ) -> FilterDecision:
        """
        Evaluate whether a SQLi candidate response is a genuine finding.

        Rules:
        1. Response must contain a recognisable SQL error signature.
        2. If a baseline body is provided, the diff must exceed min_body_diff.
        3. Baseline responses that already contain SQL errors are invalid baselines.
        """
        # Rule 1: Require actual SQL error signature
        for pattern in _SQLI_ERROR_PATTERNS:
            if pattern.search(response_body):
                # Rule 2: Body diff check (skip if no baseline)
                if baseline_body is not None:
                    diff_size = self._body_diff_size(baseline_body, response_body)
                    if diff_size < self.min_body_diff:
                        # Check if baseline already had the error (invalid baseline)
                        baseline_has_error = any(p.search(baseline_body) for p in _SQLI_ERROR_PATTERNS)
                        if not baseline_has_error:
                            return FilterDecision(
                                keep=False,
                                reason=(
                                    f"SQL error pattern found but body diff is only {diff_size} bytes "
                                    f"(threshold: {self.min_body_diff}) — likely existing error page"
                                ),
                                confidence=0.7,
                            )

                return FilterDecision(
                    keep=True,
                    reason=f"Confirmed: SQL error pattern '{pattern.pattern[:40]}' in response",
                    confidence=0.9,
                )

        # No SQL error fingerprint found
        # Check if it's just a generic error — still worth keeping with lower confidence
        for pattern in _GENERIC_ERROR_PATTERNS:
            if pattern.search(response_body):
                if baseline_body and pattern.search(baseline_body):
                    return FilterDecision(
                        keep=False,
                        reason="Generic error present in both payload and baseline responses — not SQLi-specific",
                        confidence=0.8,
                    )

        # No error at all — check for time-based detection (body diff only)
        if baseline_body is not None:
            diff = self._body_diff_size(baseline_body, response_body)
            if diff < self.min_body_diff:
                return FilterDecision(
                    keep=False,
                    reason=(
                        f"No SQL error signature and body diff only {diff} bytes — likely false positive"
                    ),
                    confidence=0.85,
                )

        return FilterDecision(
            keep=False,
            reason="No SQL error signature detected in response",
            confidence=0.75,
        )

    # ── XSS ──────────────────────────────────────────────────────────────────

    def evaluate_xss(
        self,
        payload: str,
        response_body: str,
        baseline_body: Optional[str] = None,
    ) -> FilterDecision:
        """
        Evaluate whether an XSS candidate response is a genuine finding.

        Rules:
        1. The exact payload must appear unencoded in the response. Unrelated
           ``<script>`` tags elsewhere on the page prove nothing.
        2. Response similarity to baseline must be below reflection_threshold
           (too similar = payload had no effect on the page).
        3. If the payload only appears encoded (HTML entities, percent- or
           unicode-escaping), the application is escaping — not vulnerable.
           Encoded text elsewhere on the page does not veto a verbatim hit.
        """
        body = response_body or ""
        if not payload:
            return FilterDecision(
                keep=False,
                reason="No payload recorded — reflection cannot be verified",
                confidence=0.5,
            )

        # Rule 1: the payload itself, verbatim (unencoded) — this IS the vulnerability
        if payload.lower() in body.lower():
            # Rule 2: Baseline similarity check
            if baseline_body is not None:
                similarity = self._similarity(baseline_body, response_body)
                if similarity > self.reflection_threshold:
                    return FilterDecision(
                        keep=False,
                        reason=(
                            f"Payload reflected but response too similar to baseline "
                            f"(similarity {similarity:.0%} > {self.reflection_threshold:.0%}) — "
                            f"payload likely in non-executable context"
                        ),
                        confidence=0.65,
                    )

            return FilterDecision(
                keep=True,
                reason=f"Payload '{payload[:40]}' reflected unencoded in response",
                confidence=0.9,
            )

        # Rule 3: reflected, but only in an encoded form
        lowered = body.lower()
        for encoded in _encoded_variants(payload):
            if encoded.lower() in lowered:
                return FilterDecision(
                    keep=False,
                    reason=(
                        f"Payload reflected only in encoded form ({encoded[:30]}) — "
                        f"application escaping correctly"
                    ),
                    confidence=0.95,
                )
        for safe_form in _XSS_SAFE_ENCODINGS:
            if safe_form.lower() in lowered:
                return FilterDecision(
                    keep=False,
                    reason=(
                        f"Payload not reflected verbatim; only encoded markup "
                        f"({safe_form[:20]}) present — application escaping correctly"
                    ),
                    confidence=0.9,
                )

        # Payload not reflected at all
        return FilterDecision(
            keep=False,
            reason="Payload not reflected in response body",
            confidence=0.9,
        )

    # ── Header findings ───────────────────────────────────────────────────────

    def evaluate_header_finding(
        self,
        header_name: str,
        header_value: Optional[str],
        expected_present: bool,
    ) -> FilterDecision:
        """
        Validate security header findings.

        For missing-header findings: confirm the header truly isn't present.
        For misconfigured headers: confirm the value is genuinely weak.
        """
        if expected_present and not header_value:
            return FilterDecision(
                keep=True,
                reason=f"Header '{header_name}' confirmed absent",
                confidence=1.0,
            )
        if not expected_present and header_value:
            return FilterDecision(
                keep=True,
                reason=f"Header '{header_name}' present with value: {header_value[:60]}",
                confidence=1.0,
            )
        return FilterDecision(
            keep=False,
            reason=f"Header finding no longer reproducible (header={header_value})",
            confidence=0.9,
        )

    # ── Batch filter ──────────────────────────────────────────────────────────

    def filter_findings(
        self,
        findings: List[dict],
        responses: Optional[dict] = None,
        *,
        use_response_context: bool = True,
    ) -> tuple[List[dict], List[dict]]:
        """
        Filter a list of finding dicts, returning (confirmed, filtered_out).

        Two modes:

        * **Legacy** — if *responses* (a map of finding["url"] → response body)
          is supplied, SQLi/XSS findings that fail validation are dropped into
          *filtered_out* with ``false_positive=True``. Behaviour unchanged for
          backward compatibility.

        * **Response-context** (default, *responses* is None and
          ``use_response_context`` is True) — findings carry their own response
          context (attached by the scanner modules via
          ``ScannerBase.attach_response_context``). SQLi/XSS findings are
          *labelled* with a ``verification_status`` and never silently dropped;
          unverifiable candidates are downgraded to ``suspected``. Pass
          ``use_response_context=False`` to restore the old inert behaviour
          (only pre-marked false positives are removed).
        """
        confirmed: List[dict] = []
        filtered_out: List[dict] = []

        for finding in findings:
            if finding.get("false_positive"):
                filtered_out.append(finding)
                continue

            if responses:
                url  = finding.get("url", "")
                body = responses.get(url, "")
                vuln_type = finding.get("type", finding.get("title", "")).lower()

                if "sqli" in vuln_type or "sql injection" in vuln_type:
                    decision = self.evaluate_sqli(
                        payload=finding.get("payload", ""),
                        response_body=body,
                    )
                    if not decision.keep:
                        finding["false_positive"] = True
                        finding["fp_reason"] = decision.reason
                        filtered_out.append(finding)
                        continue
                elif "xss" in vuln_type:
                    decision = self.evaluate_xss(
                        payload=finding.get("payload", ""),
                        response_body=body,
                    )
                    if not decision.keep:
                        finding["false_positive"] = True
                        finding["fp_reason"] = decision.reason
                        filtered_out.append(finding)
                        continue
            elif use_response_context:
                self._verify_from_context(finding)

            confirmed.append(finding)

        return confirmed, filtered_out

    def _verify_from_context(self, finding: dict) -> None:
        """
        Set ``verification_status`` / ``verification_reason`` on a finding from
        the response context attached by its scanner module. Only SQLi and XSS
        have body-based validators here; other classes are labelled by their own
        modules in a later phase. This never drops a finding — unverifiable
        SQLi/XSS candidates are downgraded to ``suspected`` with a reason.
        """
        body = finding.get("_response_body_full")
        if body is None:
            body = finding.get("response_body_excerpt")
        if body is None:
            return  # no evidence captured → leave the finding unchanged

        vuln_type = (finding.get("type") or finding.get("title") or "").lower()
        payload = finding.get("payload_sent") or finding.get("payload") or ""
        status = finding.get("response_status")

        if "sqli" in vuln_type or "sql injection" in vuln_type:
            decision = self.evaluate_sqli(payload=payload, response_body=body)
            if decision.keep:
                finding["verification_status"] = "confirmed"
                finding["verification_reason"] = decision.reason
            else:
                reason = decision.reason or "No SQL error signature in response"
                if status == 500:
                    reason = f"HTTP 500 without a DB error signature - {reason}"
                finding["verification_status"] = "suspected"
                finding["verification_reason"] = reason
        elif "xss" in vuln_type:
            # The scanner records the text around the verbatim reflection from
            # the *whole* response; the stored body may be truncated, so the
            # excerpt is checked first.
            decision = None
            excerpt = finding.get("reflection_excerpt")
            if excerpt:
                decision = self.evaluate_xss(payload=payload, response_body=excerpt)
            if decision is None or not decision.keep:
                decision = self.evaluate_xss(payload=payload, response_body=body)
            if decision.keep:
                finding["verification_status"] = "confirmed"
                finding["verification_reason"] = decision.reason
            else:
                finding["verification_status"] = "suspected"
                finding["verification_reason"] = (
                    decision.reason or "Payload not confirmed unencoded in response"
                )

    # ── Helpers ───────────────────────────────────────────────────────────────

    @staticmethod
    def _body_diff_size(a: str, b: str) -> int:
        """Return the number of characters that differ between two response bodies."""
        matcher = difflib.SequenceMatcher(None, a, b, autojunk=False)
        return sum(
            max(b2 - b1, d2 - d1)
            for tag, b1, b2, d1, d2 in matcher.get_opcodes()
            if tag != "equal"
        )

    @staticmethod
    def _similarity(a: str, b: str) -> float:
        """Return Gestalt sequence similarity ratio between two strings."""
        if not a and not b:
            return 1.0
        return difflib.SequenceMatcher(None, a[:2000], b[:2000]).ratio()
