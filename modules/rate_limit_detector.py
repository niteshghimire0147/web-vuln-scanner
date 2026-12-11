"""
modules/rate_limit_detector.py — passive rate-limit / blocking signal classifier (Phase 9).

Pure, stateless classification of a SINGLE already-received response (or a raised
transport error) into a RateLimitSignal. It issues no requests and runs no probes —
it only interprets evidence the authorized assessment already produced, so there is
no extra traffic and no threshold-discovery behaviour.

Classification rules (per the Phase 9 specification):
  * HTTP 429                     -> confirmed rate-limit evidence.
  * An explicit ``Retry-After``  -> confirmed server-requested restriction
                                    (parsed to seconds; seconds or HTTP-date).
  * HTTP 403 (alone)             -> suspected blocking — NOT automatically confirmed.
  * HTTP 503 (alone)             -> service/application error unless other evidence
                                    (e.g. Retry-After) indicates throttling.
  * Connection reset / timeout   -> network event, never automatically a vulnerability.
  * Anything else                -> none.

A generic HTTP error is never treated as a security vulnerability here; that remains
the job of the evidence-based detection modules.
"""
from __future__ import annotations

from datetime import datetime
from typing import Optional

from core.rate_limit_manager import (
    RateLimitSignal, parse_retry_after,
    CONFIRMED, SUSPECTED, SERVICE_ERROR, NETWORK, NONE,
)


class RateLimitDetector:
    """Stateless classifier. ``now`` is injectable so HTTP-date parsing is deterministic
    in tests."""

    def __init__(self, now: Optional[datetime] = None) -> None:
        self._now = now

    def classify_response(self, status: Optional[int], headers: Optional[dict]) -> RateLimitSignal:
        headers = headers or {}
        retry_raw = None
        try:
            # requests' CaseInsensitiveDict handles header-name casing.
            retry_raw = headers.get("Retry-After")
        except Exception:
            retry_raw = None
        retry_after = parse_retry_after(retry_raw, now=self._now)

        if status == 429:
            return RateLimitSignal(
                kind=CONFIRMED, status=status, retry_after=retry_after,
                reason="HTTP 429 Too Many Requests")

        # An explicit Retry-After on any response is a server-requested restriction.
        if retry_after is not None:
            return RateLimitSignal(
                kind=CONFIRMED, status=status, retry_after=retry_after,
                reason=f"server Retry-After={retry_after:.0f}s")

        if status == 403:
            return RateLimitSignal(
                kind=SUSPECTED, status=status,
                reason="HTTP 403 Forbidden (suspected blocking; not confirmed throttling)")

        if status == 503:
            return RateLimitSignal(
                kind=SERVICE_ERROR, status=status,
                reason="HTTP 503 Service Unavailable (service error unless throttling evidence)")

        return RateLimitSignal(kind=NONE, status=status)

    def classify_exception(self, exc: BaseException) -> RateLimitSignal:
        """Classify a transport-level failure into a network signal. Timeouts and resets
        are network events — not vulnerabilities."""
        name = type(exc).__name__.lower()
        if "timeout" in name:
            return RateLimitSignal(kind=NETWORK, reason="timeout")
        if "connection" in name or "reset" in name:
            return RateLimitSignal(kind=NETWORK, reason="connection reset")
        return RateLimitSignal(kind=NETWORK, reason=name or "network error")
