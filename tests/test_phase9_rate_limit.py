"""
Phase 9 tests: rate-limit detection, Retry-After parsing, bounded backoff, and the
per-host rate-limit manager (pause / authorized resume / cancel / max-wait / isolation /
thread safety). No network — time and sleep are injected for determinism.
"""
import os
import sys
import threading
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest

from core.rate_limit_manager import (
    parse_retry_after, BackoffPolicy, RateLimitConfig, RateLimitManager,
    RateLimitSignal, RateLimitPaused, ScanCancelled, host_of,
    CONFIRMED, SUSPECTED, SERVICE_ERROR, NETWORK, NONE,
)
from modules.rate_limit_detector import RateLimitDetector

NOW = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


# ── Retry-After parsing ──────────────────────────────────────────────────────
def test_retry_after_numeric_seconds():
    assert parse_retry_after("120") == 120.0
    assert parse_retry_after("0") == 0.0


def test_retry_after_http_date_utc():
    assert parse_retry_after("Thu, 01 Jan 2026 12:02:00 GMT", now=NOW) == 120.0


def test_retry_after_past_date_clamped_to_zero():
    assert parse_retry_after("Thu, 01 Jan 2026 11:00:00 GMT", now=NOW) == 0.0


def test_retry_after_invalid_returns_none():
    assert parse_retry_after("not-a-date") is None
    assert parse_retry_after("") is None
    assert parse_retry_after(None) is None


def test_retry_after_excessive_is_bounded():
    # A hostile 10-year date is capped to the 7-day ceiling (bounded resource use).
    capped = parse_retry_after("Fri, 01 Jan 2100 00:00:00 GMT", now=NOW)
    assert capped == 7 * 24 * 3600


# ── Backoff ──────────────────────────────────────────────────────────────────
def test_backoff_is_deterministic_and_bounded():
    p = BackoffPolicy(initial_delay=1.0, factor=2.0, max_backoff=60.0, max_retries=3)
    assert [p.delay_for(i) for i in range(8)] == [1, 2, 4, 8, 16, 32, 60, 60]
    assert p.delay_for(-1) == 0.0


# ── Detector classification ──────────────────────────────────────────────────
def test_detector_classifies_statuses():
    d = RateLimitDetector(now=NOW)
    assert d.classify_response(429, {}).kind == CONFIRMED
    assert d.classify_response(403, {}).kind == SUSPECTED
    assert d.classify_response(503, {}).kind == SERVICE_ERROR
    assert d.classify_response(200, {}).kind == NONE


def test_detector_explicit_retry_after_is_confirmed():
    d = RateLimitDetector(now=NOW)
    sig = d.classify_response(200, {"Retry-After": "30"})
    assert sig.kind == CONFIRMED and sig.retry_after == 30.0


def test_detector_429_carries_retry_after():
    d = RateLimitDetector(now=NOW)
    sig = d.classify_response(429, {"Retry-After": "Thu, 01 Jan 2026 12:00:45 GMT"})
    assert sig.kind == CONFIRMED and sig.retry_after == 45.0


def test_detector_exception_is_network_not_vuln():
    d = RateLimitDetector()
    class FakeTimeout(Exception):
        pass
    class ConnectionError_(Exception):
        pass
    assert d.classify_exception(FakeTimeout()).kind == NETWORK
    assert d.classify_exception(ConnectionError_()).kind == NETWORK


# ── Manager helpers ──────────────────────────────────────────────────────────
def _mgr(**over):
    cfg_kwargs = dict(enabled=True, request_delay_seconds=0.0, initial_delay_seconds=1.0,
                      backoff_factor=2.0, maximum_backoff_seconds=60.0, maximum_retries=3,
                      maximum_events=20, maximum_wait_seconds=60.0, respect_retry_after=True,
                      auto_pause=True, require_authorized_resume=True)
    cfg_kwargs.update(over)
    slept = []
    mgr = RateLimitManager(RateLimitConfig(**cfg_kwargs),
                           sleep_fn=lambda s: slept.append(s), clock=lambda: 0.0)
    return mgr, slept


def test_manager_honours_retry_after_once():
    mgr, slept = _mgr()
    mgr.record("h", RateLimitSignal(kind=CONFIRMED, status=429, retry_after=5.0))
    mgr.before_request("h")                 # consumes the 5s server wait
    assert slept == [5.0]
    slept.clear()
    mgr.note_success("h")                   # recovery resets backoff/pending
    mgr.before_request("h")
    assert slept == [0.0] or slept == []    # nothing pending after recovery


def test_manager_backoff_grows_on_repeated_blocks():
    mgr, slept = _mgr()
    for _ in range(3):
        mgr.record("h", RateLimitSignal(kind=CONFIRMED, status=429))  # no retry-after
        mgr.before_request("h")
    # backoff_attempt 1,2,3 -> delay_for(0,1,2) = 1,2,4
    assert slept == [1.0, 2.0, 4.0]


def test_manager_per_host_isolation():
    mgr, slept = _mgr()
    mgr.record("a", RateLimitSignal(kind=CONFIRMED, status=429, retry_after=7.0))
    mgr.before_request("b")                 # host b is unaffected -> no wait
    assert slept == []


def test_manager_pauses_after_max_retries_then_refuses():
    mgr, _ = _mgr(maximum_retries=2)
    for _ in range(3):                      # 3 confirmed > max_retries 2 -> pause
        mgr.record("h", RateLimitSignal(kind=CONFIRMED, status=429))
    assert mgr.is_paused("h")
    with pytest.raises(RateLimitPaused):
        mgr.before_request("h")


def test_manager_authorized_resume():
    mgr, _ = _mgr(maximum_retries=1)
    for _ in range(2):
        mgr.record("h", RateLimitSignal(kind=CONFIRMED, status=429))
    assert mgr.is_paused("h")
    assert mgr.authorize_resume("h") is True
    mgr.before_request("h")                 # no raise: resume authorized clears pause
    assert not mgr.is_paused("h")


def test_manager_does_not_resume_silently():
    mgr, _ = _mgr(maximum_retries=1)
    for _ in range(2):
        mgr.record("h", RateLimitSignal(kind=CONFIRMED, status=429))
    # Repeated attempts never auto-clear the pause.
    for _ in range(3):
        with pytest.raises(RateLimitPaused):
            mgr.before_request("h")
    assert mgr.is_paused("h")


def test_manager_cancel():
    mgr, _ = _mgr()
    mgr.cancel()
    with pytest.raises(ScanCancelled):
        mgr.before_request("h")


def test_manager_max_wait_pauses_instead_of_waiting():
    mgr, slept = _mgr(maximum_wait_seconds=60.0)
    # Server asks for 120s > 60s window: pause, never sleep the long wait.
    mgr.record("h", RateLimitSignal(kind=CONFIRMED, status=429, retry_after=120.0))
    with pytest.raises(RateLimitPaused):
        mgr.before_request("h")
    assert slept == []
    assert mgr.is_paused("h")


def test_manager_503_is_service_error_not_backoff():
    mgr, slept = _mgr()
    mgr.record("h", RateLimitSignal(kind=SERVICE_ERROR, status=503))
    mgr.before_request("h")
    assert slept == []                       # no backoff armed for a plain 503
    assert mgr.summary()["confirmed_events"] == 0


def test_manager_403_does_not_pause():
    # v2.1.1: 403 is the expected response to probing and must NEVER auto-pause.
    mgr, _ = _mgr(maximum_retries=2)
    for _ in range(6):
        mgr.record("h", RateLimitSignal(kind=SUSPECTED, status=403))
    assert not mgr.is_paused("h")


def test_autopause_only_on_server_ratelimit():
    # 4x HTTP 403 -> NO pause (not a rate-limit signal)
    m1, _ = _mgr(maximum_retries=3)
    for _ in range(4):
        m1.record("h", RateLimitSignal(kind=SUSPECTED, status=403))
    assert not m1.is_paused("h")

    # 4x HTTP 429 -> pause (exceeds maximum_retries=3)
    m2, _ = _mgr(maximum_retries=3)
    for _ in range(4):
        m2.record("h", RateLimitSignal(kind=CONFIRMED, status=429))
    assert m2.is_paused("h")

    # HTTP 503 WITH Retry-After -> pause (server-requested restriction, past threshold)
    m3, _ = _mgr(maximum_retries=3)
    for _ in range(4):
        m3.record("h", RateLimitSignal(kind=CONFIRMED, status=503, retry_after=30.0))
    assert m3.is_paused("h")

    # bare HTTP 503 (no Retry-After) -> NO pause (service error, not throttling)
    m4, _ = _mgr(maximum_retries=3)
    for _ in range(6):
        m4.record("h", RateLimitSignal(kind=SERVICE_ERROR, status=503))
    assert not m4.is_paused("h")

    # Retry-After on a non-429/503 status (e.g. 403) -> honored as backoff, never pauses
    m5, _ = _mgr(maximum_retries=3)
    for _ in range(6):
        m5.record("h", RateLimitSignal(kind=CONFIRMED, status=403, retry_after=5.0))
    assert not m5.is_paused("h")


def test_repeated_timeouts_do_not_pause():
    # v2.1.1: timeouts are network events, not rate-limit signals -> never pause.
    mgr, _ = _mgr(maximum_retries=2)
    for _ in range(6):
        mgr.record_network("h", "timeout")
    assert not mgr.is_paused("h")


def test_manager_events_are_redacted():
    mgr, _ = _mgr()
    mgr.record("h", RateLimitSignal(kind=CONFIRMED, status=429, retry_after=5.0,
                                    reason="HTTP 429"))
    event = mgr.events()[0]
    assert set(event) == {"event_id", "host", "module", "classification",
                          "http_status", "retry_after_seconds", "reason", "timestamp"}
    # No secret-shaped keys ever stored.
    for key in ("headers", "cookie", "authorization", "token", "set-cookie", "body"):
        assert key not in event


def test_manager_event_ledger_is_bounded():
    mgr, _ = _mgr(maximum_events=3, maximum_retries=1000)
    for _ in range(10):
        mgr.record("h", RateLimitSignal(kind=CONFIRMED, status=429))
    s = mgr.summary()
    assert len(mgr.events()) == 3            # ledger capped
    assert s["total_events"] == 10           # but all counted


def test_manager_thread_safe_counts():
    mgr, _ = _mgr(maximum_retries=10**9, maximum_events=10**9, auto_pause=False)

    def worker():
        for _ in range(200):
            mgr.record("h", RateLimitSignal(kind=CONFIRMED, status=429))

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert mgr.summary()["total_events"] == 8 * 200


def test_manager_disabled_is_noop():
    mgr, slept = _mgr(enabled=False)
    mgr.record("h", RateLimitSignal(kind=CONFIRMED, status=429, retry_after=99.0))
    mgr.before_request("h")                  # disabled -> never sleeps/pauses
    assert slept == [] and not mgr.is_paused("h")


def test_host_of_normalises():
    assert host_of("http://A.B:8080/x?y=1") == "a.b:8080"
    assert host_of("https://h/") == "h"
    assert host_of("not a url") == "not a url" or host_of("not a url") == ""
