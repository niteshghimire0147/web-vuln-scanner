"""Phase 15/2B — ``--rate-limit-disable`` (per-target flag from the console).

When the console passes ``--rate-limit-disable`` (targets.rate_limit_disabled = true) the
scanner builds its RateLimitManager with ``disabled=True``: Retry-After is ignored, no
429/503 backoff is applied and a host is never paused — the manager still counts events for
the report and cancellation still works. Without the flag every existing behaviour holds.
"""
import argparse
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import requests

import main as scanner_main
from core.rate_limit_manager import (
    CONFIRMED,
    SERVICE_ERROR,
    SUSPECTED,
    RateLimitConfig,
    RateLimitManager,
    RateLimitPaused,
    RateLimitSignal,
    ScanCancelled,
    guard_session,
)


def _mgr(disabled: bool = False, **over):
    cfg_kwargs = dict(enabled=True, request_delay_seconds=0.0, initial_delay_seconds=1.0,
                      backoff_factor=2.0, maximum_backoff_seconds=60.0, maximum_retries=3,
                      maximum_events=20, maximum_wait_seconds=60.0, respect_retry_after=True,
                      auto_pause=True, require_authorized_resume=True)
    cfg_kwargs.update(over)
    slept: list[float] = []
    mgr = RateLimitManager(RateLimitConfig(**cfg_kwargs),
                           sleep_fn=lambda s: slept.append(s), clock=lambda: 0.0,
                           disabled=disabled)
    return mgr, slept


# ── CLI flag ─────────────────────────────────────────────────────────────────

def test_argparse_flag_defaults_to_false():
    args = scanner_main.build_parser().parse_args(["-u", "http://example.com/"])
    assert args.rate_limit_disable is False


def test_argparse_flag_accepts_rate_limit_disable():
    args = scanner_main.build_parser().parse_args(
        ["-u", "http://example.com/", "--rate-limit-disable"])
    assert args.rate_limit_disable is True


# ── disabled manager: no waits, no backoff, no pause ─────────────────────────

def test_default_manager_is_not_disabled():
    mgr, _ = _mgr()
    assert mgr.disabled is False
    # the key is absent on a default scan so the report stays byte-identical to the baseline
    assert "disabled" not in mgr.summary()


def test_disabled_retry_after_is_ignored_and_next_request_fires_immediately():
    mgr, slept = _mgr(disabled=True)
    assert mgr.disabled is True
    mgr.record("h", RateLimitSignal(kind=CONFIRMED, status=429, retry_after=30.0))
    mgr.before_request("h")                     # would sleep 30s when not disabled
    mgr.before_request("h")                     # and again
    assert slept == []                          # no Retry-After wait, ever
    assert not mgr.is_paused("h")


def test_disabled_429_never_pauses_even_past_maximum_retries():
    mgr, slept = _mgr(disabled=True, maximum_retries=1)
    for _ in range(10):
        mgr.record("h", RateLimitSignal(kind=CONFIRMED, status=429, retry_after=5.0))
    assert not mgr.is_paused("h")
    for _ in range(3):
        mgr.before_request("h")                 # never raises RateLimitPaused
    assert slept == []
    summary = mgr.summary()
    assert summary["disabled"] is True
    assert summary["paused_hosts"] == []
    assert summary["total_events"] == 10        # the ledger still counts (reporting)
    assert summary["confirmed_events"] == 10
    assert summary["total_wait_seconds"] == 0.0


def test_disabled_503_with_retry_after_never_pauses():
    mgr, slept = _mgr(disabled=True, maximum_retries=1)
    for _ in range(5):
        mgr.record("h", RateLimitSignal(kind=CONFIRMED, status=503, retry_after=20.0))
    mgr.before_request("h")
    assert slept == [] and not mgr.is_paused("h")


def test_disabled_ignores_the_polite_request_delay():
    mgr, slept = _mgr(disabled=True, request_delay_seconds=2.0)
    mgr.before_request("h")
    assert slept == []


def test_disabled_still_records_suspected_and_service_error_events():
    mgr, _ = _mgr(disabled=True)
    mgr.record("h", RateLimitSignal(kind=SUSPECTED, status=403))
    mgr.record("h", RateLimitSignal(kind=SERVICE_ERROR, status=503))
    summary = mgr.summary()
    assert summary["suspected_events"] == 1
    assert summary["total_events"] == 2


def test_disabled_still_honours_cancellation():
    mgr, _ = _mgr(disabled=True)
    mgr.cancel()
    with pytest.raises(ScanCancelled):
        mgr.before_request("h")


# ── enabled manager: existing behaviour unchanged ────────────────────────────

def test_enabled_manager_still_honours_retry_after():
    mgr, slept = _mgr()
    mgr.record("h", RateLimitSignal(kind=CONFIRMED, status=429, retry_after=5.0))
    mgr.before_request("h")
    assert slept == [5.0]


def test_enabled_manager_still_pauses_after_maximum_retries():
    mgr, _ = _mgr(maximum_retries=3)
    for _ in range(4):
        mgr.record("h", RateLimitSignal(kind=CONFIRMED, status=429))
    assert mgr.is_paused("h")
    with pytest.raises(RateLimitPaused):
        mgr.before_request("h")


# ── guard_session with a disabled manager ────────────────────────────────────

def test_guard_session_with_disabled_manager_never_sleeps(monkeypatch):
    mgr, slept = _mgr(disabled=True)
    session = requests.Session()
    seen = []

    class _Resp:
        status_code = 429
        headers = {"Retry-After": "30"}

    def fake_request(method, url, **kwargs):
        seen.append((method, url))
        return _Resp()

    monkeypatch.setattr(session, "request", fake_request)

    class _Monitor:
        def record_timeout(self, *a, **k): pass
        def record_reset(self, *a, **k): pass
        def record_success(self, *a, **k): pass

    from modules.rate_limit_detector import RateLimitDetector

    guard_session(session, mgr, _Monitor(), RateLimitDetector())
    started = time.monotonic()
    session.request("GET", "http://h.test/a")
    session.request("GET", "http://h.test/b")
    elapsed = time.monotonic() - started
    assert len(seen) == 2                       # both requests fired immediately
    assert slept == []
    assert elapsed < 2.0                        # the 30s Retry-After was not honoured
    assert not mgr.is_paused("h.test")
    assert mgr.summary()["total_events"] == 2   # still counted for the report


# ── main._install_rate_limit wiring + stderr warning ─────────────────────────

def _args(disable: bool) -> argparse.Namespace:
    return argparse.Namespace(rate_limit_delay=None, rate_limit_max_wait=None,
                              rate_limit_max_events=None, rate_limit_disable=disable)


def test_install_rate_limit_warns_loudly_when_disabled(capsys):
    netctx = scanner_main._install_rate_limit(requests.Session(), _args(True))
    assert netctx is not None
    manager, _monitor = netctx
    assert manager.disabled is True
    assert manager.summary()["disabled"] is True
    err = capsys.readouterr().err
    assert "WARNING: rate limit respect disabled — this scan may cause IP bans on " \
           "aggressive targets" in err


def test_install_rate_limit_default_keeps_rate_limits_enabled(capsys):
    netctx = scanner_main._install_rate_limit(requests.Session(), _args(False))
    assert netctx is not None
    manager, _monitor = netctx
    assert manager.disabled is False
    assert "disabled" not in manager.summary()
    assert "rate limit respect disabled" not in capsys.readouterr().err
