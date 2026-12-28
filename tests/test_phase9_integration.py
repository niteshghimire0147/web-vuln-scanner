"""
Phase 9 integration tests: the session guard observes and governs real requests
(mocked with the `responses` library) without modifying any module and without
issuing a single extra request. Per-host pause is shared across cloned sessions
(i.e. across scan threads).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import requests
import responses

from core.rate_limit_manager import (
    RateLimitConfig, RateLimitManager, guard_session, RateLimitPaused,
)
from core.network_monitor import NetworkMonitor
from modules.rate_limit_detector import RateLimitDetector
from core.scanner_engine import clone_session


def _guarded(**over):
    cfg = dict(enabled=True, request_delay_seconds=0.0, initial_delay_seconds=1.0,
               backoff_factor=2.0, maximum_backoff_seconds=60.0, maximum_retries=3,
               maximum_events=50, maximum_wait_seconds=60.0, respect_retry_after=True,
               auto_pause=True, require_authorized_resume=True)
    cfg.update(over)
    slept = []
    mgr = RateLimitManager(RateLimitConfig(**cfg),
                           sleep_fn=lambda s: slept.append(s), clock=lambda: 0.0)
    mon = NetworkMonitor()
    det = RateLimitDetector()
    s = requests.Session()
    guard_session(s, mgr, mon, det, clock=lambda: 0.0)
    return s, mgr, mon, slept


@responses.activate
def test_guard_adds_no_extra_requests():
    responses.add(responses.GET, "http://h/a", status=200)
    s, mgr, mon, _ = _guarded()
    for _ in range(3):
        s.get("http://h/a")
    assert len(responses.calls) == 3                 # exactly our calls — no probes
    assert mon.aggregate()["total_requests"] == 3
    assert mgr.summary()["total_events"] == 0        # clean 200s raise no events


@responses.activate
def test_guard_records_429_as_confirmed_with_retry_after():
    responses.add(responses.GET, "http://h/a", status=429, headers={"Retry-After": "1"})
    s, mgr, mon, _ = _guarded()
    s.get("http://h/a")
    ev = mgr.events()
    assert ev and ev[0]["classification"] == "confirmed"
    assert ev[0]["retry_after_seconds"] == 1.0
    assert ev[0]["http_status"] == 429


@responses.activate
def test_guard_applies_polite_delay():
    responses.add(responses.GET, "http://h/a", status=200)
    s, mgr, mon, slept = _guarded(request_delay_seconds=0.25)
    s.get("http://h/a")
    s.get("http://h/a")
    assert slept == [0.25, 0.25]                     # polite delay honoured per request


@responses.activate
def test_paused_host_blocks_further_requests_across_clones():
    responses.add(responses.GET, "http://h/a", status=429)
    s, mgr, mon, _ = _guarded(maximum_retries=1)
    s.get("http://h/a")                              # block 1
    s.get("http://h/a")                              # block 2 -> pause
    assert mgr.is_paused("h")
    sent = len(responses.calls)
    clone = clone_session(s)                         # a sibling scan thread's session
    with pytest.raises(RateLimitPaused):
        clone.get("http://h/a")
    assert len(responses.calls) == sent              # paused -> no request was sent


@responses.activate
def test_timeout_is_network_event_not_vulnerability():
    responses.add(responses.GET, "http://h/a",
                  body=requests.exceptions.ConnectTimeout("timed out"))
    s, mgr, mon, _ = _guarded()
    with pytest.raises(requests.exceptions.RequestException):
        s.get("http://h/a")
    agg = mon.aggregate()
    assert agg["total_timeouts"] == 1
    # The network event never becomes a finding; the manager records it as NETWORK.
    assert all(e["classification"] != "confirmed" for e in mgr.events())


@responses.activate
def test_connection_reset_is_recorded():
    responses.add(responses.GET, "http://h/a",
                  body=requests.exceptions.ConnectionError("reset"))
    s, mgr, mon, _ = _guarded()
    with pytest.raises(requests.exceptions.RequestException):
        s.get("http://h/a")
    assert mon.aggregate()["total_resets"] == 1


@responses.activate
def test_authorized_resume_lets_requests_flow_again():
    responses.add(responses.GET, "http://h/a", status=429)   # get 1 -> block
    responses.add(responses.GET, "http://h/a", status=429)   # get 2 -> block -> pause
    responses.add(responses.GET, "http://h/a", status=200)   # get 3 -> recovery
    s, mgr, mon, _ = _guarded(maximum_retries=1)
    s.get("http://h/a")
    s.get("http://h/a")
    assert mgr.is_paused("h")
    assert mgr.authorize_resume("h") is True
    resp = s.get("http://h/a")                       # now permitted
    assert resp.status_code == 200
    assert not mgr.is_paused("h")
