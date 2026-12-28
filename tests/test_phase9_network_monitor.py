"""Phase 9 tests: network monitor (connection health, latency, recovery, aggregation)."""
import os
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from core.network_monitor import NetworkMonitor


def test_success_tracks_latency():
    m = NetworkMonitor()
    m.record_success("h", 0.2)
    m.record_success("h", 0.4)
    agg = m.aggregate()["hosts"]["h"]
    assert agg["requests"] == 2 and agg["successes"] == 2
    assert agg["avg_latency_seconds"] == 0.3
    assert agg["max_latency_seconds"] == 0.4


def test_timeout_and_reset_counted():
    m = NetworkMonitor()
    m.record_timeout("h")
    m.record_reset("h")
    agg = m.aggregate()
    assert agg["total_timeouts"] == 1 and agg["total_resets"] == 1
    assert agg["interruptions"] == 2


def test_recovery_flag_after_failure_then_success():
    m = NetworkMonitor()
    m.record_timeout("h")
    m.record_success("h", 0.1)
    assert m.aggregate()["hosts"]["h"]["recovered"] is True


def test_no_recovery_without_prior_failure():
    m = NetworkMonitor()
    m.record_success("h", 0.1)
    assert m.aggregate()["hosts"]["h"]["recovered"] is False


def test_aggregate_is_deterministically_ordered():
    m = NetworkMonitor()
    for host in ("c", "a", "b"):
        m.record_success(host, 0.1)
    assert list(m.aggregate()["hosts"]) == ["a", "b", "c"]


def test_monitor_thread_safe():
    m = NetworkMonitor()

    def worker():
        for _ in range(500):
            m.record_success("h", 0.01)

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert m.aggregate()["hosts"]["h"]["requests"] == 6 * 500
