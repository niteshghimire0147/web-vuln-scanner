"""
core/network_monitor.py — connection-health diagnostics (Phase 9).

Tracks the transport-level health of the assessment per host: request counts, latency,
timeouts, connection resets and recovery. It is deliberately SEPARATE from vulnerability
findings — a timeout or a connection reset is a network event, never evidence of a
security vulnerability. The aggregate is surfaced in the report for transparency, but it
never enters the findings set and never changes any finding's verification status.

Thread-safe: every scan thread shares one monitor instance, guarded by a lock. Latency
is measured with an injectable clock at the call site, so unit tests are deterministic.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field


@dataclass
class _HostHealth:
    requests: int = 0
    successes: int = 0
    timeouts: int = 0
    resets: int = 0
    latency_total: float = 0.0
    latency_max: float = 0.0
    had_failure: bool = False
    recovered: bool = False


class NetworkMonitor:
    """Per-host connection-health aggregation, shared across scan threads."""

    def __init__(self, logger=None) -> None:
        self._log = logger
        self._lock = threading.Lock()
        self._hosts: dict[str, _HostHealth] = {}
        self._interruptions = 0

    def record_success(self, host: str, latency: float) -> None:
        latency = max(0.0, float(latency or 0.0))
        with self._lock:
            h = self._hosts.setdefault(host, _HostHealth())
            h.requests += 1
            h.successes += 1
            h.latency_total += latency
            if latency > h.latency_max:
                h.latency_max = latency
            if h.had_failure:
                h.recovered = True            # a success after a prior failure = recovery

    def record_timeout(self, host: str, latency: float = 0.0) -> None:
        with self._lock:
            h = self._hosts.setdefault(host, _HostHealth())
            h.requests += 1
            h.timeouts += 1
            h.had_failure = True
            self._interruptions += 1

    def record_reset(self, host: str, latency: float = 0.0) -> None:
        with self._lock:
            h = self._hosts.setdefault(host, _HostHealth())
            h.requests += 1
            h.resets += 1
            h.had_failure = True
            self._interruptions += 1

    def aggregate(self) -> dict:
        """Deterministically-ordered per-host and overall health summary."""
        with self._lock:
            hosts = {}
            total_req = total_ok = total_to = total_rst = 0
            for host in sorted(self._hosts):
                h = self._hosts[host]
                avg = round(h.latency_total / h.successes, 4) if h.successes else 0.0
                hosts[host] = {
                    "requests": h.requests,
                    "successes": h.successes,
                    "timeouts": h.timeouts,
                    "resets": h.resets,
                    "avg_latency_seconds": avg,
                    "max_latency_seconds": round(h.latency_max, 4),
                    "recovered": h.recovered,
                }
                total_req += h.requests
                total_ok += h.successes
                total_to += h.timeouts
                total_rst += h.resets
            return {
                "hosts": hosts,
                "total_requests": total_req,
                "total_successes": total_ok,
                "total_timeouts": total_to,
                "total_resets": total_rst,
                "interruptions": self._interruptions,
            }
