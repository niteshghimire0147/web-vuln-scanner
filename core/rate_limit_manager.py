"""
core/rate_limit_manager.py — native rate-limit politeness & network governance (Phase 9).

AWPTF observes the responses the authorized assessment already produces and, when a
target signals that it is rate-limiting or blocking, backs off politely, pauses the
affected host after repeated blocking, and requires an explicit authorized resume.
It is NOT an evasion feature: there is no IP/MAC/proxy rotation and no attempt to
bypass a restriction. A blocked host is recorded, paused and surfaced to the operator.

Design:
  * `parse_retry_after`      — RFC 7231 Retry-After (delay-seconds or HTTP-date, UTC).
  * `BackoffPolicy`          — deterministic, bounded exponential backoff.
  * `RateLimitConfig`        — validated settings (config.yaml + CLI overrides).
  * `RateLimitManager`       — thread-safe per-host state; delay/backoff/pause/resume/
                               cancel; redacted event ledger (never stores headers,
                               cookies, auth or tokens).
  * `guard_session`          — wraps requests.Session.request so EVERY module request
                               flows through the manager + network monitor + detector,
                               with no changes to the modules themselves.

Determinism: sleeping and the clock are injectable (`sleep_fn`, `clock`) so unit tests
control time; backoff is a pure function of the attempt number.
"""
from __future__ import annotations

import re
import threading
import time
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Callable, Optional
from urllib.parse import urlsplit

import requests

# Absolute sanity ceiling for any single wait, so a hostile/garbled Retry-After can
# never cause unbounded resource consumption. The manager still PAUSES (rather than
# silently truncating the server's instruction) whenever a wait exceeds the operator's
# configured maximum window — see RateLimitManager.before_request.
_MAX_REASONABLE_WAIT = 7 * 24 * 3600            # 7 days, in seconds

# The module/scope that owns the request currently in flight on this thread. Set by
# core.scanner_engine.run_jobs so an event can name the affected module without any
# module having to cooperate. Defaults to "" (unknown) — never fabricated.
_CURRENT_SCOPE: ContextVar[str] = ContextVar("awptf_current_scope", default="")


def set_current_scope(name: str) -> object:
    """Record the owning module/scope for events raised on this thread. Returns the
    token so the caller can reset it."""
    return _CURRENT_SCOPE.set(str(name or ""))


def reset_current_scope(token) -> None:
    try:
        _CURRENT_SCOPE.reset(token)
    except (ValueError, LookupError):
        pass


def host_of(url: str) -> str:
    """Normalised host[:port] key for per-host state. Empty string if unparseable."""
    try:
        parts = urlsplit(str(url))
        host = (parts.hostname or "").lower()
        return host + (f":{parts.port}" if parts.port else "")
    except (ValueError, TypeError):
        return ""


def parse_retry_after(value: object, now: Optional[datetime] = None) -> Optional[float]:
    """
    Parse an HTTP ``Retry-After`` value into a non-negative number of seconds.

    Supports both RFC 7231 forms:
      * delay-seconds — a non-negative integer (a float is tolerated);
      * HTTP-date     — parsed and interpreted in UTC, relative to ``now``
                        (defaults to the current UTC time; injectable for tests).

    Returns:
        seconds to wait (>= 0), or ``None`` when the value is missing/invalid.
        A past HTTP-date (negative delta) is clamped to 0. A value beyond a sane
        ceiling (7 days) is capped to that ceiling so resource use stays bounded;
        the caller decides whether so long a wait warrants pausing.
    """
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None

    if re.fullmatch(r"\d+", text):
        seconds: float = float(int(text))
    elif re.fullmatch(r"\d+\.\d+", text):
        seconds = float(text)
    else:
        try:
            dt = parsedate_to_datetime(text)
        except (TypeError, ValueError, IndexError, OverflowError):
            return None
        if dt is None:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        base = now if now is not None else datetime.now(timezone.utc)
        if base.tzinfo is None:
            base = base.replace(tzinfo=timezone.utc)
        seconds = (dt - base).total_seconds()

    if seconds < 0:
        return 0.0
    if seconds > _MAX_REASONABLE_WAIT:
        return float(_MAX_REASONABLE_WAIT)
    return float(seconds)


@dataclass
class BackoffPolicy:
    """Deterministic, bounded exponential backoff."""
    initial_delay: float = 1.0
    factor: float = 2.0
    max_backoff: float = 60.0
    max_retries: int = 3

    def delay_for(self, attempt: int) -> float:
        """Seconds to wait before retry ``attempt`` (0-based). Bounded by max_backoff."""
        if attempt is None or attempt < 0:
            return 0.0
        raw = self.initial_delay * (self.factor ** attempt)
        if raw < 0:
            return 0.0
        return float(min(raw, self.max_backoff))


# Classification kinds a detector may emit (kept here so detector + manager agree).
CONFIRMED = "confirmed"
SUSPECTED = "suspected"
SERVICE_ERROR = "service_error"
NETWORK = "network"
NONE = "none"


@dataclass
class RateLimitSignal:
    """One classified observation of an already-received response or raised error."""
    kind: str = NONE                       # confirmed|suspected|service_error|network|none
    reason: str = ""
    status: Optional[int] = None
    retry_after: Optional[float] = None    # seconds, when the server stated one


class RateLimitError(requests.exceptions.RequestException):
    """Base for request-governance exceptions. Subclasses requests' RequestException so
    the existing per-request error handling in every module treats a governed stop as a
    normal request failure (no finding is produced, the scan continues)."""


class RateLimitPaused(RateLimitError):
    """Raised instead of sending when the affected host is paused."""


class ScanCancelled(RateLimitError):
    """Raised instead of sending when the assessment has been cancelled."""


def _clamp(value, lo, hi, default):
    try:
        v = float(value)
    except (TypeError, ValueError):
        return default
    if v < lo:
        return lo
    if v > hi:
        return hi
    return v


@dataclass
class RateLimitConfig:
    enabled: bool = True
    request_delay_seconds: float = 0.0        # polite per-request delay (default 0 = off)
    initial_delay_seconds: float = 1.0        # first backoff step after an event
    backoff_factor: float = 2.0
    maximum_backoff_seconds: float = 60.0
    maximum_retries: int = 3
    maximum_events: int = 20
    maximum_wait_seconds: float = 60.0        # a single wait beyond this -> pause
    respect_retry_after: bool = True
    auto_pause: bool = True
    require_authorized_resume: bool = True

    def backoff(self) -> BackoffPolicy:
        return BackoffPolicy(initial_delay=self.initial_delay_seconds,
                             factor=self.backoff_factor,
                             max_backoff=self.maximum_backoff_seconds,
                             max_retries=self.maximum_retries)

    @classmethod
    def from_config(cls, cfg: object, overrides: Optional[dict] = None) -> "RateLimitConfig":
        """Build from a Config-like object (dotted .get). Every value is bounded to a
        safe range (clamped, never crashing). CLI overrides in ``overrides`` win."""
        def g(key, default):
            try:
                val = cfg.get(key, default)
            except Exception:
                return default
            return default if val is None else val

        ov = {k: v for k, v in (overrides or {}).items() if v is not None}

        enabled = bool(g("rate_limit.enabled", True))
        max_backoff = _clamp(g("rate_limit.maximum_backoff_seconds", 60.0), 0.0, 3600.0, 60.0)
        max_wait = _clamp(ov.get("maximum_wait_seconds",
                                 g("rate_limit.maximum_wait_seconds", max_backoff)),
                          0.0, float(_MAX_REASONABLE_WAIT), max_backoff)
        return cls(
            enabled=enabled,
            request_delay_seconds=_clamp(
                ov.get("request_delay_seconds", g("rate_limit.request_delay_seconds", 0.0)),
                0.0, 60.0, 0.0),
            initial_delay_seconds=_clamp(g("rate_limit.initial_delay_seconds", 1.0),
                                         0.0, 3600.0, 1.0),
            backoff_factor=_clamp(g("rate_limit.backoff_factor", 2.0), 1.0, 10.0, 2.0),
            maximum_backoff_seconds=max_backoff,
            maximum_retries=int(_clamp(g("rate_limit.maximum_retries", 3), 1, 1000, 3)),
            maximum_events=int(_clamp(
                ov.get("maximum_events", g("rate_limit.maximum_events", 20)),
                1, 100000, 20)),
            maximum_wait_seconds=max_wait,
            respect_retry_after=bool(g("rate_limit.respect_retry_after", True)),
            auto_pause=bool(g("rate_limit.auto_pause", True)),
            require_authorized_resume=bool(g("rate_limit.require_authorized_resume", True)),
        )


@dataclass
class _HostState:
    block_count: int = 0          # cumulative confirmed rate-limit events (pause threshold)
    suspected_count: int = 0      # cumulative suspected-blocking events
    timeout_count: int = 0        # consecutive timeouts since last success
    backoff_attempt: int = 0      # current backoff step (reset on recovery)
    pending_wait: Optional[float] = None   # server-requested wait to honour next
    paused: bool = False
    pause_reason: str = ""
    resume_authorized: bool = False
    blocked_requests: int = 0     # requests refused while paused
    total_wait: float = 0.0
    had_failure: bool = False
    recovered: bool = False


class RateLimitManager:
    """Thread-safe per-host rate-limit governance shared by every scan thread."""

    def __init__(self, config: RateLimitConfig,
                 sleep_fn: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic,
                 logger=None, notifier: Optional[Callable[[dict], None]] = None,
                 disabled: bool = False) -> None:
        self.config = config
        self._backoff = config.backoff()
        self._sleep = sleep_fn
        self._clock = clock
        self._log = logger
        self._notifier = notifier
        #: Phase 15/2B — per-target ``--rate-limit-disable``: when True the ledger still
        #: counts events (for reporting) but Retry-After is ignored, no backoff is applied
        #: and a host is never paused. The manager itself stays installed.
        self._disabled = bool(disabled)
        self._lock = threading.Lock()
        self._hosts: dict[str, _HostState] = {}
        self._events: list[dict] = []
        self._event_total = 0
        self._cancelled = False

    @property
    def disabled(self) -> bool:
        """True when rate-limit respect is disabled for this scan (per-target flag)."""
        return self._disabled

    # ── public query ─────────────────────────────────────────────────────────
    def events(self) -> list:
        with self._lock:
            return [dict(e) for e in self._events]

    def is_paused(self, host: str) -> bool:
        with self._lock:
            st = self._hosts.get(host)
            return bool(not self._disabled and st and st.paused)

    def summary(self) -> dict:
        with self._lock:
            hosts = sorted(self._hosts)
            paused = sorted(h for h in hosts if self._hosts[h].paused)
            total_wait = round(sum(st.total_wait for st in self._hosts.values()), 3)
            summary = {
                "enabled": self.config.enabled,
                "total_events": self._event_total,
                "recorded_events": len(self._events),
                "confirmed_events": sum(1 for e in self._events if e["classification"] == CONFIRMED),
                "suspected_events": sum(1 for e in self._events if e["classification"] == SUSPECTED),
                "affected_hosts": [h for h in hosts if self._hosts[h].block_count
                                   or self._hosts[h].suspected_count or self._hosts[h].paused],
                "paused_hosts": paused,
                "total_wait_seconds": total_wait,
                "cancelled": self._cancelled,
            }
            if self._disabled:
                # Only present when the per-target --rate-limit-disable flag is on, so a
                # default scan's report stays byte-identical to the engine's baseline.
                summary["disabled"] = True
            return summary

    # ── operator controls ──────────────────────────────────────────────────────
    def cancel(self) -> None:
        with self._lock:
            self._cancelled = True

    def authorize_resume(self, host: str) -> bool:
        """Authorize a paused host to resume (an explicit operator action). Returns
        True if the host was paused. Never resumes silently on its own."""
        with self._lock:
            st = self._hosts.get(host)
            if not st or not st.paused:
                return False
            st.resume_authorized = True
            self._add_event_locked(host, "resume_authorized",
                                    RateLimitSignal(kind="resume",
                                                    reason="operator-authorized resume"))
            return True

    # ── request lifecycle (called by guard_session) ────────────────────────────
    def before_request(self, host: str) -> None:
        """Enforce governance before a request is sent: honour cancellation, refuse
        a paused host, and apply any polite delay / backoff / server-requested wait.
        Sleeping happens outside the lock so other threads are not blocked."""
        if not self.config.enabled:
            return
        if self._disabled:
            # Rate-limit respect disabled for this scan (per-target flag from the console):
            # cancellation still works; nothing waits, nothing backs off, no host is paused.
            with self._lock:
                if self._cancelled:
                    raise ScanCancelled("assessment cancelled by operator")
            return
        wait = 0.0
        with self._lock:
            if self._cancelled:
                raise ScanCancelled("assessment cancelled by operator")
            st = self._hosts.setdefault(host, _HostState())
            if st.paused:
                if st.resume_authorized:
                    self._resume_locked(host, st)
                else:
                    st.blocked_requests += 1
                    raise RateLimitPaused(
                        f"host {host} paused: {st.pause_reason}")

            wait = self.config.request_delay_seconds
            if st.pending_wait is not None:
                wait = max(wait, st.pending_wait)
            elif st.backoff_attempt > 0:
                wait = max(wait, self._backoff.delay_for(st.backoff_attempt - 1))

            if wait > self.config.maximum_wait_seconds:
                reason = (f"required wait {wait:.0f}s exceeds configured maximum "
                          f"{self.config.maximum_wait_seconds:.0f}s")
                self._pause_locked(host, st, reason)
                raise RateLimitPaused(f"host {host} paused: {reason}")

            st.pending_wait = None            # consumed
            st.total_wait += wait
        if wait > 0:
            self._sleep(wait)

    @staticmethod
    def _pause_eligible(signal: RateLimitSignal) -> bool:
        """v2.1.1: only a genuine server rate-limit signal may auto-pause a host — HTTP
        429, or HTTP 503 accompanied by a Retry-After header. A 403/401, a bare 503, a
        Retry-After on any other status, and repeated timeouts are NOT pause triggers
        (403 in particular is the expected response to probing /admin, /.env, /.git, …)."""
        return signal.status == 429 or (signal.status == 503 and signal.retry_after is not None)

    def record(self, host: str, signal: RateLimitSignal) -> None:
        """Update per-host state from a classified response signal."""
        if not self.config.enabled or signal is None or signal.kind == NONE:
            return
        with self._lock:
            st = self._hosts.setdefault(host, _HostState())
            if self._disabled:
                # Counting/ledger only (reporting stays intact) — Retry-After is ignored,
                # no backoff step is queued and the host is never paused.
                if signal.kind == CONFIRMED:
                    st.had_failure = True
                    self._add_event_locked(host, CONFIRMED, signal)
                elif signal.kind == SUSPECTED:
                    st.suspected_count += 1
                    self._add_event_locked(host, SUSPECTED, signal)
                elif signal.kind == SERVICE_ERROR:
                    self._add_event_locked(host, SERVICE_ERROR, signal)
                return
            # Honor a server Retry-After as a backoff hint on ANY signal that carries one,
            # regardless of status — but only pause-eligible signals can auto-pause.
            if signal.retry_after is not None and self.config.respect_retry_after:
                st.pending_wait = signal.retry_after
                st.had_failure = True
            if signal.kind == CONFIRMED:
                st.had_failure = True
                if signal.retry_after is None:
                    st.backoff_attempt += 1          # bare 429 → exponential backoff
                self._add_event_locked(host, CONFIRMED, signal)
                if self.config.auto_pause and self._pause_eligible(signal):
                    st.block_count += 1
                    if st.block_count > self.config.maximum_retries:
                        self._pause_locked(host, st,
                                           f"{st.block_count} server rate-limit signals "
                                           f"(HTTP {signal.status}) exceed "
                                           f"maximum_retries={self.config.maximum_retries}")
            elif signal.kind == SUSPECTED:
                # v2.1.1: 403/401 are expected during probing — recorded for transparency,
                # but they never back off and never pause (not a rate-limit signal).
                st.suspected_count += 1
                self._add_event_locked(host, SUSPECTED, signal)
            elif signal.kind == SERVICE_ERROR:
                # Bare 503: service error, not throttling, never a pause trigger.
                self._add_event_locked(host, SERVICE_ERROR, signal)

    def record_network(self, host: str, kind: str) -> None:
        """Record a transport-level event (timeout/reset). v2.1.1: these are network
        events only — they are recorded for diagnostics but never auto-pause the host
        (only HTTP 429 / 503+Retry-After do)."""
        if not self.config.enabled:
            return
        with self._lock:
            st = self._hosts.setdefault(host, _HostState())
            st.had_failure = True
            if kind == "timeout":
                st.timeout_count += 1
            self._add_event_locked(host, NETWORK,
                                   RateLimitSignal(kind=NETWORK, reason=str(kind)))

    def note_success(self, host: str) -> None:
        """A successful response: recover politely — reset the active backoff and any
        pending server wait, and clear the consecutive-timeout counter. Cumulative
        block/suspected counts are kept so intermittent-but-repeated blocking still
        pauses the host."""
        if not self.config.enabled:
            return
        with self._lock:
            st = self._hosts.get(host)
            if not st:
                return
            if st.backoff_attempt or st.pending_wait or st.timeout_count:
                if st.had_failure:
                    st.recovered = True
            st.backoff_attempt = 0
            st.pending_wait = None
            st.timeout_count = 0

    # ── internals (lock held) ──────────────────────────────────────────────────
    def _pause_locked(self, host: str, st: _HostState, reason: str) -> None:
        if self._disabled or st.paused:
            return
        st.paused = True
        st.pause_reason = reason
        st.resume_authorized = False
        self._add_event_locked(host, "paused", RateLimitSignal(kind="paused", reason=reason))
        if self._log is not None:
            self._log.warning("rate-limit: paused assessment of %s — %s "
                              "(authorized resume required)", host, reason)

    def _resume_locked(self, host: str, st: _HostState) -> None:
        st.paused = False
        st.pause_reason = ""
        st.resume_authorized = False
        st.backoff_attempt = 0
        st.pending_wait = None
        st.block_count = 0
        st.suspected_count = 0
        st.timeout_count = 0
        if self._log is not None:
            self._log.info("rate-limit: resumed assessment of %s (operator-authorized)", host)

    def _add_event_locked(self, host: str, classification: str,
                          signal: RateLimitSignal) -> None:
        self._event_total += 1
        if len(self._events) >= self.config.maximum_events:
            return                                  # bounded ledger; totals still counted
        # Redacted by construction: only non-sensitive fields are stored. No headers,
        # cookies, authorization, tokens or response bodies ever enter an event.
        event = {
            "event_id": self._event_total,
            "host": host,
            "module": _CURRENT_SCOPE.get("").split(":")[0],
            "classification": classification,
            "http_status": signal.status,
            "retry_after_seconds": signal.retry_after,
            "reason": signal.reason,
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        self._events.append(event)
        if self._notifier is not None and classification in (CONFIRMED, SUSPECTED, "paused"):
            try:
                self._notifier(dict(event))
            except Exception as exc:        # a notifier must never break a scan
                if self._log is not None:
                    self._log.debug("rate-limit notifier failed: %s", exc)


def guard_session(session: requests.Session, manager: "RateLimitManager",
                  monitor, detector,
                  clock: Callable[[], float] = time.monotonic) -> requests.Session:
    """Wrap ``session.request`` so every request this session makes is governed by the
    manager and observed by the network monitor — without touching any scanner module.

    The same (manager, monitor, detector) tuple is stashed on the session so
    core.scanner_engine.clone_session can re-install the wrapper on each per-thread
    clone, letting all threads share one per-host state."""
    original = session.request
    ctx = (manager, monitor, detector, clock)

    def wrapped(method, url, **kwargs):
        host = host_of(url)
        manager.before_request(host)             # may sleep, or raise (paused/cancelled)
        start = clock()
        try:
            resp = original(method, url, **kwargs)
        except requests.exceptions.Timeout:
            monitor.record_timeout(host, clock() - start)
            manager.record_network(host, "timeout")
            raise
        except requests.exceptions.ConnectionError:
            monitor.record_reset(host, clock() - start)
            manager.record_network(host, "reset")
            raise
        latency = clock() - start
        monitor.record_success(host, latency)
        status = getattr(resp, "status_code", None)
        headers = getattr(resp, "headers", {}) or {}
        signal = detector.classify_response(status, headers)
        manager.record(host, signal)
        if signal.kind == NONE:
            # Without this a single bare 429 slowed every later request of the scan:
            # nothing else resets the backoff step.
            manager.note_success(host)
        return resp

    session.request = wrapped                     # type: ignore[assignment]
    session._awptf_guard = ctx                    # type: ignore[attr-defined]
    return session
