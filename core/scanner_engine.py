"""
core/scanner_engine.py — Concurrent job runner used by main.py.

``run_jobs`` runs independent scan jobs in a thread pool, gives each its own
session and isolates failures, so one broken module never aborts a scan.
"""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Callable, Optional

import requests


# ── Job runner ─────────────────────────────────────────────────────────────────

@dataclass
class JobResult:
    """Outcome of one scan job."""
    name:     str
    findings: list = field(default_factory=list)
    error:    str  = ""
    elapsed:  float = 0.0


def clone_session(base: requests.Session) -> requests.Session:
    """
    Create an independent Session with the same configuration as *base*.

    requests.Session is not guaranteed to be thread-safe, so each concurrent
    job gets its own copy (headers, cookies, proxies, TLS verify, auth).
    """
    s = requests.Session()
    s.headers.clear()
    s.headers.update(base.headers)
    s.cookies.update(base.cookies)
    s.proxies.update(base.proxies)
    s.verify = base.verify
    s.cert = base.cert
    s.auth = base.auth
    s.trust_env = base.trust_env
    # Phase 9: if the base session is governed by a rate-limit guard, re-install it on
    # the clone sharing the SAME (manager, monitor, detector) so every concurrent
    # thread respects one per-host state.
    guard = getattr(base, "_awptf_guard", None)
    if guard is not None:
        from core.rate_limit_manager import guard_session
        guard_session(s, *guard)
    return s


def run_jobs(
    jobs: "dict[str, Callable[[requests.Session], list]]",
    base_session: requests.Session,
    threads: int = 4,
    on_done: Optional[Callable[[JobResult], None]] = None,
) -> "list[JobResult]":
    """
    Run independent scan jobs concurrently with error isolation.

    Args:
        jobs:         Ordered mapping name -> callable(session) -> findings list.
        base_session: Session whose configuration each job's session copies.
        threads:      Maximum concurrent jobs (1 = sequential).
        on_done:      Optional callback invoked as each job finishes.

    Returns:
        JobResults in the *same order as ``jobs``* (not completion order), so
        output is reproducible regardless of thread scheduling. A job that
        raises is reported via ``JobResult.error``; other jobs continue.
    """
    names = list(jobs)
    results: dict[str, JobResult] = {}

    def _run(name: str) -> JobResult:
        start = time.monotonic()
        # Phase 9: record the owning module/scope so rate-limit events can name it,
        # without any module having to cooperate. Reset afterwards (threads are reused).
        from core.rate_limit_manager import set_current_scope, reset_current_scope
        token = set_current_scope(name)
        try:
            findings = jobs[name](clone_session(base_session)) or []
            return JobResult(name, list(findings), "", time.monotonic() - start)
        except Exception as exc:  # isolate module failures
            return JobResult(name, [], f"{type(exc).__name__}: {exc}",
                             time.monotonic() - start)
        finally:
            reset_current_scope(token)

    workers = max(1, min(int(threads or 1), len(names) or 1))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_run, n): n for n in names}
        for fut in as_completed(futures):
            res = fut.result()
            results[res.name] = res
            if on_done:
                on_done(res)

    return [results[n] for n in names]
