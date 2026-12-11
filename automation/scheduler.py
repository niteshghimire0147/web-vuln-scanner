"""
automation/scheduler.py — bounded, foreground scan scheduling.

A scheduled run is equivalent to invoking the CLI N times by hand, with a wait
in between. It is always bounded: ``max_runs`` is mandatory and hard-capped in
code, the interval is validated, and the profile's authorised target/scope are
preserved between runs (no retargeting). Cancellation (KeyboardInterrupt) stops
cleanly and returns the outcomes collected so far. ``sleep_fn`` is injectable so
tests never actually sleep.
"""
from __future__ import annotations

import re
import time

HARD_MAX_RUNS = 1000           # absolute ceiling, enforced in code
_MIN_INTERVAL_SECONDS = 60
_MAX_INTERVAL_SECONDS = 7 * 24 * 3600


class ScheduleError(ValueError):
    """Raised for an invalid interval or run count."""


def parse_interval(value: object) -> int:
    """Parse '15m' / '1h' / '24h' / '30s' / plain seconds into bounded seconds."""
    if isinstance(value, (int, float)):
        seconds = int(value)
    else:
        m = re.fullmatch(r"\s*(\d+)\s*([smhd]?)\s*", str(value or ""))
        if not m:
            raise ScheduleError(f"invalid interval: {value!r}")
        n, unit = int(m.group(1)), m.group(2) or "s"
        seconds = n * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    if not (_MIN_INTERVAL_SECONDS <= seconds <= _MAX_INTERVAL_SECONDS):
        raise ScheduleError(
            f"interval must be between {_MIN_INTERVAL_SECONDS}s and "
            f"{_MAX_INTERVAL_SECONDS}s")
    return seconds


def validate_max_runs(max_runs: object) -> int:
    try:
        n = int(max_runs)
    except (TypeError, ValueError):
        raise ScheduleError("schedule max-runs must be an integer")
    if n < 1:
        raise ScheduleError("schedule max-runs must be >= 1")
    if n > HARD_MAX_RUNS:
        raise ScheduleError(f"schedule max-runs exceeds the hard cap ({HARD_MAX_RUNS})")
    return n


def run_schedule(runner, interval, max_runs, sleep_fn=time.sleep, logger=None) -> list:
    """Run ``runner.run_once()`` up to *max_runs* times, sleeping *interval*
    between runs. Returns the list of ScanOutcome collected.

    Scheduling is mandatory-bounded: ``max_runs`` must be provided and is capped.
    Stops early and returns partial outcomes on KeyboardInterrupt or on an
    authorization/config error (exit code 2)."""
    interval_s = parse_interval(interval)
    runs = validate_max_runs(max_runs)
    outcomes = []
    for i in range(runs):
        try:
            outcome = runner.run_once()
        except KeyboardInterrupt:
            if logger:
                logger.info("schedule cancelled by operator")
            break
        outcomes.append(outcome)
        if outcome.exit_code == 2:          # authorization/config failure → stop
            if logger:
                logger.warning("stopping schedule after a configuration failure")
            break
        if i < runs - 1:
            try:
                sleep_fn(interval_s)
            except KeyboardInterrupt:
                if logger:
                    logger.info("schedule cancelled during wait")
                break
    return outcomes
