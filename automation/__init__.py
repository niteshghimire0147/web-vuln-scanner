"""
automation/ — native, bounded assessment orchestration for AWPTF (Phase 7).

Declarative YAML profiles (data only), a single injected scan pipeline, an
atomic state ledger, and bounded scheduling. No new scanning or attack
behaviour — it only orchestrates existing, authorised functionality.
"""
from .profile_loader import (
    AutomationProfile, ProfileError, load_profile, parse_profile,
    target_in_scope, normalize_target,
)
from .runner import AutomationRunner, ScanOutcome
from .scheduler import run_schedule, parse_interval, validate_max_runs, ScheduleError
from . import state

__all__ = [
    "AutomationProfile", "ProfileError", "load_profile", "parse_profile",
    "target_in_scope", "normalize_target",
    "AutomationRunner", "ScanOutcome",
    "run_schedule", "parse_interval", "validate_max_runs", "ScheduleError",
    "state",
]
