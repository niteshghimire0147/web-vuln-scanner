"""
automation/runner.py — orchestrate one profile execution over the existing pipeline.

The runner does NOT scan by itself: it is given a ``scan_fn(profile) ->
ScanOutcome`` so the real scan pipeline is injected (and mocked in tests). It
re-checks authorization/scope before every run, records the result in the state
ledger, and never retargets. No new scanning or attack behaviour is introduced.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .profile_loader import AutomationProfile, ProfileError, target_in_scope


@dataclass
class ScanOutcome:
    exit_code: int = 0
    report_ref: str = ""
    findings: list = field(default_factory=list)
    summary: dict = field(default_factory=dict)


class AutomationRunner:
    def __init__(self, profile: AutomationProfile, scan_fn,
                 state_file: str, logger=None) -> None:
        self.profile = profile
        self.scan_fn = scan_fn
        self.state_file = state_file
        self.log = logger

    def _log(self, msg: str) -> None:
        if self.log is not None:
            self.log.info(msg)

    def run_once(self) -> ScanOutcome:
        """Validate scope, then run the injected scan and return its outcome.

        The scan pipeline itself records the state-ledger entry (it holds the
        report path, summary and delta), so the runner never double-writes it.
        """
        # Re-validate authorization/scope every run — never silently retarget.
        if not target_in_scope(self.profile.target, self.profile.scope):
            raise ProfileError("target left the authorized scope; refusing to run")

        outcome = self.scan_fn(self.profile)
        if not isinstance(outcome, ScanOutcome):
            raise TypeError("scan_fn must return a ScanOutcome")
        self._log(f"automation run complete: {self.profile.name} "
                  f"(exit {outcome.exit_code})")
        return outcome
