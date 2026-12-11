"""
Phase 7 tests: automation profiles, state ledger, runner and bounded scheduler.
No network — the scan pipeline is injected as a fake scan_fn.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest

from automation.profile_loader import parse_profile, ProfileError, target_in_scope
from automation.runner import AutomationRunner, ScanOutcome
from automation.scheduler import (
    run_schedule, parse_interval, validate_max_runs, ScheduleError, HARD_MAX_RUNS,
)
from automation.execution_history import worst_exit_code
from automation import state as S

VALID_MODULES = {"headers", "xss", "sqli"}


def _profile(**over):
    prof = {
        "name": "lab", "target": "https://lab.test/app",
        "authorization": {"explicitly_authorized": True, "scope": ["https://lab.test"]},
        "execution": {"modules": ["headers", "xss"], "threads": 4, "max_pages": 50,
                      "delay": 1.0, "fail_on": "high"},
        "reporting": {"formats": ["html", "json"]},
    }
    prof.update(over)
    return {"profile": prof}


# ── Profile validation ───────────────────────────────────────────────────────

def test_valid_profile_parses():
    p = parse_profile(_profile(), valid_modules=VALID_MODULES)
    assert p.name == "lab" and p.threads == 4 and "json" in p.formats
    assert p.scan_args()["json"] is True


def test_missing_authorization_rejected():
    bad = _profile()
    bad["profile"]["authorization"]["explicitly_authorized"] = False
    with pytest.raises(ProfileError):
        parse_profile(bad, valid_modules=VALID_MODULES)


def test_target_outside_scope_rejected():
    bad = _profile(target="https://evil.test/app")
    with pytest.raises(ProfileError):
        parse_profile(bad, valid_modules=VALID_MODULES)


def test_unknown_module_rejected():
    bad = _profile()
    bad["profile"]["execution"]["modules"] = ["headers", "not_a_module"]
    with pytest.raises(ProfileError):
        parse_profile(bad, valid_modules=VALID_MODULES)


def test_invalid_target_rejected():
    with pytest.raises(ProfileError):
        parse_profile(_profile(target="ftp://lab.test"), valid_modules=VALID_MODULES)


def test_missing_target_rejected():
    # A profile with no `target` key at all (everything else valid) is rejected
    # by the validator with a clear, target-specific message.
    bad = _profile()
    del bad["profile"]["target"]
    with pytest.raises(ProfileError) as ei:
        parse_profile(bad, valid_modules=VALID_MODULES)
    assert "target" in str(ei.value).lower()


def test_unreasonable_resource_limits_rejected():
    bad = _profile()
    bad["profile"]["execution"]["threads"] = 9999
    with pytest.raises(ProfileError):
        parse_profile(bad, valid_modules=VALID_MODULES)


def test_invalid_format_rejected():
    bad = _profile()
    bad["profile"]["reporting"]["formats"] = ["html", "pdf"]
    with pytest.raises(ProfileError):
        parse_profile(bad, valid_modules=VALID_MODULES)


@pytest.mark.parametrize("key", ["on_complete", "command", "webhook", "exec", "script"])
def test_forbidden_execution_keys_rejected(key):
    bad = _profile()
    bad["profile"][key] = "rm -rf /"
    with pytest.raises(ProfileError):
        parse_profile(bad, valid_modules=VALID_MODULES)


def test_forbidden_key_nested_rejected():
    bad = _profile()
    bad["profile"]["reporting"]["hook"] = {"cmd": "curl evil"}
    with pytest.raises(ProfileError):
        parse_profile(bad, valid_modules=VALID_MODULES)


def test_target_in_scope_helper():
    assert target_in_scope("https://lab.test/a/b", ["https://lab.test"])
    assert not target_in_scope("https://other.test/a", ["https://lab.test"])


# ── State ledger ─────────────────────────────────────────────────────────────

def test_state_atomic_write_and_reload(tmp_path):
    path = S.state_path(str(tmp_path))
    st = S.default_state()
    S.record_run(st, "k", profile="p", target="http://t", started="t0", completed="t1",
                 exit_code=1, report_ref="r.json", findings_summary={"HIGH": 1},
                 verification_summary={"confirmed": 1})
    S.save_state(path, st)
    assert os.path.isfile(path) and not os.path.isfile(path + ".tmp")
    reloaded = S.load_state(path)
    assert reloaded["entries"]["k"]["execution_count"] == 1
    assert reloaded["entries"]["k"]["last_report_ref"] == "r.json"


def test_state_corrupt_recovers(tmp_path):
    path = S.state_path(str(tmp_path))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("{ this is not json")
    st = S.load_state(path)                      # must not raise
    assert st == S.default_state()
    assert os.path.isfile(path + ".corrupt")     # corrupt file preserved


def test_previous_report_ref_tracks_prior_run(tmp_path):
    path = S.state_path(str(tmp_path))
    st = S.default_state()
    S.record_run(st, "k", profile="p", target="t", started="a", completed="a",
                 exit_code=0, report_ref="run1.json", findings_summary={},
                 verification_summary={})
    S.record_run(st, "k", profile="p", target="t", started="b", completed="b",
                 exit_code=0, report_ref="run2.json", findings_summary={},
                 verification_summary={})
    assert S.previous_report_ref(st, "k") == "run2.json"
    assert st["entries"]["k"]["previous_report_ref"] == "run1.json"
    assert st["entries"]["k"]["execution_count"] == 2


def test_state_contains_no_absolute_paths(tmp_path):
    path = S.state_path(str(tmp_path))
    st = S.default_state()
    S.record_run(st, "k", profile="p", target="t", started="a", completed="a",
                 exit_code=0, report_ref="sub/run.json", findings_summary={},
                 verification_summary={})
    S.save_state(path, st)
    text = open(path, encoding="utf-8").read()
    assert "sub/run.json" in text
    assert str(tmp_path) not in text             # no absolute path leaked


# ── Runner ───────────────────────────────────────────────────────────────────

def _fake_scan(exit_code=1):
    calls = {"n": 0}

    def scan_fn(profile):
        calls["n"] += 1
        return ScanOutcome(exit_code=exit_code, report_ref="r.json", findings=[],
                           summary={"severity_counts": {}, "verification_counts": {}})
    scan_fn.calls = calls
    return scan_fn


def test_runner_invokes_scan_fn(tmp_path):
    p = parse_profile(_profile(), valid_modules=VALID_MODULES)
    fn = _fake_scan()
    runner = AutomationRunner(p, fn, S.state_path(str(tmp_path)))
    out = runner.run_once()
    assert out.exit_code == 1 and fn.calls["n"] == 1


def test_runner_refuses_out_of_scope(tmp_path):
    p = parse_profile(_profile(), valid_modules=VALID_MODULES)
    p.scope = ["https://elsewhere.test"]          # tamper after load
    runner = AutomationRunner(p, _fake_scan(), S.state_path(str(tmp_path)))
    with pytest.raises(ProfileError):
        runner.run_once()


# ── Scheduler ────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("value,seconds", [("15m", 900), ("1h", 3600), ("24h", 86400),
                                           ("90s", 90), (120, 120)])
def test_parse_interval_valid(value, seconds):
    assert parse_interval(value) == seconds


@pytest.mark.parametrize("value", ["", "abc", "0", "5x", "100000d"])
def test_parse_interval_invalid(value):
    with pytest.raises(ScheduleError):
        parse_interval(value)


def test_validate_max_runs_bounds():
    assert validate_max_runs(3) == 3
    with pytest.raises(ScheduleError):
        validate_max_runs(0)
    with pytest.raises(ScheduleError):
        validate_max_runs(HARD_MAX_RUNS + 1)


def test_schedule_runs_exactly_max_runs(tmp_path):
    p = parse_profile(_profile(), valid_modules=VALID_MODULES)
    fn = _fake_scan(exit_code=0)
    runner = AutomationRunner(p, fn, S.state_path(str(tmp_path)))
    slept = []
    outs = run_schedule(runner, "15m", 3, sleep_fn=lambda s: slept.append(s))
    assert len(outs) == 3 and fn.calls["n"] == 3
    assert slept == [900, 900]                    # N-1 sleeps, bounded


def test_schedule_stops_on_config_failure(tmp_path):
    p = parse_profile(_profile(), valid_modules=VALID_MODULES)
    fn = _fake_scan(exit_code=2)                  # config failure
    runner = AutomationRunner(p, fn, S.state_path(str(tmp_path)))
    outs = run_schedule(runner, "15m", 5, sleep_fn=lambda s: None)
    assert len(outs) == 1                          # stopped after first failure


def test_schedule_cancellation(tmp_path):
    p = parse_profile(_profile(), valid_modules=VALID_MODULES)

    def scan_fn(profile):
        raise KeyboardInterrupt()
    runner = AutomationRunner(p, scan_fn, S.state_path(str(tmp_path)))
    outs = run_schedule(runner, "15m", 5, sleep_fn=lambda s: None)
    assert outs == []                              # clean stop, no crash


def test_worst_exit_code():
    assert worst_exit_code([0, 1, 0]) == 1
    assert worst_exit_code([0, 1, 2]) == 2
    assert worst_exit_code([0, 0]) == 0


def test_schedule_reports_worst_exit_code_not_last(tmp_path):
    # Run 1 finds something (exit 1); run 2 is clean (exit 0). The schedule keeps
    # every outcome, and the aggregate the CLI returns is the WORST (1), not the
    # last run's code (0) — so a clean final run never hides an earlier failure.
    p = parse_profile(_profile(), valid_modules=VALID_MODULES)
    seq = iter([1, 0])

    def scan_fn(profile):
        return ScanOutcome(exit_code=next(seq), report_ref="r.json", findings=[],
                           summary={"severity_counts": {}, "verification_counts": {}})

    runner = AutomationRunner(p, scan_fn, S.state_path(str(tmp_path)))
    outs = run_schedule(runner, "15m", 2, sleep_fn=lambda s: None)
    codes = [o.exit_code for o in outs]
    assert codes == [1, 0]                       # last run was clean
    assert worst_exit_code(codes) == 1           # but the reported code is the worst
