"""
Phase 9 tests: CLI flags and run_scan wiring. No live modules (modules=[]) so there
is no network; this verifies the rate-limit/network block is wired into the report
and that disabling rate_limit in config removes it (backward compatibility).
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import main
from utils.config import Config


def _parse(argv):
    return main.build_parser().parse_args(argv)


def test_rate_limit_flags_parse():
    a = _parse(["-u", "http://x", "--rate-limit-delay", "0.5",
                "--rate-limit-max-wait", "30", "--rate-limit-max-events", "7"])
    assert a.rate_limit_delay == 0.5
    assert a.rate_limit_max_wait == 30.0
    assert a.rate_limit_max_events == 7


def test_rate_limit_flags_default_none():
    a = _parse(["-u", "http://x"])
    assert a.rate_limit_delay is None
    assert a.rate_limit_max_wait is None
    assert a.rate_limit_max_events is None


def _args(tmp_path, base):
    a = _parse(["-u", "http://rl-cli.invalid/app", "-o", str(tmp_path / base)])
    a.modules = []            # no live modules -> no network traffic
    return a


def test_run_scan_emits_network_block(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "_output_dir", lambda: str(tmp_path))
    a = _args(tmp_path, "scanj")
    a.json = True             # JSON report so we can inspect the block
    main.run_scan(a)
    with open(tmp_path / "scanj.json", encoding="utf-8") as fh:
        report = json.load(fh)
    assert "network" in report
    assert "rate_limit" in report["network"]
    assert "connection_health" in report["network"]
    assert report["network"]["rate_limit"]["total_events"] == 0   # no traffic


def test_run_scan_without_rate_limit_has_no_network_block(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "_output_dir", lambda: str(tmp_path))
    # Disable rate_limit via config -> netctx is None -> no network block.
    monkeypatch.setattr(main, "load_config",
                        lambda *a, **k: Config({"rate_limit": {"enabled": False}}))
    a = _args(tmp_path, "scan_off")
    a.json = True
    main.run_scan(a)
    with open(tmp_path / "scan_off.json", encoding="utf-8") as fh:
        report = json.load(fh)
    assert "network" not in report
