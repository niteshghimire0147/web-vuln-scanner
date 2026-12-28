"""Tests for the two agentic run-start guards in main.py (exit code 2).

docs/AGENTIC_DESIGN.md §C/§E:
  * --fail-on-include agentic|both without --agentic -> exit 2
  * --agentic-interactive with --schedule         -> exit 2
"""
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import main as awptf_main


def _run(argv, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["awptf"] + argv)
    return awptf_main.main()


def test_fail_on_include_agentic_requires_agentic(monkeypatch):
    assert _run(["--url", "http://x.test", "--fail-on-include", "agentic"], monkeypatch) == 2


def test_fail_on_include_both_requires_agentic(monkeypatch):
    assert _run(["--url", "http://x.test", "--fail-on-include", "both"], monkeypatch) == 2


def test_agentic_interactive_conflicts_with_schedule(monkeypatch):
    assert _run(["--agentic", "--agentic-interactive",
                 "--schedule", "15m"], monkeypatch) == 2


def test_guard_helper_direct():
    import argparse
    ns = argparse.Namespace(fail_on_include="agentic", agentic=False,
                            agentic_interactive=False, schedule=None)
    assert awptf_main._agentic_guard(ns) == 2
    ns2 = argparse.Namespace(fail_on_include="native", agentic=False,
                             agentic_interactive=True, schedule="1h")
    assert awptf_main._agentic_guard(ns2) == 2
    ns3 = argparse.Namespace(fail_on_include="native", agentic=False,
                             agentic_interactive=False, schedule=None)
    assert awptf_main._agentic_guard(ns3) == 0
