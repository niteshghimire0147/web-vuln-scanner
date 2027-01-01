"""Phase 25 — scanner time budgets: the AI module cap, opt-in ``ai`` and partial reports.

Defect 2: a 19-module + agentic scan of a live site could not finish (the ``ai`` module
alone took 28 minutes). The scanner now (1) gives the ``ai`` module a per-module wall-clock
+ request budget and returns its partial findings with a time-capped note, (2) keeps ``ai``
out of ``--modules all`` (opt-in via ``--modules all,ai`` / an explicit name) and (3) honours
a ``--time-limit``: remaining phases are skipped and the report is written as PARTIAL
(``summary.partial = true``) with the findings gathered so far.
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import main
from modules.ai_scanner import AIScanner

TARGET = "http://ai.example.invalid"


class _Resp:
    status_code = 404
    text = ""
    content = b""
    headers = {}


class _FakeSession:
    """Records every request; answers 404 (no AI endpoint discovered)."""

    def __init__(self):
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append({"method": method, "url": url, "kwargs": kwargs})
        return _Resp()


def test_ai_scanner_has_a_default_per_module_budget():
    scanner = AIScanner(session=_FakeSession(), target_url=TARGET)
    assert scanner.time_budget == AIScanner.DEFAULT_TIME_BUDGET == 300.0
    assert scanner.max_requests == AIScanner.DEFAULT_MAX_REQUESTS == 200
    assert scanner.time_capped is False


def test_ai_scanner_stops_at_the_request_cap_and_returns_partial_findings():
    session = _FakeSession()
    scanner = AIScanner(session=session, target_url=TARGET, time_budget=60, max_requests=5)
    scanner.findings.append({"title": "partial finding gathered before the cap"})
    findings = scanner.scan()
    assert scanner.time_capped is True
    assert scanner.requests_made == 5 and len(session.calls) == 5
    assert scanner.out_of_budget() is True
    assert scanner._request("GET", TARGET) is None          # capped: no further request
    assert [f["title"] for f in findings] == ["partial finding gathered before the cap"]


def test_time_budget_clamps_the_per_request_timeout():
    session = _FakeSession()
    scanner = AIScanner(session=session, target_url=TARGET, time_budget=10, max_requests=100)
    scanner._budget_started -= 8.0                         # ~2s of budget left
    scanner._request("GET", TARGET, timeout=30)
    sent_timeout = session.calls[-1]["kwargs"]["timeout"]
    assert 1.0 <= sent_timeout <= 3.0


def test_no_budget_is_a_plain_pass_through():
    session = _FakeSession()
    scanner = AIScanner(session=session, target_url=TARGET, time_budget=0, max_requests=0)
    for _ in range(3):
        assert scanner._request("GET", TARGET, timeout=30) is not None
    assert scanner.time_capped is False
    assert session.calls[-1]["kwargs"]["timeout"] == 30    # untouched
    assert scanner.requests_made == 3


def test_ai_is_opt_in_for_the_all_module_set():
    default = main.enabled_modules(cfg={})
    assert "ai" not in default and "headers" in default and "sqli" in default
    with_opt_in = main.enabled_modules(cfg={}, include_opt_in=True)
    assert "ai" in with_opt_in
    assert main.OPT_IN_MODULES == ("ai",)


def test_time_budget_flags_parse():
    a = main.build_parser().parse_args(
        ["-u", "http://x", "--ai-time-budget", "5", "--ai-max-requests", "7",
         "--time-limit", "60"])
    assert a.ai_time_budget == 5.0
    assert a.ai_max_requests == 7
    assert a.time_limit == 60
    defaults = main.build_parser().parse_args(["-u", "http://x"])
    assert defaults.ai_time_budget == 300.0
    assert defaults.ai_max_requests == 200
    assert defaults.time_limit == 0


def test_mark_partial_annotates_the_summary_and_keeps_findings():
    summary = {"total_findings": 3, "severity_counts": {"HIGH": 2, "LOW": 1}}
    main._mark_partial(summary, 3600, ["sqli", "xss", "sqli"])
    assert summary["partial"] is True
    assert summary["time_limit_seconds"] == 3600
    assert summary["skipped_modules"] == ["sqli", "xss"]
    assert "sqli, xss" in summary["partial_reason"]
    assert summary["total_findings"] == 3 and summary["severity_counts"]["HIGH"] == 2


def test_run_scan_time_limit_writes_a_partial_report(tmp_path, monkeypatch):
    """The crawl phase overruns --time-limit 1 → endpoint checks are skipped, report PARTIAL."""
    monkeypatch.setattr(main, "_output_dir", lambda: str(tmp_path))

    class _SlowCrawler:
        def __init__(self, **kwargs):
            pass

        def crawl(self):
            time.sleep(1.1)
            return [], []

        def extract_url_params(self, urls):
            return []

    monkeypatch.setattr(main, "WebCrawler", _SlowCrawler)
    args = main.build_parser().parse_args(
        ["-u", "http://time-limit.invalid/app", "-o", str(tmp_path / "partial"),
         "--json", "--time-limit", "1"])
    args.modules = ["sqli"]                                # endpoint-level (phase 3) module
    assert main.run_scan(args) in (0, 1)
    with open(tmp_path / "partial.json", encoding="utf-8") as fh:
        report = json.load(fh)
    summary = report["summary"]
    assert summary["partial"] is True
    assert summary["time_limit_seconds"] == 1
    assert "sqli" in summary["skipped_modules"]
    assert "time limit" in summary["partial_reason"]
    assert report["findings"] == []                        # nothing gathered, nothing lost


def test_run_scan_without_time_limit_has_no_partial_block(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "_output_dir", lambda: str(tmp_path))
    args = main.build_parser().parse_args(
        ["-u", "http://no-limit.invalid/app", "-o", str(tmp_path / "full"), "--json"])
    args.modules = []                                      # no modules -> no network
    assert main.run_scan(args) in (0, 1)
    with open(tmp_path / "full.json", encoding="utf-8") as fh:
        report = json.load(fh)
    assert "partial" not in report["summary"]
    assert "module_notes" not in report["summary"]
