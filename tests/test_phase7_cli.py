"""Phase 7 tests: CLI wiring for automation / delta / import flags."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest

import main


def _parse(argv):
    return main.build_parser().parse_args(argv)


def test_new_flags_parse():
    a = _parse(["-u", "http://x", "--delta", "--import-report", "a.sarif",
                "--import-report", "b.json", "--sarif"])
    assert a.delta is True
    assert a.import_report == ["a.sarif", "b.json"]       # repeatable
    assert a.sarif is True


def test_url_not_required_with_automation():
    a = _parse(["--automation", "p.yaml"])
    assert a.automation == "p.yaml" and a.url is None


def test_url_still_optional_at_parse_but_required_in_main(monkeypatch):
    # Without --url and without --automation, main() should error out (exit 2).
    a = _parse([])
    monkeypatch.setattr(main, "build_parser", lambda: _Stub(a))
    with pytest.raises(SystemExit):
        main.main()


class _Stub:
    def __init__(self, args):
        self._args = args

    def parse_args(self):
        return self._args

    def error(self, msg):
        raise SystemExit(2)


def test_automation_bad_profile_returns_2(tmp_path, monkeypatch):
    bad = tmp_path / "p.yaml"
    bad.write_text("profile: {name: x}", encoding="utf-8")   # missing authz/target
    a = _parse(["--automation", str(bad)])
    monkeypatch.setattr(main, "build_parser", lambda: _PassThru(a))
    assert main.main() == 2


def test_automation_missing_target_returns_2(tmp_path, monkeypatch):
    # Authorization + scope present, but no `target` field -> validator rejects
    # it and the CLI exits 2 (the rejection is logged to stderr via run_automation).
    prof = tmp_path / "p.yaml"
    prof.write_text(
        "profile:\n"
        "  name: lab\n"
        "  authorization:\n"
        "    explicitly_authorized: true\n"
        "    scope: [https://lab.test]\n"
        "  execution:\n"
        "    modules: [headers]\n",
        encoding="utf-8")
    a = _parse(["--automation", str(prof)])
    monkeypatch.setattr(main, "build_parser", lambda: _PassThru(a))
    assert main.main() == 2


def test_run_automation_returns_worst_exit_code(tmp_path, monkeypatch):
    # The scheduled sequence ends on a clean run (0) but an earlier run failed (1);
    # run_automation must return the worst code (1), exercising main.py's aggregation.
    from automation.runner import ScanOutcome

    def _outcome(code):
        return ScanOutcome(exit_code=code, report_ref="r.json", findings=[], summary={})

    monkeypatch.setattr(main, "load_profile", lambda *a, **k: _DummyProfile())
    monkeypatch.setattr(main, "run_schedule",
                        lambda *a, **k: [_outcome(1), _outcome(0)])
    a = _parse(["--automation", "p.yaml", "--schedule", "15m", "--schedule-max-runs", "2"])
    assert main.run_automation(a) == 1


class _DummyProfile:
    name = "dummy"
    target = "https://lab.test/app"


def test_schedule_without_max_runs_returns_2(tmp_path, monkeypatch):
    prof = tmp_path / "p.yaml"
    prof.write_text(
        "profile:\n"
        "  name: lab\n"
        "  target: https://lab.test/app\n"
        "  authorization:\n"
        "    explicitly_authorized: true\n"
        "    scope: [https://lab.test]\n"
        "  execution:\n"
        "    modules: [headers]\n",
        encoding="utf-8")
    a = _parse(["--automation", str(prof), "--schedule", "15m"])
    monkeypatch.setattr(main, "build_parser", lambda: _PassThru(a))
    assert main.main() == 2            # max-runs is mandatory with --schedule


class _PassThru:
    def __init__(self, args):
        self._args = args

    def parse_args(self):
        return self._args

    def error(self, msg):
        raise SystemExit(2)
