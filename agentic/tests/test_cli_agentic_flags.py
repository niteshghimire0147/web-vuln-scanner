"""CLI wiring tests for the Phase-2 agentic flags in main.py.

Covers: --agentic-profile, --agentic-max-steps, --agentic-replay,
--agentic-approve-action <action_id> <run_id>, and C5 (allow_abbrev=False, so
--agentic-approve is rejected instead of abbreviating --agentic-approve-action).
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import main as awptf_main
from agentic.approval import ApprovalController, ApprovalQueue

RUN = "run-1"
POST = {"tool": "sqli", "action_kind": "post_form", "url": "https://x.test/item",
        "method": "POST", "payload": "id=1"}


def _run(argv, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["awptf"] + argv)
    return awptf_main.main()


def _parse(argv):
    return awptf_main.build_parser().parse_args(argv)


def _pending_action(tmp_path, run_id=RUN):
    gate = ApprovalController(run_id, output_dir=str(tmp_path))
    assert gate.request(dict(POST)) is False
    return ApprovalQueue(run_id, output_dir=str(tmp_path)).read_entries()[0]["action_id"]


def test_agentic_flags_parse():
    a = _parse(["--agentic", "--agentic-profile", "p.yaml", "--agentic-max-steps", "7",
                "--agentic-replay", RUN,
                "--agentic-approve-action", "ap-0123456789abcdef", RUN])
    assert a.agentic_profile == "p.yaml"
    assert a.agentic_max_steps == 7
    assert a.agentic_replay == RUN
    assert a.agentic_approve_action == ["ap-0123456789abcdef", RUN]


def test_agentic_approve_alias_does_not_exist():
    # C5: with allow_abbrev=False the old name must NOT abbreviate the real flag.
    with pytest.raises(SystemExit) as exc:
        _parse(["--agentic-approve", "ap-0123456789abcdef", RUN])
    assert exc.value.code == 2


def test_agentic_approve_alias_exits_2_through_main(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["awptf", "--agentic-approve", "ap-0123456789abcdef", RUN])
    with pytest.raises(SystemExit) as exc:
        awptf_main.main()
    assert exc.value.code == 2


@pytest.mark.parametrize("argv", [
    ["--agentic-profile", "p.yaml"],
    ["--agentic-max-steps", "3"],
    ["--agentic-replay", RUN],
])
def test_agentic_flags_require_agentic(argv, monkeypatch):
    assert _run(["--url", "http://x.test"] + argv, monkeypatch) == 2


def test_agentic_max_steps_must_be_positive(monkeypatch):
    assert _run(["--agentic", "--url", "http://x.test", "--agentic-max-steps", "0"],
                monkeypatch) == 2


def _queue(tmp_path, run_id=RUN):
    return ApprovalQueue(run_id, output_dir=str(tmp_path))


def test_approve_action_cli_approves_exactly_one_action(tmp_path, monkeypatch):
    monkeypatch.setattr(awptf_main, "_output_dir", lambda: str(tmp_path))
    aid = _pending_action(tmp_path)
    assert _run(["--agentic-approve-action", aid, RUN], monkeypatch) == 0
    assert _queue(tmp_path).status(aid) == "approved"

    # the executor re-reads the queue and consumes the approval exactly once
    gate = ApprovalController(RUN, output_dir=str(tmp_path))
    assert gate.request(dict(POST)) is True
    assert _queue(tmp_path).status(aid) == "consumed"


def test_approve_action_cli_rejects_unknown_ids_and_patterns(tmp_path, monkeypatch):
    monkeypatch.setattr(awptf_main, "_output_dir", lambda: str(tmp_path))
    assert _run(["--agentic-approve-action", "ap-" + "0" * 16, RUN], monkeypatch) == 2
    assert _run(["--agentic-approve-action", "*", RUN], monkeypatch) == 2
    assert _run(["--agentic-approve-action", "*.gov", RUN], monkeypatch) == 2


def test_approve_action_cli_rejects_a_consumed_action(tmp_path, monkeypatch):
    monkeypatch.setattr(awptf_main, "_output_dir", lambda: str(tmp_path))
    aid = _pending_action(tmp_path)
    assert _run(["--agentic-approve-action", aid, RUN], monkeypatch) == 0
    gate = ApprovalController(RUN, output_dir=str(tmp_path))
    assert gate.request(dict(POST)) is True
    assert _run(["--agentic-approve-action", aid, RUN], monkeypatch) == 2


def test_agentic_profile_defaults_and_max_steps_override(tmp_path):
    assert awptf_main._agentic_profile(_parse(["--agentic"])).max_steps == 20
    path = tmp_path / "agentic.yaml"
    path.write_text("allow_hosts: [x.test]\nmax_steps: 5\n", encoding="utf-8")
    a = _parse(["--agentic", "--agentic-profile", str(path), "--agentic-max-steps", "9"])
    profile = awptf_main._agentic_profile(a)
    assert profile.allow_hosts == ["x.test"] and profile.max_steps == 9


def test_agentic_profile_rejects_preapproval_keys(tmp_path):
    path = tmp_path / "agentic.yaml"
    path.write_text("approved_actions: [x]\n", encoding="utf-8")
    a = _parse(["--agentic", "--agentic-profile", str(path)])
    with pytest.raises(awptf_main.AgenticProfileError):
        awptf_main._agentic_profile(a)


def test_bad_agentic_profile_exits_2_at_run_start(tmp_path, monkeypatch):
    bad = tmp_path / "bad.yaml"
    bad.write_text("run: echo pwned\n", encoding="utf-8")
    rc = _run(["--agentic", "--url", "http://x.test", "--agentic-profile", str(bad)],
              monkeypatch)
    assert rc == 2
