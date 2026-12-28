"""Tests for agentic/storage.py — the shared private-storage helpers."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from agentic.storage import (StorageError, append_jsonl, default_output_dir,
                             ensure_private_dir, is_reparse_point, is_within,
                             now_iso, prune_old_runs)


def test_default_output_dir_is_absolute_and_named_output():
    path = default_output_dir()
    assert os.path.isabs(path) and os.path.basename(path) == "output"


def test_now_iso_has_the_utc_shape():
    value = now_iso()
    assert len(value) == 20 and value.endswith("Z") and value.count("T") == 1


def test_is_within(tmp_path):
    inner = tmp_path / "a" / "b"
    inner.mkdir(parents=True)
    outside = tmp_path.parent / (tmp_path.name + "-outside")
    assert is_within(str(inner), str(tmp_path)) is True
    assert is_within(str(tmp_path), str(tmp_path)) is True
    assert is_within(str(outside), str(tmp_path)) is False


def test_ensure_private_dir_refuses_paths_outside_the_root(tmp_path):
    with pytest.raises(StorageError):
        ensure_private_dir(str(tmp_path), str(tmp_path.parent / "elsewhere"))


def test_ensure_private_dir_creates_nested_directories(tmp_path):
    target = tmp_path / ".agentic" / "approvals"
    ensure_private_dir(str(tmp_path), str(target))
    assert target.is_dir()


def test_prune_old_runs_ignores_a_missing_root_and_plain_files(tmp_path):
    prune_old_runs(str(tmp_path / "does-not-exist"), 30, str(tmp_path))
    root = tmp_path / "runs"
    root.mkdir()
    (root / "a-file.txt").write_text("x", encoding="utf-8")
    prune_old_runs(str(root), 30, str(tmp_path / "keep"))
    assert (root / "a-file.txt").exists()


def test_is_reparse_point_on_a_missing_path(tmp_path):
    assert is_reparse_point(str(tmp_path / "nope")) is False


def test_append_jsonl_rejects_a_symlink(tmp_path):
    target = tmp_path / "target.jsonl"
    target.write_text("", encoding="utf-8")
    link = tmp_path / "link.jsonl"
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available on this platform")
    with pytest.raises(StorageError):
        append_jsonl(str(link), {"a": 1})


def test_append_jsonl_wraps_os_errors(tmp_path):
    with pytest.raises(StorageError):
        append_jsonl(str(tmp_path), {"a": 1})       # a directory is not a file


def test_atomic_write_json_round_trips_and_replaces(tmp_path):
    from agentic.storage import atomic_write_json

    path = tmp_path / "doc.json"
    atomic_write_json(str(path), {"b": 2, "a": 1})
    assert path.read_text(encoding="utf-8").startswith("{")
    assert json.loads(path.read_text(encoding="utf-8")) == {"a": 1, "b": 2}
    atomic_write_json(str(path), {"a": 3})
    assert json.loads(path.read_text(encoding="utf-8")) == {"a": 3}
    assert not (tmp_path / "doc.json.tmp").exists()


def test_atomic_write_json_wraps_os_errors(tmp_path):
    from agentic.storage import atomic_write_json

    with pytest.raises(StorageError):
        atomic_write_json(str(tmp_path), {"a": 1})  # a directory is not a file


def test_prune_old_runs_removes_stale_files_but_keeps_the_current_one(tmp_path):
    import time

    root = tmp_path / "coverage"
    root.mkdir()
    stale = root / "old.json"
    stale.write_text("{}", encoding="utf-8")
    keep = root / "keep.json"
    keep.write_text("{}", encoding="utf-8")
    past = time.time() - 31 * 86400
    os.utime(stale, (past, past))
    os.utime(keep, (past, past))
    prune_old_runs(str(root), 30, str(keep))
    assert not stale.exists()
    assert keep.exists()
