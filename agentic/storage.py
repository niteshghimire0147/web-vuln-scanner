"""Private storage helpers shared by the Layer 2 stores.

The evidence store (``agentic/evidence_store.py``), the approval queue
(``agentic/approval.py``) and the coverage ledger (Phase 2, ``agentic/coverage.py``)
all keep files under ``<output>/.agentic/``. They share one implementation of
the rules in docs/AGENTIC_DESIGN.md §G.1 / §H.1 / §H.2:

* every path is validated against the output root and refused if it is (or
  passes through) a symlink or a Windows reparse point;
* directories are created 0o700 and files 0o600;
* JSON Lines are appended one object per line and fsynced.

Nothing here knows about tools, findings or policy.
"""
from __future__ import annotations

import json
import os
import shutil
import stat
import time
from datetime import datetime, timezone
from typing import Dict, Optional


class StorageError(RuntimeError):
    """Raised when a store path is unsafe or a write fails."""


def default_output_dir() -> str:
    """Project ``output/`` directory — the same default ``main.py`` uses."""
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "output")


def now_iso() -> str:
    """Current UTC time as ``YYYY-MM-DDTHH:MM:SSZ``."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_reparse_point(path: str) -> bool:
    """True if *path* is a symlink or a Windows reparse point (junction)."""
    try:
        if os.path.islink(path):
            return True
        st = os.lstat(path)
    except OSError:
        return False
    attrs = getattr(st, "st_file_attributes", 0) or 0
    flags = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0) or 0
    return bool(attrs & flags)


def is_within(path: str, root: str) -> bool:
    """True when *path* resolves to *root* or to something inside it."""
    try:
        real = os.path.realpath(path)
        real_root = os.path.realpath(root)
    except OSError:
        return False
    return real == real_root or real.startswith(real_root.rstrip(os.sep) + os.sep)


def chmod(path: str, mode: int) -> None:
    """Best-effort chmod (Windows filesystems may refuse POSIX bits)."""
    try:
        os.chmod(path, mode)
    except OSError:      # pragma: no cover - Windows filesystems may refuse
        pass


def ensure_private_dir(root: str, path: str) -> None:
    """Create *path* inside *root* with 0o700, refusing escapes/deviations."""
    root = os.path.abspath(root)
    path = os.path.abspath(path)
    rel = os.path.relpath(path, root)
    if (rel == os.curdir or rel == os.pardir or rel.startswith(os.pardir + os.sep)
            or os.path.isabs(rel)):
        raise StorageError(f"refusing a path outside the output directory: {path}")
    os.makedirs(root, exist_ok=True)
    current = root
    for part in rel.split(os.sep):
        current = os.path.join(current, part)
        if is_reparse_point(current):
            raise StorageError(
                f"refusing a symlink / reparse point in the store: {current}"
            )
        if not os.path.isdir(current):
            os.makedirs(current, mode=0o700, exist_ok=True)
        chmod(current, 0o700)
    if not is_within(path, root):
        raise StorageError(f"store directory escapes the output directory: {path}")


def prune_old_runs(root: str, retention_days: Optional[int], keep: str) -> None:
    """Delete entries of *root* (run dirs or files) older than the retention window."""
    if retention_days is None or int(retention_days) <= 0:
        return
    cutoff = time.time() - float(retention_days) * 86400.0
    try:
        names = os.listdir(root)
    except OSError:
        return
    keep_path = os.path.abspath(keep)
    for name in names:
        path = os.path.join(root, name)
        if os.path.abspath(path) == keep_path:
            continue
        if is_reparse_point(path):
            continue
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            continue
        if mtime >= cutoff or not is_within(path, root):
            continue
        if os.path.isdir(path):
            shutil.rmtree(path, ignore_errors=True)
        else:
            try:
                os.unlink(path)
            except OSError:
                pass


def atomic_write_json(path: str, document: object, mode: int = 0o600) -> None:
    """Atomically write *document* as JSON (temp file + ``os.replace``), 0o600."""
    if is_reparse_point(path):
        raise StorageError(f"refusing to write through an unsafe path: {path}")
    try:
        data = json.dumps(document, indent=2, sort_keys=True, default=str).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise StorageError(f"cannot serialise {path}: {exc}") from exc
    tmp = path + ".tmp"
    try:
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        chmod(tmp, mode)
        os.replace(tmp, path)
        chmod(path, mode)
    except OSError as exc:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise StorageError(f"cannot write {path}: {exc}") from exc


def append_jsonl(path: str, entry: Dict[str, object], mode: int = 0o600) -> None:
    """Append one JSON object to *path* as its own line, fsynced."""
    if is_reparse_point(path):
        raise StorageError(f"refusing to write through an unsafe path: {path}")
    line = json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n"
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
    except OSError as exc:
        raise StorageError(f"cannot append to {path}: {exc}") from exc
    chmod(path, mode)
