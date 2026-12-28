"""
automation/state.py — atomic automation state ledger.

Persists one entry per (profile, normalised target) at
``output/.automation/state.json``. Writes are atomic (temp file + os.replace),
a corrupt ledger is backed up and recovered to an empty one, and nothing
sensitive (credentials, headers, absolute paths) is stored — report references
are relative to the output directory.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone

STATE_VERSION = 1
_MAX_HISTORY = 50


def default_state() -> dict:
    return {"version": STATE_VERSION, "entries": {}}


def _valid(doc: object) -> bool:
    return (isinstance(doc, dict)
            and isinstance(doc.get("entries"), dict)
            and isinstance(doc.get("version"), int))


def state_path(output_dir: str) -> str:
    return os.path.join(output_dir, ".automation", "state.json")


def load_state(path: str) -> dict:
    """Load the ledger, recovering (backing up) a corrupt file to a fresh one."""
    if not os.path.isfile(path):
        return default_state()
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
        if not _valid(doc):
            raise ValueError("invalid state schema")
        return doc
    except (OSError, ValueError, json.JSONDecodeError):
        try:
            os.replace(path, path + ".corrupt")
        except OSError:
            pass
        return default_state()


def save_state(path: str, state: dict) -> None:
    """Atomically write the ledger (temp file in the same dir + os.replace)."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2, sort_keys=True)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def record_run(state: dict, key: str, *, profile: str, target: str,
               started: str, completed: str, exit_code: int,
               report_ref: str, findings_summary: dict,
               verification_summary: dict) -> dict:
    """Update (or create) the ledger entry for *key* with this run's result."""
    entries = state.setdefault("entries", {})
    entry = entries.get(key, {
        "profile": profile, "target": target, "execution_count": 0,
        "history": [],
    })
    prev_ref = entry.get("last_report_ref", "")
    entry.update({
        "profile": profile,
        "target": target,
        "last_run_timestamp": started,
        "last_completion_timestamp": completed,
        "last_exit_code": int(exit_code),
        "execution_count": int(entry.get("execution_count", 0)) + 1,
        "previous_report_ref": prev_ref,
        "last_report_ref": report_ref,
        "findings_summary": findings_summary,
        "verification_summary": verification_summary,
    })
    history = entry.setdefault("history", [])
    history.append({
        "timestamp": completed, "exit_code": int(exit_code),
        "report_ref": report_ref, "findings_summary": findings_summary,
    })
    del history[:-_MAX_HISTORY]        # bound history length
    entries[key] = entry
    return entry


def previous_report_ref(state: dict, key: str) -> str:
    """Report reference of the previous completed run for *key*, or ''."""
    return state.get("entries", {}).get(key, {}).get("last_report_ref", "")


def now_iso() -> str:
    return _now()
