"""Per-run asset coverage ledger for the agentic plane (Layer 2) — §H.1.

``output/.agentic/coverage/<run_id>.json`` records, for every discovered asset
(URL / parameter / endpoint), which modules have been run against it and with
what outcome. It sits on top of the evidence store and the tool registry and is
a **planning** input for the planner — it never creates, alters, promotes or
suppresses a finding (docs/AGENTIC_DESIGN.md §H.1).

Schema (version 1)::

    {"version": 1, "run_id": "<run_id>",
     "assets": [{"asset_id": "as-000001-0123456789abcdef",
                 "url": "https://example.test/item?id=1",
                 "parameter": "id", "endpoint": "/item",
                 "modules_run": [{"module": "sqli", "action_kind": "get_inject",
                                  "status": "ok", "finding_count": 1,
                                  "evidence_refs": ["ev-000001-..."]}],
                 "last_updated": "2026-12-28T10:00:00Z"}]}

``asset_id`` is generated internally (``as-<6 digit sequence>-<16 hex>``) and is
traversal-safe: it is never derived from a URL or any user-supplied text.
Assets are keyed by ``(url, parameter, endpoint)``. The file is written
atomically with 0o600/0o700 permissions; a corrupt ledger is treated as empty.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import threading
from typing import Any, Dict, List, Optional, Tuple

from agentic.storage import (
    StorageError,
    atomic_write_json,
    default_output_dir,
    ensure_private_dir,
    is_reparse_point,
    now_iso,
    prune_old_runs,
)

COVERAGE_VERSION = 1
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_ASSET_ID_RE = re.compile(r"^as-(\d{6})-[0-9a-f]{16}$")
_ID_UNSAFE = re.compile(r"[^A-Za-z0-9_-]")

AssetKey = Tuple[str, str, str]


class CoverageError(RuntimeError):
    """Raised when the coverage ledger cannot be read or written."""


class CoverageLedger:
    """Per-run coverage ledger: ``<output>/.agentic/coverage/<run_id>.json``."""

    def __init__(
        self,
        run_id: str,
        *,
        output_dir: Optional[str] = None,
        retention_days: Optional[int] = None,
    ) -> None:
        if not isinstance(run_id, str) or not _RUN_ID_RE.match(run_id):
            raise ValueError(f"invalid run_id: {run_id!r}")
        self.run_id = run_id
        self._output_dir = os.path.abspath(output_dir) if output_dir else default_output_dir()
        self._dir = os.path.join(self._output_dir, ".agentic", "coverage")
        self._path = os.path.join(self._dir, run_id + ".json")
        self._lock = threading.Lock()
        self._assets: Dict[AssetKey, Dict[str, Any]] = {}
        self._counter = 0
        try:
            ensure_private_dir(self._output_dir, self._dir)
        except StorageError as exc:
            raise CoverageError(str(exc)) from exc
        if retention_days is not None:
            prune_old_runs(self._dir, retention_days, self._path)
        self._load()

    @property
    def path(self) -> str:
        """Absolute path of ``<output>/.agentic/coverage/<run_id>.json``."""
        return self._path

    def _load(self) -> None:
        if is_reparse_point(self._path) or not os.path.isfile(self._path):
            return
        try:
            with open(self._path, encoding="utf-8") as fh:
                doc = json.load(fh)
        except (OSError, ValueError):
            return
        if not isinstance(doc, dict) or not isinstance(doc.get("assets"), list):
            return
        for asset in doc["assets"]:
            if not isinstance(asset, dict) or not isinstance(asset.get("modules_run"), list):
                continue
            key = (str(asset.get("url") or ""), str(asset.get("parameter") or ""),
                   str(asset.get("endpoint") or ""))
            self._assets[key] = asset
            match = _ASSET_ID_RE.match(str(asset.get("asset_id") or ""))
            if match:
                self._counter = max(self._counter, int(match.group(1)))

    def _new_asset_id(self) -> str:
        self._counter += 1
        # Generated internally — never derived from a URL, so it is traversal-safe.
        return _ID_UNSAFE.sub("", f"as-{self._counter:06d}-{secrets.token_hex(8)}")

    def record(
        self,
        *,
        url: str,
        module: str,
        action_kind: str = "",
        status: str = "ok",
        finding_count: int = 0,
        evidence_refs: Optional[List[str]] = None,
        parameter: str = "",
        endpoint: str = "",
    ) -> Dict[str, Any]:
        """Append one tool-call outcome for the asset and persist the ledger."""
        with self._lock:
            key = (str(url), str(parameter), str(endpoint))
            asset = self._assets.get(key)
            if asset is None:
                asset = {"asset_id": self._new_asset_id(), "url": key[0],
                         "parameter": key[1], "endpoint": key[2],
                         "modules_run": [], "last_updated": now_iso()}
                self._assets[key] = asset
            asset["modules_run"].append({
                "module": str(module),
                "action_kind": str(action_kind),
                "status": str(status),
                "finding_count": int(finding_count),
                "evidence_refs": list(evidence_refs or []),
            })
            asset["last_updated"] = now_iso()
            self._write_locked()
            return asset

    def asset(self, url: str, parameter: str = "",
              endpoint: str = "") -> Optional[Dict[str, Any]]:
        """The asset entry for ``(url, parameter, endpoint)``, or ``None``."""
        with self._lock:
            return self._assets.get((str(url), str(parameter), str(endpoint)))

    def snapshot(self) -> Dict[str, Any]:
        """The ledger document as written to disk."""
        with self._lock:
            return self._document_locked()

    def _document_locked(self) -> Dict[str, Any]:
        assets = sorted(self._assets.values(), key=lambda a: str(a.get("asset_id") or ""))
        return {"version": COVERAGE_VERSION, "run_id": self.run_id, "assets": assets}

    def _write_locked(self) -> None:
        try:
            atomic_write_json(self._path, self._document_locked())
        except StorageError as exc:
            raise CoverageError(str(exc)) from exc
