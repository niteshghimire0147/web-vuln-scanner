"""Run-scoped evidence store (Layer 2) — per-request, redacted evidence.

Every agentic claim is traceable to a captured request/response exchange. The
store keeps one redacted record per exchange and persists each record to its own
file under ``output/.agentic/evidence/<run_id>/`` (docs/AGENTIC_DESIGN.md §G.1,
§H.4).

Security properties (docs/AGENTIC_DESIGN.md §G.1):

* Entry ids are generated internally and are traversal-safe; file names come
  from those ids only — never from user input or a target URL.
* Everything is written under the run directory. Traversal and
  symlink / reparse-point escapes are refused before any write.
* Directories are 0o700, files 0o600.
* A per-run total-size cap (default 100 MB) stops the run cleanly: ``record``
  raises :class:`EvidenceCapExceeded` and sets ``stop_reason``.
* Run directories older than ``evidence_retention_days`` (default 30) are
  pruned when a run starts.
* Redaction runs **before** persistence, on request *and* response headers and
  bodies, using the same rules as ``core.llm_verifier``; cookies are never
  stored in full; excerpts are capped at 512 characters.
* PII redaction is out of scope for v1 (docs/COMPLIANCE.md).
"""
from __future__ import annotations

import json
import os
import re
import secrets
import threading
from typing import Dict, List, Optional

from agentic.storage import (
    StorageError,
    chmod as _chmod,
    default_output_dir as _default_output_dir,
    ensure_private_dir,
    is_reparse_point as _is_reparse_point,
    now_iso as _now,
    prune_old_runs,
)
from core.llm_verifier import redact as _llm_redact

_EXCERPT_CAP = 512
DEFAULT_MAX_TOTAL_BYTES = 100 * 1024 * 1024
DEFAULT_RETENTION_DAYS = 30

# Headers that are kept (canonicalised). Request headers keep the narrow Phase 2
# allow-list; response headers retain the headers the agentic finding classes
# report on (docs/AGENTIC_DESIGN.md §I.2) so a presence or absence claim can be
# verified against the capture. Cookie / Set-Cookie / Authorization are never
# stored on either side.
_HEADER_ALLOW = {
    "content-type": "Content-Type",
    "content-length": "Content-Length",
    "location": "Location",
    "server": "Server",
}
_RESPONSE_HEADER_ALLOW = {
    **_HEADER_ALLOW,
    "x-frame-options": "X-Frame-Options",
    "content-security-policy": "Content-Security-Policy",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
    "strict-transport-security": "Strict-Transport-Security",
    "x-xss-protection": "X-XSS-Protection",
    "x-powered-by": "X-Powered-By",
    "x-aspnet-version": "X-AspNet-Version",
    "x-aspnetmvc-version": "X-AspNetMvc-Version",
    "via": "Via",
}
_HEADER_DENY = {"cookie", "set-cookie", "authorization"}

# ``response.headers_scope`` (docs §I.2): an entry recorded from a *complete*
# response header mapping (the §H.4 full-traffic capture) can prove a header is
# absent; one recorded from a partial mapping (the per-finding record, built
# from the four context headers) cannot. Entries written before Phase 4 carry
# no field and are treated as ``allowlist`` (conservative default).
HEADERS_SCOPE_COMPLETE = "complete"
HEADERS_SCOPE_ALLOWLIST = "allowlist"

# Lower-case names of the response headers the store retains (docs §I.2): the
# set an absence claim can be verified against.
RESPONSE_HEADER_RETENTION = frozenset(_RESPONSE_HEADER_ALLOW)

# Public alias of the excerpt cap; header values are redacted then truncated to
# this many characters.
EXCERPT_CAP = _EXCERPT_CAP

_ID_RE = re.compile(r"^ev-\d{6}-[0-9a-f]{16}$")
_ID_UNSAFE = re.compile(r"[^A-Za-z0-9_-]")
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")


class EvidenceStoreError(RuntimeError):
    """Base error for evidence-store failures (unsafe path, I/O failure)."""


class EvidenceCapExceeded(EvidenceStoreError):
    """The total-size cap would be exceeded (``stop_reason`` is set)."""


def redact(text: Optional[str], cap: int = _EXCERPT_CAP) -> Optional[str]:
    """Scrub secret-shaped substrings, then bound to *cap* characters.

    Scrub-then-truncate, using the same rules as ``core.llm_verifier``, so a
    secret that straddles the cap is never left partially stored.
    """
    if text is None:
        return None
    return _llm_redact(text, cap)


def _redact_headers(
    headers: Optional[Dict[str, str]],
    allow: Optional[Dict[str, str]] = None,
) -> Dict[str, str]:
    """Keep only retained, non-secret headers; cookies/auth never stored.

    ``allow`` selects the retention list (``_HEADER_ALLOW`` for request headers,
    ``_RESPONSE_HEADER_ALLOW`` for response headers); a denied name is dropped
    whatever the list says.
    """
    result: Dict[str, str] = {}
    allowed = _HEADER_ALLOW if allow is None else allow
    for name, value in (headers or {}).items():
        lname = str(name).lower()
        if lname in _HEADER_DENY:
            continue
        canonical = allowed.get(lname)
        if canonical is not None:
            result[canonical] = redact(str(value)) or ""
    return result


class EvidenceStore:
    """Run-scoped evidence store: in-memory entries + one file per exchange."""

    def __init__(
        self,
        run_id: str,
        *,
        output_dir: Optional[str] = None,
        max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
        retention_days: Optional[int] = DEFAULT_RETENTION_DAYS,
    ) -> None:
        if not isinstance(run_id, str) or not _RUN_ID_RE.match(run_id):
            raise ValueError(f"invalid run_id: {run_id!r}")
        self.run_id = run_id
        self._entries: Dict[str, dict] = {}
        self._counter = 0
        self._lock = threading.Lock()
        self.stop_reason: Optional[str] = None
        self.max_total_bytes = max(0, int(max_total_bytes))
        self.retention_days = retention_days
        self.total_bytes = 0
        self._output_dir = os.path.abspath(output_dir) if output_dir else _default_output_dir()
        self._root = os.path.join(self._output_dir, ".agentic", "evidence")
        self._run_dir = os.path.join(self._root, self.run_id)
        self._prepare()

    @property
    def run_dir(self) -> str:
        """Absolute path of ``<output>/.agentic/evidence/<run_id>/``."""
        return self._run_dir

    def _ensure_dir(self, path: str) -> None:
        """Create *path* (inside the output dir) with 0o700, refusing escapes."""
        try:
            ensure_private_dir(self._output_dir, path)
        except StorageError as exc:
            raise EvidenceStoreError(str(exc)) from exc

    def _prepare(self) -> None:
        """Create the evidence root and this run's directory; prune old runs."""
        self._ensure_dir(self._root)
        self._prune_old_runs()
        self._ensure_dir(self._run_dir)

    def _prune_old_runs(self) -> None:
        """Remove run directories older than the retention window (on start)."""
        prune_old_runs(self._root, self.retention_days, self._run_dir)

    def _entry_path(self, eid: str) -> str:
        """Path of the evidence file for *eid* (validated; never escapes)."""
        if not isinstance(eid, str) or not _ID_RE.match(eid):
            raise EvidenceStoreError(f"invalid evidence id: {eid!r}")
        path = os.path.join(self._run_dir, eid + ".json")
        if os.path.dirname(os.path.abspath(path)) != os.path.abspath(self._run_dir):
            raise EvidenceStoreError(f"evidence id escapes the run directory: {eid!r}")
        return path

    def _new_id(self) -> str:
        self._counter += 1
        # Generated id — never derived from user input, so it is traversal-safe.
        rid = f"ev-{self._counter:06d}-{secrets.token_hex(8)}"
        return _ID_UNSAFE.sub("", rid)

    def record(
        self,
        *,
        step: int,
        method: str,
        url: str,
        request_headers: Optional[Dict[str, str]] = None,
        request_body: Optional[str] = None,
        response_status: Optional[int] = None,
        response_headers: Optional[Dict[str, str]] = None,
        response_body: Optional[str] = None,
        response_headers_complete: bool = False,
    ) -> str:
        """Store one redacted exchange and return its id.

        Redaction happens before anything is persisted. Raises
        :class:`EvidenceCapExceeded` (and sets ``stop_reason``) when the
        total-size cap would be exceeded.

        ``response_headers_complete`` marks a capture made from the *complete*
        response header mapping (the §H.4 full-traffic capture): it is stored as
        ``response.headers_scope = "complete"`` and is the only kind of entry an
        absence claim may be verified against (docs/AGENTIC_DESIGN.md §I.2). A
        partial capture (the per-finding record) is ``"allowlist"``.
        """
        with self._lock:
            if self.stop_reason is not None:
                raise EvidenceCapExceeded(self.stop_reason)
            eid = self._new_id()
            entry = {
                "id": eid,
                "run_id": self.run_id,
                "step": step,
                "timestamp": _now(),
                "request": {
                    "method": method,
                    "url": url,
                    "headers": _redact_headers(request_headers),
                    "body_excerpt": redact(request_body),
                },
                "response": {
                    "status": response_status,
                    "headers": _redact_headers(response_headers, _RESPONSE_HEADER_ALLOW),
                    "body_excerpt": redact(response_body),
                    "headers_scope": (HEADERS_SCOPE_COMPLETE if response_headers_complete
                                      else HEADERS_SCOPE_ALLOWLIST),
                },
            }
            payload = json.dumps(entry, indent=2, sort_keys=True).encode("utf-8")
            if self.total_bytes + len(payload) > self.max_total_bytes:
                self.stop_reason = "evidence_cap"
                raise EvidenceCapExceeded(
                    f"evidence size cap exceeded: {self.total_bytes} + {len(payload)} "
                    f"> {self.max_total_bytes} bytes"
                )
            self._write_entry(eid, payload)
            self.total_bytes += len(payload)
            self._entries[eid] = entry
            return eid

    def _write_entry(self, eid: str, payload: bytes) -> None:
        """Atomically write one evidence file (0o600), refusing unsafe targets."""
        path = self._entry_path(eid)
        if _is_reparse_point(path) or _is_reparse_point(self._run_dir):
            raise EvidenceStoreError(f"refusing to write through an unsafe path: {path}")
        if not os.path.isdir(self._run_dir):
            raise EvidenceStoreError(f"run directory is missing: {self._run_dir}")
        tmp = path + ".tmp"
        try:
            with open(tmp, "wb") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            _chmod(tmp, 0o600)
            os.replace(tmp, path)
            _chmod(path, 0o600)
        except OSError as exc:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise EvidenceStoreError(f"cannot write evidence file {path}: {exc}") from exc

    def get(self, eid: str) -> Optional[dict]:
        """Return the stored entry for *eid* (memory first, then the file)."""
        if eid in self._entries:
            return self._entries[eid]
        if not isinstance(eid, str) or not _ID_RE.match(eid):
            return None
        path = self._entry_path(eid)
        if _is_reparse_point(path) or not os.path.isfile(path):
            return None
        try:
            with open(path, encoding="utf-8") as fh:
                entry = json.load(fh)
        except (OSError, ValueError):
            return None
        return entry if isinstance(entry, dict) and entry.get("id") == eid else None

    def ids(self) -> List[str]:
        return list(self._entries)

    def __len__(self) -> int:
        return len(self._entries)
