"""Read-only, **offline** ``payload_lookup`` helper — local SecLists-style list lookup (§M.11).

Reads detection payload lines from an operator-configured **local** directory — the
``PAYLOAD_LOOKUP_DIR`` environment variable or the explicit ``payload_lookup_dir``
argument — as ``<dir>/<category>.txt`` for category in
{``sqli``, ``xss``, ``nosqli``, ``ldap``, ``deser``, ``xpath``, ``graphql``}. It makes
**no network request of any kind** (no HTTP, no DNS, no browser, no session): local file
read only — §I.0 "no live internet lookups".

Safety: every returned line is filtered through the exploit-class ``PAYLOAD_DENY``
markers (``agentic/tools/awptf_scan_tool.py``, extended in Phase 12c with the deser
gadget markers) — a line carrying a write / shell / serialization-gadget marker is
dropped, never returned. Lines are stripped of surrounding whitespace, comments (``#``)
and blanks skipped, de-duplicated, clipped to ``MAX_LINE_CHARS`` and capped at
``MAX_LOOKUP_RESULTS`` (20 by default).

Audit: every lookup is recorded — the :class:`ToolResult` ``meta`` carries the category,
the count, the returned payloads and whether a directory was configured, and ``run()``
appends one ``payload_lookup`` record to the run's coverage ledger (the scanner-side
audit trail) when one is attached.

The helper is **not** registered in ``agentic.tool_registry.ToolRegistry`` (no profile
key in this batch): it is a standalone read-only tool object plus a module-level
``lookup_payloads()`` function. Its policy pair ``("payload_lookup", "lookup")`` is
reserved as ``read_only`` in ``agentic/classify_action.py`` and listed in
``agentic/plan.py::TOOL_ACTION_KINDS`` so the policy table and the catalogue agree.

A missing/unknown directory, a missing file, an unknown category or any read error gives
an empty list — these helpers never raise.
"""
from __future__ import annotations

import os
from typing import Dict, List, Optional, Tuple

from agentic.tools.awptf_scan_tool import PAYLOAD_DENY
from agentic.tools.base_tool import ExecutionContext, ToolResult, make_result

NAME = "payload_lookup"
ACTION_KINDS: Tuple[str, ...] = ("lookup",)
#: The payload categories offered — the Phase 12 payload module names.
CATEGORIES: Tuple[str, ...] = ("sqli", "xss", "nosqli", "ldap", "deser", "xpath", "graphql")
#: Environment variable an operator sets to point at the local payload directory.
ENV_VAR = "PAYLOAD_LOOKUP_DIR"
DEFAULT_MAX_RESULTS = 20
MAX_LOOKUP_RESULTS = 100
MAX_LINE_CHARS = 200
_MAX_FILE_BYTES = 2 * 1024 * 1024


def lookup_directory(configured: Optional[str] = None) -> Optional[str]:
    """The operator-configured local payload directory (argument first, then the env var)."""
    candidate = configured if configured is not None else os.environ.get(ENV_VAR)
    if not isinstance(candidate, str) or not candidate.strip():
        return None
    return candidate.strip()


def _is_detect_only(line: str) -> bool:
    """True when *line* carries none of the ``PAYLOAD_DENY`` exploit-class markers."""
    lowered = line.lower()
    return not any(marker in lowered for marker in PAYLOAD_DENY)


def lookup_payloads(category: str, max_results: int = DEFAULT_MAX_RESULTS, *,
                    directory: Optional[str] = None) -> List[str]:
    """Up to *max_results* detection payload lines for *category* from the local directory.

    Read-only local file access only (``<directory>/<category>.txt``): no network. Blank
    and ``#`` comment lines are skipped, exploit-class lines (``PAYLOAD_DENY``) are
    dropped, duplicates removed, each line clipped to ``MAX_LINE_CHARS`` and the result
    capped at ``MAX_LOOKUP_RESULTS``. Anything unusable (unknown category, unset or
    missing directory, missing or oversized file, malformed arguments) gives ``[]`` —
    this function never raises.
    """
    try:
        name = str(category or "").strip().lower()
        if name not in CATEGORIES:
            return []
        base = lookup_directory(directory)
        if base is None or not os.path.isdir(base):
            return []
        path = os.path.join(base, f"{name}.txt")
        if not os.path.isfile(path) or os.path.getsize(path) > _MAX_FILE_BYTES:
            return []
        limit = max(1, min(int(max_results), MAX_LOOKUP_RESULTS))
        found: List[str] = []
        with open(path, encoding="utf-8", errors="replace") as handle:
            for raw in handle:
                line = str(raw).strip()[:MAX_LINE_CHARS]
                if not line or line.startswith("#") or line in found:
                    continue
                if not _is_detect_only(line):
                    continue
                found.append(line)
                if len(found) == limit:
                    break
        return found
    except Exception:                        # noqa: BLE001 - a lookup helper must never raise
        return []


class PayloadLookupTool:
    """Read-only local payload lookup: no target request, no network, audited."""

    def __init__(self, payload_lookup_dir: Optional[str] = None) -> None:
        self.name = NAME
        self.side_effect = "read_only"
        self.payload_lookup_dir = payload_lookup_dir
        self.estimated_cost: Dict[str, int] = {"requests": 0, "tokens": 0}

    def validate_inputs(self, inputs: dict) -> None:
        """``category`` (one of :data:`CATEGORIES`), action kind ``lookup``, optional bounds."""
        if not isinstance(inputs, dict):
            raise ValueError("inputs must be an object")
        category = inputs.get("category")
        if not isinstance(category, str) or category.strip().lower() not in CATEGORIES:
            raise ValueError(f"inputs['category'] must be one of {list(CATEGORIES)}")
        if inputs.get("action_kind") not in ACTION_KINDS:
            raise ValueError(
                f"inputs['action_kind'] must be one of {list(ACTION_KINDS)}")
        if inputs.get("max_results") is not None:
            value = inputs["max_results"]
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError("inputs['max_results'] must be a positive integer")

    def run(self, inputs: dict, ctx: ExecutionContext) -> ToolResult:
        """Look the category up locally; record the lookup; never touches the network."""
        self.validate_inputs(inputs)
        category = str(inputs["category"]).strip().lower()
        max_results = inputs.get("max_results") or DEFAULT_MAX_RESULTS
        payloads = lookup_payloads(category, max_results, directory=self.payload_lookup_dir)
        self._audit(inputs, ctx)
        return make_result(
            findings=[], requests=[], status="ok", error=None,
            meta={"category": category, "count": len(payloads), "payloads": payloads,
                  "dir_configured": lookup_directory(self.payload_lookup_dir) is not None})

    def _audit(self, inputs: dict, ctx: ExecutionContext) -> None:
        """Record the lookup in the run's coverage ledger (the scanner-side audit trail)."""
        ledger = getattr(ctx, "coverage", None)
        if ledger is None:
            return
        try:
            ledger.record(url=str(inputs.get("url") or ""), parameter="", endpoint="",
                          module=self.name, action_kind="lookup", status="ok",
                          finding_count=0, evidence_refs=[])
        except Exception:                    # noqa: BLE001 - the ledger is advisory
            return
