"""Read-only, **offline** ``vuln_lookup`` tool for the agentic plane — §I.4 (4c).

Looks a product/version pair up in the operator-supplied local database at
``agentic.vuln_db_path`` and reports each match as a ``known_vulnerability``
finding. It makes **no outbound request of any kind**: no HTTP, no DNS, no use
of the run's session — the only input besides the step inputs is the local JSON
file (§I.0 "no live internet lookups for CVE data").

Database format (version 1)::

    {"version": 1,
     "entries": [{"product": "nginx", "versions": ["1.20.0"],
                  "cve_id": "CVE-2021-23017", "cvss_score": 9.8}]}

Matching: ``product`` is case-insensitive equality, ``version`` is exact string
equality against the entry's ``versions`` list. Each match yields
``{type: "known_vulnerability", target, cve_id, cvss_score, evidence:
"lookup: <cve_id> matched <version>"}`` plus one evidence entry holding the
matched lookup line; the ``vuln_lookup`` gate extractor admits the claim only
when the CVE id and the version appear verbatim in that recorded line — so a
match is **suspected at most, never confirmed**: a version string is not proof
the vulnerability is present (it may be backported-patched).

An unset path, a missing file, unreadable JSON or a malformed database all give
``status="error"``, ``error="vuln_db_not_configured"`` and the run continues.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from agentic.tools.base_tool import ExecutionContext, ToolResult, make_result

NAME = "vuln_lookup"
ACTION_KINDS: Tuple[str, ...] = ("lookup",)

ERROR_DB_NOT_CONFIGURED = "vuln_db_not_configured"
DB_VERSION = 1
MAX_MATCHES = 100

_MAX_DB_BYTES = 16 * 1024 * 1024
_FIELD_CLIP = 80


def _clip(value: Any, limit: int = _FIELD_CLIP) -> str:
    """A bounded single-line string (whitespace collapsed, then clipped)."""
    return " ".join(str(value if value is not None else "").split())[:limit]


def _severity(cvss: Any) -> str:
    """Severity band for a CVSS base score (INFO when unknown)."""
    try:
        score = float(cvss)
    except (TypeError, ValueError):
        return "INFO"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "INFO"


def _load_entries(path: Optional[str]) -> Optional[List[Dict[str, Any]]]:
    """The validated ``entries`` list of the local DB, or ``None`` when unusable."""
    if not isinstance(path, str) or not path.strip():
        return None
    try:
        if not os.path.isfile(path) or os.path.getsize(path) > _MAX_DB_BYTES:
            return None
        with open(path, encoding="utf-8") as handle:
            doc = json.load(handle)
    except (OSError, ValueError):
        return None
    if not isinstance(doc, dict) or doc.get("version") != DB_VERSION:
        return None
    entries = doc.get("entries")
    if not isinstance(entries, list):
        return None
    return [entry for entry in entries if isinstance(entry, dict)]


def _match(entries: List[Dict[str, Any]], product: str, version: str
           ) -> List[Dict[str, Any]]:
    """Entries whose product equals *product* (case-insensitive) and list *version*."""
    wanted = product.strip().lower()
    matched: List[Dict[str, Any]] = []
    for entry in entries:
        name = _clip(entry.get("product")).lower()
        if name != wanted:
            continue
        versions = entry.get("versions")
        if isinstance(versions, (list, tuple)) and any(
                isinstance(item, str) and item == version for item in versions):
            matched.append(entry)
    return matched


class VulnLookupTool:
    """The offline ``vuln_lookup`` tool (§I.4): local database, no network at all."""

    def __init__(self, vuln_db_path: Optional[str] = None) -> None:
        self.name = NAME
        self.side_effect = "read_only"
        self.vuln_db_path = vuln_db_path
        self.estimated_cost: Dict[str, int] = {"requests": 0, "tokens": 0}

    def validate_inputs(self, inputs: dict) -> None:
        """``url`` (in scope), ``product`` and ``version``; action kind ``lookup``."""
        if not isinstance(inputs, dict):
            raise ValueError("inputs must be an object")
        url = inputs.get("url")
        if not isinstance(url, str) or not url.strip():
            raise ValueError("inputs['url'] (str) is required")
        try:
            parts = urlsplit(url.strip())
        except ValueError as exc:
            raise ValueError(f"inputs['url'] is not a valid URL: {url!r}") from exc
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            raise ValueError("inputs['url'] must be an http(s) URL with a host")
        for key in ("product", "version"):
            value = inputs.get(key)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"inputs[{key!r}] (str) is required")
        if inputs.get("action_kind") not in ACTION_KINDS:
            raise ValueError(
                f"inputs['action_kind'] must be one of {list(ACTION_KINDS)}")

    def run(self, inputs: dict, ctx: ExecutionContext) -> ToolResult:
        """Look the product/version up locally; never touches the network."""
        self.validate_inputs(inputs)
        url = str(inputs["url"]).strip()
        product = str(inputs["product"]).strip()
        version = str(inputs["version"]).strip()
        host = urlsplit(url).hostname or ""

        entries = _load_entries(self.vuln_db_path)
        if entries is None:
            self._record_coverage(ctx, url, status="error", finding_count=0,
                                  evidence_refs=[])
            return make_result(status="error", error=ERROR_DB_NOT_CONFIGURED,
                               meta={"path_configured": bool(self.vuln_db_path)})

        matches = _match(entries, product, version)
        findings: List[Dict[str, Any]] = []
        refs: List[str] = []
        for entry in matches[:MAX_MATCHES]:
            finding = self._finding(url, host, product, version, entry, ctx)
            eid = self._record_evidence(ctx, url, host, product, version, entry)
            if eid:
                finding["evidence_ref"] = eid
                refs.append(eid)
            findings.append(finding)
        self._record_coverage(ctx, url, status="ok", finding_count=len(findings),
                              evidence_refs=refs)
        return make_result(findings=findings, requests=refs, status="ok", error=None,
                           meta={"product": product, "version": version,
                                 "matched": len(findings),
                                 "truncated": len(matches) > MAX_MATCHES})

    @staticmethod
    def _finding(url: str, host: str, product: str, version: str,
                 entry: Dict[str, Any], ctx: ExecutionContext) -> Dict[str, Any]:
        """One ``known_vulnerability`` finding (``suspected`` at most, §I.4)."""
        cve = _clip(entry.get("cve_id"), 32)
        score = entry.get("cvss_score")
        return {
            "type": "known_vulnerability",
            "title": f"Known vulnerability {cve} for {product} {version}",
            "url": url, "target": host, "product": product, "version": version,
            "cve_id": cve, "cvss_score": score, "severity": _severity(score),
            "cwe_id": "",
            "evidence": f"lookup: {cve} matched {version}",
            "description": (f"The operator-supplied database lists {cve} for {product} "
                            f"{version}. A version match is not proof the issue is "
                            "present (it may be backported-patched)."),
            "recommendation": ("Confirm the version and the patch level from the "
                               "target's own response before acting on this."),
            "source": "agentic",
            "agentic_run_id": ctx.run_id,
            "agentic_step": ctx.step,
        }

    @staticmethod
    def _record_evidence(ctx: ExecutionContext, url: str, host: str, product: str,
                         version: str, entry: Dict[str, Any]) -> Optional[str]:
        """Record the matched lookup line as this finding's evidence entry."""
        store = getattr(ctx, "evidence_store", None)
        if store is None:
            return None
        score = entry.get("cvss_score")
        line = (f"lookup: {_clip(entry.get('cve_id'), 32)} matched {version} "
                f"(product={product} target={host} cvss={score})")
        try:
            eid = store.record(step=ctx.step, method="LOOKUP", url=url,
                               response_body=line)
        except Exception:                    # noqa: BLE001 - no capture, no ref
            return None
        return eid if isinstance(eid, str) and eid else None

    def _record_coverage(self, ctx: ExecutionContext, url: str, *, status: str,
                         finding_count: int, evidence_refs: List[str]) -> None:
        """Append this tool call's outcome to the run coverage ledger (§H.1)."""
        ledger = getattr(ctx, "coverage", None)
        if ledger is None:
            return
        try:
            endpoint = urlsplit(url).path or "/"
        except ValueError:                   # pragma: no cover - defensive
            endpoint = ""
        try:
            ledger.record(url=url, parameter="", endpoint=endpoint, module=self.name,
                          action_kind="lookup", status=status,
                          finding_count=finding_count, evidence_refs=evidence_refs)
        except Exception:                    # noqa: BLE001 - the ledger is advisory
            return