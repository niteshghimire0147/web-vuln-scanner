"""ingest/normalization.py — map external records to AWPTF findings.

Imported findings always get ``source="imported"`` and
``verification_status="suspected"``; the original status/severity are preserved
as ``imported_*`` metadata. Only the source file's basename is stored (never an
absolute path). A deterministic ``_import_id`` makes re-imports idempotent.
"""
from __future__ import annotations

import os

from core.result_collector import normalise_url

_SARIF_LEVEL_TO_SEVERITY = {
    "error": "HIGH", "warning": "MEDIUM", "note": "LOW", "none": "INFORMATIONAL",
}


def _import_id(basename: str, rule_id: str, url: str, parameter: str) -> str:
    return f"{basename}::{rule_id}::{normalise_url(url)}::{parameter}"


def _finalise(f: dict, basename: str) -> dict:
    """Apply the invariant imported-finding fields and provenance."""
    original_status = f.pop("_orig_status", "") or ""
    f["source"] = "imported"
    f["module"] = "imported"
    f["imported_from"] = basename
    f["imported_verification_status"] = original_status
    f["verification_status"] = "suspected"            # never confirmed on import
    f["verification_reason"] = (
        f"Imported from {basename}"
        + (f"; original status: {original_status}" if original_status else "")
    )
    f.setdefault("severity", "INFORMATIONAL")
    f["severity"] = str(f["severity"]).upper()
    f["_import_id"] = _import_id(basename, str(f.get("type") or f.get("title", "")),
                                 f.get("url", ""), f.get("parameter", ""))
    return f


def normalize_native_finding(raw: dict, source_path: str) -> dict:
    """Normalise one AWPTF native finding (already AWPTF-shaped)."""
    basename = os.path.basename(str(source_path))
    f = {
        "title": raw.get("title") or raw.get("type", ""),
        "type": raw.get("type") or raw.get("title", ""),
        "severity": raw.get("severity", "INFORMATIONAL"),
        "url": raw.get("url") or raw.get("endpoint", ""),
        "parameter": raw.get("parameter", ""),
        "description": raw.get("description", ""),
        "evidence": raw.get("evidence", ""),
        "owasp_id": raw.get("owasp_id", ""),
        "cwe_id": raw.get("cwe_id", ""),
        "_orig_status": raw.get("verification_status", ""),
    }
    if raw.get("cvss"):
        f["cvss"] = raw["cvss"]
    if raw.get("mitre"):
        f["mitre"] = raw["mitre"]
    return _finalise(f, basename)


def normalize_sarif_result(result: dict, source_path: str) -> dict:
    """Normalise one SARIF result into an AWPTF finding."""
    basename = os.path.basename(str(source_path))
    props = result.get("properties", {}) if isinstance(result.get("properties"), dict) else {}
    rule_id = str(result.get("ruleId") or props.get("owasp") or "imported-rule")

    # URL from the first location's artifactLocation, if any.
    url = ""
    for loc in result.get("locations", []) or []:
        art = (loc.get("physicalLocation", {}) or {}).get("artifactLocation", {}) or {}
        if art.get("uri"):
            url = art["uri"]
            break

    severity = props.get("severity") or _SARIF_LEVEL_TO_SEVERITY.get(
        str(result.get("level", "warning")).lower(), "MEDIUM")

    f = {
        # Prefer the canonical AWPTF type carried in properties (round-trip),
        # otherwise fall back to a namespaced imported identifier.
        "type": props.get("type") or f"imported:{rule_id}",
        "title": result.get("message", {}).get("text", "") or rule_id,
        "severity": severity,
        "url": url,
        "parameter": props.get("parameter", ""),
        "description": result.get("message", {}).get("text", ""),
        "evidence": "",
        "owasp_id": props.get("owasp", ""),
        "cwe_id": props.get("cwe", ""),
        "rule_id": rule_id,
        "_orig_status": props.get("verification_status", ""),
    }
    if props.get("cvss_score") is not None:
        f["cvss"] = {"cvss_score": props.get("cvss_score"),
                     "vector_string": props.get("cvss_vector", "")}
    return _finalise(f, basename)
