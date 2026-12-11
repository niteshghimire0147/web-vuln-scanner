"""ingest/sarif_importer.py — SARIF 2.1.0 → AWPTF findings."""
from __future__ import annotations

from .validation import validate_sarif
from .normalization import normalize_sarif_result


def import_sarif(doc: dict, source_path: str) -> list:
    """Validate a SARIF document and return normalised AWPTF findings."""
    validate_sarif(doc)
    findings = []
    for run in doc.get("runs", []):
        for result in run.get("results", []) or []:
            findings.append(normalize_sarif_result(result, source_path))
    return findings
