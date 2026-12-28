"""ingest/external_import.py — format detection + dispatch for report ingestion."""
from __future__ import annotations

import json
import os

from .validation import ReportIngestError
from .sarif_importer import import_sarif
from .native_json_importer import import_native


def detect_format(doc: object) -> str:
    """Return 'sarif' or 'native' from a parsed document, or raise."""
    if isinstance(doc, dict):
        if doc.get("version") == "2.1.0" and isinstance(doc.get("runs"), list):
            return "sarif"
        if isinstance(doc.get("findings"), list):
            return "native"
    raise ReportIngestError("unrecognised report format (expected SARIF 2.1.0 "
                            "or AWPTF native JSON)")


def _load(path: str) -> object:
    if not os.path.isfile(path):
        raise ReportIngestError(f"report file not found: {os.path.basename(path)}")
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        raise ReportIngestError(f"could not parse report "
                                f"{os.path.basename(path)}: {exc}") from exc


def import_report(path: str) -> list:
    """Load, validate and normalise one external report into AWPTF findings."""
    doc = _load(path)
    fmt = detect_format(doc)
    if fmt == "sarif":
        return import_sarif(doc, path)
    return import_native(doc, path)


def import_reports(paths: list) -> list:
    """Import several reports (order preserved). Errors name the file basename."""
    findings = []
    for path in paths or []:
        findings.extend(import_report(path))
    return findings
