"""ingest/validation.py — structural validation of external reports."""
from __future__ import annotations


class ReportIngestError(ValueError):
    """Raised when an external report is malformed or unsupported."""


def validate_sarif(doc: object) -> None:
    """Validate the structural requirements AWPTF ingestion relies on.

    This is the same structural subset documented for the SARIF reporter — NOT
    full official-schema validation (kept explicit until the official schema is
    vendored). Raises ReportIngestError on anything malformed.
    """
    if not isinstance(doc, dict):
        raise ReportIngestError("SARIF report must be a JSON object")
    if str(doc.get("version", "")) != "2.1.0":
        raise ReportIngestError("unsupported SARIF version (expected 2.1.0)")
    runs = doc.get("runs")
    if not isinstance(runs, list) or not runs:
        raise ReportIngestError("SARIF 'runs' must be a non-empty array")
    for run in runs:
        if not isinstance(run, dict):
            raise ReportIngestError("each SARIF run must be an object")
        results = run.get("results", [])
        if not isinstance(results, list):
            raise ReportIngestError("SARIF run 'results' must be an array")
        for r in results:
            if not isinstance(r, dict):
                raise ReportIngestError("each SARIF result must be an object")
            if "ruleId" not in r and "rule" not in r:
                raise ReportIngestError("SARIF result missing ruleId")
            msg = r.get("message", {})
            if not isinstance(msg, dict) or "text" not in msg:
                raise ReportIngestError("SARIF result missing message.text")


def validate_native(doc: object) -> None:
    """Validate an AWPTF native JSON report. Raises ReportIngestError."""
    if not isinstance(doc, dict):
        raise ReportIngestError("native report must be a JSON object")
    findings = doc.get("findings")
    if not isinstance(findings, list):
        raise ReportIngestError("native report 'findings' must be an array")
    for f in findings:
        if not isinstance(f, dict):
            raise ReportIngestError("each native finding must be an object")
        if not (f.get("title") or f.get("type")):
            raise ReportIngestError("native finding missing title/type")
