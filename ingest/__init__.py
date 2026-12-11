"""
ingest/ — External report ingestion for AWPTF (Phase 7).

Reads findings produced by other runs or engines (SARIF 2.1.0 and AWPTF native
JSON), validates them, and normalises them into AWPTF findings. Imported
findings are always marked ``source="imported"`` and ``verification_status=
"suspected"`` — an external report can never make a finding ``confirmed`` on its
own. Format is detected from content; nothing scanner-specific is hard-coded.
"""
from .external_import import (
    ReportIngestError, detect_format, import_report, import_reports,
)

__all__ = [
    "ReportIngestError", "detect_format", "import_report", "import_reports",
]
