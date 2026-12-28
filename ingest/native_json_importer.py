"""ingest/native_json_importer.py — AWPTF native JSON → AWPTF findings."""
from __future__ import annotations

from .validation import validate_native
from .normalization import normalize_native_finding


def import_native(doc: dict, source_path: str) -> list:
    """Validate an AWPTF native report and return normalised findings."""
    validate_native(doc)
    return [normalize_native_finding(f, source_path)
            for f in doc.get("findings", [])]
