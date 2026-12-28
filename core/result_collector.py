"""
core/result_collector.py — Thread-safe finding aggregator and normaliser.

All scanner modules push their raw findings into ResultCollector, which
normalises the structure, deduplicates, applies CVSS scoring, and
provides filtered views for downstream consumers (report, attack chain).
"""
import hashlib
import threading
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from datetime import datetime, timezone
from core.cvss import score_finding


# ── Canonical finding structure ───────────────────────────────────────────────

REQUIRED_KEYS = {
    "type", "endpoint", "severity", "payload", "evidence", "confidence"
}

SEVERITY_ORDER = {
    "CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFORMATIONAL": 1, "INFO": 1
}


def _normalise(raw: dict) -> dict:
    """
    Ensure a finding dict has all required keys and consistent casing.
    Missing keys are filled with sensible defaults.
    """
    # Start from a copy so module-specific keys (title, url, mitre, ...) survive.
    finding = dict(raw)
    finding_type = raw.get("type") or raw.get("title") or "Unknown"
    endpoint     = raw.get("endpoint") or raw.get("url") or ""
    finding.update({
        "type":        finding_type,
        "title":       raw.get("title") or finding_type,
        "endpoint":    endpoint,
        "url":         raw.get("url") or endpoint,
        "severity":    str(raw.get("severity") or "INFORMATIONAL").upper(),
        "payload":     raw.get("payload",    ""),
        "evidence":    raw.get("evidence",   ""),
        "confidence":  raw.get("confidence", "Medium"),
        "description": raw.get("description", ""),
        "recommendation": raw.get("recommendation", ""),
        "owasp_id":    raw.get("owasp_id",   ""),
        "cwe_id":      raw.get("cwe_id",     ""),
        "parameter":   raw.get("parameter",  ""),
        "module":      raw.get("module",     ""),
        "timestamp":   raw.get("timestamp") or
                       datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    })
    # Normalise severity aliases
    if finding["severity"] in ("INFO", "INFORMATIONAL"):
        finding["severity"] = "INFORMATIONAL"

    return finding


def normalise_url(url: str) -> str:
    """
    Canonical form of a URL for deduplication.

    Lower-cases scheme and host, drops default ports (80/443), the fragment
    and a trailing slash on non-root paths, and sorts query parameters.
    Non-URL strings are returned stripped and unchanged.
    """
    text = (url or "").strip()
    try:
        parts = urlsplit(text)
    except ValueError:
        return text
    if not parts.scheme or not parts.netloc:
        return text
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port
    netloc = host
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{host}:{port}"
    if parts.username:
        netloc = f"{parts.username}@{netloc}"
    path = parts.path or "/"
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/") or "/"
    query = urlencode(sorted(parse_qsl(parts.query, keep_blank_values=True)))
    return urlunsplit((scheme, netloc, path, query, ""))


def strip_internal_fields(findings: list) -> list:
    """
    Remove internal (underscore-prefixed) keys from each finding, in place,
    before findings reach the reporters. This guarantees large/internal values
    such as ``_response_body_full`` never appear in serialized output. Findings
    embedded in attack chains are the same dict objects, so they are cleaned too.
    """
    for finding in findings:
        for key in [k for k in list(finding.keys())
                    if isinstance(k, str) and k.startswith("_")]:
            del finding[key]
    return findings


def _fingerprint(finding: dict) -> str:
    """
    Stable content hash used for deduplication.
    Two findings are duplicates if they share type + normalised endpoint +
    parameter (case-insensitive type, whitespace-insensitive parameter).
    """
    key = (
        " ".join(finding.get("type", "").lower().split())
        + "|" + normalise_url(finding.get("endpoint", ""))
        + "|" + finding.get("parameter", "").strip()
    )
    return hashlib.sha256(key.encode()).hexdigest()[:16]


# ── Collector ─────────────────────────────────────────────────────────────────

class ResultCollector:
    """
    Centralised, thread-safe store for all scan findings.

    Findings are normalised, deduplicated by content fingerprint,
    CVSS-scored, and indexed by severity and module for fast retrieval.
    """

    def __init__(self) -> None:
        self._lock:        threading.Lock           = threading.Lock()
        self._findings:    dict[str, dict]          = {}   # fp → finding
        self._by_severity: dict[str, list[str]]     = {}   # severity → [fp]
        self._by_module:   dict[str, list[str]]     = {}   # module → [fp]
        self._seen_imports: set                     = set()  # import idempotency

    # ── Ingestion ──────────────────────────────────────────────────────────

    def add(self, raw: dict, module: str = "", source: str = None) -> bool:
        """
        Normalise, deduplicate, and store a finding.
        Returns True if the finding was newly stored, False otherwise
        (a duplicate merged in, or an already-ingested import skipped).

        Provenance (Phase 7): each finding carries a ``sources`` list, always
        sorted so JSON output is deterministic. A native repeat still bumps
        ``occurrences`` and a higher-severity native repeat still replaces the
        stored finding. An *imported* record (carrying ``_import_id``) is
        idempotent — re-importing the same report is a no-op — and when it
        matches an existing finding it only unions provenance into ``sources``;
        it never bumps ``occurrences`` and never overrides native evidence.
        """
        src       = source or raw.get("source") or "native"
        import_id = raw.get("_import_id")
        is_import = import_id is not None

        with self._lock:
            if is_import and import_id in self._seen_imports:
                return False                         # idempotent re-import
            if is_import:
                self._seen_imports.add(import_id)

            finding            = _normalise(raw)
            finding["module"]  = module or finding.get("module", "")
            finding["source"]  = src
            fp                 = _fingerprint(finding)
            finding["fp"]      = fp

            existing = self._findings.get(fp)
            if existing is not None:
                merged = sorted(
                    set(existing.get("sources", [existing.get("source", "native")])) | {src}
                )
                existing["sources"] = merged
                if not is_import:
                    existing["occurrences"] = existing.get("occurrences", 1) + 1
                    if SEVERITY_ORDER.get(finding["severity"], 0) > SEVERITY_ORDER.get(existing["severity"], 0):
                        finding["occurrences"] = existing["occurrences"]
                        finding["sources"] = merged
                        self._remove_index(existing)
                        score_finding(finding)
                        self._store(fp, finding)
                return False

            finding["occurrences"] = 1
            finding["sources"] = [src]
            score_finding(finding)
            self._store(fp, finding)
            return True


    def _store(self, fp: str, finding: dict) -> None:
        """Insert a finding and index it (caller holds the lock)."""
        self._findings[fp] = finding
        self._by_severity.setdefault(finding["severity"], []).append(fp)
        mod = finding["module"]
        if mod:
            self._by_module.setdefault(mod, []).append(fp)

    def _remove_index(self, finding: dict) -> None:
        """Remove a finding from the severity/module indexes (caller holds the lock)."""
        fp = finding["fp"]
        sev_list = self._by_severity.get(finding["severity"], [])
        if fp in sev_list:
            sev_list.remove(fp)
            if not sev_list:
                self._by_severity.pop(finding["severity"], None)
        mod_list = self._by_module.get(finding.get("module", ""), [])
        if fp in mod_list:
            mod_list.remove(fp)
            if not mod_list:
                self._by_module.pop(finding.get("module", ""), None)

    def add_many(self, raws: list[dict], module: str = "") -> int:
        """Bulk ingest. Returns count of new (non-duplicate) findings."""
        return sum(1 for r in raws if self.add(r, module=module))

    # ── Retrieval ──────────────────────────────────────────────────────────

    def all(self) -> list[dict]:
        """Return all findings sorted by descending CVSS score."""
        with self._lock:
            items = list(self._findings.values())
        items.sort(
            key=lambda f: (
                -f.get("cvss", {}).get("cvss_score", 0),
                -SEVERITY_ORDER.get(f.get("severity", ""), 0),
                f.get("module", ""),
                f.get("title", ""),
                f.get("endpoint", ""),
                f.get("parameter", ""),
            ),
        )
        return items

    def by_severity(self, severity: str) -> list[dict]:
        """Return findings filtered by severity (case-insensitive)."""
        sev = severity.upper()
        with self._lock:
            fps = self._by_severity.get(sev, [])
            return [self._findings[fp] for fp in fps if fp in self._findings]

    def by_module(self, module: str) -> list[dict]:
        """Return findings from a specific scanner module."""
        with self._lock:
            fps = self._by_module.get(module, [])
            return [self._findings[fp] for fp in fps if fp in self._findings]

    def critical_and_high(self) -> list[dict]:
        """Return only Critical and High severity findings."""
        return self.by_severity("CRITICAL") + self.by_severity("HIGH")

    def severity_counts(self) -> dict[str, int]:
        """Return a count of findings per severity level."""
        with self._lock:
            return {
                sev: len(fps)
                for sev, fps in self._by_severity.items()
            }

    def module_counts(self) -> dict[str, int]:
        """Return a count of findings per module."""
        with self._lock:
            return {
                mod: len(fps)
                for mod, fps in self._by_module.items()
            }

    def summary(self) -> dict:
        """Return a high-level scan result summary."""
        findings = self.all()
        scores   = [
            f["cvss"]["cvss_score"]
            for f in findings
            if "cvss" in f
        ]
        return {
            "total_findings": len(findings),
            "severity_counts": self.severity_counts(),
            "module_counts":   self.module_counts(),
            "max_cvss":        max(scores, default=0.0),
            "avg_cvss":        round(sum(scores) / len(scores), 2) if scores else 0.0,
        }

    def __len__(self) -> int:
        return len(self._findings)

    def __repr__(self) -> str:
        return f"ResultCollector({len(self)} findings)"
