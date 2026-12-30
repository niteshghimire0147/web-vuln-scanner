"""
info_disclosure.py — Information disclosure scanner (OWASP A05:2021).

Checks for exposed sensitive files, debug endpoints, and verbose error messages.
"""
import hashlib
import re
import secrets
from typing import List, Tuple

import requests
from .scanner_base import ScannerBase
from utils.payload_loader import load_payload_lines


# Sensitive paths to probe
SENSITIVE_PATHS = [
    # Environment and config
    ("/.env", "Environment file with credentials/secrets", "CRITICAL"),
    ("/.env.local", "Local environment file", "CRITICAL"),
    ("/.env.backup", "Environment backup file", "CRITICAL"),
    ("/config.php", "PHP configuration file", "HIGH"),
    ("/config.yaml", "Application config file", "HIGH"),
    ("/config.yml", "Application config file", "HIGH"),
    ("/settings.py", "Django settings file", "HIGH"),
    ("/wp-config.php", "WordPress configuration", "CRITICAL"),
    ("/web.config", "IIS configuration", "HIGH"),
    # Git repository
    ("/.git/config", "Exposed Git configuration", "HIGH"),
    ("/.git/HEAD", "Exposed Git HEAD file", "HIGH"),
    ("/.gitignore", "Git ignore file (reveals project structure)", "LOW"),
    # Backup files
    ("/backup.zip", "Application backup archive", "CRITICAL"),
    ("/backup.tar.gz", "Application backup archive", "CRITICAL"),
    ("/db.sql", "Database SQL dump", "CRITICAL"),
    ("/database.sql", "Database SQL dump", "CRITICAL"),
    # Admin and debug endpoints
    ("/admin", "Admin panel", "INFORMATIONAL"),
    ("/phpinfo.php", "PHP info page exposing configuration", "HIGH"),
    ("/server-status", "Apache server status page", "MEDIUM"),
    ("/server-info", "Apache server info page", "MEDIUM"),
    ("/.DS_Store", "macOS directory metadata", "LOW"),
    # robots.txt / sitemap.xml are public by design and are not "sensitive
    # files"; robots.txt is examined separately by _check_robots().
    # Debug/error endpoints
    ("/debug", "Debug endpoint", "MEDIUM"),
    ("/console", "Debug console", "HIGH"),
    ("/actuator", "Spring Boot actuator endpoints", "HIGH"),
    ("/actuator/env", "Spring Boot environment exposure", "CRITICAL"),
    ("/actuator/health", "Spring Boot health endpoint", "INFORMATIONAL"),
]

# ── Extra paths from data/paths.txt (Phase 8, §L.2) ──────────────────────────
# Append-only extension: SENSITIVE_PATHS above stays authoritative; the data
# file's paths are appended as MEDIUM entries (de-duplicated against it, capped).
# The existing baseline fingerprint and content validators still decide whether
# a 200 response is a real exposure.
EXTRA_PATHS_FILE = "paths"
MAX_EXTRA_PATHS = 200
EXTRA_PATH_DESCRIPTION = "Path from data/paths.txt"
EXTRA_PATH_SEVERITY = "MEDIUM"

#: Paths the module deliberately never treats as "sensitive files" — the
#: existing false-positive guards of ``SENSITIVE_PATHS`` (§L.2): robots.txt is
#: public and examined by ``_check_robots``; sitemap.xml is a public index;
#: /.well-known/security.txt is a public contact file (RFC 9116), published on
#: purpose and not an exposure. A data-file row for one of them is skipped, so
#: the extension cannot reintroduce a finding the hardcoded list rejects by design.
EXTRA_PATH_EXCLUSIONS = frozenset({"/robots.txt", "/sitemap.xml", "/.well-known/security.txt"})


def sensitive_paths() -> List[Tuple[str, str, str]]:
    """``SENSITIVE_PATHS`` plus the non-duplicate ``data/paths.txt`` entries (§L.2).

    A missing or empty data file leaves the hardcoded list unchanged; entries
    the module deliberately excludes (``EXTRA_PATH_EXCLUSIONS``) are skipped.
    """
    entries: List[Tuple[str, str, str]] = list(SENSITIVE_PATHS)
    seen = {path for path, _description, _severity in entries}
    for line in load_payload_lines(EXTRA_PATHS_FILE, cap=MAX_EXTRA_PATHS):
        if line in seen or line in EXTRA_PATH_EXCLUSIONS:
            continue
        seen.add(line)
        entries.append((line, EXTRA_PATH_DESCRIPTION, EXTRA_PATH_SEVERITY))
    return entries


_CONTENT_VALIDATORS = {
    "/.env":              re.compile(r"^[A-Z_][A-Z0-9_]*\s*=", re.MULTILINE),
    "/.env.local":        re.compile(r"^[A-Z_][A-Z0-9_]*\s*=", re.MULTILINE),
    "/.env.backup":       re.compile(r"^[A-Z_][A-Z0-9_]*\s*=", re.MULTILINE),
    "/.git/config":       re.compile(r"\[core\]", re.IGNORECASE),
    "/.git/HEAD":         re.compile(r"^ref:\s+refs/heads/", re.MULTILINE),
    "/db.sql":            re.compile(r"INSERT\s+INTO|CREATE\s+TABLE", re.IGNORECASE),
    "/database.sql":      re.compile(r"INSERT\s+INTO|CREATE\s+TABLE", re.IGNORECASE),
    "/phpinfo.php":       re.compile(r"PHP Version", re.IGNORECASE),
    "/wp-config.php":     re.compile(r"DB_NAME|DB_PASSWORD", re.IGNORECASE),
    "/settings.py":       re.compile(r"SECRET_KEY|DATABASES", re.IGNORECASE),
    "/server-status":     re.compile(r"Apache Server Status", re.IGNORECASE),
    "/server-info":       re.compile(r"Apache Server Information", re.IGNORECASE),
    "/console":           re.compile(r"Werkzeug|Interactive Console|H2 Console", re.IGNORECASE),
    "/actuator/env":      re.compile(r'"activeProfiles"|"propertySources"', re.IGNORECASE),
}

_BINARY_CONTENT_TYPES = {
    "/backup.zip":    ("application/zip", "application/octet-stream", "application/x-zip"),
    "/backup.tar.gz": ("application/gzip", "application/x-gzip", "application/octet-stream"),
}


# Verbose-error signatures. Each must match the *format* the runtime prints,
# not a bare word: "Warning: " alone matched ordinary UI text such as
# "Warning: You cannot undo this action".
_PHP_LOCATION = r"\s+in\s+(?:<b>)?[^<\s]+\.php(?:</b>)?\s+on\s+line\s+(?:<b>)?\d+"
_ERROR_SIGNATURES = [
    (re.compile(r"Traceback \(most recent call last\)"), "Python stack trace", "MEDIUM"),
    (re.compile(r"at sun\.reflect\."), "Java stack trace", "MEDIUM"),
    (re.compile(r"System\.(?:[A-Za-z]+\.)*[A-Za-z]*Exception"), ".NET exception", "MEDIUM"),
    (re.compile(r"(?:Fatal|Parse) error(?:</b>)?:[^\n]{0,500}?" + _PHP_LOCATION, re.I),
     "PHP fatal error", "MEDIUM"),
    (re.compile(r"(?:Warning|Notice|Deprecated)(?:</b>)?:[^\n]{0,500}?" + _PHP_LOCATION, re.I),
     "PHP warning", "LOW"),
    (re.compile(r"\bmysqli?_[a-z_]+\(\)|supplied argument is not a valid MySQL", re.I),
     "MySQL function name in error", "HIGH"),
    (re.compile(r"\bORA-\d{5}\b"), "Oracle error code", "HIGH"),
]

# Disallow entries in robots.txt worth pointing out (admin areas, hooks, ...).
_ROBOTS_INTERESTING = re.compile(
    r"admin|backup|private|internal|config|debug|staging|secret|webhook|"
    r"notif|\.git|phpmyadmin|cpanel|console|dashboard|seller|manage|api",
    re.I,
)


def _body_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


class InfoDisclosureScanner(ScannerBase):
    """
    OWASP A05:2021 — Security Misconfiguration

    Probes for exposed sensitive files and debug endpoints.
    Uses baseline fingerprinting to eliminate false positives on SPAs
    that return HTTP 200 for every URL.
    """

    def scan(self):
        """Probe for sensitive files and debug endpoints."""
        self._log("Probing for information disclosure paths")

        baseline_hash, baseline_size = self._baseline_fingerprint()
        self._log(f"Baseline fingerprint: {baseline_hash[:12]}… ({baseline_size} bytes)")

        for path, description, severity in sensitive_paths():
            url = self.target + path
            try:
                resp = self.session.get(url, timeout=self.timeout, allow_redirects=False)
                self._pause()

                if resp.status_code == 200:
                    body = resp.text

                    # Skip if response is identical to the SPA catch-all 404 page
                    if self._matches_baseline(body, baseline_hash, baseline_size):
                        self._log(f"Skipped (baseline match): {path}")
                        continue

                    # Validate content actually matches what the file type should contain
                    if not self._validate_content(path, resp):
                        self._log(f"Skipped (content mismatch): {path}")
                        continue

                    self._log(f"Confirmed: {path} ({resp.status_code}, {len(body)} bytes)")
                    self.findings.append(self._finding(
                        title=f"Sensitive File Exposed: {path}",
                        severity=severity,
                        description=(
                            f"{description} is publicly accessible at {url}. "
                            f"This may expose credentials, configuration, or application internals."
                        ),
                        evidence=f"GET {url} → HTTP {resp.status_code} ({len(body)} bytes) — content validated",
                        recommendation=(
                            f"Remove or restrict access to {path}. "
                            "Ensure sensitive files are not deployed to production. "
                            "Configure web server to deny access to these paths."
                        ),
                        owasp_id="A05:2021",
                        url=url,
                        cwe_id="CWE-538",
                    ))
                    self.attach_response_context(self.findings[-1], resp)

                elif resp.status_code == 403:
                    # Exists but forbidden — lower severity, only flag HIGH+ paths
                    if severity in ("CRITICAL", "HIGH"):
                        canary_url, canary_status = self._sibling_canary(path)
                        if canary_status == 403:
                            # A blanket deny rule (e.g. all *.zip, all of /.git/)
                            # also forbids a random sibling: 403 proves nothing.
                            self._log(f"Skipped (blanket 403, sibling {canary_url}): {path}")
                            continue
                        canary_note = (f"; random sibling {canary_url} → HTTP {canary_status}"
                                       if canary_status is not None else "")
                        self.findings.append(self._finding(
                            title=f"Sensitive Path Exists (Access Restricted): {path}",
                            severity="LOW",
                            description=(
                                f"{description} exists at {url} but access is restricted (HTTP 403). "
                                f"Confirm it contains no sensitive data and access controls are correct."
                            ),
                            evidence=f"GET {url} → HTTP 403 Forbidden{canary_note}",
                            recommendation=f"Verify {path} is not accessible and contains no sensitive data.",
                            owasp_id="A05:2021",
                            url=url,
                            cwe_id="CWE-538",
                        ))
                        self.attach_response_context(self.findings[-1], resp)

            except requests.RequestException:
                continue

        self._check_robots()
        self._check_verbose_errors()
        return self.findings

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _baseline_fingerprint(self) -> tuple[str, int]:
        """
        Fetch a URL guaranteed not to exist and record its body hash + size.
        This fingerprints the SPA catch-all / custom 404 page so we can
        skip any sensitive-path response that looks identical.
        """
        probe_url = f"{self.target}/this-path-does-not-exist-8f3a2b1c"
        try:
            resp = self.session.get(probe_url, timeout=self.timeout, allow_redirects=True)
            self._pause()
            return _body_hash(resp.text), len(resp.text)
        except requests.RequestException:
            return "", 0

    def _sibling_canary(self, path: str) -> tuple:
        """
        Request a random file shaped like *path* (same directory, same leading
        dot, same extension) and return ``(url, status)``; status is ``None``
        if the request failed. Results are cached per shape, so one deny-rule
        check covers e.g. both /db.sql and /database.sql.
        """
        cache = self.__dict__.setdefault("_canary_cache", {})
        directory, _, name = path.rpartition("/")
        dot = "." if name.startswith(".") else ""
        stem = name[len(dot):]
        ext = stem[stem.index("."):] if "." in stem else ""
        key = (directory, dot, ext)
        if key not in cache:
            url = f"{self.target}{directory}/{dot}awptf{secrets.token_hex(5)}{ext}"
            try:
                status = self.session.get(url, timeout=self.timeout,
                                          allow_redirects=False).status_code
                self._pause()
            except requests.RequestException:
                status = None
            cache[key] = (url, status)
        return cache[key]

    def _check_robots(self):
        """
        robots.txt is public by design. Report it (informational) only when
        its Disallow rules name paths that look sensitive, since that hands
        an attacker a list of areas to look at.
        """
        url = self.target + "/robots.txt"
        try:
            resp = self.session.get(url, timeout=self.timeout, allow_redirects=False)
            self._pause()
        except requests.RequestException:
            return
        if resp.status_code != 200 or "html" in resp.headers.get("Content-Type", "").lower():
            return
        disallowed = re.findall(r"^\s*Disallow:\s*(\S+)", resp.text, re.I | re.M)
        interesting = sorted({p for p in disallowed if _ROBOTS_INTERESTING.search(p)})
        if not interesting:
            return
        shown = ", ".join(interesting[:15])
        self.findings.append(self._finding(
            title="robots.txt Lists Sensitive-Looking Paths",
            severity="INFORMATIONAL",
            description=(
                "robots.txt is public by design, but its Disallow rules name areas "
                f"that look administrative or internal: {shown}. Disallow does not "
                "restrict access; it only tells crawlers to skip these paths."
            ),
            evidence=f"GET {url} → HTTP 200; Disallow: {shown}",
            recommendation=(
                "Make sure every listed path enforces authentication on its own. "
                "Don't rely on robots.txt to hide anything."
            ),
            owasp_id="A05:2021",
            url=url,
            cwe_id="CWE-200",
        ))
        self.attach_response_context(self.findings[-1], resp)

    def _matches_baseline(self, body: str, baseline_hash: str, baseline_size: int) -> bool:
        """Return True if this response is effectively the same as the baseline 404 page."""
        if not baseline_hash:
            return False
        if _body_hash(body) == baseline_hash:
            return True
        # Also catch near-identical responses (within 2% size) that differ only by timestamp/nonce
        if baseline_size > 0 and abs(len(body) - baseline_size) / baseline_size < 0.02:
            return True
        return False

    def _validate_content(self, path: str, resp: requests.Response) -> bool:
        """
        Confirm the response actually contains content consistent with
        the claimed file type. Eliminates cases where a 200 body is
        generic HTML (SPA fallback, login redirect, etc.).
        """
        body = resp.text
        content_type = resp.headers.get("Content-Type", "").lower()

        # Binary archive: check Content-Type, not body text
        if path in _BINARY_CONTENT_TYPES:
            allowed = _BINARY_CONTENT_TYPES[path]
            return any(ct in content_type for ct in allowed)

        # Files with known content patterns
        if path in _CONTENT_VALIDATORS:
            return bool(_CONTENT_VALIDATORS[path].search(body))

        # Generic fallback: reject if the body looks like an HTML page
        # (catches SPA redirects to index.html for paths without a validator)
        body_lower = body.lstrip().lower()
        if body_lower.startswith("<!doctype") or body_lower.startswith("<html"):
            # Allow phpinfo (is HTML but validated above), reject everything else
            return False

        return True

    def _check_verbose_errors(self):
        """Send malformed requests to check if stack traces are returned."""
        test_urls = [
            self.target + "/' ",
            self.target + "/%00",
            self.target + "/nonexistent-page-xyz123",
        ]
        for url in test_urls:
            try:
                resp = self.session.get(url, timeout=self.timeout)
                self._pause()
                for pattern, desc, severity in _ERROR_SIGNATURES:
                    match = pattern.search(resp.text)
                    if match:
                        sig = match.group(0)[:120]
                        self.findings.append(self._finding(
                            title=f"Verbose Error Message: {desc}",
                            severity=severity,
                            description=(
                                f"The application returns verbose error messages containing {desc}. "
                                f"This reveals internal implementation details to attackers."
                            ),
                            evidence=f"GET {url} → Response contains: '{sig}'",
                            recommendation=(
                                "Disable debug mode in production. Return generic error messages to users. "
                                "Log detailed errors server-side only."
                            ),
                            owasp_id="A05:2021",
                            url=url,
                            cwe_id="CWE-209",
                        ))
                        self.attach_response_context(self.findings[-1], resp)
                        break
            except requests.RequestException:
                continue
