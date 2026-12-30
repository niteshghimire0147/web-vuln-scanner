"""
broken_access_control.py — Broken Access Control Scanner (OWASP A01:2021)

Tests for:
- Insecure Direct Object Reference (IDOR) via ID parameter fuzzing
- Path traversal / directory traversal (CWE-22)
- Forced browsing to admin/restricted areas
- HTTP method-override headers that bypass a 403/405 (verb tampering)
"""
import hashlib
import re
import time
from typing import List
from urllib.parse import urlparse, urlencode, parse_qs, quote, urljoin

import requests
from .scanner_base import ScannerBase
from utils.payload_loader import load_payload_lines


def _body_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


# Long opaque strings (CSRF tokens, nonces, request ids) change on every request.
_VOLATILE = re.compile(r"[A-Za-z0-9+/_=-]{20,}")


def _stable(body: str, object_id: str = "") -> str:
    """*body* without per-request tokens and without the echoed object id."""
    text = _VOLATILE.sub("", body)
    return re.sub(rf"\b{re.escape(object_id)}\b", "", text) if object_id else text


class BrokenAccessControlScanner(ScannerBase):
    """
    OWASP A01:2021 — Broken Access Control

    Covers IDOR, path traversal, forced browsing, and HTTP method tampering.
    All checks require only standard GET/POST requests — no exploit payloads
    that would modify server state.
    """

    # ── Sensitive Admin / Restricted Paths ────────────────────────────────
    ADMIN_PATHS = [
        "/admin", "/admin/", "/admin/login", "/admin/dashboard",
        "/administrator", "/administrator/", "/wp-admin", "/wp-admin/",
        "/cp", "/controlpanel", "/panel", "/dashboard",
        "/manager", "/management", "/backend",
        "/api/admin", "/api/v1/admin", "/api/v2/admin",
        "/api/users", "/api/v1/users", "/api/v2/users",
        "/api/config", "/api/settings",
        "/user/list", "/users/all",
        "/phpmyadmin", "/phpmyadmin/", "/pma",
        "/server-status", "/server-info",           # Apache status pages
        "/.git/HEAD", "/.git/config",               # Exposed VCS
        "/.env", "/.env.local", "/.env.production",
        "/config.php", "/config.yml", "/config.yaml",
        "/web.config", "/application.properties",
        "/actuator", "/actuator/env", "/actuator/health",  # Spring Boot
        "/health", "/metrics", "/info", "/status",          # Generic
        "/swagger-ui.html", "/swagger-ui/", "/api-docs",
        "/v2/api-docs", "/v3/api-docs",
        "/graphql", "/graphiql", "/playground",
        "/console", "/h2-console",                  # DB consoles
        "/debug", "/trace", "/heap-dump",
        "/.htaccess", "/.htpasswd",
    ]

    # ── Extra paths from data/bac.txt (Phase 8, §L.2) ─────────────────────
    # Append-only extension: the hardcoded ADMIN_PATHS above stays
    # authoritative; these entries are de-duplicated against it and capped.
    EXTRA_PATHS_FILE = "bac"
    MAX_EXTRA_PATHS = 200

    @classmethod
    def admin_paths(cls) -> List[str]:
        """``ADMIN_PATHS`` plus the non-duplicate ``data/bac.txt`` entries (§L.2).

        A missing or empty data file leaves the hardcoded list unchanged. A
        data-file row that is a query-only probe (starts with ``?``, e.g.
        ``?id=1``) is not a forced-browsing path and is skipped: probing it
        would request the site root and turn the home page into a finding
        (existing false-positive guard preserved).
        """
        paths: List[str] = list(cls.ADMIN_PATHS)
        seen = set(paths)
        for line in load_payload_lines(cls.EXTRA_PATHS_FILE, cap=cls.MAX_EXTRA_PATHS):
            if line.startswith("?") or line in seen:
                continue
            seen.add(line)
            paths.append(line)
        return paths

    # ── Path Traversal Payloads (read-only, purely detection) ─────────────
    PATH_TRAVERSAL_PAYLOADS = [
        "../etc/passwd",
        "../../etc/passwd",
        "../../../etc/passwd",
        "../../../../etc/passwd",
        "../../../../../etc/passwd",
        "..%2Fetc%2Fpasswd",
        "..%252Fetc%252Fpasswd",
        "%2e%2e%2fetc%2fpasswd",
        "....//etc/passwd",
        "..\\..\\windows\\system32\\drivers\\etc\\hosts",
        "..%5C..%5Cwindows%5Csystem32%5Cdrivers%5Cetc%5Chosts",
        "/etc/passwd",
        "/etc/shadow",
        "/proc/self/environ",
        "/windows/system32/drivers/etc/hosts",
    ]

    # What the *content* of each requested file looks like. Bare words such as
    # "localhost" or "HTTP_HOST" occur in ordinary pages (documentation, phpinfo)
    # and used to turn them into CRITICAL findings. Labels, not matched text, go
    # into the evidence so a password hash from /etc/shadow is never copied there.
    TRAVERSAL_SIGNATURES = [
        ("passwd/shadow entry for root", re.compile(r"\broot:[^:\s]*:\d+:\d*:")),
        ("passwd/shadow entry for daemon", re.compile(r"\bdaemon:[^:\s]*:\d+:\d*:")),
        ("hosts file entry", re.compile(r"^\s*#?\s*127\.0\.0\.1[ \t]+localhost\b", re.M)),
        ("process environment block", re.compile(
            r"(?:^|\x00)(?:DOCUMENT_ROOT|HTTP_HOST|HTTP_USER_AGENT|PATH)=[^\x00]*\x00")),
    ]

    # Parameters typically used to reference files or IDs
    FILE_PARAMS = ["file", "path", "page", "include", "doc", "document",
                   "load", "template", "view", "name", "filename", "dir"]
    ID_PARAMS   = ["id", "user_id", "userid", "uid", "account", "record",
                   "object", "item", "pid", "cid", "eid", "order_id"]

    # ── HTTP Method Override Headers ───────────────────────────────────────
    # Only safe (read-only) methods: a server that honours the header must not be
    # made to delete or change anything.
    METHOD_OVERRIDE_HEADERS = [
        {"X-HTTP-Method-Override": "OPTIONS"},
        {"X-HTTP-Method":          "OPTIONS"},
        {"X-Method-Override":      "OPTIONS"},
    ]
    MAX_VERB_TESTS = 5      # restricted paths tested for a method-override bypass

    def scan(self) -> List[dict]:
        """
        Top-level scan entry point. Runs all BAC checks.
        Returns list of standardised finding dicts.
        """
        self._check_forced_browsing()
        self._check_path_traversal_base()
        return self.findings

    def scan_url_params(self, url_params: List[dict]) -> List[dict]:
        """Called by main.py after crawling — test discovered URL parameters."""
        for param_info in url_params:
            parsed = urlparse(param_info.get("url", ""))
            qs = parse_qs(parsed.query)

            # IDOR: numeric ID parameters
            for param, values in qs.items():
                if param.lower() in self.ID_PARAMS and values:
                    self._check_idor(param_info["url"], param, values[0])

            # Path traversal on file-like parameters
            for param, values in qs.items():
                if param.lower() in self.FILE_PARAMS and values:
                    self._check_path_traversal_param(param_info["url"], param)

        return self.findings

    # ── Baseline fingerprinting (SPA / catch-all 404 detection) ──────────

    def _baseline_fingerprint(self) -> tuple:
        """
        Fetch a URL that is guaranteed not to exist and record its body hash
        and size. SPAs return HTTP 200 with the same index.html for every
        unknown route — this fingerprint lets us detect and skip those.
        """
        probe = f"{self.target.rstrip('/')}/this-path-does-not-exist-ac2f9b7e"
        try:
            resp = self.session.get(probe, timeout=self.timeout, allow_redirects=True)
            return _body_hash(resp.text), len(resp.text)
        except requests.RequestException:
            return "", 0

    def _matches_baseline(self, body: str, baseline_hash: str, baseline_size: int) -> bool:
        """Return True when the response is effectively the same as the baseline 404."""
        if not baseline_hash:
            return False
        if _body_hash(body) == baseline_hash:
            return True
        # Catch SPA pages that differ only by a timestamp/nonce (within 2% of size)
        if baseline_size > 0 and abs(len(body) - baseline_size) / baseline_size < 0.02:
            return True
        return False

    # ── Forced Browsing ───────────────────────────────────────────────────

    def _check_forced_browsing(self) -> None:
        """Probe well-known sensitive paths for unexpected 200 responses."""
        self._log("Forced browsing: probing sensitive admin/config paths")

        # Fingerprint the site's 404/catch-all page first so we can skip
        # SPAs that return HTTP 200 for every unknown route.
        baseline_hash, baseline_size = self._baseline_fingerprint()
        verb_tests = 0

        for path in self.admin_paths():
            url = urljoin(self.target.rstrip("/") + "/", path.lstrip("/"))
            try:
                resp = self.session.get(url, timeout=self.timeout,
                                        allow_redirects=False)
                time.sleep(self.delay)
            except requests.RequestException:
                continue

            if resp.status_code in (403, 405) and verb_tests < self.MAX_VERB_TESTS:
                verb_tests += 1
                self._check_verb_tampering(url)
            if resp.status_code != 200:
                continue

            # Ignore trivially small bodies (likely empty 200s)
            if len(resp.content) < 100:
                continue

            # Skip responses that are identical (or near-identical) to the
            # baseline 404 — this eliminates SPA catch-all false positives.
            if self._matches_baseline(resp.text, baseline_hash, baseline_size):
                self._log(f"Skipped (matches SPA baseline): {path}")
                continue

            body_lower = resp.text.lower()
            if any(k in body_lower for k in ("login", "sign in",
                                              "unauthorized", "403")):
                severity = "MEDIUM"
                title    = f"Restricted Path Accessible (Login Required): {path}"
            else:
                severity = "HIGH"
                title    = f"Sensitive Path Exposed (No Auth): {path}"

            self.findings.append(self._finding(
                title=title,
                severity=severity,
                description=(
                    f"The path '{path}' returned HTTP 200 without a redirect "
                    f"to authentication. Sensitive administrative interfaces, "
                    f"configuration files, or debug endpoints should not be "
                    f"reachable by unauthenticated users."
                ),
                evidence=f"HTTP {resp.status_code} — {len(resp.content)} bytes",
                recommendation=(
                    "Restrict access using server-level authentication "
                    "(e.g., HTTP Basic Auth, IP allowlisting, or a dedicated "
                    "auth middleware). Remove debug/test endpoints from "
                    "production deployments entirely."
                ),
                owasp_id="A01:2021",
                cwe_id="CWE-284",
                url=url,
            ))
            self.attach_response_context(self.findings[-1], resp)

    # ── IDOR ──────────────────────────────────────────────────────────────

    _MISSING_ID = 2147480001        # an object ID that should not exist

    def _check_idor(self, url: str, param: str, original_value: str) -> None:
        """
        Request neighbouring object IDs and compare the responses.

        A different object of a similar size suggests that ownership is not
        checked. A page that answers every ID with the same content (it ignores
        the parameter) or with its "not found" page is not evidence.
        """
        try:
            orig_id  = int(original_value)
        except ValueError:
            return

        def fetch(object_id: int):
            test_url = re.sub(rf"([?&]{re.escape(param)}=)\d+",
                              lambda m: m.group(1) + str(object_id), url)
            try:
                resp = self.session.get(test_url, timeout=self.timeout)
                time.sleep(self.delay)
                return test_url, resp
            except requests.RequestException:
                return test_url, None

        _, base_resp = fetch(orig_id)
        if base_resp is None or base_resp.status_code not in (200, 201):
            return
        base_len  = len(base_resp.content)
        base_body = _stable(base_resp.text, str(orig_id))
        missing_body = None         # page for an ID that cannot exist, fetched once

        for test_id in (orig_id + 1, orig_id - 1, orig_id + 100):
            if test_id < 0:
                continue
            test_url, test_resp = fetch(test_id)
            if (test_resp is None or test_resp.status_code not in (200, 201)
                    or len(test_resp.content) <= 100):
                continue
            body = _stable(test_resp.text, str(test_id))
            if body == base_body:
                continue                            # parameter has no effect
            if abs(len(test_resp.content) - base_len) >= base_len * 0.5:
                continue
            if missing_body is None:
                _, missing = fetch(self._MISSING_ID)
                missing_body = (_stable(missing.text, str(self._MISSING_ID))
                                if missing is not None else "")
            if body == missing_body:
                continue                            # "no such object" page

            self.findings.append(self._finding(
                title=f"Potential IDOR on Parameter '{param}'",
                severity="HIGH",
                description=(
                    f"Changing '{param}' in '{url}' from {orig_id} to {test_id} "
                    f"returned a different object (HTTP {test_resp.status_code}) of a "
                    f"similar size. If the object belongs to another user, the server "
                    f"is not enforcing object-level ownership. Confirm manually: "
                    f"public objects behave the same way."
                ),
                evidence=(
                    f"Original ID={orig_id} → {base_len}B; "
                    f"Test ID={test_id} → {len(test_resp.content)}B "
                    f"(HTTP {test_resp.status_code}), content differs"
                ),
                recommendation=(
                    "Implement server-side authorization on every "
                    "object lookup: verify that the authenticated user "
                    "owns or has explicit permission to access the "
                    "requested resource. Use indirect reference maps "
                    "or UUIDs instead of sequential integers."
                ),
                owasp_id="A01:2021",
                cwe_id="CWE-639",
                url=test_url,
                parameter=param,
                payload=str(test_id),
            ))
            self.attach_response_context(self.findings[-1], test_resp)
            break  # One finding per parameter

    # ── Path Traversal ────────────────────────────────────────────────────

    def _check_path_traversal_base(self) -> None:
        """Test the base URL's query params (if any) for path traversal."""
        parsed = urlparse(self.target)
        qs = parse_qs(parsed.query)
        for param in qs:
            if param.lower() in self.FILE_PARAMS:
                self._check_path_traversal_param(self.target, param)

    def _check_path_traversal_param(self, url: str, param: str) -> None:
        """Inject traversal sequences into a specific parameter."""
        parsed    = urlparse(url)
        qs_dict   = parse_qs(parsed.query)

        try:
            baseline = self.session.get(url, timeout=self.timeout).text
            time.sleep(self.delay)
        except requests.RequestException:
            return
        # A signature the unmodified page already shows is not a result.
        signatures = [(label, rx) for label, rx in self.TRAVERSAL_SIGNATURES
                      if not rx.search(baseline)]
        other = urlencode({k: v for k, v in qs_dict.items() if k != param}, doseq=True)

        for payload in self.PATH_TRAVERSAL_PAYLOADS:
            # Payloads that are already percent-encoded are sent as written;
            # encoding them again would test a different, useless string.
            value = payload if "%" in payload else quote(payload, safe="")
            query = "&".join(p for p in (other, f"{quote(param, safe='')}={value}") if p)
            test_url = parsed._replace(query=query).geturl()
            try:
                resp = self.session.get(test_url, timeout=self.timeout)
                time.sleep(self.delay)
            except requests.RequestException:
                continue

            for sig, pattern in signatures:
                if pattern.search(resp.text):
                    self.findings.append(self._finding(
                        title="Path Traversal (Directory Traversal) Detected",
                        severity="CRITICAL",
                        description=(
                            f"The parameter '{param}' at '{url}' is vulnerable "
                            f"to path traversal. Injecting the payload "
                            f"'{payload}' caused the application to read a "
                            f"sensitive system file ({sig} found "
                            f"in response)."
                        ),
                        evidence=(f"Payload: {payload!r} → {sig} in response "
                                  "(absent from the unmodified page)"),
                        recommendation=(
                            "Never construct file system paths directly from "
                            "user-supplied input. Resolve the canonical path "
                            "and verify it is within the intended base "
                            "directory (e.g., os.path.realpath). Use an "
                            "allowlist of permitted filenames."
                        ),
                        owasp_id="A01:2021",
                        cwe_id="CWE-22",
                        url=test_url,
                        parameter=param,
                        payload=payload,
                    ))
                    self.attach_response_context(self.findings[-1], resp)
                    return  # One finding per param

    # ── HTTP Verb Tampering ───────────────────────────────────────────────

    def _check_verb_tampering(self, url: str) -> None:
        """
        Test whether method-override headers allow bypassing access controls.
        Only checks for unexpected successful responses — not destructive.
        """
        try:
            get_resp = self.session.get(url, timeout=self.timeout)
            time.sleep(self.delay)
        except requests.RequestException:
            return

        if get_resp.status_code not in (403, 405):
            return  # Only interesting on restricted resources

        for extra_headers in self.METHOD_OVERRIDE_HEADERS:
            try:
                resp = self.session.get(url, headers=extra_headers,
                                         timeout=self.timeout)
                time.sleep(self.delay)
            except requests.RequestException:
                continue

            if resp.status_code == 200 and len(resp.content) > 50:
                self.findings.append(self._finding(
                    title="HTTP Method Override Bypasses Access Control",
                    severity="HIGH",
                    description=(
                        f"Sending a GET request to '{url}' with the header "
                        f"'{list(extra_headers.keys())[0]}' returned HTTP 200 "
                        f"even though a plain GET was blocked ({get_resp.status_code}). "
                        f"The server appears to process method-override headers "
                        f"before evaluating access-control rules."
                    ),
                    evidence=(
                        f"Plain GET → {get_resp.status_code}; "
                        f"GET + {extra_headers} → {resp.status_code}"
                    ),
                    recommendation=(
                        "Strip or ignore method-override headers in your "
                        "reverse-proxy or framework configuration unless they "
                        "are explicitly required. Apply authorization checks "
                        "based on the *effective* HTTP method, not the "
                        "transport method."
                    ),
                    owasp_id="A01:2021",
                    cwe_id="CWE-284",
                    url=url,
                ))
                self.attach_response_context(self.findings[-1], resp)
                break
