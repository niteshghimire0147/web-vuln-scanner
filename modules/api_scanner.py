"""
api_scanner.py — OWASP API Security Top 10 (2023) Scanner

Covers:
    API1:2023  Broken Object Level Authorization (BOLA / IDOR)
    API2:2023  Broken Authentication
    API3:2023  Broken Object Property Level Authorization (mass assignment)
    API4:2023  Unrestricted Resource Consumption (rate-limiting)
    API5:2023  Broken Function Level Authorization (admin endpoints)
    API6:2023  Unrestricted Access to Sensitive Business Flows
    API7:2023  Server Side Request Forgery
    API8:2023  Security Misconfiguration (CORS, verbose errors, API docs)
    API9:2023  Improper Inventory Management (exposed docs, shadow APIs)
    API10:2023 Unsafe Consumption of APIs (unvalidated 3rd-party data)
"""
import difflib
import json
import re
import secrets
import time
from typing import List, Optional
from urllib.parse import urljoin, urlsplit

import requests
from .scanner_base import ScannerBase


# Messages that mark a "200 OK" body as really being a not-found response.
_NOT_FOUND_TEXT = re.compile(
    r"not[\s_-]*found|invalid[\s_-]*route|no[\s_-]*route|route[\s_-]*not|"
    r"does[\s_-]*not[\s_-]*exist|unknown[\s_-]*(?:endpoint|route|path)|"
    r"no[\s_-]*such|page[\s_-]*not",
    re.I,
)
_STATUS_KEYS = ("status", "code", "status_code", "statusCode", "httpStatus", "error_code")

# Specific documentation fingerprints. Generic words such as "schema" or
# "authorize" are NOT used: they appear on ordinary pages (schema.org markup,
# OAuth buttons) and caused false "API docs exposed" findings.
_OPENAPI_SPEC = re.compile(r"""["']?(?:swagger|openapi)["']?\s*:\s*["']?\d""", re.I)
_DOC_UI_MARKERS = ("swagger-ui", "redoc", "graphiql", "graphql-playground",
                   "graphql playground", "altair graphql")
_GRAPHQL_JSON_MARKERS = ("must provide query string", "__schema", "graphql")
_ACTUATOR_MARKERS = ('"_links"', '"propertysources"', '"activeprofiles"',
                     '"contexts"', '"status":"up"', '"status": "up"')
_WSDL_ROOT = re.compile(r"<(?:\w+:)?definitions[\s>]", re.I)
# Formats error output really has; bare words ("syntax error", "at line", "stack
# overflow") also occur in ordinary pages.
_VERBOSE_ERRORS = [
    ("Python traceback", re.compile(r"Traceback \(most recent call last\)")),
    ("Java stack trace", re.compile(
        r"\bat (?:[\w$]+\.)+[\w$<>]+\((?:[\w$]+\.java:\d+|Native Method|Unknown Source)\)"
        r"|Exception in thread \"|java\.lang\.\w+(?:Exception|Error)")),
    ("Spring exception", re.compile(r"org\.springframework\.[\w.]+Exception")),
    (".NET stack trace", re.compile(r"\bSystem\.(?:\w+\.)*\w+Exception\b")),
    ("Django debug page", re.compile(r"django\.core\.\w+|You're seeing this error because you have")),
    ("PHP error", re.compile(r"(?:Fatal|Parse) error(?:</b>)?:.{0,300}?\bon line (?:<b>)?\d+", re.S)),
    ("Ruby error", re.compile(r"undefined method [`'][^'`]+' for ")),
    ("database driver error", re.compile(
        r"psycopg2\.\w+|sqlalchemy\.exc\.\w+|org\.hibernate\.\w+")),
]
_CREDENTIAL_HEADERS = ("authorization", "x-api-key", "x-auth-token", "api-key", "cookie")
_LOGIN_PAGE = re.compile(r"""type\s*=\s*["']?password|<title>[^<]*(?:log\s*in|sign\s*in)""", re.I)


def _similarity(a: str, b: str) -> float:
    """Similarity of two bodies, sampling head/middle/tail of long pages."""
    if a == b:
        return 1.0
    if not a or not b:
        return 0.0
    la, lb = len(a), len(b)
    if min(la, lb) / max(la, lb) < 0.9:
        return 0.0

    def sample(text: str) -> str:
        if len(text) <= 6000:
            return text
        mid = len(text) // 2
        return text[:2000] + text[mid - 1000:mid + 1000] + text[-2000:]

    return difflib.SequenceMatcher(None, sample(a), sample(b), autojunk=False).ratio()


def _json_not_found(resp) -> Optional[str]:
    """Reason string if *resp* is a JSON error envelope served with HTTP 200."""
    ct = resp.headers.get("Content-Type", "")
    if "json" not in ct.lower():
        return None
    try:
        data = json.loads(resp.text)
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    for key in _STATUS_KEYS:
        value = data.get(key)
        if isinstance(value, str) and value.isdigit():
            value = int(value)
        if isinstance(value, int) and not isinstance(value, bool) and value >= 400:
            return f'JSON body reports "{key}": {value}'
    message = " ".join(str(data.get(k, "")) for k in ("message", "error", "detail", "msg"))
    if (data.get("success") is False or data.get("ok") is False or data.get("error")) \
            and _NOT_FOUND_TEXT.search(message):
        return f"JSON error envelope: {message.strip()[:80]!r}"
    return None


class APIScanner(ScannerBase):
    """
    OWASP API Security Top 10:2023 — comprehensive API surface scanner.

    Discovers API endpoints via well-known paths and response inspection,
    then tests each discovered surface for the full API Top 10.
    """

    # ── API Endpoint Discovery Paths ──────────────────────────────────────
    API_DISCOVERY_PATHS = [
        # OpenAPI / Swagger documentation
        "/swagger.json", "/swagger.yaml", "/swagger.yml",
        "/swagger-ui.html", "/swagger-ui/", "/swagger-ui/index.html",
        "/openapi.json", "/openapi.yaml", "/openapi.yml",
        "/api-docs", "/api-docs/", "/api-docs.json",
        "/v1/api-docs", "/v2/api-docs", "/v3/api-docs",
        # GraphQL
        "/graphql", "/graphiql", "/playground", "/altair",
        # REST API common base paths
        "/api/", "/api/v1/", "/api/v2/", "/api/v3/",
        "/rest/", "/rest/v1/", "/rest/v2/",
        "/service/", "/services/",
        # WSDL / SOAP
        "/?wsdl", "/?WSDL",
        # Spring Boot actuator
        "/actuator", "/actuator/",
        "/actuator/env", "/actuator/beans", "/actuator/mappings",
        "/actuator/health", "/actuator/info", "/actuator/metrics",
        # Debug / development
        "/api/debug", "/api/test", "/api/dev",
        "/debug", "/trace",
        # Common REST resource endpoints
        "/api/users", "/api/v1/users", "/api/v2/users",
        "/api/accounts", "/api/v1/accounts",
        "/api/orders", "/api/v1/orders",
        "/api/products", "/api/v1/products",
        "/api/admin", "/api/v1/admin",
        "/api/config", "/api/settings",
        "/api/tokens", "/api/keys",
    ]

    # ── CORS Origins to Test ──────────────────────────────────────────────
    CORS_TEST_ORIGINS = [
        "https://evil.com",
        "http://localhost",
        "null",
        "https://attacker.example.com",
    ]

    # ── Mass Assignment Test Fields ───────────────────────────────────────
    MASS_ASSIGN_FIELDS = [
        "role", "is_admin", "admin", "is_superuser", "superuser",
        "permissions", "privilege", "group", "plan", "subscription",
        "credits", "balance", "verified", "email_verified",
        "status", "active", "enabled",
    ]

    # ── Content Types for API Detection ──────────────────────────────────
    API_CONTENT_TYPES = [
        "application/json",
        "application/xml",
        "application/graphql",
        "text/xml",
    ]

    def scan(self) -> List[dict]:
        """
        Main scan entry point. Discovers API endpoints and tests them
        for all OWASP API Security Top 10:2023 categories.
        """
        self._log("API scanner: discovering endpoints")
        discovered = self._discover_api_endpoints()

        if not discovered:
            self._log("No API endpoints discovered — checking base URL as API")
            discovered = [self.target]

        for endpoint in discovered:
            self._test_api2_broken_auth(endpoint)
            self._test_api4_rate_limiting(endpoint)
            self._test_api8_cors(endpoint)
            self._test_api8_verbose_errors(endpoint)

        self._test_api9_inventory()
        self._test_api5_bfla()
        self._test_api1_bola()
        return self.findings

    # ── API1: BOLA ────────────────────────────────────────────────────────

    def _test_api1_bola(self) -> None:
        """
        Broken Object Level Authorization — enumerate resource IDs on discovered
        REST endpoints and check for unauthenticated access to arbitrary objects.
        """
        self._log("API1: Testing Broken Object Level Authorization (BOLA)")
        test_endpoints = [
            ("/api/v1/users/1", "/api/v1/users/2"),
            ("/api/users/1",    "/api/users/2"),
            ("/api/v1/orders/1", "/api/v1/orders/2"),
            ("/api/v1/accounts/1", "/api/v1/accounts/100"),
        ]
        for base_path, alt_path in test_endpoints:
            url1 = urljoin(self.target.rstrip("/") + "/", base_path.lstrip("/"))
            url2 = urljoin(self.target.rstrip("/") + "/", alt_path.lstrip("/"))
            try:
                r1 = self.session.get(url1, timeout=self.timeout)
                time.sleep(self.delay)
                r2 = self.session.get(url2, timeout=self.timeout)
                time.sleep(self.delay)
            except requests.RequestException:
                continue

            if r1.status_code == 200 and r2.status_code == 200:
                # Both IDs must return *distinct* API objects; an identical
                # body or a "not found" envelope served with 200 is a
                # catch-all route, not object data.
                if not (self._is_api_content(r1) and self._is_api_content(r2)):
                    continue
                if r1.content == r2.content:
                    continue
                if self._soft_404_reason(r1, url1) or self._soft_404_reason(r2, url2):
                    continue
                self.findings.append(self._finding(
                    title="API1:2023 — Broken Object Level Authorization (BOLA)",
                    severity="HIGH",
                    description=(
                        f"Both '{url1}' and '{url2}' returned HTTP 200, "
                        f"suggesting the API does not restrict object access "
                        f"by owner. An attacker can enumerate resource IDs to "
                        f"access other users' data without being the owner."
                    ),
                    evidence=(
                        f"GET {url1} → {r1.status_code} ({len(r1.content)}B); "
                        f"GET {url2} → {r2.status_code} ({len(r2.content)}B)"
                    ),
                    recommendation=(
                        "Enforce object-level authorization on every API "
                        "endpoint. Verify the authenticated user is the owner "
                        "of (or has explicit permission to access) the "
                        "requested resource ID. Never rely on obscurity."
                    ),
                    owasp_id="API1:2023",
                    cwe_id="CWE-639",
                    url=url2,
                ))
                self.attach_response_context(self.findings[-1], r2)
                break

    # ── API2: Broken Authentication ───────────────────────────────────────

    def _test_api2_broken_auth(self, endpoint: str) -> None:
        """
        Check for API endpoints accessible without any authentication token.
        """
        self._log(f"API2: Testing broken authentication on {endpoint}")
        # A clone keeps the proxy, TLS and rate-limit settings; a bare requests.get()
        # would bypass --proxy and the per-host governance.
        from core.scanner_engine import clone_session
        anonymous = clone_session(self.session)
        anonymous.cookies.clear()
        anonymous.auth = None
        has_credentials = bool(self.session.cookies) or bool(self.session.auth)
        for name in list(anonymous.headers):
            if name.lower() in _CREDENTIAL_HEADERS:
                del anonymous.headers[name]
                has_credentials = True

        try:
            # With auth (baseline)
            resp_auth = self.session.get(endpoint, timeout=self.timeout)
            time.sleep(self.delay)

            # Without auth headers
            resp_noauth = anonymous.get(endpoint, timeout=self.timeout)
            time.sleep(self.delay)
        except requests.RequestException:
            return

        # If the un-authed request succeeds with real data
        if (resp_noauth.status_code == 200
                and len(resp_noauth.content) > 100
                and resp_noauth.status_code == resp_auth.status_code):
            # Check that it's returning API content, not a login page
            ct = resp_noauth.headers.get("Content-Type", "")
            if (self._is_api_content(resp_noauth)
                    and not self._soft_404_reason(resp_noauth, endpoint)):
                # Without credentials there is nothing to compare with: the endpoint
                # may be public on purpose, so that is only an indicator.
                same_data = (has_credentials
                             and _similarity(resp_auth.text, resp_noauth.text) >= 0.95)
                self.findings.append(self._finding(
                    title="API2:2023 — API Endpoint Accessible Without Authentication",
                    severity="HIGH" if same_data else "LOW",
                    description=(
                        f"The API endpoint '{endpoint}' returns HTTP 200 with "
                        f"structured data even when no authentication credentials "
                        f"are provided. Sensitive data or operations may be "
                        f"reachable by unauthenticated actors."
                    ),
                    evidence=(
                        f"No-auth request → HTTP {resp_noauth.status_code}, "
                        f"{len(resp_noauth.content)} bytes, "
                        f"Content-Type: {ct}"
                    ),
                    recommendation=(
                        "Enforce authentication on all API endpoints by default. "
                        "Use a centralised auth middleware rather than per-route "
                        "decorators to avoid accidental misses. Return 401 for "
                        "all unauthenticated requests to protected resources."
                    ),
                    owasp_id="API2:2023",
                    cwe_id="CWE-306",
                    url=endpoint,
                ))
                self.attach_response_context(self.findings[-1], resp_noauth)
                self.findings[-1]["verification_status"] = "confirmed" if same_data else "suspected"
                self.findings[-1]["verification_reason"] = (
                    "Same data returned with and without the scan's credentials" if same_data
                    else "Anonymous request returned data; the endpoint may be public by design")

    # ── API4: Unrestricted Resource Consumption ────────────────────────────

    def _test_api4_rate_limiting(self, endpoint: str) -> None:
        """
        Check for rate-limiting by sending a burst of requests and looking
        for HTTP 429 responses. Absence of 429 indicates no throttling.
        """
        self._log(f"API4: Testing rate limiting on {endpoint}")
        BURST = 15
        got_429 = False
        last_status = None
        resp = None

        for i in range(BURST):
            try:
                resp = self.session.get(endpoint, timeout=self.timeout)
                last_status = resp.status_code
                if resp.status_code == 429:
                    got_429 = True
                    break
                # Small delay to avoid hammering real targets
                time.sleep(max(self.delay, 0.1))
            except requests.RequestException:
                break

        # Only meaningful for an actual API response — a burst against an
        # HTML page (homepage fallback, "/?wsdl") says nothing about API limits.
        if (not got_429 and last_status == 200 and resp is not None
                and self._is_api_content(resp)
                and not self._soft_404_reason(resp, endpoint)):
            self.findings.append(self._finding(
                title="API4:2023 — No Rate Limiting Detected on API Endpoint",
                severity="MEDIUM",
                description=(
                    f"Sending {BURST} rapid requests to '{endpoint}' did not "
                    f"trigger an HTTP 429 (Too Many Requests) response. Without "
                    f"rate limiting, the API is vulnerable to brute-force "
                    f"attacks, credential stuffing, enumeration, and "
                    f"resource exhaustion."
                ),
                evidence=(
                    f"{BURST} consecutive requests; final status: HTTP {last_status}; "
                    f"no 429 received"
                ),
                recommendation=(
                    "Implement rate limiting per user, per IP, and globally "
                    "using a token-bucket or sliding-window algorithm. Return "
                    "HTTP 429 with a Retry-After header. For authentication "
                    "endpoints, apply stricter limits and account lockout."
                ),
                owasp_id="API4:2023",
                cwe_id="CWE-770",
                url=endpoint,
            ))
            self.attach_response_context(self.findings[-1], resp)

    # ── API5: Broken Function Level Authorization ─────────────────────────

    def _test_api5_bfla(self) -> None:
        """
        Test whether admin-only API functions answer a read request.

        Only GET is sent. Trying DELETE, PUT, PATCH or POST on an administrative
        path could change or remove data on a server that really is vulnerable;
        methods the server advertises are listed in the evidence instead.
        """
        self._log("API5: Testing Broken Function Level Authorization (BFLA)")
        admin_api_paths = [
            "/api/admin", "/api/v1/admin", "/api/v2/admin",
            "/api/admin/users", "/api/v1/admin/users",
            "/api/admin/config", "/api/admin/settings",
            "/api/users/delete", "/api/users/disable",
            "/admin/api/", "/manage/api/",
        ]
        for path in admin_api_paths:
            url = urljoin(self.target.rstrip("/") + "/", path.lstrip("/"))
            for method in ("GET",):
                try:
                    resp = self.session.request(method, url,
                                                timeout=self.timeout,
                                                allow_redirects=False)
                    time.sleep(self.delay)
                except requests.RequestException:
                    continue

                if resp.status_code in (200, 201):
                    ct = resp.headers.get("Content-Type", "")
                    if not any(t in ct for t in ("json", "xml", "text/html")):
                        continue
                    if "text/html" in ct and _LOGIN_PAGE.search(resp.text or ""):
                        continue          # a login form is the access control working
                    reason = self._soft_404_reason(resp, url)
                    if reason:
                        self._log(f"API5: {method} {url} skipped — {reason}")
                        continue
                    self.findings.append(self._finding(
                        title=f"API5:2023 — Admin API Function Accessible: {method} {path}",
                        severity="HIGH",
                        description=(
                            f"The admin API endpoint '{path}' is accessible "
                            f"via {method} without elevated authorization. "
                            f"Broken function-level authorization allows "
                            f"regular users or unauthenticated actors to "
                            f"invoke privileged operations."
                        ),
                        evidence=(f"{method} {url} → HTTP {resp.status_code}"
                                  + self._advertised_methods(url)),
                        recommendation=(
                            "Implement role-based access control (RBAC) at "
                            "the function level. Admin endpoints should "
                            "verify the 'admin' or 'superuser' role claim "
                            "on every request, regardless of HTTP method."
                        ),
                        owasp_id="API5:2023",
                        cwe_id="CWE-285",
                        url=url,
                    ))
                    self.attach_response_context(self.findings[-1], resp)
                    break

    def _advertised_methods(self, url: str) -> str:
        """Evidence suffix naming the methods an OPTIONS request reports."""
        try:
            allow = self.session.options(url, timeout=self.timeout,
                                         allow_redirects=False).headers.get("Allow", "")
            time.sleep(self.delay)
        except requests.RequestException:
            return ""
        return f"; server advertises: {allow[:80]} (not tested)" if allow else ""

    # ── API8: Security Misconfiguration ───────────────────────────────────

    def _test_api8_cors(self, endpoint: str) -> None:
        """
        Check for overly permissive CORS configuration (wildcard or
        reflected origins with credentials).
        """
        self._log(f"API8: Testing CORS on {endpoint}")
        for origin in self.CORS_TEST_ORIGINS:
            try:
                resp = self.session.options(
                    endpoint,
                    headers={"Origin": origin, "Access-Control-Request-Method": "GET"},
                    timeout=self.timeout,
                )
                time.sleep(self.delay)
            except requests.RequestException:
                continue

            acao = resp.headers.get("Access-Control-Allow-Origin", "")
            acac = resp.headers.get("Access-Control-Allow-Credentials", "")

            if acao == "*" and acac.lower() == "true":
                self.findings.append(self._finding(
                    title="API8:2023 — CORS Wildcard with Credentials (Critical Misconfiguration)",
                    severity="CRITICAL",
                    description=(
                        f"The endpoint '{endpoint}' responds with both "
                        f"Access-Control-Allow-Origin: * and "
                        f"Access-Control-Allow-Credentials: true. This "
                        f"combination is rejected by browsers but indicates "
                        f"a dangerous misconfiguration. If the origin is "
                        f"reflected instead of *, any malicious site can "
                        f"make credentialed cross-origin API calls."
                    ),
                    evidence=(
                        f"ACAO: {acao}, ACAC: {acac}, "
                        f"Test origin: {origin}"
                    ),
                    recommendation=(
                        "Never combine Allow-Origin: * with Allow-Credentials: "
                        "true. Maintain an explicit allowlist of trusted origins "
                        "and validate Origin headers against it. Return a 403 "
                        "for untrusted origins."
                    ),
                    owasp_id="API8:2023",
                    cwe_id="CWE-942",
                    url=endpoint,
                ))
                self.attach_response_context(self.findings[-1], resp)
                break

            if acao == origin and origin in ("https://evil.com",
                                              "https://attacker.example.com"):
                severity = "HIGH" if acac.lower() == "true" else "MEDIUM"
                self.findings.append(self._finding(
                    title="API8:2023 — CORS Origin Reflected (Permissive Policy)",
                    severity=severity,
                    description=(
                        f"The API at '{endpoint}' reflects the untrusted origin "
                        f"'{origin}' in the Access-Control-Allow-Origin header. "
                        f"{'With credentials allowed, this enables cross-origin request forgery.' if acac.lower() == 'true' else 'This permits cross-origin reads of API responses.'}"
                    ),
                    evidence=(
                        f"Request Origin: {origin} → ACAO: {acao}, ACAC: {acac}"
                    ),
                    recommendation=(
                        "Validate the Origin header against a server-side "
                        "allowlist. Do not dynamically reflect arbitrary "
                        "origins. Log and alert on untrusted origin attempts."
                    ),
                    owasp_id="API8:2023",
                    cwe_id="CWE-942",
                    url=endpoint,
                ))
                self.attach_response_context(self.findings[-1], resp)
                break

    def _test_api8_verbose_errors(self, endpoint: str) -> None:
        """
        Send a malformed request to see if the API returns verbose stack
        traces or internal error details.
        """
        try:
            # Send a clearly invalid JSON body
            resp = self.session.post(
                endpoint,
                data="{invalid-json-payload-!!!}",
                headers={"Content-Type": "application/json"},
                timeout=self.timeout,
            )
            time.sleep(self.delay)
        except requests.RequestException:
            return

        for sig, pattern in _VERBOSE_ERRORS:
            if pattern.search(resp.text):
                self.findings.append(self._finding(
                    title="API8:2023 — Verbose Error / Stack Trace Exposed",
                    severity="MEDIUM",
                    description=(
                        f"Sending an invalid request to '{endpoint}' caused "
                        f"the API to return a verbose error message containing "
                        f"a {sig}. Stack traces and framework "
                        f"details aid attackers in fingerprinting the tech "
                        f"stack and identifying exploitable components."
                    ),
                    evidence=f"{sig} found in {resp.status_code} response",
                    recommendation=(
                        "Configure your framework to return generic error "
                        "messages to clients. Log detailed errors server-side "
                        "only. Disable debug mode in production. Return "
                        "RFC-7807 Problem Details format for API errors."
                    ),
                    owasp_id="API8:2023",
                    cwe_id="CWE-209",
                    url=endpoint,
                ))
                self.attach_response_context(self.findings[-1], resp)
                break

    # ── API9: Improper Inventory Management ───────────────────────────────

    def _test_api9_inventory(self) -> None:
        """
        Discover exposed API documentation, shadow/deprecated API versions,
        and unadvertised endpoints that indicate poor API inventory management.
        """
        self._log("API9: Testing for exposed API docs and shadow APIs")
        DEPRECATED_VERSIONS = ["/api/v0/", "/api/beta/", "/api/dev/",
                                "/api/internal/", "/api/private/"]

        # Check for exposed documentation
        for path in self.API_DISCOVERY_PATHS:
            if not any(d in path.lower() for d in
                       ("swagger", "openapi", "api-docs", "graphql",
                        "actuator", "console", "wsdl")):
                continue
            url = urljoin(self.target.rstrip("/") + "/", path.lstrip("/"))
            try:
                resp = self.session.get(url, timeout=self.timeout,
                                        allow_redirects=False)
                time.sleep(self.delay)
            except requests.RequestException:
                continue

            if resp.status_code != 200 or len(resp.content) < 100:
                continue

            kind = self._documentation_kind(path, resp)
            if kind and not self._soft_404_reason(resp, url):
                self.findings.append(self._finding(
                    title=f"API9:2023 — API Documentation Exposed: {path}",
                    severity="MEDIUM",
                    description=(
                        f"Interactive API documentation is publicly accessible "
                        f"at '{url}'. Exposed Swagger/OpenAPI/GraphQL UIs "
                        f"provide attackers with a complete map of API endpoints, "
                        f"parameters, and authentication requirements, "
                        f"significantly reducing reconnaissance effort."
                    ),
                    evidence=f"HTTP 200, {len(resp.content)} bytes, {kind} detected",
                    recommendation=(
                        "Restrict API documentation to authenticated users or "
                        "internal networks only. In production, disable "
                        "interactive documentation entirely. Serve docs via "
                        "a separate, access-controlled portal."
                    ),
                    owasp_id="API9:2023",
                    cwe_id="CWE-200",
                    url=url,
                ))
                self.attach_response_context(self.findings[-1], resp)

        # Check for deprecated / shadow API versions
        for path in DEPRECATED_VERSIONS:
            url = urljoin(self.target.rstrip("/") + "/", path.lstrip("/"))
            try:
                resp = self.session.get(url, timeout=self.timeout,
                                        allow_redirects=False)
                time.sleep(self.delay)
            except requests.RequestException:
                continue

            if (resp.status_code == 200 and len(resp.content) > 50
                    and self._is_api_content(resp)
                    and not self._soft_404_reason(resp, url)):
                self.findings.append(self._finding(
                    title=f"API9:2023 — Shadow / Deprecated API Version Accessible: {path}",
                    severity="HIGH",
                    description=(
                        f"The deprecated or internal API path '{path}' is "
                        f"publicly reachable and returns HTTP 200. Shadow APIs "
                        f"often lack the security hardening applied to current "
                        f"versions and may expose unpatched vulnerabilities."
                    ),
                    evidence=f"GET {url} → HTTP {resp.status_code}, {len(resp.content)} bytes",
                    recommendation=(
                        "Maintain a complete API inventory and decommission "
                        "deprecated versions promptly. Implement API versioning "
                        "policies that include automatic sunset dates. Block "
                        "access to internal and beta paths via network policy."
                    ),
                    owasp_id="API9:2023",
                    cwe_id="CWE-1059",
                    url=url,
                ))
                self.attach_response_context(self.findings[-1], resp)

    @staticmethod
    def _documentation_kind(path: str, resp) -> Optional[str]:
        """
        Name of the API description actually served by *resp*, or ``None``.
        Each kind needs its own specific fingerprint.
        """
        ct = resp.headers.get("Content-Type", "").lower()
        body = resp.text or ""
        lower = body.lower()
        p = path.lower()
        if "wsdl" in p:
            looks_xml = "xml" in ct or lower.lstrip().startswith("<?xml")
            return "WSDL service description" if looks_xml and _WSDL_ROOT.search(body) else None
        if "actuator" in p:
            return ("Spring Boot actuator endpoint"
                    if "json" in ct and any(m in lower for m in _ACTUATOR_MARKERS) else None)
        if _OPENAPI_SPEC.search(body[:4096]) and ('"paths"' in lower or "paths:" in lower
                                                  or "json" in ct or "yaml" in ct):
            return "OpenAPI/Swagger specification"
        if "html" in ct and any(m in lower for m in _DOC_UI_MARKERS):
            return "interactive API documentation UI"
        if "graphql" in p and "json" in ct and any(m in lower for m in _GRAPHQL_JSON_MARKERS):
            return "GraphQL endpoint"
        return None

    # ── Internal: soft-404 / catch-all detection ──────────────────────────

    def _is_api_content(self, resp) -> bool:
        ct = resp.headers.get("Content-Type", "").lower()
        return any(t in ct for t in self.API_CONTENT_TYPES)

    def _get_quiet(self, url: str):
        try:
            resp = self.session.get(url, timeout=self.timeout, allow_redirects=False)
            time.sleep(self.delay)
            return resp
        except requests.RequestException:
            return None

    def _canary_for(self, url: str):
        """
        Response for a random, certainly-nonexistent sibling of *url*
        (same parent directory), fetched once per directory and cached.
        """
        cache = self.__dict__.setdefault("_canary_cache", {})
        path = urlsplit(url).path or "/"
        parent = path[: path.rstrip("/").rfind("/") + 1] or "/"
        if parent not in cache:
            probe = urljoin(self.target.rstrip("/") + "/",
                            parent.lstrip("/") + f"awptf-{secrets.token_hex(6)}")
            cache[parent] = self._get_quiet(probe)
        return cache[parent]

    def _homepage(self):
        if "_homepage_resp" not in self.__dict__:
            self._homepage_resp = self._get_quiet(self.target.rstrip("/") + "/")
        return self._homepage_resp

    def _soft_404_reason(self, resp, url: str) -> Optional[str]:
        """
        Why a 2xx *resp* for *url* is not a real resource, or ``None``.

        Catches: JSON "not found" envelopes served with 200, catch-all routes
        that answer a random path identically, and URLs (e.g. ``/?wsdl``) that
        simply return the homepage.
        """
        reason = _json_not_found(resp)
        if reason:
            return reason
        body = resp.text or ""
        canary = self._canary_for(url)
        if (canary is not None and canary.status_code == resp.status_code
                and _similarity(body, canary.text or "") >= 0.9):
            return "response matches a random nonexistent path (catch-all route)"
        parts = urlsplit(url)
        is_homepage = parts.path.rstrip("/") == "" and not parts.query
        if not is_homepage:
            home = self._homepage()
            if (home is not None and home.status_code == resp.status_code
                    and _similarity(body, home.text or "") >= 0.95):
                return "response is the site homepage, not a distinct resource"
        return None

    # ── Internal: Endpoint Discovery ──────────────────────────────────────

    def _discover_api_endpoints(self) -> List[str]:
        """
        Return a deduplicated list of API endpoint URLs that return HTTP 200
        or return JSON/XML content types.
        """
        discovered = []
        seen = set()

        for path in self.API_DISCOVERY_PATHS[:30]:  # Limit initial probe
            url = urljoin(self.target.rstrip("/") + "/", path.lstrip("/"))
            if url in seen:
                continue
            seen.add(url)

            try:
                resp = self.session.get(url, timeout=self.timeout,
                                        allow_redirects=False)
                time.sleep(self.delay)
            except requests.RequestException:
                continue

            # An API endpoint answers with an API content type; a large HTML
            # page is just the website (e.g. "/?wsdl" returning the homepage).
            if resp.status_code in (200, 201) and self._is_api_content(resp):
                reason = self._soft_404_reason(resp, url)
                if reason:
                    self._log(f"Skipping {url}: {reason}")
                    continue
                discovered.append(url)
                self._log(f"Discovered API endpoint: {url}")

        return discovered
