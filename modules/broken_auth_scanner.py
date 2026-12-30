"""
broken_auth_scanner.py — Broken Authentication Scanner (OWASP A07:2021)

Tests for:
- Default credentials on admin/login endpoints
- Weak session token entropy (short / predictable tokens)
- Missing account lockout (brute-force protection)
- Password reset tokens exposed in URLs
- JWT issues (unsigned tokens, weak HMAC secrets, missing expiry)
"""
import base64
import hashlib
import hmac
import json
import math
import re
import time
from typing import List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup
from .scanner_base import ScannerBase, fill_form
from utils.config import load_config
from utils.payload_loader import load_payload_lines


class BrokenAuthScanner(ScannerBase):
    """
    OWASP A07:2021 — Identification and Authentication Failures

    Detects authentication weaknesses without performing destructive
    or account-locking operations. All probes use known-safe test
    credential sets and non-destructive observation techniques.
    """

    # ── Login Endpoint Discovery ──────────────────────────────────────────
    LOGIN_PATHS = [
        "/login", "/signin", "/sign-in", "/auth", "/authenticate",
        "/admin/login", "/admin/signin", "/wp-login.php",
        "/user/login", "/account/login", "/session/new",
        "/api/login", "/api/v1/login", "/api/auth",
        "/api/v1/auth", "/api/v1/token", "/api/token",
        "/api/v1/sessions", "/api/sessions",
        "/oauth/token", "/connect/token",
    ]

    # ── Default Credentials ───────────────────────────────────────────────
    # Industry-standard default cred lists used in authorised assessments.
    DEFAULT_CREDENTIALS = [
        ("admin",         "admin"),
        ("admin",         "password"),
        ("admin",         "admin123"),
        ("admin",         "Password1"),
        ("admin",         "12345"),
        ("root",          "root"),
        ("root",          "toor"),
        ("administrator", "administrator"),
        ("administrator", "password"),
        ("test",          "test"),
        ("guest",         "guest"),
        ("demo",          "demo"),
        ("user",          "user"),
        ("manager",       "manager"),
        ("support",       "support"),
    ]

    # ── Extra credentials from data/auth.txt (Phase 8, §L.2) ──────────────
    # Append-only extension: DEFAULT_CREDENTIALS stays authoritative; the
    # ``user:pass`` rows of the data file are appended after it (de-duplicated)
    # and the number of attempts per login URL is bounded.
    EXTRA_CREDENTIALS_FILE = "auth"
    MAX_EXTRA_CREDENTIALS = 50
    # Credential pairs tried per discovered login URL. Kept deliberately LOW:
    # a higher value can lock real user accounts on sites that enforce account
    # lockout. Configurable via ``auth.max_credential_tests`` in config.yaml —
    # only raise it against systems you control, or with explicit authorization
    # that accepts the lockout risk.
    MAX_CREDENTIAL_TESTS = 8             # default merged pairs tried per login URL

    @classmethod
    def default_credentials(cls) -> List[Tuple[str, str]]:
        """``DEFAULT_CREDENTIALS`` plus the ``user:pass`` rows of data/auth.txt (§L.2).

        A row without ``:`` is skipped; the pair is split on the first ``:`` so an
        empty password stays ``""``; duplicate pairs are dropped. A missing or
        empty data file leaves the hardcoded list unchanged.
        """
        credentials: List[Tuple[str, str]] = list(cls.DEFAULT_CREDENTIALS)
        seen = set(credentials)
        for line in load_payload_lines(cls.EXTRA_CREDENTIALS_FILE,
                                       cap=cls.MAX_EXTRA_CREDENTIALS):
            if ":" not in line:
                continue
            username, _, password = line.partition(":")
            pair = (username.strip(), password.strip())
            if not pair[0] or pair in seen:
                continue
            seen.add(pair)
            credentials.append(pair)
        return credentials

    def _max_credential_tests(self) -> int:
        """Per-login credential-attempt cap, from ``auth.max_credential_tests``.

        Reads config.yaml (``auth.max_credential_tests``) and falls back to the
        class default :data:`MAX_CREDENTIAL_TESTS`. The default is kept low on
        purpose: a high value can lock real user accounts on sites that enforce
        account lockout. A missing, non-numeric or negative value falls back to
        the default; ``0`` disables the default-credential attempts entirely.
        """
        raw = load_config().get("auth.max_credential_tests", self.MAX_CREDENTIAL_TESTS)
        if isinstance(raw, bool):
            return self.MAX_CREDENTIAL_TESTS
        try:
            value = int(raw)
        except (TypeError, ValueError):
            return self.MAX_CREDENTIAL_TESTS
        return value if value >= 0 else self.MAX_CREDENTIAL_TESTS

    # ── JWT Vulnerability Signatures ──────────────────────────────────────
    JWT_PATTERN = re.compile(
        r"eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*"
    )

    # Tried offline against a token the scan already holds; nothing is sent.
    WEAK_JWT_SECRETS = [
        "secret", "password", "123456", "test", "key", "jwt",
        "change_me", "your_jwt_secret", "mysecret",
    ]
    _JWT_HASHES = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}

    SESSION_COOKIE = re.compile(r"sess|(?:^|[_-])sid(?:$|[_-])|auth|token", re.I)
    MIN_TOKEN_BITS = 64         # OWASP Session Management Cheat Sheet minimum

    LOGGED_IN = re.compile(r"\b(?:log ?out|sign ?out|log ?off|my account)\b", re.I)

    def scan(self) -> List[dict]:
        """Run all broken-auth checks."""
        login_url = self._find_login_url()
        if login_url:
            self._test_default_credentials(login_url)
            self._test_account_lockout(login_url)
        self._check_session_tokens()
        self._check_password_reset()
        return self.findings

    # ── Login Discovery ───────────────────────────────────────────────────

    def _find_login_url(self) -> Optional[str]:
        """Return the first login URL that returns HTTP 200."""
        for path in self.LOGIN_PATHS:
            url = urljoin(self.target.rstrip("/") + "/", path.lstrip("/"))
            try:
                resp = self.session.get(url, timeout=self.timeout,
                                        allow_redirects=True)
                time.sleep(self.delay)
                if resp.status_code == 200 and len(resp.content) > 200:
                    body_lower = resp.text.lower()
                    if any(k in body_lower for k in
                           ("password", "username", "email", "sign in",
                            "log in", "login")):
                        self._log(f"Found login endpoint: {url}")
                        return url
            except requests.RequestException:
                continue
        return None

    # ── Default Credentials ───────────────────────────────────────────────

    def _login_attempt(self, login_url: str, username: str, password: str):
        """
        Submit one login the way a browser would, in a session of its own.

        The page's own form supplies the field names, the action and any hidden
        value (anti-CSRF token). Endpoints without a password form get the
        conventional ``username`` / ``password`` / ``email`` fields.
        """
        from core.scanner_engine import clone_session
        session = clone_session(self.session)
        session.cookies.clear()         # an existing login would look like a success

        action = login_url
        data = {"username": username, "password": password, "email": username}
        try:
            page = session.get(login_url, timeout=self.timeout)
            time.sleep(self.delay)
            for form in BeautifulSoup(page.text, "html.parser").find_all("form"):
                inputs = [{"name": i.get("name", ""), "type": (i.get("type") or "text").lower(),
                           "value": i.get("value", "")} for i in form.find_all("input")]
                if not any(i["type"] == "password" and i["name"] for i in inputs):
                    continue
                target = urljoin(page.url, form.get("action") or "")
                if urlparse(target).netloc != urlparse(self.target).netloc:
                    break               # never post credentials to another host
                action = target
                data = fill_form(inputs, username)
                data.update({i["name"]: password for i in inputs
                             if i["type"] == "password" and i["name"]})
                break
        except requests.RequestException:
            pass
        return session.post(action, data=data, timeout=self.timeout, allow_redirects=True)

    def _test_default_credentials(self, login_url: str) -> None:
        """
        Attempt a small set of industry-known default credentials.
        Stops immediately on first success to avoid lockout.
        """
        self._log(f"A07: Testing default credentials on {login_url}")
        # Failed login for comparison
        try:
            failed = self._login_attempt(login_url, "definitely_invalid_user_xyz",
                                         "definitely_invalid_password_xyz")
            time.sleep(self.delay)
        except requests.RequestException:
            return
        if self.LOGGED_IN.search(failed.text):
            return      # even a failed login shows "log out": success is not observable

        for username, password in self.default_credentials()[: self._max_credential_tests()]:
            try:
                resp = self._login_attempt(login_url, username, password)
                time.sleep(self.delay)
            except requests.RequestException:
                continue

            if resp.status_code >= 400 or re.search(
                    r"""type\s*=\s*["']?password""", resp.text, re.I):
                continue                                    # still the login form
            # Proof: a log-out control that the failed login did not show. A landing
            # page different from the failed login's is only an indicator.
            logged_in = bool(self.LOGGED_IN.search(resp.text))
            if not logged_in and urlparse(resp.url).path == urlparse(failed.url).path:
                continue

            finding = self._finding(
                title=(f"Default Credentials Accepted: '{username}' / '{password}'" if logged_in
                       else f"Possible Default Credentials: '{username}' / '{password}'"),
                severity="CRITICAL" if logged_in else "MEDIUM",
                description=(
                    f"The login endpoint '{login_url}' "
                    f"{'accepted' if logged_in else 'reacted differently to'} the "
                    f"default credential pair '{username}' / '{password}'. "
                    f"Default credentials are the first thing attackers "
                    f"try and provide immediate access to the application."
                ),
                evidence=(
                    f"POST {login_url} with {username}/{password} → "
                    f"HTTP {resp.status_code}, landed on {resp.url}; "
                    + ("log-out control present, absent after a failed login" if logged_in
                       else f"a failed login lands on {failed.url}")
                ),
                recommendation=(
                    "Force all default credentials to be changed on first "
                    "login. Remove or disable default accounts in production. "
                    "Implement a strong password policy and MFA for all "
                    "privileged accounts."
                ),
                owasp_id="A07:2021",
                cwe_id="CWE-521",
                url=login_url,
                parameter="username/password",
                payload=f"{username}/{password}",
            )
            if not logged_in:
                finding["verification_status"] = "suspected"
                finding["verification_reason"] = (
                    "Different landing page than a failed login; no logged-in marker seen")
            self.findings.append(finding)
            self.attach_response_context(finding, resp)
            return  # Stop after first hit

    # ── Account Lockout ────────────────────────────────────────────────────

    def _test_account_lockout(self, login_url: str) -> None:
        """
        Send several failed login attempts and check whether the server
        returns a 429, 403, or lockout message after repeated failures.
        A consistent 200 or 401 indicates no lockout policy.
        """
        self._log(f"A07: Testing account lockout policy on {login_url}")
        ATTEMPTS = 6
        got_lockout = False
        last_status  = None

        for i in range(ATTEMPTS):
            try:
                resp = self._login_attempt(login_url, "lockout_test_user@example.com",
                                           f"WrongPassword{i}!")
                last_status = resp.status_code
                body_lower  = resp.text.lower()
                time.sleep(max(self.delay, 0.3))
            except requests.RequestException:
                return

            if (resp.status_code in (429, 423, 403)
                    or any(k in body_lower for k in
                           ("account locked", "too many attempts",
                            "temporarily blocked", "try again later",
                            "locked out"))):
                got_lockout = True
                break

        if not got_lockout and last_status in (200, 401):
            self.findings.append(self._finding(
                title="No Account Lockout / Rate Limiting on Login Endpoint",
                severity="HIGH",
                description=(
                    f"Sending {ATTEMPTS} consecutive failed login attempts to "
                    f"'{login_url}' did not trigger account lockout, a 429 "
                    f"response, or any lockout message. The endpoint is "
                    f"vulnerable to password brute-forcing and credential "
                    f"stuffing attacks."
                ),
                evidence=(
                    f"{ATTEMPTS} failed attempts; final status: HTTP {last_status}; "
                    f"no lockout signal received"
                ),
                recommendation=(
                    "Implement account lockout after 5–10 failed attempts "
                    "with exponential back-off. Return HTTP 429 with a "
                    "Retry-After header. Use CAPTCHA or device fingerprinting "
                    "for suspicious patterns. Log and alert on repeated "
                    "authentication failures."
                ),
                owasp_id="A07:2021",
                cwe_id="CWE-307",
                url=login_url,
            ))
            self.attach_response_context(self.findings[-1], resp)

    # ── Session Token Analysis ─────────────────────────────────────────────

    def _check_session_tokens(self) -> None:
        """
        Examine cookies set during authentication for weak token entropy
        and JWT-specific misconfigurations.
        """
        self._log("A07: Analysing session token entropy and JWT security")
        try:
            resp = self.session.get(self.target, timeout=self.timeout)
            time.sleep(self.delay)
        except requests.RequestException:
            return

        # Check all cookie values for JWTs
        all_cookie_vals = [c.value for c in self.session.cookies]
        # Also check response headers
        header_vals = [v for k, v in resp.headers.items()
                       if "token" in k.lower() or "auth" in k.lower()]

        candidates = all_cookie_vals + header_vals
        for val in candidates:
            if self.JWT_PATTERN.match(val or ""):
                self._analyse_jwt(val, resp.url)

        # Only cookies the server just issued: a value the operator passed with
        # --cookie says nothing about how the application generates tokens.
        for cookie in resp.cookies:
            self._check_token_entropy(cookie.name, cookie.value or "", resp.url)

    def _check_token_entropy(self, name: str, value: str, source_url: str) -> None:
        """Flag a session-like cookie too short to be unguessable. The estimate is
        an upper bound (length x log2 of the alphabet seen), so it never
        overstates the weakness; the value itself is not recorded."""
        lowered = name.lower()
        if (not value or not self.SESSION_COOKIE.search(name)
                or "csrf" in lowered or "xsrf" in lowered):
            return
        alphabet = sum(size for size, rx in ((10, r"[0-9]"), (26, r"[a-z]"),
                                             (26, r"[A-Z]"), (4, r"[^0-9A-Za-z]"))
                       if re.search(rx, value))
        bits = len(value) * math.log2(alphabet)
        if bits >= self.MIN_TOKEN_BITS:
            return
        self.findings.append(self._finding(
            title=f"Weak Session Token Entropy — Cookie '{name}'",
            severity="MEDIUM",
            description=(
                f"The cookie '{name}' looks like a session identifier but carries at "
                f"most {bits:.0f} bits of entropy (minimum: {self.MIN_TOKEN_BITS}). Short "
                f"or predictable identifiers can be guessed."
            ),
            evidence=f"Cookie '{name}': {len(value)} characters, at most {bits:.0f} bits",
            recommendation=(
                "Generate session identifiers with a cryptographically secure random "
                "generator (128 bits or more), preferably the framework's own."
            ),
            owasp_id="A07:2021",
            cwe_id="CWE-331",
            url=source_url,
        ))

    def _analyse_jwt(self, token: str, source_url: str) -> None:
        """Inspect a JWT: unsigned, signed with a common secret, or without expiry."""
        try:
            parts = token.split(".")
            if len(parts) != 3:
                return

            # Decode header (no signature verification — we're just inspecting)
            header_b64  = parts[0] + "=" * (-len(parts[0]) % 4)
            payload_b64 = parts[1] + "=" * (-len(parts[1]) % 4)

            header  = json.loads(base64.urlsafe_b64decode(header_b64))
            payload = json.loads(base64.urlsafe_b64decode(payload_b64))
            if not isinstance(header, dict) or not isinstance(payload, dict):
                return
        except Exception:
            return

        alg = str(header.get("alg") or "")

        # None algorithm attack
        if alg.lower() in ("none", "null", ""):
            self.findings.append(self._finding(
                title="Unsigned JWT in Use (alg 'none')",
                severity="CRITICAL",
                description=(
                    f"A JWT token with algorithm 'none' was observed at "
                    f"'{source_url}'. If the server accepts it, "
                    f"any attacker can forge arbitrary claims without knowing "
                    f"a signing secret. Acceptance was not tested."
                ),
                evidence=f"JWT header: {header}",
                recommendation=(
                    "Reject JWTs with alg=none. Enforce an explicit allowlist "
                    "of permitted algorithms (RS256 or ES256 preferred). "
                    "Never trust the algorithm from the token header — "
                    "use the expected algorithm from your server configuration."
                ),
                owasp_id="A07:2021",
                cwe_id="CWE-347",
                url=source_url,
            ))

        # Symmetric signature: try common secrets offline
        if alg.upper() in self._JWT_HASHES:
            signed = f"{parts[0]}.{parts[1]}".encode()
            for secret in self.WEAK_JWT_SECRETS:
                digest = hmac.new(secret.encode(), signed, self._JWT_HASHES[alg.upper()]).digest()
                expected = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
                if hmac.compare_digest(expected.encode(), parts[2].rstrip("=").encode()):
                    self.findings.append(self._finding(
                        title="JWT Signed With a Common Weak Secret",
                        severity="CRITICAL",
                        description=(
                            f"The {alg} signature of a JWT observed at '{source_url}' was "
                            f"reproduced offline with a secret from a short list of common "
                            f"values. Anyone can forge valid tokens for any user."
                        ),
                        evidence=(f"JWT header: {header}; signature matches a "
                                  f"{len(secret)}-character common secret"),
                        recommendation=(
                            "Rotate the signing secret now, use at least 256 random bits, "
                            "and invalidate all tokens issued with the old secret."
                        ),
                        owasp_id="A07:2021",
                        cwe_id="CWE-1391",
                        url=source_url,
                    ))
                    self.findings[-1]["verification_status"] = "confirmed"
                    self.findings[-1]["verification_reason"] = (
                        "Token signature reproduced offline with a common secret")
                    break
            self.findings.append(self._finding(
                title=f"JWT Uses a Symmetric Algorithm ({alg.upper()})",
                severity="INFORMATIONAL",
                description=(
                    f"The JWT uses the symmetric algorithm '{alg}'. If the "
                    f"server also supports asymmetric algorithms and the "
                    f"public key is accessible, an attacker may perform an "
                    f"RS256→HS256 algorithm confusion attack to forge tokens."
                ),
                evidence=f"JWT header alg: {alg}",
                recommendation=(
                    "Prefer asymmetric algorithms (RS256, ES256) for JWTs "
                    "shared between services. If HS256 is required, use a "
                    "cryptographically random secret of at least 256 bits. "
                    "Explicitly reject RS/EC algorithms when HS is expected."
                ),
                owasp_id="A07:2021",
                cwe_id="CWE-347",
                url=source_url,
            ))

        # Missing expiry claim
        if "exp" not in payload:
            self.findings.append(self._finding(
                title="JWT Missing 'exp' Claim — Token Never Expires",
                severity="HIGH",
                description=(
                    "The JWT does not contain an 'exp' (expiration) claim. "
                    "Without an expiry, a stolen token remains valid "
                    "indefinitely and cannot be invalidated by the server "
                    "without maintaining a denylist."
                ),
                evidence=f"JWT payload keys: {list(payload.keys())}",
                recommendation=(
                    "Always include an 'exp' claim. Short-lived access "
                    "tokens (15–60 minutes) with refresh token rotation "
                    "are the recommended pattern. Implement server-side "
                    "token revocation for high-privilege operations."
                ),
                owasp_id="A07:2021",
                cwe_id="CWE-613",
                url=source_url,
            ))

    # ── Password Reset ─────────────────────────────────────────────────────

    def _check_password_reset(self) -> None:
        """
        Check password reset endpoints for token exposure in URL or
        responses, and missing expiry / rate limiting.
        """
        RESET_PATHS = [
            "/forgot-password", "/forgot_password", "/reset-password",
            "/reset_password", "/password/reset", "/password/forgot",
            "/api/v1/password/reset", "/api/password/forgot",
            "/account/forgot", "/user/forgot-password",
        ]
        for path in RESET_PATHS:
            url = urljoin(self.target.rstrip("/") + "/", path.lstrip("/"))
            try:
                resp = self.session.get(url, timeout=self.timeout,
                                        allow_redirects=True)
                time.sleep(self.delay)
            except requests.RequestException:
                continue

            if resp.status_code != 200:
                continue

            body_lower = resp.text.lower()
            if not any(k in body_lower for k in
                       ("password", "email", "reset", "forgot")):
                continue

            # Check if the reset token would be sent in URL (common mistake)
            if "token=" in resp.url or "reset_token=" in resp.url:
                self.findings.append(self._finding(
                    title="Password Reset Token Exposed in URL",
                    severity="HIGH",
                    description=(
                        f"The password reset flow at '{url}' appears to "
                        f"include the reset token in the URL query string. "
                        f"Tokens in URLs are logged by web servers, proxies, "
                        f"and browser history, and leak via the Referer header "
                        f"to third-party resources."
                    ),
                    evidence=f"Token parameter found in URL: {resp.url[:200]}",
                    recommendation=(
                        "Deliver password reset tokens via the POST body or "
                        "embed them in a path segment only used once. Set a "
                        "short expiry (15 minutes). Invalidate the token "
                        "immediately after use and after any new reset request."
                    ),
                    owasp_id="A07:2021",
                    cwe_id="CWE-640",
                    url=url,
                ))
                self.attach_response_context(self.findings[-1], resp)
