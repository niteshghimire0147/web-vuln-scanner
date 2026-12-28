"""
ssrf_scanner.py — Server-Side Request Forgery Scanner (OWASP A10:2021)

Tests for SSRF vulnerabilities by injecting internal/loopback addresses
into URL-like parameters and observing response differences.

All probes target safe, non-destructive destinations:
- Loopback (127.0.0.1) and link-local (169.254.x.x)
- Well-known cloud metadata endpoints (read-only)
- IPv6 loopback
"""
import html
import re
import secrets
import time
from typing import List, Optional
from urllib.parse import urlparse, parse_qs, quote, urlencode

import requests
from .scanner_base import ScannerBase


def _without_echo(body: str, probe: str) -> str:
    """*body* with every reflection of *probe* removed."""
    forms = {probe, html.escape(probe), quote(probe, safe=""), quote(probe),
             probe.replace("/", "\\/")}
    for form in sorted(forms, key=len, reverse=True):
        body = body.replace(form, "")
    return body


class SSRFScanner(ScannerBase):
    """
    OWASP A10:2021 — Server-Side Request Forgery (SSRF)

    Detects parameter values that may trigger the server to issue internal
    HTTP requests, potentially exposing cloud metadata, internal services,
    or enabling port scanning.
    """

    # Parameters commonly used to hold URLs or hostnames
    URL_PARAMS = [
        "url", "uri", "link", "src", "href", "source",
        "redirect", "return", "next", "to", "target",
        "path", "fetch", "load", "proxy", "request",
        "callback", "webhook", "endpoint", "host",
        "image", "img", "logo", "avatar", "file",
        "feed", "rss", "xml", "data",
    ]

    # Safe SSRF probe targets — all either loopback or well-known cloud metadata
    SSRF_PROBES = [
        # Loopback probes — server should not echo these back as live content
        "http://127.0.0.1/",
        "http://127.0.0.1:22/",        # SSH port
        "http://127.0.0.1:8080/",
        "http://localhost/",
        "http://[::1]/",               # IPv6 loopback
        # Cloud metadata endpoints (read-only, industry standard SSRF test targets)
        "http://169.254.169.254/latest/meta-data/",           # AWS IMDSv1
        "http://169.254.169.254/computeMetadata/v1/",         # GCP
        "http://169.254.169.254/metadata/instance",           # Azure
        "http://metadata.google.internal/computeMetadata/v1/",
        # DNS rebinding indicator
        "http://0.0.0.0/",
    ]

    # Content only an internal resource returns. Fragments of the probe URLs
    # themselves ("meta-data/", "computeMetadata", "iam/") are deliberately absent:
    # a page that merely echoes its input would match them.
    SSRF_SIGNATURES = [
        ("AWS instance metadata", re.compile(
            r"\b(?:ami-id|instance-id|local-ipv4|security-credentials)\b", re.I)),
        ("AWS credentials", re.compile(r'"(?:SecretAccessKey|AccessKeyId)"\s*:')),
        ("GCP metadata", re.compile(r"Missing required header.{0,12}Metadata-Flavor"
                                    r"|^instance/\s*\n(?:.*\n)?project/", re.I | re.M)),
        ("Azure metadata", re.compile(r'"(?:subscriptionId|resourceGroupName)"\s*:')),
        ("passwd file", re.compile(r"\broot:[^:\s]*:0:0:")),
        ("SSH banner", re.compile(r"\bSSH-2\.0-")),
        ("Redis INFO", re.compile(r"\b(?:redis_version|rdb_version):")),
        ("MongoDB HTTP notice", re.compile(r"trying to access MongoDB over HTTP", re.I)),
    ]
    # The server tried to connect somewhere: an indicator, not internal content.
    FETCH_ERRORS = re.compile(
        r"connection refused|ECONNREFUSED|failed to open stream|no route to host", re.I)

    # Headers that SSRF probes may accept
    SSRF_HEADERS = [
        "X-Forwarded-For",
        "X-Real-IP",
        "X-Originating-IP",
        "X-Remote-IP",
        "X-Remote-Addr",
        "X-Custom-IP-Authorization",
    ]

    def scan(self) -> List[dict]:
        """Scan the base target URL for SSRF-prone parameters."""
        parsed = urlparse(self.target)
        qs = parse_qs(parsed.query)
        for param, values in qs.items():
            if param.lower() in self.URL_PARAMS:
                self._probe_param(self.target, param, values[0])
        self._check_header_ssrf()
        return self.findings

    def scan_url_params(self, url_params: List[dict]) -> List[dict]:
        """Test all crawled URL parameters."""
        seen = set()
        for param_info in url_params:
            url = param_info.get("url", "")
            parsed = urlparse(url)
            qs = parse_qs(parsed.query)
            for param, values in qs.items():
                key = (parsed.netloc, parsed.path, param)
                if param.lower() in self.URL_PARAMS and key not in seen:
                    seen.add(key)
                    self._probe_param(url, param, values[0])
        return self.findings

    # ── Internal helpers ──────────────────────────────────────────────────

    @property
    def _probes(self) -> list:
        return self.custom_payloads if self.custom_payloads else self.SSRF_PROBES

    def _internal_content(self, body: str, baseline: str) -> Optional[str]:
        """Label of the internal-resource signature in *body* but not *baseline*."""
        for label, pattern in self.SSRF_SIGNATURES:
            if pattern.search(body) and not pattern.search(baseline):
                return label
        return None

    def _probe_param(self, url: str, param: str, original_value: str) -> None:
        """
        Replace a parameter value with SSRF probe URLs and check the response.
        """
        parsed   = urlparse(url)
        qs_dict  = parse_qs(parsed.query)

        # Baseline response for comparison
        try:
            base_resp = self.session.get(url, timeout=self.timeout)
            base_len  = len(base_resp.content)
            base_body = base_resp.text
            time.sleep(self.delay)
        except requests.RequestException:
            return

        def send(value: str):
            qs_dict[param] = [value]
            target = parsed._replace(query=urlencode(qs_dict, doseq=True)).geturl()
            try:
                answer = self.session.get(target, timeout=self.timeout)
                time.sleep(self.delay)
                return target, answer
            except requests.RequestException:
                return target, None

        control = None      # answer to a harmless non-URL value, fetched when needed
        for probe in self._probes:
            test_url, resp = send(probe)
            if resp is None:
                continue
            body = _without_echo(resp.text, probe)

            # Hard confirmation — content only an internal resource returns
            sig = self._internal_content(body, base_body)
            if sig:
                self.findings.append(self._finding(
                    title=f"Server-Side Request Forgery (SSRF) — Parameter '{param}'",
                    severity="CRITICAL",
                    description=(
                        f"The parameter '{param}' at '{url}' is vulnerable "
                        f"to SSRF. Injecting '{probe}' caused the server to "
                        f"issue an internal HTTP request and return content "
                        f"that only an internal resource returns ({sig}). "
                        f"An attacker could use this to access cloud metadata "
                        f"endpoints, internal services, or conduct port scans "
                        f"from the server's network context."
                    ),
                    evidence=(
                        f"Probe: {probe!r} → HTTP {resp.status_code}, "
                        f"{sig} found in {len(resp.text)}-byte response "
                        f"(reflected input ignored, absent from baseline)"
                    ),
                    recommendation=(
                        "Validate all user-supplied URLs against a strict "
                        "allowlist of permitted schemes and hosts. Block "
                        "requests to RFC-1918 / loopback / link-local "
                        "addresses at the network layer. Use a dedicated "
                        "egress proxy that enforces allowlisting. On cloud "
                        "platforms, require IMDSv2 (AWS) or equivalent."
                    ),
                    owasp_id="A10:2021",
                    cwe_id="CWE-918",
                    url=test_url,
                    parameter=param,
                    payload=probe,
                ))
                self.attach_response_context(self.findings[-1], resp)
                return

            # Soft signals — the server reports a failed connection, or the response
            # differs from both the baseline and a harmless non-URL value.
            fetch_error = bool(self.FETCH_ERRORS.search(body)
                               and not self.FETCH_ERRORS.search(base_body))
            diff = abs(len(resp.content) - base_len)
            if not fetch_error and (resp.status_code >= 400 or diff <= 200):
                continue
            if control is None:
                _, control = send(f"awptf{secrets.token_hex(4)}")
                if control is None:
                    return
            if fetch_error:
                if self.FETCH_ERRORS.search(control.text):
                    continue            # any value makes the page report this error
            elif abs(len(body) - len(control.text)) <= 200:
                continue                # any unexpected value changes the page this way

            self.findings.append(self._finding(
                title=f"Potential SSRF — Anomalous Response for Parameter '{param}'",
                severity="MEDIUM",
                description=(
                    f"Injecting the internal URL '{probe}' into parameter "
                    f"'{param}' produced an anomalous HTTP {resp.status_code} "
                    f"response ({len(resp.content)} bytes vs baseline "
                    f"{base_len} bytes) that a harmless non-URL value does not. "
                    f"This may indicate the server is fetching the supplied URL, "
                    f"though no internal content signature was confirmed."
                ),
                evidence=(
                    f"Probe: {probe!r} → HTTP {resp.status_code}, "
                    f"size delta: {diff} bytes"
                    + ("; server reported a failed connection" if fetch_error else "")
                ),
                recommendation=(
                    "Validate and allowlist permitted URL destinations. "
                    "Resolve DNS before validation and block private/reserved "
                    "IP ranges. Disable HTTP redirects when fetching "
                    "user-supplied URLs."
                ),
                owasp_id="A10:2021",
                cwe_id="CWE-918",
                url=test_url,
                parameter=param,
                payload=probe,
            ))
            self.attach_response_context(self.findings[-1], resp)
            break

    def _check_header_ssrf(self) -> None:
        """
        Test whether server-side logic uses proxy/IP headers to trigger
        back-end requests (header injection vector for SSRF).
        """
        try:
            baseline = self.session.get(self.target, timeout=self.timeout).text
            time.sleep(self.delay)
        except requests.RequestException:
            return

        for header in self.SSRF_HEADERS:
            try:
                resp = self.session.get(
                    self.target,
                    headers={header: "169.254.169.254"},
                    timeout=self.timeout,
                )
                time.sleep(self.delay)
            except requests.RequestException:
                continue

            sig = self._internal_content(resp.text, baseline)
            if sig:
                self.findings.append(self._finding(
                    title=f"SSRF via Header Injection ('{header}')",
                    severity="CRITICAL",
                    description=(
                        f"Sending the header '{header}: 169.254.169.254' "
                        f"caused the server to issue a request to the cloud "
                        f"metadata endpoint. The application appears to use "
                        f"this header to construct back-end request targets "
                        f"without validation."
                    ),
                    evidence=(f"Header: {header}: 169.254.169.254 → {sig} in response "
                              f"(absent from baseline)"),
                    recommendation=(
                        "Do not use client-supplied proxy/IP headers to "
                        "construct back-end HTTP requests. If these headers "
                        "are needed for IP attribution, validate values "
                        "against a trusted reverse-proxy allowlist."
                    ),
                    owasp_id="A10:2021",
                    cwe_id="CWE-918",
                ))
                self.attach_response_context(self.findings[-1], resp)
