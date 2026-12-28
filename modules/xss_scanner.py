"""
xss_scanner.py — Reflected XSS scanner (OWASP A03:2021 Injection).

Tests for reflected cross-site scripting in form inputs and URL parameters.
"""
from typing import List
from urllib.parse import urlparse, parse_qs

import requests
from .scanner_base import ScannerBase, fill_form, injectable_inputs


# Unique marker embedded in payloads — if it appears in the response, XSS is likely
XSS_MARKER = "xsstest7f3a"

XSS_PAYLOADS = [
    f'<script>alert("{XSS_MARKER}")</script>',
    f'"><script>alert("{XSS_MARKER}")</script>',
    f"'><script>alert('{XSS_MARKER}')</script>",
    f'<img src=x onerror=alert("{XSS_MARKER}")>',
    f'"><img src=x onerror=alert("{XSS_MARKER}")>',
    f'javascript:alert("{XSS_MARKER}")',
    f'<svg onload=alert("{XSS_MARKER}")>',
    f'"><svg onload=alert("{XSS_MARKER}")>',
]

# Characters either side of a reflection kept as public evidence.
_REFLECTION_WINDOW = 200

# Raw-text / comment contexts in which a reflected tag does not execute as-is.
_INERT_CONTAINERS = (
    ("comment", "<!--", "-->"),
    ("textarea", "<textarea", "</textarea"),
    ("title", "<title", "</title"),
)


def _inside(lower_prefix: str, opener: str, closer: str) -> bool:
    """True when the last *opener* in *lower_prefix* has not been closed yet."""
    return lower_prefix.rfind(opener) > lower_prefix.rfind(closer)


def _reflection_context(body: str, idx: int) -> str:
    """Name the HTML context the reflection at *idx* sits in."""
    prefix = body[:idx].lower()
    for name, opener, closer in _INERT_CONTAINERS:
        if _inside(prefix, opener, closer):
            return name
    if _inside(prefix, "<script", "</script"):
        return "script"
    return "html"


def find_verbatim_reflection(body: str, payload: str):
    """
    Locate the exact *payload* reflected unencoded in *body*.

    Returns ``None`` when the payload is absent or only appears encoded
    (``&lt;``, ``%3C``, ``\\u003c`` …) — the marker alone being present is not
    XSS. Otherwise returns ``{"index", "context", "excerpt"}`` for the first
    occurrence in an executable context (HTML body or a ``<script>`` block),
    falling back to the first inert occurrence (comment / textarea / title).
    The whole body is searched, so a reflection past any evidence cap is
    still found and its surrounding text is kept in ``excerpt``.
    """
    if not body or not payload:
        return None
    first = None
    start = 0
    while True:
        idx = body.find(payload, start)
        if idx == -1:
            break
        context = _reflection_context(body, idx)
        hit = {
            "index": idx,
            "context": context,
            "excerpt": body[max(0, idx - _REFLECTION_WINDOW):
                            idx + len(payload) + _REFLECTION_WINDOW],
        }
        if context in ("html", "script"):
            return hit
        if first is None:
            first = hit
        start = idx + 1
    return first


def _classify_reflection(payload: str, context: str) -> tuple:
    """Map a verbatim reflection to (severity, human-readable context)."""
    inert = {"comment": "an HTML comment", "textarea": "a <textarea>", "title": "the <title>"}
    if context in inert:
        return "LOW", (
            f"inside {inert[context]} — not directly executable, but the "
            "output is unencoded so a container-breaking payload may work"
        )
    if "<" not in payload:
        return "MEDIUM", f"in {context} context (payload contains no markup)"
    if context == "script":
        return "HIGH", "inside a <script> block"
    return "HIGH", "in the HTML body"


class XSSScanner(ScannerBase):
    """
    OWASP A03:2021 — Injection (Reflected Cross-Site Scripting)

    Checks for reflected XSS in:
    - HTML form inputs (POST and GET)
    - URL query parameters
    """

    def scan(self) -> List[dict]:
        return self.findings

    @property
    def _payloads(self) -> list:
        return self.custom_payloads if self.custom_payloads else XSS_PAYLOADS

    def scan_forms(self, forms: List[dict]) -> List[dict]:
        """Test all discovered forms for reflected XSS."""
        for form in forms:
            for payload in self._payloads[:4]:  # Test first 4 payloads per form
                result = self._test_form(form, payload)
                if result:
                    self.findings.append(result)
                    break  # One finding per form
        return self.findings

    def scan_url_params(self, url_params: List[dict]) -> List[dict]:
        """Test URL query parameters for reflected XSS."""
        for param_info in url_params:
            for payload in self._payloads[:3]:
                result = self._test_url_param(param_info, payload)
                if result:
                    self.findings.append(result)
                    break
        return self.findings

    def _test_form(self, form: dict, payload: str):
        """Test a single form with one XSS payload."""
        inputs = injectable_inputs(form.get("inputs", []))
        if not inputs:
            return None

        # Hidden fields, buttons and checkboxes are sent with their own value.
        data = fill_form(form.get("inputs", []), payload)
        method = form.get("method", "get").upper()

        try:
            if method == "POST":
                resp = self.session.post(form["action"], data=data, timeout=self.timeout)
            else:
                resp = self.session.get(form["action"], params=data, timeout=self.timeout)
            self._pause()
        except requests.RequestException:
            return None

        reflection = find_verbatim_reflection(resp.text, payload)
        if reflection is None:
            # Marker absent, or reflected only in encoded/escaped form — the
            # application neutralised the payload, so this is not XSS.
            return None

        severity, context = _classify_reflection(payload, reflection["context"])
        param_names = ", ".join(i["name"] for i in inputs)
        finding = self._finding(
            title="Reflected XSS in Form",
            severity=severity,
            description=(
                f"A reflected cross-site scripting vulnerability was found in form field(s): "
                f"{param_names}. User-supplied input is returned in the HTTP response without "
                f"proper encoding, allowing script injection."
            ),
            evidence=f"Payload: {payload!r} → reflected verbatim (unencoded) {context}",
            recommendation=(
                "HTML-encode all user-supplied output. Implement Content-Security-Policy. "
                "Use a framework with auto-escaping (e.g. Jinja2, React). "
                "Set HttpOnly flag on session cookies."
            ),
            owasp_id="A03:2021",
            url=form["action"],
            cwe_id="CWE-79",
            parameter=param_names,
            payload=payload,
        )
        finding["reflection_excerpt"] = reflection["excerpt"]
        return self.attach_response_context(finding, resp, payload)

    def _test_url_param(self, param_info: dict, payload: str):
        """Test a single URL parameter for reflected XSS."""
        url = param_info["url"]
        param = param_info["param_name"]
        parsed = urlparse(url)
        params = parse_qs(parsed.query, keep_blank_values=True)
        test_params = {k: v[0] for k, v in params.items()}
        test_params[param] = payload

        try:
            resp = self.session.get(
                f"{parsed.scheme}://{parsed.netloc}{parsed.path}",
                params=test_params,
                timeout=self.timeout,
            )
            self._pause()
        except requests.RequestException:
            return None

        reflection = find_verbatim_reflection(resp.text, payload)
        if reflection is None:
            return None

        severity, context = _classify_reflection(payload, reflection["context"])
        finding = self._finding(
            title=f"Reflected XSS in URL Parameter '{param}'",
            severity=severity,
            description=f"XSS payload reflected unencoded in response via URL parameter '{param}'.",
            evidence=f"Payload: {payload!r} → reflected verbatim (unencoded) {context}",
            recommendation="HTML-encode all output. Implement CSP.",
            owasp_id="A03:2021",
            url=url,
            cwe_id="CWE-79",
            parameter=param,
            payload=payload,
        )
        finding["reflection_excerpt"] = reflection["excerpt"]
        return self.attach_response_context(finding, resp, payload)
