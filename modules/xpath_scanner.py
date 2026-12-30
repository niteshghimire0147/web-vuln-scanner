"""
xpath_scanner.py — XPath injection scanner (OWASP A03:2021 — Injection).

Phase 12 (docs/AGENTIC_DESIGN.md §M.3). Detection only: no document node is
modified or dumped. Error-based probes only:

* XPath syntax payloads (``'``, ``' or '1'='1``, ``'] | //* | //*['`` …) are
  injected into URL query parameters and GET form fields;
* a finding needs a frozen XPath error signature (Java / Python lxml / .NET /
  PHP DOMXPath) that is absent from the harmless baseline. The two generic
  markers (``XPath`` / ``Invalid expression``) only count on an error response
  (status >= 400) that also mentions XPath — a generic 500 without an XPath
  signature never matches.

GET-only: POST forms are never submitted (§M.0).
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

import requests

from .scanner_base import ScannerBase, fill_form, injectable_inputs

#: Frozen engine-specific XPath error signatures (§M.3) — ``(engine, marker)``.
XPATH_SPECIFIC_MARKERS: Tuple[Tuple[str, str], ...] = (
    ("java", "XPathExpressionException"),
    ("java", "Invalid XPath"),
    ("python", "lxml.etree.XPathEvalError"),
    ("python", "XPathSyntaxError"),
    ("dotnet", "System.Xml.XPath.XPathException"),
    ("php", "XPath query error"),
)

#: Generic markers: matched only on an error response that also mentions XPath.
XPATH_GENERIC_MARKERS: Tuple[str, ...] = ("XPath", "Invalid expression")

#: Error-context tokens shared with the §0.6 gate (Phase 12c ruling, docs §M.3). A generic
#: marker is only accepted on an error response whose body mentions one of these; an
#: engine-specific signature is accepted on any status — the application may swallow the
#: error and answer 200 — as long as the body still carries this XPath error context.
XPATH_CONTEXT_MARKERS: Tuple[str, ...] = ("XPath", "xpath")

#: Payload list used when no payload file is passed (main.py passes data/xpath.txt).
DEFAULT_PAYLOADS: Tuple[str, ...] = (
    "'",
    '"',
    "' or '1'='1",
    '" or "1"="1',
    "' or 1=1 or ''='",
    "x' or 1=1 --",
    "'] | //* | //*['",
    "'] | //* | //*[1]",
    "1'] | //* | //*['",
    '" or 1=1 or ""="',
    "admin' or '1'='1",
    'admin"] | //* | //*["',
    "' and count(/*)=1 and '1'='1",
    "' and substring('a',1,1)='a",
    "//*[contains('x',",
    "') or ('1'='1",
    "foo' or '1'='1' or 'x'='y",
    "' or string-length(//user[1]/name)>0 or 'a'='b'",
    "') or ('a'='a",
)

#: Claim prefix the deterministic evidence lines carry.
CLAIM_PREFIX = "xpath:"

#: Probes per parameter (§M.3 "bounded").
MAX_PAYLOADS = 25


def match_xpath_marker(body: str, status_code: int = 200, baseline: Optional[str] = None,
                       payload: Optional[str] = None) -> Optional[Tuple[str, str]]:
    """The first frozen XPath error ``(engine, marker)`` in *body*, or ``None``.

    An engine-specific signature matches in any response; a generic marker only
    matches on an error response (``status_code >= 400``) that also mentions
    XPath (:data:`XPATH_CONTEXT_MARKERS`). Markers present in the *baseline* body or
    inside the *payload* are never matches (static page / reflection guards).

    Phase 12c ruling (§M.3): this is the shared rule — the deterministic gate admits
    an engine-specific signature on a 200 response too when the XPath error context is
    in the body, and keeps the status >= 400 requirement for generic markers.
    """
    if not body:
        return None
    for engine, marker in XPATH_SPECIFIC_MARKERS:
        if marker not in body:
            continue
        if payload is not None and marker in payload:
            continue
        if baseline is not None and marker in baseline:
            continue
        return engine, marker
    if int(status_code or 500) >= 400 and any(tok in body for tok in XPATH_CONTEXT_MARKERS):
        for marker in XPATH_GENERIC_MARKERS:
            if marker not in body:
                continue
            if payload is not None and marker in payload:
                continue
            if baseline is not None and marker in baseline:
                continue
            return "generic", marker
    return None


class XpathScanner(ScannerBase):
    """OWASP A03:2021 — XPath injection (error-based frozen markers)."""

    name = "xpath"
    owasp_id = "A03:2021"
    description = ("XPath injection probes (XPath syntax payloads) over URL parameters "
                   "and GET forms — error-based detection only")
    MAX_PAYLOADS = MAX_PAYLOADS

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._emitted: set = set()

    # ── entry points ─────────────────────────────────────────────────────────

    def scan(self) -> List[dict]:
        """Test the query parameters of the target URL itself (agentic entry point)."""
        self.scan_url_params(self._url_params_of(self.target))
        return self.findings

    def scan_forms(self, forms: List[dict]) -> List[dict]:
        """Test GET forms only — a POST form is never submitted (§M.0)."""
        for form in forms or []:
            if str(form.get("method") or "GET").upper() == "POST":
                continue
            action = str(form.get("action") or "")
            inputs = [i for i in form.get("inputs", []) if i.get("name")]
            targets = injectable_inputs(inputs)
            if not action or not targets:
                continue
            param = ",".join(str(i["name"]) for i in targets)
            if (action, param) in self._emitted:
                continue
            self._probe(action, param, True,
                        lambda v, a=action, ins=inputs: self.session.get(
                            a, params=fill_form(ins, v), timeout=self.timeout))
        return self.findings

    def scan_url_params(self, url_params: List[dict]) -> List[dict]:
        """Test URL query parameters for XPath injection."""
        for param_info in url_params or []:
            url = str(param_info.get("url") or "")
            param = str(param_info.get("param_name") or "")
            if not url or not param or (url, param) in self._emitted:
                continue
            parsed = urlparse(url)
            base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
            query = {k: v[0] for k, v in
                     parse_qs(parsed.query, keep_blank_values=True).items()}

            def send(value: str, b: str = base, q: Dict[str, str] = query,
                     name: str = param) -> Any:
                merged = dict(q)
                merged[name] = value
                return self.session.get(b, params=merged, timeout=self.timeout)

            self._probe(url, param, False, send)
        return self.findings

    # ── internals ────────────────────────────────────────────────────────────

    @property
    def _payloads(self) -> List[str]:
        """The bounded payload list: the resolved file/``-w`` list or the defaults."""
        pool = list(self.custom_payloads) if self.custom_payloads else list(DEFAULT_PAYLOADS)
        return [p for p in pool if isinstance(p, str) and p.strip()][: self.MAX_PAYLOADS]

    @staticmethod
    def _url_params_of(url: str) -> List[dict]:
        """``[{"url": url, "param_name": name}]`` for the URL's own query parameters."""
        try:
            query = urlparse(url).query
        except ValueError:
            return []
        return [{"url": url, "param_name": name}
                for name in dict.fromkeys(parse_qs(query, keep_blank_values=True)) if name]

    def _probe(self, url: str, param: str, form: bool, send: Any) -> None:
        """Run the XPath error-marker probes for one (url, param) pair."""
        if (url, param) in self._emitted:
            return
        try:
            base_resp = send("1")
        except requests.RequestException:
            baseline: Optional[str] = None
        else:
            baseline = (base_resp.text or "") if base_resp is not None else None
        self._pause()
        for payload in self._payloads:
            try:
                resp = send(payload)
            except requests.RequestException:
                continue
            self._pause()
            if resp is None:
                continue
            body = resp.text or ""
            if baseline is not None and body == baseline:
                continue                      # identical to the harmless baseline
            status = int(getattr(resp, "status_code", 500) or 500)
            matched = match_xpath_marker(body, status, baseline, payload)
            if matched is None:
                continue
            self._emitted.add((url, param))
            self.findings.append(self.attach_response_context(
                self._finding_for(matched, url=url, param=param, payload=payload,
                                  form=form), resp, payload))
            return

    def _finding_for(self, matched: Tuple[str, str], *, url: str, param: str,
                     payload: str, form: bool = False) -> dict:
        engine, marker = matched
        where = "GET form" if form else f"URL parameter '{param}'"
        finding = self._finding(
            title=f"XPath Injection via {where}",
            severity="HIGH",
            description=(
                f"The response contained the {engine} XPath error signature {marker!r} "
                f"after the XPath payload {payload!r} was sent to {where}. The application "
                "builds an XPath expression from unvalidated input, so an attacker can "
                "alter the query and read other document nodes."),
            evidence=f"xpath: {url} param {param} marker {marker}",
            recommendation=(
                "Use parameterised XPath queries (variables/precompiled expressions) or "
                "escape user input and validate against an allow-list."),
            owasp_id=self.owasp_id, url=url, cwe_id="CWE-643", parameter=param,
            payload=payload,
        )
        finding["type"] = "XPath Injection"
        finding["module"] = self.name
        finding["xpath_engine"] = engine
        return finding

