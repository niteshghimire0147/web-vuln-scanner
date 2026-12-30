"""
ssti_scanner.py — Server-Side Template Injection scanner (OWASP A03:2021 — Injection).

Phase 8 (docs/AGENTIC_DESIGN.md §L.1.2). Reflection-based detection with an
arithmetic cross-check: a probe that carries a numeric product (``{{7*7}}`` →
``49``) must evaluate in the response, and a second probe with the product
replaced (``{{7*6}}`` → ``42``) must evaluate too. One computed number is never
enough; a reflected probe is not a computed result.

GET-only: POST forms are never submitted (POST-form injection is deferred,
§L.0). Time-based SSTI is deferred (§L.1.2); detection is deterministic — no
model call of any kind.

Phase 12 (§M.7): after the arithmetic proof the module sends the bounded
engine-specific config-access probes (``CONFIG_PROBES``) and records config
STRUCTURE only — the engine marker and the field NAMES (``config_fields`` +
``proof = "ssti_config_access"``). Secret values are never captured: the attached
response context is the redacted config output (values replaced by ``[REDACTED]``).
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

import requests

from .scanner_base import ScannerBase, fill_form, injectable_inputs

#: The numeric product inside a template probe: ``{{7*7}}`` → groups (7, 7).
PRODUCT_RE = re.compile(r"(\d+)\s*\*\s*(\d+)")

#: Probe list used when no payload file is passed (main.py passes data/ssti.txt).
DEFAULT_PAYLOADS: Tuple[str, ...] = (
    "{{7*7}}", "${7*7}", "<%= 7*7 %>", "#{7*7}", "*{7*7}", "@{7*7}", "${{7*7}}",
)

#: Arithmetic probes evaluated per target (§L.1 "bounded").
MAX_PAYLOADS = 25

#: Claim prefix the deterministic gate parses out of ``evidence`` (§L.5).
CLAIM_PREFIX = "ssti:"

#: Config-access probes (Phase 12 §M.7) — engine-specific; the response is parsed for
#: config STRUCTURE only (field names), never for values.
CONFIG_PROBES: Tuple[str, ...] = (
    "{{config}}", "{{config.__class__}}", "${config}", "{{_self.env}}",
    "<%= config %>", "{{.}}",
)

#: Frozen config-structure markers: ``(engine, signature)`` — field NAMES only.
CONFIG_SIGNATURES: Tuple[Tuple[str, str], ...] = (
    ("flask", "Config {"),
    ("flask", "flask.config.Config"),
    ("twig", "Twig_Environment"),
    ("twig", "Twig\\Environment"),
)

#: A config field name followed by a delimiter — the value after it is never captured.
CONFIG_FIELD_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]{1,40})[\"']?\s*(?::|=>|=)")
MAX_CONFIG_PROBES = len(CONFIG_PROBES)
MAX_CONFIG_FIELDS = 25
_SECRET_VALUE_RE = re.compile(
    r"(?i)((?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|PRIVATE_KEY)[A-Za-z0-9_]*"
    r"[\"']?\s*(?::|=>|=))(\s*)(?!\s*\[REDACTED\])([^\n,}\]]+)")


def config_signature_of(body: str) -> Optional[str]:
    """The first frozen config-structure signature present in *body*, or ``None``."""
    text = body or ""
    for _engine, signature in CONFIG_SIGNATURES:
        if signature in text:
            return signature
    return None


def config_engine(body: str) -> Optional[str]:
    """The engine of the first frozen config-structure marker in *body*, or ``None``."""
    text = body or ""
    for engine, signature in CONFIG_SIGNATURES:
        if signature in text:
            return engine
    return None


def config_fields(body: str) -> List[str]:
    """The config field NAMES in *body* (never values), unique, bounded (§M.7)."""
    text = body or ""
    names: List[str] = []
    seen: set = set()
    for match in CONFIG_FIELD_RE.finditer(text):
        name = match.group(1)
        rest = text[match.end():match.end() + 2]
        if rest.startswith("//") or name.lower() in ("http", "https", "true", "false", "none"):
            continue
        if name in seen:
            continue
        seen.add(name)
        names.append(name)
        if len(names) >= MAX_CONFIG_FIELDS:
            break
    return names


def redact_config_values(body: str, fields: List[str]) -> str:
    """*body* with every config field value replaced by ``[REDACTED]`` (names kept)."""
    text = body or ""
    for name in fields:
        text = re.sub(rf"({re.escape(name)}[\"']?\s*(?::|=>|=)\s*)([^\n,}}\]]+)",
                      r"\1[REDACTED]", text)
    return _SECRET_VALUE_RE.sub(r"\1\2[REDACTED]", text)


class _RedactedResponse:
    """Response proxy carrying only the redacted config output (no secret values)."""

    def __init__(self, response: Any, text: str) -> None:
        self.status_code = getattr(response, "status_code", None)
        self.headers = getattr(response, "headers", {})
        self.text = text


def ssti_probes(payload: str) -> Optional[Tuple[str, str, str, str]]:
    """``(expr, expected, cross_payload, expected_cross)`` for one probe, or ``None``.

    Only probes carrying a numeric product ``A*B`` are evaluated (``{{.}}`` or
    ``{{7*'7'}}`` are skipped). The cross-check probe replaces the product with
    ``A*(B-1)`` — or ``(A-1)*B`` when ``B < 2`` — so its expected result always
    differs from the primary one (§L.1.2).
    """
    match = PRODUCT_RE.search(payload or "")
    if match is None:
        return None
    a, b = int(match.group(1)), int(match.group(2))
    if b < 2:
        if a < 2:
            return None
        cross_expr, expected_cross = f"{a - 1}*{b}", (a - 1) * b
    else:
        cross_expr, expected_cross = f"{a}*{b - 1}", a * (b - 1)
    cross_payload = payload[:match.start()] + cross_expr + payload[match.end():]
    return payload, str(a * b), cross_payload, str(expected_cross)


def result_in(body: str, result: str) -> bool:
    """True when *result* appears in *body* as a whole number (not inside a longer one)."""
    if not body or not result:
        return False
    return re.search(rf"(?<!\d){re.escape(result)}(?!\d)", body) is not None


class SstiScanner(ScannerBase):
    """OWASP A03:2021 — Server-Side Template Injection (arithmetic probe + cross-check)."""

    name = "ssti"
    owasp_id = "A03:2021"
    description = ("Server-side template injection (arithmetic probe + cross-check) over "
                   "URL parameters and GET forms")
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
        """Test GET forms only — a POST form is never submitted (§L.0)."""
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
        """Test URL query parameters for server-side template injection."""
        for param_info in url_params or []:
            url = str(param_info.get("url") or "")
            param = str(param_info.get("param_name") or "")
            if not url or not param or (url, param) in self._emitted:
                continue
            parsed = urlparse(url)
            base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
            params = {k: v[0] for k, v in
                      parse_qs(parsed.query, keep_blank_values=True).items()}

            def send(value: str, b: str = base, q: Dict[str, str] = params,
                     name: str = param) -> Any:
                merged = dict(q)
                merged[name] = value
                return self.session.get(b, params=merged, timeout=self.timeout)

            self._probe(url, param, False, send)
        return self.findings

    # ── internals ────────────────────────────────────────────────────────────

    @property
    def _payloads(self) -> List[str]:
        """The bounded arithmetic probe list (resolved file/``-w`` list or defaults)."""
        pool = list(self.custom_payloads) if self.custom_payloads else list(DEFAULT_PAYLOADS)
        probes = [p for p in pool if isinstance(p, str) and ssti_probes(p) is not None]
        return probes[: self.MAX_PAYLOADS]

    @staticmethod
    def _url_params_of(url: str) -> List[dict]:
        """``[{"url": url, "param_name": name}]`` for the URL's own query parameters."""
        try:
            query = urlparse(url).query
        except ValueError:
            return []
        return [{"url": url, "param_name": name}
                for name in dict.fromkeys(parse_qs(query, keep_blank_values=True)) if name]

    def _probe(self, url: str, param: str, form: bool,
               send: Any) -> None:
        """Run the probe + cross-check for one (url, param) pair (§L.1.2)."""
        try:
            base_resp = send("1")
            baseline = (base_resp.text or "") if base_resp is not None else ""
        except requests.RequestException:
            baseline = ""
        self._pause()
        for payload in self._payloads:
            spec = ssti_probes(payload)
            if spec is None:
                continue
            expr, expected, cross_payload, expected_cross = spec
            if baseline and result_in(baseline, expected):
                continue                       # the number is static page content
            try:
                resp = send(payload)
            except requests.RequestException:
                continue
            self._pause()
            if int(getattr(resp, "status_code", 500) or 500) >= 400:
                continue
            body = (resp.text or "") if resp is not None else ""
            if not result_in(body, expected):
                continue                       # not computed (or encoded / reflected only)
            try:
                cross = send(cross_payload)
            except requests.RequestException:
                continue
            self._pause()
            if int(getattr(cross, "status_code", 500) or 500) >= 400:
                continue
            if not result_in((cross.text or "") if cross is not None else "", expected_cross):
                continue                       # the cross-check must compute too
            self._emitted.add((url, param))
            finding = self.attach_response_context(
                self._finding_for(url=url, param=param, payload=payload, result=expected,
                                  form=form), resp, payload)
            self._config_proof(finding, send)
            self.findings.append(finding)
            return

    def _config_proof(self, finding: dict, send: Any) -> None:
        """After the arithmetic proof: try the engine-specific config-access probes (§M.7).

        Captures config STRUCTURE only — the engine marker, ``config_signature`` and the
        field NAMES (``config_fields``). Secret values (SECRET_KEY, passwords, tokens)
        are never captured: the attached response context is the redacted config output.
        """
        for probe in CONFIG_PROBES:
            try:
                resp = send(probe)
            except requests.RequestException:
                continue
            self._pause()
            if resp is None or int(getattr(resp, "status_code", 500) or 500) >= 400:
                continue
            body = resp.text or ""
            engine = config_engine(body)
            signature = config_signature_of(body)
            if engine is None or signature is None:
                continue                      # no config-structure marker (or payload echo only)
            fields = config_fields(body)
            if not fields and "." not in signature:
                continue                      # no field names and no class-name proof
            finding["proof"] = "ssti_config_access"
            finding["config_engine"] = engine
            finding["config_signature"] = signature
            finding["config_fields"] = fields
            finding["config_probe"] = probe
            self.attach_response_context(
                finding, _RedactedResponse(resp, redact_config_values(body, fields)))
            return

    def _finding_for(self, *, url: str, param: str, payload: str, result: str,
                     form: bool = False) -> dict:
        """Build the finding (the ``evidence`` is the gate claim line, §L.5)."""
        where = "GET form" if form else f"URL parameter '{param}'"
        finding = self._finding(
            title=f"Server-Side Template Injection via {where}",
            severity="HIGH",
            description=(
                f"The template expression {payload!r} was evaluated server-side: the response "
                f"contained the computed result {result!r}, and a second probe with a different "
                "product returned its computed result as well. An attacker can run template "
                "expressions on the server."),
            evidence=f"ssti: {url} param {param} expr {payload} result {result}",
            recommendation=(
                "Do not build templates from user input. Pass untrusted values as template "
                "variables (auto-escaped data) and use a sandboxed template engine."),
            owasp_id=self.owasp_id, url=url, cwe_id="CWE-1336", parameter=param,
            payload=payload,
        )
        finding["type"] = "Server-Side Template Injection"
        finding["module"] = self.name          # routes the §0.6 gate to the ssti class
        finding["template_result"] = result
        return finding
