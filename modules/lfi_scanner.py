"""
lfi_scanner.py — Local File Inclusion scanner (OWASP A01:2021 — Broken Access Control).

Phase 8 (docs/AGENTIC_DESIGN.md §L.1.1). Detects local file inclusion / path
traversal in URL query parameters and GET form fields: a traversal payload is
injected and the response body is searched for a frozen **marker pair** of real
file content (a signature AND at least one confirm string — a single string is
never enough).

GET-only: POST forms are never submitted (POST-form injection is deferred,
§L.0). Detection is deterministic — no model call of any kind.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

import requests

from .scanner_base import ScannerBase, fill_form, injectable_inputs

#: Frozen file-content markers: ``(file_id, signature, confirm_any, severity)``.
#: A finding needs the signature AND at least one confirm string (§L.1.1).
FILE_MARKERS: Tuple[Tuple[str, str, Tuple[str, ...], str], ...] = (
    ("passwd", "root:x:0:0:", ("/bin/", "/sbin/", ":/home/", ":/root:"), "HIGH"),
    ("win_ini", "[fonts]", ("[extensions]", "[boot loader]"), "HIGH"),
    ("environ", "PATH=", ("HOME=", "PWD="), "CRITICAL"),
    ("systemd", "[Unit]", ("Description=", "After="), "MEDIUM"),
)

_SEVERITY_RANK: Dict[str, int] = {
    "CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFORMATIONAL": 0,
}

#: Probe list used when no payload file is passed (main.py passes data/lfi.txt).
DEFAULT_PAYLOADS: Tuple[str, ...] = (
    "../../etc/passwd",
    "../../../../etc/passwd",
    "../../../../../../etc/passwd",
    "../../../../../../../../etc/passwd",
    "/etc/passwd",
    "....//....//....//etc/passwd",
    "..%2f..%2f..%2fetc%2fpasswd",
    "..\\..\\..\\..\\windows\\win.ini",
    "..\\..\\..\\..\\..\\..\\windows\\win.ini",
)

#: Payloads per target (§L.1 "bounded").
MAX_PAYLOADS = 25

#: Claim prefix the deterministic gate parses out of ``evidence`` (§L.5).
CLAIM_PREFIX = "lfi:"


def match_file_marker(body: str) -> Optional[Tuple[str, str, str]]:
    """The highest-severity ``(file_id, signature, severity)`` matched in *body*.

    A match requires the file's signature and at least one of its confirm
    strings. Markers are file content that no payload contains, so a reflected
    payload can never satisfy the pair (reflection guard, §L.1).
    """
    if not body:
        return None
    best: Optional[Tuple[str, str, str]] = None
    for file_id, signature, confirms, severity in FILE_MARKERS:
        if signature not in body:
            continue
        if not any(confirm in body for confirm in confirms):
            continue
        if best is None or _SEVERITY_RANK.get(severity, 0) > _SEVERITY_RANK.get(best[2], 0):
            best = (file_id, signature, severity)
    return best


class LfiScanner(ScannerBase):
    """OWASP A01:2021 — Local File Inclusion via path traversal (GET-only)."""

    name = "lfi"
    owasp_id = "A01:2021"
    description = ("Local file inclusion / path traversal probes over URL parameters "
                   "and GET forms")
    MAX_PAYLOADS = MAX_PAYLOADS

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._emitted: set = set()

    # ── entry points ─────────────────────────────────────────────────────────

    def scan(self) -> List[dict]:
        """Test the query parameters of the target URL itself.

        This is the entry point the agentic wrapper calls (``AwptfScanTool``):
        it needs no crawler and no step payloads (§L.4). ``main.py``'s phase-3
        job calls :meth:`scan_forms` and :meth:`scan_url_params` directly.
        """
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
            baseline = self._baseline(
                lambda v, a=action, ins=inputs: self.session.get(
                    a, params=fill_form(ins, v), timeout=self.timeout))
            for payload in self._payloads:
                try:
                    resp = self.session.get(action, params=fill_form(inputs, payload),
                                            timeout=self.timeout)
                except requests.RequestException:
                    continue
                self._pause()
                matched = self._evaluate(resp, baseline)
                if matched is None:
                    continue
                self._emitted.add((action, param))
                self.findings.append(self.attach_response_context(
                    self._finding_for(matched, url=action, param=param, payload=payload,
                                      form=True), resp, payload))
                break
        return self.findings

    def scan_url_params(self, url_params: List[dict]) -> List[dict]:
        """Test URL query parameters for local file inclusion."""
        for param_info in url_params or []:
            url = str(param_info.get("url") or "")
            param = str(param_info.get("param_name") or "")
            if not url or not param:
                continue
            if (url, param) in self._emitted:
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

            baseline = self._baseline(send)
            for payload in self._payloads:
                try:
                    resp = send(payload)
                except requests.RequestException:
                    continue
                self._pause()
                matched = self._evaluate(resp, baseline)
                if matched is None:
                    continue
                self._emitted.add((url, param))
                self.findings.append(self.attach_response_context(
                    self._finding_for(matched, url=url, param=param, payload=payload),
                    resp, payload))
                break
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

    def _baseline(self, fetch: Callable[[str], Any]) -> Optional[str]:
        """Body for a harmless value; ``None`` when the baseline request failed."""
        try:
            resp = fetch("1")
        except requests.RequestException:
            return None
        self._pause()
        return resp.text if resp is not None else None

    def _evaluate(self, resp: Any, baseline: Optional[str]) -> Optional[Tuple[str, str, str]]:
        """Apply the §L.1 guards to one response; the matched marker or ``None``."""
        if resp is None or int(getattr(resp, "status_code", 500) or 500) >= 400:
            return None
        body = resp.text or ""
        if baseline is not None and body == baseline:
            return None                       # identical to the harmless baseline
        matched = match_file_marker(body)
        if matched is None:
            return None
        if baseline is not None:
            base = match_file_marker(baseline)
            if base is not None and base[0] == matched[0]:
                return None                   # static page already carries that file's content
        return matched

    def _finding_for(self, matched: Tuple[str, str, str], *, url: str, param: str,
                     payload: str, form: bool = False) -> dict:
        """Build the finding (the ``evidence`` is the gate claim line, §L.5)."""
        file_id, signature, severity = matched
        where = "GET form" if form else f"URL parameter '{param}'"
        finding = self._finding(
            title=f"Local File Inclusion via {where}",
            severity=severity,
            description=(
                f"The response returned the contents of a system file ({file_id}) after a "
                f"path traversal payload was injected into {where}. An attacker can read "
                "arbitrary files on the server."),
            evidence=f"lfi: {url} param {param} file {file_id} marker {signature}",
            recommendation=(
                "Never build file paths from user input. Resolve requested names against a "
                "fixed allow-list and reject traversal sequences."),
            owasp_id=self.owasp_id, url=url, cwe_id="CWE-22", parameter=param,
            payload=payload,
        )
        finding["type"] = "Local File Inclusion"
        finding["module"] = self.name          # routes the §0.6 gate to the lfi class
        return finding
