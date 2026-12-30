"""
ldap_scanner.py — LDAP injection scanner (OWASP A03:2021 — Injection).

Phase 12 (docs/AGENTIC_DESIGN.md §M.2). Detection only: no directory entry is
read or changed. Error-based probes only (time-based LDAP injection needs
server-side sandbox functions most LDAP servers do not expose, §M.2):

* a payload containing LDAP filter metacharacters (``*``, ``)(``, ``|``,
  ``&``) is injected into URL query parameters and GET form fields;
* a finding needs a frozen LDAP **error marker pair** — the engine signature
  **and** at least one confirm string (the LFI marker-pair rule, §M.2): a
  generic 500 without an LDAP signature, a reflected payload or a page that
  merely mentions LDAP never matches.

GET-only: POST forms are never submitted (§M.0).
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

import requests

from .scanner_base import ScannerBase, fill_form, injectable_inputs

#: Frozen LDAP error markers: ``(engine, signature, confirm_any)``. A finding
#: needs the signature AND at least one of its confirm strings (§M.2).
LDAP_MARKERS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    ("openldap", "ldap_search:", ("Invalid DN syntax", "Protocol error", "Operations error",
                                  "No such object", "Size limit exceeded")),
    ("openldap", "Invalid DN syntax", ("ldap_search:", "(34)", "additional info")),
    ("activedirectory", "LDAP: error code", ("00002020", "invalidDNSyntax", "DSID-")),
    ("activedirectory", "00002020", ("LDAP: error code", "invalidDNSyntax", "DSID-")),
    ("jndi", "javax.naming", ("CommunicationException", "InvalidNameException",
                              "NamingException", "PartialResultException")),
    ("jndi", "CommunicationException", ("javax.naming", "LDAP")),
    ("python_ldap", "ldap.", ("LDAPError", "INVALID_CREDENTIALS", "INVALID_DN_SYNTAX")),
    ("python_ldap", "INVALID_CREDENTIALS", ("ldap.", "LDAPError")),
)

#: Payload list used when no payload file is passed (main.py passes data/ldap.txt).
DEFAULT_PAYLOADS: Tuple[str, ...] = (
    "*",
    "*)(|(objectClass=*",
    "*)(uid=*))(|(uid=*",
    "admin)(&(password=*",
    ")(&(cn=*)",
    "*)(|(mail=*))(|(mail=*",
    "admin)(|(password=*))",
    "*)(cn=*))(|(cn=*",
    "*)(|(userPassword=*",
    ")(|(objectClass=*))",
    "*))%00",
    "*()|&",
    "*)(&(objectClass=*",
    "*(|(objectClass=*))",
    "x)(|(cn=*",
    "admin*",
    "*admin*",
    "(|(uid=*))",
    "&(uid=*)(|(userPassword=*",
    "*)(|(sn=*))",
    "*)(|(description=*",
    "' OR '1'='1",
)

#: Claim prefix the deterministic evidence lines carry.
CLAIM_PREFIX = "ldap:"

#: Probes per parameter (§M.2 "bounded").
MAX_PAYLOADS = 25


def match_ldap_marker(body: str, baseline: Optional[str] = None,
                      payload: Optional[str] = None) -> Optional[Tuple[str, str, str]]:
    """The first frozen LDAP error ``(engine, signature, confirm)`` in *body*, or ``None``.

    A match needs the engine's *signature* **and** at least one confirm string
    (the LFI marker-pair rule). The pair must be absent from the harmless
    *baseline* and neither string may come from the *payload* (reflection
    guard).
    """
    if not body:
        return None
    for engine, signature, confirms in LDAP_MARKERS:
        if signature not in body:
            continue
        if payload is not None and signature in payload:
            continue
        for confirm in confirms:
            if confirm not in body:
                continue
            if payload is not None and confirm in payload:
                continue
            if baseline is not None and signature in baseline and confirm in baseline:
                continue
            return engine, signature, confirm
    return None


class LdapScanner(ScannerBase):
    """OWASP A03:2021 — LDAP injection (error-based marker pair)."""

    name = "ldap"
    owasp_id = "A03:2021"
    description = ("LDAP injection probes (filter metacharacters) over URL parameters "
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
        """Test URL query parameters for LDAP injection."""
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
        """Run the LDAP error-marker probes for one (url, param) pair."""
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
            matched = match_ldap_marker(body, baseline, payload)
            if matched is None:
                continue
            self._emitted.add((url, param))
            self.findings.append(self.attach_response_context(
                self._finding_for(matched, url=url, param=param, payload=payload,
                                  form=form), resp, payload))
            return

    def _finding_for(self, matched: Tuple[str, str, str], *, url: str, param: str,
                     payload: str, form: bool = False) -> dict:
        engine, signature = matched[0], matched[1]
        where = "GET form" if form else f"URL parameter '{param}'"
        finding = self._finding(
            title=f"LDAP Injection via {where}",
            severity="HIGH",
            description=(
                f"The response contained the {engine} LDAP error ({signature!r} with its "
                f"confirm marker) after the LDAP filter payload {payload!r} was sent to "
                f"{where}. The application builds an LDAP filter from unvalidated input, "
                "so an attacker can alter the query logic."),
            evidence=f"ldap: {url} param {param} engine {engine} marker {signature}",
            recommendation=(
                "Escape LDAP filter metacharacters (RFC 4515) or use a fixed filter "
                "template with validated, escaped values."),
            owasp_id=self.owasp_id, url=url, cwe_id="CWE-90", parameter=param,
            payload=payload,
        )
        finding["type"] = "LDAP Injection"
        finding["module"] = self.name
        finding["ldap_engine"] = engine
        return finding

