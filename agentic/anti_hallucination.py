"""Anti-hallucination gate for the agentic plane (Layer 2) — §0.6.

docs/AGENTIC_DESIGN.md §0.6: a finding is admitted only if a **deterministic**
extractor locates the claimed signal verbatim (or via a fixed parse) inside a
real evidence entry for that run. Pass -> the finding is handed to
``core/verification.py`` as ``suspected``; verification may raise it to
``confirmed`` only on its existing evidence criteria. Fail -> the finding is not
admitted (recorded as ``unverified`` with the reason) and can never become
``confirmed`` (docs/AGENTIC_DESIGN.md §0.2, §0.6).

The gate is deterministic. It imports **no** LLM client (``agentic/llm_client``),
planner or evaluator and makes no call of any kind: an LLM verdict — even a
mocked ``confirmed`` — cannot admit a finding whose claimed signal is not in
the evidence store. The LLM only selects the next tool (§0.6).

Extractors (``EXTRACTORS``) — one per finding class (docs §I.1):

* ``sqli`` — reuses the existing false-positive-filter validator
  ``modules.false_positive_filter.FalsePositiveFilter.evaluate_sqli``: a
  database error signature must be present in the captured response body.
  A finding carrying ``proof = "union_select_metadata"`` (Phase 12, §M.6) is
  verified instead by the DB-metadata proof: the finding's ``db_version``
  engine marker and version string must both appear verbatim in the captured
  response body (DB metadata only — no schema, no user data);
* ``xss`` — reuses ``FalsePositiveFilter.evaluate_xss``: the payload must
  appear unencoded in the captured response body;
* ``header`` — a fixed parse of the finding's ``evidence`` text
  (``GET <url> → Response missing: <H>`` / ``<H>: <value>``) verified against
  the captured response headers. An **absence** claim is only admitted from a
  full-traffic capture marked ``response.headers_scope = "complete"``; a
  partial (``"allowlist"``) capture — and any entry written before Phase 4,
  which carries no scope field — cannot prove absence and is refused;
* ``crypto`` — a fixed parse of ``Target scheme: …``, ``HTTP GET <url> → <n>``,
  ``Pattern matched near: '<snippet>'``, ``No '<H>' header found``,
  ``<H>: <value>`` (HSTS) and ``URL: <url>``, verified against the captured
  request URL / status / headers / body. ``Set-Cookie: …`` is refused (cookies
  are never stored, §G.1);
* ``info`` — a fixed parse of ``GET <url> → HTTP <n> … content validated``,
  ``GET <url> → HTTP <n> …`` (status claims, robots.txt ``Disallow:`` lists) and
  ``GET <url> → Response contains: '<sig>'``, verified against the captured
  request URL / status / body;
* ``nmap`` — a fixed parse of ``nmap: <host> <port>/<proto> open``,
  ``nmap: <host> <port>/<proto> open <product> <version>``,
  ``nmap: <host> <port>/<proto> open script <id>`` and
  ``nmap: <host> host script <id>`` (Phase 4, §I.4), verified against the
  bounded ``<nmap_host>`` XML block the ``nmap`` tool records: the host must be
  an address/hostname of that block, the port open in it, and the service string
  or script id equal to what the block says;
* ``subdomains`` — a fixed parse of ``subdomains: <host> listed in <domain>
  output`` (Phase 4, §I.4, batch 4b-2), verified against the discovery output
  line the ``subdomains`` tool records: the host must be under the claimed
  domain and appear as a delimited token in that line;
* ``server_analysis`` — a fixed parse of ``server: <Header>: <value>`` (a
  banner: the stored response header must still carry the value) and
  ``tech: generator=<value>`` / ``tech: marker=<token>`` (the value must appear
  verbatim in the captured response body) — Phase 4, §I.4, batch 4c;
* ``vuln_lookup`` — a fixed parse of ``lookup: <cve_id> matched <version>``
  (Phase 4, §I.4, batch 4c), verified against the recorded lookup line: the CVE
  id and the version must both appear in it (so a match stays ``suspected``,
  never ``confirmed``);
* ``browser`` — a fixed parse of the ``browser`` tool's claim lines (Phase 6,
  §K.3): ``browser: secret <type> in <script url> [REDACTED]`` (the redacted
  context string — which contains the ``[REDACTED]`` marker — must appear
  verbatim in the captured script excerpt for that URL; **``suspected`` at most,
  never ``confirmed``** — the value is not stored, §K.4),
  ``browser: third-party script <script url> on <page url>``,
  ``browser: dom-xss <pattern_id> in <page url>``,
  ``browser: form <method> <action> on <page url>``,
  ``browser: out-of-scope request <url> from <page url>``,
  ``browser: host paused <host> from <page url>`` and
  ``browser: out-of-scope websocket <url> from <page url>`` — each verified
  against the recorded excerpt or block line;
* ``lfi`` — a fixed parse of ``lfi: <url> param <param> file <file_id> marker
  <signature>`` (Phase 8, §L.5), verified against the frozen ``FILE_MARKERS``
  table of the LFI module: the file id must be in the table, the signature must
  be that file's signature, and the signature **and** one of its confirm
  strings must appear verbatim in the captured response body (the marker pair —
  a reflected payload contains no marker);
* ``ssti`` — a fixed parse of ``ssti: <url> param <param> expr <expr> result
  <result>`` (Phase 8, §L.5): the claimed expression must equal the finding's
  payload and carry a numeric product ``A*B``, and the claimed result must
  equal ``str(A*B)`` and appear verbatim in the captured body. The time-based
  claim shape ``… time <payload> delay <seconds>`` is admitted by the shared
  time-based rule (measured delay fields of the finding, §L.5). A finding
  carrying ``proof = "ssti_config_access"`` (Phase 12, §M.7) is verified by
  the config-structure proof: the ``config_signature`` marker and every
  ``config_fields`` field NAME must appear verbatim in the captured (redacted)
  body, and no secret-shaped ``NAME=value`` may appear in the finding's
  evidence — field names only, never values;
* ``xxe`` — a fixed parse of ``xxe: <url> param <param> file <file_id> marker
  <signature>`` (Phase 8, §L.5): as ``lfi`` (url, frozen file-marker table,
  marker pair in the captured body), **and** the finding's payload must be an
  XML document declaring an external entity (``<!ENTITY`` … ``SYSTEM``);
* ``command_injection`` — a fixed parse of ``cmdi: <url> param <param> marker
  <uid=|gid=|groups=>`` (Phase 8, §L.5): the marker must be one of the frozen
  ``OUTPUT_MARKERS`` of the CMDi module, the finding's payload must be non-empty
  and must not contain the marker, and the marker must appear verbatim in the
  captured body. The time-based claim shape ``cmdi: … time <payload> delay
  <seconds>`` is admitted by the shared time-based rule (measured delay fields
  of the finding, §L.5);
* ``nosqli`` — a fixed parse of ``nosqli: <url> param <param> marker <marker>``
  (Phase 12, §M.5: frozen NoSQL error table, marker not part of the payload),
  ``nosqli: <url> param <param> time <payload> delay <seconds>`` (the shared
  time-based rule) or ``nosqli: <url> param <param> boolean contrast <$ne
  payload> <$eq payload>`` (the module's numeric ``contrast_delta_bytes`` /
  ``contrast_threshold_bytes`` fields — fail closed without them — and the
  payload must not be reflected in the captured body);
* ``ldap`` — a fixed parse of ``ldap: <url> param <param> engine <engine>
  marker <signature>``: engine + signature must be in the frozen
  ``LDAP_MARKERS`` table and the marker pair (signature **and** a confirm
  string) must appear verbatim in the captured response body;
* ``deser`` — a fixed parse of ``deser: <url> engine <engine> marker <marker>``:
  the marker must be one of the frozen ``DESER_MARKERS`` of that engine, must
  not be part of the payload or request body, and must appear verbatim in the
  captured response body;
* ``xpath`` — a fixed parse of ``xpath: <url> param <param> marker <marker>``:
  the marker must be in the frozen XPath table, not be part of the payload and
  appear verbatim in the captured body. The Phase 12c ruling (§M.3) aligns the
  gate to the module: an **engine-specific** signature is admitted on any
  status (the application may swallow the error and answer 200) when the body
  carries the module's XPath error context (``XPATH_CONTEXT_MARKERS``); a
  **generic** marker keeps the module's rule — an error response
  (status >= 400) whose body mentions XPath;
* ``graphql`` — a fixed parse of ``graphql: <url> introspection types <n>``,
  ``… depth <levels>``, ``… alias count <n>``, ``… batch size <n>`` and
  ``… error disclosure <tag>``: the captured body must show the claimed
  __schema / alias / batch / stack-trace markers (an errors block refutes a
  depth or alias claim; a batch claim needs a JSON array of the claimed size);
* ``generic`` — the finding's ``evidence`` field must appear verbatim in the
  captured response body. Also the fallback when a ``header`` / ``crypto`` /
  ``info`` / ``nmap`` / ``subdomains`` / ``server_analysis`` / ``vuln_lookup``
  / ``lfi`` / ``ssti`` / ``xxe`` / ``command_injection`` / ``nosqli`` /
  ``ldap`` / ``deser`` / ``xpath`` / ``graphql`` finding's ``evidence`` text is
  not in that class's claim shape.

So native and agentic findings are held to the same evidence criteria. The
evidence entry is read from the run's evidence store (``agentic/evidence_store``)
by the ids the finding carries (``evidence_ref`` first, then ``evidence_refs``)
and must belong to the same run. Nothing here alters a finding: the caller (the
executor) applies the decision.
"""
from __future__ import annotations

import ast
import json
import re
# ElementTree only ever parses the bounded ``<nmap_host>`` XML block this
# project's own nmap tool recorded (see ``_extract_nmap``).
import xml.etree.ElementTree as ET     # nosec B405
from dataclasses import dataclass
from typing import Any, Dict, List, Literal, Optional, Tuple
from urllib.parse import urljoin, urlsplit

from agentic.evidence_store import (EXCERPT_CAP, HEADERS_SCOPE_ALLOWLIST,
                                    HEADERS_SCOPE_COMPLETE, RESPONSE_HEADER_RETENTION)
from agentic.tools.browser_tool import (DOM_XSS_PATTERN_IDS, SECRET_TYPES,
                                        parse_form_tag)
from modules.false_positive_filter import FalsePositiveFilter
from modules.cmdi_scanner import OUTPUT_MARKERS as CMDI_OUTPUT_MARKERS
from modules.deser_scanner import DESER_MARKERS as DESER_ENGINE_MARKERS
from modules.graphql_scanner import (ERROR_SIGNATURES as GRAPHQL_ERROR_SIGNATURES,
                                     FRAMEWORKS as GRAPHQL_FRAMEWORKS,
                                     STACK_PATTERNS as GRAPHQL_STACK_PATTERNS)
from modules.ldap_scanner import LDAP_MARKERS as LDAP_ENGINE_MARKERS
from modules.lfi_scanner import FILE_MARKERS as LFI_FILE_MARKERS
from modules.nosqli_scanner import ERROR_MARKERS as NOSQLI_ERROR_MARKERS
from modules.ssti_scanner import PRODUCT_RE as SSTI_PRODUCT_RE
from modules.xpath_scanner import (XPATH_CONTEXT_MARKERS,
                                   XPATH_GENERIC_MARKERS as XPATH_GENERIC,
                                   XPATH_SPECIFIC_MARKERS as XPATH_SPECIFIC)

VerificationHint = Literal["suspected", "unverified"]

# The only two hints the gate can produce: it admits at ``suspected`` at most.
SUSPECTED: VerificationHint = "suspected"
UNVERIFIED: VerificationHint = "unverified"

# Finding classes (see ``finding_class``).
EXTRACTORS: Tuple[str, ...] = ("sqli", "xss", "header", "crypto", "info", "nmap",
                               "subdomains", "server_analysis", "vuln_lookup",
                               "browser", "lfi", "ssti", "xxe", "command_injection",
                               "nosqli", "ldap", "deser", "xpath", "graphql",
                               "generic")

# Classes whose claim is parsed out of the finding's ``evidence`` text
# (§I.1, §I.4, §K.3, §L.5, §M.5).
_CLAIM_CLASSES: Tuple[str, ...] = ("header", "crypto", "info", "nmap", "subdomains",
                                   "server_analysis", "vuln_lookup", "browser",
                                   "lfi", "ssti", "xxe", "command_injection",
                                   "nosqli", "ldap", "deser", "xpath", "graphql")

# Module tag -> finding class. A module not listed here falls through to the
# CWE / title heuristics and then to ``generic``.
_MODULE_CLASSES: Dict[str, str] = {
    "sqli": "sqli", "xss": "xss", "headers": "header", "header": "header",
    "crypto": "crypto", "info": "info", "nmap": "nmap", "subdomains": "subdomains",
    "server_analysis": "server_analysis", "vuln_lookup": "vuln_lookup",
    "browser": "browser", "lfi": "lfi", "ssti": "ssti",
    "xxe": "xxe", "cmdi": "command_injection",
    "nosqli": "nosqli", "ldap": "ldap", "deser": "deser",
    "xpath": "xpath", "graphql": "graphql",
}

# Same default parameters the native path uses (modules/false_positive_filter.py).
_FILTER = FalsePositiveFilter()


@dataclass(frozen=True)
class AdmitResult:
    """The gate's decision for one finding (never ``confirmed``)."""

    admitted: bool
    reason: str
    verification_status_hint: VerificationHint
    extractor: str = ""
    evidence_ref: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        """JSON-serialisable decision (the run record representation)."""
        return {
            "admitted": self.admitted,
            "reason": self.reason,
            "verification_status_hint": self.verification_status_hint,
            "extractor": self.extractor,
            "evidence_ref": self.evidence_ref,
        }


def _payload_of(finding: Dict[str, Any]) -> str:
    """The payload the tool says it sent (``payload_sent`` else ``payload``)."""
    for key in ("payload_sent", "payload"):
        value = finding.get(key)
        if isinstance(value, str) and value:
            return value
    return ""


def _response(entry: Any) -> Dict[str, Any]:
    """The ``response`` object of an evidence entry ({} when absent)."""
    if not isinstance(entry, dict):
        return {}
    response = entry.get("response")
    return response if isinstance(response, dict) else {}


def _response_body(entry: Any) -> str:
    """The captured response body excerpt of an evidence entry ('' when absent)."""
    body = _response(entry).get("body_excerpt")
    return body if isinstance(body, str) else ""


def _response_status(entry: Any) -> Optional[int]:
    """The captured HTTP status of an evidence entry (``None`` when absent)."""
    status = _response(entry).get("status")
    return status if isinstance(status, int) and not isinstance(status, bool) else None


def _response_headers(entry: Any) -> Dict[str, str]:
    """The captured response headers of an evidence entry, keyed lower-case."""
    headers = _response(entry).get("headers")
    if not isinstance(headers, dict):
        return {}
    return {str(name).lower(): str(value) for name, value in headers.items()}


def _request_url(entry: Any) -> str:
    """The captured request URL of an evidence entry ('' when absent)."""
    if not isinstance(entry, dict):
        return ""
    request = entry.get("request")
    if not isinstance(request, dict):
        return ""
    url = request.get("url")
    return url if isinstance(url, str) else ""


def _request_body(entry: Any) -> str:
    """The captured request body excerpt of an evidence entry ('' when absent)."""
    if not isinstance(entry, dict):
        return ""
    request = entry.get("request")
    if not isinstance(request, dict):
        return ""
    body = request.get("body_excerpt")
    return body if isinstance(body, str) else ""


def headers_scope_of(entry: Any) -> str:
    """``response.headers_scope`` of an evidence entry.

    Entries written before Phase 4 carry no field and are treated as
    ``allowlist`` (docs §I.2): only a ``complete`` capture — the §H.4
    full-traffic capture — can prove that a header is absent.
    """
    scope = _response(entry).get("headers_scope")
    if scope == HEADERS_SCOPE_COMPLETE:
        return HEADERS_SCOPE_COMPLETE
    return HEADERS_SCOPE_ALLOWLIST


def _url_key(url: str) -> Optional[Tuple[str, str, str, str]]:
    """``(scheme, netloc, path, query)`` for a URL, or ``None`` when unparseable."""
    try:
        parts = urlsplit((url or "").strip())
    except ValueError:
        return None
    if not parts.scheme or not parts.netloc:
        return None
    return (parts.scheme.lower(), parts.netloc.lower(),
            (parts.path or "").rstrip("/"), parts.query)


def _same_url(claimed: str, captured: str) -> bool:
    """True when a claimed URL and the captured request URL are the same resource."""
    left, right = _url_key(claimed), _url_key(captured)
    return left is not None and right is not None and left == right


def evidence_refs_of(finding: Dict[str, Any]) -> List[str]:
    """Evidence ids the finding points at: ``evidence_ref`` first, then ``evidence_refs``."""
    refs: List[str] = []
    primary = finding.get("evidence_ref")
    if isinstance(primary, str) and primary:
        refs.append(primary)
    extra = finding.get("evidence_refs")
    if isinstance(extra, (list, tuple)):
        for ref in extra:
            if isinstance(ref, str) and ref and ref not in refs:
                refs.append(ref)
    return refs


# ── claim parsers (a fixed parse of the finding's own ``evidence`` text) ─────

_HEADER_MISSING_RE = re.compile(
    r"^GET\s+(?P<url>\S+)\s+(?:→|->)\s+Response\s+missing:\s*(?P<name>[A-Za-z0-9-]+)\s*$")
_HEADER_VALUE_RE = re.compile(r"^(?P<name>[A-Za-z][A-Za-z0-9-]{1,63}):\s?(?P<value>.*)$", re.S)
_HSTS_MISSING_RE = re.compile(r"^No '(?P<name>[A-Za-z0-9-]+)' header found\s*$")
_TARGET_SCHEME_RE = re.compile(r"^Target scheme:\s*(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*)\s*$")
_HTTP_GET_RE = re.compile(r"^HTTP GET\s+(?P<url>\S+)\s+(?:→|->)\s+(?P<status>\d{3})\s*$")
_PATTERN_NEAR_RE = re.compile(r"^Pattern matched near:\s*(?P<repr>.*)$", re.S)
_URL_CLAIM_RE = re.compile(r"^URL:\s*(?P<url>\S+)\s*$")
_INFO_CONTAINS_RE = re.compile(
    r"^GET\s+(?P<url>\S+)\s+(?:→|->)\s+Response contains:\s*(?P<signal>.*)$", re.S)
_INFO_RESPONSE_RE = re.compile(
    r"^GET\s+(?P<url>\S+)\s+(?:→|->)\s+HTTP\s+(?P<status>\d{3})(?P<rest>.*)$", re.S)


def _parse_header_claim(evidence: Any) -> Optional[Dict[str, Any]]:
    """``header`` claim: ``GET <url> → Response missing: <H>`` or ``<H>: <value>``."""
    text = evidence.strip() if isinstance(evidence, str) else ""
    if not text:
        return None
    match = _HEADER_MISSING_RE.match(text)
    if match:
        return {"kind": "missing", "name": match.group("name"), "url": match.group("url")}
    match = _HEADER_VALUE_RE.match(text)
    if match:
        return {"kind": "value", "name": match.group("name"), "value": match.group("value")}
    return None


def _parse_crypto_claim(evidence: Any) -> Optional[Dict[str, Any]]:
    """``crypto`` claim from a cryptographic-failures ``evidence`` line."""
    text = evidence.strip() if isinstance(evidence, str) else ""
    if not text:
        return None
    match = _TARGET_SCHEME_RE.match(text)
    if match:
        return {"kind": "scheme", "scheme": match.group("scheme").lower()}
    match = _HTTP_GET_RE.match(text)
    if match:
        return {"kind": "http_get", "url": match.group("url"),
                "status": int(match.group("status"))}
    match = _PATTERN_NEAR_RE.match(text)
    if match:
        try:
            snippet = ast.literal_eval(match.group("repr").strip())
        except (ValueError, SyntaxError):
            return None
        return {"kind": "body", "snippet": snippet} if isinstance(snippet, str) else None
    match = _HSTS_MISSING_RE.match(text)
    if match:
        return {"kind": "missing", "name": match.group("name")}
    match = _URL_CLAIM_RE.match(text)
    if match:
        return {"kind": "url", "url": match.group("url")}
    match = _HEADER_VALUE_RE.match(text)
    if match:
        name = match.group("name")
        if name.lower() == "set-cookie":
            return {"kind": "cookie"}
        return {"kind": "value", "name": name, "value": match.group("value")}
    return None


def _parse_info_claim(evidence: Any) -> Optional[Dict[str, Any]]:
    """``info`` claim from an information-disclosure ``evidence`` line."""
    text = evidence.strip() if isinstance(evidence, str) else ""
    if not text:
        return None
    match = _INFO_CONTAINS_RE.match(text)
    if match:
        signal = match.group("signal").strip()
        if len(signal) >= 2 and signal[0] == "'" and signal[-1] == "'":
            signal = signal[1:-1]
        if not signal:
            return None
        return {"kind": "contains", "url": match.group("url"), "signal": signal}
    match = _INFO_RESPONSE_RE.match(text)
    if match:
        url = match.group("url")
        status = int(match.group("status"))
        rest = match.group("rest").strip()
        lowered = rest.lower()
        if "content validated" in lowered:
            return {"kind": "content", "url": url, "status": status}
        if "disallow:" in lowered:
            tail = rest[lowered.index("disallow:") + len("disallow:"):]
            paths = [item.strip() for item in tail.split(",") if item.strip()]
            if not paths:
                return None
            return {"kind": "robots", "url": url, "status": status, "paths": paths}
        return {"kind": "status", "url": url, "status": status}
    return None


_NMAP_PORT_RE = re.compile(
    r"^nmap: (?P<host>\S+) (?P<port>\d{1,5})/(?P<proto>tcp|udp) open(?P<tail>.*)$")
_NMAP_HOST_SCRIPT_RE = re.compile(
    r"^nmap: (?P<host>\S+) host script (?P<script>[A-Za-z0-9._-]+)$")


def _parse_nmap_claim(evidence: Any) -> Optional[Dict[str, Any]]:
    """``nmap`` claim: ``nmap: <host> <port>/<proto> open[ …]`` or a host script."""
    text = evidence.strip() if isinstance(evidence, str) else ""
    if not text:
        return None
    match = _NMAP_HOST_SCRIPT_RE.match(text)
    if match:
        return {"kind": "host_script", "host": match.group("host"),
                "script": match.group("script")}
    match = _NMAP_PORT_RE.match(text)
    if not match:
        return None
    claim: Dict[str, Any] = {"host": match.group("host"), "port": match.group("port"),
                             "proto": match.group("proto")}
    tail = match.group("tail").strip()
    if not tail:
        return dict(claim, kind="open")
    if tail.startswith("script "):
        script = tail[len("script "):].strip()
        return dict(claim, kind="script", script=script) if script else None
    return dict(claim, kind="service", service=tail)


_SUBDOMAIN_CLAIM_RE = re.compile(
    r"^subdomains: (?P<host>[A-Za-z0-9][A-Za-z0-9.-]*) listed in "
    r"(?P<domain>[A-Za-z0-9][A-Za-z0-9.-]*) output$")


def _parse_subdomains_claim(evidence: Any) -> Optional[Dict[str, Any]]:
    """``subdomains`` claim: ``subdomains: <host> listed in <domain> output``."""
    text = evidence.strip() if isinstance(evidence, str) else ""
    if not text:
        return None
    match = _SUBDOMAIN_CLAIM_RE.match(text)
    if not match:
        return None
    return {"host": match.group("host").lower().rstrip("."),
            "domain": match.group("domain").lower().rstrip(".")}


_SERVER_CLAIM_RE = re.compile(r"^server: (?P<header>[A-Za-z0-9-]{2,64}):\s?(?P<value>.+)$")
_TECH_CLAIM_RE = re.compile(r"^tech: (?P<kind>generator|marker)=(?P<value>.+)$")
_LOOKUP_CLAIM_RE = re.compile(
    r"^lookup: (?P<cve>CVE-\d{4}-\d{4,}) matched (?P<version>\S+)$", re.IGNORECASE)


def _parse_server_analysis_claim(evidence: Any) -> Optional[Dict[str, Any]]:
    """``server_analysis`` claim: ``server: <Header>: <value>`` or ``tech: <k>=<v>``."""
    text = evidence.strip() if isinstance(evidence, str) else ""
    if not text:
        return None
    match = _TECH_CLAIM_RE.match(text)
    if match:
        value = match.group("value").strip()
        return {"kind": "tech", "marker": match.group("kind"),
                "value": value} if value else None
    match = _SERVER_CLAIM_RE.match(text)
    if match:
        return {"kind": "banner", "header": match.group("header"),
                "value": match.group("value").strip()}
    return None


def _parse_vuln_lookup_claim(evidence: Any) -> Optional[Dict[str, Any]]:
    """``vuln_lookup`` claim: ``lookup: <cve_id> matched <version>``."""
    text = evidence.strip() if isinstance(evidence, str) else ""
    if not text:
        return None
    match = _LOOKUP_CLAIM_RE.match(text)
    if not match:
        return None
    return {"cve": match.group("cve").upper(), "version": match.group("version")}


_BROWSER_SECRET_RE = re.compile(
    r"^browser: secret (?P<secret_type>[a-z0-9-]+) in (?P<url>\S+) \[REDACTED\]$")
_BROWSER_THIRD_PARTY_RE = re.compile(
    r"^browser: third-party script (?P<script_url>\S+) on (?P<page_url>\S+)$")
_BROWSER_DOM_XSS_RE = re.compile(
    r"^browser: dom-xss (?P<pattern_id>\S+) in (?P<page_url>\S+)$")
_BROWSER_FORM_RE = re.compile(
    r"^browser: form (?P<method>[A-Za-z]+) (?P<action>\S+) on (?P<page_url>\S+)$")
_BROWSER_OUT_OF_SCOPE_RE = re.compile(
    r"^browser: out-of-scope request (?P<url>\S+) from (?P<page_url>\S+)$")
_BROWSER_PAUSED_RE = re.compile(
    r"^browser: host paused (?P<host>\S+) from (?P<page_url>\S+)$")
_BROWSER_WEBSOCKET_RE = re.compile(
    r"^browser: out-of-scope websocket (?P<url>\S+) from (?P<page_url>\S+)$")


def _parse_browser_claim(evidence: Any) -> Optional[Dict[str, Any]]:
    """``browser`` claim from a browser-tool ``evidence`` line (§K.3)."""
    text = evidence.strip() if isinstance(evidence, str) else ""
    if not text:
        return None
    match = _BROWSER_SECRET_RE.match(text)
    if match:
        return {"kind": "secret", "secret_type": match.group("secret_type"),
                "url": match.group("url")}
    match = _BROWSER_THIRD_PARTY_RE.match(text)
    if match:
        return {"kind": "third_party_script", "script_url": match.group("script_url"),
                "page_url": match.group("page_url")}
    match = _BROWSER_DOM_XSS_RE.match(text)
    if match:
        return {"kind": "dom_xss", "pattern_id": match.group("pattern_id"),
                "page_url": match.group("page_url")}
    match = _BROWSER_FORM_RE.match(text)
    if match:
        return {"kind": "form", "method": match.group("method").lower(),
                "action": match.group("action"), "page_url": match.group("page_url")}
    match = _BROWSER_OUT_OF_SCOPE_RE.match(text)
    if match:
        return {"kind": "out_of_scope_request", "url": match.group("url"),
                "page_url": match.group("page_url")}
    match = _BROWSER_PAUSED_RE.match(text)
    if match:
        return {"kind": "host_paused", "host": match.group("host"),
                "page_url": match.group("page_url")}
    match = _BROWSER_WEBSOCKET_RE.match(text)
    if match:
        return {"kind": "out_of_scope_websocket", "url": match.group("url"),
                "page_url": match.group("page_url")}
    return None


_LFI_CLAIM_RE = re.compile(
    r"^lfi: (?P<url>\S+) param (?P<param>\S+) file (?P<file_id>\S+) marker (?P<signature>\S+)$")
_SSTI_CLAIM_RE = re.compile(
    r"^ssti: (?P<url>\S+) param (?P<param>\S+) expr (?P<expr>.+?) result (?P<result>\d+)$")
_SSTI_TIME_CLAIM_RE = re.compile(
    r"^ssti: (?P<url>\S+) param (?P<param>\S+) time (?P<payload>.+?) "
    r"delay (?P<delay>\d+(?:\.\d+)?)$")


def _parse_lfi_claim(evidence: Any) -> Optional[Dict[str, Any]]:
    """``lfi`` claim: ``lfi: <url> param <param> file <file_id> marker <signature>`` (§L.5)."""
    text = evidence.strip() if isinstance(evidence, str) else ""
    if not text:
        return None
    match = _LFI_CLAIM_RE.match(text)
    if not match:
        return None
    return {"kind": "file", "url": match.group("url"), "param": match.group("param"),
            "file_id": match.group("file_id"), "signature": match.group("signature")}


def _parse_ssti_claim(evidence: Any) -> Optional[Dict[str, Any]]:
    """``ssti`` claim — expression/result, or the shared time-based shape (§L.5)."""
    text = evidence.strip() if isinstance(evidence, str) else ""
    if not text:
        return None
    match = _SSTI_CLAIM_RE.match(text)
    if match:
        return {"kind": "expr", "url": match.group("url"), "param": match.group("param"),
                "expr": match.group("expr"), "result": match.group("result")}
    match = _SSTI_TIME_CLAIM_RE.match(text)
    if match:
        return {"kind": "time", "url": match.group("url"), "param": match.group("param"),
                "payload": match.group("payload"), "delay": match.group("delay")}
    return None


_XXE_CLAIM_RE = re.compile(
    r"^xxe: (?P<url>\S+) param (?P<param>\S+) file (?P<file_id>\S+) marker (?P<signature>\S+)$")
_CMDI_OUTPUT_CLAIM_RE = re.compile(
    r"^cmdi: (?P<url>\S+) param (?P<param>\S+) marker (?P<marker>uid=|gid=|groups=)$")
_CMDI_TIME_CLAIM_RE = re.compile(
    r"^cmdi: (?P<url>\S+) param (?P<param>\S+) time (?P<payload>.+?) "
    r"delay (?P<delay>\d+(?:\.\d+)?)$")


def _parse_xxe_claim(evidence: Any) -> Optional[Dict[str, Any]]:
    """``xxe`` claim: ``xxe: <url> param <param> file <file_id> marker <signature>`` (§L.5)."""
    text = evidence.strip() if isinstance(evidence, str) else ""
    if not text:
        return None
    match = _XXE_CLAIM_RE.match(text)
    if not match:
        return None
    return {"kind": "file", "url": match.group("url"), "param": match.group("param"),
            "file_id": match.group("file_id"), "signature": match.group("signature")}


def _parse_cmdi_claim(evidence: Any) -> Optional[Dict[str, Any]]:
    """``command_injection`` claim — output marker, or the shared time-based shape (§L.5)."""
    text = evidence.strip() if isinstance(evidence, str) else ""
    if not text:
        return None
    match = _CMDI_OUTPUT_CLAIM_RE.match(text)
    if match:
        return {"kind": "output", "url": match.group("url"), "param": match.group("param"),
                "marker": match.group("marker")}
    match = _CMDI_TIME_CLAIM_RE.match(text)
    if match:
        return {"kind": "time", "url": match.group("url"), "param": match.group("param"),
                "payload": match.group("payload"), "delay": match.group("delay")}
    return None


_NOSQLI_ERROR_CLAIM_RE = re.compile(
    r"^nosqli: (?P<url>\S+) param (?P<param>\S+) marker (?P<marker>.+)$")
_NOSQLI_TIME_CLAIM_RE = re.compile(
    r"^nosqli: (?P<url>\S+) param (?P<param>\S+) time (?P<payload>.+?) "
    r"delay (?P<delay>\d+(?:\.\d+)?)$")
_NOSQLI_BOOLEAN_CLAIM_RE = re.compile(
    r"^nosqli: (?P<url>\S+) param (?P<param>\S+) boolean contrast "
    r"(?P<true_payload>\{.*?\}) (?P<false_payload>\{.*\})$")


def _parse_nosqli_claim(evidence: Any) -> Optional[Dict[str, Any]]:
    """``nosqli`` claim — error marker, time-based shape or boolean contrast (§M.5)."""
    text = evidence.strip() if isinstance(evidence, str) else ""
    if not text:
        return None
    match = _NOSQLI_TIME_CLAIM_RE.match(text)
    if match:
        return {"kind": "time", "url": match.group("url"), "param": match.group("param"),
                "payload": match.group("payload"), "delay": match.group("delay")}
    match = _NOSQLI_BOOLEAN_CLAIM_RE.match(text)
    if match:
        return {"kind": "boolean", "url": match.group("url"), "param": match.group("param"),
                "true_payload": match.group("true_payload"),
                "false_payload": match.group("false_payload")}
    match = _NOSQLI_ERROR_CLAIM_RE.match(text)
    if match:
        return {"kind": "error", "url": match.group("url"), "param": match.group("param"),
                "marker": match.group("marker")}
    return None


_LDAP_CLAIM_RE = re.compile(
    r"^ldap: (?P<url>\S+) param (?P<param>\S+) engine (?P<engine>\S+) marker (?P<marker>.+)$")
_DESER_CLAIM_RE = re.compile(
    r"^deser: (?P<url>\S+) engine (?P<engine>\S+) marker (?P<marker>.+)$")
_XPATH_CLAIM_RE = re.compile(
    r"^xpath: (?P<url>\S+) param (?P<param>\S+) marker (?P<marker>.+)$")


def _parse_ldap_claim(evidence: Any) -> Optional[Dict[str, Any]]:
    """``ldap`` claim: ``ldap: <url> param <param> engine <engine> marker <signature>``."""
    text = evidence.strip() if isinstance(evidence, str) else ""
    if not text:
        return None
    match = _LDAP_CLAIM_RE.match(text)
    if not match:
        return None
    return {"kind": "error", "url": match.group("url"), "param": match.group("param"),
            "engine": match.group("engine"), "marker": match.group("marker")}


def _parse_deser_claim(evidence: Any) -> Optional[Dict[str, Any]]:
    """``deser`` claim: ``deser: <url> engine <engine> marker <marker>``."""
    text = evidence.strip() if isinstance(evidence, str) else ""
    if not text:
        return None
    match = _DESER_CLAIM_RE.match(text)
    if not match:
        return None
    return {"kind": "error", "url": match.group("url"), "engine": match.group("engine"),
            "marker": match.group("marker")}


def _parse_xpath_claim(evidence: Any) -> Optional[Dict[str, Any]]:
    """``xpath`` claim: ``xpath: <url> param <param> marker <marker>``."""
    text = evidence.strip() if isinstance(evidence, str) else ""
    if not text:
        return None
    match = _XPATH_CLAIM_RE.match(text)
    if not match:
        return None
    return {"kind": "error", "url": match.group("url"), "param": match.group("param"),
            "marker": match.group("marker")}


_GRAPHQL_INTROSPECTION_CLAIM_RE = re.compile(
    r"^graphql: (?P<url>\S+) introspection types (?P<types>\d+)$")
_GRAPHQL_DEPTH_CLAIM_RE = re.compile(
    r"^graphql: (?P<url>\S+) depth (?P<levels>\d+)$")
_GRAPHQL_ALIAS_CLAIM_RE = re.compile(
    r"^graphql: (?P<url>\S+) alias count (?P<count>\d+)$")
_GRAPHQL_BATCH_CLAIM_RE = re.compile(
    r"^graphql: (?P<url>\S+) batch size (?P<size>\d+)$")
_GRAPHQL_ERROR_CLAIM_RE = re.compile(
    r"^graphql: (?P<url>\S+) error disclosure (?P<tag>\S+)$")


def _parse_graphql_claim(evidence: Any) -> Optional[Dict[str, Any]]:
    """``graphql`` claim — introspection, depth, alias, batch or error disclosure (§M.5)."""
    text = evidence.strip() if isinstance(evidence, str) else ""
    if not text:
        return None
    for pattern, kind, key in (
            (_GRAPHQL_INTROSPECTION_CLAIM_RE, "introspection", "types"),
            (_GRAPHQL_DEPTH_CLAIM_RE, "depth", "levels"),
            (_GRAPHQL_ALIAS_CLAIM_RE, "alias", "count"),
            (_GRAPHQL_BATCH_CLAIM_RE, "batch", "size"),
            (_GRAPHQL_ERROR_CLAIM_RE, "error_disclosure", "tag")):
        match = pattern.match(text)
        if match:
            return {"kind": kind, "url": match.group("url"), key: match.group(key)}
    return None


_CLAIM_PARSERS: Dict[str, Any] = {
    "header": _parse_header_claim,
    "crypto": _parse_crypto_claim,
    "info": _parse_info_claim,
    "nmap": _parse_nmap_claim,
    "subdomains": _parse_subdomains_claim,
    "server_analysis": _parse_server_analysis_claim,
    "vuln_lookup": _parse_vuln_lookup_claim,
    "browser": _parse_browser_claim,
    "lfi": _parse_lfi_claim,
    "ssti": _parse_ssti_claim,
    "xxe": _parse_xxe_claim,
    "command_injection": _parse_cmdi_claim,
    "nosqli": _parse_nosqli_claim,
    "ldap": _parse_ldap_claim,
    "deser": _parse_deser_claim,
    "xpath": _parse_xpath_claim,
    "graphql": _parse_graphql_claim,
}


def finding_class(finding: Dict[str, Any]) -> str:
    """Deterministic finding class: ``sqli``, ``xss``, ``header``, ``crypto``,
    ``info`` or ``generic`` (docs §I.1).

    Decided from the finding's own fields only — the module tag first, then the
    CWE id / title / type and whether an XSS finding carries a payload. No
    content from the target and nothing from an LLM is consulted.
    """
    module = str(finding.get("module") or "").lower()
    if module in _MODULE_CLASSES:
        return _MODULE_CLASSES[module]
    cwe = str(finding.get("cwe_id") or "").upper()
    text = " ".join(str(finding.get(key) or "") for key in ("type", "title")).lower()
    if cwe == "CWE-89" or "sql injection" in text:
        return "sqli"
    if (cwe == "CWE-79" or "reflected xss" in text
            or "cross-site scripting" in text) and _payload_of(finding):
        return "xss"
    return "generic"


#: Engine marker token(s) that must appear verbatim in the captured body for a
#: ``union_select_metadata`` proof (Phase 12, §M.6) — DB metadata only.
_SQLI_UNION_ENGINE_MARKERS: Dict[str, Tuple[str, ...]] = {
    "MySQL/MariaDB": ("MySQL", "MariaDB"),
    "PostgreSQL": ("PostgreSQL",),
    "MSSQL": ("Microsoft SQL Server",),
    "Oracle": ("Oracle",),
    "SQLite": ("SQLite",),
}


def _union_proof_of(finding: Dict[str, Any]) -> Optional[Tuple[str, str]]:
    """``(engine, version)`` from a ``union_select_metadata`` finding, or ``None``."""
    if finding.get("proof") != "union_select_metadata":
        return None
    db_version = finding.get("db_version")
    if not isinstance(db_version, dict):
        return None
    engine, version = db_version.get("engine"), db_version.get("version")
    if not isinstance(engine, str) or not isinstance(version, str) or not engine or not version:
        return None
    return engine, version


def _extract_sqli(finding: Dict[str, Any], entry: Any) -> Tuple[bool, str]:
    """SQLi: the FPF DB-error-signature validator, or the UNION DB-metadata proof.

    The existing check is unchanged for findings without a ``proof`` field. A finding
    that claims ``proof = "union_select_metadata"`` (Phase 12, §M.6) is admitted only
    when its ``db_version`` engine marker and version string both appear verbatim in
    the captured response body — a malformed or unbound proof is refused (fail closed).
    """
    body = _response_body(entry)
    if not body:
        return False, "no response body captured in the evidence entry"
    if finding.get("proof") == "union_select_metadata":
        proof = _union_proof_of(finding)
        if proof is None:
            return False, ("the finding claims a union_select_metadata proof but carries no "
                           "db_version {engine, version} fields (fail closed)")
        engine, version = proof
        markers = _SQLI_UNION_ENGINE_MARKERS.get(engine)
        if markers is None:
            return False, f"unknown DB engine {engine!r} for the union_select_metadata proof"
        if version not in body or not any(marker in body for marker in markers):
            return False, (f"the union_select_metadata proof is not bound: the {engine} marker "
                           f"and version {version!r} do not both appear verbatim in the "
                           "captured response body")
        return True, (f"union_select_metadata proof: the {engine} marker and version "
                      f"{version!r} appear verbatim in the captured response body "
                      "(DB metadata only)")
    decision = _FILTER.evaluate_sqli(payload=_payload_of(finding), response_body=body)
    return bool(decision.keep), decision.reason


def _extract_xss(finding: Dict[str, Any], entry: Any) -> Tuple[bool, str]:
    """XSS: the existing FPF unencoded-reflection validator over the captured body."""
    payload = _payload_of(finding)
    if not payload:
        return False, "no payload recorded on the finding — reflection cannot be verified"
    body = _response_body(entry)
    if not body:
        return False, "no response body captured in the evidence entry"
    decision = _FILTER.evaluate_xss(payload=payload, response_body=body)
    return bool(decision.keep), decision.reason


def _extract_generic(finding: Dict[str, Any], entry: Any) -> Tuple[bool, str]:
    """Generic fallback: the finding's ``evidence`` field verbatim in the body."""
    signal = finding.get("evidence")
    if not isinstance(signal, str) or not signal.strip():
        return False, "the finding carries no evidence field to verify"
    body = _response_body(entry)
    if not body:
        return False, "no response body captured in the evidence entry"
    if signal in body:
        return True, "evidence field appears verbatim in the captured response"
    return False, "evidence field does not appear verbatim in the captured response"


# ── per-class claim extractors (Phase 4, §I.1) ───────────────────────────────

def _require_url(claimed: str, entry: Any) -> Optional[str]:
    """``None`` when the claim's URL matches the captured request URL, else a reason."""
    captured = _request_url(entry)
    if not captured:
        return "no request URL captured in the evidence entry"
    if not _same_url(claimed, captured):
        return (f"claimed URL {claimed!r} does not match the captured request "
                f"URL {captured!r}")
    return None


def _header_claim_allowed(name: str) -> Optional[str]:
    """``None`` when *name* is a response header the store retains, else a reason."""
    if name.lower() not in RESPONSE_HEADER_RETENTION:
        return (f"header {name!r} is not on the response-header retention list — "
                "the claim cannot be verified")
    return None


def _header_absent(entry: Any, name: str) -> Tuple[bool, str]:
    """Verify that *name* is absent from the captured response headers.

    Only a capture marked ``response.headers_scope = "complete"`` can prove
    absence; a partial (``allowlist``) capture — including any entry written
    before Phase 4 — is refused.
    """
    if _response_status(entry) is None and not _response_headers(entry):
        return False, "no response captured in the evidence entry"
    refusal = _header_claim_allowed(name)
    if refusal:
        return False, refusal
    scope = headers_scope_of(entry)
    if scope != HEADERS_SCOPE_COMPLETE:
        return False, (f"absence of header {name!r} cannot be verified: the response "
                       f"headers are a {scope!r} capture; only a complete capture "
                       f"('{HEADERS_SCOPE_COMPLETE}') can prove absence")
    if name.lower() in _response_headers(entry):
        return False, f"header {name!r} is present in the captured response"
    return True, f"header {name!r} is absent from the complete captured response headers"


def _header_present(entry: Any, name: str, value: str) -> Tuple[bool, str]:
    """Verify *name* is present — and its value matches the claim — in the capture."""
    refusal = _header_claim_allowed(name)
    if refusal:
        return False, refusal
    stored = _response_headers(entry).get(name.lower())
    if stored is None:
        return False, f"header {name!r} is not present in the captured response"
    claimed = (value or "").strip()
    if not claimed:
        return True, f"header {name!r} is present in the captured response"
    if claimed in stored:
        return True, f"header {name!r} value matches the captured response"
    if len(stored) >= EXCERPT_CAP and claimed.startswith(stored):
        return True, (f"header {name!r} value matches the captured (truncated) "
                      "response header")
    return False, f"header {name!r} value does not match the claim ({claimed[:60]!r})"


def _extract_header(finding: Dict[str, Any], entry: Any,
                    claim: Dict[str, Any]) -> Tuple[bool, str]:
    """``header`` claim (header_auditor evidence) against the captured response."""
    if claim["kind"] == "missing":
        refusal = _require_url(claim.get("url", ""), entry)
        if refusal:
            return False, refusal
        return _header_absent(entry, claim["name"])
    return _header_present(entry, claim["name"], claim.get("value", ""))


def _extract_crypto(finding: Dict[str, Any], entry: Any,
                    claim: Dict[str, Any]) -> Tuple[bool, str]:
    """``crypto`` claim (cryptographic_failures evidence) against the capture."""
    kind = claim["kind"]
    if kind == "cookie":
        return False, ("Set-Cookie values are never stored in the evidence store "
                       "(§G.1) — the cookie claim cannot be verified")
    if kind == "scheme":
        captured = _request_url(entry)
        key = _url_key(captured)
        if key is None:
            return False, "no request URL captured in the evidence entry"
        if key[0] == claim["scheme"]:
            return True, f"captured request URL scheme is {key[0]!r}"
        return False, f"captured request URL scheme is {key[0]!r}, not {claim['scheme']!r}"
    if kind == "http_get":
        refusal = _require_url(claim["url"], entry)
        if refusal:
            return False, refusal
        status = _response_status(entry)
        if status == claim["status"]:
            return True, f"captured response status is {status}"
        return False, f"captured response status is {status!r}, not {claim['status']}"
    if kind == "body":
        body = _response_body(entry)
        if not body:
            return False, "no response body captured in the evidence entry"
        if claim["snippet"] and claim["snippet"] in body:
            return True, "the matched snippet appears verbatim in the captured body"
        return False, "the matched snippet does not appear in the captured body"
    if kind == "url":
        captured = _request_url(entry)
        if not captured:
            return False, "no request URL captured in the evidence entry"
        if claim["url"] in captured or _same_url(claim["url"], captured):
            return True, "the claimed URL is the captured request URL"
        return False, (f"claimed URL {claim['url']!r} does not match the captured "
                       f"request URL {captured!r}")
    if kind == "missing":
        # The evidence text of an HSTS absence claim carries no URL, so the
        # claim is anchored to the finding's own ``url``: only a capture of that
        # resource can prove the header absent (never, say, the module's
        # plain-HTTP probe, which can never carry HSTS).
        anchor = finding.get("url")
        if not isinstance(anchor, str) or not anchor.strip():
            return False, (f"the finding carries no URL — the absence of "
                           f"{claim['name']!r} cannot be anchored to a capture")
        refusal = _require_url(anchor, entry)
        if refusal:
            return False, refusal
        return _header_absent(entry, claim["name"])
    return _header_present(entry, claim["name"], claim.get("value", ""))


def _extract_info(finding: Dict[str, Any], entry: Any,
                  claim: Dict[str, Any]) -> Tuple[bool, str]:
    """``info`` claim (information_disclosure evidence) against the capture."""
    refusal = _require_url(claim.get("url", ""), entry)
    if refusal:
        return False, refusal
    if claim["kind"] == "contains":
        body = _response_body(entry)
        if not body:
            return False, "no response body captured in the evidence entry"
        if claim["signal"] in body:
            return True, "the claimed signal appears verbatim in the captured body"
        return False, "the claimed signal does not appear in the captured body"
    status = _response_status(entry)
    if status != claim["status"]:
        return False, f"captured response status is {status!r}, not {claim['status']}"
    if claim["kind"] == "status":
        return True, f"captured response status is {status}"
    body = _response_body(entry)
    if not body:
        return False, "no response body captured in the evidence entry"
    if claim["kind"] == "content":
        return True, f"captured response status {status} with a captured body"
    missing = [path for path in claim["paths"] if path not in body]
    if missing:
        return False, f"listed paths not in the captured body: {missing[:3]}"
    return True, "every listed path appears in the captured robots.txt body"


def _has_script(parent: Any, script_id: str) -> bool:
    """True when *parent* (a ``<nmap_host>`` or ``<port>``) holds that script id."""
    return any(element.get("id") == script_id for element in parent.iter("script"))


def _extract_nmap(finding: Dict[str, Any], entry: Any,
                  claim: Dict[str, Any]) -> Tuple[bool, str]:
    """``nmap`` claim verified against the recorded, bounded ``<nmap_host>`` XML."""
    capture = _response_body(entry)
    if not capture:
        return False, "no nmap capture recorded in the evidence entry"
    try:
        # The capture is this project's own nmap tool's bounded XML block.
        root = ET.fromstring(capture)          # nosec B314
    except ET.ParseError:
        return False, "the nmap capture is not parsable XML"
    known_hosts = {str(element.get("addr") or "").lower()
                   for element in root.findall("address")}
    known_hosts |= {str(element.get("name") or "").lower()
                    for element in root.findall("hostname")}
    known_hosts.discard("")
    if str(claim.get("host") or "").lower() not in known_hosts:
        return False, (f"claimed host {claim.get('host')!r} is not a host of the "
                       "nmap capture")
    if claim["kind"] == "host_script":
        if _has_script(root, claim["script"]):
            return True, f"script {claim['script']!r} is in the nmap capture"
        return False, f"script {claim['script']!r} is not in the nmap capture"
    port_el = None
    for element in root.findall("port"):
        if (element.get("portid") == claim["port"]
                and element.get("protocol") == claim["proto"]):
            port_el = element
            break
    where = f"{claim['port']}/{claim['proto']}"
    if port_el is None:
        return False, f"port {where} is not in the nmap capture"
    state = port_el.find("state")
    if state is None or state.get("state") != "open":
        return False, f"port {where} is not open in the nmap capture"
    if claim["kind"] == "open":
        return True, f"port {where} is open in the nmap capture"
    if claim["kind"] == "script":
        if _has_script(port_el, claim["script"]):
            return True, f"script {claim['script']!r} is in the nmap capture"
        return False, f"script {claim['script']!r} is not in the nmap capture"
    service = port_el.find("service")
    captured = " ".join(value for value in (
        service.get("product") if service is not None else None,
        service.get("version") if service is not None else None) if value)
    if captured == claim["service"]:
        return True, f"the captured service string matches {captured!r}"
    return False, (f"claimed service {claim['service']!r} does not match the captured "
                   f"{captured!r}")


def _extract_subdomains(finding: Dict[str, Any], entry: Any,
                        claim: Dict[str, Any]) -> Tuple[bool, str]:
    """``subdomains`` claim verified against the recorded discovery output line."""
    capture = _response_body(entry)
    if not capture:
        return False, "no discovery output captured in the evidence entry"
    host, domain = claim["host"], claim["domain"]
    if not host.endswith("." + domain):
        return False, (f"claimed host {host!r} is not under the claimed domain "
                       f"{domain!r}")
    # The host must appear as a whole token (never as a substring of a longer
    # name, e.g. ``api.example.com`` inside ``api.example.com.evil.net``); it
    # ending in ``.<domain>`` is what ties the claim to the domain.
    pattern = rf"(?<![A-Za-z0-9.-]){re.escape(host)}(?![A-Za-z0-9.-])"
    if not re.search(pattern, capture, re.IGNORECASE):
        return False, (f"claimed host {host!r} does not appear in the captured "
                       "discovery output")
    return True, f"{host!r} appears in the captured discovery output"


def _extract_server_analysis(finding: Dict[str, Any], entry: Any,
                             claim: Dict[str, Any]) -> Tuple[bool, str]:
    """``server_analysis`` claim: a banner in the stored headers, tech in the body."""
    if claim["kind"] == "banner":
        return _header_present(entry, claim["header"], claim["value"])
    body = _response_body(entry)
    if not body:
        return False, "no response body captured in the evidence entry"
    value = claim["value"]
    if value in body:
        return True, (f"tech {claim['marker']} {value!r} appears verbatim in the "
                      "captured body")
    return False, (f"tech {claim['marker']} {value!r} does not appear in the captured "
                   "body")


def _extract_vuln_lookup(finding: Dict[str, Any], entry: Any,
                         claim: Dict[str, Any]) -> Tuple[bool, str]:
    """``vuln_lookup`` claim verified against the recorded lookup line (offline)."""
    capture = _response_body(entry)
    if not capture:
        return False, "no lookup output recorded in the evidence entry"
    cve, version = claim["cve"], claim["version"]
    if cve not in capture.upper():
        return False, (f"claimed CVE id {cve!r} does not appear in the recorded "
                       "lookup line")
    pattern = rf"(?<![A-Za-z0-9._-]){re.escape(version)}(?![A-Za-z0-9._-])"
    if not re.search(pattern, capture):
        return False, (f"claimed version {version!r} does not appear in the recorded "
                       "lookup line")
    return True, f"{cve} matched {version} in the recorded lookup line"


#: The §K.4 reason: what the gate verified and what it cannot verify.
_BROWSER_SECRET_REASON = (
    "the redaction marker and its context were located verbatim in the captured "
    "script excerpt; the secret value is not stored (§G.1) and cannot be "
    "independently confirmed from redacted evidence — inspect the bundle yourself")


def _extract_browser(finding: Dict[str, Any], entry: Any,
                     claim: Dict[str, Any]) -> Tuple[bool, str]:
    """``browser`` claim verified against the captured page / script excerpt (§K.3, §K.4)."""
    kind = claim.get("kind")
    body = _response_body(entry)
    if not body:
        return False, "no browser capture recorded in the evidence entry"
    if kind == "secret":
        return _extract_browser_secret(finding, entry, claim, body)
    if kind in ("third_party_script", "dom_xss", "form"):
        refusal = _require_url(claim.get("page_url", ""), entry)
        if refusal:
            return False, refusal
        if kind == "third_party_script":
            return _extract_browser_third_party(finding, claim, body)
        if kind == "dom_xss":
            return _extract_browser_dom_xss(finding, claim, body)
        return _extract_browser_form(finding, claim, body)
    refusal = _require_url(claim.get("page_url", ""), entry)
    if refusal:
        return False, refusal
    if kind == "out_of_scope_request":
        if claim["url"] not in body or claim["page_url"] not in body:
            return False, ("the recorded block line does not carry the claimed request URL "
                           "and page URL verbatim")
        return True, f"the blocked out-of-scope request {claim['url']!r} is in the record"
    if kind == "host_paused":
        if claim["host"] not in body or claim["page_url"] not in body:
            return False, ("the recorded pause line does not carry the claimed host and "
                           "page URL verbatim")
        return True, f"the paused host {claim['host']!r} is in the record"
    if kind == "out_of_scope_websocket":
        if claim["url"] not in body or claim["page_url"] not in body:
            return False, ("the recorded close line does not carry the claimed WebSocket "
                           "URL and page URL verbatim")
        return True, f"the closed out-of-scope websocket {claim['url']!r} is in the record"
    return False, f"unknown browser claim kind {kind!r}"


def _extract_browser_secret(finding: Dict[str, Any], entry: Any, claim: Dict[str, Any],
                            body: str) -> Tuple[bool, str]:
    """Secret-in-JS: marker + context verbatim in the capture — ``suspected`` only (§K.4)."""
    if claim["secret_type"] not in SECRET_TYPES:
        return False, (f"secret type {claim['secret_type']!r} is not one of the frozen "
                       "secret types")
    refusal = _require_url(claim["url"], entry)
    if refusal:
        return False, refusal
    context = finding.get("secret_context")
    if not isinstance(context, str) or "[REDACTED]" not in context:
        return False, ("the finding carries no redacted secret context — the claim "
                       "cannot be verified")
    if context not in body:
        return False, ("the claimed secret context does not appear verbatim in the "
                       "captured script excerpt")
    return True, _BROWSER_SECRET_REASON


def _extract_browser_third_party(finding: Dict[str, Any], claim: Dict[str, Any],
                                 body: str) -> Tuple[bool, str]:
    """Third-party script: the script reference verbatim in the captured page."""
    script_url, page_url = claim["script_url"], claim["page_url"]
    script_key, page_key = _url_key(script_url), _url_key(page_url)
    if script_key is None or page_key is None:
        return False, "the claimed script or page URL is not a valid URL"
    if script_key[:2] == page_key[:2]:
        return False, (f"claimed script {script_url!r} is same-origin with the page — "
                       "not a third-party script")
    raw = finding.get("script_src")
    raw = raw if isinstance(raw, str) and raw else script_url
    if raw not in body:
        return False, ("the claimed script reference does not appear verbatim in the "
                       "captured page excerpt")
    if urljoin(page_url, raw) != script_url:
        return False, (f"the captured reference {raw!r} does not resolve to the claimed "
                       f"script URL {script_url!r}")
    return True, f"third-party script {script_url!r} is referenced in the captured page"


def _extract_browser_dom_xss(finding: Dict[str, Any], claim: Dict[str, Any],
                             body: str) -> Tuple[bool, str]:
    """DOM-XSS signal: a frozen pattern id and its snippet verbatim in the HTML."""
    if claim["pattern_id"] not in DOM_XSS_PATTERN_IDS:
        return False, f"pattern {claim['pattern_id']!r} is not in the frozen table"
    snippet = finding.get("dom_pattern")
    if not isinstance(snippet, str) or not snippet:
        return False, "the finding carries no matched DOM-XSS snippet"
    if snippet not in body:
        return False, ("the claimed DOM-XSS snippet does not appear verbatim in the "
                       "captured rendered-HTML excerpt")
    return True, (f"DOM-XSS pattern {claim['pattern_id']!r} snippet appears verbatim in "
                  "the captured rendered HTML")


def _extract_browser_form(finding: Dict[str, Any], claim: Dict[str, Any],
                          body: str) -> Tuple[bool, str]:
    """Form: the form snippet verbatim in the HTML and re-parsed to the claim."""
    snippet = finding.get("form_snippet")
    if not isinstance(snippet, str) or not snippet:
        return False, "the finding carries no form snippet"
    if snippet not in body:
        return False, ("the claimed form snippet does not appear verbatim in the "
                       "captured rendered-HTML excerpt")
    parsed = parse_form_tag(snippet, claim["page_url"])
    if parsed["method"] != claim["method"] or parsed["action"] != claim["action"]:
        return False, (f"the captured form is {parsed['method']} {parsed['action']!r}, "
                       f"not {claim['method']} {claim['action']!r}")
    return True, (f"form {claim['method']} {claim['action']!r} matches the captured "
                  "rendered HTML")


# ── Phase 8 claim extractors (§L.5) ──────────────────────────────────────────

#: Frozen file-content markers of the LFI module: file_id -> (signature, confirms).
_LFI_MARKERS: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    file_id: (signature, tuple(confirms))
    for file_id, signature, confirms, _severity in LFI_FILE_MARKERS
}

#: Output markers of the command-injection module (the module's frozen table).
_CMDI_MARKERS: Tuple[str, ...] = CMDI_OUTPUT_MARKERS


def _number_in(body: str, value: str) -> bool:
    """True when *value* appears in *body* as a whole number (not inside a longer one)."""
    if not body or not value:
        return False
    return re.search(rf"(?<!\d){re.escape(value)}(?!\d)", body) is not None


def _extract_lfi(finding: Dict[str, Any], entry: Any,
                 claim: Dict[str, Any]) -> Tuple[bool, str]:
    """LFI: the frozen file-marker pair (signature + a confirm string) in the body."""
    body = _response_body(entry)
    if not body:
        return False, "no response body captured in the evidence entry"
    refusal = _require_url(claim.get("url", ""), entry)
    if refusal:
        return False, refusal
    table = _LFI_MARKERS.get(claim.get("file_id", ""))
    if table is None:
        return False, f"file id {claim.get('file_id')!r} is not in the frozen marker table"
    signature, confirms = table
    if claim.get("signature") != signature:
        return False, (f"claimed marker {claim.get('signature')!r} is not the signature of "
                       f"{claim.get('file_id')!r} ({signature!r})")
    if signature not in body:
        return False, (f"the claimed file marker {signature!r} does not appear verbatim in "
                       "the captured response body")
    if not any(confirm in body for confirm in confirms):
        return False, (f"the {claim.get('file_id')!r} marker pair is incomplete: none of its "
                       "confirm strings is in the captured response body")
    return True, (f"the frozen file marker {signature!r} and a confirm string appear "
                  "verbatim in the captured response body")


#: A secret-shaped ``NAME = value`` assignment (field values must never be evidence).
_SSTI_SECRET_SHAPED_RE = re.compile(
    r"(?i)\b(?:SECRET_KEY|PASSWORD|PASSWD|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*"
    r"\s*[:=]\s*(?!\[REDACTED\])['\"]?[^\s,}\]]+")


def _ssti_secret_shaped(finding: Dict[str, Any]) -> bool:
    """True when the finding's evidence or config-field list carries a ``NAME=value`` secret."""
    blob = str(finding.get("evidence") or "")
    fields = finding.get("config_fields")
    if isinstance(fields, list):
        blob += " " + " ".join(str(name) for name in fields)
    return _SSTI_SECRET_SHAPED_RE.search(blob) is not None


def _extract_ssti_config(finding: Dict[str, Any], entry: Any,
                         claim: Dict[str, Any], body: str) -> Tuple[bool, str]:
    """SSTI config-structure proof (Phase 12, §M.7) — field NAMES only, never values."""
    refusal = _require_url(claim.get("url", ""), entry)
    if refusal:
        return False, refusal
    signature = finding.get("config_signature")
    if not isinstance(signature, str) or not signature:
        return False, "a ssti_config_access proof needs a config_signature marker (fail closed)"
    fields = finding.get("config_fields")
    if not isinstance(fields, list):
        return False, "a ssti_config_access proof needs a config_fields list (fail closed)"
    if _ssti_secret_shaped(finding):
        return False, ("the finding's evidence carries a secret-shaped NAME=value — config "
                       "field names only are admitted, never values")
    if signature not in body:
        return False, (f"the config marker {signature!r} does not appear verbatim in the "
                       "captured response body")
    for name in fields:
        if not isinstance(name, str) or not name or name not in body:
            return False, (f"the claimed config field name {name!r} does not appear verbatim "
                           "in the captured response body")
    if not fields and "." not in signature:
        return False, ("the config proof carries neither config field names nor a class-name "
                       "marker (fail closed)")
    return True, (f"config-access proof: the config marker {signature!r} and "
                  f"{len(fields)} field name(s) appear verbatim in the captured (redacted) "
                  "response body; no secret-shaped value is present")


def _extract_ssti(finding: Dict[str, Any], entry: Any,
                  claim: Dict[str, Any]) -> Tuple[bool, str]:
    """SSTI: the probe's re-derived arithmetic result verbatim in the body (or time rule).

    A finding carrying ``proof = "ssti_config_access"`` (Phase 12, §M.7) is verified
    by the config-structure proof instead (field names only).
    """
    body = _response_body(entry)
    if not body:
        return False, "no response body captured in the evidence entry"
    if finding.get("proof") == "ssti_config_access":
        return _extract_ssti_config(finding, entry, claim, body)
    if claim.get("kind") == "time":
        return _extract_time_claim(finding, entry, claim, body)
    refusal = _require_url(claim.get("url", ""), entry)
    if refusal:
        return False, refusal
    expr = claim.get("expr", "")
    payload = _payload_of(finding)
    if not payload:
        return False, ("the finding carries no payload — the computed result cannot be tied "
                       "to a probe")
    if expr != payload:
        return False, (f"claimed expression {expr!r} does not match the finding's payload "
                       f"{payload!r}")
    match = SSTI_PRODUCT_RE.search(expr)
    if match is None:
        return False, (f"claimed expression {expr!r} carries no numeric product — no result "
                       "can be derived from it")
    expected = str(int(match.group(1)) * int(match.group(2)))
    if claim.get("result") != expected:
        return False, (f"claimed result {claim.get('result')!r} is not "
                       f"{match.group(1)}*{match.group(2)} = {expected!r}")
    if not _number_in(body, expected):
        return False, (f"the computed result {expected!r} does not appear in the captured "
                       "response body")
    return True, (f"the probe {expr!r} evaluates to {expected!r} and that result appears in "
                  "the captured response body")


def _extract_xxe(finding: Dict[str, Any], entry: Any,
                 claim: Dict[str, Any]) -> Tuple[bool, str]:
    """XXE: frozen file-marker pair in the body for an external-entity payload (§L.5)."""
    body = _response_body(entry)
    if not body:
        return False, "no response body captured in the evidence entry"
    refusal = _require_url(claim.get("url", ""), entry)
    if refusal:
        return False, refusal
    payload = _payload_of(finding)
    if "<!ENTITY" not in payload or "SYSTEM" not in payload:
        return False, ("the finding's payload is not an XML document declaring an external "
                       "entity (<!ENTITY … SYSTEM)")
    table = _LFI_MARKERS.get(claim.get("file_id", ""))
    if table is None:
        return False, f"file id {claim.get('file_id')!r} is not in the frozen marker table"
    signature, confirms = table
    if claim.get("signature") != signature:
        return False, (f"claimed marker {claim.get('signature')!r} is not the signature of "
                       f"{claim.get('file_id')!r} ({signature!r})")
    if signature not in body:
        return False, (f"the claimed file marker {signature!r} does not appear verbatim in "
                       "the captured response body")
    if not any(confirm in body for confirm in confirms):
        return False, (f"the {claim.get('file_id')!r} marker pair is incomplete: none of its "
                       "confirm strings is in the captured response body")
    return True, (f"the frozen file marker {signature!r} and a confirm string appear "
                  "verbatim in the captured response body for an external-entity payload")


def _extract_command_injection(finding: Dict[str, Any], entry: Any,
                               claim: Dict[str, Any]) -> Tuple[bool, str]:
    """CMDi: the frozen output marker verbatim in the body, or the time-based rule."""
    body = _response_body(entry)
    if not body:
        return False, "no response body captured in the evidence entry"
    if claim.get("kind") == "time":
        return _extract_time_claim(finding, entry, claim, body)
    refusal = _require_url(claim.get("url", ""), entry)
    if refusal:
        return False, refusal
    marker = claim.get("marker", "")
    if marker not in _CMDI_MARKERS:
        return False, (f"claimed marker {marker!r} is not one of the frozen output markers "
                       f"{list(_CMDI_MARKERS)}")
    payload = _payload_of(finding)
    if not payload:
        return False, "the finding carries no payload — the marker cannot be tied to a probe"
    if marker in payload:
        return False, (f"the claimed marker {marker!r} is part of the payload itself — a "
                       "reflection is not command output")
    if marker not in body:
        return False, (f"the claimed output marker {marker!r} does not appear verbatim in "
                       "the captured response body")
    return True, (f"the output marker {marker!r} appears verbatim in the captured response "
                  "body and is not part of the payload")


# ── Phase 12 claim extractors (§M.5) ─────────────────────────────────────────

#: Frozen NoSQL DB error markers of the nosqli module.
_NOSQLI_MARKERS: Tuple[str, ...] = tuple(marker for _engine, marker in NOSQLI_ERROR_MARKERS)

#: Frozen LDAP marker pairs: ``(engine, signature) -> confirm strings``.
_LDAP_MARKERS: Dict[Tuple[str, str], Tuple[str, ...]] = {
    (engine, signature): tuple(confirms)
    for engine, signature, confirms in LDAP_ENGINE_MARKERS
}

#: Frozen XPath markers (engine-specific + generic).
_XPATH_MARKERS: Tuple[str, ...] = tuple(
    marker for _engine, marker in XPATH_SPECIFIC) + tuple(XPATH_GENERIC)

#: Phase 12c (§M.3 ruling) — the gate and the module share one rule: an engine-specific
#: signature is admitted on ANY status when the captured body carries the module's XPath
#: error context (``XPATH_CONTEXT_MARKERS``); a generic marker keeps the status >= 400
#: requirement. The context tokens are the module's own frozen table.
_XPATH_SPECIFIC_MARKERS: Tuple[str, ...] = tuple(marker for _e, marker in XPATH_SPECIFIC)

#: GraphQL stack-trace tags → compiled pattern.
_GRAPHQL_STACK_PATTERNS: Dict[str, Any] = dict(GRAPHQL_STACK_PATTERNS)


def _extract_nosqli(finding: Dict[str, Any], entry: Any,
                    claim: Dict[str, Any]) -> Tuple[bool, str]:
    """NoSQLi: frozen DB error marker, the shared time rule, or the boolean-contrast fields."""
    body = _response_body(entry)
    if not body:
        return False, "no response body captured in the evidence entry"
    if claim.get("kind") == "time":
        return _extract_time_claim(finding, entry, claim, body)
    refusal = _require_url(claim.get("url", ""), entry)
    if refusal:
        return False, refusal
    if claim.get("kind") == "boolean":
        return _extract_nosqli_boolean(finding, claim, body)
    marker = claim.get("marker", "")
    if marker not in _NOSQLI_MARKERS:
        return False, (f"claimed marker {marker!r} is not in the frozen NoSQL error table "
                       f"{list(_NOSQLI_MARKERS)}")
    payload = _payload_of(finding)
    if payload and marker in payload:
        return False, (f"the claimed marker {marker!r} is part of the payload itself — a "
                       "reflection is not a DB error")
    if marker not in body:
        return False, (f"the claimed NoSQL error marker {marker!r} does not appear verbatim "
                       "in the captured response body")
    return True, (f"the frozen NoSQL error marker {marker!r} appears verbatim in the captured "
                  "response body and is not part of the payload")


def _extract_nosqli_boolean(finding: Dict[str, Any], claim: Dict[str, Any],
                            body: str) -> Tuple[bool, str]:
    """Boolean-contrast claim: the module's numeric contrast fields (§M.5, C6 pattern).

    The contrast is read from ``contrast_delta_bytes`` / ``contrast_threshold_bytes``
    (never re-measured by the gate) and the ``$ne`` payload must not be reflected.
    """
    delta = finding.get("contrast_delta_bytes")
    threshold = finding.get("contrast_threshold_bytes")
    if (isinstance(delta, bool) or isinstance(threshold, bool)
            or not isinstance(delta, (int, float))
            or not isinstance(threshold, (int, float))):
        return False, ("a boolean-contrast claim needs numeric contrast_delta_bytes and "
                       "contrast_threshold_bytes fields on the finding (fail closed)")
    if float(threshold) <= 0:
        return False, f"contrast_threshold_bytes {threshold!r} is not a positive threshold"
    if float(delta) < float(threshold):
        return False, (f"the module's measured contrast {float(delta):.0f} bytes is below its "
                       f"threshold {float(threshold):.0f} bytes")
    true_payload = claim.get("true_payload") or ""
    if true_payload and true_payload in body:
        return False, ("the $ne contrast payload is reflected verbatim in the captured "
                       "response body — a reflection is not a boolean contrast")
    return True, (f"boolean-contrast claim: the module measured a body delta of "
                  f"{float(delta):.0f} bytes over its {float(threshold):.0f} byte threshold "
                  "and the $ne payload is not reflected; the contrast is not re-measured "
                  "by the gate")


def _extract_ldap(finding: Dict[str, Any], entry: Any,
                  claim: Dict[str, Any]) -> Tuple[bool, str]:
    """LDAP: the frozen marker pair (engine signature + a confirm string) in the body."""
    body = _response_body(entry)
    if not body:
        return False, "no response body captured in the evidence entry"
    refusal = _require_url(claim.get("url", ""), entry)
    if refusal:
        return False, refusal
    engine, signature = claim.get("engine", ""), claim.get("marker", "")
    confirms = _LDAP_MARKERS.get((engine, signature))
    if confirms is None:
        return False, (f"engine {engine!r} / marker {signature!r} is not in the frozen LDAP "
                       "marker table")
    payload = _payload_of(finding)
    if payload and signature in payload:
        return False, (f"the claimed LDAP signature {signature!r} is part of the payload "
                       "itself — a reflection is not an LDAP error")
    if signature not in body:
        return False, (f"the claimed LDAP signature {signature!r} does not appear verbatim "
                       "in the captured response body")
    if not any(confirm in body for confirm in confirms):
        return False, (f"the {engine} marker pair is incomplete: none of its confirm strings "
                       "is in the captured response body")
    return True, (f"the {engine} LDAP marker pair ({signature!r} + a confirm string) appears "
                  "verbatim in the captured response body")


def _extract_deser(finding: Dict[str, Any], entry: Any,
                   claim: Dict[str, Any]) -> Tuple[bool, str]:
    """Deserialization: the engine-specific frozen marker verbatim in the body."""
    body = _response_body(entry)
    if not body:
        return False, "no response body captured in the evidence entry"
    refusal = _require_url(claim.get("url", ""), entry)
    if refusal:
        return False, refusal
    engine, marker = claim.get("engine", ""), claim.get("marker", "")
    markers = DESER_ENGINE_MARKERS.get(engine)
    if markers is None:
        return False, f"engine {engine!r} is not in the frozen deserialization marker table"
    if marker not in markers:
        return False, (f"claimed marker {marker!r} is not one of the frozen {engine} "
                       "deserialization markers")
    sent = _payload_of(finding) + " " + _request_body(entry)
    if marker in sent:
        return False, (f"the claimed marker {marker!r} is part of the payload — a reflection "
                       "is not a deserialization error")
    if marker not in body:
        return False, (f"the claimed {engine} deserialization marker {marker!r} does not "
                       "appear verbatim in the captured response body")
    return True, (f"the frozen {engine} marker {marker!r} appears verbatim in the captured "
                  "response body and is not part of the payload")


def _extract_xpath(finding: Dict[str, Any], entry: Any,
                   claim: Dict[str, Any]) -> Tuple[bool, str]:
    """XPath: frozen marker verbatim in the captured body — the module's own rule (§M.3).

    Phase 12c ruling: an engine-specific signature is admitted on any status when the body
    carries the XPath error context (``XPATH_CONTEXT_MARKERS`` — the app may swallow the
    error and answer 200); a generic marker is only admitted on an error response
    (status >= 400) whose body mentions XPath, exactly like ``match_xpath_marker``.
    """
    body = _response_body(entry)
    if not body:
        return False, "no response body captured in the evidence entry"
    refusal = _require_url(claim.get("url", ""), entry)
    if refusal:
        return False, refusal
    marker = claim.get("marker", "")
    specific = marker in _XPATH_SPECIFIC_MARKERS
    if not specific and marker not in XPATH_GENERIC:
        return False, (f"claimed marker {marker!r} is not in the frozen XPath marker table "
                       f"{list(_XPATH_MARKERS)}")
    payload = _payload_of(finding)
    if payload and marker in payload:
        return False, (f"the claimed marker {marker!r} is part of the payload itself — a "
                       "reflection is not an XPath error")
    if marker not in body:
        return False, (f"the claimed XPath marker {marker!r} does not appear verbatim in the "
                       "captured response body")
    context = any(tok in body for tok in XPATH_CONTEXT_MARKERS)
    status = _response_status(entry)
    if specific:
        if not context:
            return False, ("an engine-specific XPath signature needs the XPath error context "
                           "in the captured response body")
        return True, (f"the engine-specific XPath marker {marker!r} appears verbatim in the "
                      f"captured response body (status {status!r}) with the XPath error context")
    if status is None or status < 400:
        return False, ("a generic XPath marker is only admitted from an error response — the "
                       f"captured status {status!r} is not >= 400")
    if not context:
        return False, ("a generic XPath marker needs the XPath error context in the captured "
                       "response body")
    return True, (f"the generic XPath marker {marker!r} appears verbatim in the captured error "
                  "response body (status >= 400) with the XPath error context")


def _extract_graphql(finding: Dict[str, Any], entry: Any,
                     claim: Dict[str, Any]) -> Tuple[bool, str]:
    """GraphQL: introspection / depth / alias / batch / error-disclosure markers."""
    body = _response_body(entry)
    if not body:
        return False, "no response body captured in the evidence entry"
    refusal = _require_url(claim.get("url", ""), entry)
    if refusal:
        return False, refusal
    kind = claim.get("kind")
    if kind == "introspection":
        if '"__schema"' in body and '"types"' in body:
            return True, ("the __schema / types introspection response appears verbatim in "
                          "the captured response body")
        return False, ("the captured response body does not contain the __schema / types "
                       "introspection markers")
    if kind == "depth":
        if '"__schema"' in body and '"errors"' not in body:
            return True, ("the captured response body holds a __schema response without an "
                          "errors block for the deep query")
        return False, ("a depth claim needs a captured __schema response with no errors "
                       "block (a depth-limit error refutes it)")
    if kind == "alias":
        if '"a1"' in body and '"data"' in body and '"errors"' not in body:
            return True, ("the captured response body holds a data.a1 alias response "
                          "without an errors block")
        return False, ("the captured response body does not show an accepted a1 alias "
                       "without errors")
    if kind == "batch":
        size = claim.get("size", "")
        try:
            parsed = json.loads(body)
        except ValueError:
            return False, ("the captured response body is not JSON — the batch claim cannot "
                           "be verified")
        if (isinstance(parsed, list) and all(isinstance(item, dict) for item in parsed)
                and len(parsed) == int(size or -1)):
            return True, f"a JSON array of {len(parsed)} batch results was captured"
        return False, f"the captured response body is not a JSON array of {size} batch results"
    if kind == "error_disclosure":
        tag = claim.get("tag", "")
        pattern = _GRAPHQL_STACK_PATTERNS.get(tag)
        if pattern is None:
            return False, f"unknown stack-trace tag {tag!r}"
        if not pattern.search(body):
            return False, (f"the claimed {tag!r} stack-trace marker does not appear in the "
                           "captured response body")
        low = body.lower()
        if not (any(fw in low for fw in GRAPHQL_FRAMEWORKS)
                or any(sig.lower() in low for sig in GRAPHQL_ERROR_SIGNATURES)):
            return False, ("the captured body carries no GraphQL error signature or framework "
                           "marker")
        return True, (f"the {tag!r} stack-trace marker and a GraphQL error marker appear in "
                      "the captured response body")
    return False, f"unknown graphql claim kind {kind!r}"


def _extract_time_claim(finding: Dict[str, Any], entry: Any, claim: Dict[str, Any],
                        body: str) -> Tuple[bool, str]:
    """Shared time-based admission rule (§L.5, operator ruling C6) — ``suspected`` only.

    The measured delay is read from the finding's ``measured_delay_seconds`` /
    ``delay_threshold_seconds`` fields (never parsed out of the evidence text)
    and is **never re-measured** by the gate.
    """
    refusal = _require_url(claim.get("url", ""), entry)
    if refusal:
        return False, refusal
    payload = claim.get("payload", "")
    request_body = _request_body(entry)
    if not payload or not request_body or payload not in request_body:
        return False, ("the claimed payload does not appear in the recorded request body of "
                       "the evidence entry")
    measured = finding.get("measured_delay_seconds")
    threshold = finding.get("delay_threshold_seconds")
    if (isinstance(measured, bool) or isinstance(threshold, bool)
            or not isinstance(measured, (int, float))
            or not isinstance(threshold, (int, float))):
        return False, ("a time-based claim needs numeric measured_delay_seconds and "
                       "delay_threshold_seconds fields on the finding (fail closed)")
    if float(threshold) <= 0:
        return False, f"delay_threshold_seconds {threshold!r} is not a positive threshold"
    if float(measured) < float(threshold):
        return False, (f"the module's measured delay {float(measured):.2f}s is below its "
                       f"threshold {float(threshold):.2f}s")
    if payload in body:
        return False, ("the payload is reflected verbatim in the captured response body — a "
                       "reflection is not a time-based finding")
    return True, (f"time-based claim: the payload is in the recorded request body and the "
                  f"module measured {float(measured):.2f}s over its "
                  f"{float(threshold):.2f}s threshold; the delay is not re-measured by the "
                  "gate")


_EXTRACTORS: Dict[str, Any] = {
    "sqli": _extract_sqli,
    "xss": _extract_xss,
    "header": _extract_header,
    "crypto": _extract_crypto,
    "info": _extract_info,
    "nmap": _extract_nmap,
    "subdomains": _extract_subdomains,
    "server_analysis": _extract_server_analysis,
    "vuln_lookup": _extract_vuln_lookup,
    "browser": _extract_browser,
    "lfi": _extract_lfi,
    "ssti": _extract_ssti,
    "xxe": _extract_xxe,
    "command_injection": _extract_command_injection,
    "nosqli": _extract_nosqli,
    "ldap": _extract_ldap,
    "deser": _extract_deser,
    "xpath": _extract_xpath,
    "graphql": _extract_graphql,
    "generic": _extract_generic,
}


def admit(finding: Any, evidence_store: Any, run_id: str) -> AdmitResult:
    """Decide whether *finding* is evidence-bound (docs/AGENTIC_DESIGN.md §0.6).

    Deterministic and fail-closed: without an evidence store, a run-matching
    evidence entry, or a signal the extractor locates in that entry, the finding
    is not admitted. An admitted finding is only ever hinted ``suspected``.

    The candidate entries are checked in order — ``evidence_ref`` (the
    per-finding record, a partial ``allowlist`` header capture) first, then
    ``evidence_refs`` (the §H.4 full-traffic captures, ``complete``). A
    ``header`` / ``crypto`` absence claim is only admitted from a ``complete``
    capture; an ``allowlist`` capture — including an entry written before
    Phase 4, which carries no scope field — is refused with a reason.
    """
    if not isinstance(finding, dict):
        return AdmitResult(False, "finding is not an object", UNVERIFIED, "none")
    if evidence_store is None:
        return AdmitResult(
            False, "no evidence store for this run — the claim cannot be evidence-bound",
            UNVERIFIED, "none")
    if not isinstance(run_id, str) or not run_id.strip():
        return AdmitResult(
            False, "no run id — the evidence entry cannot be matched to this run",
            UNVERIFIED, "none")
    klass = finding_class(finding)
    claim: Optional[Dict[str, Any]] = None
    if klass in _CLAIM_CLASSES:
        claim = _CLAIM_PARSERS[klass](finding.get("evidence"))
        if claim is None:
            # The evidence text is not in this class's known claim shape: fall
            # back to the generic verbatim-in-body rule (still deterministic).
            klass, claim = "generic", None
    extractor = _EXTRACTORS.get(klass, _extract_generic)
    refs = evidence_refs_of(finding)
    if not refs:
        return AdmitResult(False, "the finding references no evidence entry",
                           UNVERIFIED, klass)
    reasons: List[str] = []
    for eid in refs:
        try:
            entry = evidence_store.get(eid)
        except Exception:                    # noqa: BLE001 - a lookup failure is a miss
            entry = None
        if not isinstance(entry, dict):
            reasons.append(f"{eid}: no such evidence entry")
            continue
        if entry.get("run_id") != run_id:
            reasons.append(f"{eid}: evidence entry belongs to another run")
            continue
        if klass in _CLAIM_CLASSES:
            ok, why = extractor(finding, entry, claim)
        else:
            ok, why = extractor(finding, entry)
        if ok:
            return AdmitResult(True, f"{klass} extractor: {why}", SUSPECTED, klass, eid)
        reasons.append(f"{eid}: {why}")
    return AdmitResult(
        False, "; ".join(reasons) or "no evidence entry could be checked",
        UNVERIFIED, klass)


def admit_all(findings: Any, evidence_store: Any, run_id: str) -> List[Tuple[Any, AdmitResult]]:
    """Run :func:`admit` over every finding, in order: each one gets its own decision.

    The caller must admit the returned findings and drop the rest — no finding
    reaches the finding set without passing the gate (§0.6).
    """
    if not isinstance(findings, (list, tuple)):
        return []
    return [(finding, admit(finding, evidence_store, run_id)) for finding in findings]
