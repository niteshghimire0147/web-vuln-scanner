"""
graphql_scanner.py — GraphQL testing (OWASP API8:2023 / API4:2023).

Phase 12 (docs/AGENTIC_DESIGN.md §M.5). Detection only — introspection and
read-only probe queries; no mutation is sent and no data is extracted.

* **endpoint discovery** — probes the well-known GraphQL paths
  (``/graphql``, ``/graphiql``, ``/api/graphql``, ``/v1/graphql``, ``/query``,
  ``/_graphql``, ``/gql``) with an introspection query;
* **introspection enabled** — ``{ __schema { types { name } } }`` returns a
  schema (``__schema`` with ``types``) → INFORMATIONAL (audit-relevant, not a
  vulnerability by itself);
* **query depth abuse** — a valid 10-level introspection query is accepted →
  INFORMATIONAL (rate / DoS indicator, not a confirmed DoS);
* **alias abuse** — 100 ``__typename`` aliases in one query accepted →
  INFORMATIONAL;
* **batching abuse** — an array of 50 queries accepted → INFORMATIONAL;
* **error message disclosure** — a malformed query answered with a stack trace
  / file path / framework error → INFORMATIONAL.

The probe set lives in ``data/graphql.txt`` (introspection, depth, alias,
batch, malformed) and is classified by structure; ``-w`` overrides it.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

import requests

from utils.payload_loader import load_payload_lines

from .scanner_base import ScannerBase

#: Candidate GraphQL endpoint paths (§M.5).
GRAPHQL_PATHS: Tuple[str, ...] = (
    "/graphql", "/graphiql", "/api/graphql", "/v1/graphql", "/query", "/_graphql", "/gql",
)

INTROSPECTION_QUERY = "{ __schema { types { name } } }"
DEPTH_LEVELS = 10
ALIAS_COUNT = 100
BATCH_SIZE = 50
#: A payload line with at least this many ``__typename`` aliases is alias abuse.
ALIAS_MIN = 10

MALFORMED_QUERIES: Tuple[str, ...] = ("{", "query {", "{ __schema {")

#: GraphQL error signatures (used to recognise a GraphQL error response).
ERROR_SIGNATURES: Tuple[str, ...] = ("Syntax Error", "Cannot query field",
                                     "Unknown argument", "graphql")

#: Framework markers in a verbose error (from the spec, §M.5) — specific names first.
FRAMEWORKS: Tuple[str, ...] = ("graphql-js", "graphene-django", "graphene", "strawberry",
                               "ariadne", "apollo")

#: Stack-trace / file-path indicators: ``(tag, compiled pattern)``.
STACK_PATTERNS: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("traceback", re.compile(r"Traceback \(most recent call last\)")),
    ("file-line", re.compile(r'File "[^"]+", line \d+')),
    ("js-frame", re.compile(r"\bat\s+\S+\s+\([^)]*:\d+:\d+\)")),
    ("source-loc", re.compile(r"\.(?:py|js|ts):\d+")),
)

#: Claim prefix the deterministic evidence lines carry.
CLAIM_PREFIX = "graphql:"


def depth_query(levels: int = DEPTH_LEVELS) -> str:
    """A valid introspection query nested *levels* deep (``fields -> type`` chain)."""
    chain = "{ name }"
    for _ in range(max(1, int(levels))):
        chain = "{ fields { type " + chain + " } }"
    return "{ __schema { types " + chain + " } }"


def alias_query(count: int = ALIAS_COUNT) -> str:
    """One query with *count* aliases of ``__typename``."""
    names = ", ".join(f"a{i}: __typename" for i in range(1, max(1, int(count)) + 1))
    return "{" + names + "}"


def batch_payload(size: int = BATCH_SIZE) -> List[dict]:
    """A JSON batch of *size* ``{ __typename }`` queries."""
    return [{"query": "{ __typename }"} for _ in range(max(1, int(size)))]


def _brace_depth(text: str) -> int:
    """Maximum ``{`` nesting depth of *text*."""
    depth = best = 0
    for ch in text:
        if ch == "{":
            depth += 1
            best = max(best, depth)
        elif ch == "}":
            depth = max(0, depth - 1)
    return best


def classify_probe(line: str) -> str:
    """Classify one probe line: ``batch``, ``introspection``, ``alias``, ``depth`` or
    ``malformed`` (deterministic structure checks, §M.5)."""
    text = (line or "").strip()
    if not text:
        return "malformed"
    if text.startswith("[") and text.endswith("]"):
        return "batch"
    if text.count("__typename") >= ALIAS_MIN:
        return "alias"
    if _brace_depth(text) >= DEPTH_LEVELS:
        return "depth"
    if text.count("{") != text.count("}"):
        return "malformed"
    if "__schema" in text or "__type" in text:
        return "introspection"
    return "malformed"


def stack_trace_tag(body: str) -> Optional[str]:
    """The first stack-trace / file-path indicator tag present in *body*, or ``None``."""
    text = body or ""
    for tag, pattern in STACK_PATTERNS:
        if pattern.search(text):
            return tag
    return None


def framework_marker(body: str) -> Optional[str]:
    """The first GraphQL framework marker present in *body*, or ``None``."""
    low = (body or "").lower()
    for name in FRAMEWORKS:
        if name in low:
            return name
    return None


class GraphqlScanner(ScannerBase):
    """OWASP API8:2023 — GraphQL endpoint discovery and misconfiguration checks."""

    name = "graphql"
    owasp_id = "API8:2023"
    description = ("GraphQL testing — endpoint discovery, introspection, depth / alias / "
                   "batching abuse and verbose error disclosure (all informational)")
    DEPTH_LEVELS = DEPTH_LEVELS
    ALIAS_COUNT = ALIAS_COUNT
    BATCH_SIZE = BATCH_SIZE

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._emitted: set = set()
        self.endpoints: List[str] = []

    def scan(self) -> List[dict]:
        """Discover GraphQL endpoints on the target and run the read-only probes."""
        cats = self._categories()
        for path in GRAPHQL_PATHS:
            url = self.target + path
            resp = self._post(url, {"query": cats["introspection"][0]})
            self._pause()
            if not self._is_graphql(resp) or url in self.endpoints:
                continue
            self.endpoints.append(url)
            self._check_introspection(url, resp)
            self._check_depth(url, cats)
            self._check_alias(url, cats)
            self._check_batch(url, cats)
            self._check_error_disclosure(url, cats)
        return self.findings

    # ── transport + classification ───────────────────────────────────────────

    def _post(self, url: str, payload: Any) -> Any:
        try:
            return self.session.post(
                url, json=payload,
                headers={"Content-Type": "application/json", "Accept": "application/json"},
                timeout=self.timeout)
        except requests.RequestException:
            return None

    @staticmethod
    def _json(resp: Any) -> Any:
        if resp is None:
            return None
        try:
            return resp.json()
        except ValueError:
            return None

    def _is_graphql(self, resp: Any) -> bool:
        """True when *resp* is a GraphQL JSON answer (``data`` or GraphQL ``errors``)."""
        if resp is None or int(getattr(resp, "status_code", 0) or 0) != 200:
            return False
        body = self._json(resp)
        if isinstance(body, dict):
            if isinstance(body.get("data"), dict):
                return True
            errors = body.get("errors")
            if isinstance(errors, list) and errors:
                text = json.dumps(errors).lower()
                if any(sig.lower() in text for sig in ERROR_SIGNATURES):
                    return True
        return False

    def _categories(self) -> Dict[str, List[str]]:
        """Probe lines from ``data/graphql.txt`` (or ``-w``) classified by structure."""
        pool = (list(self.custom_payloads) if self.custom_payloads
                else load_payload_lines("graphql", cap=200))
        cats: Dict[str, List[str]] = {k: [] for k in
                                      ("introspection", "malformed", "depth", "alias", "batch")}
        for line in pool or []:
            if isinstance(line, str) and line.strip():
                cats[classify_probe(line)].append(line.strip())
        defaults = {"introspection": [INTROSPECTION_QUERY],
                    "malformed": list(MALFORMED_QUERIES),
                    "depth": [depth_query()],
                    "alias": [alias_query()],
                    "batch": [json.dumps(batch_payload())]}
        for key, value in defaults.items():
            if not cats[key]:
                cats[key] = value
        return cats

    def _add(self, finding: dict, issue: str, resp: Any = None) -> None:
        finding["type"] = finding.get("type") or "GraphQL Issue"
        finding["module"] = self.name
        finding["graphql_issue"] = issue
        self.findings.append(self.attach_response_context(finding, resp) if resp is not None
                             else finding)

    # ── probes (§M.5) ────────────────────────────────────────────────────────

    def _check_introspection(self, url: str, resp: Any) -> None:
        """Introspection enabled → INFORMATIONAL finding (audit-relevant, not a vuln)."""
        body = self._json(resp)
        data = body.get("data") if isinstance(body, dict) else None
        schema = data.get("__schema") if isinstance(data, dict) else None
        types = schema.get("types") if isinstance(schema, dict) else None
        if not isinstance(types, list) or not types or (url, "introspection") in self._emitted:
            return
        self._emitted.add((url, "introspection"))
        finding = self._finding(
            title=f"GraphQL introspection enabled at {url}",
            severity="INFORMATIONAL",
            description=(
                "The GraphQL endpoint answers the __schema introspection query and returns "
                f"{len(types)} type(s). Introspection exposes the whole API surface; it is "
                "not a vulnerability by itself but should be disabled in production."),
            evidence=f"graphql: {url} introspection types {len(types)}",
            recommendation=(
                "Disable introspection in production (or restrict it to administrators) "
                "and add a query allow-list."),
            owasp_id=self.owasp_id, url=url, cwe_id="CWE-200")
        finding["type"] = "GraphQL Introspection Enabled"
        finding["types_exposed"] = len(types)
        self._add(finding, "introspection", resp)

    def _check_depth(self, url: str, cats: Dict[str, List[str]]) -> None:
        """A deeply nested valid query accepted → rate/DoS indicator (INFORMATIONAL)."""
        if (url, "depth") in self._emitted:
            return
        for line in cats["depth"]:
            resp = self._post(url, {"query": line})
            self._pause()
            body = self._json(resp)
            data = body.get("data") if isinstance(body, dict) else None
            errors = body.get("errors") if isinstance(body, dict) else None
            if not (isinstance(data, dict) and data.get("__schema") and not errors):
                continue
            self._emitted.add((url, "depth"))
            finding = self._finding(
                title=f"GraphQL query depth limit not enforced at {url}",
                severity="INFORMATIONAL",
                description=(
                    f"A {DEPTH_LEVELS}-level nested introspection query was accepted without "
                    "a depth-limit error. Deeply nested queries can exhaust server "
                    "resources; this is a rate/DoS indicator, not a confirmed DoS."),
                evidence=f"graphql: {url} depth {DEPTH_LEVELS}",
                recommendation="Enforce a maximum query depth and a query-cost limit.",
                owasp_id="API4:2023", url=url, cwe_id="CWE-770")
            finding["type"] = "GraphQL Query Depth Not Limited"
            self._add(finding, "depth", resp)
            return

    def _check_alias(self, url: str, cats: Dict[str, List[str]]) -> None:
        """Many aliases of one field accepted → rate/DoS indicator (INFORMATIONAL)."""
        if (url, "alias") in self._emitted:
            return
        for line in cats["alias"]:
            resp = self._post(url, {"query": line})
            self._pause()
            body = self._json(resp)
            data = body.get("data") if isinstance(body, dict) else None
            errors = body.get("errors") if isinstance(body, dict) else None
            if not (isinstance(data, dict) and "a1" in data and not errors):
                continue
            self._emitted.add((url, "alias"))
            count = line.count("__typename")
            finding = self._finding(
                title=f"GraphQL alias abuse not limited at {url}",
                severity="INFORMATIONAL",
                description=(
                    f"A single query with {count} aliases of __typename was accepted; alias "
                    "overloading multiplies the server work per request."),
                evidence=f"graphql: {url} alias count {count}",
                recommendation="Limit query aliases or apply a query-cost limit per request.",
                owasp_id="API4:2023", url=url, cwe_id="CWE-770")
            finding["type"] = "GraphQL Alias Abuse Not Limited"
            self._add(finding, "alias", resp)
            return

    def _check_batch(self, url: str, cats: Dict[str, List[str]]) -> None:
        """A JSON array of queries accepted → rate/DoS indicator (INFORMATIONAL)."""
        if (url, "batch") in self._emitted:
            return
        for line in cats["batch"]:
            try:
                payload = json.loads(line)
            except ValueError:
                continue
            if not isinstance(payload, list) or not payload:
                continue
            resp = self._post(url, payload)
            self._pause()
            body = self._json(resp)
            if not (isinstance(body, list) and len(body) == len(payload)
                    and all(isinstance(item, dict) for item in body)):
                continue
            self._emitted.add((url, "batch"))
            finding = self._finding(
                title=f"GraphQL batching abuse not limited at {url}",
                severity="INFORMATIONAL",
                description=(
                    f"A JSON batch of {len(payload)} queries was accepted in one request; "
                    "batching multiplies the server work per request."),
                evidence=f"graphql: {url} batch size {len(payload)}",
                recommendation="Limit batching or apply a query-cost limit per request.",
                owasp_id="API4:2023", url=url, cwe_id="CWE-770")
            finding["type"] = "GraphQL Batching Abuse Not Limited"
            self._add(finding, "batch", resp)
            return

    def _check_error_disclosure(self, url: str, cats: Dict[str, List[str]]) -> None:
        """A malformed query answered with a stack trace / file path (INFORMATIONAL)."""
        if (url, "error_disclosure") in self._emitted:
            return
        for line in cats["malformed"]:
            resp = self._post(url, {"query": line})
            self._pause()
            text = (resp.text or "") if resp is not None else ""
            tag = stack_trace_tag(text)
            if tag is None:
                continue
            framework = framework_marker(text)
            err = next((sig for sig in ERROR_SIGNATURES if sig.lower() in text.lower()), None)
            if framework is None and err is None:
                continue
            self._emitted.add((url, "error_disclosure"))
            finding = self._finding(
                title=f"GraphQL verbose error disclosure at {url}",
                severity="INFORMATIONAL",
                description=(
                    "A malformed GraphQL query was answered with a verbose error that "
                    f"includes a stack trace / file path ({tag}). Detailed errors leak "
                    "internal server details to clients."),
                evidence=f"graphql: {url} error disclosure {tag}",
                recommendation=("Return generic GraphQL errors and log stack traces "
                                "server-side."),
                owasp_id=self.owasp_id, url=url, cwe_id="CWE-209")
            finding["type"] = "GraphQL Error Disclosure"
            if framework:
                finding["framework"] = framework
            self._add(finding, "error_disclosure", resp)
            return



