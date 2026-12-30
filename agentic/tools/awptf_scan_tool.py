"""Generic tool wrapper for any ScannerBase subclass (Layer 2).

Instantiates the underlying AWPTF module, runs it against the target, copies its
findings through **unchanged** (schema preserved), registers each finding's
captured response context into the evidence store, and tags findings with
``source="agentic"``, the run id, the step, and an ``evidence_ref``.

It never alters detection or verification. The host policy is re-validated
before any request (docs/AGENTIC_DESIGN.md §F, §H.3): block list -> allow list
-> scope; a refused target yields ``status="skipped"`` and makes no requests.
Agentic findings reach ``confirmed`` only later, via the existing
``core/verification.py`` — the wrapper does not finalise verification.

Phase 2 (docs/AGENTIC_DESIGN.md §H.4, §H.1):

* every request/response exchange the module makes is captured in the evidence
  store by a ``requests.Session`` proxy (:class:`RecordingSession`); a session
  clone made by the module inherits the recorder for the duration of the call
  (``core.scanner_engine.clone_session`` is patched and restored in ``finally``);
* the exchange ids are additive — ``finding["evidence_refs"]`` and
  ``ToolResult.meta["traffic_refs"]`` — while ``ToolResult.requests`` keeps its
  Phase 1 meaning (the finding evidence refs);
* each tool call appends one outcome to the run's coverage ledger
  (:class:`agentic.coverage.CoverageLedger`, §H.1).
"""
from __future__ import annotations

import contextlib
import json
import threading
import time
from typing import Any, Dict, Iterator, List, Optional
from urllib.parse import parse_qs, urlsplit

from agentic.tools.base_tool import ExecutionContext, ToolResult, make_result
from core.scope import is_allowed, is_blocked, is_in_scope

from modules.header_auditor import HeaderAuditor
from modules.info_disclosure import InfoDisclosureScanner
from modules.sql_injection import SQLiScanner
from modules.xss_scanner import XSSScanner
from modules.broken_access_control import BrokenAccessControlScanner
from modules.cryptographic_failures import CryptographicFailuresScanner
from modules.broken_auth_scanner import BrokenAuthScanner
from modules.ssrf_scanner import SSRFScanner
from modules.api_scanner import APIScanner
from modules.ai_scanner import AIScanner
from modules.lfi_scanner import LfiScanner
from modules.ssti_scanner import SstiScanner
from modules.xxe_scanner import XxeScanner
from modules.cmdi_scanner import CmdiScanner
from modules.nosqli_scanner import NosqliScanner
from modules.ldap_scanner import LdapScanner
from modules.deser_scanner import DeserScanner
from modules.xpath_scanner import XpathScanner
from modules.graphql_scanner import GraphqlScanner

# module name -> {class, declared worst-case side_effect}. The declared
# side_effect is the whole module's worst case; per-action policy is
# agentic.classify_action. Classified conservatively (docs/AGENTIC_DESIGN.md §B):
#   * sqli/xss submit POST forms -> state_changing
#   * ssrf issues metadata/internal probes -> state_changing
#   * api issues write verbs -> state_changing
#   * bac does verb tampering -> state_changing
#   * auth makes login attempts -> state_changing
#   * ai POSTs a live prompt via the shared session -> state_changing (worst case)
MODULE_SPECS: Dict[str, Dict[str, Any]] = {
    "headers": {"cls": HeaderAuditor,                "side_effect": "read_only"},
    "info":    {"cls": InfoDisclosureScanner,        "side_effect": "read_only"},
    "sqli":    {"cls": SQLiScanner,                  "side_effect": "state_changing"},
    "xss":     {"cls": XSSScanner,                   "side_effect": "state_changing"},
    "bac":     {"cls": BrokenAccessControlScanner,   "side_effect": "state_changing"},
    "crypto":  {"cls": CryptographicFailuresScanner, "side_effect": "read_only"},
    "auth":    {"cls": BrokenAuthScanner,            "side_effect": "state_changing"},
    "ssrf":    {"cls": SSRFScanner,                  "side_effect": "state_changing"},
    "api":     {"cls": APIScanner,                   "side_effect": "state_changing"},
    "ai":      {"cls": AIScanner,                    "side_effect": "state_changing"},
    # Phase 8 (§L.4): GET-only injection modules. The declared worst case is
    # state_changing because post_form is state-changing; the per-action policy
    # is agentic.classify_action, which classifies get_inject as read_only.
    "lfi":     {"cls": LfiScanner,                   "side_effect": "state_changing"},
    "ssti":    {"cls": SstiScanner,                  "side_effect": "state_changing"},
    # Phase 8 (§L.4), batch 8b: GET-only xxe (query-parameter XML) and cmdi.
    "xxe":     {"cls": XxeScanner,                   "side_effect": "state_changing"},
    "cmdi":    {"cls": CmdiScanner,                  "side_effect": "state_changing"},
    # Phase 12 (§M), detection-depth modules: nosqli/ldap/xpath are GET-only
    # parameter probes (get_inject read_only, post_form state_changing — same
    # policy as the Phase 8 injection modules); deser POSTs benign serialized
    # probe bodies (state_changing); graphql sends read-only query probes.
    "nosqli":  {"cls": NosqliScanner,                 "side_effect": "state_changing"},
    "ldap":    {"cls": LdapScanner,                   "side_effect": "state_changing"},
    "deser":   {"cls": DeserScanner,                  "side_effect": "state_changing"},
    "xpath":   {"cls": XpathScanner,                  "side_effect": "state_changing"},
    "graphql": {"cls": GraphqlScanner,                "side_effect": "read_only"},
}


def _body_text(value: Any) -> Optional[str]:
    """Render a request body (str / bytes / dict) as text for the evidence store."""
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, default=str)
    except (TypeError, ValueError):          # pragma: no cover - defensive
        return str(value)


# ── bounded payload generation (Phase 4, §I.5) ───────────────────────────────

#: At most this many payload strings per step.
MAX_STEP_PAYLOADS = 5
#: Each payload: printable, single line, at most this many characters.
PAYLOAD_MAX_CHARS = 120
#: Tools whose detection checks accept step payloads (unchanged module code). Phase 12c
#: (§M.10) extends the Phase 4 tuple with the Phase 12 detection-depth modules.
PAYLOAD_MODULES = ("sqli", "xss", "nosqli", "ldap", "deser", "xpath", "graphql")
#: The one action_kind per payload module that accepts step payloads: the GET-injection
#: modules carry the payload in a URL parameter, ``deser`` POSTs it as a serialized probe
#: body and ``graphql`` sends it as the query probe text.
PAYLOAD_ACTION_KINDS = {
    "sqli": "get_inject", "xss": "get_inject",
    "nosqli": "get_inject", "ldap": "get_inject", "xpath": "get_inject",
    "deser": "post_probe", "graphql": "query_probe",
}
#: Query parameters of one URL that a payload step will test.
MAX_URL_PARAMS = 20

#: Exploit-class markers that are never accepted as a step payload (§I.0, §I.5):
#: the payloads are detection probes only — no file writes, command shells,
#: data destruction or privilege changes. Matched case-insensitively against the
#: lower-cased payload. Phase 12c (§M.10) adds the deserialization gadget /
#: exploit-framework markers (YAML object/apply, Java serialization stream magic,
#: ysoserial and the CommonsCollections / InvokerTransformer / TemplatesImpl gadgets).
PAYLOAD_DENY = (
    "into outfile", "into dumpfile", "load_file", "xp_cmdshell", "drop table",
    "truncate table", "delete from", "insert into", "grant ", "shutdown",
    "--os-shell", "webshell", "web shell",
    "!!python/object/apply", "ro0ab", "ysoserial", "commonscollections",
    "invokertransformer", "templatesimpl",
)


def validated_payloads(value: Any) -> List[str]:
    """Validate a step's ``inputs['payloads']`` (docs §I.5).

    At most :data:`MAX_STEP_PAYLOADS` non-empty printable single-line strings of
    at most :data:`PAYLOAD_MAX_CHARS` characters, none carrying an exploit-class
    marker (:data:`PAYLOAD_DENY`). Anything else raises :class:`ValueError`, so
    the plan / step is refused before a request is made.
    """
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise ValueError("inputs['payloads'] must be a list of strings")
    if len(value) > MAX_STEP_PAYLOADS:
        raise ValueError(
            f"inputs['payloads'] accepts at most {MAX_STEP_PAYLOADS} payloads")
    payloads: List[str] = []
    for index, item in enumerate(value):
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"inputs['payloads'][{index}] must be a non-empty string")
        if len(item) > PAYLOAD_MAX_CHARS:
            raise ValueError(
                f"inputs['payloads'][{index}] is longer than {PAYLOAD_MAX_CHARS} "
                "characters")
        if any(ch in item for ch in "\r\n\t") or not item.isprintable():
            raise ValueError(
                f"inputs['payloads'][{index}] must be a single printable line")
        lowered = item.lower()
        for marker in PAYLOAD_DENY:
            if marker in lowered:
                raise ValueError(
                    f"inputs['payloads'][{index}] is an exploit-class payload "
                    f"({marker!r} is not accepted)")
        payloads.append(item)
    return payloads


def _query_params(url: str) -> List[Dict[str, str]]:
    """``[{"url": url, "param_name": name}]`` for the URL's query parameters."""
    try:
        query = urlsplit(url).query
    except ValueError:
        return []
    names = list(dict.fromkeys(name for name in parse_qs(query, keep_blank_values=True)
                               if name))
    return [{"url": url, "param_name": name} for name in names[:MAX_URL_PARAMS]]


class _Recorder:
    """Collects the evidence ids of every exchange made during one tool call."""

    def __init__(self, store: Any, step: int) -> None:
        self.store = store
        self.step = step
        self.ids: List[str] = []
        self._lock = threading.Lock()

    def record(
        self,
        *,
        method: str,
        url: str,
        request_headers: Optional[Dict[str, Any]] = None,
        request_body: Optional[str] = None,
        response_status: Optional[int] = None,
        response_headers: Optional[Dict[str, Any]] = None,
        response_body: Optional[str] = None,
        response_headers_complete: bool = False,
    ) -> str:
        eid = self.store.record(
            step=self.step, method=method, url=url,
            request_headers=dict(request_headers or {}),
            request_body=request_body,
            response_status=response_status,
            response_headers=dict(response_headers or {}),
            response_body=response_body,
            response_headers_complete=response_headers_complete,
        )
        with self._lock:
            self.ids.append(eid)
        return eid

    def snapshot(self) -> List[str]:
        with self._lock:
            return list(self.ids)


class RecordingSession:
    """``requests.Session`` proxy that records every exchange (§H.4).

    The module keeps its normal ``requests.Response`` objects (so
    ``attach_response_context`` is unchanged); only the session object is a
    proxy. Attribute access (``cookies``, ``headers``, ``auth``, ...) is
    delegated to the wrapped session.
    """

    def __init__(self, session: Any, recorder: _Recorder) -> None:
        self._session = session
        self._recorder = recorder

    def __getattr__(self, name: str) -> Any:
        return getattr(self._session, name)

    def __enter__(self) -> "RecordingSession":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()

    def request(self, method: str, url: str, **kwargs: Any) -> Any:
        try:
            resp = self._session.request(method, url, **kwargs)
        except Exception:
            self._record_failure(method, url, kwargs)
            raise
        self._record_response(method, url, resp)
        return resp

    def get(self, url: str, **kwargs: Any) -> Any:
        return self.request("GET", url, **kwargs)

    def head(self, url: str, **kwargs: Any) -> Any:
        return self.request("HEAD", url, **kwargs)

    def options(self, url: str, **kwargs: Any) -> Any:
        return self.request("OPTIONS", url, **kwargs)

    def delete(self, url: str, **kwargs: Any) -> Any:
        return self.request("DELETE", url, **kwargs)

    def put(self, url: str, data: Any = None, **kwargs: Any) -> Any:
        return self.request("PUT", url, data=data, **kwargs)

    def patch(self, url: str, data: Any = None, **kwargs: Any) -> Any:
        return self.request("PATCH", url, data=data, **kwargs)

    def post(self, url: str, data: Any = None, json: Any = None, **kwargs: Any) -> Any:
        return self.request("POST", url, data=data, json=json, **kwargs)

    def _record_response(self, method: str, url: str, resp: Any) -> None:
        req = getattr(resp, "request", None)
        try:
            body_text = resp.text
        except Exception:                    # pragma: no cover - defensive
            body_text = None
        self._recorder.record(
            method=str(getattr(req, "method", method) or method).upper(),
            url=str(getattr(req, "url", url) or url),
            request_headers=dict(getattr(req, "headers", {}) or {}),
            request_body=_body_text(getattr(req, "body", None)),
            response_status=getattr(resp, "status_code", None),
            response_headers=dict(getattr(resp, "headers", {}) or {}),
            response_body=body_text,
            response_headers_complete=True,     # the complete response header map (§H.4)
        )

    def _record_failure(self, method: str, url: str, kwargs: Dict[str, Any]) -> None:
        body = kwargs.get("data")
        if body is None:
            body = kwargs.get("json")
        self._recorder.record(
            method=str(method).upper(),
            url=str(url),
            request_headers=dict(kwargs.get("headers") or {}),
            request_body=_body_text(body),
        )


@contextlib.contextmanager
def _recording_clone_session(recorder: Optional[_Recorder]) -> Iterator[None]:
    """Make ``clone_session`` clones inherit the recorder for this call (§H.4).

    ``api_scanner`` and ``broken_auth_scanner`` clone the shared session to get
    a clean cookie jar; that traffic must not escape the capture. The original
    ``clone_session`` is restored in ``finally``.
    """
    if recorder is None:
        yield
        return
    from core import scanner_engine

    original = scanner_engine.clone_session

    def _clone(base: Any) -> Any:
        clone = original(base)
        if isinstance(base, RecordingSession):
            return RecordingSession(clone, recorder)
        return clone

    scanner_engine.clone_session = _clone
    try:
        yield
    finally:
        scanner_engine.clone_session = original


class AwptfScanTool:
    """Wraps one AWPTF module as an agentic tool."""

    def __init__(self, module_name: str) -> None:
        if module_name not in MODULE_SPECS:
            raise ValueError(
                f"unknown module: {module_name!r}; valid: {sorted(MODULE_SPECS)}"
            )
        spec = MODULE_SPECS[module_name]
        self.name = module_name
        self._cls = spec["cls"]
        self.side_effect = spec["side_effect"]
        self.estimated_cost: Dict[str, int] = {"requests": 0, "tokens": 0}

    def validate_inputs(self, inputs: dict) -> None:
        url = inputs.get("url")
        if not url or not isinstance(url, str):
            raise ValueError("inputs['url'] (str) is required")
        # Bounded payload generation (§I.5, §M.10): only for the payload modules' own
        # payload action kind (GET-injection modules, deser POST probes, graphql queries).
        payloads = validated_payloads(inputs.get("payloads"))
        if payloads and (self.name not in PAYLOAD_MODULES
                         or inputs.get("action_kind") != PAYLOAD_ACTION_KINDS[self.name]):
            raise ValueError(
                f"inputs['payloads'] is only accepted for {list(PAYLOAD_MODULES)} "
                f"steps with the module's payload action_kind "
                f"({', '.join(f'{m}={k}' for m, k in PAYLOAD_ACTION_KINDS.items())})")

    def _instantiate(self, url: str, ctx: ExecutionContext, session: Any = None,
                     custom_payloads: Optional[List[str]] = None):
        kwargs: Dict[str, Any] = dict(
            session=ctx.session if session is None else session,
            target_url=url,
            verbose=ctx.verbose,
            timeout=ctx.timeout,
            delay=ctx.delay,
        )
        if custom_payloads:
            kwargs["custom_payloads"] = list(custom_payloads)
        return self._cls(**kwargs)

    def _record_coverage(self, ctx: ExecutionContext, url: str, inputs: dict, *,
                         status: str, finding_count: int,
                         evidence_refs: List[str]) -> None:
        """Append this tool call's outcome to the run coverage ledger (§H.1)."""
        ledger = getattr(ctx, "coverage", None)
        if ledger is None:
            return
        try:
            endpoint = urlsplit(url).path or "/"
        except ValueError:                   # pragma: no cover - defensive
            endpoint = ""
        ledger.record(
            url=url,
            parameter=str(inputs.get("parameter") or ""),
            endpoint=endpoint,
            module=self.name,
            action_kind=str(getattr(ctx, "action_kind", "") or ""),
            status=status,
            finding_count=finding_count,
            evidence_refs=evidence_refs,
        )

    def _skipped(self, ctx: ExecutionContext, url: str, inputs: dict,
                 error: str, reason: str) -> ToolResult:
        self._record_coverage(ctx, url, inputs, status="skipped",
                              finding_count=0, evidence_refs=[])
        return make_result(status="skipped", error=error, meta={"reason": reason})

    def run(self, inputs: dict, ctx: ExecutionContext) -> ToolResult:
        self.validate_inputs(inputs)
        url = inputs["url"]

        # Host policy is re-validated BEFORE any request (docs/AGENTIC_DESIGN.md
        # §F, §H.3): block list first, then the allow-list intersection, then
        # scope. A blocked host is refused even when it is in scope.
        if is_blocked(url, ctx.block_hosts):
            return self._skipped(ctx, url, inputs, "host blocked", "host_blocked")
        if ctx.allow_hosts and not is_allowed(url, ctx.allow_hosts):
            return self._skipped(ctx, url, inputs, f"host not allowed: {url}",
                                 "host_not_allowed")
        if not is_in_scope(url, ctx.scope_list):
            return self._skipped(ctx, url, inputs, f"target out of scope: {url}",
                                 "out_of_scope")

        # §H.4: every exchange of the tool call is captured, not just the one
        # behind a finding. No evidence store -> no capture, no wrapper.
        recorder: Optional[_Recorder] = None
        session: Any = ctx.session
        if ctx.evidence_store is not None:
            recorder = _Recorder(ctx.evidence_store, step=ctx.step)
            session = RecordingSession(ctx.session, recorder)

        start = time.time()
        payloads = validated_payloads(inputs.get("payloads"))
        url_params = _query_params(url) if payloads else []
        try:
            with _recording_clone_session(recorder):
                module = self._instantiate(url, ctx, session, custom_payloads=payloads)
                findings: List[dict] = module.scan() or []
                if url_params and hasattr(module, "scan_url_params"):
                    # §I.5: the step's own bounded payloads go through the module's
                    # existing get-injection check — the module code is unchanged.
                    findings = module.scan_url_params(url_params) or []
                # §M.10: deser / graphql have no scan_url_params — their scan() already
                # runs with the step payloads (custom_payloads): deser POSTs them as
                # serialized probe bodies, graphql uses them as the query probe text.
        except Exception as exc:  # module-error isolation
            self._record_coverage(ctx, url, inputs, status="error", finding_count=0,
                                  evidence_refs=recorder.snapshot() if recorder else [])
            return make_result(
                status="error",
                error=f"{type(exc).__name__}: {exc}",
                meta={"latency": round(time.time() - start, 3)},
            )

        traffic_ids: List[str] = recorder.snapshot() if recorder is not None else []
        evidence_ids: List[str] = []
        for finding in findings:
            # Tag provenance; do NOT touch verification_status here.
            finding.setdefault("module", self.name)
            finding["source"] = "agentic"
            finding["agentic_run_id"] = ctx.run_id
            finding["agentic_step"] = ctx.step
            if ctx.evidence_store is not None:
                eid = ctx.evidence_store.record(
                    step=ctx.step,
                    method="GET",
                    url=finding.get("url") or url,
                    response_status=finding.get("response_status"),
                    response_headers=finding.get("response_headers"),
                    response_body=(finding.get("_response_body_full")
                                   or finding.get("response_body_excerpt")),
                    request_body=finding.get("payload_sent"),
                )
                finding["evidence_ref"] = eid
                evidence_ids.append(eid)
                if traffic_ids:
                    # Additive full-traffic evidence for the same finding (§H.4).
                    finding["evidence_refs"] = list(traffic_ids)

        self._record_coverage(
            ctx, url, inputs, status="ok", finding_count=len(findings),
            evidence_refs=list(dict.fromkeys(traffic_ids + evidence_ids)),
        )
        meta: Dict[str, Any] = {"latency": round(time.time() - start, 3),
                                "count": len(findings)}
        if recorder is not None:
            meta["traffic_refs"] = list(traffic_ids)
        return make_result(
            findings=findings,
            requests=evidence_ids,       # Phase 1 meaning: the finding evidence refs
            status="ok",
            meta=meta,
        )
