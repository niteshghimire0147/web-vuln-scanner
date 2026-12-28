"""Read-only ``server_analysis`` tool for the agentic plane (Layer 2) — §I.4 (4c).

One GET through the run's session (captured by §H.4 as a *complete* header
capture, plus a per-finding ``allowlist`` record) — no redirect chasing, no
extra paths, no crawling — and a purely local parse of that one response:

* **banners** — version disclosure from ``Server``, ``X-Powered-By``,
  ``X-AspNet-Version`` and ``Via``;
* **technology markers** — a ``<meta name="generator" ...>`` tag and a small
  frozen list of body markers (:data:`TECH_MARKERS`).

Findings: ``{type: "server_banner" | "tech_fingerprint", target, evidence:
"server: Server: nginx/1.20.0" | "tech: generator=WordPress 6.1" |
"tech: marker=<token>"}``. Each carries its own evidence entry plus the
complete traffic capture ids (``evidence_refs``); the ``server_analysis`` gate
extractor admits a banner only when the stored response header still carries
the value, and a tech claim only when the value appears verbatim in the captured
body (§0.6). Findings enter as ``suspected`` at most.

A cookie-name marker cannot be verified — ``Set-Cookie`` is never stored (§G.1)
— so no cookie-based technology finding is emitted (same limitation as the
``crypto`` cookie-flag findings, docs/AGENTIC.md §13.5).
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from agentic.tools.awptf_scan_tool import RecordingSession, _Recorder
from agentic.tools.base_tool import ExecutionContext, ToolResult, make_result
from core.scope import is_allowed, is_blocked, is_in_scope

NAME = "server_analysis"
ACTION_KINDS: Tuple[str, ...] = ("get",)

#: Headers whose value discloses the server software or framework version.
BANNER_HEADERS: Tuple[str, ...] = ("Server", "X-Powered-By", "X-AspNet-Version", "Via")

#: Frozen body-marker table (§I.4): (technology label, verbatim body markers).
TECH_MARKERS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("WordPress", ("wp-content/", "wp-includes/")),
    ("Drupal", ("Drupal.settings", "sites/default/files")),
    ("Joomla", ("/media/system/js/",)),
    ("ASP.NET", ("__VIEWSTATE",)),
    ("Django", ("csrfmiddlewaretoken",)),
    ("Next.js", ("__NEXT_DATA__",)),
    ("React", ("data-reactroot",)),
)

MAX_FINDINGS = 20
_VALUE_CLIP = 200
_BODY_WINDOW = 120
_EXCERPT_CLIP = 400

_META_TAG_RE = re.compile(r"<meta\b[^>]{0,400}>", re.I)
_META_NAME_RE = re.compile(r"""name\s*=\s*["']generator["']""", re.I)
_META_CONTENT_RE = re.compile(r"""content\s*=\s*["']([^"']{1,120})["']""", re.I)


def _bounded(value: Any, limit: int = _VALUE_CLIP) -> str:
    """A bounded single-line string (whitespace collapsed, then clipped)."""
    return " ".join(str(value if value is not None else "").split())[:limit]


def _generator(body: str) -> Optional[str]:
    """The ``content`` of a ``<meta name="generator">`` tag, verbatim (no unescape)."""
    for tag in _META_TAG_RE.finditer(body or ""):
        text = tag.group(0)
        if not _META_NAME_RE.search(text):
            continue
        content = _META_CONTENT_RE.search(text)
        if content:
            value = content.group(1).strip()
            if value:
                return value
    return None


def _window(body: str, index: int, length: int) -> str:
    """A bounded excerpt of *body* around a matched marker (keeps it verifiable)."""
    start = max(0, index - _BODY_WINDOW)
    end = min(len(body), index + length + _BODY_WINDOW)
    return body[start:end][:_EXCERPT_CLIP]


def _response_text(resp: Any) -> str:
    """The response body as text ('' when unavailable)."""
    try:
        return str(resp.text or "")
    except Exception:                        # pragma: no cover - defensive
        return ""


class ServerAnalysisTool:
    """The read-only ``server_analysis`` tool (§I.4): one GET, local parse, gated."""

    def __init__(self) -> None:
        self.name = NAME
        self.side_effect = "read_only"
        self.estimated_cost: Dict[str, int] = {"requests": 1, "tokens": 0}

    def validate_inputs(self, inputs: dict) -> None:
        """One http(s) URL in scope and the single action kind ``get`` (§I.4)."""
        if not isinstance(inputs, dict):
            raise ValueError("inputs must be an object")
        url = inputs.get("url")
        if not isinstance(url, str) or not url.strip():
            raise ValueError("inputs['url'] (str) is required")
        try:
            parts = urlsplit(url.strip())
        except ValueError as exc:
            raise ValueError(f"inputs['url'] is not a valid URL: {url!r}") from exc
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            raise ValueError("inputs['url'] must be an http(s) URL with a host")
        if inputs.get("action_kind") not in ACTION_KINDS:
            raise ValueError(
                f"inputs['action_kind'] must be one of {list(ACTION_KINDS)}")

    def run(self, inputs: dict, ctx: ExecutionContext) -> ToolResult:
        """Fetch the URL once and report banners / technology markers."""
        self.validate_inputs(inputs)
        url = str(inputs["url"]).strip()
        if is_blocked(url, ctx.block_hosts):
            return self._skipped(ctx, url, "host blocked", "host_blocked")
        if ctx.allow_hosts and not is_allowed(url, ctx.allow_hosts):
            return self._skipped(ctx, url, f"host not allowed: {url}", "host_not_allowed")
        if not is_in_scope(url, ctx.scope_list):
            return self._skipped(ctx, url, f"target out of scope: {url}", "out_of_scope")

        store = ctx.evidence_store
        recorder = _Recorder(store, step=ctx.step) if store is not None else None
        session = RecordingSession(ctx.session, recorder) if recorder else ctx.session
        try:
            # Exactly one GET, no redirect chasing: the first response is the one
            # parsed and captured (§I.4).
            resp = session.get(url, timeout=ctx.timeout, allow_redirects=False)
        except Exception as exc:             # noqa: BLE001 - isolated tool failure
            self._record_coverage(ctx, url, status="error", finding_count=0,
                                  evidence_refs=[])
            return make_result(status="error", error=f"{type(exc).__name__}: {exc}",
                               meta={"url": url})

        traffic_ids = recorder.snapshot() if recorder is not None else []
        body = _response_text(resp)
        pairs = self._findings(url, resp, body)
        for finding, excerpt in pairs:
            self._attach_evidence(ctx, finding, url, resp, excerpt, traffic_ids)
        refs = [f["evidence_ref"] for f, _ in pairs if f.get("evidence_ref")]
        self._record_coverage(ctx, url, status="ok", finding_count=len(pairs),
                              evidence_refs=list(dict.fromkeys(traffic_ids + refs)))
        return make_result(
            findings=[finding for finding, _ in pairs], requests=refs,
            status="ok", error=None,
            meta={"url": url, "host": urlsplit(url).hostname or "",
                  "status": getattr(resp, "status_code", None),
                  "count": len(pairs), "traffic_refs": list(traffic_ids)})

    @staticmethod
    def _findings(url: str, resp: Any,
                  body: str) -> List[Tuple[Dict[str, Any], str]]:
        """``[(finding, body_excerpt)]`` for one response: banners + tech markers."""
        host = urlsplit(url).hostname or ""
        headers = {str(name).lower(): str(value)
                   for name, value in dict(getattr(resp, "headers", {}) or {}).items()}
        pairs: List[Tuple[Dict[str, Any], str]] = []
        for name in BANNER_HEADERS:
            if len(pairs) >= MAX_FINDINGS:
                break
            value = _bounded(headers.get(name.lower(), ""))
            if not value:
                continue
            pairs.append((_finding(
                "server_banner", f"Server banner disclosed: {name}", url, host, "LOW",
                f"server: {name}: {value}",
                f"The response carries the {name} header with the value {value}.",
                "Suppress the banner or remove the version from it.",
                header=name, value=value), body[:_EXCERPT_CLIP]))
        generator = _generator(body)
        if generator and len(pairs) < MAX_FINDINGS:
            value = generator.strip()
            if len(value) <= 120 and value.isprintable():
                index = body.find(value)
                pairs.append((_finding(
                    "tech_fingerprint", f"Technology fingerprint (generator): {value}",
                    url, host, "INFO", f"tech: generator={value}",
                    f"The page's meta generator tag names {value}.",
                    "Remove the generator meta tag if it is not required.",
                    kind="generator", value=value),
                    _window(body, max(index, 0), len(value))))
        for label, tokens in TECH_MARKERS:
            for token in tokens:
                if len(pairs) >= MAX_FINDINGS:
                    return pairs
                index = body.find(token)
                if index < 0:
                    continue
                pairs.append((_finding(
                    "tech_fingerprint", f"Technology fingerprint: {label}", url, host,
                    "INFO", f"tech: marker={token}",
                    f"The response body contains the {label} marker {token!r}.",
                    "Review whether the disclosed framework/version needs hardening.",
                    kind="marker", technology=label, value=token),
                    _window(body, index, len(token))))
        return pairs

    @staticmethod
    def _attach_evidence(ctx: ExecutionContext, finding: Dict[str, Any], url: str,
                         resp: Any, excerpt: str, traffic_ids: List[str]) -> None:
        """Tag provenance and record this finding's own (allowlist) capture."""
        finding["source"] = "agentic"
        finding["agentic_run_id"] = ctx.run_id
        finding["agentic_step"] = ctx.step
        if traffic_ids:
            finding["evidence_refs"] = list(traffic_ids)
        store = ctx.evidence_store
        if store is None:
            return
        try:
            eid = store.record(step=ctx.step, method="GET", url=url,
                               response_status=getattr(resp, "status_code", None),
                               response_headers=dict(getattr(resp, "headers", {}) or {}),
                               response_body=excerpt)
        except Exception:                    # noqa: BLE001 - no capture, no ref
            return
        if isinstance(eid, str) and eid:
            finding["evidence_ref"] = eid

    def _record_coverage(self, ctx: ExecutionContext, url: str, *, status: str,
                         finding_count: int, evidence_refs: List[str]) -> None:
        """Append this tool call's outcome to the run coverage ledger (§H.1)."""
        ledger = getattr(ctx, "coverage", None)
        if ledger is None:
            return
        try:
            endpoint = urlsplit(url).path or "/"
        except ValueError:                   # pragma: no cover - defensive
            endpoint = ""
        try:
            ledger.record(url=url, parameter="", endpoint=endpoint, module=self.name,
                          action_kind="get", status=status, finding_count=finding_count,
                          evidence_refs=evidence_refs)
        except Exception:                    # noqa: BLE001 - the ledger is advisory
            return

    def _skipped(self, ctx: ExecutionContext, url: str, error: str,
                 reason: str) -> ToolResult:
        """Refuse the call before any request and record it in the ledger."""
        self._record_coverage(ctx, url, status="skipped", finding_count=0,
                              evidence_refs=[])
        return make_result(status="skipped", error=error, meta={"reason": reason})


def _finding(finding_type: str, title: str, url: str, target: str, severity: str,
             evidence: str, description: str, recommendation: str,
             **extra: Any) -> Dict[str, Any]:
    """One server_analysis finding in the usual shape (§I.4)."""
    finding: Dict[str, Any] = {
        "type": finding_type, "title": title, "url": url, "target": target,
        "severity": severity, "cwe_id": "CWE-200" if finding_type == "server_banner" else "",
        "evidence": evidence, "description": description,
        "recommendation": recommendation,
    }
    finding.update(extra)
    return finding