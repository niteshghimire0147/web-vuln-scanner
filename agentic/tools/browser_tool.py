"""Read-only ``browser`` tool for the agentic plane (Layer 2) — §K.

Loads one in-scope URL in headless Chromium (Playwright, an **optional**
dependency, §K.5) and inspects the *rendered* page — the gap a requests-based
crawler cannot close (docs/AGENTIC_DESIGN.md §K):

* one pre-flight ``GET`` on the run's rate-limit-guarded session (the raw HTML
  is captured by §H.4; a paused host refuses the call before any browser is
  launched);
* ``page.route("**/*", …)`` registered **before** navigation: every request the
  page attempts — navigation, redirect hops, subresources, XHR — is checked
  against the host policy (block -> allow -> scope) **before it is sent**;
  out-of-scope requests are aborted and recorded as
  ``browser_out_of_scope_request``, requests to a paused host are aborted and
  recorded as ``browser_host_paused``; ``context.on("websocket", …)`` closes
  an out-of-scope WebSocket on creation (``browser_out_of_scope_websocket``);
* extraction: rendered HTML, inline ``<script>`` blocks and same-origin JS
  bundles (secret patterns, §K.4), third-party ``<script src>`` URLs (reported,
  never fetched), DOM-XSS source->sink signals, forms in the rendered DOM,
  cookie **names** (never values) and console errors;
* findings: ``browser_secret_in_js`` (HIGH), ``browser_dom_xss_signal``
  (MEDIUM) and the informational ``browser_third_party_script`` /
  ``browser_form_discovered`` / ``browser_out_of_scope_request`` /
  ``browser_host_paused`` / ``browser_out_of_scope_websocket`` — every one
  evidence-bound and admitted by the ``browser`` gate class (§K.3) at
  ``suspected`` at most.

Read-only by construction: no form submission, no clicking, no typing, no
``evaluate`` of the tool's own. Errors (``browser_not_installed``,
``browser_timeout``, ``page_load_timeout``, ``browser_failed``) return
``status="error"`` and the run continues (§G.3). The tool is not registered
when ``--agentic`` is off.
"""
from __future__ import annotations

import re
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

from agentic.evidence_store import redact
from agentic.profile import (DEFAULT_BROWSER_JS_BUNDLE_CAP,
                             DEFAULT_BROWSER_NETWORK_CAP,
                             DEFAULT_BROWSER_NETWORKIDLE_TIMEOUT,
                             DEFAULT_BROWSER_PAGE_TIMEOUT,
                             DEFAULT_BROWSER_TIMEOUT)
from agentic.tools.awptf_scan_tool import RecordingSession, _Recorder
from agentic.tools.base_tool import ExecutionContext, ToolResult, make_result
from core.rate_limit_manager import RateLimitPaused
from core.scope import is_allowed, is_blocked, is_in_scope, is_permitted

NAME = "browser"
ACTION_KINDS: Tuple[str, ...] = ("render",)

#: Fixed bounds (§K.6) — constants, not profile knobs.
MAX_FINDINGS = 50
MAX_SECRET_FINDINGS = 20
MAX_BUNDLES = 25
MAX_FORMS = 20
MAX_COOKIE_NAMES = 20
MAX_CONSOLE = 20
MAX_BLOCKED_FINDINGS = 10
MAX_WEBSOCKET_FINDINGS = 10
MAX_DOM_XSS_FINDINGS = 10

EVIDENCE_WINDOW = 400
SNIPPET_CLIP = 150
CONTEXT_BEFORE = 60
CONTEXT_AFTER = 80
_MASK_SPAN = 2000
CONTEXT_CLIP = 200
CONSOLE_CLIP = 200
URL_CLIP = 300
NAME_CLIP = 60

#: The redaction marker of a secret-in-JS context (§K.4).
MARKER = "[REDACTED]"

#: Frozen secret table (§K.3): ``(secret_type, compiled regex)``. Original
#: patterns; a group-1 pattern captures the secret value, the others match it
#: as the whole match.
SECRET_PATTERNS: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("aws-access-key-id", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("bearer", re.compile(r"\bBearer\s+[A-Za-z0-9._-]{20,}")),
    ("api-key", re.compile(
        r"(?i)\b(?:api[_-]?key|apikey)\b\s*[:=]\s*[\"']([A-Za-z0-9_\-]{16,})[\"']")),
    ("token", re.compile(
        r"(?i)\b(?:token|secret)\b\s*[:=]\s*[\"']([A-Za-z0-9_\-]{16,})[\"']")),
    ("password", re.compile(
        r"(?i)\b(?:password|passwd|pwd)\b\s*[:=]\s*[\"']([^\"']{8,})[\"']")),
)

#: The secret_type ids the gate accepts (§K.3/K.4).
SECRET_TYPES: Tuple[str, ...] = tuple(name for name, _ in SECRET_PATTERNS)

#: Frozen DOM-XSS source->sink table (§K.3): heuristic only, no taint analysis.
DOM_SINKS: Tuple[str, ...] = ("innerHTML", "outerHTML", "insertAdjacentHTML",
                              "document.write", "eval")
DOM_SOURCES: Tuple[str, ...] = ("location.hash", "location.search", "document.URL",
                                "document.referrer")


def _dom_xss_regex(sink: str, source: str) -> "re.Pattern[str]":
    """One source->sink pattern: an assignment or a call taking the source."""
    esc_sink, esc_source = re.escape(sink), re.escape(source)
    if sink in ("innerHTML", "outerHTML"):
        return re.compile(rf"{esc_sink}\s*=\s*[^;\n]{{0,80}}?{esc_source}")
    return re.compile(rf"{esc_sink}\s*\([^)\n]{{0,80}}?{esc_source}")


DOM_XSS_PATTERNS: Tuple[Tuple[str, "re.Pattern[str]"], ...] = tuple(
    (f"{sink}-from-{source}", _dom_xss_regex(sink, source))
    for sink in DOM_SINKS for source in DOM_SOURCES
)
DOM_XSS_PATTERN_IDS: Tuple[str, ...] = tuple(pid for pid, _ in DOM_XSS_PATTERNS)

_FORM_TAG_RE = re.compile(r"<form\b[^>]{0,600}>", re.I)
_FORM_BODY_RE = re.compile(r"<form\b[^>]{0,600}>(.*?)(?:</form\s*>|$)", re.I | re.S)
_FIELD_NAME_RE = re.compile(
    r"<(?:input|select|textarea)\b[^>]{0,400}?\bname\s*=\s*(?:\"([^\"]{1,60})\"|'([^']{1,60})')",
    re.I)
_SCRIPT_TAG_RE = re.compile(r"<script\b([^>]{0,600})>(.*?)(?:</script\s*>|$)", re.I | re.S)


# ── pure helpers ─────────────────────────────────────────────────────────────
def _normalise(text: Any) -> str:
    """Whitespace-collapsed single-line text."""
    return " ".join(str(text or "").split())


def _clip(text: Any, limit: int) -> str:
    """Plain string clipped to *limit* characters (no whitespace collapsing)."""
    return str(text or "")[:limit]


def _snippet_and_window(text: str, start: int, end: int, *,
                        snippet_clip: int = SNIPPET_CLIP, pad: int = 100,
                        window_clip: int = EVIDENCE_WINDOW) -> Tuple[str, str]:
    """``(snippet, window)`` for ``text[start:end]`` — both whitespace-normalised.

    The window is guaranteed to contain the snippet, so a verbatim gate check
    over the recorded excerpt can always succeed for a real hit.
    """
    snippet = _normalise(text[start:end])[:snippet_clip]
    raw = text[max(0, start - pad):min(len(text), end + pad)]
    window = _normalise(raw)[:window_clip]
    if snippet and snippet not in window:
        window = snippet
    return snippet, window


def _mask_secrets(chunk: str, target_start: int, target_end: int) -> Tuple[str, int]:
    """Mask every secret value in *chunk*; return ``(masked, target_marker_pos)``."""
    spans: List[Tuple[int, int]] = [(target_start, target_end)]
    for _secret_type, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(chunk):
            span = match.span(1) if pattern.groups else match.span(0)
            if span[1] > span[0]:
                spans.append(span)
    spans.sort()
    parts: List[str] = []
    cursor = 0
    out_len = 0
    target_pos: Optional[int] = None
    for begin, finish in spans:
        if finish <= cursor:
            continue
        if begin < cursor:              # overlaps a region that is already masked
            cursor = max(cursor, finish)
            continue
        piece = chunk[cursor:begin]
        parts.append(piece)
        out_len += len(piece)
        if target_pos is None and begin <= target_start < finish:
            target_pos = out_len
        parts.append(MARKER)
        out_len += len(MARKER)
        cursor = finish
    parts.append(chunk[cursor:])
    return "".join(parts), int(target_pos or 0)


def _secret_context(text: str, start: int, end: int) -> str:
    """The redacted context string of one secret hit (§K.4).

    The value at ``text[start:end]`` — and every *other* secret value in the
    surrounding line — is replaced by :data:`MARKER` **before** the
    ±60/80-character context window is taken, so no second secret can leak into
    the evidence through this context. The window then goes through the store's
    own ``redact`` rules and is clipped, so the string is exactly what the
    evidence store will persist.
    """
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end == -1:
        line_end = len(text)
    lo = max(line_start, start - _MASK_SPAN)
    hi = min(line_end, end + _MASK_SPAN)
    masked, target_pos = _mask_secrets(text[lo:hi], start - lo, end - lo)
    window = masked[max(0, target_pos - CONTEXT_BEFORE):
                    target_pos + len(MARKER) + CONTEXT_AFTER]
    return str(redact(_normalise(window), CONTEXT_CLIP) or "")


def scan_secrets(text: str, *, limit: int = MAX_SECRET_FINDINGS) -> List[Dict[str, Any]]:
    """Secret hits in one script text, bounded and ordered (§K.3, §K.4).

    Each hit is ``{secret_type, offset, context}``: ``context`` is the redacted
    context string (marker present, value absent). Overlapping matches keep the
    first one; a context the redaction rules scrubbed the marker out of is not
    a hit.
    """
    if not isinstance(text, str) or not text or limit <= 0:
        return []
    candidates: List[Tuple[int, int, str]] = []
    for secret_type, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            span = match.span(1) if pattern.groups else match.span(0)
            if span[1] > span[0]:
                candidates.append((span[0], span[1], secret_type))
    candidates.sort(key=lambda item: (item[0], item[2]))
    hits: List[Dict[str, Any]] = []
    accepted: List[Tuple[int, int]] = []
    for start, end, secret_type in candidates:
        if len(hits) >= limit:
            break
        if any(start < a_end and end > a_start for a_start, a_end in accepted):
            continue
        context = _secret_context(text, start, end)
        if not context or MARKER not in context:
            continue
        accepted.append((start, end))
        hits.append({"secret_type": secret_type, "offset": start, "context": context})
    return hits


def scan_dom_xss(html: str, *, limit: int = MAX_DOM_XSS_FINDINGS) -> List[Dict[str, Any]]:
    """Frozen source->sink hits in *html*, ordered by position (§K.3)."""
    if not isinstance(html, str) or not html or limit <= 0:
        return []
    hits: List[Dict[str, Any]] = []
    taken: List[Tuple[int, int]] = []
    for pattern_id, pattern in DOM_XSS_PATTERNS:
        for match in pattern.finditer(html):
            start, end = match.span(0)
            if any(start < a_end and end > a_start for a_start, a_end in taken):
                continue
            taken.append((start, end))
            hits.append({"pattern_id": pattern_id, "start": start, "end": end})
    hits.sort(key=lambda hit: (hit["start"], hit["pattern_id"]))
    return hits[:limit]


def _attr(tag: str, name: str) -> Optional[str]:
    """The value of attribute *name* in an HTML tag, or ``None`` when absent."""
    match = re.search(
        rf"(?i)\b{re.escape(name)}\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s\"'=<>`]+))", tag)
    if not match:
        return None
    return next((group for group in match.groups() if group is not None), "")


def parse_form_tag(tag: str, page_url: str = "") -> Dict[str, str]:
    """Parse one ``<form …>`` opening tag -> ``{action, method, snippet}`` (§K.3).

    ``action`` is resolved against *page_url* when given, or ``"(self)"`` when
    the form has no (or an empty) action; ``method`` is ``get`` or ``post``
    (anything else is a GET, per HTML); ``snippet`` is the whitespace-normalised
    tag. The gate re-parses the recorded snippet with this same function.
    """
    snippet = _normalise(tag)[:SNIPPET_CLIP]
    raw_action = (_attr(tag, "action") or "").strip()
    action = urljoin(page_url, raw_action) if (raw_action and page_url) else raw_action
    method = str(_attr(tag, "method") or "get").strip().lower()
    if method not in ("get", "post"):
        method = "get"
    return {"action": action or "(self)", "method": method, "snippet": snippet}


def extract_forms(html: str, page_url: str = "") -> List[Dict[str, Any]]:
    """Forms of the rendered DOM, bounded (§K.2 step 8) — field names only."""
    if not isinstance(html, str) or not html:
        return []
    forms: List[Dict[str, Any]] = []
    for index, match in enumerate(_FORM_TAG_RE.finditer(html)):
        if len(forms) >= MAX_FORMS:
            break
        tag = match.group(0)
        parsed = parse_form_tag(tag, page_url)
        body_match = _FORM_BODY_RE.match(html, match.start())
        body = body_match.group(1) if body_match else ""
        fields: List[str] = []
        for field in _FIELD_NAME_RE.finditer(body or ""):
            name = (field.group(1) or field.group(2) or "").strip()[:NAME_CLIP]
            if name and name not in fields:
                fields.append(name)
            if len(fields) >= 20:
                break
        forms.append({"action": parsed["action"], "method": parsed["method"],
                      "snippet": parsed["snippet"], "fields": fields,
                      "start": match.start(), "end": match.end(), "index": index})
    return forms


def inline_scripts(html: str) -> List[Tuple[str, int]]:
    """``[(body, body_start_offset)]`` of every inline ``<script>`` (§K.2 step 6)."""
    blocks: List[Tuple[str, int]] = []
    if not isinstance(html, str):
        return blocks
    for match in _SCRIPT_TAG_RE.finditer(html):
        if _attr(match.group(1), "src"):
            continue
        blocks.append((match.group(2) or "", match.start(2)))
    return blocks


def external_scripts(html: str, page_url: str = "") -> List[Dict[str, Any]]:
    """``<script src>`` references of the rendered HTML.

    Returns ``[{url, src, start, end}]``: ``url`` is the absolute resource URL,
    ``src`` the attribute text exactly as written (a protocol-relative
    ``//host/x.js`` differs from ``url``), ``start``/``end`` span the attributes
    inside *html* for the evidence window.
    """
    scripts: List[Dict[str, Any]] = []
    if not isinstance(html, str):
        return scripts
    seen: set = set()
    for match in _SCRIPT_TAG_RE.finditer(html):
        raw = (_attr(match.group(1), "src") or "").strip()
        if not raw:
            continue
        absolute = urljoin(page_url, raw) if page_url else raw
        if absolute in seen:
            continue
        seen.add(absolute)
        scripts.append({"url": absolute, "src": raw, "start": match.start(1),
                        "end": match.end(1)})
    return scripts


def _origin_key(url: str) -> Tuple[str, str]:
    """``(scheme, netloc)`` of *url* (lower-case), for same-origin checks."""
    parts = urlsplit(url or "")
    return parts.scheme.lower(), parts.netloc.lower()


def same_origin_scripts(html: str, page_url: str) -> List[str]:
    """Same-origin ``http(s)`` script URLs to download and scan (§K.2 step 6)."""
    urls: List[str] = []
    page_origin = _origin_key(page_url)
    for script in external_scripts(html, page_url):
        url = script["url"]
        if _origin_key(url) != page_origin:
            continue
        if urlsplit(url).scheme.lower() not in ("http", "https"):
            continue
        if url not in urls:
            urls.append(url)
    return urls


def session_cookies(session: Any, url: str) -> List[Dict[str, str]]:
    """Cookies of the run session for *url*, as Playwright ``add_cookies`` items.

    Seeded into the browser context so an authenticated SPA renders (§K.2 step
    2). Values are copied into the browser only — never logged, never recorded
    (only cookie *names* are ever captured, §K.2 step 9).
    """
    jar = getattr(session, "cookies", None)
    if jar is None:
        return []
    try:
        items = list(jar)
    except TypeError:
        return []
    parts = urlsplit(url or "")
    origin = f"{parts.scheme}://{parts.netloc}"
    target_host = (parts.hostname or "").lower()
    found: List[Dict[str, str]] = []
    for cookie in items:
        name = getattr(cookie, "name", None)
        value = getattr(cookie, "value", None)
        if name is None and isinstance(cookie, dict):
            name, value = cookie.get("name"), cookie.get("value")
        if not isinstance(name, str) or not name:
            continue
        domain = str(getattr(cookie, "domain", "") or "").lower()
        if domain.endswith(".local"):
            domain = domain[: -len(".local")]
        if domain and not (target_host == domain or target_host.endswith("." + domain)
                           or domain.endswith("." + target_host)):
            continue
        found.append({"name": name, "value": str(value or ""), "url": origin})
    return found


def rate_limit_manager(session: Any) -> Any:
    """The run's ``RateLimitManager``, reached through the guarded session (§K.2).

    ``core.rate_limit_manager.guard_session`` stashes
    ``session._awptf_guard = (manager, monitor, detector, clock)``; ``None``
    when the session is unguarded (rate limiting disabled).
    """
    guard = getattr(session, "_awptf_guard", None)
    if isinstance(guard, (tuple, list)) and guard:
        return guard[0]
    return None


def _is_timeout(exc: BaseException) -> bool:
    """True for a Playwright / ``requests`` timeout exception."""
    return isinstance(exc, TimeoutError) or "Timeout" in type(exc).__name__


# ── tool-call machinery ──────────────────────────────────────────────────────
class _CallTimeout(RuntimeError):
    """The tool's own deadline elapsed (§K.6). ``kind`` is the error code."""

    def __init__(self, kind: str = "browser_timeout") -> None:
        super().__init__(kind)
        self.kind = kind


class _PlaywrightUnavailable(RuntimeError):
    """Playwright is not installed / not importable (§K.5)."""


def _import_sync_playwright() -> Any:
    """Lazily import Playwright's ``sync_playwright`` (§K.5) — never raises ImportError.

    A missing (or broken) Playwright raises :class:`_PlaywrightUnavailable`,
    which the tool turns into ``status="error", error="browser_not_installed"``.
    """
    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:            # noqa: BLE001 - ImportError / broken install
        raise _PlaywrightUnavailable(f"{type(exc).__name__}: {exc}") from exc
    return sync_playwright


def _finding(finding_type: str, title: str, url: str, target: str, severity: str,
             evidence: str, description: str, recommendation: str, *,
             cwe_id: str = "", **extra: Any) -> Dict[str, Any]:
    """One ``browser`` finding in the usual shape (§K.3)."""
    finding: Dict[str, Any] = {
        "type": finding_type, "title": title, "url": url, "target": target,
        "module": NAME, "parameter": "", "severity": severity, "cwe_id": cwe_id,
        "evidence": evidence, "description": description,
        "recommendation": recommendation,
    }
    finding.update(extra)
    return finding


class _Call:
    """State of one ``browser:render`` call (§K.2)."""

    def __init__(self, tool: "BrowserTool", url: str, ctx: ExecutionContext) -> None:
        self.tool = tool
        self.url = url
        self.ctx = ctx
        self.host = urlsplit(url).hostname or ""
        self.deadline = tool.clock() + float(tool.timeout)
        self.recorder: Optional[_Recorder] = None
        self.session: Any = ctx.session
        self.traffic: List[str] = []
        self.playwright: Any = None
        self.browser: Any = None
        self.context: Any = None
        self.page: Any = None
        # Collected while the page renders (route / websocket / console handlers).
        self.network: List[Dict[str, str]] = []
        self.blocked: Dict[str, str] = {}           # blocked url -> method
        self.paused_hosts: Dict[str, str] = {}      # paused host -> method
        self.blocked_websockets: Dict[str, str] = {}
        self.console: List[str] = []
        self.requests_seen = 0

    # ── deadline / capture ───────────────────────────────────────────────────
    def remaining(self) -> float:
        """Seconds left before the tool's own deadline (§K.6)."""
        return self.deadline - float(self.tool.clock())

    def check_deadline(self) -> None:
        """Raise :class:`_CallTimeout` when the deadline has elapsed."""
        if self.remaining() <= 0:
            raise _CallTimeout("browser_timeout")

    def _refresh_traffic(self) -> None:
        if self.recorder is not None:
            self.traffic = list(self.recorder.snapshot())

    def begin_capture(self) -> Any:
        """Wrap the run session in the §H.4 recorder (when there is a store)."""
        store = self.ctx.evidence_store
        if store is None:
            self.session = self.ctx.session
            return self.session
        self.recorder = _Recorder(store, step=self.ctx.step)
        self.session = RecordingSession(self.ctx.session, self.recorder)
        return self.session

    # ── phase 1: pre-flight (§K.2 step 1) ────────────────────────────────────
    def preflight(self) -> Optional[ToolResult]:
        """One GET on the guarded session; a short-circuit result, or ``None``.

        The pre-flight is what the per-host ``RateLimitManager`` gates: a paused
        host raises ``RateLimitPaused`` and no browser is ever launched. The raw
        (non-JS) HTML is captured by §H.4.
        """
        session = self.begin_capture()
        self.check_deadline()
        timeout = max(1.0, min(float(self.ctx.timeout or 10), max(1.0, self.remaining())))
        try:
            session.get(self.url, timeout=timeout, allow_redirects=False)
        except RateLimitPaused:
            self._refresh_traffic()
            return self.tool._skip(self.ctx, self.url, "host paused", "host_paused",
                                   self.traffic)
        except Exception as exc:        # noqa: BLE001 - isolated tool failure
            self._refresh_traffic()
            return self.tool._fail(self.ctx, self.url,
                                   f"{type(exc).__name__}: {exc}", "browser_failed",
                                   self.traffic)
        self._refresh_traffic()
        return None

    # ── phase 2: launch + handlers (§K.2 steps 2-3) ──────────────────────────
    def _ms(self, seconds: float) -> int:
        return int(max(1.0, float(seconds)) * 1000)

    def open_page(self) -> None:
        """Launch headless Chromium, seed cookies, register handlers BEFORE navigating."""
        self.check_deadline()
        sync_playwright = _import_sync_playwright()
        self.playwright = sync_playwright().start()
        try:
            launch_seconds = min(float(self.tool.timeout), max(0.0, self.remaining()))
            self.browser = self.playwright.chromium.launch(
                headless=True, timeout=self._ms(launch_seconds))
            self.context = self.browser.new_context()
            cookies = session_cookies(self.ctx.session, self.url)
            if cookies:
                self.context.add_cookies(cookies)
            self.page = self.context.new_page()
            self.page.on("console", self._on_console)
            self.page.on("pageerror", self._on_pageerror)
            # Route interception MUST be registered before any navigation.
            self.page.route("**/*", self._on_route)
            # WebSocket scope enforcement (K.7 amendment B).
            self.context.on("websocket", self._on_websocket)
        except Exception:
            self.close()
            raise

    def close(self) -> None:
        """Close page / context / browser / playwright; a close failure is swallowed."""
        closers = (
            lambda: self.page.close() if self.page is not None else None,
            lambda: self.context.close() if self.context is not None else None,
            lambda: self.browser.close() if self.browser is not None else None,
            lambda: self.playwright.stop() if self.playwright is not None else None,
        )
        for closer in closers:
            try:
                closer()
            except Exception:           # noqa: BLE001 - §K.2 step 11
                pass
        self.page = self.context = self.browser = self.playwright = None

    # ── host policy for one request (§K.2 step 3 / K.7 amendment B) ──────────
    def host_paused(self, url: str) -> bool:
        """True when the run's RateLimitManager has paused this URL's host."""
        manager = rate_limit_manager(self.ctx.session)
        if manager is None:
            return False
        try:
            return bool(manager.is_paused(urlsplit(url).hostname or ""))
        except Exception:               # noqa: BLE001 - a limiter hiccup never pauses
            return False

    def decide(self, url: str) -> str:
        """``allow`` / ``out_of_scope`` / ``host_paused`` for one request URL.

        Inline ``data:`` / ``blob:`` / ``about:`` URLs carry no network egress
        and are allowed; any other non-http scheme is out of scope. A ``ws://``
        URL is checked as its ``http://`` origin and ``wss://`` as ``https://``,
        so an in-scope WebSocket is recognised (§K.2, K.7 amendment B).
        """
        scheme = (urlsplit(url or "").scheme or "").lower()
        if scheme in ("data", "blob", "about"):
            return "allow"
        if scheme in ("http", "https"):
            probe = url
        elif scheme in ("ws", "wss"):
            rest = url.split("://", 1)[1] if "://" in url else ""
            probe = ("https://" if scheme == "wss" else "http://") + rest
        else:
            return "out_of_scope"
        if not is_permitted(probe, self.ctx.scope_list,
                            allow_hosts=self.ctx.allow_hosts,
                            block_hosts=self.ctx.block_hosts):
            return "out_of_scope"
        if self.host_paused(probe):
            return "host_paused"
        return "allow"

    def _on_route(self, route: Any, request: Any = None) -> None:
        """Enforce the host policy on every browser request before it is sent."""
        req = request if request is not None else getattr(route, "request", None)
        url = str(getattr(req, "url", "") or "")
        method = str(getattr(req, "method", "") or "GET").upper()
        resource_type = str(getattr(req, "resource_type", "") or "")
        self.requests_seen += 1
        try:
            decision = self.decide(url)
            if len(self.network) < self.tool.network_cap:
                self.network.append({"method": method, "url": _clip(url, URL_CLIP),
                                     "resource_type": resource_type,
                                     "decision": decision})
            if decision == "out_of_scope":
                self.blocked.setdefault(_clip(url, URL_CLIP), method)
                route.abort()
            elif decision == "host_paused":
                self.paused_hosts.setdefault(urlsplit(url).hostname or "", method)
                route.abort()
            else:
                route.continue_()
        except Exception:               # noqa: BLE001 - a handler never crashes the render
            try:
                route.abort()
            except Exception:           # noqa: BLE001
                pass

    def _on_websocket(self, ws: Any) -> None:
        """Close an out-of-scope WebSocket on creation (K.7 amendment B)."""
        url = str(getattr(ws, "url", "") or "")
        try:
            if self.decide(url) == "allow":
                return                  # in scope: the page may use it; frames not inspected
            self.blocked_websockets.setdefault(_clip(url, URL_CLIP), url)
            ws.close()
        except Exception:               # noqa: BLE001
            try:
                ws.close()
            except Exception:           # noqa: BLE001
                pass

    def _on_console(self, message: Any) -> None:
        try:
            if str(getattr(message, "type", "") or "").lower() != "error":
                return
            self._add_console(str(getattr(message, "text", "") or ""))
        except Exception:               # noqa: BLE001
            pass

    def _on_pageerror(self, error: Any) -> None:
        try:
            self._add_console(str(getattr(error, "message", None) or error))
        except Exception:               # noqa: BLE001
            pass

    def _add_console(self, text: str) -> None:
        """Keep a bounded, redacted console error (§K.2 step 10)."""
        if len(self.console) >= MAX_CONSOLE:
            return
        cleaned = str(redact(_normalise(text), CONSOLE_CLIP) or "")
        if cleaned:
            self.console.append(cleaned)

    # ── phase 3: navigate (§K.2 step 4) ──────────────────────────────────────
    def render(self) -> None:
        """Navigate and wait for network idle (bounded); a goto timeout is an error."""
        self.check_deadline()
        goto_seconds = max(1.0, min(float(self.tool.page_timeout), self.remaining()))
        try:
            self.page.goto(self.url, timeout=self._ms(goto_seconds),
                           wait_until="domcontentloaded")
        except Exception as exc:        # noqa: BLE001
            if _is_timeout(exc):
                if self.remaining() <= 0:
                    raise _CallTimeout("browser_timeout") from exc
                raise _CallTimeout("page_load_timeout") from exc
            raise
        idle = min(float(self.tool.networkidle_timeout), max(0.0, self.remaining()))
        if idle > 0:
            try:
                self.page.wait_for_load_state("networkidle", timeout=self._ms(idle))
            except Exception:           # noqa: BLE001 - a networkidle expiry is not an error
                pass

    # ── phase 4: extraction + findings (§K.2 steps 5-10) ─────────────────────
    def collect(self) -> ToolResult:
        """Extract the rendered page and build the evidence-bound findings."""
        html = str(self.page.content() or "")
        findings: List[Dict[str, Any]] = []
        findings.extend(self._secret_findings(html))
        findings.extend(self._third_party_findings(html))
        findings.extend(self._dom_xss_findings(html))
        findings.extend(self._form_findings(html))
        findings.extend(self._blocked_findings())
        findings.extend(self._paused_findings())
        findings.extend(self._websocket_findings())
        findings = findings[:MAX_FINDINGS]
        refs = [f["evidence_ref"] for f in findings if f.get("evidence_ref")]
        self._refresh_traffic()
        self.tool._record_coverage(self.ctx, self.url, status="ok",
                                   finding_count=len(findings),
                                   evidence_refs=list(dict.fromkeys(self.traffic + refs)))
        return make_result(
            findings=findings, requests=refs, status="ok", error=None,
            meta={"url": self.url, "host": self.host, "count": len(findings),
                  "requests_seen": self.requests_seen, "network": self.network,
                  "blocked": len(self.blocked), "paused": len(self.paused_hosts),
                  "blocked_websockets": len(self.blocked_websockets),
                  "cookie_names": self._cookie_names(),
                  "console_errors": list(self.console),
                  "traffic_refs": list(self.traffic)})

    def _attach(self, finding: Dict[str, Any], *, evidence_url: str, body: str) -> None:
        """Tag provenance, attach traffic refs and record this finding's own evidence."""
        self._refresh_traffic()
        finding["source"] = "agentic"
        finding["agentic_run_id"] = self.ctx.run_id
        finding["agentic_step"] = self.ctx.step
        if self.traffic:
            finding["evidence_refs"] = list(self.traffic)
        store = self.ctx.evidence_store
        if store is None:
            return
        try:
            eid = store.record(step=self.ctx.step, method="GET", url=evidence_url,
                               response_body=body)
        except Exception:               # noqa: BLE001 - no capture, no ref
            return
        if isinstance(eid, str) and eid:
            finding["evidence_ref"] = eid

    def _fetch_bundle(self, script_url: str) -> Optional[str]:
        """Download one same-origin bundle on the guarded session (§K.2 step 6)."""
        timeout = max(1.0, min(float(self.ctx.timeout or 10), max(1.0, self.remaining())))
        try:
            resp = self.session.get(script_url, timeout=timeout, allow_redirects=False)
        except RateLimitPaused:
            self.paused_hosts.setdefault(urlsplit(script_url).hostname or "", "GET")
            return None
        except Exception:               # noqa: BLE001 - an unfetchable bundle is skipped
            return None
        self._refresh_traffic()
        try:
            raw = resp.content
        except Exception:               # noqa: BLE001
            return None
        if not isinstance(raw, (bytes, bytearray)):
            raw = str(getattr(resp, "text", "") or "").encode("utf-8", "replace")
        return bytes(raw[: int(self.tool.js_bundle_cap)]).decode("utf-8", "replace")

    def _secret_finding(self, hit: Dict[str, Any], *, evidence_url: str,
                        location: str) -> Dict[str, Any]:
        """One ``browser_secret_in_js`` finding: redacted context, never the value."""
        secret_type = hit["secret_type"]
        finding = _finding(
            "browser_secret_in_js",
            f"Hard-coded secret in JavaScript: {secret_type}",
            evidence_url, self.host, "HIGH",
            f"browser: secret {secret_type} in {evidence_url} {MARKER}",
            (f"The JavaScript of {evidence_url} matches the {secret_type} pattern. The "
             "value is redacted in the evidence and never stored — inspect the script "
             "yourself to confirm it and rotate the secret."),
            "Remove the secret from client-side code, move it server-side and rotate it "
            "— it is public.",
            cwe_id="CWE-798", secret_type=secret_type,
            secret_context=hit["context"], secret_location=location)
        self._attach(finding, evidence_url=evidence_url, body=hit["context"])
        return finding

    def _secret_findings(self, html: str) -> List[Dict[str, Any]]:
        """Secrets in inline ``<script>`` blocks and same-origin bundles (§K.2 step 6)."""
        findings: List[Dict[str, Any]] = []
        for body, start in inline_scripts(html):
            for hit in scan_secrets(body, limit=MAX_SECRET_FINDINGS - len(findings)):
                location = f"{self.url}#inline@{int(start) + int(hit['offset'])}"
                findings.append(self._secret_finding(hit, evidence_url=self.url,
                                                     location=location))
                if len(findings) >= MAX_SECRET_FINDINGS:
                    return findings
        for script_url in same_origin_scripts(html, self.url)[:MAX_BUNDLES]:
            if self.remaining() <= 0 or len(findings) >= MAX_SECRET_FINDINGS:
                break
            text = self._fetch_bundle(script_url)
            if not text:
                continue
            for hit in scan_secrets(text, limit=MAX_SECRET_FINDINGS - len(findings)):
                location = f"{script_url}@{hit['offset']}"
                findings.append(self._secret_finding(hit, evidence_url=script_url,
                                                     location=location))
                if len(findings) >= MAX_SECRET_FINDINGS:
                    return findings
        return findings

    def _third_party_findings(self, html: str) -> List[Dict[str, Any]]:
        """Cross-origin ``<script src>`` references — reported, never fetched (§K.3)."""
        findings: List[Dict[str, Any]] = []
        for script in external_scripts(html, self.url):
            if _origin_key(script["url"]) == _origin_key(self.url):
                continue
            host = urlsplit(script["url"]).hostname or ""
            snippet, window = _snippet_and_window(html, script["start"], script["end"])
            finding = _finding(
                "browser_third_party_script",
                f"Third-party script loaded from {host}",
                self.url, self.host, "INFO",
                f"browser: third-party script {script['url']} on {self.url}",
                (f"The rendered page loads a script from {host}, a different origin from "
                 "the page. The route handler aborts that request (out of scope) — no "
                 "third-party content is fetched."),
                "Review whether the third-party script is required. To render CDN-hosted "
                "frameworks the operator must add the CDN hostnames to "
                "agentic.allow_hosts (docs/AGENTIC_DESIGN.md §K.7).",
                script_url=script["url"], script_src=script["src"], page_url=self.url,
                snippet=snippet)
            self._attach(finding, evidence_url=self.url, body=window)
            findings.append(finding)
        return findings

    def _dom_xss_findings(self, html: str) -> List[Dict[str, Any]]:
        """Frozen source->sink signals in the rendered HTML (§K.3, heuristic only)."""
        findings: List[Dict[str, Any]] = []
        for hit in scan_dom_xss(html):
            snippet, window = _snippet_and_window(html, hit["start"], hit["end"])
            finding = _finding(
                "browser_dom_xss_signal",
                f"DOM XSS pattern in rendered page: {hit['pattern_id']}",
                self.url, self.host, "MEDIUM",
                f"browser: dom-xss {hit['pattern_id']} in {self.url}",
                (f"The rendered page matches the source->sink pattern "
                 f"{hit['pattern_id']} ({snippet[:80]!r}). Heuristic signal only — no "
                 "taint analysis."),
                "Do not feed location/document-controlled strings into HTML sinks without "
                "encoding or a trust check.",
                cwe_id="CWE-79", dom_pattern=snippet, pattern_id=hit["pattern_id"],
                page_url=self.url)
            self._attach(finding, evidence_url=self.url, body=window)
            findings.append(finding)
        return findings

    def _form_findings(self, html: str) -> List[Dict[str, Any]]:
        """Forms in the rendered DOM — the client-side forms the crawler cannot see."""
        findings: List[Dict[str, Any]] = []
        for form in extract_forms(html, self.url):
            _snippet, window = _snippet_and_window(html, form["start"], form["end"])
            fields = list(form["fields"])
            finding = _finding(
                "browser_form_discovered",
                f"Form in rendered DOM: {form['method'].upper()} {form['action']}",
                self.url, self.host, "INFO",
                f"browser: form {form['method']} {form['action']} on {self.url}",
                (f"The rendered DOM contains a form ({form['method'].upper()} "
                 f"{form['action']}); fields: {', '.join(fields[:10]) or '-'}."),
                "Confirm the form is intended and in scope. Form submission is out of "
                "scope for this tool (read-only).",
                form_action=form["action"], form_method=form["method"],
                form_fields=fields, form_snippet=form["snippet"], page_url=self.url)
            self._attach(finding, evidence_url=self.url, body=window)
            findings.append(finding)
        return findings

    def _blocked_findings(self) -> List[Dict[str, Any]]:
        """Out-of-scope requests the route handler aborted (§K.2 step 3, §K.3)."""
        findings: List[Dict[str, Any]] = []
        for url, method in list(self.blocked.items())[:MAX_BLOCKED_FINDINGS]:
            host = urlsplit(url).hostname or ""
            line = _normalise(f"blocked {method} {url} from {self.url}")[:EVIDENCE_WINDOW]
            finding = _finding(
                "browser_out_of_scope_request",
                f"Out-of-scope request blocked: {host}",
                self.url, self.host, "INFO",
                f"browser: out-of-scope request {url} from {self.url}",
                (f"The rendered page tried to request {url}, which is outside the "
                 "authorised scope. The route handler aborted the request before it was "
                 "sent — no out-of-scope content was fetched."),
                "Confirm whether the page is expected to reach this origin; add it to "
                "agentic.allow_hosts only if it is authorised.",
                blocked_url=url, page_url=self.url)
            self._attach(finding, evidence_url=self.url, body=line)
            findings.append(finding)
        return findings

    def _paused_findings(self) -> List[Dict[str, Any]]:
        """Requests the route handler aborted because the host is paused (§K.3)."""
        findings: List[Dict[str, Any]] = []
        for host in list(self.paused_hosts)[:MAX_BLOCKED_FINDINGS]:
            line = _normalise(f"host paused {host} from {self.url}")[:EVIDENCE_WINDOW]
            finding = _finding(
                "browser_host_paused",
                f"Browser request skipped — host paused: {host}",
                self.url, self.host, "INFO",
                f"browser: host paused {host} from {self.url}",
                (f"The rate limiter has paused {host}; the route handler aborted the "
                 "browser's requests to it. A paused host needs an authorised resume "
                 "(docs/AGENTIC_DESIGN.md §G.2)."),
                "Review the rate-limit events for this host; resume it explicitly if that "
                "is appropriate.",
                paused_host=host, page_url=self.url)
            self._attach(finding, evidence_url=self.url, body=line)
            findings.append(finding)
        return findings

    def _websocket_findings(self) -> List[Dict[str, Any]]:
        """Out-of-scope WebSockets the handler closed on creation (§K.7 amendment B)."""
        findings: List[Dict[str, Any]] = []
        for url in list(self.blocked_websockets)[:MAX_WEBSOCKET_FINDINGS]:
            host = urlsplit(url).hostname or ""
            line = _normalise(f"blocked websocket {url} from {self.url}")[:EVIDENCE_WINDOW]
            finding = _finding(
                "browser_out_of_scope_websocket",
                f"Out-of-scope WebSocket closed: {host}",
                self.url, self.host, "INFO",
                f"browser: out-of-scope websocket {url} from {self.url}",
                (f"The page opened a WebSocket to {url}, outside the authorised scope. "
                 "The handler closed it on creation; no frames are read or sent."),
                "Confirm the page is not expected to reach this origin.",
                websocket_url=url, page_url=self.url)
            self._attach(finding, evidence_url=self.url, body=line)
            findings.append(finding)
        return findings

    def _cookie_names(self) -> List[str]:
        """Cookie names of the browser context — names only, never values (§K.2 step 9)."""
        try:
            cookies = list(self.context.cookies() or [])
        except Exception:               # noqa: BLE001
            return []
        names: List[str] = []
        for cookie in cookies:
            name = str(cookie.get("name") or "") if isinstance(cookie, dict) else ""
            if name and name not in names:
                names.append(name)
            if len(names) >= MAX_COOKIE_NAMES:
                break
        return names


# ── the tool ─────────────────────────────────────────────────────────────────
class BrowserTool:
    """The read-only ``browser`` tool (§K.1): one render, gate-bound findings."""

    def __init__(self, *, timeout: int = DEFAULT_BROWSER_TIMEOUT,
                 page_timeout: int = DEFAULT_BROWSER_PAGE_TIMEOUT,
                 networkidle_timeout: int = DEFAULT_BROWSER_NETWORKIDLE_TIMEOUT,
                 js_bundle_cap: int = DEFAULT_BROWSER_JS_BUNDLE_CAP,
                 network_cap: int = DEFAULT_BROWSER_NETWORK_CAP,
                 clock: Optional[Callable[[], float]] = None) -> None:
        self.name = NAME
        self.side_effect = "read_only"
        self.estimated_cost: Dict[str, int] = {"requests": 1, "tokens": 0}
        self.timeout = int(timeout)
        self.page_timeout = int(page_timeout)
        self.networkidle_timeout = int(networkidle_timeout)
        self.js_bundle_cap = int(js_bundle_cap)
        self.network_cap = int(network_cap)
        # Injectable clock (tests); not a profile key.
        self.clock: Callable[[], float] = clock or time.monotonic

    def validate_inputs(self, inputs: dict) -> None:
        """One http(s) URL in scope and the single action kind ``render`` (§K.1)."""
        if not isinstance(inputs, dict):
            raise ValueError("inputs must be an object")
        unknown = sorted(set(inputs) - {"url", "action_kind"})
        if unknown:
            raise ValueError(f"unexpected input key(s): {unknown}")
        url = inputs.get("url")
        if not isinstance(url, str) or not url.strip():
            raise ValueError("inputs['url'] (str) is required")
        try:
            parts = urlsplit(url.strip())
        except ValueError as exc:
            raise ValueError(f"inputs['url'] is not a valid URL: {url!r}") from exc
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            raise ValueError("inputs['url'] must be an http(s) URL with a host")
        if parts.username or parts.password:
            raise ValueError("inputs['url'] must not carry credentials")
        if inputs.get("action_kind") not in ACTION_KINDS:
            raise ValueError(
                f"inputs['action_kind'] must be one of {list(ACTION_KINDS)}")

    def run(self, inputs: dict, ctx: ExecutionContext) -> ToolResult:
        """Render the URL and return the browser findings (§K.1, §K.2)."""
        self.validate_inputs(inputs)
        url = str(inputs["url"]).strip()
        if is_blocked(url, ctx.block_hosts):
            return self._skip(ctx, url, "host blocked", "host_blocked")
        if ctx.allow_hosts and not is_allowed(url, ctx.allow_hosts):
            return self._skip(ctx, url, f"host not allowed: {url}", "host_not_allowed")
        if not is_in_scope(url, ctx.scope_list):
            return self._skip(ctx, url, f"target out of scope: {url}", "out_of_scope")
        call = _Call(self, url, ctx)
        try:
            try:
                short = call.preflight()
            except _CallTimeout as exc:
                return self._fail(ctx, url, exc.kind, exc.kind, call.traffic)
            if short is not None:
                return short
            try:
                call.open_page()
            except _PlaywrightUnavailable:
                return self._fail(ctx, url, "browser_not_installed",
                                  "browser_not_installed", call.traffic)
            except _CallTimeout as exc:
                return self._fail(ctx, url, exc.kind, exc.kind, call.traffic)
            except Exception as exc:    # noqa: BLE001 - §G.3 isolated tool failure
                return self._fail(ctx, url, f"{type(exc).__name__}: {exc}",
                                  "browser_failed", call.traffic)
            try:
                call.render()
            except _CallTimeout as exc:
                return self._fail(ctx, url, exc.kind, exc.kind, call.traffic)
            except Exception as exc:    # noqa: BLE001
                return self._fail(ctx, url, f"{type(exc).__name__}: {exc}",
                                  "browser_failed", call.traffic)
            return call.collect()
        finally:
            call.close()

    # ── result helpers ───────────────────────────────────────────────────────
    def _record_coverage(self, ctx: ExecutionContext, url: str, *, status: str,
                         finding_count: int, evidence_refs: List[str]) -> None:
        """Append this tool call's outcome to the run coverage ledger (§H.1)."""
        ledger = getattr(ctx, "coverage", None)
        if ledger is None:
            return
        try:
            endpoint = urlsplit(url).path or "/"
        except ValueError:              # pragma: no cover - defensive
            endpoint = ""
        try:
            ledger.record(url=url, parameter="", endpoint=endpoint, module=NAME,
                          action_kind="render", status=status,
                          finding_count=finding_count, evidence_refs=evidence_refs)
        except Exception:               # noqa: BLE001 - the ledger is advisory
            return

    def _skip(self, ctx: ExecutionContext, url: str, error: str, reason: str,
              evidence_refs: Optional[List[str]] = None) -> ToolResult:
        """Refuse the call before any browser launch and record it in the ledger."""
        self._record_coverage(ctx, url, status="skipped", finding_count=0,
                              evidence_refs=list(evidence_refs or []))
        return make_result(status="skipped", error=error,
                           meta={"reason": reason, "url": url})

    def _fail(self, ctx: ExecutionContext, url: str, error: str, code: str,
              evidence_refs: Optional[List[str]] = None) -> ToolResult:
        """Return ``status="error"`` with *code* in ``meta``; the run continues."""
        self._record_coverage(ctx, url, status="error", finding_count=0,
                              evidence_refs=list(evidence_refs or []))
        return make_result(status="error", error=error,
                           meta={"url": url, "code": code})
