"""Phase 6 tests: the read-only ``browser`` tool (§K) and its gate class.

The Playwright orchestration is exercised through a scripted fake driver (no
browser needed) plus a handful of real-Chromium tests that skip cleanly when
Playwright / Chromium is not installed (§K.5).
"""
import contextlib
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
import requests

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import agentic.tools.browser_tool as bt
from agentic.anti_hallucination import SUSPECTED, UNVERIFIED, admit, finding_class
from agentic.classify_action import classify_action
from agentic.evidence_store import EvidenceStore
from agentic.plan import TOOL_ACTION_KINDS
from agentic.tools.base_tool import ExecutionContext
from agentic.tools.browser_tool import (
    BrowserTool, DOM_XSS_PATTERN_IDS, MARKER, SECRET_TYPES,
    _PlaywrightUnavailable, extract_forms, external_scripts, inline_scripts,
    parse_form_tag, same_origin_scripts, scan_dom_xss, scan_secrets, session_cookies,
)

RUN = "run-b6-0001"
PAGE = "http://127.0.0.1:8111/"
BUNDLE = "http://127.0.0.1:8111/app.js"
SCOPE = ["http://127.0.0.1:8111"]
THIRD = "http://127.0.0.1:9222/x.js"
CDN = "https://cdn.example.test/lib.js"

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
INLINE_SECRET = "abcd1234abcd1234abcd"

RENDERED_HTML = (
    "<html><body><div id='root'>"
    "<form action='/submit' method='post'><input name='q'></form>"
    f"<script>var api_key = '{INLINE_SECRET}';</script>"
    "<script src='/app.js'></script>"
    f"<script src='{THIRD}'></script>"
    "</div><script>el.innerHTML = location.hash;</script></body></html>"
)
BUNDLE_TEXT = f"const cfg = {{ aws: '{AWS_KEY}' }}; console.log('boot');"


# ── fakes ────────────────────────────────────────────────────────────────────
class _Resp:
    """Minimal requests.Response stand-in."""

    def __init__(self, text="", content=None, status=200, headers=None):
        self.text = text
        self.content = content if content is not None else text.encode("utf-8")
        self.status_code = status
        self.headers = headers or {"Content-Type": "text/html"}
        self.request = None


class _Session:
    """Minimal requests.Session stand-in: records calls, returns canned responses."""

    def __init__(self, responses=None, cookies=None):
        self.calls = []
        self.responses = dict(responses or {})
        self.cookies = requests.cookies.RequestsCookieJar()
        for name, value in (cookies or {}).items():
            self.cookies.set(name, value, domain="127.0.0.1")

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        value = self.responses.get(url, self.responses.get("*"))
        if isinstance(value, Exception):
            raise value
        return value if value is not None else _Resp("<html></html>")

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)


class _Ledger:
    """Captures coverage-ledger rows without touching disk (§H.1)."""

    def __init__(self):
        self.rows = []

    def record(self, **kwargs):
        self.rows.append(kwargs)


class _Manager:
    """RateLimitManager stand-in exposing only ``is_paused`` (§K.2 step 3)."""

    def __init__(self, paused_hosts=()):
        self.paused = set(paused_hosts)

    def is_paused(self, host):
        return host in self.paused


class _FakeRequest:
    def __init__(self, url, method="GET", resource_type="document"):
        self.url = url
        self.method = method
        self.resource_type = resource_type


class _FakeRoute:
    def __init__(self, page, request):
        self.page = page
        self.request = request
        self.action = None

    def abort(self):
        self.action = "abort"
        self.page.aborted.append(self.request.url)

    def continue_(self):
        self.action = "continue"
        self.page.continued.append(self.request.url)

    def fulfill(self, **_kwargs):
        raise AssertionError("route.fulfill must never be used (§K.2)")


class _FakeWebSocket:
    def __init__(self, url):
        self.url = url
        self.closed = False

    def close(self):
        self.closed = True


class _ConsoleMessage:
    def __init__(self, text, kind="error"):
        self.text = text
        self.type = kind


class _PageError:
    def __init__(self, message):
        self.message = message


class _FakePage:
    """Scripted Playwright page: replays requests/websockets/console on goto."""

    def __init__(self, *, html="", requests_=(), websockets=(), console=(), errors=()):
        self.html = html
        self.requests = list(requests_)
        self.websockets = list(websockets)
        self.console_messages = list(console)
        self.page_errors = list(errors)
        self.handlers = {}
        self.route_pattern = None
        self.route_handler = None
        self.order = []
        self.goto_calls = []
        self.wait_calls = []
        self.aborted = []
        self.continued = []
        self.closed_websockets = []
        self.context_ref = None
        self.closed = False

    def on(self, event, handler):
        self.handlers[event] = handler

    def route(self, pattern, handler):
        self.route_pattern = pattern
        self.route_handler = handler
        self.order.append("route")

    def goto(self, url, timeout=None, wait_until=None):
        self.order.append("goto")
        self.goto_calls.append({"url": url, "timeout": timeout, "wait_until": wait_until})
        for request in self.requests:
            self.route_handler(_FakeRoute(self, request))
        handlers = getattr(self.context_ref, "handlers", {})
        for ws_url in self.websockets:
            socket = _FakeWebSocket(ws_url)
            handlers["websocket"](socket)
            self.closed_websockets.append((ws_url, socket.closed))
        for message in self.console_messages:
            self.handlers["console"](message)
        for error in self.page_errors:
            self.handlers["pageerror"](error)

    def wait_for_load_state(self, state, timeout=None):
        self.wait_calls.append({"state": state, "timeout": timeout})
        raise TimeoutError("networkidle")      # expiry is not an error (§K.2)

    def content(self):
        return self.html

    def close(self):
        self.closed = True


class _FakeContext:
    def __init__(self, page, cookies=None):
        self.page = page
        self.handlers = {}
        self.added_cookies = []
        self.cookie_list = list(cookies or [])
        self.closed = False

    def add_cookies(self, cookies):
        self.added_cookies.extend(cookies)

    def on(self, event, handler):
        self.handlers[event] = handler

    def new_page(self):
        self.page.context_ref = self
        return self.page

    def cookies(self):
        return list(self.cookie_list)

    def close(self):
        self.closed = True


class _FakeBrowser:
    def __init__(self, context):
        self._context = context
        self.closed = False

    def new_context(self):
        return self._context

    def close(self):
        self.closed = True


class _FakeChromium:
    def __init__(self, context):
        self._context = context
        self.launch_kwargs = None

    def launch(self, **kwargs):
        self.launch_kwargs = kwargs
        return _FakeBrowser(self._context)


class _FakeDriver:
    def __init__(self, context):
        self.chromium = _FakeChromium(context)
        self.stopped = False

    def stop(self):
        self.stopped = True


def _install_fake_playwright(monkeypatch, page, cookies=None):
    """Point the tool's lazy Playwright import at a scripted fake (§K.2)."""
    context = _FakeContext(page, cookies=cookies)
    driver = _FakeDriver(context)

    def factory():
        return SimpleNamespace(start=lambda: driver)

    factory.driver = driver
    factory.context = context
    monkeypatch.setattr(bt, "_import_sync_playwright", lambda: factory)
    return driver, context


def _ctx(session, store=None, *, scope=SCOPE, allow_hosts=None, block_hosts=None,
         ledger=None, timeout=5):
    return ExecutionContext(run_id=RUN, session=session, scope_list=list(scope),
                            evidence_store=store, timeout=timeout, step=1,
                            action_kind="render", coverage=ledger,
                            allow_hosts=allow_hosts, block_hosts=block_hosts)


def _store(tmp_path):
    return EvidenceStore(RUN, output_dir=str(tmp_path))


def _standard_page():
    return _FakePage(
        html=RENDERED_HTML,
        requests_=[
            _FakeRequest(PAGE, "GET", "document"),
            _FakeRequest(BUNDLE, "GET", "script"),
            _FakeRequest(THIRD, "GET", "script"),
            _FakeRequest(CDN, "GET", "script"),
            _FakeRequest("data:image/png;base64,AAAA", "GET", "image"),
        ],
        websockets=["ws://127.0.0.1:8111/ws", "wss://events.example.test/s"],
        console=[_ConsoleMessage("boom token=SECRET-CONSOLE", "error"),
                 _ConsoleMessage("just a log", "log")],
        errors=[_PageError("ReferenceError: x is not defined")],
    )


def _standard_session(**kwargs):
    return _Session(responses={PAGE: _Resp(RENDERED_HTML),
                               BUNDLE: _Resp(BUNDLE_TEXT)}, **kwargs)


# ── pure helpers (§K.2-K.4) ──────────────────────────────────────────────────
def test_secret_types_are_the_frozen_set():
    assert SECRET_TYPES == ("aws-access-key-id", "private-key", "jwt", "bearer",
                            "api-key", "token", "password")
    assert len(set(SECRET_TYPES)) == 7


def test_scan_secrets_finds_a_canned_bundle_and_never_keeps_the_value():
    js = ("const cfg = { api_key: 'abcd1234abcd1234abcd', region: 'eu' };\n"
          f"const aws = '{AWS_KEY}';\n"
          "const t = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijkl';\n")
    hits = scan_secrets(js)
    assert [hit["secret_type"] for hit in hits] == ["api-key", "aws-access-key-id", "jwt"]
    offsets = [hit["offset"] for hit in hits]
    assert offsets == sorted(offsets)
    for hit in hits:
        assert MARKER in hit["context"]
    dumped = json.dumps(hits)
    assert INLINE_SECRET not in dumped and AWS_KEY not in dumped
    assert "eyJhbGciOiJIUzI1NiJ9" not in dumped


def test_scan_secrets_handles_password_private_key_and_bearer():
    js = ("password: 'hunter2!!'\n-----BEGIN RSA PRIVATE KEY-----\n"
          "Authorization: Bearer abcdefghijklmnopqrstuvwx123456\n")
    types = [hit["secret_type"] for hit in scan_secrets(js)]
    assert types == ["password", "private-key", "bearer"]


def test_scan_secrets_dedupes_overlapping_matches_and_respects_the_limit():
    js = "secret: 'AKIAIOSFODNN7EXAMPLE'"          # matches token and aws
    hits = scan_secrets(js)
    assert [hit["secret_type"] for hit in hits] == ["aws-access-key-id"]
    many = "\n".join(f"const k{i} = '{AWS_KEY}';" for i in range(5))
    assert len(scan_secrets(many, limit=2)) == 2
    assert scan_secrets("") == [] and scan_secrets("no secrets here") == []


def test_scan_dom_xss_matches_the_frozen_table_only():
    html = ("<script>el.innerHTML = location.hash;</script>"
            "<script>document.write(location.search)</script>"
            "<script>el.textContent = 'safe';</script>")
    hits = scan_dom_xss(html)
    assert [hit["pattern_id"] for hit in hits] == ["innerHTML-from-location.hash",
                                                   "document.write-from-location.search"]
    assert len(DOM_XSS_PATTERN_IDS) == 20
    assert all(hit["pattern_id"] in DOM_XSS_PATTERN_IDS for hit in hits)
    assert scan_dom_xss("") == [] and scan_dom_xss("<p>hi</p>") == []


def test_parse_form_tag_resolves_action_and_method():
    assert parse_form_tag("<form action='/submit' method='POST'>", "http://h/") == {
        "action": "http://h/submit", "method": "post",
        "snippet": "<form action='/submit' method='POST'>"}
    assert parse_form_tag("<form>")["action"] == "(self)"
    assert parse_form_tag("<form>")["method"] == "get"
    assert parse_form_tag("<form method='dialog'>")["method"] == "get"
    assert parse_form_tag("<form ACTION=a METHOD=post>", "http://h/base/")["action"] \
        == "http://h/base/a"


def test_extract_forms_keeps_field_names_only():
    html = ("<form action='/s' method='post'><input name='q' value='SECRET-V'>"
            "<select name='lang'></select></form>")
    forms = extract_forms(html, "http://h/")
    assert len(forms) == 1
    assert forms[0]["action"] == "http://h/s" and forms[0]["method"] == "post"
    assert forms[0]["fields"] == ["q", "lang"]
    assert "SECRET-V" not in json.dumps(forms)      # field values are never captured


def test_script_extraction_and_origin_helpers():
    html = ("<script src='/app.js'></script>"
            "<script src='//cdn.example.test/x.js'></script>"
            "<script src='https://other.test/y.js'></script>"
            "<script>inline()</script>")
    scripts = external_scripts(html, "http://h/page")
    assert [s["url"] for s in scripts] == ["http://h/app.js", "http://cdn.example.test/x.js",
                                           "https://other.test/y.js"]
    assert scripts[1]["src"] == "//cdn.example.test/x.js"
    assert same_origin_scripts(html, "http://h/page") == ["http://h/app.js"]
    blocks = inline_scripts(html)
    assert len(blocks) == 1 and blocks[0][0] == "inline()"
    assert html[blocks[0][1]:blocks[0][1] + len(blocks[0][0])] == "inline()"


def test_session_cookies_are_limited_to_the_target_host():
    session = _Session(cookies={"session": "s3cr3t-cookie"})
    session.cookies.set("foreign", "zzz", domain="elsewhere.test")
    cookies = session_cookies(session, PAGE)
    assert cookies == [{"name": "session", "value": "s3cr3t-cookie",
                        "url": "http://127.0.0.1:8111"}]
    local = _Session()                               # dotless host: <.local> suffix mapped back
    local.cookies.set("sid", "abc", domain="localhost.local")
    assert [c["name"] for c in session_cookies(local, "http://localhost:9000/")] == ["sid"]
    assert session_cookies(None, PAGE) == []


def test_snippet_and_window_keeps_the_snippet_inside_the_window():
    text = "x" * 300 + " NEEDLE " + "y" * 300
    snippet, window = bt._snippet_and_window(text, 301, 307)
    assert snippet == "NEEDLE" and snippet in window and len(window) <= 400


def test_no_secret_value_leaks_into_a_neighbouring_hits_context():
    """§K.4: the ±60/80 window must not expose another secret's raw value."""
    text = f"const a = 1; api_key: '{INLINE_SECRET}'; const aws = '{AWS_KEY}';"
    hits = scan_secrets(text)
    assert [hit["secret_type"] for hit in hits] == ["api-key", "aws-access-key-id"]
    for hit in hits:
        assert MARKER in hit["context"]
        assert INLINE_SECRET not in hit["context"]
        assert AWS_KEY not in hit["context"]


# ── validation, policy and error paths (§K.1, §K.2, §K.5) ────────────────────
def test_validate_inputs_accepts_only_one_http_url_and_the_render_action():
    tool = BrowserTool()
    tool.validate_inputs({"url": PAGE, "action_kind": "render"})
    tool.validate_inputs({"url": "https://example.test/app", "action_kind": "render"})
    for bad in (None, [], "http://x/", {}, {"url": ""}, {"url": 5},
                {"url": "ftp://example.test/", "action_kind": "render"},
                {"url": "http:///nohost", "action_kind": "render"},
                {"url": "http://user:pw@example.test/", "action_kind": "render"},
                {"url": PAGE}, {"url": PAGE, "action_kind": "get"},
                {"url": PAGE, "action_kind": "render", "method": "POST"},
                {"url": PAGE, "action_kind": "render", "headers": {}}):
        with pytest.raises(ValueError):
            tool.validate_inputs(bad)


def test_the_tool_is_read_only_and_admin_paths_stay_deny():
    tool = BrowserTool()
    assert tool.name == "browser" and tool.side_effect == "read_only"
    assert tool.estimated_cost == {"requests": 1, "tokens": 0}
    assert TOOL_ACTION_KINDS["browser"] == ("render",)
    assert classify_action("browser", "render", PAGE) == "read_only"
    # §K.1: admin paths stay deny before the tool ever runs.
    assert classify_action("browser", "render", PAGE + "admin/users") == "deny"
    assert classify_action("browser", "render", PAGE + "wp-admin/") == "deny"


@pytest.mark.parametrize("url,scope,allow,block,reason", [
    (PAGE, [], None, None, "out_of_scope"),
    ("http://blocked.gov/", ["http://blocked.gov"], None, None, "host_blocked"),
    (PAGE, SCOPE, ["other.test"], None, "host_not_allowed"),
])
def test_host_policy_refusals_are_skipped_before_any_request(url, scope, allow, block,
                                                             reason, tmp_path, monkeypatch):
    session = _Session()
    ledger = _Ledger()
    ctx = _ctx(session, _store(tmp_path), scope=scope, allow_hosts=allow,
               block_hosts=block, ledger=ledger)
    monkeypatch.setattr(bt, "_import_sync_playwright",
                        lambda: pytest.fail("no browser may be launched"))
    result = BrowserTool().run({"url": url, "action_kind": "render"}, ctx)
    assert result["status"] == "skipped"
    assert result["meta"]["reason"] == reason
    assert session.calls == [], "a refused call must not touch the network"
    assert ledger.rows and ledger.rows[0]["status"] == "skipped"


def test_preflight_goes_through_the_guarded_session_and_is_captured(tmp_path, monkeypatch):
    session = _standard_session()
    store = _store(tmp_path)
    ctx = _ctx(session, store)
    page = _standard_page()
    _install_fake_playwright(monkeypatch, page)

    result = BrowserTool().run({"url": PAGE, "action_kind": "render"}, ctx)

    assert result["status"] == "ok"
    assert session.calls[0][0] == "GET" and session.calls[0][1] == PAGE
    assert session.calls[0][2]["allow_redirects"] is False
    refs = result["meta"]["traffic_refs"]
    assert refs, "the pre-flight exchange must be recorded (§H.4)"
    entry = store.get(refs[0])
    assert entry["request"]["url"] == PAGE


def test_a_paused_host_skips_the_call_without_launching_a_browser(tmp_path, monkeypatch):
    session = _Session(responses={"*": bt.RateLimitPaused("host paused")})
    ledger = _Ledger()
    ctx = _ctx(session, _store(tmp_path), ledger=ledger)
    monkeypatch.setattr(bt, "_import_sync_playwright",
                        lambda: pytest.fail("a paused host must not launch a browser"))

    result = BrowserTool().run({"url": PAGE, "action_kind": "render"}, ctx)

    assert result["status"] == "skipped"
    assert result["error"] == "host paused"
    assert result["meta"]["reason"] == "host_paused"
    assert ledger.rows[0]["status"] == "skipped"


def test_a_preflight_transport_error_is_browser_failed(tmp_path):
    session = _Session(responses={"*": requests.ConnectionError("refused")})
    ledger = _Ledger()
    ctx = _ctx(session, _store(tmp_path), ledger=ledger)

    result = BrowserTool().run({"url": PAGE, "action_kind": "render"}, ctx)

    assert result["status"] == "error"
    assert result["error"].startswith("ConnectionError: ")
    assert result["meta"]["code"] == "browser_failed"
    assert ledger.rows[0]["status"] == "error"


def test_missing_playwright_is_browser_not_installed_and_the_run_continues(
        tmp_path, monkeypatch):
    session = _standard_session()
    ledger = _Ledger()
    ctx = _ctx(session, _store(tmp_path), ledger=ledger)

    def missing():
        raise _PlaywrightUnavailable("ModuleNotFoundError: No module named 'playwright'")

    monkeypatch.setattr(bt, "_import_sync_playwright", missing)
    result = BrowserTool().run({"url": PAGE, "action_kind": "render"}, ctx)

    assert result["status"] == "error"
    assert result["error"] == "browser_not_installed"
    assert result["meta"]["code"] == "browser_not_installed"
    assert result["findings"] == []
    assert ledger.rows[0]["status"] == "error" and ledger.rows[0]["module"] == "browser"


def test_a_zero_deadline_reports_browser_timeout(tmp_path):
    ctx = _ctx(_standard_session(), _store(tmp_path), ledger=_Ledger())
    result = BrowserTool(timeout=0).run({"url": PAGE, "action_kind": "render"}, ctx)
    assert result["status"] == "error"
    assert result["error"] == "browser_timeout"
    assert result["meta"]["code"] == "browser_timeout"


def test_a_launch_failure_is_browser_failed_with_the_exception_text(tmp_path, monkeypatch):
    def broken_factory():
        def start():
            raise RuntimeError("browser closed unexpectedly")
        return SimpleNamespace(start=start)

    monkeypatch.setattr(bt, "_import_sync_playwright", lambda: broken_factory)
    result = BrowserTool().run({"url": PAGE, "action_kind": "render"},
                               _ctx(_standard_session(), _store(tmp_path), ledger=_Ledger()))
    assert result["status"] == "error"
    assert result["error"] == "RuntimeError: browser closed unexpectedly"
    assert result["meta"]["code"] == "browser_failed"


def test_a_goto_timeout_is_page_load_timeout_and_cleanup_still_runs(tmp_path, monkeypatch):
    page = _standard_page()

    def goto(url, timeout=None, wait_until=None):
        raise TimeoutError("Timeout 30000ms exceeded")

    page.goto = goto
    driver, context = _install_fake_playwright(monkeypatch, page)
    result = BrowserTool().run({"url": PAGE, "action_kind": "render"},
                               _ctx(_standard_session(), _store(tmp_path), ledger=_Ledger()))
    assert result["status"] == "error"
    assert result["error"] == "page_load_timeout"
    assert result["meta"]["code"] == "page_load_timeout"
    assert page.closed is True and context.closed is True and driver.stopped is True


@pytest.mark.parametrize("status", [404, 500, 503])
def test_a_non_2xx_preflight_still_launches_the_browser(status, tmp_path, monkeypatch):
    """§K.2 step 1: any HTTP status is accepted — a 404 can still be a JS app."""
    session = _Session(responses={PAGE: _Resp(RENDERED_HTML, status=status),
                                  BUNDLE: _Resp(BUNDLE_TEXT)})
    page = _standard_page()
    _install_fake_playwright(monkeypatch, page)

    result = BrowserTool().run({"url": PAGE, "action_kind": "render"},
                               _ctx(session, _store(tmp_path), ledger=_Ledger()))

    assert result["status"] == "ok"
    assert page.order[:2] == ["route", "goto"], "the browser was launched and navigated"
    assert "browser_form_discovered" in _types(result)


def test_browser_timeout_is_one_deadline_over_every_phase(tmp_path, monkeypatch):
    """§K.6: launch, goto and the waits are all bounded by what is left of the cap."""
    now = [1000.0]
    tool = BrowserTool(timeout=10, clock=lambda: now[0])
    session = _standard_session()
    inner = session.request

    def slow_request(method, url, **kwargs):
        now[0] += 7.5                       # the pre-flight eats 7.5s of the 10s cap
        return inner(method, url, **kwargs)

    session.request = slow_request
    page = _standard_page()
    context = _FakeContext(page)
    driver = _FakeDriver(context)

    def factory():
        return SimpleNamespace(start=lambda: driver)

    monkeypatch.setattr(bt, "_import_sync_playwright", lambda: factory)
    result = tool.run({"url": PAGE, "action_kind": "render"},
                      _ctx(session, _store(tmp_path), ledger=_Ledger()))

    assert result["status"] == "ok"
    assert driver.chromium.launch_kwargs["timeout"] == 2500
    assert page.goto_calls[0]["timeout"] == 2500
    assert page.wait_calls[0]["timeout"] == 2500


def test_a_render_exception_is_browser_failed_and_the_browser_is_closed(
        tmp_path, monkeypatch):
    page = _standard_page()

    def goto(url, timeout=None, wait_until=None):
        raise RuntimeError("Target crashed")

    page.goto = goto
    driver, context = _install_fake_playwright(monkeypatch, page)
    result = BrowserTool().run({"url": PAGE, "action_kind": "render"},
                               _ctx(_standard_session(), _store(tmp_path), ledger=_Ledger()))
    assert result["status"] == "error"
    assert result["error"] == "RuntimeError: Target crashed"
    assert result["meta"]["code"] == "browser_failed"
    assert page.closed is True and context.closed is True and driver.stopped is True


# ── route / websocket / console handlers (§K.2, K.7 amendments) ─────────────
def _call(session=None, **ctx_kwargs):
    tool = BrowserTool()
    ctx = _ctx(session or _Session(), **ctx_kwargs)
    return bt._Call(tool, PAGE, ctx), ctx


def test_decide_enforces_block_allow_scope_pause_and_websocket_origin():
    call, _ = _call()
    assert call.decide(PAGE) == "allow"
    assert call.decide(BUNDLE) == "allow"
    assert call.decide(THIRD) == "out_of_scope"
    assert call.decide(CDN) == "out_of_scope"
    assert call.decide("data:image/png;base64,AAAA") == "allow"
    assert call.decide("ftp://127.0.0.1:8111/x") == "out_of_scope"
    assert call.decide("ws://127.0.0.1:8111/ws") == "allow"      # ws -> http origin
    assert call.decide("wss://events.example.test/s") == "out_of_scope"
    session = _Session()
    session._awptf_guard = (_Manager({"127.0.0.1"}), None, None, None)
    paused, _ = _call(session)
    assert paused.decide(PAGE) == "host_paused"


def test_on_route_allows_in_scope_aborts_out_of_scope_and_records_every_decision():
    call, _ = _call()
    page = _standard_page()
    for request in page.requests:
        call._on_route(_FakeRoute(page, request))
    assert page.continued == [PAGE, BUNDLE, "data:image/png;base64,AAAA"]
    assert page.aborted == [THIRD, CDN]
    assert list(call.blocked) == [THIRD, CDN]
    assert [entry["decision"] for entry in call.network] == [
        "allow", "allow", "out_of_scope", "out_of_scope", "allow"]
    assert call.requests_seen == 5


def test_on_route_aborts_a_paused_host_and_records_it():
    session = _Session()
    session._awptf_guard = (_Manager({"127.0.0.1"}), None, None, None)
    call, _ = _call(session)
    page = _standard_page()
    call._on_route(_FakeRoute(page, _FakeRequest(PAGE)))
    assert page.aborted == [PAGE] and page.continued == []
    assert list(call.paused_hosts) == ["127.0.0.1"]


def test_the_network_cap_bounds_the_record_but_never_the_enforcement():
    call, _ = _call()
    call.tool.network_cap = 2
    page = _standard_page()
    for request in page.requests:
        call._on_route(_FakeRoute(page, request))
    assert len(call.network) == 2
    assert page.aborted == [THIRD, CDN]      # scope is enforced for every request
    assert call.requests_seen == 5


def test_a_raising_route_decision_aborts_fail_closed(monkeypatch):
    call, _ = _call()
    page = _standard_page()

    def explode(url):
        raise RuntimeError("boom")

    monkeypatch.setattr(call, "decide", explode)
    route = _FakeRoute(page, _FakeRequest(PAGE))
    call._on_route(route)
    assert route.action == "abort"


def test_on_websocket_closes_out_of_scope_and_leaves_in_scope_open():
    call, _ = _call()
    in_scope = _FakeWebSocket("ws://127.0.0.1:8111/ws")
    out_of_scope = _FakeWebSocket("wss://events.example.test/s")
    call._on_websocket(in_scope)
    call._on_websocket(out_of_scope)
    assert in_scope.closed is False
    assert out_of_scope.closed is True
    assert list(call.blocked_websockets) == ["wss://events.example.test/s"]


def test_console_errors_are_bounded_redacted_and_clipped():
    call, _ = _call()
    call._on_console(_ConsoleMessage("boom token=SECRET-CONSOLE", "error"))
    call._on_console(_ConsoleMessage("info only", "info"))
    call._on_pageerror(_PageError("ReferenceError: x is not defined"))
    assert call.console == ["boom [REDACTED]", "ReferenceError: x is not defined"]
    for index in range(30):
        call._add_console(f"msg {index}")
    assert len(call.console) == bt.MAX_CONSOLE


# ── the whole call through the scripted driver (§K.2-K.4) ───────────────────
@pytest.fixture()
def rendered(tmp_path, monkeypatch):
    session = _standard_session(cookies={"session": "s3cr3t-cookie"})
    store = _store(tmp_path)
    ledger = _Ledger()
    page = _standard_page()
    driver, context = _install_fake_playwright(
        monkeypatch, page, cookies=[{"name": "session", "value": "s3cr3t-cookie"}])
    ctx = _ctx(session, store, ledger=ledger)
    result = BrowserTool().run({"url": PAGE, "action_kind": "render"}, ctx)
    return SimpleNamespace(result=result, store=store, ledger=ledger, page=page,
                           context=context, driver=driver, session=session, ctx=ctx)


def _types(result):
    return [finding["type"] for finding in result["findings"]]


def test_the_render_produces_the_browser_finding_types(rendered):
    types = _types(rendered.result)
    assert rendered.result["status"] == "ok" and rendered.result["error"] is None
    assert types.count("browser_secret_in_js") == 2        # inline script + bundle
    assert types.count("browser_third_party_script") == 1  # the one <script src> off-origin
    assert types.count("browser_dom_xss_signal") == 1
    assert types.count("browser_form_discovered") == 1
    assert types.count("browser_out_of_scope_request") == 2
    assert types.count("browser_out_of_scope_websocket") == 1
    assert "browser_host_paused" not in types              # nothing paused in this run


def test_route_interception_is_registered_before_navigation(rendered):
    page = rendered.page
    assert page.order[:2] == ["route", "goto"]
    assert page.route_pattern == "**/*"
    assert page.goto_calls[0]["url"] == PAGE
    assert page.goto_calls[0]["wait_until"] == "domcontentloaded"
    assert page.wait_calls[0]["state"] == "networkidle"
    # out-of-scope subresources were aborted before they could be sent
    assert page.aborted == [THIRD, CDN]
    assert page.continued == [PAGE, BUNDLE, "data:image/png;base64,AAAA"]


def test_out_of_scope_websockets_are_closed_on_creation(rendered):
    assert rendered.page.closed_websockets == [("ws://127.0.0.1:8111/ws", False),
                                               ("wss://events.example.test/s", True)]


def test_session_cookies_are_seeded_and_only_names_are_kept(rendered):
    assert rendered.context.added_cookies == [
        {"name": "session", "value": "s3cr3t-cookie", "url": "http://127.0.0.1:8111"}]
    assert rendered.result["meta"]["cookie_names"] == ["session"]
    dumped = json.dumps(rendered.result["findings"]) + json.dumps(rendered.result["meta"])
    assert "s3cr3t-cookie" not in dumped
    for eid in rendered.store.ids():
        assert "s3cr3t-cookie" not in json.dumps(rendered.store.get(eid))


def test_every_finding_is_browser_module_evidence_bound_and_gate_admitted(rendered):
    store = rendered.store
    assert finding_class({"module": "browser"}) == "browser"
    for finding in rendered.result["findings"]:
        assert finding["module"] == "browser" and finding["source"] == "agentic"
        assert finding["agentic_run_id"] == RUN
        assert finding["evidence_ref"] and store.get(finding["evidence_ref"])
        result = admit(finding, store, RUN)
        assert result.admitted is True, (finding["type"], result.reason)
        assert result.extractor == "browser"
        assert result.verification_status_hint == SUSPECTED
        assert result.verification_status_hint != "confirmed"


def test_a_secret_finding_is_suspected_never_confirmed(rendered):
    secrets = [f for f in rendered.result["findings"]
               if f["type"] == "browser_secret_in_js"]
    inline = next(f for f in secrets if f["url"] == PAGE)
    bundle = next(f for f in secrets if f["url"] == BUNDLE)
    assert inline["severity"] == "HIGH" and inline["cwe_id"] == "CWE-798"
    assert inline["secret_type"] == "api-key" and MARKER in inline["secret_context"]
    assert bundle["secret_type"] == "aws-access-key-id"
    dumped = json.dumps(rendered.result["findings"])
    assert AWS_KEY not in dumped and INLINE_SECRET not in dumped
    assert rendered.store.get(bundle["evidence_ref"])["request"]["url"] == BUNDLE
    # a mocked "confirmed" verdict cannot upgrade it (§K.4)
    upgraded = json.loads(json.dumps(inline))
    upgraded.update({"llm_verdict": "confirmed", "llm_confidence": 1.0,
                     "verification_status": "confirmed", "confirmed_by": "evaluator"})
    result = admit(upgraded, rendered.store, RUN)
    assert result.admitted is True
    assert result.verification_status_hint == SUSPECTED
    assert "not stored" in result.reason


def test_meta_carries_the_bounded_network_list_console_and_coverage(rendered):
    meta = rendered.result["meta"]
    assert meta["url"] == PAGE and meta["host"] == "127.0.0.1"
    assert len(meta["network"]) == 5 and meta["requests_seen"] == 5
    assert meta["blocked"] == 2 and meta["blocked_websockets"] == 1 and meta["paused"] == 0
    assert meta["console_errors"] == ["boom [REDACTED]",
                                      "ReferenceError: x is not defined"]
    row = rendered.ledger.rows[-1]
    assert row["module"] == "browser" and row["action_kind"] == "render"
    assert row["status"] == "ok"
    assert row["finding_count"] == len(rendered.result["findings"])
    assert row["evidence_refs"] and row["url"] == PAGE


# ── the gate refuses fabricated / tampered browser claims (§K.3, §K.4) ──────
def _finding_of(result, finding_type, **match):
    for finding in result["findings"]:
        if finding["type"] == finding_type and all(
                finding.get(key) == value for key, value in match.items()):
            return json.loads(json.dumps(finding))
    raise AssertionError(f"no {finding_type} matching {match}")


def test_every_browser_finding_classifies_as_browser(rendered):
    for finding in rendered.result["findings"]:
        assert finding_class(finding) == "browser"


def test_the_gate_refuses_a_secret_claim_without_the_redacted_context(rendered):
    finding = _finding_of(rendered.result, "browser_secret_in_js", url=PAGE)
    finding["secret_context"] = "no marker here"
    result = admit(finding, rendered.store, RUN)
    assert result.admitted is False and result.verification_status_hint == UNVERIFIED
    finding = _finding_of(rendered.result, "browser_secret_in_js", url=PAGE)
    finding["secret_context"] = f"const x = '{MARKER}';"       # marker never captured
    assert admit(finding, rendered.store, RUN).admitted is False


def test_the_gate_refuses_a_tampered_secret_url_or_unknown_type(rendered):
    finding = _finding_of(rendered.result, "browser_secret_in_js", url=PAGE)
    finding["evidence"] = (
        f"browser: secret api-key in http://127.0.0.1:8111/other [REDACTED]")
    assert admit(finding, rendered.store, RUN).admitted is False
    finding = _finding_of(rendered.result, "browser_secret_in_js", url=PAGE)
    finding["evidence"] = f"browser: secret aws-secret in {PAGE} [REDACTED]"
    assert admit(finding, rendered.store, RUN).admitted is False


def test_the_gate_refuses_a_fabricated_dom_xss_pattern_or_snippet(rendered):
    finding = _finding_of(rendered.result, "browser_dom_xss_signal")
    finding["evidence"] = f"browser: dom-xss made-up-pattern in {PAGE}"
    assert admit(finding, rendered.store, RUN).admitted is False
    finding = _finding_of(rendered.result, "browser_dom_xss_signal")
    finding["dom_pattern"] = "x.innerHTML = location.hash;"
    assert admit(finding, rendered.store, RUN).admitted is False


def test_the_gate_refuses_a_tampered_form_claim(rendered):
    finding = _finding_of(rendered.result, "browser_form_discovered")
    finding["evidence"] = f"browser: form get http://127.0.0.1:8111/submit on {PAGE}"
    assert admit(finding, rendered.store, RUN).admitted is False
    finding = _finding_of(rendered.result, "browser_form_discovered")
    finding["evidence"] = f"browser: form post http://127.0.0.1:8111/other on {PAGE}"
    assert admit(finding, rendered.store, RUN).admitted is False


def test_the_gate_refuses_a_third_party_claim_that_is_same_origin(rendered):
    finding = _finding_of(rendered.result, "browser_third_party_script")
    finding["evidence"] = f"browser: third-party script {BUNDLE} on {PAGE}"
    finding["script_src"] = "/app.js"
    finding["script_url"] = BUNDLE
    result = admit(finding, rendered.store, RUN)
    assert result.admitted is False and "same-origin" in result.reason
    finding = _finding_of(rendered.result, "browser_third_party_script")
    other = "https://never-loaded.example.test/x.js"
    finding["evidence"] = f"browser: third-party script {other} on {PAGE}"
    finding["script_src"] = other
    finding["script_url"] = other
    assert admit(finding, rendered.store, RUN).admitted is False


def test_the_gate_refuses_an_operational_claim_not_in_the_record(rendered):
    finding = _finding_of(rendered.result, "browser_out_of_scope_request")
    finding["evidence"] = (
        f"browser: out-of-scope request https://never.example.test/x from {PAGE}")
    assert admit(finding, rendered.store, RUN).admitted is False
    finding = _finding_of(rendered.result, "browser_out_of_scope_websocket")
    finding["evidence"] = f"browser: out-of-scope websocket wss://never.test/s from {PAGE}"
    assert admit(finding, rendered.store, RUN).admitted is False


def test_a_host_paused_finding_needs_the_recorded_line(tmp_path):
    store = _store(tmp_path)
    eid = store.record(step=1, method="GET", url=PAGE,
                       response_body=f"host paused 127.0.0.1 from {PAGE}")
    finding = {"module": "browser", "type": "browser_host_paused", "url": PAGE,
               "parameter": "", "target": "127.0.0.1", "severity": "INFO",
               "evidence": f"browser: host paused 127.0.0.1 from {PAGE}",
               "evidence_ref": eid}
    assert admit(finding, store, RUN).admitted is True
    tampered = dict(finding, evidence=f"browser: host paused other.test from {PAGE}")
    assert admit(tampered, store, RUN).admitted is False


def test_the_gate_is_deterministic_for_browser_findings(rendered):
    finding = _finding_of(rendered.result, "browser_secret_in_js", url=PAGE)
    first = admit(finding, rendered.store, RUN)
    second = admit(finding, rendered.store, RUN)
    assert (first.admitted, first.reason, first.verification_status_hint) == (
        second.admitted, second.reason, second.verification_status_hint)


# ── real Chromium over loopback (§K.2, §K.5; skipped without Playwright) ─────
def _chromium_available():
    """True when Playwright + a Chromium build can actually launch here."""
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            browser.close()
        return True
    except Exception:
        return False


CHROMIUM_READY = _chromium_available()
needs_chromium = pytest.mark.skipif(not CHROMIUM_READY,
                                    reason="playwright chromium is not installed (§K.5)")


@contextlib.contextmanager
def _serve(routes):
    """A loopback HTTP server: ``routes = {path: (status, content_type, body)}``."""
    hits = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            path = self.path.split("?", 1)[0]
            hits.append({"path": path, "ua": self.headers.get("User-Agent", ""),
                         "cookie": self.headers.get("Cookie", "")})
            status, content_type, body = routes.get(path, (404, "text/plain", "nope"))
            payload = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_args):          # keep the test output quiet
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", hits
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


SPA_HTML = (
    "<!doctype html><html><body><div id='root'></div><script>"
    "document.getElementById('root').innerHTML = "
    "'<form action=\"/submit\" method=\"post\"><input name=\"q\"></form>"
    "<span>el.innerHTML = location.hash;</span>';"
    "</script></body></html>"
)


@needs_chromium
def test_real_render_finds_the_js_rendered_form_and_dom_signal(tmp_path):
    with _serve({"/": (200, "text/html", SPA_HTML)}) as (base, _hits):
        store = _store(tmp_path)
        ctx = _ctx(requests.Session(), store, scope=[base], ledger=_Ledger())
        result = BrowserTool().run({"url": base + "/", "action_kind": "render"}, ctx)

    assert result["status"] == "ok", result
    types = _types(result)
    assert "browser_form_discovered" in types and "browser_dom_xss_signal" in types
    form = _finding_of(result, "browser_form_discovered")
    assert form["form_action"] == base + "/submit" and form["form_method"] == "post"
    assert form["form_fields"] == ["q"]
    # the served markup has no form element: the tag exists only inside the
    # page's script text and reaches the DOM after the JS has run
    assert "<form" not in SPA_HTML.split("<script>")[0]
    for finding in result["findings"]:
        admitted = admit(finding, store, RUN)
        assert admitted.admitted is True, admitted.reason
        assert admitted.verification_status_hint == SUSPECTED


@needs_chromium
def test_real_render_blocks_a_cross_origin_script_before_it_is_sent(tmp_path):
    with _serve({}) as (other_base, other_hits):
        cross = f"{other_base}/x.js"
        html = f"<html><body><script src='{cross}'></script>hello</body></html>"
        with _serve({"/": (200, "text/html", html)}) as (base, _hits):
            store = _store(tmp_path)
            ctx = _ctx(requests.Session(), store, scope=[base], ledger=_Ledger())
            result = BrowserTool().run({"url": base + "/", "action_kind": "render"}, ctx)

    assert result["status"] == "ok", result
    assert other_hits == [], "the out-of-scope host must never receive the request"
    scripts = [f for f in result["findings"] if f["type"] == "browser_third_party_script"]
    assert [f["script_url"] for f in scripts] == [cross]
    blocked = [f for f in result["findings"] if f["type"] == "browser_out_of_scope_request"]
    assert [f["blocked_url"] for f in blocked] == [cross]
    for finding in scripts + blocked:
        assert admit(finding, store, RUN).admitted is True


@needs_chromium
def test_real_render_scans_a_same_origin_bundle_for_secrets(tmp_path):
    routes = {"/": (200, "text/html",
                    "<html><body><script src='/app.js'></script></body></html>"),
              "/app.js": (200, "application/javascript",
                          f"window.cfg = {{ api_key: '{INLINE_SECRET}' }};")}
    with _serve(routes) as (base, _hits):
        store = _store(tmp_path)
        ctx = _ctx(requests.Session(), store, scope=[base], ledger=_Ledger())
        result = BrowserTool().run({"url": base + "/", "action_kind": "render"}, ctx)

    assert result["status"] == "ok", result
    secret = _finding_of(result, "browser_secret_in_js")
    assert secret["url"] == base + "/app.js" and secret["secret_type"] == "api-key"
    assert MARKER in secret["secret_context"]
    assert INLINE_SECRET not in json.dumps(result["findings"])
    admitted = admit(secret, store, RUN)
    assert admitted.admitted is True and admitted.verification_status_hint == SUSPECTED
    assert "not stored" in admitted.reason


@needs_chromium
def test_real_render_seeds_the_run_cookies_into_the_browser(tmp_path):
    html = "<html><body><script>fetch('/echo').then(r => r.text());</script></body></html>"
    routes = {"/": (200, "text/html", html), "/echo": (200, "text/plain", "ok")}
    with _serve(routes) as (base, hits):
        session = requests.Session()
        session.cookies.set("session", "s3cr3t-cookie", domain="127.0.0.1")
        store = _store(tmp_path)
        ctx = _ctx(session, store, scope=[base], ledger=_Ledger())
        result = BrowserTool().run({"url": base + "/", "action_kind": "render"}, ctx)

    assert result["status"] == "ok", result
    browser_echo = [hit for hit in hits
                    if hit["path"] == "/echo" and "Chrome/" in hit["ua"]]
    assert browser_echo, "the browser's fetch never reached the loopback server"
    assert "session=s3cr3t-cookie" in browser_echo[0]["cookie"]
    assert "session" in result["meta"]["cookie_names"]
    assert "s3cr3t-cookie" not in json.dumps(result["findings"])
    assert "s3cr3t-cookie" not in json.dumps(result["meta"])
    for eid in store.ids():
        assert "s3cr3t-cookie" not in json.dumps(store.get(eid))


# ── registry / profile / CLI wiring (§K.1, §K.6) ─────────────────────────────
def test_the_agentic_registry_builds_the_browser_tool_from_the_profile():
    import main as awptf_main
    from agentic.profile import parse_agentic_profile
    from agentic.tool_registry import PHASE6_TOOLS, build_phase6_tool

    profile = parse_agentic_profile({"browser_timeout": 45, "browser_page_timeout": 12,
                                     "browser_networkidle_timeout": 7,
                                     "browser_js_bundle_cap": 4096,
                                     "browser_network_cap": 25})
    args = SimpleNamespace(modules=["headers", "browser"], _agentic_profile=profile)

    registry = awptf_main._agentic_registry(args)

    assert registry.names() == ["headers", "browser"]
    tool = registry.get("browser")
    assert isinstance(tool, BrowserTool)
    assert (tool.timeout, tool.page_timeout, tool.networkidle_timeout,
            tool.js_bundle_cap, tool.network_cap) == (45, 12, 7, 4096, 25)
    assert PHASE6_TOOLS == ("browser",)
    assert build_phase6_tool("browser").timeout == 60
    with pytest.raises(ValueError):
        build_phase6_tool("not-a-tool")


def test_the_browser_module_is_agentic_only_and_all_stays_native():
    import main as awptf_main
    from agentic.tool_registry import ToolRegistry

    assert awptf_main._resolve_module_list("headers,browser", agentic=True) == [
        "headers", "browser"]
    with pytest.raises(ValueError, match="Unknown modules"):
        awptf_main._resolve_module_list("headers,browser")
    assert "browser" not in awptf_main._resolve_module_list(
        ",".join(awptf_main.ALL_MODULES), agentic=True)
    with pytest.raises(ValueError):
        ToolRegistry(["browser"])                 # agentic_tools defaults to False
    assert isinstance(ToolRegistry(["browser"], agentic_tools=True).get("browser"),
                      BrowserTool)


def test_the_browser_profile_defaults_match_the_tool_defaults():
    from agentic.profile import parse_agentic_profile

    profile = parse_agentic_profile({})
    tool = BrowserTool()
    assert (tool.timeout, tool.page_timeout, tool.networkidle_timeout,
            tool.js_bundle_cap, tool.network_cap) == (60, 30, 15, 1048576, 100)
    assert (profile.browser_timeout, profile.browser_page_timeout,
            profile.browser_networkidle_timeout, profile.browser_js_bundle_cap,
            profile.browser_network_cap) == (tool.timeout, tool.page_timeout,
                                             tool.networkidle_timeout,
                                             tool.js_bundle_cap, tool.network_cap)


@pytest.mark.parametrize("key,value", [
    ("browser_timeout", 0), ("browser_timeout", 601), ("browser_timeout", "60"),
    ("browser_timeout", True), ("browser_page_timeout", 301),
    ("browser_networkidle_timeout", 121), ("browser_js_bundle_cap", 1023),
    ("browser_js_bundle_cap", 16777217), ("browser_network_cap", 0),
    ("browser_network_cap", 1001),
])
def test_the_browser_profile_keys_are_validated(key, value):
    from agentic.profile import ProfileError, parse_agentic_profile

    with pytest.raises(ProfileError):
        parse_agentic_profile({key: value})


def test_browser_claim_parser_and_extractor_reject_degenerate_input(tmp_path):
    from agentic import anti_hallucination as gate

    assert gate._parse_browser_claim("") is None
    assert gate._parse_browser_claim(None) is None
    assert gate._parse_browser_claim("browser: something else") is None

    store = _store(tmp_path)
    eid = store.record(step=1, method="GET", url=PAGE,
                       response_body="<script src='https://other.test/real.js'></script>")
    entry = store.get(eid)
    empty = {"id": "ev-000001-0000000000000000", "response": {"body_excerpt": None}}

    assert gate._extract_browser({}, empty, {"kind": "secret"})[0] is False
    assert gate._extract_browser({}, entry, {"kind": "mystery"})[0] is False
    assert gate._extract_browser(
        {}, entry, {"kind": "dom_xss", "pattern_id": DOM_XSS_PATTERN_IDS[0],
                    "page_url": PAGE})[0] is False
    assert gate._extract_browser(
        {}, entry, {"kind": "form", "method": "get", "action": "(self)",
                    "page_url": PAGE})[0] is False
    assert gate._extract_browser(
        {"form_snippet": "<form action='/x'>"}, entry,
        {"kind": "form", "method": "get", "action": PAGE + "x",
         "page_url": PAGE})[0] is False
    assert gate._extract_browser(
        {}, entry, {"kind": "third_party_script", "script_url": "not a url",
                    "page_url": PAGE})[0] is False
    assert gate._extract_browser(
        {"script_src": "https://other.test/real.js"}, entry,
        {"kind": "third_party_script", "script_url": "https://other.test/other.js",
         "page_url": PAGE})[0] is False