"""
Regression tests for the defects fixed in v2.1.3.

Each test reproduces one defect found in the line-by-line review of v2.1.2. All
HTTP is mocked except the end-to-end test, which uses a server on 127.0.0.1.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import sys
import threading
import time
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import requests
import responses as rmock

import main
from core.network_monitor import NetworkMonitor
from core.rate_limit_manager import RateLimitConfig, RateLimitManager, guard_session
from modules.ai_scanner import AIScanner
from modules.api_scanner import APIScanner
from modules.broken_access_control import BrokenAccessControlScanner
from modules.broken_auth_scanner import BrokenAuthScanner
from modules.crawler import WebCrawler
from modules.cryptographic_failures import CryptographicFailuresScanner
from modules.header_auditor import HeaderAuditor
from modules.info_disclosure import InfoDisclosureScanner
from modules.rate_limit_detector import RateLimitDetector
from modules.sql_injection import SQLiScanner
from modules.ssrf_scanner import SSRFScanner
from modules.xss_scanner import XSSScanner

T = "http://t.local"
ANY = re.compile(r"http://t\.local/.*")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"


def make(cls, **kw):
    return cls(session=requests.Session(), target_url=T, **kw)


FORM = {"action": f"{T}/save", "method": "POST", "inputs": [
    {"name": "user_token", "type": "hidden", "value": "csrf-123"},
    {"name": "name", "type": "text", "value": ""},
    {"name": "Submit", "type": "submit", "value": "Go"},
]}


def _token_guarded(request):
    """A form handler that rejects a request whose CSRF token or button changed."""
    data = parse_qs(request.body or "", keep_blank_values=True)
    if data.get("user_token") != ["csrf-123"] or data.get("Submit") != ["Go"]:
        return 403, {}, "CSRF token is incorrect"
    name = data["name"][0]
    if "'" in name and "<" not in name:
        return 200, {}, "You have an error in your SQL syntax near"
    return 200, {}, f"<p>Hello {name}</p>"


# ── Forms: anti-CSRF tokens and buttons keep their value ─────────────────────

@rmock.activate
def test_sqli_reaches_a_csrf_protected_form():
    rmock.add_callback(rmock.POST, f"{T}/save", callback=_token_guarded)
    s = make(SQLiScanner)
    s.scan_forms([FORM])
    assert [f["severity"] for f in s.findings] == ["CRITICAL"]
    assert s.findings[0]["parameter"] == "name"         # only the injected field


@rmock.activate
def test_xss_reaches_a_csrf_protected_form():
    rmock.add_callback(rmock.POST, f"{T}/save", callback=_token_guarded)
    s = make(XSSScanner)
    s.scan_forms([FORM])
    assert len(s.findings) == 1 and s.findings[0]["parameter"] == "name"


# ── SQLi: generic words and timing ───────────────────────────────────────────

@rmock.activate
@pytest.mark.parametrize("text", ["Division by zero", "Invalid use of null", "num_rows: 5"])
def test_generic_error_words_are_not_sqli(text):
    rmock.add(rmock.GET, ANY, body=text)
    s = make(SQLiScanner, custom_payloads=["'"])
    s.scan_url_params([{"url": f"{T}/p?id=1", "param_name": "id"}])
    assert s.findings == []


def _timed_scan(delay_for, payloads=("' OR SLEEP(5)-- -",)):
    """Run the time-based check with a fake clock: delay_for(value, n) -> seconds."""
    seen = []

    def send(_url, params=None, **_kw):
        value = params["id"]
        seen.append(value)
        seconds = delay_for(value, seen.count(value))
        if seconds is None:
            raise requests.Timeout()
        resp = requests.Response()
        resp.status_code, resp._content, resp.elapsed = 200, b"ok", timedelta(seconds=seconds)
        return resp

    s = make(SQLiScanner, custom_payloads=list(payloads))
    with patch.object(s.session, "get", send):
        s.scan_url_params([{"url": f"{T}/p?id=1", "param_name": "id"}])
    return s.findings, seen


def test_time_based_sqli_is_reported_as_suspected():
    findings, _ = _timed_scan(lambda v, n: 5.2 if "SLEEP" in v else 0.1)
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert findings[0]["verification_status"] == "suspected"
    assert "baseline 0.1s" in findings[0]["evidence"]


def test_uniformly_slow_page_is_not_time_based_sqli():
    assert _timed_scan(lambda v, n: 6.0)[0] == []


def test_single_slow_answer_is_treated_as_jitter():
    assert _timed_scan(lambda v, n: 6.0 if "SLEEP" in v and n == 1 else 0.1)[0] == []


def test_host_whose_baseline_times_out_is_skipped():
    findings, seen = _timed_scan(lambda v, n: None)
    assert findings == [] and seen == ["1"]


def test_custom_list_without_time_payloads_adds_none():
    _, seen = _timed_scan(lambda v, n: 0.1, payloads=("'",))
    assert seen == ["'"]


# ── Broken access control ────────────────────────────────────────────────────

@rmock.activate
def test_page_mentioning_localhost_is_not_path_traversal():
    """The DVWA false positive: /instructions.php mentions "localhost"."""
    rmock.add(rmock.GET, f"{T}/instructions.php",
              body="Browse to http://localhost/setup.php. HTTP_HOST and DOCUMENT_ROOT apply.")
    s = make(BrokenAccessControlScanner)
    s._check_path_traversal_param(f"{T}/instructions.php?doc=readme", "doc")
    assert s.findings == []


@rmock.activate
def test_signature_already_on_the_page_is_not_path_traversal():
    rmock.add(rmock.GET, f"{T}/docs", body=f"Example file: {PASSWD}")
    s = make(BrokenAccessControlScanner)
    s._check_path_traversal_param(f"{T}/docs?page=1", "page")
    assert s.findings == []


@rmock.activate
def test_encoded_traversal_payloads_are_not_encoded_twice():
    rmock.add(rmock.GET, f"{T}/v", body="ok")
    make(BrokenAccessControlScanner)._check_path_traversal_param(f"{T}/v?a=1&file=x", "file")
    urls = [c.request.url for c in rmock.calls]
    assert any(u.endswith("file=..%2Fetc%2Fpasswd") for u in urls)
    assert not any("%25252F" in u for u in urls)
    assert all("a=1" in u for u in urls)


@rmock.activate
def test_shadow_hash_is_not_copied_into_evidence():
    rmock.add(rmock.GET, f"{T}/v", body="page")
    rmock.add(rmock.GET, f"{T}/v", body="root:$6$abcdef:19000:0:99999:7:::")
    s = make(BrokenAccessControlScanner)
    s._check_path_traversal_param(f"{T}/v?file=x", "file")
    assert len(s.findings) == 1 and "$6$" not in s.findings[0]["evidence"]


@rmock.activate
def test_idor_ignores_a_parameter_without_effect():
    rmock.add(rmock.GET, f"{T}/item", body="same page " * 40)
    s = make(BrokenAccessControlScanner)
    s._check_idor(f"{T}/item?id=5", "id", "5")
    assert s.findings == []


@rmock.activate
def test_idor_uses_neighbouring_ids_and_ignores_the_not_found_page():
    def item(request):
        object_id = parse_qs(urlparse(request.url).query)["id"][0]
        return 200, {}, ("alice order " if object_id == "5" else "no such order ") * 20
    rmock.add_callback(rmock.GET, f"{T}/item", callback=item)
    s = make(BrokenAccessControlScanner)
    s._check_idor(f"{T}/item?id=5", "id", "5")
    asked = [parse_qs(urlparse(c.request.url).query)["id"][0] for c in rmock.calls]
    assert s.findings == []
    assert {"6", "4", "105"} <= set(asked) and "-1" not in asked


@rmock.activate
def test_verb_tampering_runs_and_sends_only_safe_methods():
    def handler(request):
        override = request.headers.get("X-HTTP-Method-Override")
        return (200, {}, "secret admin page " * 10) if override else (403, {}, "denied")
    rmock.add_callback(rmock.GET, ANY, callback=handler)
    s = make(BrokenAccessControlScanner)
    s._check_forced_browsing()
    assert len([f for f in s.findings if "Method Override" in f["title"]]) == s.MAX_VERB_TESTS
    values = {v for h in s.METHOD_OVERRIDE_HEADERS for v in h.values()}
    assert not values & {"DELETE", "PUT", "PATCH", "POST"}


# ── SSRF ─────────────────────────────────────────────────────────────────────

@rmock.activate
def test_reflected_probe_is_not_ssrf():
    def echo(request):
        value = parse_qs(urlparse(request.url).query)["url"][0]
        return 200, {}, f"<p>Results for {value}</p>"
    rmock.add_callback(rmock.GET, f"{T}/s", callback=echo)
    s = make(SSRFScanner, custom_payloads=[
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "http://metadata.google.internal/computeMetadata/v1/instance/"])
    s._probe_param(f"{T}/s?url=x", "url", "x")
    assert s.findings == []


@rmock.activate
def test_any_unexpected_value_changing_the_page_is_not_ssrf():
    def page(request):
        value = parse_qs(urlparse(request.url).query)["next"][0]
        return 200, {}, "home" * (300 if value == "home" else 10)
    rmock.add_callback(rmock.GET, f"{T}/s", callback=page)
    s = make(SSRFScanner)
    s._probe_param(f"{T}/s?next=home", "next", "home")
    assert s.findings == []


@rmock.activate
def test_connection_error_text_is_only_an_indicator():
    def page(request):
        value = parse_qs(urlparse(request.url).query)["url"][0]
        return (500, {}, "connect ECONNREFUSED") if value.startswith("http://127") else (200, {}, "x")
    rmock.add_callback(rmock.GET, f"{T}/s", callback=page)
    s = make(SSRFScanner, custom_payloads=["http://127.0.0.1:22/"])
    s._probe_param(f"{T}/s?url=x", "url", "x")
    assert [f["severity"] for f in s.findings] == ["MEDIUM"]


@rmock.activate
def test_header_ssrf_compares_with_the_baseline():
    rmock.add(rmock.GET, ANY, body="Docs: your instance-id is shown in the console")
    s = make(SSRFScanner)
    s._check_header_ssrf()
    assert s.findings == []


# ── Headers, crypto, info ────────────────────────────────────────────────────

@rmock.activate
def test_aspnet_version_headers_are_reported():
    rmock.add(rmock.GET, ANY, headers={"X-AspNet-Version": "4.0.30319",
                                       "X-AspNetMvc-Version": "5.2"})
    titles = [f["title"] for f in make(HeaderAuditor).scan()]
    assert any("X-AspNet-Version" in t for t in titles)
    assert any("X-AspNetMvc-Version" in t for t in titles)


def test_sensitive_url_values_are_redacted():
    s = make(CryptographicFailuresScanner)
    s.scan_url_params([{"url": f"{T}/r?user=bob&Token=s3cr3tvalue&x=1"}])
    assert len(s.findings) == 1
    assert "s3cr3tvalue" not in json.dumps(s.findings)
    assert "user=bob" in s.findings[0]["url"]


@rmock.activate
def test_response_secret_evidence_holds_no_part_of_the_value():
    rmock.add(rmock.GET, ANY, body='cfg = {pwd="hunter2hunter2"}')
    s = make(CryptographicFailuresScanner)
    s._check_response_secrets()
    assert s.findings and "hunter" not in json.dumps(s.findings)
    assert s.findings[0]["verification_status"] == "suspected"


@rmock.activate
def test_lowercase_doctype_page_is_not_a_config_file():
    s = make(InfoDisclosureScanner)
    resp = requests.Response()
    resp.status_code, resp._content = 200, b"<!doctype html><title>App</title>"
    assert s._validate_content("/config.php", resp) is False


# ── Authentication ───────────────────────────────────────────────────────────

def _jwt(secret, header=None):
    def enc(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()
    body = f"{enc(header or {'alg': 'HS256'})}.{enc({'sub': '1', 'exp': 9999999999})}"
    sig = hmac.new(secret.encode(), body.encode(), hashlib.sha256).digest()
    return f"{body}.{base64.urlsafe_b64encode(sig).rstrip(b'=').decode()}"


@pytest.mark.parametrize("secret,weak", [("secret", True), ("k3-long-random-value-9f2", False)])
def test_weak_jwt_secret_is_checked_offline(secret, weak):
    s = make(BrokenAuthScanner)
    s._analyse_jwt(_jwt(secret), T)
    hits = [f for f in s.findings if "Weak Secret" in f["title"]]
    assert bool(hits) is weak
    if weak:
        assert hits[0]["verification_status"] == "confirmed"


@pytest.mark.parametrize("name,value,flagged", [
    ("sessionid", "12345", True),
    ("PHPSESSID", "a3f81c9be2d04756a3f81c9be2", False),
    ("theme", "1", False),
    ("csrftoken", "12", False),
])
def test_session_token_entropy(name, value, flagged):
    s = make(BrokenAuthScanner)
    s._check_token_entropy(name, value, T)
    assert bool(s.findings) is flagged
    if flagged:
        assert value not in s.findings[0]["evidence"].split(":")[1].split(",")[1]


LOGIN = ('<form action="/session" method="post"><input type="hidden" name="_token" value="tok">'
         '<input name="email"><input type="password" name="pwd"></form>')


def _login_app(valid):
    def post(request):
        data = parse_qs(request.body, keep_blank_values=True)
        assert data.get("_token") == ["tok"]                    # CSRF token preserved
        if (data["email"][0], data["pwd"][0]) == valid:
            return 200, {}, "<a href=/logout>Log out</a>"
        return 200, {}, LOGIN + "Invalid"
    rmock.add(rmock.GET, f"{T}/login", body=LOGIN)
    rmock.add_callback(rmock.POST, f"{T}/session", callback=post)


@rmock.activate
def test_default_credentials_use_the_real_form():
    _login_app(("admin", "admin123"))
    s = make(BrokenAuthScanner)
    s._test_default_credentials(f"{T}/login")
    assert [f["title"] for f in s.findings] == ["Default Credentials Accepted: 'admin' / 'admin123'"]


@rmock.activate
def test_wrong_credentials_are_not_a_success():
    _login_app(("nobody", "x"))
    s = make(BrokenAuthScanner)
    s._test_default_credentials(f"{T}/login")
    assert s.findings == []


@rmock.activate
def test_login_form_posting_to_another_host_gets_no_credentials():
    rmock.add(rmock.GET, f"{T}/login", body=LOGIN.replace("/session", "http://sso.other/login"))
    rmock.add(rmock.POST, f"{T}/login", body="no")
    make(BrokenAuthScanner)._login_attempt(f"{T}/login", "admin", "admin")
    assert not any("sso.other" in c.request.url for c in rmock.calls)


# ── API ──────────────────────────────────────────────────────────────────────

@rmock.activate
def test_admin_paths_only_receive_read_requests():
    for method in ("GET", "OPTIONS", "POST", "PUT", "DELETE", "PATCH"):
        rmock.add(method, ANY, body="{}", content_type="application/json", status=403)
    rmock.add(rmock.GET, f"{T}/api/admin", body='{"users":["a","b"]}',
              content_type="application/json")
    make(APIScanner)._test_api5_bfla()
    assert {c.request.method for c in rmock.calls} <= {"GET", "OPTIONS"}


@rmock.activate
def test_anonymous_api_check_keeps_the_proxy_and_drops_credentials():
    seen = {}

    def spy(self, method, url, **kw):
        seen["proxies"], seen["headers"] = dict(self.proxies), dict(self.headers)
        seen["cookies"] = self.cookies.get_dict()
        return original(self, method, url, **kw)

    original = requests.Session.request
    rmock.add(rmock.GET, ANY, body=json.dumps({"rows": ["x" * 200]}),
              content_type="application/json")
    s = make(APIScanner)
    s.session.proxies = {"http": "http://127.0.0.1:8080"}
    s.session.headers["Authorization"] = "Bearer abc"
    s.session.cookies.set("sid", "1")
    with patch.object(requests.Session, "request", spy), \
            patch.object(APIScanner, "_soft_404_reason", lambda *a: None):
        s._test_api2_broken_auth(f"{T}/api/data")
    assert seen["proxies"] == {"http": "http://127.0.0.1:8080"}
    assert "Authorization" not in seen["headers"] and seen["cookies"] == {}
    assert s.findings[0]["severity"] == "HIGH"


@rmock.activate
def test_public_endpoint_without_credentials_is_only_suspected():
    rmock.add(rmock.GET, f"{T}/api/data", body=json.dumps({"rows": ["x" * 200]}),
              content_type="application/json")
    s = make(APIScanner)
    s._test_api2_broken_auth(f"{T}/api/data")
    assert (s.findings[0]["severity"], s.findings[0]["verification_status"]) == ("LOW", "suspected")


@rmock.activate
def test_stack_overflow_link_is_not_a_verbose_error():
    rmock.add(rmock.POST, f"{T}/x", body="See Stack Overflow for this syntax error at line 3")
    s = make(APIScanner)
    s._test_api8_verbose_errors(f"{T}/x")
    assert s.findings == []


# ── AI ───────────────────────────────────────────────────────────────────────

@rmock.activate
def test_catch_all_html_site_has_no_model_or_plugin_findings():
    page = "<!doctype html><title>Shop</title>" + "<p>api auth tools torch adapter</p>" * 80
    rmock.add(rmock.GET, ANY, body=page, content_type="text/html",
              headers={"Content-Length": str(len(page))}, auto_calculate_content_length=False)
    s = make(AIScanner)
    s._test_llm05_supply_chain()
    s._test_llm07_plugin_design()
    s._test_llm10_model_theft()
    assert s.findings == []


@rmock.activate
def test_real_model_config_and_plugin_manifest_are_reported():
    rmock.add(rmock.GET, f"{T}/config.json", json={"model_type": "llama", "hidden_size": 4096})
    rmock.add(rmock.GET, f"{T}/.well-known/ai-plugin.json",
              json={"name_for_model": "shop", "auth": {"type": "none"}})
    s = make(AIScanner)
    s._test_llm07_plugin_design()
    s._test_llm10_model_theft()
    assert [f["owasp_id"] for f in s.findings] == ["LLM07:2025", "LLM10:2025"]


@rmock.activate
def test_model_weights_are_not_downloaded():
    rmock.add(rmock.GET, f"{T}/model.gguf", body=b"GGUF" + b"\0" * 300000,
              content_type="application/octet-stream")
    s = make(AIScanner)
    s._test_llm10_model_theft()
    assert s.findings[0]["severity"] == "CRITICAL"
    assert "response_body_excerpt" not in s.findings[0]


# ── Crawler scope ────────────────────────────────────────────────────────────

def _crawl(html, **kw):
    rmock.add(rmock.GET, f"{T}/", body=html, content_type="text/html")
    return WebCrawler(base_url=T, session=requests.Session(), max_depth=1, **kw).crawl()


@rmock.activate
def test_off_origin_and_logout_forms_are_not_collected():
    _, forms = _crawl('<form action="https://pay.other/charge" method="post"><input name="a"></form>'
                      '<form action="/logout" method="post"><input name="b"></form>'
                      '<form action="/ok" method="post"><input name="c"></form>')
    assert [f["action"] for f in forms] == [f"{T}/ok"]


@rmock.activate
def test_exit_matches_only_a_whole_path_segment():
    rmock.add(rmock.GET, re.compile(r"http://t\.local/.+"), body="ok", content_type="text/plain")
    visited, _ = _crawl('<a href="/flexitime">a</a><a href="/exit">b</a><a href="/exit.php">c</a>'
                        '<a href="/user/log-out">d</a><a href="/doLogout">e</a>')
    assert f"{T}/flexitime" in visited
    assert not any(u.endswith(("/exit", "/exit.php", "log-out", "doLogout")) for u in visited)


@rmock.activate
def test_off_origin_redirect_is_not_parsed():
    rmock.add(rmock.GET, f"{T}/", status=302, headers={"Location": "http://other.example/"})
    rmock.add(rmock.GET, "http://other.example/", content_type="text/html",
              body='<form action="/x"><input name="q"></form>')
    _, forms = WebCrawler(base_url=T, session=requests.Session()).crawl()
    assert forms == []


@rmock.activate
def test_links_resolve_against_the_redirected_url():
    rmock.add(rmock.GET, f"{T}/", status=302, headers={"Location": "/app/"})
    rmock.add(rmock.GET, f"{T}/app/", body='<a href="page">p</a>', content_type="text/html")
    rmock.add(rmock.GET, f"{T}/app/page", body="ok", content_type="text/html")
    visited, _ = WebCrawler(base_url=T, session=requests.Session()).crawl()
    assert f"{T}/app/page" in visited


# ── Session, rate limiting, CLI ──────────────────────────────────────────────

@pytest.mark.parametrize("url", ["http://localhost:8080/", "http://127.0.0.1:4280",
                                 "https://app.example.com/x"])
def test_cookie_is_sent_to_the_target_only(url):
    args = main.build_parser().parse_args(["--url", url, "--cookie", "PHPSESSID=abc; security=low"])
    session = main.build_session(args)

    def cookies_for(u):
        return session.prepare_request(requests.Request("GET", u)).headers.get("Cookie", "")
    assert "PHPSESSID=abc" in cookies_for(url) and "security=low" in cookies_for(url)
    assert cookies_for("http://other.example/") == ""


@rmock.activate
def test_backoff_ends_after_a_normal_response():
    slept = []
    mgr = RateLimitManager(RateLimitConfig(initial_delay_seconds=1.0), sleep_fn=slept.append)
    session = guard_session(requests.Session(), mgr, NetworkMonitor(), RateLimitDetector())
    rmock.add(rmock.GET, f"{T}/a", status=429)
    rmock.add(rmock.GET, f"{T}/a", status=200)
    for _ in range(4):
        session.get(f"{T}/a")
    assert slept == [1.0]                   # one backoff step, then full speed again


@rmock.activate
@pytest.mark.parametrize("cls,run", [
    (HeaderAuditor, lambda s: s.scan()),
    (InfoDisclosureScanner, lambda s: s.scan()),
    (SQLiScanner, lambda s: s.scan_url_params([{"url": f"{T}/p?id=1", "param_name": "id"}])),
    (XSSScanner, lambda s: s.scan_url_params([{"url": f"{T}/p?id=1", "param_name": "id"}])),
])
def test_delay_is_honoured(cls, run):
    rmock.add(rmock.GET, re.compile(r"http://t\.local.*"), body="ok")
    slept = []
    with patch("modules.scanner_base.time.sleep", slept.append):
        run(make(cls, delay=0.5))
    assert len(slept) == len(rmock.calls) and set(slept) == {0.5}


def test_unknown_module_is_a_configuration_error(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["main.py", "--url", T, "--modules", "nope"])
    assert main.main() == 2


def test_config_yaml_supplies_the_defaults(monkeypatch):
    from utils.config import Config
    cfg = Config({"scan": {"threads": 7, "timeout": 3, "depth": "bad"},
                  "modules": {"ai": False}})
    monkeypatch.setattr(main, "load_config", lambda *a: cfg)
    args = main.build_parser().parse_args(["--url", T])
    assert (args.threads, args.timeout, args.depth) == (7, 3, 2)
    assert main.build_parser().parse_args(["--url", T, "--threads", "1"]).threads == 1
    assert "ai" not in main.enabled_modules() and "sqli" in main.enabled_modules()


# ── End to end over a real socket ────────────────────────────────────────────

class _App(BaseHTTPRequestHandler):
    def log_message(self, *_a):
        pass

    def _reply(self, body, status=200):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parts = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(parts.query).items()}
        if parts.path == "/":
            self._reply('<a href="/help?doc=intro">h</a><a href="/file?page=a.txt">f</a>'
                        '<a href="/item?id=1">i</a>'
                        '<form action="/greet" method="post"><input type="hidden" name="t" value="ok">'
                        '<input name="who"></form>')
        elif parts.path == "/help":
            self._reply("Open http://localhost/setup.php")
        elif parts.path == "/file":
            self._reply(PASSWD if q.get("page", "").endswith("etc/passwd") else "file")
        elif parts.path == "/item":
            if "sleep(0.6)" in q.get("id", ""):
                time.sleep(0.6)
            self._reply("item")
        else:
            self._reply("not found", 404)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        q = {k: v[0] for k, v in parse_qs(body).items()}
        self._reply(f"Hi {q.get('who')}" if q.get("t") == "ok" else "bad token",
                    200 if q.get("t") == "ok" else 403)


def test_end_to_end_scan_finds_the_real_issues_only(tmp_path, monkeypatch, capsys):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _App)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(SQLiScanner, "TIME_THRESHOLD", 0.4)
    monkeypatch.setattr(SQLiScanner, "TIME_PAYLOADS", ["1 OR sleep(0.6)"])
    monkeypatch.setattr(main, "resolve_payloads", lambda *a, **k: [])
    try:
        args = main.build_parser().parse_args(
            ["--url", f"http://127.0.0.1:{server.server_port}", "-v", "--json",
             "-o", str(tmp_path / "r")])
        args.modules = ["sqli", "xss", "bac", "ssrf"]
        assert main.run_scan(args) == 1
    finally:
        server.shutdown()
        server.server_close()
    report = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    got = sorted((f["module"], urlparse(f["url"]).path, f["verification_status"])
                 for f in report["findings"])
    assert got == [("bac", "/file", "confirmed"), ("sqli", "/item", "suspected"),
                   ("xss", "/greet", "confirmed")]
    assert capsys.readouterr().out == ""            # stdout stays silent, even with -v
