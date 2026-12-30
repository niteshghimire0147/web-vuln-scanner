"""
Phase 12c (§M.9) — bounded crawler discovery sources.

Covers each source (robots.txt, sitemap.xml, JS bundle hints, HTML comments, Link
header, 404 error-page refs, numeric path segments), the shared candidate-param list
(hidden fields + COMMON_PARAMS), caps per source, cross-source dedupe, the same-origin
and logout guards, and that every discovery request goes through a
``guard_session``-wrapped session (the RateLimitManager sees each host).
"""
import os
import sys
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import requests
import responses as rmock

from core.rate_limit_manager import guard_session
from modules.crawler import (COMMON_PARAMS, MAX_COMMENT_PATHS, MAX_ERROR_PAGE_REFS,
                             MAX_HIDDEN_PARAMS, MAX_JS_URLS, MAX_LINK_HEADER_URLS,
                             MAX_NUMERIC_PATTERNS, MAX_ROBOTS_PATHS, MAX_SITEMAP_URLS,
                             WebCrawler)

BASE = "http://crawl.local"
HTML = "text/html"


def make_crawler(**kw):
    opts = dict(base_url=BASE, session=requests.Session(), max_depth=1, max_pages=20,
                timeout=5, delay=0, verbose=False)
    opts.update(kw)
    return WebCrawler(**opts)


# ── robots.txt ────────────────────────────────────────────────────────────────

@rmock.activate
def test_robots_disallow_paths_become_same_origin_candidates():
    rmock.add(rmock.GET, BASE, body="<html>home</html>", content_type=HTML)
    rmock.add(rmock.GET, f"{BASE}/robots.txt", content_type="text/plain", body=(
        "User-agent: *\nDisallow: /admin/\nDisallow: /private/data\nDisallow:\n"
        "Disallow: /search?*ref=1\nAllow: /api/\nSitemap: http://elsewhere.test/sm.xml\n"))
    rmock.add(rmock.GET, f"{BASE}/sitemap.xml", body="<urlset></urlset>",
              content_type="application/xml")
    crawler = make_crawler()
    visited, _ = crawler.crawl()
    robots = crawler.discovery()["robots"]
    assert robots == [f"{BASE}/admin/", f"{BASE}/private/data"]
    # wildcard / blank / Allow lines are never candidates; candidates join the URL set
    assert f"{BASE}/search?*ref=1" not in robots and f"{BASE}/api/" not in robots
    assert set(robots) <= visited


@rmock.activate
def test_robots_candidates_are_capped():
    rmock.add(rmock.GET, BASE, body="<html>home</html>", content_type=HTML)
    body = "User-agent: *\n" + "\n".join(f"Disallow: /secret/{i}" for i in range(25))
    rmock.add(rmock.GET, f"{BASE}/robots.txt", body=body, content_type="text/plain")
    rmock.add(rmock.GET, f"{BASE}/sitemap.xml", body="<urlset/>", content_type="application/xml")
    crawler = make_crawler()
    crawler.crawl()
    assert len(crawler.discovery()["robots"]) == MAX_ROBOTS_PATHS == 20


# ── sitemap.xml ───────────────────────────────────────────────────────────────

@rmock.activate
def test_sitemap_loc_entries_are_bounded_and_same_origin_only():
    rmock.add(rmock.GET, BASE, body="<html>home</html>", content_type=HTML)
    rmock.add(rmock.GET, f"{BASE}/robots.txt", body="User-agent: *\n", content_type="text/plain")
    locs = "".join(f"<url><loc>{BASE}/p/{i}</loc></url>" for i in range(60))
    locs += "<url><loc>http://external.test/out</loc></url>"
    rmock.add(rmock.GET, f"{BASE}/sitemap.xml",
              body=f"<urlset>{locs}</urlset>", content_type="application/xml")
    crawler = make_crawler()
    visited, _ = crawler.crawl()
    sitemap = crawler.discovery()["sitemap"]
    assert len(sitemap) == MAX_SITEMAP_URLS == 50
    assert all(u.startswith(BASE) for u in sitemap)
    assert f"{BASE}/p/0" in visited and f"{BASE}/p/49" in visited
    assert f"{BASE}/p/50" not in visited
    assert not any("external.test" in u for u in visited)


@rmock.activate
def test_robots_sitemap_line_selects_the_sitemap_url():
    rmock.add(rmock.GET, BASE, body="<html>home</html>", content_type=HTML)
    rmock.add(rmock.GET, f"{BASE}/robots.txt", content_type="text/plain",
              body=f"User-agent: *\nSitemap: {BASE}/sitemap-v2.xml\n")
    rmock.add(rmock.GET, f"{BASE}/sitemap-v2.xml",
              body=f"<urlset><url><loc>{BASE}/from-v2</loc></url></urlset>",
              content_type="application/xml")
    crawler = make_crawler()
    crawler.crawl()
    assert crawler.discovery()["sitemap"] == [f"{BASE}/from-v2"]


# ── JS bundle path hints ──────────────────────────────────────────────────────

@rmock.activate
def test_js_bundle_path_hints_become_candidates():
    page = '<html><script src="/static/app.js"></script></html>'
    rmock.add(rmock.GET, BASE, body=page, content_type=HTML)
    rmock.add(rmock.GET, f"{BASE}/robots.txt", body="", status=404)
    rmock.add(rmock.GET, f"{BASE}/sitemap.xml", body="<urlset/>", content_type="application/xml")
    js = ('const a="/api/users"; const b=\'/v1/items\'; const c="/v2/things";'
          ' const d="/rest/orders"; const e="/graphql"; const f="/images/logo.png";'
          ' load("/api/v2/nested/path");')
    rmock.add(rmock.GET, f"{BASE}/static/app.js", body=js,
              content_type="application/javascript")
    crawler = make_crawler()
    visited, _ = crawler.crawl()
    js_urls = crawler.discovery()["js"]
    assert js_urls == [f"{BASE}/api/users", f"{BASE}/v1/items", f"{BASE}/v2/things",
                       f"{BASE}/rest/orders", f"{BASE}/graphql", f"{BASE}/api/v2/nested/path"]
    assert f"{BASE}/images/logo.png" not in js_urls
    assert set(js_urls) <= visited


@rmock.activate
def test_js_bundle_hints_are_capped():
    rmock.add(rmock.GET, BASE, content_type=HTML,
              body='<html><script src="/static/big.js"></script></html>')
    rmock.add(rmock.GET, f"{BASE}/robots.txt", body="", status=404)
    rmock.add(rmock.GET, f"{BASE}/sitemap.xml", body="<urlset/>", content_type="application/xml")
    js = "".join(f'a{i}="/api/h{i}";' for i in range(40))
    rmock.add(rmock.GET, f"{BASE}/static/big.js", body=js,
              content_type="application/javascript")
    crawler = make_crawler()
    crawler.crawl()
    assert len(crawler.discovery()["js"]) == MAX_JS_URLS == 30


# ── HTML comments ─────────────────────────────────────────────────────────────

@rmock.activate
def test_html_comment_paths_become_candidates():
    page = ("<html><!-- /admin/panel -->"
            "<!-- TODO: check /internal/debug/state later -->"
            "<!-- nothing here --></html>")
    rmock.add(rmock.GET, BASE, body=page, content_type=HTML)
    crawler = make_crawler()
    visited, _ = crawler.crawl()
    assert crawler.discovery()["comments"] == [f"{BASE}/admin/panel",
                                               f"{BASE}/internal/debug/state"]
    assert f"{BASE}/admin/panel" in visited


@rmock.activate
def test_html_comment_paths_are_capped():
    tokens = " ".join(f"/c/{i}" for i in range(30))
    rmock.add(rmock.GET, BASE, body=f"<html><!-- {tokens} --></html>", content_type=HTML)
    crawler = make_crawler()
    crawler.crawl()
    assert len(crawler.discovery()["comments"]) == MAX_COMMENT_PATHS == 20


# ── Link response header ──────────────────────────────────────────────────────

@rmock.activate
def test_link_header_targets_become_candidates_and_are_capped():
    header = ", ".join(f'<{BASE}/rel/{i}>; rel="next"' for i in range(15))
    header += ', <http://external.test/x>; rel="next"'
    rmock.add(rmock.GET, BASE, body="<html>home</html>", content_type=HTML,
              headers={"Link": header})
    crawler = make_crawler()
    visited, _ = crawler.crawl()
    links = crawler.discovery()["link_header"]
    assert links == [f"{BASE}/rel/{i}" for i in range(MAX_LINK_HEADER_URLS)]
    assert not any("external.test" in u for u in links)
    assert f"{BASE}/rel/0" in visited


# ── 404 error-page references ─────────────────────────────────────────────────

@rmock.activate
def test_404_error_page_path_mentions_become_candidates_and_are_capped():
    rmock.add(rmock.GET, BASE, body='<html><a href="/missing">x</a></html>', content_type=HTML)
    tokens = " ".join(f"/err/page{i}" for i in range(15))
    rmock.add(rmock.GET, f"{BASE}/missing", status=404, content_type=HTML,
              body=f"<html><body>Not found. Try {tokens}</body></html>")
    crawler = make_crawler()
    crawler.crawl()
    refs = crawler.discovery()["error_page_refs"]
    assert refs == [f"{BASE}/err/page{i}" for i in range(MAX_ERROR_PAGE_REFS)]
    assert f"{BASE}/err/page0" not in crawler.discovery()["comments"]
    assert f"{BASE}/err/page0" not in crawler.discovery()["robots"]


# ── Numeric path segments ─────────────────────────────────────────────────────

@rmock.activate
def test_numeric_path_segments_become_id_patterns():
    page = '<html><a href="/users/123">u</a><a href="/posts/456/comments">c</a></html>'
    rmock.add(rmock.GET, BASE, body=page, content_type=HTML)
    rmock.add(rmock.GET, f"{BASE}/users/123", body="<html>u</html>", content_type=HTML)
    rmock.add(rmock.GET, f"{BASE}/posts/456/comments", body="<html>c</html>", content_type=HTML)
    crawler = make_crawler()
    visited, _ = crawler.crawl()
    patterns = crawler.discovery()["numeric_patterns"]
    assert f"{BASE}/users/{{id}}" in patterns
    assert f"{BASE}/posts/{{id}}/comments" in patterns
    assert len(patterns) <= MAX_NUMERIC_PATTERNS
    assert not any("{id}" in u for u in visited)       # patterns are not fetchable URLs


# ── Dedupe + crawled-page exclusion + parameter names ─────────────────────────

@rmock.activate
def test_candidates_are_deduplicated_and_never_repeat_crawled_pages():
    page = '<html><a href="/page2">p2</a><!-- /shared/once --></html>'
    rmock.add(rmock.GET, BASE, body=page, content_type=HTML)
    rmock.add(rmock.GET, f"{BASE}/page2", body="<html>p2</html>", content_type=HTML)
    rmock.add(rmock.GET, f"{BASE}/robots.txt", content_type="text/plain", body=(
        "User-agent: *\nDisallow: /shared/once\nDisallow: /page2\nDisallow: /unique/r\n"))
    rmock.add(rmock.GET, f"{BASE}/sitemap.xml", content_type="application/xml", body=(
        f"<urlset><url><loc>{BASE}/unique/r</loc></url>"
        f"<url><loc>{BASE}/page2</loc></url>"
        f"<url><loc>{BASE}/unique/s</loc></url></urlset>"))
    crawler = make_crawler()
    crawler.crawl()
    d = crawler.discovery()
    listed = [u for key in ("robots", "sitemap", "js", "comments", "link_header",
                            "error_page_refs") for u in d[key]]
    assert len(listed) == len(set(listed))                # no duplicate candidates anywhere
    assert d["robots"] == [f"{BASE}/shared/once", f"{BASE}/unique/r"]   # first source wins
    assert d["sitemap"] == [f"{BASE}/unique/s"]            # already-seen entries never re-listed
    assert f"{BASE}/page2" not in listed                   # a crawled page is not a candidate
    assert d["comments"] == []                             # /shared/once was already in robots


@rmock.activate
def test_hidden_fields_and_common_params_are_candidate_params():
    page = ('<html><form action="/login" method="post">'
            '<input type="hidden" name="csrf_token" value="t">'
            '<input type="hidden" name="return_to">'
            '<input type="text" name="username"></form></html>')
    rmock.add(rmock.GET, BASE, body=page, content_type=HTML)
    crawler = make_crawler()
    crawler.crawl()
    params = crawler.candidate_params()
    assert params[:2] == ["csrf_token", "return_to"]       # hidden field names come first
    assert params[2:] == list(COMMON_PARAMS)
    assert "id" in params and "file" in params and "redirect" in params
    assert "username" not in params                        # text fields are not candidate params


@rmock.activate
def test_hidden_field_names_are_capped():
    inputs = "".join(f'<input type="hidden" name="h{i}">' for i in range(45))
    rmock.add(rmock.GET, BASE, content_type=HTML,
              body=f'<html><form action="/f">{inputs}</form></html>')
    crawler = make_crawler()
    crawler.crawl()
    params = crawler.candidate_params()
    assert params[:MAX_HIDDEN_PARAMS] == [f"h{i}" for i in range(MAX_HIDDEN_PARAMS)]
    assert "h40" not in params


@rmock.activate
def test_candidates_never_include_off_origin_or_logout_urls():
    rmock.add(rmock.GET, BASE, body="<html><!-- /logout --><!-- /keep --></html>",
              content_type=HTML)
    rmock.add(rmock.GET, f"{BASE}/robots.txt", content_type="text/plain",
              body="User-agent: *\nDisallow: /signout-now\n")
    rmock.add(rmock.GET, f"{BASE}/sitemap.xml", content_type="application/xml", body=(
        f"<urlset><url><loc>{BASE}/logout</loc></url>"
        "<url><loc>http://evil.test/p</loc></url>"
        "<url><loc>mailto:x@y.test</loc></url>"
        f"<url><loc>{BASE}/ok</loc></url></urlset>"))
    crawler = make_crawler()
    visited, _ = crawler.crawl()
    d = crawler.discovery()
    assert d["robots"] == []                               # /signout-now is session-terminating
    assert d["sitemap"] == [f"{BASE}/ok"]
    assert d["comments"] == [f"{BASE}/keep"]
    assert f"{BASE}/logout" not in visited and not any("evil.test" in u for u in visited)


# ── Rate-limit governance: discovery goes through the guarded session ─────────

class _SpyManager:
    def __init__(self):
        self.hosts = []

    def before_request(self, host):
        self.hosts.append(host)

    def record_network(self, host, kind):
        pass

    def record(self, host, signal):
        pass

    def note_success(self, host):
        pass


class _SpyMonitor:
    def record_timeout(self, host, latency):
        pass

    def record_reset(self, host, latency):
        pass

    def record_success(self, host, latency):
        pass


class _SpyDetector:
    def classify_response(self, status, headers):
        return types.SimpleNamespace(kind=None)


@rmock.activate
def test_discovery_requests_flow_through_the_guarded_session():
    rmock.add(rmock.GET, BASE, content_type=HTML,
              body='<html><script src="/static/app.js"></script><!-- /c/1 --></html>')
    rmock.add(rmock.GET, f"{BASE}/robots.txt", content_type="text/plain",
              body="User-agent: *\nDisallow: /admin/\n")
    rmock.add(rmock.GET, f"{BASE}/sitemap.xml", content_type="application/xml",
              body="<urlset/>")
    rmock.add(rmock.GET, f"{BASE}/static/app.js", body='const u="/api/users";',
              content_type="application/javascript")
    session = requests.Session()
    manager = _SpyManager()
    guard_session(session, manager, _SpyMonitor(), _SpyDetector())
    crawler = WebCrawler(base_url=BASE, session=session, max_depth=1, max_pages=5,
                         timeout=5, delay=0, discover=True)
    crawler.crawl()
    # every request — page, robots.txt, sitemap.xml, JS bundle — passed before_request
    assert manager.hosts.count("crawl.local") == 4
    assert crawler.discovery()["robots"] == [f"{BASE}/admin/"]


@rmock.activate
def test_discovery_can_be_switched_off():
    rmock.add(rmock.GET, BASE, content_type=HTML,
              body='<html><script src="/static/app.js"></script><!-- /c/1 --></html>')
    rmock.add(rmock.GET, f"{BASE}/robots.txt", content_type="text/plain",
              body="User-agent: *\nDisallow: /admin/\n")
    session = requests.Session()
    manager = _SpyManager()
    guard_session(session, manager, _SpyMonitor(), _SpyDetector())
    crawler = WebCrawler(base_url=BASE, session=session, max_depth=1, max_pages=5,
                         timeout=5, delay=0, discover=False)
    crawler.crawl()
    assert manager.hosts.count("crawl.local") == 1         # the page only — no discovery fetch
    assert crawler.discovery()["robots"] == [] and crawler.discovery()["js"] == []
    assert crawler.discovery()["comments"] == []
