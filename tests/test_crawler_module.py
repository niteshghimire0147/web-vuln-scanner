"""
Software-quality unit tests for modules/crawler.py (WebCrawler).

Scope: same-origin scope validation, fragment stripping, duplicate handling,
HTML form/link parsing from local fixtures, content-type gating, URL-parameter
extraction, and exception handling. All pages are mocked — no external network.

Verifies crawling/parsing correctness only.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import responses as rmock
import requests

from modules.crawler import WebCrawler

BASE = "http://crawl.local"


def make_crawler(**kw):
    opts = dict(base_url=BASE, session=requests.Session(),
                max_depth=2, max_pages=50, timeout=5, delay=0, verbose=False)
    opts.update(kw)
    return WebCrawler(**opts)


HOME_HTML = """
<html><body>
  <a href="/page2">internal</a>
  <a href="/page2#section">internal-with-fragment</a>
  <a href="http://external.com/evil">external</a>
  <form action="/submit" method="post">
    <input name="user" type="text">
    <input name="pass" type="password">
  </form>
</body></html>
"""


# ── Scope validation + fragment/duplicate handling ───────────────────────────

@rmock.activate
def test_crawl_stays_same_origin():
    rmock.add(rmock.GET, BASE, body=HOME_HTML, content_type="text/html", status=200)
    rmock.add(rmock.GET, f"{BASE}/page2", body="<html>ok</html>",
              content_type="text/html", status=200)
    visited, _ = make_crawler().crawl()
    assert BASE in visited
    assert f"{BASE}/page2" in visited
    assert not any("external.com" in u for u in visited)


@rmock.activate
def test_crawl_strips_fragments_and_deduplicates():
    rmock.add(rmock.GET, BASE, body=HOME_HTML, content_type="text/html", status=200)
    rmock.add(rmock.GET, f"{BASE}/page2", body="<html>ok</html>",
              content_type="text/html", status=200)
    visited, _ = make_crawler().crawl()
    # /page2 and /page2#section collapse to a single visited URL
    assert len([u for u in visited if u.endswith("/page2")]) == 1
    assert not any("#" in u for u in visited)


# ── Form parsing from a local HTML fixture ───────────────────────────────────

@rmock.activate
def test_crawl_extracts_form_definition():
    rmock.add(rmock.GET, BASE, body=HOME_HTML, content_type="text/html", status=200)
    rmock.add(rmock.GET, f"{BASE}/page2", body="<html>ok</html>",
              content_type="text/html", status=200)
    _, forms = make_crawler().crawl()
    assert len(forms) == 1
    form = forms[0]
    assert form["action"] == f"{BASE}/submit"
    assert form["method"] == "POST"
    names = {i["name"] for i in form["inputs"]}
    assert names == {"user", "pass"}


# ── Content-type gating & robustness ─────────────────────────────────────────

@rmock.activate
def test_non_html_page_is_visited_but_not_parsed():
    rmock.add(rmock.GET, BASE, body='{"data":1}',
              content_type="application/json", status=200)
    visited, forms = make_crawler().crawl()
    assert BASE in visited
    assert forms == []        # JSON body is not parsed for forms


@rmock.activate
def test_crawl_handles_connection_errors():
    rmock.add(rmock.GET, BASE, body=requests.exceptions.ConnectionError())
    visited, forms = make_crawler().crawl()   # must not raise
    assert forms == []


@rmock.activate
def test_max_pages_limit_is_respected():
    rmock.add(rmock.GET, BASE, body=HOME_HTML, content_type="text/html", status=200)
    rmock.add(rmock.GET, f"{BASE}/page2", body="<html>ok</html>",
              content_type="text/html", status=200)
    visited, _ = make_crawler(max_pages=1).crawl()
    assert len(visited) <= 1


# ── URL-parameter extraction (pure, no network) ──────────────────────────────

def test_extract_url_params_returns_one_entry_per_param():
    c = make_crawler()
    out = c.extract_url_params({f"{BASE}/search?q=hello&page=2"})
    by_name = {e["param_name"]: e for e in out}
    assert set(by_name) == {"q", "page"}
    assert by_name["q"]["original_value"] == "hello"
    assert all(e["url"].startswith(BASE) for e in out)


def test_extract_url_params_ignores_urls_without_query():
    c = make_crawler()
    assert c.extract_url_params({f"{BASE}/static/page"}) == []


def test_extract_url_params_structure_keys():
    c = make_crawler()
    out = c.extract_url_params({f"{BASE}/x?id=5"})
    assert out and set(out[0]) >= {"url", "param_name", "original_value"}
