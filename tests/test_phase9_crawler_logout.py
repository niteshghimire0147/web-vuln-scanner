"""
v2.1.1 bug-fix tests: the crawler must not follow session-terminating URLs (logout etc.),
so it does not de-authenticate itself before endpoint-level modules run. A token appearing
only in a parameter VALUE must still be followed.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import requests
import responses

from modules.crawler import WebCrawler

BASE = "http://t.local"


@responses.activate
def test_crawler_skips_logout_and_keeps_session():
    responses.add(responses.GET, "http://t.local/", status=200, content_type="text/html",
                  body='<a href="/logout.php">out</a> <a href="/page2">p2</a>')
    responses.add(responses.GET, "http://t.local/page2", status=200,
                  content_type="text/html", body="<html>ok</html>")
    responses.add(responses.GET, "http://t.local/logout.php", status=200,
                  content_type="text/html", body="bye")   # registered so we'd see a fetch

    s = requests.Session()
    s.cookies.set("session", "authvalue")
    before = dict(s.cookies)

    urls, _ = WebCrawler(base_url=BASE, session=s, max_depth=2, max_pages=50,
                         timeout=5).crawl()

    fetched = [c.request.url for c in responses.calls]
    assert not any("logout.php" in u for u in fetched)   # (a) logout URL never fetched
    assert dict(s.cookies) == before                     # (b) session cookies unchanged
    assert any("/page2" in u for u in fetched)           # non-logout links still followed


@responses.activate
def test_crawler_does_not_skip_logout_in_param_value():
    responses.add(responses.GET, "http://t.local/", status=200, content_type="text/html",
                  body='<a href="/search?q=logout">s</a>')
    responses.add(responses.GET, "http://t.local/search", status=200,
                  content_type="text/html", body="results")

    s = requests.Session()
    WebCrawler(base_url=BASE, session=s, max_depth=2, max_pages=50, timeout=5).crawl()

    fetched = [c.request.url for c in responses.calls]
    assert any("/search" in u for u in fetched)          # 'logout' in a value is NOT skipped
