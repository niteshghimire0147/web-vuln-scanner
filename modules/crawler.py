"""
crawler.py — Web crawler that extracts URLs and HTML forms from a target site.

Used by scanner modules to build a list of endpoints and form inputs to test.
"""
import re
import sys
import time
from typing import List, Set, Tuple
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

# v2.1.1 fix: path/query-key tokens that denote a session-terminating endpoint. The
# crawler never follows these, so it does not log itself out before endpoint-level
# modules (sqli/xss/bac/ssrf) run against authenticated, discovered endpoints. A token
# appearing only in a parameter VALUE (e.g. /search?q=logout) does not match.
_LOGOUT_PATTERN = re.compile(
    r"logout|logoff|signout|session/destroy"
    r"|(?<![a-z])(?:log|sign)[-_](?:out|off)(?![a-z])"
    r"|(?:^|/)exit(?:$|[/.])",          # whole segment only: "/exit", not "/flexitime"
    re.I,
)


class WebCrawler:
    """
    Crawls a web application and collects URLs and form definitions.

    Respects same-origin policy — only crawls URLs on the same host.
    """

    def __init__(
        self,
        base_url: str,
        session: requests.Session,
        max_depth: int = 2,
        max_pages: int = 50,
        timeout: int = 10,
        delay: float = 0.0,
        verbose: bool = False,
    ):
        self.base_url = base_url.rstrip("/")
        self.session = session
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.timeout = timeout
        self.delay = delay
        self.verbose = verbose
        self._base_host = urlparse(base_url).netloc

    def crawl(self) -> Tuple[Set[str], List[dict]]:
        """
        Crawl the target site.

        Returns:
            Tuple of:
                - Set of discovered URLs (strings)
                - List of form dicts: {action, method, inputs: [{name, type, value}]}
        """
        visited: Set[str] = set()
        forms: List[dict] = []
        skipped_logout: Set[str] = set()
        queue = [(self.base_url, 0)]

        while queue and len(visited) < self.max_pages:
            url, depth = queue.pop(0)
            if url in visited or depth > self.max_depth:
                continue

            try:
                if self.delay > 0:
                    time.sleep(self.delay)
                resp = self.session.get(url, timeout=self.timeout, allow_redirects=True)
                visited.add(url)
                if self.verbose:
                    print(f"  [CRAWL] {url} ({resp.status_code})", file=sys.stderr)
            except requests.RequestException:
                continue

            if "text/html" not in resp.headers.get("Content-Type", ""):
                continue

            # Links and forms resolve against the page actually served. A redirect
            # to another host leaves the scope, so that page is not parsed.
            page_url = resp.url if resp.history else url
            if not self._same_origin(urlparse(page_url)):
                if self.verbose:
                    print(f"  [CRAWL] off-origin redirect ignored: {url}", file=sys.stderr)
                continue

            soup = BeautifulSoup(resp.text, "html.parser")

            # Extract links
            for tag in soup.find_all("a", href=True):
                href = tag["href"]
                abs_url = urljoin(page_url, href)
                parsed = urlparse(abs_url)
                # Same-origin only, no fragments
                if self._same_origin(parsed):
                    clean = abs_url.split("#")[0]
                    # v2.1.1: never follow session-terminating URLs (logout etc.).
                    if self._is_logout_url(parsed):
                        if self.verbose and clean not in skipped_logout:
                            skipped_logout.add(clean)
                            print(f"  [CRAWL] skip session-terminating URL: {clean}",
                                  file=sys.stderr)
                        continue
                    if clean not in visited:
                        queue.append((clean, depth + 1))

            # Extract forms
            for form in soup.find_all("form"):
                action = form.get("action", "")
                method = (form.get("method", "get") or "get").upper()
                form_url = urljoin(page_url, action) if action else page_url
                # Forms are submitted with payloads later: never collect one that
                # posts to another host or that would end the scan's session.
                form_target = urlparse(form_url)
                if not self._same_origin(form_target) or self._is_logout_url(form_target):
                    if self.verbose:
                        print(f"  [CRAWL] form skipped (off-origin or logout): {form_url}",
                              file=sys.stderr)
                    continue
                inputs = []
                for inp in form.find_all(["input", "textarea", "select"]):
                    inputs.append({
                        "name": inp.get("name", ""),
                        "type": inp.get("type", "text"),
                        "value": inp.get("value", ""),
                    })
                forms.append({
                    "action": form_url,
                    "method": method,
                    "inputs": inputs,
                    "source_url": url,
                })

        return visited, forms

    def _same_origin(self, parsed) -> bool:
        """True for an http(s) URL on the target's own host and port."""
        return (parsed.scheme in ("http", "https")
                and parsed.netloc.lower() == self._base_host.lower())

    def _is_logout_url(self, parsed) -> bool:
        """True if the URL path, or a query-parameter NAME, denotes a session-terminating
        endpoint. A token appearing only in a parameter VALUE does not match, so links like
        /search?q=logout are still followed."""
        if _LOGOUT_PATTERN.search(parsed.path or ""):
            return True
        if parsed.query:
            for part in parsed.query.split("&"):
                if _LOGOUT_PATTERN.search(part.split("=", 1)[0]):
                    return True
        return False

    def extract_url_params(self, urls: Set[str]) -> List[dict]:
        """
        Extract URLs that have query parameters for parameter-based testing.

        Returns:
            List of {url, param_name, original_value} dicts.
        """
        targets = []
        for url in urls:
            parsed = urlparse(url)
            if parsed.query:
                for param in parsed.query.split("&"):
                    if "=" in param:
                        name, _, value = param.partition("=")
                        targets.append({
                            "url": url,
                            "param_name": name,
                            "original_value": value,
                        })
        return targets
