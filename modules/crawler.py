"""
crawler.py — Web crawler that extracts URLs and HTML forms from a target site.

Used by scanner modules to build a list of endpoints and form inputs to test.

Phase 12c (§M.9) — bounded passive discovery sources. After the page crawl the
crawler adds candidate endpoints from: ``robots.txt`` Disallow lines (max 20),
``sitemap.xml`` ``<loc>`` entries (max 50), JS bundle path hints ``/api/ /v1/
/v2/ /rest/ /graphql`` (max 30, at most 8 bundles fetched), HTML comments
(max 20), ``Link`` response headers (max 10) and 404 error-page path mentions
(max 10); numeric path segments (``/123``) are recorded as ``/{id}`` patterns
(max 20). Every discovery request goes through the crawler's ``session``, which
main.py wraps with ``core.rate_limit_manager.guard_session`` — so the
RateLimitManager / network monitor govern them like every other request. No
source crawls recursively: one fetch per source, hard caps on candidates.
"""
import re
import sys
import time
from typing import Dict, List, Set, Tuple
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup, Comment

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

# ── Phase 12c (§M.9): bounded discovery sources ──────────────────────────────

#: Hard caps per discovery source — no source crawls recursively.
MAX_ROBOTS_PATHS = 20
MAX_SITEMAP_URLS = 50
MAX_JS_BUNDLES = 8
MAX_JS_URLS = 30
MAX_JS_CHARS = 200_000
MAX_COMMENT_PATHS = 20
MAX_LINK_HEADER_URLS = 10
MAX_ERROR_PAGE_REFS = 10
MAX_NUMERIC_PATTERNS = 20
MAX_HIDDEN_PARAMS = 40
MAX_CANDIDATE_PARAMS = 64

#: Common parameter names offered as candidate parameters even when no form mentions them.
COMMON_PARAMS: Tuple[str, ...] = (
    "id", "file", "path", "name", "search", "query", "url", "redirect", "next",
    "cmd", "exec", "debug", "test", "user", "admin", "token", "key",
)

#: Discovery sources recorded by :meth:`WebCrawler.discovery`.
DISCOVERY_SOURCES: Tuple[str, ...] = (
    "robots", "sitemap", "js", "comments", "link_header", "error_page_refs",
    "numeric_patterns",
)

#: Endpoint path hints inside fetched JS text: a quoted string starting with /api, /v1,
#: /v2, /rest or /graphql (optional sub-path).
_JS_PATH_RE = re.compile(
    r"""["'`](/?(?:api|v1|v2|rest|graphql)(?:/[A-Za-z0-9._\-{}/:]*)?)["'`)]""", re.I)
#: An HTML comment body.
_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)
#: A path-like token inside a comment / error-page body.
_PATH_TOKEN_RE = re.compile(r"""(?<![\w.-])(/[A-Za-z0-9_\-][A-Za-z0-9_\-./]*)""")
#: One ``<url>`` target inside a ``Link`` response header.
_LINK_URL_RE = re.compile(r"<([^>]+)>")
#: One ``<loc>`` entry of a sitemap.
_SITEMAP_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)
#: A numeric path segment (``/123`` → ``/{id}`` pattern candidate).
_NUMERIC_SEGMENT_RE = re.compile(r"/\d+(?=/|$)")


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
        discover: bool = True,
    ):
        self.base_url = base_url.rstrip("/")
        self.session = session
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.timeout = timeout
        self.delay = delay
        self.verbose = verbose
        self.discover = bool(discover)
        self._base_host = urlparse(base_url).netloc
        self._reset_discovery()

    def _reset_discovery(self) -> None:
        """Fresh per-crawl discovery state (candidates, raw material, hidden field names)."""
        self._candidates: Dict[str, List[str]] = {key: [] for key in DISCOVERY_SOURCES}
        self._candidate_seen: Set[str] = set()
        self._hidden_params: List[str] = []
        self._comments_raw: List[Tuple[str, str]] = []
        self._links_raw: List[Tuple[str, str]] = []
        self._error_raw: List[Tuple[str, str]] = []
        self._script_srcs: List[str] = []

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
        self._reset_discovery()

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

            # §M.9 discovery material from the response itself (bounded raw capture):
            # the Link header on any response, and the body of a 404 error page.
            link_header = resp.headers.get("Link") if getattr(resp, "headers", None) else None
            if link_header and len(self._links_raw) < MAX_LINK_HEADER_URLS:
                self._links_raw.append((url, str(link_header)))
            if resp.status_code == 404 and len(self._error_raw) < MAX_ERROR_PAGE_REFS:
                self._error_raw.append((url, (resp.text or "")[:MAX_JS_CHARS]))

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

            # §M.9: HTML comments (candidate paths) and same-origin <script src> bundles.
            for comment in soup.find_all(string=lambda s: isinstance(s, Comment)):
                if len(self._comments_raw) < MAX_COMMENT_PATHS:
                    self._comments_raw.append((page_url, str(comment)))
            for script in soup.find_all("script", src=True):
                src = urljoin(page_url, script.get("src") or "")
                if (src and self._same_origin(urlparse(src))
                        and src not in self._script_srcs
                        and len(self._script_srcs) < MAX_JS_BUNDLES):
                    self._script_srcs.append(src)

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
                    name = inp.get("name", "")
                    itype = inp.get("type", "text")
                    # §M.9: hidden field names become candidate parameters.
                    if (name and str(itype).lower() == "hidden"
                            and name not in self._hidden_params
                            and len(self._hidden_params) < MAX_HIDDEN_PARAMS):
                        self._hidden_params.append(name)
                    inputs.append({
                        "name": name,
                        "type": itype,
                        "value": inp.get("value", ""),
                    })
                forms.append({
                    "action": form_url,
                    "method": method,
                    "inputs": inputs,
                    "source_url": url,
                })

        if self.discover:
            self._discover(visited)
            for key in DISCOVERY_SOURCES:
                if key != "numeric_patterns":      # patterns are not fetchable URLs
                    visited.update(self._candidates[key])
        return visited, forms

    # ── §M.9 discovery sources (bounded; every fetch through self.session) ────

    def discovery(self) -> Dict[str, List[str]]:
        """Per-source candidates of the last :meth:`crawl` (copies, already bounded)."""
        return {key: list(self._candidates[key]) for key in DISCOVERY_SOURCES}

    def candidate_params(self) -> List[str]:
        """Candidate parameter names: hidden form fields first, then :data:`COMMON_PARAMS`."""
        names: List[str] = list(dict.fromkeys([*self._hidden_params, *COMMON_PARAMS]))
        return names[:MAX_CANDIDATE_PARAMS]

    def _fetch_text(self, url: str) -> str:
        """One bounded GET through the crawler's session (rate-limit guarded); '' on failure."""
        try:
            if self.delay > 0:
                time.sleep(self.delay)
            resp = self.session.get(url, timeout=self.timeout, allow_redirects=True)
        except requests.RequestException:
            return ""
        if resp is None or getattr(resp, "status_code", 500) != 200:
            return ""
        return (resp.text or "")[:MAX_JS_CHARS]

    def _add_candidate(self, source: str, url: str, *, limit: int,
                       exclude: Set[str]) -> bool:
        """Add one candidate URL when new, same-origin, non-logout and under *limit*."""
        if not url or len(self._candidates[source]) >= limit:
            return False
        clean = str(url).split("#")[0]
        parsed = urlparse(clean)
        if not self._same_origin(parsed) or self._is_logout_url(parsed):
            return False
        if clean in exclude or clean in self._candidate_seen:
            return False
        self._candidate_seen.add(clean)
        self._candidates[source].append(clean)
        return True

    def _discover(self, visited: Set[str]) -> None:
        """Run every bounded discovery source once (robots → sitemap → page-derived)."""
        base = self.base_url + "/"
        robots_text = self._fetch_text(urljoin(base, "robots.txt"))
        sitemap_url = urljoin(base, "sitemap.xml")
        for line in robots_text.splitlines():
            key, _sep, value = line.partition(":")
            key, value = key.strip().lower(), value.strip()
            if key == "disallow" and value and "*" not in value and "$" not in value:
                self._add_candidate("robots", urljoin(base, value.lstrip("/")),
                                    limit=MAX_ROBOTS_PATHS, exclude=visited)
            elif key == "sitemap" and value and self._same_origin(urlparse(value)):
                sitemap_url = value
        sitemap_text = self._fetch_text(sitemap_url)
        for loc in _SITEMAP_LOC_RE.findall(sitemap_text):
            self._add_candidate("sitemap", loc, limit=MAX_SITEMAP_URLS, exclude=visited)
        for page_url, body in self._comments_raw:
            for token in _PATH_TOKEN_RE.findall(body):
                self._add_candidate("comments", urljoin(page_url, token),
                                    limit=MAX_COMMENT_PATHS, exclude=visited)
        for page_url, header in self._links_raw:
            for target in _LINK_URL_RE.findall(header):
                self._add_candidate("link_header", urljoin(page_url, target),
                                    limit=MAX_LINK_HEADER_URLS, exclude=visited)
        for src in self._script_srcs[:MAX_JS_BUNDLES]:
            for path in _JS_PATH_RE.findall(self._fetch_text(src)):
                self._add_candidate("js", urljoin(base, path.lstrip("/")),
                                    limit=MAX_JS_URLS, exclude=visited)
        for url, body in self._error_raw:
            for token in _PATH_TOKEN_RE.findall(body):
                self._add_candidate("error_page_refs", urljoin(url, token),
                                    limit=MAX_ERROR_PAGE_REFS, exclude=visited)
        known = list(visited) + [u for key in DISCOVERY_SOURCES if key != "numeric_patterns"
                                 for u in self._candidates[key]]
        seen_patterns: Set[str] = set()
        for url in known:
            if len(self._candidates["numeric_patterns"]) >= MAX_NUMERIC_PATTERNS:
                break
            if _NUMERIC_SEGMENT_RE.search(urlparse(url).path or ""):
                pattern = _NUMERIC_SEGMENT_RE.sub("/{id}", url)
                if pattern not in seen_patterns:
                    seen_patterns.add(pattern)
                    self._candidates["numeric_patterns"].append(pattern)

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
