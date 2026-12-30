"""
Phase 8c tests — the payload-file extensions (docs/AGENTIC_DESIGN.md §L.2).

``utils/payload_loader.load_payload_lines`` and its three consumers:
``broken_access_control`` (data/bac.txt → admin paths), ``broken_auth_scanner``
(data/auth.txt → default credentials, ``MAX_CREDENTIAL_TESTS = 8``) and
``info_disclosure`` (data/paths.txt → sensitive paths). The hardcoded lists
stay authoritative: the data entries are appended, de-duplicated and capped,
a missing/empty data file falls back to the hardcoded list, and the existing
false-positive carve-outs still apply (robots.txt / sitemap.xml; query-only
``?`` rows).
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import requests
import responses as rmock

from modules import broken_access_control as bac_module
from modules import broken_auth_scanner as auth_module
from modules import info_disclosure as info_module
from modules.broken_access_control import BrokenAccessControlScanner
from modules.broken_auth_scanner import BrokenAuthScanner
from modules.info_disclosure import InfoDisclosureScanner
from utils.config import Config
from utils.payload_loader import load_payload_lines


# ── load_payload_lines (pure logic) ─────────────────────────────────────────

def test_load_payload_lines_reads_a_real_data_file():
    lines = load_payload_lines("bac")
    assert lines and "/manage" in lines
    assert all(line and not line.startswith("#") for line in lines)


def test_load_payload_lines_skips_comments_and_blanks_and_dedupes(tmp_path):
    (tmp_path / "demo.txt").write_text("# comment\n\n/a\n/b\n/a\n  /c  \n",
                                       encoding="utf-8")
    assert load_payload_lines("demo", data_dir=tmp_path) == ["/a", "/b", "/c"]
    assert load_payload_lines("demo.txt", data_dir=tmp_path) == ["/a", "/b", "/c"]


def test_load_payload_lines_caps_and_never_raises(tmp_path):
    (tmp_path / "demo.txt").write_text("\n".join(f"/p{i}" for i in range(50)),
                                       encoding="utf-8")
    assert len(load_payload_lines("demo", cap=5, data_dir=tmp_path)) == 5
    assert load_payload_lines("missing", data_dir=tmp_path) == []
    assert load_payload_lines("demo", cap=0, data_dir=tmp_path) == []


# ── broken_access_control: data/bac.txt ─────────────────────────────────────

def test_bac_admin_paths_append_the_data_entries():
    paths = BrokenAccessControlScanner.admin_paths()
    hardcoded = list(BrokenAccessControlScanner.ADMIN_PATHS)
    assert paths[: len(hardcoded)] == hardcoded          # hardcoded list first, unchanged
    added = paths[len(hardcoded):]
    assert set(added) == {"/admin/users", "/admin/config", "/admin/settings",
                          "/admin/panel", "/manage", "/control"}
    assert len(paths) == len(set(paths))                 # no duplicates


def test_bac_admin_paths_skip_query_only_rows_and_duplicates():
    paths = BrokenAccessControlScanner.admin_paths()
    assert not [p for p in paths if p.startswith("?")]   # '?id=1' etc. are not paths
    assert paths.count("/administrator") == 1            # data row duplicates a hardcoded one
    assert paths.count("/dashboard") == 1


def _capped(rows):
    """A stand-in loader that honours the ``cap`` keyword like the real one."""
    def fake(name, cap=200, **kw):
        return list(rows)[:cap]
    return fake


def test_bac_admin_paths_cap_and_empty_file_fallback(monkeypatch):
    monkeypatch.setattr(bac_module, "load_payload_lines",
                        _capped([f"/extra{i}" for i in range(400)]))
    paths = BrokenAccessControlScanner.admin_paths()
    hardcoded = list(BrokenAccessControlScanner.ADMIN_PATHS)
    assert len(paths) == len(hardcoded) + BrokenAccessControlScanner.MAX_EXTRA_PATHS

    monkeypatch.setattr(bac_module, "load_payload_lines", lambda *a, **k: [])
    assert BrokenAccessControlScanner.admin_paths() == hardcoded


def test_bac_forced_browsing_probes_a_data_path():
    class _Resp:
        def __init__(self, url):
            self.status_code = 404
            self.text = "not found"
            self.content = self.text.encode()
            self.headers = {}
            self.url = url

    class _Session:
        def __init__(self):
            self.urls = []

        def get(self, url, **kw):
            self.urls.append(url)
            return _Resp(url)

        def head(self, url, **kw):
            return _Resp(url)

    session = _Session()
    s = BrokenAccessControlScanner(session=session, target_url="http://bac.local",
                                   verbose=False)
    s._check_forced_browsing()
    assert "http://bac.local/manage" in session.urls      # a data/bac.txt entry
    assert len(session.urls) == 1 + len(BrokenAccessControlScanner.admin_paths())


# ── broken_auth_scanner: data/auth.txt ──────────────────────────────────────

def test_auth_default_credentials_append_the_data_pairs():
    creds = BrokenAuthScanner.default_credentials()
    hardcoded = list(BrokenAuthScanner.DEFAULT_CREDENTIALS)
    assert creds[: len(hardcoded)] == hardcoded          # hardcoded list first, unchanged
    assert creds[len(hardcoded):] == [("admin", "123456"), ("admin", "")]


def test_auth_default_credentials_skip_non_pairs_and_duplicates():
    creds = BrokenAuthScanner.default_credentials()
    assert all(isinstance(pair, tuple) and len(pair) == 2 for pair in creds)
    assert len(creds) == len(set(creds))                 # data rows duplicate hardcoded ones
    assert ("admin", "") in creds                        # empty password kept as ""
    assert not [u for u, _p in creds if u == "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0"
                .split(".")[0]]                          # the JWT sample row is skipped


def test_auth_default_credentials_cap_and_empty_file_fallback(monkeypatch):
    monkeypatch.setattr(auth_module, "load_payload_lines",
                        _capped([f"user{i}:pass{i}" for i in range(80)]))
    creds = BrokenAuthScanner.default_credentials()
    added = len(creds) - len(BrokenAuthScanner.DEFAULT_CREDENTIALS)
    assert added == BrokenAuthScanner.MAX_EXTRA_CREDENTIALS

    monkeypatch.setattr(auth_module, "load_payload_lines", lambda *a, **k: [])
    assert BrokenAuthScanner.default_credentials() == list(
        BrokenAuthScanner.DEFAULT_CREDENTIALS)


def test_auth_default_credential_attempts_reach_the_data_pairs(monkeypatch):
    """With the cap raised, the appended data/auth.txt pairs are tried too.

    The default cap is 8 (account-lockout safety), which only reaches the 15
    hardcoded DEFAULT_CREDENTIALS; the data pairs follow them in the merged
    list, so this test raises the configured cap to observe those attempts.
    """
    attempts = []
    cap = 20

    class _Resp:
        status_code = 200
        text = '<form><input type="password" name="pw"></form>'

        def __init__(self, url):
            self.url = url

    monkeypatch.setattr(auth_module, "load_config",
                        lambda *a, **k: Config({"auth": {"max_credential_tests": cap}}))
    scanner = BrokenAuthScanner(session=requests.Session(),
                                target_url="http://auth.local", verbose=False)

    def fake_login(login_url, username, password):
        attempts.append((username, password))
        return _Resp(login_url)

    scanner._login_attempt = fake_login
    scanner._test_default_credentials("http://auth.local/login")

    pairs = attempts[1:]                                  # the first call is the invalid user
    assert ("admin", "123456") in pairs                   # a data/auth.txt pair
    assert ("admin", "") in pairs
    merged = BrokenAuthScanner.default_credentials()
    assert len(pairs) == min(len(merged), cap)            # bounded by the configured cap
    assert scanner.findings == []


def test_auth_attempts_are_bounded_by_max_credential_tests(monkeypatch):
    attempts = []

    class _Resp:
        status_code = 200
        text = '<form><input type="password" name="pw"></form>'

        def __init__(self, url):
            self.url = url

    monkeypatch.setattr(auth_module, "load_payload_lines",
                        _capped([f"user{i}:pass{i}" for i in range(40)]))
    scanner = BrokenAuthScanner(session=requests.Session(),
                                target_url="http://auth.local", verbose=False)
    scanner._login_attempt = lambda url, u, p: (attempts.append((u, p)), _Resp(url))[1]
    scanner._test_default_credentials("http://auth.local/login")
    assert len(attempts) - 1 == BrokenAuthScanner.MAX_CREDENTIAL_TESTS


# ── info_disclosure: data/paths.txt ─────────────────────────────────────────

def test_info_sensitive_paths_append_the_data_entries():
    entries = info_module.sensitive_paths()
    hardcoded = list(info_module.SENSITIVE_PATHS)
    assert entries[: len(hardcoded)] == hardcoded        # hardcoded list first, unchanged
    added = entries[len(hardcoded):]
    assert ("/config.json", "Path from data/paths.txt", "MEDIUM") in added
    assert len({path for path, _d, _s in entries}) == len(entries)


def test_info_sensitive_paths_keep_the_robots_and_sitemap_carve_out():
    paths = [path for path, _d, _s in info_module.sensitive_paths()]
    assert "/robots.txt" not in paths and "/sitemap.xml" not in paths
    assert paths.count("/.env") == 1                     # data row duplicates a hardcoded one


def test_info_sensitive_paths_cap_and_empty_file_fallback(monkeypatch):
    monkeypatch.setattr(info_module, "load_payload_lines",
                        _capped([f"/extra{i}" for i in range(400)]))
    entries = info_module.sensitive_paths()
    assert len(entries) == len(info_module.SENSITIVE_PATHS) + info_module.MAX_EXTRA_PATHS

    monkeypatch.setattr(info_module, "load_payload_lines", lambda *a, **k: [])
    assert info_module.sensitive_paths() == list(info_module.SENSITIVE_PATHS)


@rmock.activate
def test_info_scan_probes_a_data_path_and_reports_it():
    rmock.add(rmock.GET, "http://info.local/config.json", status=200,
              body='{"debug": true, "db_password": "x"}',
              content_type="application/json")
    rmock.add(rmock.GET, re.compile(r"http://info\.local/.*"), status=404,
              body="not found")                          # everything else

    s = InfoDisclosureScanner(session=requests.Session(),
                              target_url="http://info.local", verbose=False)
    s.scan()

    titles = [f["title"] for f in s.findings]
    assert "Sensitive File Exposed: /config.json" in titles
    finding = next(f for f in s.findings if f["title"] == "Sensitive File Exposed: /config.json")
    assert finding["severity"] == "MEDIUM"
    assert "Path from data/paths.txt" in finding["description"]
    assert not [t for t in titles if "/robots.txt" in t or "/sitemap.xml" in t]
    probed = [c.request.url for c in rmock.calls]
    assert "http://info.local/config.json" in probed
    assert "http://info.local/manage" not in probed      # that is a bac path, not an info path
