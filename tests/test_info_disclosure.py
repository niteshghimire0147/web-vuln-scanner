"""
Tests for modules/info_disclosure.py — baseline fingerprinting and content validation.
"""
import re
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import responses as resp_mock
import requests
from modules.info_disclosure import (
    InfoDisclosureScanner,
    sensitive_paths,
    EXTRA_PATH_EXCLUSIONS,
)

TARGET = "http://testapp.local"
PROBE  = TARGET + "/this-path-does-not-exist-8f3a2b1c"
ANY    = re.compile(r"http://testapp\.local/.*")


def make_scanner():
    return InfoDisclosureScanner(session=requests.Session(), target_url=TARGET, verbose=False)


def _add_catchall_404():
    """Register a catch-all that returns 404 for every unregistered URL."""
    resp_mock.add(resp_mock.GET, ANY, body="", status=404)


# ── Baseline fingerprinting ────────────────────────────────────────────────────

@resp_mock.activate
def test_spa_catchall_suppressed():
    """SPA returning identical HTML for every URL must produce no file findings."""
    spa_html = "<html><body><div id='app'></div></body></html>"
    resp_mock.add(resp_mock.GET, ANY, body=spa_html, status=200)

    scanner = make_scanner()
    findings = scanner.scan()
    file_findings = [f for f in findings if "Sensitive File Exposed" in f["title"]]
    assert file_findings == [], f"Got: {[f['title'] for f in file_findings]}"


@resp_mock.activate
def test_real_env_file_detected():
    """A genuine .env file with KEY=VALUE content must be flagged CRITICAL."""
    baseline_body = "<html>404 Not Found</html>"
    env_body = "DATABASE_URL=postgres://user:pass@localhost/db\nSECRET_KEY=abc123\n"

    resp_mock.add(resp_mock.GET, PROBE, body=baseline_body, status=200)
    resp_mock.add(resp_mock.GET, TARGET + "/.env", body=env_body, status=200)
    _add_catchall_404()

    scanner = make_scanner()
    findings = scanner.scan()
    env_findings = [f for f in findings if "/.env" in f["title"]
                    and "Access Restricted" not in f["title"]]
    assert len(env_findings) == 1
    assert env_findings[0]["severity"] == "CRITICAL"
    assert "content validated" in env_findings[0]["evidence"]


@resp_mock.activate
def test_real_git_config_detected():
    """A real .git/config with [core] must be flagged HIGH."""
    baseline_body = "<html>Not found</html>"
    git_body = "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n"

    resp_mock.add(resp_mock.GET, PROBE, body=baseline_body, status=200)
    resp_mock.add(resp_mock.GET, TARGET + "/.git/config", body=git_body, status=200)
    _add_catchall_404()

    scanner = make_scanner()
    findings = scanner.scan()
    git_findings = [f for f in findings if "/.git/config" in f["title"]
                    and "Access Restricted" not in f["title"]]
    assert len(git_findings) == 1
    assert git_findings[0]["severity"] == "HIGH"


@resp_mock.activate
def test_sql_dump_detected():
    """A real SQL dump must be flagged CRITICAL."""
    baseline_body = "<html>Page not found</html>"
    sql_body = "-- MySQL dump\nCREATE TABLE users (id INT);\nINSERT INTO users VALUES (1);\n"

    resp_mock.add(resp_mock.GET, PROBE, body=baseline_body, status=200)
    resp_mock.add(resp_mock.GET, TARGET + "/db.sql", body=sql_body, status=200)
    _add_catchall_404()

    scanner = make_scanner()
    findings = scanner.scan()
    sql_findings = [f for f in findings if "/db.sql" in f["title"]
                    and "Access Restricted" not in f["title"]]
    assert len(sql_findings) == 1
    assert sql_findings[0]["severity"] == "CRITICAL"


@resp_mock.activate
def test_env_body_without_key_value_suppressed():
    """Response on /.env that doesn't contain KEY=VALUE must be suppressed."""
    baseline_body = "<html>404</html>"
    fake_env = "<html><body>Welcome to my site</body></html>"

    resp_mock.add(resp_mock.GET, PROBE, body=baseline_body, status=200)
    resp_mock.add(resp_mock.GET, TARGET + "/.env", body=fake_env, status=200)
    _add_catchall_404()

    scanner = make_scanner()
    findings = scanner.scan()
    env_findings = [f for f in findings if "Sensitive File Exposed" in f["title"]
                    and "/.env" in f["title"]]
    assert env_findings == []


# ── Binary file content-type validation ───────────────────────────────────────

@resp_mock.activate
def test_html_content_type_for_zip_suppressed():
    """HTML body on /backup.zip (text/html Content-Type) must be skipped."""
    baseline_body = "<html>404</html>"
    different_html = "<html><body>Something completely different here</body></html>"

    resp_mock.add(resp_mock.GET, PROBE, body=baseline_body, status=200)
    resp_mock.add(resp_mock.GET, TARGET + "/backup.zip",
                  body=different_html,
                  headers={"Content-Type": "text/html"}, status=200)
    _add_catchall_404()

    scanner = make_scanner()
    findings = scanner.scan()
    zip_findings = [f for f in findings if "/backup.zip" in f["title"]
                    and "Sensitive File Exposed" in f["title"]]
    assert zip_findings == []


@resp_mock.activate
def test_zip_content_type_detected():
    """application/zip Content-Type on /backup.zip must be flagged CRITICAL."""
    baseline_body = "<html>404</html>"

    resp_mock.add(resp_mock.GET, PROBE, body=baseline_body, status=200)
    resp_mock.add(resp_mock.GET, TARGET + "/backup.zip",
                  body=b"PK\x03\x04binary",
                  headers={"Content-Type": "application/zip"}, status=200)
    _add_catchall_404()

    scanner = make_scanner()
    findings = scanner.scan()
    zip_findings = [f for f in findings if "/backup.zip" in f["title"]
                    and "Sensitive File Exposed" in f["title"]]
    assert len(zip_findings) == 1
    assert zip_findings[0]["severity"] == "CRITICAL"


# ── Near-identical size suppression ───────────────────────────────────────────

@resp_mock.activate
def test_near_identical_size_suppressed():
    """Response within 2% of baseline size is treated as a baseline match."""
    baseline_body = "A" * 1000
    # Same size, different chars — within 2% threshold, no KEY=VALUE content
    near_match = "B" * 1000

    resp_mock.add(resp_mock.GET, PROBE, body=baseline_body, status=200)
    resp_mock.add(resp_mock.GET, TARGET + "/.env", body=near_match, status=200)
    _add_catchall_404()

    scanner = make_scanner()
    findings = scanner.scan()
    env_findings = [f for f in findings if "Sensitive File Exposed" in f["title"]
                    and "/.env" in f["title"]]
    assert env_findings == []


# ── 403 handling ──────────────────────────────────────────────────────────────

@resp_mock.activate
def test_403_on_critical_path_flagged_low():
    """HTTP 403 on a CRITICAL path must produce a LOW severity finding."""
    resp_mock.add(resp_mock.GET, PROBE, body="<html>404</html>", status=200)
    resp_mock.add(resp_mock.GET, TARGET + "/.env", body="Forbidden", status=403)
    _add_catchall_404()

    scanner = make_scanner()
    findings = scanner.scan()
    forbidden = [f for f in findings if "Access Restricted" in f["title"] and "/.env" in f["title"]]
    assert len(forbidden) == 1
    assert forbidden[0]["severity"] == "LOW"


@resp_mock.activate
def test_403_on_low_severity_path_not_flagged():
    """HTTP 403 on a LOW-severity path (/.gitignore) must NOT produce a finding."""
    resp_mock.add(resp_mock.GET, PROBE, body="<html>404</html>", status=200)
    resp_mock.add(resp_mock.GET, TARGET + "/.gitignore", body="Forbidden", status=403)
    _add_catchall_404()

    scanner = make_scanner()
    findings = scanner.scan()
    git_forbidden = [f for f in findings if "/.gitignore" in f["title"]]
    assert git_forbidden == []


# ── Verbose error detection ────────────────────────────────────────────────────

@resp_mock.activate
def test_python_traceback_detected():
    """Python traceback in error response must be flagged MEDIUM."""
    tb_body = "Traceback (most recent call last):\n  File app.py, line 42, in view\nKeyError: 'x'"

    resp_mock.add(resp_mock.GET, PROBE, body="<html>404</html>", status=200)
    # All probes including the verbose-error test URLs return the traceback
    resp_mock.add(resp_mock.GET, ANY, body=tb_body, status=500)

    scanner = make_scanner()
    findings = scanner.scan()
    tb_findings = [f for f in findings if "Python stack trace" in f["title"]]
    assert len(tb_findings) >= 1
    assert tb_findings[0]["severity"] == "MEDIUM"


# ── Precision regressions (from a real scan of a Laravel site) ─────────────────

APACHE_403 = ("<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\"><html><head>"
              "<title>403 Forbidden</title></head><body><h1>Forbidden</h1></body></html>")


@resp_mock.activate
def test_blanket_403_on_extension_is_suppressed():
    """Every *.zip / *.sql / *.yml is denied, existing or not: no 'exists' finding."""
    denied = re.compile(r"^/(?:[^/]*\.(?:zip|gz|sql|ya?ml)|\.git/.*)$")

    def route(request):
        path = request.path_url.split("?")[0]
        if denied.match(path):
            return 403, {}, APACHE_403
        return 404, {}, "<html>404</html>"

    resp_mock.add_callback(resp_mock.GET, ANY, callback=route)

    findings = make_scanner().scan()
    restricted = [f["title"] for f in findings if "Access Restricted" in f["title"]]
    assert restricted == []


@resp_mock.activate
def test_specific_403_still_reported_with_canary_evidence():
    """/.env is 403 while a random dotfile is 404 → keep the LOW finding."""
    resp_mock.add(resp_mock.GET, PROBE, body="<html>404</html>", status=404)
    resp_mock.add(resp_mock.GET, TARGET + "/.env", body=APACHE_403, status=403)
    _add_catchall_404()

    findings = make_scanner().scan()
    env = [f for f in findings if "Access Restricted" in f["title"] and f["title"].endswith("/.env")]
    assert len(env) == 1
    assert "random sibling" in env[0]["evidence"] and "404" in env[0]["evidence"]


@resp_mock.activate
def test_ui_text_starting_with_warning_is_not_php_warning():
    page = ('<html><div class="modal"><p>Warning: You cannot undo this action</p>'
            "<p>mysql_ is not mentioned as a call here</p><p>ORA- prefix only</p></div></html>")
    resp_mock.add(resp_mock.GET, ANY, body=page, status=404)
    findings = make_scanner().scan()
    assert [f for f in findings if "Verbose Error" in f["title"]] == []


@resp_mock.activate
def test_real_php_warning_detected():
    page = ("<br />\n<b>Warning</b>:  Undefined variable $x in <b>/var/www/html/index.php</b>"
            " on line <b>12</b><br />")
    resp_mock.add(resp_mock.GET, ANY, body=page, status=200)
    findings = make_scanner().scan()
    assert any(f["title"] == "Verbose Error Message: PHP warning" for f in findings)


@resp_mock.activate
def test_robots_and_sitemap_are_not_sensitive_files():
    robots = ("User-agent: *\nDisallow: /cart\nDisallow: /checkout\nDisallow: /admin\n"
              "Disallow: /daraz-webhook\nSitemap: https://testapp.local/sitemap.xml\n")
    resp_mock.add(resp_mock.GET, TARGET + "/robots.txt", body=robots, status=200,
                  headers={"Content-Type": "text/plain"})
    resp_mock.add(resp_mock.GET, TARGET + "/sitemap.xml", status=200,
                  body='<?xml version="1.0"?><urlset></urlset>',
                  headers={"Content-Type": "application/xml"})
    _add_catchall_404()

    findings = make_scanner().scan()
    assert not [f for f in findings if "Sensitive File Exposed" in f["title"]]
    robots_f = [f for f in findings if "robots.txt" in f["title"]]
    assert len(robots_f) == 1
    assert robots_f[0]["severity"] == "INFORMATIONAL"
    assert "/admin" in robots_f[0]["evidence"] and "/daraz-webhook" in robots_f[0]["evidence"]
    assert "/cart" not in robots_f[0]["evidence"]


@resp_mock.activate
def test_robots_without_sensitive_paths_not_reported():
    resp_mock.add(resp_mock.GET, TARGET + "/robots.txt", status=200,
                  body="User-agent: *\nDisallow: /cart\n", headers={"Content-Type": "text/plain"})
    _add_catchall_404()
    assert not [f for f in make_scanner().scan() if "robots" in f["title"]]


def test_well_known_security_txt_is_excluded_by_design():
    """/.well-known/security.txt is public by design (RFC 9116), so it is
    excluded and never appended as a data/paths.txt 'sensitive file'."""
    assert "/.well-known/security.txt" in EXTRA_PATH_EXCLUSIONS
    assert "/.well-known/security.txt" not in {p for p, _d, _s in sensitive_paths()}


@resp_mock.activate
def test_well_known_security_txt_is_not_a_sensitive_file():
    """Serving a real security.txt at 200 must produce no 'Sensitive File
    Exposed' finding for it (regression: it was reported as MEDIUM)."""
    body = ("Contact: mailto:security@example.com\n"
            "Expires: 2030-01-01T00:00:00.000Z\n")
    resp_mock.add(resp_mock.GET, TARGET + "/.well-known/security.txt",
                  body=body, status=200, headers={"Content-Type": "text/plain"})
    _add_catchall_404()

    findings = make_scanner().scan()
    flagged = [f for f in findings
               if "Sensitive File Exposed" in f.get("title", "") and "security.txt" in str(f)]
    assert flagged == [], flagged
