"""SQLi UNION SELECT DB-metadata proof tests (Phase 12, §M.6).

After an error-based SQLi candidate the module sends the bounded UNION SELECT
metadata probes (``UNION_PROBES``) and records ONLY the DB engine + version
string (``db_version`` + ``proof = "union_select_metadata"``). No schema, no
table and no user data is extracted; the finding stays ``suspected``.
All HTTP is mocked with ``responses``.
"""
import json
import os
import sys
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import requests
import responses as rmock

from modules.sql_injection import (UNION_PROBES, SQLiScanner, match_db_version)

TARGET = "http://sqli.local"
SEARCH = f"{TARGET}/search"
MYSQL_ERR = ("You have an error in your SQL syntax; check the manual that corresponds to "
             "your MySQL server version near 'x''' at line 1")


def make_scanner(custom_payloads=None):
    return SQLiScanner(session=requests.Session(), target_url=TARGET, verbose=False,
                       custom_payloads=custom_payloads)


def _q(request):
    return (parse_qs(urlsplit(request.url).query, keep_blank_values=True).get("q") or [""])[0]


def _callback(version_body, *, only=None, status=200):
    """SQL error for the detection payload; *version_body* for the UNION probes."""
    def cb(request):
        value = _q(request)
        if "UNION SELECT" in value:
            if only is not None and only not in value:
                return (200, {"Content-Type": "text/html"}, "<p>no rows</p>")
            return (status, {"Content-Type": "text/html"}, version_body)
        return (500, {"Content-Type": "text/html"}, MYSQL_ERR)
    return cb


def _scan(callback):
    rmock.add_callback(rmock.GET, SEARCH, callback=callback)
    scanner = make_scanner(custom_payloads=["'"])
    return scanner.scan_url_params([{"url": f"{SEARCH}?q=test", "param_name": "q"}])


# ── Frozen DB version markers (pure logic) ────────────────────────────────────

def test_match_db_version_recognises_the_five_engines():
    assert match_db_version("<p>MySQL 8.0.35</p>") == ("MySQL/MariaDB", "8.0.35")
    assert match_db_version("<p>10.6.12-MariaDB-0ubuntu0.22.04.1</p>") == (
        "MySQL/MariaDB", "10.6.12")
    assert match_db_version("<p>PostgreSQL 15.4 on x86_64-pc-linux-gnu</p>") == (
        "PostgreSQL", "15.4")
    assert match_db_version("<p>@@version &#8594; Microsoft SQL Server 2019 (RTM)</p>") == (
        "MSSQL", "2019")
    assert match_db_version(
        "<p>Oracle Database 19c Enterprise Edition Release 19.0.0.0.0 - Production</p>") == (
        "Oracle", "19.0.0.0.0")
    assert match_db_version("<p>SQLite version 3.39.2</p>") == ("SQLite", "3.39.2")


def test_match_db_version_refuses_a_engine_name_without_a_version():
    assert match_db_version("<p>MySQL server error: access denied</p>") is None
    assert match_db_version("<p>Oracle error</p>") is None
    assert match_db_version("") is None and match_db_version(None) is None


def test_match_db_version_refuses_a_reflected_union_payload():
    for payload in UNION_PROBES:
        assert match_db_version(f"<p>you said: {payload}</p>") is None


# ── Detection + proof enrichment ──────────────────────────────────────────────

@rmock.activate
def test_mysql_union_proof_sets_db_version_and_keeps_suspected():
    findings = _scan(_callback("<pre>MySQL 8.0.35</pre>"))
    assert len(findings) == 1
    f = findings[0]
    assert f["proof"] == "union_select_metadata"
    assert f["db_version"] == {"engine": "MySQL/MariaDB", "version": "8.0.35"}
    assert f["cwe_id"] == "CWE-89" and f["severity"] == "CRITICAL"
    assert f["verification_status"] in ("suspected", "unverified")
    assert f["verification_status"] != "confirmed"
    json.dumps(f)


@rmock.activate
def test_postgresql_union_proof_is_recognised():
    findings = _scan(_callback("<pre>PostgreSQL 15.4 on x86_64-pc-linux-gnu</pre>"))
    assert findings[0]["proof"] == "union_select_metadata"
    assert findings[0]["db_version"] == {"engine": "PostgreSQL", "version": "15.4"}


@rmock.activate
def test_mssql_union_proof_is_recognised():
    findings = _scan(_callback("<p>@@version: Microsoft SQL Server 2019 (RTM)</p>",
                               only="@@version"))
    assert findings[0]["proof"] == "union_select_metadata"
    assert findings[0]["db_version"] == {"engine": "MSSQL", "version": "2019"}


@rmock.activate
def test_oracle_union_proof_is_recognised():
    banner = "<p>Oracle Database 19c Enterprise Edition Release 19.0.0.0.0 - Production</p>"
    findings = _scan(_callback(banner, only="v$version"))
    assert findings[0]["db_version"] == {"engine": "Oracle", "version": "19.0.0.0.0"}


@rmock.activate
def test_sqlite_union_proof_is_recognised():
    findings = _scan(_callback("<p>SQLite version 3.39.2</p>", only="sqlite_version"))
    assert findings[0]["db_version"] == {"engine": "SQLite", "version": "3.39.2"}


# ── Negative cases (no proof — the detection finding is unchanged) ────────────

@rmock.activate
def test_engine_name_without_a_version_string_yields_no_proof():
    findings = _scan(_callback("<p>MySQL server said no</p>"))
    assert len(findings) == 1
    assert "proof" not in findings[0] and "db_version" not in findings[0]


@rmock.activate
def test_union_response_without_a_db_marker_yields_no_proof():
    findings = _scan(_callback("<p>no rows matched</p>"))
    assert "proof" not in findings[0] and "db_version" not in findings[0]


@rmock.activate
def test_union_response_on_an_error_status_yields_no_proof():
    findings = _scan(_callback("<p>MySQL 8.0.35</p>", status=500))
    assert "proof" not in findings[0]


@rmock.activate
def test_reflected_union_payload_yields_no_proof():
    findings = _scan(_callback("<p>you said: ' UNION SELECT 1,version(),3-- </p>"))
    assert "proof" not in findings[0]


# ── Bounds: DB metadata only — no schema, no table, no user data ──────────────

@rmock.activate
def test_only_db_metadata_is_recorded_never_user_data():
    body = ("<table><tr><td>1</td><td>MySQL 8.0.35</td>"
            "<td>alice@example.test</td></tr></table>")
    findings = _scan(_callback(body))
    f = findings[0]
    assert f["db_version"] == {"engine": "MySQL/MariaDB", "version": "8.0.35"}
    assert set(f["db_version"]) == {"engine", "version"}
    assert "alice@example.test" not in f["evidence"]
    for key in ("tables", "columns", "rows", "schema", "dump", "proof_payload"):
        assert key not in f
    assert f["proof"] == "union_select_metadata"


def test_apply_union_proof_sends_the_bounded_probes_and_stops_on_a_match():
    seen = []

    class _Resp:
        status_code = 200
        headers = {}
        text = "<p>MySQL 8.0.35</p>"

    def send(value):
        seen.append(value)
        return _Resp()

    scanner = make_scanner()
    finding = {"payload": "'", "payload_sent": "'", "verification_status": "suspected"}
    scanner._apply_union_proof(finding, send)
    assert seen == [UNION_PROBES[0]]            # bounded: stops at the first match
    assert finding["proof"] == "union_select_metadata"
    assert finding["verification_status"] == "suspected"
    assert finding["db_version"] == {"engine": "MySQL/MariaDB", "version": "8.0.35"}


def test_apply_union_proof_leaves_the_finding_untouched_when_no_probe_matches():
    class _Resp:
        status_code = 200
        headers = {}
        text = "<p>no rows</p>"

    scanner = make_scanner()
    finding = {"payload": "'", "verification_status": "suspected"}
    calls = []
    scanner._apply_union_proof(finding, lambda v: calls.append(v) or _Resp())
    assert len(calls) == len(UNION_PROBES)      # bounded probe list
    assert finding == {"payload": "'", "verification_status": "suspected"}
