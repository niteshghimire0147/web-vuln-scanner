"""Phase 5c end-to-end: ``--compliance all`` against the built-in catalogs (§J.6).

Runs a real scan against a loopback target with the three shipped catalogs and
no operator catalog: every framework appears in the compliance block, the
controls are populated, unmapped findings land in findings_without_control,
every framework block carries the "not legal advice" disclaimer, and the
catalog metadata reports version 0.1-proposed plus the recorded effective date.
"""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest

import main

EXPECTED_FRAMEWORKS = ["eu_ai_act", "nist_ai_rmf", "iso_42001"]
EXPECTED_META = {
    "eu_ai_act": ("0.1-proposed", "2024-08-01", "Regulation (EU) 2024/1689"),
    "nist_ai_rmf": ("0.1-proposed", "2023-01-26", "AI RMF 1.0"),
    "iso_42001": ("0.1-proposed", "2023-12-01", "ISO/IEC 42001:2023"),
}
EXPECTED_CONTROLS = {
    "eu_ai_act": ["Art.9", "Art.10", "Art.11", "Art.12", "Art.14", "Art.15", "Art.17"],
    "nist_ai_rmf": ["GV.6", "MP.4", "ME.2", "ME.3", "MG.1.3"],
    "iso_42001": ["6.1.2", "6.1.4", "8.3", "8.4", "9.1", "9.2"],
}


class _App(BaseHTTPRequestHandler):
    PAGE = b"<html><head><title>t</title></head><body><a href='/a'>a</a>hi</body></html>"

    def log_message(self, *_a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(self.PAGE)))
        self.end_headers()
        self.wfile.write(self.PAGE)


@pytest.fixture()
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _App)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_port}"
    finally:
        srv.shutdown()
        srv.server_close()


#: Saved before any test monkeypatches main.build_parser, so _parse keeps working.
_BUILD_PARSER = main.build_parser


def _parse(argv):
    return _BUILD_PARSER().parse_args(argv)


class _ParserStub:
    def __init__(self, args):
        self._args = args

    def parse_args(self, *_a, **_k):
        return self._args

    def error(self, msg):
        raise SystemExit(2)


def _scan_args(server, tmp_path, extra, tag="r"):
    return _parse(["--url", server + "/", "--modules", "headers,crypto",
                   "--threads", "1", "--delay", "0", "--json", "--sarif", "--markdown",
                   "-o", str(tmp_path / tag)] + extra)


def _write_report(server, tmp_path, monkeypatch, extra):
    """Run main() end to end (run-start guard included) and return the JSON."""
    args = _scan_args(server, tmp_path, extra)
    monkeypatch.setattr(main, "build_parser", lambda: _ParserStub(args))
    assert main.main() in (0, 1)
    return json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))


# ── --compliance all, native only (no --agentic, no operator catalog) ────────
def test_all_builtins_native_only(server, tmp_path, monkeypatch):
    report = _write_report(server, tmp_path, monkeypatch, ["--compliance", "all"])
    assert "agentic_usage" not in report

    block = report["compliance"]
    assert "not legal advice" in block["disclaimer"].lower()
    assert [fw["framework"] for fw in block["frameworks"]] == EXPECTED_FRAMEWORKS

    by_name = {fw["framework"]: fw for fw in block["frameworks"]}
    for name in EXPECTED_FRAMEWORKS:
        fw = by_name[name]
        version, effective, source = EXPECTED_META[name]
        assert fw["catalog_version"] == version == "0.1-proposed"
        assert fw["effective_date"] == effective
        assert source in fw["source"]
        assert "not legal advice" in fw["disclaimer"].lower()
        assert fw["evidence_note"], "native-only run has no evidence ids"
        assert [row["control_id"] for row in fw["controls_assessed"]] == \
            EXPECTED_CONTROLS[name]
        assert {row["status"] for row in fw["controls_assessed"]} == {
            "finding", "no_finding"}

    eu = by_name["eu_ai_act"]
    rows = {row["control_id"]: row for row in eu["controls_assessed"]}
    assert rows["Art.15"]["status"] == "finding"
    assert rows["Art.15"]["findings"]
    assert rows["Art.12"]["status"] == "no_finding"          # record-keeping: unmappable
    assert rows["Art.12"]["findings"] == []
    assert eu["findings_without_control"] == []              # EU maps these kinds
    # ISO maps no security-header kind: the header findings fall back to None
    iso = by_name["iso_42001"]
    iso_unmapped = {e["finding_kind"] for e in iso["findings_without_control"]}
    assert iso_unmapped == {"missing_security_header"}
    assert all(e["rationale"].startswith("no direct obligation")
               for e in iso["findings_without_control"])

    # every finding carries refs for all three frameworks (one per mapped
    # control, or a single None ref): a real control id or None, never invented
    assert report["findings"]
    for finding in report["findings"]:
        refs = finding["compliance_refs"]
        # a finding can map to several controls in one framework: the frameworks
        # still appear as contiguous groups in the requested order
        assert list(dict.fromkeys(r["framework"] for r in refs)) == EXPECTED_FRAMEWORKS
        for ref in refs:
            assert ref["control_id"] is None or ref["control_id"] in \
                EXPECTED_CONTROLS[ref["framework"]]
            assert ref["control_id"] is not None or \
                ref["rationale"].startswith("no direct obligation")


def test_all_builtins_metadata_travels_in_sarif_html_and_markdown(
        server, tmp_path, monkeypatch):
    _write_report(server, tmp_path, monkeypatch, ["--compliance", "all"])
    sarif = json.loads((tmp_path / "r.sarif").read_text(encoding="utf-8"))
    props = sarif["runs"][0]["properties"]
    assert [entry["framework"] for entry in props["compliance_catalog"]] == \
        EXPECTED_FRAMEWORKS
    catalog = {entry["framework"]: entry for entry in props["compliance_catalog"]}
    for name, (version, effective, source) in EXPECTED_META.items():
        assert catalog[name]["catalog_version"] == version
        assert catalog[name]["effective_date"] == effective
        assert source in catalog[name]["source"]
    assert props["compliance"]["disclaimer"] == \
        props["compliance"]["frameworks"][0]["disclaimer"]

    markdown = (tmp_path / "r.md").read_text(encoding="utf-8")
    html = (tmp_path / "r.html").read_text(encoding="utf-8")
    for name, (version, effective, _source) in EXPECTED_META.items():
        assert f"### {name} — catalog {version} (effective {effective})" in markdown
        assert name in html and version in html and effective in html
    assert "not legal advice" in markdown.lower() and "not legal advice" in html.lower()


def test_named_builtin_works_without_any_operator_catalog(server, tmp_path, monkeypatch):
    report = _write_report(server, tmp_path, monkeypatch,
                           ["--compliance", "eu_ai_act"])
    frameworks = report["compliance"]["frameworks"]
    assert [fw["framework"] for fw in frameworks] == ["eu_ai_act"]
    assert [r["framework"] for r in report["findings"][0]["compliance_refs"]] == [
        "eu_ai_act"]


def test_all_builtins_do_not_change_the_exit_code(server, tmp_path, monkeypatch):
    def run(extra, tag):
        args = _scan_args(server, tmp_path, extra, tag=tag)
        monkeypatch.setattr(main, "build_parser", lambda: _ParserStub(args))
        return main.main()

    assert run([], "off") == run(["--compliance", "all"], "on")


# ── --compliance all with the agentic plane on ───────────────────────────────
def test_all_builtins_with_agentic(server, tmp_path, monkeypatch):
    args = _scan_args(server, tmp_path, ["--agentic", "--compliance", "all"])
    args.modules = ["headers", "crypto"]                # run_scan takes the resolved list
    args._compliance_frameworks, args._compliance_catalog_paths = \
        main._compliance_frameworks(args)
    assert args._compliance_frameworks == EXPECTED_FRAMEWORKS
    assert args._compliance_catalog_paths == []

    evidence_id = "ev-000001-0123456789abcdef"
    agentic_findings = [
        {"type": "server_banner", "title": "Server banner disclosed: TestServer/1.0",
         "url": server + "/", "endpoint": server + "/", "severity": "LOW",
         "cwe_id": "CWE-200", "module": "server_analysis", "source": "agentic",
         "verification_status": "suspected", "parameter": "",
         "evidence_ref": evidence_id},
        {"type": "subdomain_discovery", "title": "Subdomain discovered: api.example.test",
         "url": "https://api.example.test/", "endpoint": "https://api.example.test/",
         "severity": "INFORMATIONAL", "module": "subdomains", "source": "agentic",
         "verification_status": "suspected", "parameter": "",
         "evidence_ref": "ev-000002-fedcba9876543210"},
    ]
    usage = {"llm_calls": 0, "total_tokens": 0, "stop_reason": "completed"}
    monkeypatch.setattr(main, "_run_agentic_plane", lambda *a, **k: SimpleNamespace(
        findings=agentic_findings, agentic_usage=usage))
    assert main.run_scan(args) in (0, 1)

    report = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    assert report["agentic_usage"] == usage
    block = report["compliance"]
    assert [fw["framework"] for fw in block["frameworks"]] == EXPECTED_FRAMEWORKS
    for fw in block["frameworks"]:
        assert "evidence_note" not in fw                     # evidence ids exist now
        assert "not legal advice" in fw["disclaimer"].lower()
        collected = {eid for row in fw["controls_assessed"]
                     for eid in row["evidence_collected"]}
        assert evidence_id in collected
        kinds = {e["finding_kind"] for e in fw["findings_without_control"]}
        assert "subdomain_discovery" in kinds               # unmapped in all three
        assert all(e["rationale"].startswith("no direct obligation")
                   for e in fw["findings_without_control"])

    subdomain = [f for f in report["findings"]
                 if f.get("type") == "subdomain_discovery"][0]
    assert [r["control_id"] for r in subdomain["compliance_refs"]] == [None, None, None]
    banner = [f for f in report["findings"] if f.get("type") == "server_banner"][0]
    assert [r["control_id"] for r in banner["compliance_refs"]] == [
        "Art.15", "ME.2", "8.4"]
