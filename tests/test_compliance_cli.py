"""Phase 5b tests: --compliance / --compliance-catalog / config.yaml wiring (§J.5).

Run-start validation (exit 2 for an unknown framework, a malformed catalog or
"all" with no catalog loaded), the config/CLI catalog precedence, and the two
end-to-end paths: compliance with --agentic off (native findings, evidence_note)
and with --agentic on (native + agentic findings, evidence_refs, agentic_usage).
"""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import yaml

import main
from compliance.catalog import CatalogError


# ── Helpers ──────────────────────────────────────────────────────────────────
def _catalog_doc(framework="demo_fw"):
    return {
        "framework": framework, "version": "0.1-proposed",
        "effective_date": "2024-08-01", "source": "Demo Regulation (EU) 2099/1",
        "disclaimer": "Demo catalog for tests; this is not legal advice.",
        "controls": [
            {"id": "C-1", "title": "Security configuration",
             "finding_types": [
                 {"type": "missing_security_header",
                  "rationale": "Missing headers are a misconfiguration."},
                 {"type": "information_disclosure",
                  "rationale": "Banner disclosure exposes the stack."}]},
            {"id": "C-2", "title": "Input integrity",
             "finding_types": [
                 {"type": "sql_injection",
                  "rationale": "Injection defeats input integrity."}]},
        ],
    }


def _write_catalog(tmp_path, name="demo.yaml", **over):
    doc = _catalog_doc(**over)
    path = tmp_path / name
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return str(path)


def _parse(argv):
    return main.build_parser().parse_args(argv)


class _ParserStub:
    """Minimal parser stand-in so main() runs with pre-parsed args."""

    def __init__(self, args):
        self._args = args

    def parse_args(self, *_a, **_k):
        return self._args

    def error(self, msg):
        raise SystemExit(2)


class _Cfg:
    """config.yaml stand-in with the Config.get(dotted) surface main() uses."""

    def __init__(self, data):
        self._data = data

    def get(self, key, default=None):
        node = self._data
        for part in key.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node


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


@pytest.fixture()
def no_builtin_catalogs(monkeypatch):
    """Simulate a run with no built-in catalogs loaded (true until Phase 5c)."""
    import compliance.catalog as catalog_mod
    monkeypatch.setattr(catalog_mod, "load_builtin_catalogs", lambda: {})


# ── Flag parsing ─────────────────────────────────────────────────────────────
def test_compliance_flags_default_to_off():
    args = _parse(["--url", "http://x"])
    assert args.compliance is None
    assert args.compliance_catalog is None


def test_compliance_flags_parse():
    args = _parse(["--url", "http://x", "--compliance", "demo_fw,other",
                   "--compliance-catalog", "a.yaml", "--compliance-catalog", "b.yaml"])
    assert args.compliance == "demo_fw,other"
    assert args.compliance_catalog == ["a.yaml", "b.yaml"]        # repeatable


# ── Run-start resolution (main._compliance_frameworks) ───────────────────────
def test_named_framework_resolves_from_a_cli_catalog(tmp_path, no_builtin_catalogs):
    args = _parse(["--url", "http://x", "--compliance", "demo_fw",
                   "--compliance-catalog", _write_catalog(tmp_path)])
    names, paths = main._compliance_frameworks(args)
    assert names == ["demo_fw"]
    assert paths == args.compliance_catalog


def test_all_resolves_to_every_loaded_framework(tmp_path, no_builtin_catalogs):
    args = _parse(["--url", "http://x", "--compliance", "all",
                   "--compliance-catalog", _write_catalog(tmp_path, framework="aaa_fw"),
                   "--compliance-catalog", _write_catalog(tmp_path, "b.yaml",
                                                          framework="bbb_fw")])
    names, _ = main._compliance_frameworks(args)
    assert names == ["aaa_fw", "bbb_fw"]


def test_unknown_framework_raises_catalog_error(tmp_path, no_builtin_catalogs):
    args = _parse(["--url", "http://x", "--compliance", "nope",
                   "--compliance-catalog", _write_catalog(tmp_path)])
    with pytest.raises(CatalogError, match="unknown compliance framework 'nope'"):
        main._compliance_frameworks(args)


def test_all_with_no_loaded_catalog_is_a_clear_error(no_builtin_catalogs):
    args = _parse(["--url", "http://x", "--compliance", "all"])
    with pytest.raises(CatalogError, match="no compliance catalogs loaded"):
        main._compliance_frameworks(args)
    args = _parse(["--url", "http://x", "--compliance", "all"])
    with pytest.raises(CatalogError, match="available from Phase 5c"):
        main._compliance_frameworks(args)


def test_bare_compliance_flag_is_rejected(tmp_path, no_builtin_catalogs):
    args = _parse(["--url", "http://x", "--compliance", " , ", "--compliance-catalog",
                   _write_catalog(tmp_path)])
    with pytest.raises(CatalogError, match="at least one framework name"):
        main._compliance_frameworks(args)


def test_malformed_catalog_raises_catalog_error(tmp_path, no_builtin_catalogs):
    bad = tmp_path / "bad.yaml"
    bad.write_text("framework: demo_fw\ncontrols: []\n", encoding="utf-8")
    args = _parse(["--url", "http://x", "--compliance", "demo_fw",
                   "--compliance-catalog", str(bad)])
    with pytest.raises(CatalogError):
        main._compliance_frameworks(args)


# ── config.yaml compliance: block and CLI precedence ─────────────────────────
def test_config_catalog_paths_are_used_without_the_cli_flag(
        tmp_path, no_builtin_catalogs, monkeypatch):
    path = _write_catalog(tmp_path)
    monkeypatch.setattr(main, "load_config",
                        lambda *a, **k: _Cfg({"compliance": {"catalog_paths": [path]}}))
    args = _parse(["--url", "http://x", "--compliance", "demo_fw"])
    names, paths = main._compliance_frameworks(args)
    assert names == ["demo_fw"] and paths == [path]


def test_cli_catalog_overrides_the_config_list(tmp_path, no_builtin_catalogs, monkeypatch):
    from_config = _write_catalog(tmp_path, "from_config.yaml", framework="config_fw")
    from_cli = _write_catalog(tmp_path, "from_cli.yaml", framework="cli_fw")
    monkeypatch.setattr(main, "load_config", lambda *a, **k: _Cfg(
        {"compliance": {"catalog_paths": [from_config]}}))
    args = _parse(["--url", "http://x", "--compliance", "cli_fw",
                   "--compliance-catalog", from_cli])
    names, paths = main._compliance_frameworks(args)
    assert names == ["cli_fw"] and paths == [from_cli]


def test_malformed_config_catalog_paths_is_a_catalog_error(no_builtin_catalogs, monkeypatch):
    monkeypatch.setattr(main, "load_config",
                        lambda *a, **k: _Cfg({"compliance": {"catalog_paths": 5}}))
    args = _parse(["--url", "http://x", "--compliance", "demo_fw"])
    with pytest.raises(CatalogError, match="compliance.catalog_paths"):
        main._compliance_frameworks(args)


def test_config_yaml_ships_an_empty_compliance_block():
    cfg = main.load_config()
    assert cfg.get("compliance.catalog_paths") == []


# ── main(): configuration errors exit 2 before any scan ──────────────────────
@pytest.mark.parametrize("extra", [
    pytest.param(["--compliance", "nope"], id="unknown-framework"),
    pytest.param(["--compliance", "all"], id="all-with-no-catalog"),
    pytest.param(["--compliance", "demo_fw", "--compliance-catalog", "<malformed>"],
                 id="malformed-catalog"),
    pytest.param(["--compliance", " , "], id="empty-name-list"),
])
def test_run_start_config_errors_exit_2_without_scanning(
        tmp_path, no_builtin_catalogs, monkeypatch, extra):
    bad = tmp_path / "bad.yaml"
    bad.write_text("framework: demo_fw\ncontrols: []\n", encoding="utf-8")
    argv = ["--url", "http://127.0.0.1:1", "-o", str(tmp_path / "out" / "r")]
    argv += [str(bad) if item == "<malformed>" else item for item in extra]
    args = _parse(argv)
    monkeypatch.setattr(main, "build_parser", lambda: _ParserStub(args))
    assert main.main() == 2
    assert not (tmp_path / "out" / "r.html").exists()          # nothing was scanned


def test_catalog_flag_without_compliance_flag_is_inert(tmp_path, monkeypatch):
    args = _parse(["--url", "http://127.0.0.1:1", "-o", str(tmp_path / "r"),
                   "--compliance-catalog", _write_catalog(tmp_path)])
    monkeypatch.setattr(main, "build_parser", lambda: _ParserStub(args))
    monkeypatch.setattr(main, "run_scan", lambda a, collect=False: 0)
    assert main.main() == 0
    assert not getattr(args, "_compliance_frameworks", None)


# ── End-to-end: compliance on, --agentic off (native only) ───────────────────
def test_scan_with_compliance_on_native_only(server, tmp_path, no_builtin_catalogs):
    catalog = _write_catalog(tmp_path)
    args = _parse(["--url", server + "/", "--modules", "headers,crypto",
                   "--threads", "1", "--delay", "0", "--json", "--sarif", "--markdown",
                   "--compliance", "demo_fw", "--compliance-catalog", catalog,
                   "-o", str(tmp_path / "r")])
    args.modules = ["headers", "crypto"]
    args._compliance_frameworks, args._compliance_catalog_paths = \
        main._compliance_frameworks(args)
    assert main.run_scan(args) in (0, 1)

    report = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    assert "agentic_usage" not in report
    block = report["compliance"]
    assert "not legal advice" in block["disclaimer"].lower()
    fw = block["frameworks"][0]
    assert fw["framework"] == "demo_fw"
    assert fw["catalog_version"] == "0.1-proposed"
    assert fw["effective_date"] == "2024-08-01"
    assert fw["source"] == "Demo Regulation (EU) 2099/1"
    # native-only run: no evidence ids anywhere -> the note explains it
    assert fw["evidence_note"]
    rows = {row["control_id"]: row for row in fw["controls_assessed"]}
    assert rows["C-1"]["status"] == "finding"
    assert rows["C-2"]["status"] == "no_finding"
    assert rows["C-2"]["evidence_collected"] == []
    assert rows["C-1"]["findings"]

    # every finding carries additive refs; nothing is fabricated
    for finding in report["findings"]:
        refs = finding["compliance_refs"]
        assert refs and all(set(r) == {"framework", "control_id", "rationale"} for r in refs)
        for ref in refs:
            assert ref["framework"] == "demo_fw"
            assert ref["control_id"] in (None, "C-1", "C-2")
            assert ref["rationale"]
            if ref["control_id"] is None:
                assert ref["rationale"].startswith("no direct obligation")
    unmapped = [r for f in report["findings"] for r in f["compliance_refs"]
                if r["control_id"] is None]
    assert unmapped, "crypto findings (transport_security) are not in the demo catalog"
    assert fw["findings_without_control"]
    assert all(e["rationale"].startswith("no direct obligation")
               for e in fw["findings_without_control"])

    # the same block travels in SARIF, HTML and Markdown
    sarif = json.loads((tmp_path / "r.sarif").read_text(encoding="utf-8"))
    props = sarif["runs"][0]["properties"]
    assert props["compliance"] == block
    assert props["compliance_catalog"] == [{
        "framework": "demo_fw", "catalog_version": "0.1-proposed",
        "effective_date": "2024-08-01", "source": "Demo Regulation (EU) 2099/1"}]
    markdown = (tmp_path / "r.md").read_text(encoding="utf-8")
    html = (tmp_path / "r.html").read_text(encoding="utf-8")
    assert "## Compliance Mapping" in markdown and "demo_fw" in markdown
    assert "not legal advice" in markdown.lower()
    assert "Compliance Mapping" in html and "demo_fw" in html


def test_compliance_does_not_change_the_exit_code(server, tmp_path, no_builtin_catalogs):
    catalog = _write_catalog(tmp_path)

    def run(extra, tag):
        args = _parse(["--url", server + "/", "--modules", "headers", "--threads", "1",
                       "--delay", "0", "--json", "-o", str(tmp_path / tag)] + extra)
        args.modules = ["headers"]
        if "--compliance" in extra:
            args._compliance_frameworks, args._compliance_catalog_paths = \
                main._compliance_frameworks(args)
        return main.run_scan(args)

    without = run([], "off")
    with_compliance = run(["--compliance", "demo_fw", "--compliance-catalog", catalog], "on")
    assert without == with_compliance


def test_off_run_has_no_compliance_anywhere(server, tmp_path):
    args = _parse(["--url", server + "/", "--modules", "headers", "--threads", "1",
                   "--delay", "0", "--json", "--sarif", "--markdown",
                   "-o", str(tmp_path / "r")])
    args.modules = ["headers"]
    assert main.run_scan(args) in (0, 1)
    report = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    assert "compliance" not in report and "agentic_usage" not in report
    assert all("compliance_refs" not in f for f in report["findings"])
    sarif = json.loads((tmp_path / "r.sarif").read_text(encoding="utf-8"))
    props = sarif["runs"][0].get("properties", {})
    assert "compliance" not in props and "compliance_catalog" not in props
    assert "Compliance Mapping" not in (tmp_path / "r.md").read_text(encoding="utf-8")
    assert "Compliance Mapping" not in (tmp_path / "r.html").read_text(encoding="utf-8")


# ── End-to-end: compliance on with --agentic on ──────────────────────────────
def test_scan_with_compliance_and_agentic_maps_native_and_agentic(
        server, tmp_path, no_builtin_catalogs, monkeypatch):
    catalog = _write_catalog(tmp_path)
    args = _parse(["--url", server + "/", "--modules", "headers", "--threads", "1",
                   "--delay", "0", "--json", "--agentic", "--compliance", "demo_fw",
                   "--compliance-catalog", catalog, "-o", str(tmp_path / "r")])
    args.modules = ["headers"]
    args._compliance_frameworks, args._compliance_catalog_paths = \
        main._compliance_frameworks(args)
    evidence_id = "ev-000001-0123456789abcdef"
    agentic_finding = {
        "type": "server_banner", "title": "Server banner disclosed: TestServer/1.0",
        "url": server + "/", "endpoint": server + "/", "severity": "LOW",
        "cwe_id": "CWE-200", "module": "server_analysis", "source": "agentic",
        "verification_status": "suspected", "parameter": "", "evidence_ref": evidence_id,
    }
    usage = {"llm_calls": 0, "total_tokens": 0, "stop_reason": "completed"}
    monkeypatch.setattr(main, "_run_agentic_plane", lambda *a, **k: SimpleNamespace(
        findings=[agentic_finding], agentic_usage=usage))
    assert main.run_scan(args) in (0, 1)

    report = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    assert report["agentic_usage"] == usage
    modules = {f.get("module") for f in report["findings"]}
    assert {"headers", "server_analysis"} <= modules          # native + agentic merged

    fw = report["compliance"]["frameworks"][0]
    assert "evidence_note" not in fw                           # this run has evidence ids
    collected = {eid for row in fw["controls_assessed"]
                 for eid in row["evidence_collected"]}
    assert evidence_id in collected
    agentic = [f for f in report["findings"] if f.get("module") == "server_analysis"][0]
    refs = agentic["compliance_refs"]
    assert refs[0]["framework"] == "demo_fw" and refs[0]["control_id"] == "C-1"
    assert "exposes the stack" in refs[0]["rationale"]
    # the agentic finding is listed under its control with its evidence_ref
    c1 = {row["control_id"]: row for row in fw["controls_assessed"]}["C-1"]
    entry = [e for e in c1["findings"] if e["evidence_ref"] == evidence_id]
    assert entry and entry[0]["verification_status"] == "suspected"
