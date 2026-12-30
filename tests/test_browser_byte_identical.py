"""Phase 6b: with --agentic off (and --compliance off) the reports are
byte-identical to tag ``v2.1.3-agentic-phase5`` (docs/AGENTIC_DESIGN.md §K.7).

A detached worktree of tag ``v2.1.3-agentic-phase5`` is created with a real
``git worktree add --detach``; both trees scan the same fixed loopback URL with
the same argv and the four reports are compared. Since Phase 8c the fixed argv
is ``--modules headers,crypto``: ``info_disclosure`` now also probes the
``data/paths.txt`` entries (docs §L.2), so its request counts change by design
and ``info`` is no longer a byte-identical module.

Per the §J.7 rule (carried into §K.7) the differing fields are enumerated
FIRST: only wall-clock fields may differ (``timestamp``, ``generated_at``,
``findings[].timestamp``, ``module_stats.*.seconds``, the connection latencies
and SARIF ``endTimeUtc``). Any other difference — ordering, counts, escaping, a
new key, a browser finding — is a bug, not a normalisation candidate, and fails
the test with the enumerated list.

Skipped when the tag is unavailable (e.g. a shallow clone without tags).
"""
import json
import os
import re
import socket
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest

REPO = Path(__file__).resolve().parent.parent
BASELINE_TAG = "v2.1.3-agentic-phase5"
BASELINE_COMMIT = "caccbde"

#: The only leaf fields allowed to differ between two runs (wall-clock/timing).
TIMING_KEYS = {"timestamp", "generated_at", "seconds", "endTimeUtc"}
TIMING_SUFFIXES = ("_seconds", "_latency_seconds")
TIMESTAMP_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|\+00:00)?")

#: Phase 6 markers that must not appear anywhere when --agentic is off.
BROWSER_MARKERS = ("browser_secret_in_js", "browser_dom_xss_signal",
                   "browser_form_discovered", "browser_third_party_script",
                   "browser_out_of_scope_request", "browser_host_paused",
                   "browser_out_of_scope_websocket")

PAGE = (b"<html><head><title>t</title></head><body>"
        b"<a href='/a'>a</a><a href='/b?x=1'>b</a>hello</body></html>")


class _App(BaseHTTPRequestHandler):
    def log_message(self, *_a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(PAGE)))
        self.end_headers()
        self.wfile.write(PAGE)


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _run_tree(tree: Path, port: int, out: Path) -> None:
    """Run *tree*'s main.py against http://127.0.0.1:<port>/ with fixed argv."""
    base = out / "report"
    cmd = [sys.executable, str(tree / "main.py"),
           "--url", f"http://127.0.0.1:{port}/",
           "--modules", "headers,crypto",
           "--threads", "1", "--delay", "0",
           "--json", "--sarif", "--markdown", "-o", str(base)]
    proc = subprocess.run(cmd, cwd=str(tree), capture_output=True, text=True,
                          timeout=300)
    assert proc.returncode in (0, 1), proc.stderr[-2000:]
    for suffix in (".json", ".sarif", ".html", ".md"):
        assert Path(str(base) + suffix).is_file(), f"missing {suffix} report"


def _run_with_server(tree: Path, port: int, out: Path) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", port), _App)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        _run_tree(tree, port, out)
    finally:
        server.shutdown()
        server.server_close()


def _leaves(node, path=""):
    """Every leaf (path, value) of a JSON document."""
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _leaves(value, f"{path}.{key}" if path else str(key))
    elif isinstance(node, list):
        for idx, value in enumerate(node):
            yield from _leaves(value, f"{path}[{idx}]")
    else:
        yield path, node


def _is_timing(path: str) -> bool:
    key = path.rsplit(".", 1)[-1]
    return key in TIMING_KEYS or key.endswith(TIMING_SUFFIXES)


def _diff_fields(a, b):
    """The enumerated differing leaf fields (before any normalisation)."""
    fa, fb = dict(_leaves(a)), dict(_leaves(b))
    missing = "<absent>"
    return [(key, fa.get(key, missing), fb.get(key, missing))
            for key in sorted(set(fa) | set(fb))
            if fa.get(key, missing) != fb.get(key, missing)]


def _normalise(node):
    """Replace the timing leaf values with a sentinel; everything else stays."""
    if isinstance(node, dict):
        return {key: ("<TIMING>" if _is_timing(key) else _normalise(value))
                for key, value in node.items()}
    if isinstance(node, list):
        return [_normalise(value) for value in node]
    return node


def _normalise_lines(text: str):
    return [TIMESTAMP_RE.sub("<TIMESTAMP>", line) for line in text.splitlines()]


# ── Fixtures: the baseline worktree and the two report sets ──────────────────
@pytest.fixture(scope="module")
def baseline_worktree(tmp_path_factory):
    probe = subprocess.run(["git", "rev-parse", "--verify", f"{BASELINE_TAG}^{{commit}}"],
                           cwd=str(REPO), capture_output=True, text=True)
    if probe.returncode != 0:
        pytest.skip(f"tag {BASELINE_TAG} not available in this clone")
    assert probe.stdout.strip().startswith(BASELINE_COMMIT), probe.stdout
    path = tmp_path_factory.mktemp("baseline") / "tree"
    added = subprocess.run(["git", "worktree", "add", "--detach", str(path), BASELINE_TAG],
                           cwd=str(REPO), capture_output=True, text=True)
    assert added.returncode == 0, added.stderr
    assert (path / "main.py").is_file()
    assert not (path / "agentic" / "tools" / "browser_tool.py").exists(), \
        "the baseline tree must predate Phase 6"
    yield path
    subprocess.run(["git", "worktree", "remove", "--force", str(path)],
                   cwd=str(REPO), capture_output=True, text=True)
    subprocess.run(["git", "worktree", "prune"], cwd=str(REPO),
                   capture_output=True, text=True)


@pytest.fixture(scope="module")
def reports(baseline_worktree, tmp_path_factory):
    out_base = tmp_path_factory.mktemp("out-base")
    out_curr = tmp_path_factory.mktemp("out-curr")
    port = _free_port()
    _run_with_server(baseline_worktree, port, out_base)
    _run_with_server(REPO, port, out_curr)
    return out_base, out_curr


def _load(out: Path, suffix: str):
    return json.loads(Path(str(out / "report") + suffix).read_text(encoding="utf-8"))


def _read(out: Path, suffix: str) -> str:
    return Path(str(out / "report") + suffix).read_text(encoding="utf-8")


# ── JSON ─────────────────────────────────────────────────────────────────────
def test_json_is_identical_except_timing(reports):
    out_base, out_curr = reports
    base, curr = _load(out_base, ".json"), _load(out_curr, ".json")
    diffs = _diff_fields(base, curr)
    non_timing = [(k, a, b) for k, a, b in diffs if not _is_timing(k)]
    assert not non_timing, f"non-timing JSON differences: {non_timing}"
    assert diffs, "expected the wall-clock fields to differ between two runs"
    assert _normalise(base) == _normalise(curr)


def test_json_off_has_no_agentic_usage_no_compliance_and_no_browser_findings(reports):
    for out in reports:
        report = _load(out, ".json")
        assert "agentic_usage" not in report
        assert "agentic_delta" not in report
        assert "compliance" not in report
        dumped = json.dumps(report)
        for marker in BROWSER_MARKERS:
            assert marker not in dumped
        assert all(f.get("module") != "browser" for f in report["findings"])
        assert all(f.get("source") != "agentic" for f in report["findings"])


# ── SARIF ────────────────────────────────────────────────────────────────────
def test_sarif_is_identical_except_end_time(reports):
    out_base, out_curr = reports
    base, curr = _load(out_base, ".sarif"), _load(out_curr, ".sarif")
    diffs = _diff_fields(base, curr)
    assert [k for k, _a, _b in diffs] in ([], ["runs[0].invocations[0].endTimeUtc"]), diffs
    assert _normalise(base) == _normalise(curr)
    dumped = json.dumps(base) + json.dumps(curr)
    for marker in BROWSER_MARKERS:
        assert marker not in dumped


def test_sarif_off_has_no_agentic_or_browser_properties(reports):
    for out in reports:
        document = _load(out, ".sarif")
        props = document["runs"][0].get("properties", {})
        for key in ("agenticUsage", "compliance", "compliance_catalog"):
            assert key not in props
        dumped = json.dumps(document)
        for marker in BROWSER_MARKERS:
            assert marker not in dumped
        assert "agenticUsage" not in dumped


# ── HTML and Markdown: enumerate differing lines first, timing only ──────────
@pytest.mark.parametrize("suffix", [".html", ".md"])
def test_rendered_reports_differ_only_in_the_generated_timestamp(reports, suffix):
    out_base, out_curr = reports
    base_raw, curr_raw = _read(out_base, suffix), _read(out_curr, suffix)
    base_lines, curr_lines = base_raw.splitlines(), curr_raw.splitlines()
    assert len(base_lines) == len(curr_lines), "line count differs between runs"
    # §J.7 / §K.7: enumerate the differing lines FIRST, on the raw text.
    differing = [(i + 1, a, b) for i, (a, b) in enumerate(zip(base_lines, curr_lines))
                 if a != b]
    for line_no, a, b in differing:
        assert TIMESTAMP_RE.search(a), (
            f"{suffix} line {line_no} differs without a timestamp: {a!r} vs {b!r}")
        assert TIMESTAMP_RE.sub("<TIMESTAMP>", a) == TIMESTAMP_RE.sub("<TIMESTAMP>", b), (
            f"{suffix} line {line_no} differs outside the timestamp: {a!r} vs {b!r}")
    assert differing, "expected the generated timestamp line to differ"
    # timing normalised: the two reports are then byte-identical
    assert _normalise_lines(base_raw) == _normalise_lines(curr_raw)


@pytest.mark.parametrize("suffix", [".html", ".md"])
def test_rendered_reports_off_have_no_browser_finding_or_agentic_section(reports, suffix):
    for out in reports:
        text = _read(out, suffix)
        for marker in BROWSER_MARKERS:
            assert marker not in text
        assert "agentic_usage" not in text
        assert "Agentic run" not in text