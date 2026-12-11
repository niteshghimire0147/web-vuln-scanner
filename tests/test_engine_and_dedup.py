"""
Tests for the job runner (core/scanner_engine.py) and result deduplication
(core/result_collector.py). These cover orchestration and data handling only.
"""
import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import requests

from core.scanner_engine import run_jobs, clone_session, _eps_to_url_params
from core.endpoint_manager import Endpoint
from core.result_collector import ResultCollector, normalise_url


# ── run_jobs ──────────────────────────────────────────────────────────────────

def test_results_returned_in_job_order_not_completion_order():
    def slow(_s):
        time.sleep(0.05)
        return [{"title": "slow"}]

    def fast(_s):
        return [{"title": "fast"}]

    results = run_jobs({"a": slow, "b": fast}, requests.Session(), threads=2)
    assert [r.name for r in results] == ["a", "b"]


def test_failing_job_is_isolated():
    def boom(_s):
        raise RuntimeError("module crashed")

    results = run_jobs({"bad": boom, "good": lambda s: [{"title": "x"}]},
                       requests.Session(), threads=2)
    bad, good = results
    assert bad.findings == [] and "RuntimeError: module crashed" in bad.error
    assert good.error == "" and len(good.findings) == 1


def test_none_result_becomes_empty_list():
    (res,) = run_jobs({"n": lambda s: None}, requests.Session())
    assert res.findings == []


def test_threads_one_runs_sequentially():
    active, peak = [0], [0]
    lock = threading.Lock()

    def job(_s):
        with lock:
            active[0] += 1
            peak[0] = max(peak[0], active[0])
        time.sleep(0.02)
        with lock:
            active[0] -= 1
        return []

    run_jobs({str(i): job for i in range(4)}, requests.Session(), threads=1)
    assert peak[0] == 1


def test_on_done_called_for_every_job():
    seen = []
    run_jobs({"a": lambda s: [], "b": lambda s: []}, requests.Session(),
             on_done=lambda r: seen.append(r.name))
    assert sorted(seen) == ["a", "b"]


def test_empty_job_set():
    assert run_jobs({}, requests.Session()) == []


def test_each_job_gets_its_own_session():
    sessions = []
    run_jobs({"a": sessions.append, "b": sessions.append}, requests.Session(), threads=2)
    assert len(sessions) == 2 and sessions[0] is not sessions[1]


# ── clone_session ─────────────────────────────────────────────────────────────

def test_clone_session_copies_configuration():
    base = requests.Session()
    base.headers["X-Test"] = "1"
    base.cookies.set("sid", "abc")
    base.proxies = {"http": "http://127.0.0.1:8080"}
    base.verify = False
    c = clone_session(base)
    assert c is not base
    assert c.headers["X-Test"] == "1"
    assert c.cookies.get("sid") == "abc"
    assert c.proxies == {"http": "http://127.0.0.1:8080"}
    assert c.verify is False


def test_clone_session_is_independent():
    base = requests.Session()
    c = clone_session(base)
    c.headers["X-Only-Clone"] = "1"
    c.cookies.set("only", "clone")
    assert "X-Only-Clone" not in base.headers
    assert base.cookies.get("only") is None


# ── _eps_to_url_params (previously returned the wrong shape) ──────────────────

def test_eps_to_url_params_one_entry_per_param():
    eps = [Endpoint(url="http://t.local/s", method="GET", params={"q": "1", "page": "2"}),
           Endpoint(url="http://t.local/p", method="POST", params={"x": "1"})]
    out = _eps_to_url_params(eps)
    assert sorted(o["param_name"] for o in out) == ["page", "q"]
    assert all({"url", "param_name", "original_value"} <= set(o) for o in out)


# ── normalise_url ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("a,b", [
    ("HTTP://Example.COM:80/a/?b=2&a=1#frag", "http://example.com/a?a=1&b=2"),
    ("https://example.com:443/", "https://example.com/"),
    ("https://example.com", "https://example.com/"),
])
def test_normalise_url_equivalents(a, b):
    assert normalise_url(a) == normalise_url(b)


def test_normalise_url_keeps_non_default_port_and_path_case():
    assert normalise_url("http://h:8080/Admin") == "http://h:8080/Admin"


def test_normalise_url_passes_through_non_urls():
    assert normalise_url("  not a url ") == "not a url"


# ── Deduplication behaviour ───────────────────────────────────────────────────

def _f(**kw):
    d = {"title": "Missing Security Header: CSP", "url": "http://t.local/",
         "severity": "LOW", "parameter": ""}
    d.update(kw)
    return d


def test_equivalent_urls_deduplicate():
    c = ResultCollector()
    assert c.add(_f(url="http://T.local:80/#x")) is True
    assert c.add(_f(url="http://t.local/")) is False
    assert len(c) == 1


def test_duplicate_increments_occurrences():
    c = ResultCollector()
    for _ in range(3):
        c.add(_f())
    assert c.all()[0]["occurrences"] == 3


def test_higher_severity_duplicate_replaces_and_reindexes():
    c = ResultCollector()
    c.add(_f(severity="LOW", evidence="first"), module="headers")
    c.add(_f(severity="HIGH", evidence="second"), module="headers")
    (only,) = c.all()
    assert only["severity"] == "HIGH" and only["evidence"] == "second"
    assert only["occurrences"] == 2
    assert c.severity_counts() == {"HIGH": 1}
    assert c.module_counts() == {"headers": 1}


def test_lower_severity_duplicate_does_not_downgrade():
    c = ResultCollector()
    c.add(_f(severity="HIGH"))
    c.add(_f(severity="LOW"))
    assert c.all()[0]["severity"] == "HIGH"


def test_title_whitespace_and_case_do_not_split_duplicates():
    c = ResultCollector()
    c.add(_f(title="Missing  Security Header: CSP"))
    c.add(_f(title="missing security header: csp"))
    assert len(c) == 1


def test_output_order_is_deterministic():
    items = [_f(title=f"Missing Security Header: H{i}", severity="LOW") for i in range(5)]
    c1, c2 = ResultCollector(), ResultCollector()
    for f in items:
        c1.add(dict(f))
    for f in reversed(items):
        c2.add(dict(f))
    assert [f["title"] for f in c1.all()] == [f["title"] for f in c2.all()]
