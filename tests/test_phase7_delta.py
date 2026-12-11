"""Phase 7 tests: deterministic delta reporting (core/delta.py)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from core.delta import compute_delta


def _f(type_, url, parameter="", severity="HIGH", status="suspected"):
    return {"type": type_, "title": type_, "url": url, "parameter": parameter,
            "severity": severity, "verification_status": status}


def test_new_and_resolved():
    prev = [_f("xss", "http://t/x", "q")]
    cur = [_f("sqli", "http://t/y", "id")]
    d = compute_delta(cur, prev)
    assert d["counts"]["new"] == 1 and d["counts"]["resolved"] == 1
    assert d["new"][0]["title"] == "sqli"
    assert d["resolved"][0]["title"] == "xss"


def test_unchanged():
    f = _f("xss", "http://t/x", "q")
    d = compute_delta([dict(f)], [dict(f)])
    assert d["counts"]["unchanged"] == 1
    assert d["counts"]["new"] == 0 and d["counts"]["resolved"] == 0


def test_severity_and_verification_change():
    prev = [_f("xss", "http://t/x", "q", severity="HIGH", status="suspected")]
    cur = [_f("xss", "http://t/x", "q", severity="CRITICAL", status="confirmed")]
    d = compute_delta(cur, prev)
    assert d["counts"]["severity_changed"] == 1
    assert d["counts"]["verification_changed"] == 1
    assert d["severity_changed"][0]["previous_severity"] == "HIGH"
    assert d["verification_changed"][0]["previous_verification_status"] == "suspected"
    assert d["counts"]["unchanged"] == 0


def test_url_normalization_matches_equivalent_urls():
    prev = [_f("xss", "http://T.local:80/x?a=1&b=2", "q")]
    cur = [_f("xss", "http://t.local/x?b=2&a=1", "q")]
    d = compute_delta(cur, prev)
    assert d["counts"]["unchanged"] == 1 and d["counts"]["new"] == 0


def test_empty_previous_all_new():
    d = compute_delta([_f("xss", "http://t/x")], [])
    assert d["counts"]["new"] == 1


def test_repeated_run_unchanged_produces_no_new():
    findings = [_f("xss", "http://t/x", "q"), _f("sqli", "http://t/y", "id")]
    d = compute_delta([dict(x) for x in findings], [dict(x) for x in findings])
    assert d["counts"]["new"] == 0 and d["counts"]["resolved"] == 0
    assert d["counts"]["unchanged"] == 2


def test_delta_ordering_is_deterministic():
    prev = []
    cur = [_f("b", "http://t/b"), _f("a", "http://t/a"), _f("c", "http://t/c")]
    d1 = compute_delta([dict(x) for x in cur], prev)
    d2 = compute_delta(list(reversed([dict(x) for x in cur])), prev)
    assert [x["title"] for x in d1["new"]] == [x["title"] for x in d2["new"]]
