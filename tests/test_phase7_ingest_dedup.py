"""
Phase 7 tests: external report ingestion + provenance deduplication.

No network. Covers SARIF + native JSON import, malformed rejection, the
suspected/imported invariants, basename-only provenance, idempotent re-import,
the sorted `sources` collection, and deterministic serialization.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest

from reporter import SarifReporter, JsonReporter
from ingest import import_report, import_reports, detect_format, ReportIngestError
from core.result_collector import ResultCollector


def _finding(**kw):
    d = {"title": "SQL Injection", "type": "sql injection", "severity": "CRITICAL",
         "url": "http://t/a?id=1", "owasp_id": "A03:2021", "cwe_id": "CWE-89",
         "parameter": "id", "verification_status": "confirmed",
         "verification_reason": "DB error signature"}
    d.update(kw)
    return d


@pytest.fixture
def sarif_file(tmp_path):
    p = tmp_path / "scan.sarif"
    SarifReporter().save({"scanner_version": "2.0.0", "findings": [_finding()]}, p)
    return str(p)


@pytest.fixture
def native_file(tmp_path):
    p = tmp_path / "native.json"
    JsonReporter().save({"target": "http://t", "findings": [_finding()]}, p)
    return str(p)


# ── Format detection + import ────────────────────────────────────────────────

def test_detect_sarif_and_native(sarif_file, native_file):
    assert detect_format(json.load(open(sarif_file, encoding="utf-8"))) == "sarif"
    assert detect_format(json.load(open(native_file, encoding="utf-8"))) == "native"


def test_detect_unknown_raises():
    with pytest.raises(ReportIngestError):
        detect_format({"neither": True})


def test_sarif_import_defaults_to_suspected_imported(sarif_file):
    f = import_report(sarif_file)[0]
    assert f["source"] == "imported"
    assert f["verification_status"] == "suspected"      # never confirmed on import
    assert f["imported_verification_status"] == "confirmed"   # original preserved
    assert f["type"] == "sql injection"                 # canonical type round-trips


def test_native_import_defaults_to_suspected_imported(native_file):
    f = import_report(native_file)[0]
    assert f["source"] == "imported" and f["verification_status"] == "suspected"


def test_import_reason_has_basename_not_absolute_path(sarif_file):
    f = import_report(sarif_file)[0]
    assert "scan.sarif" in f["verification_reason"]
    assert os.sep not in f["verification_reason"].replace("scan.sarif", "")
    assert not os.path.isabs(f["imported_from"])


def test_malformed_report_rejected(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text('{"nope": 1}', encoding="utf-8")
    with pytest.raises(ReportIngestError):
        import_report(str(bad))


def test_missing_file_rejected():
    with pytest.raises(ReportIngestError):
        import_report("does-not-exist-12345.sarif")


def test_sarif_missing_message_rejected(tmp_path):
    p = tmp_path / "x.sarif"
    p.write_text(json.dumps({"version": "2.1.0", "runs": [{"results": [{"ruleId": "r"}]}]}),
                 encoding="utf-8")
    with pytest.raises(ReportIngestError):
        import_report(str(p))


def test_import_reports_repeatable(sarif_file, native_file):
    out = import_reports([sarif_file, native_file])
    assert len(out) == 2


# ── Provenance dedup ─────────────────────────────────────────────────────────

def test_sources_is_sorted_list_default_native():
    c = ResultCollector()
    c.add(_finding(verification_status="suspected"), module="sqli")
    assert c.all()[0]["sources"] == ["native"]


def test_native_plus_import_merges_sources_sorted(sarif_file):
    c = ResultCollector()
    c.add(_finding(verification_status="suspected"), module="sqli")       # native
    for f in import_report(sarif_file):
        c.add(dict(f))                                                    # import
    out = c.all()[0]
    assert out["sources"] == ["imported", "native"]        # sorted, deterministic
    assert out["occurrences"] == 1                          # import does not bump


def test_reimport_same_report_is_idempotent(sarif_file):
    c = ResultCollector()
    for _ in range(3):
        for f in import_report(sarif_file):
            c.add(dict(f))
    out = c.all()
    assert len(out) == 1
    assert out[0]["occurrences"] == 1                       # no artificial inflation
    assert out[0]["sources"] == ["imported"]


def test_native_repeats_still_increment_occurrences():
    c = ResultCollector()
    for _ in range(3):
        c.add(_finding(verification_status="suspected"), module="sqli")
    assert c.all()[0]["occurrences"] == 3                   # native behavior preserved


def test_import_never_overrides_native_status(sarif_file):
    c = ResultCollector()
    c.add(_finding(verification_status="confirmed", verification_reason="native"),
          module="sqli")
    for f in import_report(sarif_file):
        c.add(dict(f))
    out = c.all()[0]
    assert out["verification_status"] == "confirmed"        # native wins
    assert "imported" in out["sources"]


def test_sources_serialize_deterministically(sarif_file):
    c = ResultCollector()
    c.add(_finding(verification_status="suspected"), module="sqli")
    for f in import_report(sarif_file):
        c.add(dict(f))
    rendered = JsonReporter().render({"findings": c.all()})
    reloaded = json.loads(rendered)["findings"][0]["sources"]
    assert reloaded == sorted(reloaded) == ["imported", "native"]
