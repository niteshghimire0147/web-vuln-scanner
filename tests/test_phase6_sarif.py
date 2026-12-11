"""
Phase 6 tests: native SARIF 2.1.0 reporting.

Validates generated SARIF against a vendored SARIF 2.1.0 structural schema
(tests/fixtures/sarif-2.1.0.structural.schema.json — a faithful subset of the
official requirements), checks severity→level mapping, that verification status
is preserved in result properties, that no source regions are invented, and that
SARIF generation does not mutate the data other reporters consume.
"""
import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
jsonschema = pytest.importorskip("jsonschema")   # dev dependency

import main
from reporter import SarifReporter, JsonReporter
from core.result_collector import strip_internal_fields

_SCHEMA_PATH = os.path.join(os.path.dirname(__file__), "fixtures",
                            "sarif-2.1.0.structural.schema.json")
with open(_SCHEMA_PATH, encoding="utf-8") as fh:
    SARIF_SCHEMA = json.load(fh)


def _finding(title, sev, **kw):
    d = {"title": title, "type": title, "severity": sev, "url": "http://t/x",
         "owasp_id": "A03:2021", "cwe_id": "CWE-89",
         "verification_status": "suspected", "verification_reason": "heuristic",
         "source": "native"}
    d.update(kw)
    return d


def _data(findings):
    return {"target": "http://t/", "scanner_version": "2.0.0", "findings": findings}


def test_sarif_validates_against_schema():
    findings = [
        _finding("SQL Injection", "CRITICAL", verification_status="confirmed",
                 verification_reason="DB error signature",
                 cvss={"cvss_score": 9.8, "vector_string": "CVSS:3.1/..."}),
        _finding("Missing Header", "MEDIUM", owasp_id="A05:2021", cwe_id="CWE-693",
                 verification_status="suspected"),
        _finding("Info", "LOW", owasp_id="A05:2021",
                 verification_status="unverified"),
    ]
    doc = SarifReporter().build(_data(findings))
    jsonschema.validate(doc, SARIF_SCHEMA)       # raises on invalid
    assert doc["version"] == "2.1.0"
    assert doc["$schema"]
    assert doc["runs"][0]["tool"]["driver"]["name"]


def test_empty_findings_still_valid_sarif():
    doc = SarifReporter().build(_data([]))
    jsonschema.validate(doc, SARIF_SCHEMA)
    assert doc["runs"][0]["results"] == []


def test_severity_maps_to_level():
    findings = [_finding("a", "CRITICAL"), _finding("b", "HIGH"),
                _finding("c", "MEDIUM"), _finding("d", "LOW"),
                _finding("e", "INFORMATIONAL")]
    results = SarifReporter().build(_data(findings))["runs"][0]["results"]
    levels = [r["level"] for r in results]
    assert levels == ["error", "error", "warning", "note", "note"]


def test_verification_status_preserved_in_properties():
    findings = [_finding("x", "HIGH", verification_status="confirmed",
                         verification_reason="observed")]
    r = SarifReporter().build(_data(findings))["runs"][0]["results"][0]
    assert r["properties"]["verification_status"] == "confirmed"
    assert r["properties"]["verification_reason"] == "observed"
    assert r["properties"]["cwe"] == "CWE-89"
    assert r["properties"]["owasp"] == "A03:2021"


def test_no_region_invented_for_url_level_findings():
    doc = SarifReporter().build(_data([_finding("x", "HIGH")]))
    loc = doc["runs"][0]["results"][0]["locations"][0]
    assert "region" not in loc["physicalLocation"]
    assert loc["physicalLocation"]["artifactLocation"]["uri"] == "http://t/x"


def test_rules_deduplicated_and_indexed():
    findings = [_finding("SQLi", "HIGH", owasp_id="A03:2021"),
                _finding("SQLi2", "HIGH", owasp_id="A03:2021"),
                _finding("XSS", "MEDIUM", owasp_id="A03:2021")]
    doc = SarifReporter().build(_data(findings))
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    ids = [r["id"] for r in rules]
    assert ids == ["A03:2021"]                   # one rule, deduped
    for r in doc["runs"][0]["results"]:
        assert r["ruleIndex"] == 0


def test_llm_advisory_fields_carried_when_present():
    findings = [_finding("x", "HIGH", llm_verdict="false_positive",
                         llm_confidence=0.8, llm_model="m")]
    r = SarifReporter().build(_data(findings))["runs"][0]["results"][0]
    assert r["properties"]["llm_verdict"] == "false_positive"


def test_sarif_build_does_not_mutate_data():
    findings = [_finding("x", "HIGH")]
    data = _data(findings)
    before = copy.deepcopy(data)
    SarifReporter().build(data)
    assert data == before                        # other reporters unaffected


def test_sarif_save_roundtrips(tmp_path):
    path = SarifReporter().save(_data([_finding("x", "HIGH")]), tmp_path / "r.sarif")
    doc = json.loads(path.read_text(encoding="utf-8"))
    jsonschema.validate(doc, SARIF_SCHEMA)


def test_pipeline_output_is_valid_sarif():
    # End to end: classify + strip, then SARIF must still validate.
    raw = [_finding("SQL Injection", "CRITICAL", module="sqli",
                    verification_status="confirmed",
                    _response_body_full="secret body"),
           {"title": "Missing Header: CSP", "type": "hdr", "severity": "MEDIUM",
            "url": "http://t/", "owasp_id": "A05:2021", "module": "headers"}]
    scored, chains, summary = main.post_process(raw)
    strip_internal_fields(scored)
    doc = SarifReporter().build({"scanner_version": "2.0.0", "findings": scored})
    jsonschema.validate(doc, SARIF_SCHEMA)
    assert "secret body" not in json.dumps(doc)   # internal body never leaks
    statuses = {r["properties"]["verification_status"] for r in doc["runs"][0]["results"]}
    assert "confirmed" in statuses


_OFFICIAL_SCHEMA_PATH = os.path.join(os.path.dirname(__file__), "fixtures",
                                     "sarif-2.1.0.official.schema.json")


@pytest.mark.skipif(not os.path.exists(_OFFICIAL_SCHEMA_PATH),
                    reason="official SARIF 2.1.0 schema not vendored "
                           "(drop sarif-2.1.0.official.schema.json into tests/fixtures/)")
def test_sarif_validates_against_official_schema():
    """Full-spec validation. Runs only when the official schema file is present;
    until then the structural-subset tests above apply (documented limitation)."""
    with open(_OFFICIAL_SCHEMA_PATH, encoding="utf-8") as fh:
        official = json.load(fh)
    findings = [
        _finding("SQL Injection", "CRITICAL", verification_status="confirmed",
                 cvss={"cvss_score": 9.8, "vector_string": "CVSS:3.1/x"}),
        _finding("Missing Header", "MEDIUM", owasp_id="A05:2021", cwe_id="CWE-693"),
        _finding("Info", "LOW", verification_status="unverified"),
    ]
    doc = SarifReporter().build(_data(findings))
    validator_cls = jsonschema.validators.validator_for(official)
    validator = validator_cls(official, format_checker=jsonschema.FormatChecker())
    errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
    assert not errors, "; ".join(f"{list(e.path)}: {e.message}" for e in errors[:5])


def test_cli_has_sarif_flag():
    args = main.build_parser().parse_args(["-u", "http://x", "--sarif"])
    assert args.sarif is True
    assert main.build_parser().parse_args(["-u", "http://x"]).sarif is False
