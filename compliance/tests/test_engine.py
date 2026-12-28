"""Tests for compliance/engine.py + compliance/report_block.py (§J.1, §J.3, §J.4).

Deterministic mapping: findings → catalog controls, per-control rows
(``finding`` / ``no_finding``), the "no direct obligation" fallback,
``findings_without_control``, bounds and the no-fabrication hold point.
"""
import copy
import json
import os
import sys
import time

import pytest
import yaml

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from compliance.catalog import CatalogError, parse_catalog
from compliance.data_model import (NO_OBLIGATION_PREFIX, NOT_LEGAL_ADVICE, ComplianceRef,
                                   no_obligation_rationale)
from compliance.engine import (EVIDENCE_NOTE, apply_compliance, attach_refs,
                               build_compliance, map_framework,
                               resolve_framework_names)
from compliance.report_block import (MAX_EVIDENCE_IDS, MAX_FINDINGS_PER_CONTROL,
                                     MAX_WITHOUT_CONTROL, STATUS_FINDING,
                                     STATUS_NO_FINDING)

DEMO_CONTROLS = [
    {"id": "Art.15", "title": "Robustness, accuracy and cybersecurity",
     "description": "Cybersecurity requirements for the system.",
     "finding_types": [
         {"type": "sql_injection",
          "rationale": "An injection flaw defeats input integrity (Art. 15)."},
         {"type": "xss",
          "rationale": "Script injection defeats cybersecurity (Art. 15)."},
     ]},
    {"id": "Art.9", "title": "Risk management",
     "finding_types": [
         {"type": "xss",
          "rationale": "A script-injection flaw is a risk to manage (Art. 9)."},
     ]},
    {"id": "Art.11", "title": "Technical documentation",
     "finding_types": [
         {"type": "information_disclosure",
          "rationale": "Disclosure undermines the documented control set (Art. 11)."},
     ]},
]


def _catalog(controls=None, *, framework="demo_fw", version="0.1-proposed"):
    return parse_catalog({
        "framework": framework, "version": version,
        "effective_date": "2024-08-01", "source": "Demo Regulation (EU) 2099/1",
        "disclaimer": "Demo catalog; this is not legal advice.",
        "controls": copy.deepcopy(controls if controls is not None else DEMO_CONTROLS),
    })


def _finding(module, title, *, type_=None, endpoint="https://t.test/item?id=1",
             parameter="id", severity="HIGH", **extra):
    """A finding dict shaped like a collector finding (+ the module tag)."""
    finding = {"module": module, "type": type_ or title, "title": title,
               "severity": severity, "endpoint": endpoint, "parameter": parameter,
               "url": endpoint, "target": "https://t.test"}
    finding.update(extra)
    return finding


def _sql(i=1, **extra):
    return _finding("sqli", f"SQL Injection (Error-Based) in 'id' #{i}",
                    endpoint=f"https://t.test/item?id={i}", **extra)


def _xss(i=1, **extra):
    return _finding("xss", f"Reflected XSS in 'q' #{i}",
                    endpoint=f"https://t.test/s?q={i}", parameter="q", **extra)


def _port(i=1, **extra):
    return _finding("nmap", f"Open port {8000 + i}/tcp on t.test", type_="open_port",
                    endpoint=f"https://t.test/port/{i}", parameter="", **extra)


def _disclosure(i=1, **extra):
    return _finding("info", f"Verbose Error Message #{i}",
                    endpoint=f"https://t.test/e{i}", parameter="", **extra)


# ── Mapping ──────────────────────────────────────────────────────────────────
def test_finding_maps_to_every_control_listing_its_kind():
    catalog = _catalog()
    _, refs = map_framework([_sql()], catalog)
    assert [r.to_dict() for r in refs[0]] == [{
        "framework": "demo_fw", "control_id": "Art.15",
        "rationale": "An injection flaw defeats input integrity (Art. 15)."}]
    _, refs = map_framework([_xss()], catalog)
    assert [r.control_id for r in refs[0]] == ["Art.15", "Art.9"]   # catalog order
    assert refs[0][1].rationale == "A script-injection flaw is a risk to manage (Art. 9)."


def test_unmatched_finding_gets_none_ref_with_no_direct_obligation():
    _, refs = map_framework([_port()], _catalog())
    assert len(refs[0]) == 1
    ref = refs[0][0]
    assert (ref.framework, ref.control_id) == ("demo_fw", None)
    assert ref.rationale.startswith(NO_OBLIGATION_PREFIX)
    assert ref.rationale == ("no direct obligation for finding kind 'open_port' "
                             "in demo_fw 0.1-proposed")
    assert ref.rationale == no_obligation_rationale("open_port", "demo_fw", "0.1-proposed")


def test_unknown_kind_is_fail_closed_too():
    _, refs = map_framework([_finding("weird", "something novel")], _catalog())
    assert refs[0][0].control_id is None
    assert "finding kind 'other'" in refs[0][0].rationale


def test_findings_without_control_lists_unmapped_findings():
    findings = [_sql(), _port(1), _port(2)]
    report, _ = map_framework(findings, _catalog())
    assert len(report.findings_without_control) == 2
    for entry in report.findings_without_control:
        assert set(entry) == {"finding_fingerprint", "finding_kind", "rationale"}
        assert entry["finding_kind"] == "open_port"
        assert entry["rationale"].startswith(NO_OBLIGATION_PREFIX)
    unmapped = {e["finding_fingerprint"] for e in report.findings_without_control}
    for row in report.controls_assessed:
        assert not ({f.finding_fingerprint for f in row.findings} & unmapped)


def test_every_control_appears_once_in_catalog_order():
    report, _ = map_framework([_sql(), _xss(), _disclosure()], _catalog())
    assert [r.control_id for r in report.controls_assessed] == ["Art.15", "Art.9", "Art.11"]
    for row in report.controls_assessed:
        if row.status == STATUS_FINDING:
            assert row.findings and row.findings_total >= 1
        else:
            assert row.status == STATUS_NO_FINDING
            assert row.findings == () and row.findings_total == 0


def test_no_finding_rows_carry_the_disclaimer_and_scan_evidence():
    findings = [_sql(evidence_ref="ev-1")]
    report, _ = map_framework(findings, _catalog())
    rows = {r.control_id: r for r in report.controls_assessed}
    assert rows["Art.9"].status == STATUS_NO_FINDING
    assert rows["Art.9"].evidence_collected == ("ev-1",)      # run evidence, not mapped
    assert rows["Art.15"].status == STATUS_FINDING
    assert rows["Art.15"].evidence_collected == ("ev-1",)
    assert report.disclaimer == NOT_LEGAL_ADVICE
    assert "not legal advice" in report.disclaimer.lower()


def test_finding_rows_only_carry_the_evidence_of_their_own_findings():
    findings = [_sql(evidence_ref="ev-sql"), _disclosure(evidence_ref="ev-info")]
    report, _ = map_framework(findings, _catalog())
    rows = {r.control_id: r for r in report.controls_assessed}
    assert rows["Art.15"].evidence_collected == ("ev-sql",)
    assert rows["Art.11"].evidence_collected == ("ev-info",)


def test_empty_run_assesses_every_control_as_no_finding():
    report, refs = map_framework([], _catalog())
    assert refs == []
    assert [r.status for r in report.controls_assessed] == [STATUS_NO_FINDING] * 3
    assert all(r.evidence_collected == () for r in report.controls_assessed)
    assert report.findings_without_control == ()
    assert report.evidence_note == EVIDENCE_NOTE


# ── Report block: shape, disclaimer, no timestamps, no "compliant" ───────────
def test_block_shape_and_disclaimer():
    block, _ = build_compliance([_sql(evidence_ref="ev-1")], {"demo_fw": _catalog()},
                                ["demo_fw"])
    data = block.to_dict()
    assert set(data) == {"disclaimer", "frameworks"}
    assert data["disclaimer"] == NOT_LEGAL_ADVICE
    assert "not legal advice" in data["disclaimer"].lower()
    framework = data["frameworks"][0]
    assert set(framework) == {"framework", "catalog_version", "effective_date", "source",
                              "controls_assessed", "findings_without_control",
                              "disclaimer"}
    assert framework["framework"] == "demo_fw"
    assert framework["catalog_version"] == "0.1-proposed"
    assert framework["effective_date"] == "2024-08-01"
    assert framework["source"] == "Demo Regulation (EU) 2099/1"
    assert framework["disclaimer"] == NOT_LEGAL_ADVICE
    assert block.framework_names() == ["demo_fw"]
    row = framework["controls_assessed"][0]
    assert set(row) == {"control_id", "title", "status", "findings_total", "findings",
                        "evidence_collected"}
    assert set(row["findings"][0]) == {"finding_fingerprint", "title", "severity",
                                       "verification_status", "evidence_ref", "rationale"}
    json.dumps(data)                                  # JSON-serialisable


def test_no_finding_never_says_compliant():
    block, _ = build_compliance([_sql()], {"demo_fw": _catalog()}, ["demo_fw"])
    data = block.to_dict()
    statuses = {row["status"] for row in data["frameworks"][0]["controls_assessed"]}
    assert statuses == {"finding", "no_finding"}
    dumped = json.dumps(data).lower()
    for forbidden in ('"status": "compliant"', '"status": "satisfied"',
                      '"status": "pass"', '"compliant":'):
        assert forbidden not in dumped
    # the only occurrence of "compliant" is the disclaimer's "non-compliant"
    assert dumped.count("compliant") == dumped.count("non-compliant")


def test_no_timestamps_in_the_block():
    block, _ = build_compliance([_sql(), _port()], {"demo_fw": _catalog()}, ["demo_fw"])
    data = block.to_dict()

    def keys(node):
        if isinstance(node, dict):
            for key, value in node.items():
                yield str(key).lower()
                yield from keys(value)
        elif isinstance(node, list):
            for item in node:
                yield from keys(item)

    all_keys = list(keys(data))
    for key in all_keys:
        assert "timestamp" not in key and "generated_at" not in key
        assert not (key.startswith("time") or key.endswith("_time"))
    # the only date-like field is the catalog's effective_date
    assert "effective_date" in all_keys


def test_block_is_deterministic_across_runs_and_input_order():
    findings = [_sql(evidence_ref="ev-a"), _xss(evidence_ref="ev-b"), _port(),
                _disclosure()]
    catalog = _catalog()
    first, _ = build_compliance(findings, {"demo_fw": catalog}, ["demo_fw"])
    time.sleep(0.02)
    second, _ = build_compliance(list(reversed(findings)), {"demo_fw": catalog},
                                 ["demo_fw"])
    assert first.to_dict() == second.to_dict()


def test_findings_inside_a_row_are_ordered_by_fingerprint():
    findings = [_sql(i) for i in range(1, 6)]
    report, _ = map_framework(findings, _catalog())
    fingerprints = [f.finding_fingerprint for f in report.controls_assessed[0].findings]
    assert fingerprints == sorted(fingerprints)


# ── No fabricated mappings (hold point) ──────────────────────────────────────
def test_no_fabricated_mappings():
    catalog = _catalog()
    known = {control.id: control for control in catalog.controls}
    findings = [_sql(), _xss(), _disclosure(), _port(), _finding("weird", "novel")]
    report, refs = map_framework(findings, catalog)
    from compliance.finding_kinds import finding_kind
    from core.result_collector import _fingerprint

    for finding, per_finding in zip(findings, refs):
        kind = finding_kind(finding)
        for ref in per_finding:
            if ref.control_id is None:
                assert ref.rationale.startswith(NO_OBLIGATION_PREFIX)
            else:
                assert ref.control_id in known
                assert ref.rationale == known[ref.control_id].rationale_for(kind)
    fingerprints = {_fingerprint(f) for f in findings}
    for row in report.controls_assessed:
        assert row.control_id in known
        for entry in row.findings:
            assert entry.finding_fingerprint in fingerprints


def test_preset_fp_is_used_as_the_fingerprint():
    finding = _sql(fp="fp-preset-0001")
    report, _ = map_framework([finding], _catalog())
    assert report.controls_assessed[0].findings[0].finding_fingerprint == "fp-preset-0001"


def test_verification_status_and_severity_pass_through():
    finding = _sql(severity="CRITICAL", verification_status="suspected", evidence_ref="ev-9")
    entry = map_framework([finding], _catalog())[0].controls_assessed[0].findings[0]
    assert (entry.severity, entry.verification_status, entry.evidence_ref) == (
        "CRITICAL", "suspected", "ev-9")
    # a finding without a verification status is reported as "unverified"
    entry = map_framework([_sql()], _catalog())[0].controls_assessed[0].findings[0]
    assert entry.verification_status == "unverified"
    assert entry.evidence_ref is None


# ── Evidence notes and bounds ────────────────────────────────────────────────
def test_evidence_note_only_when_the_run_captured_no_evidence_ids():
    report, _ = map_framework([_sql()], _catalog())          # native-only style finding
    assert report.evidence_note == EVIDENCE_NOTE
    assert "evidence_note" in report.to_dict()
    assert all(row.evidence_collected == () for row in report.controls_assessed)

    report, _ = map_framework([_sql(evidence_ref="ev-1")], _catalog())
    assert report.evidence_note is None
    assert "evidence_note" not in report.to_dict()


def test_evidence_ids_from_evidence_refs_list_are_collected():
    finding = _sql(evidence_refs=["ev-2", "ev-1", "ev-1"])
    report, _ = map_framework([finding], _catalog())
    assert report.evidence_note is None
    assert report.controls_assessed[0].evidence_collected == ("ev-1", "ev-2")
    assert report.controls_assessed[0].findings[0].evidence_ref == "ev-2"


def test_findings_per_control_are_capped_with_a_total():
    findings = [_sql(i) for i in range(1, MAX_FINDINGS_PER_CONTROL + 6)]
    row = map_framework(findings, _catalog())[0].controls_assessed[0]
    assert len(row.findings) == MAX_FINDINGS_PER_CONTROL
    assert row.findings_total == MAX_FINDINGS_PER_CONTROL + 5


def test_evidence_ids_are_capped():
    findings = [_disclosure(i, evidence_ref=f"ev-{i:04d}")
                for i in range(1, MAX_EVIDENCE_IDS + 21)]
    rows = {r.control_id: r for r in map_framework(findings, _catalog())[0].controls_assessed}
    assert len(rows["Art.11"].evidence_collected) == MAX_EVIDENCE_IDS
    assert len(rows["Art.15"].evidence_collected) == MAX_EVIDENCE_IDS   # no_finding row


def test_findings_without_control_is_capped():
    findings = [_port(i) for i in range(1, MAX_WITHOUT_CONTROL + 51)]
    report, _ = map_framework(findings, _catalog())
    assert len(report.findings_without_control) == MAX_WITHOUT_CONTROL


# ── Multiple frameworks, refs and catalogs on disk ───────────────────────────
def _second_catalog():
    return parse_catalog({
        "framework": "second_fw", "version": "0.9",
        "effective_date": "2023-01-26", "source": "Second Framework 1.0",
        "disclaimer": "Second demo catalog; not legal advice.",
        "controls": [{"id": "GV.1", "title": "Govern",
                      "finding_types": [{"type": "open_port",
                                         "rationale": "Exposed services are governed."}]}],
    })


def test_multi_framework_block_and_refs():
    catalogs = {"demo_fw": _catalog(), "second_fw": _second_catalog()}
    findings = [_sql(), _port()]
    block, refs = build_compliance(findings, catalogs, ["second_fw", "demo_fw"])
    assert block.framework_names() == ["second_fw", "demo_fw"]     # request order
    assert [r.framework for r in refs[0]] == ["second_fw", "demo_fw"]
    assert refs[0][0].control_id is None and refs[0][1].control_id == "Art.15"
    assert all(isinstance(ref, ComplianceRef) for per in refs for ref in per)
    assert refs[1][0].control_id == "GV.1" and refs[1][1].control_id is None
    assert len(refs[0]) == 2 and len(refs[1]) == 2


def test_attach_refs_adds_compliance_refs_additively():
    findings = [_sql()]
    before = json.dumps(findings, sort_keys=True)
    attach_refs(findings, [[]])
    assert json.dumps(findings, sort_keys=True) == before        # untouched, no key
    assert "compliance_refs" not in findings[0]

    catalogs = {"demo_fw": _catalog(), "second_fw": _second_catalog()}
    _, refs = build_compliance(findings, catalogs, ["demo_fw", "second_fw"])
    assert "compliance_refs" not in findings[0]                  # only attach_refs adds it
    attach_refs(findings, refs)
    assert findings[0]["compliance_refs"] == [
        {"framework": "demo_fw", "control_id": "Art.15",
         "rationale": "An injection flaw defeats input integrity (Art. 15)."},
        {"framework": "second_fw", "control_id": None,
         "rationale": "no direct obligation for finding kind 'sql_injection' "
                      "in second_fw 0.9"},
    ]
    # the existing finding fields are all still there
    assert findings[0]["module"] == "sqli" and findings[0]["severity"] == "HIGH"


def test_apply_compliance_end_to_end_with_a_catalog_file(tmp_path):
    path = tmp_path / "demo.yaml"
    path.write_text(yaml.safe_dump({
        "framework": "demo_fw", "version": "0.1-proposed",
        "effective_date": "2024-08-01", "source": "Demo Regulation (EU) 2099/1",
        "disclaimer": "Demo catalog; this is not legal advice.",
        "controls": DEMO_CONTROLS,
    }, sort_keys=False), encoding="utf-8")
    findings = [_sql(evidence_ref="ev-1"), _port()]
    block = apply_compliance(findings, ["demo_fw"], catalog_paths=[str(path)])
    assert block.framework_names() == ["demo_fw"]
    assert findings[0]["compliance_refs"][0]["control_id"] == "Art.15"
    assert findings[1]["compliance_refs"][0]["control_id"] is None
    data = block.to_dict()
    assert data["disclaimer"] == NOT_LEGAL_ADVICE
    assert data["frameworks"][0]["findings_without_control"][0]["finding_kind"] == "open_port"


def test_apply_compliance_rejects_an_unknown_framework(tmp_path):
    path = tmp_path / "demo.yaml"
    path.write_text(yaml.safe_dump({
        "framework": "demo_fw", "version": "0.1", "effective_date": "2024-08-01",
        "source": "s", "disclaimer": "not legal advice", "controls": DEMO_CONTROLS,
    }, sort_keys=False), encoding="utf-8")
    with pytest.raises(CatalogError, match="unknown compliance framework"):
        apply_compliance([_sql()], ["nope"], catalog_paths=[str(path)])


def test_resolve_framework_names_expands_all_and_validates():
    catalogs = {"eu_ai_act": _catalog(framework="eu_ai_act"),
                "iso_42001": _catalog(framework="iso_42001"),
                "zeta_fw": _catalog(framework="zeta_fw"),
                "alpha_fw": _catalog(framework="alpha_fw")}
    assert resolve_framework_names(["all"], catalogs) == [
        "eu_ai_act", "iso_42001", "alpha_fw", "zeta_fw"]
    assert resolve_framework_names(["zeta_fw", "eu_ai_act", "zeta_fw"], catalogs) == [
        "zeta_fw", "eu_ai_act"]
    with pytest.raises(CatalogError, match="alpha_fw"):
        resolve_framework_names(["nope"], catalogs)
