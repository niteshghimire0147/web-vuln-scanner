"""Phase 8c compliance tests — the four new kinds, the catalogs, and the
no-fabricated-mappings invariant (docs/AGENTIC_DESIGN.md §L.3, §J.6, §J.7).

The four injection kinds (`lfi`, `ssti`, `xxe`, `command_injection`) are added
to the vocabulary (26 kinds, 25 mappable after Phase 12 — 21 / 20 in this
batch), the module/type/title dispatch and the four "exploitable kinds"
controls: EU AI Act Art.15, NIST ME.2 and MG.1.3, ISO 8.3. The catalog version
stays `0.1-proposed` (operator ruling C4).
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from compliance.catalog import load_builtin_catalogs
from compliance.data_model import (NO_OBLIGATION_PREFIX, NOT_LEGAL_ADVICE,
                                   REQUIRED_DISCLAIMER_SUBSTRING)
from compliance.engine import apply_compliance
from compliance.finding_kinds import (FINDING_KINDS, MAPPABLE_KINDS, OTHER_KIND,
                                      finding_kind)

KINDS = ("lfi", "ssti", "xxe", "command_injection")
TARGET_CONTROLS = {
    "eu_ai_act": ["Art.15"],
    "nist_ai_rmf": ["ME.2", "MG.1.3"],
    "iso_42001": ["8.3"],
}
#: Phase 12d (§M.12): the five Phase 12 kinds extend each control by 5
#: (Art.15 17→22, ME.2 17→22, MG.1.3 14→19, ISO 8.3 14→19).
EXPECTED_COUNTS = {
    ("eu_ai_act", "Art.15"): 22,
    ("nist_ai_rmf", "ME.2"): 22,
    ("nist_ai_rmf", "MG.1.3"): 19,
    ("iso_42001", "8.3"): 19,
}


# ── Vocabulary ──────────────────────────────────────────────────────────────

def test_vocabulary_has_26_kinds_and_25_mappable():
    # 21 / 20 after Phase 8; 26 / 25 after Phase 12 (§M.12).
    assert len(FINDING_KINDS) == 26
    assert len(MAPPABLE_KINDS) == 25
    for kind in KINDS:
        assert kind in FINDING_KINDS and kind in MAPPABLE_KINDS
    assert OTHER_KIND == "other" and OTHER_KIND not in MAPPABLE_KINDS
    # the injection group sits after ssrf, in documentation order
    order = list(FINDING_KINDS)
    assert order[order.index("ssrf") + 1:order.index("ssrf") + 5] == list(KINDS)


@pytest.mark.parametrize("module,kind", [
    ("lfi", "lfi"), ("ssti", "ssti"), ("xxe", "xxe"), ("cmdi", "command_injection"),
])
def test_module_dispatch_for_the_phase8_modules(module, kind):
    assert finding_kind({"module": module, "title": "anything"}) == kind


@pytest.mark.parametrize("ftype,kind", [
    ("Local File Inclusion", "lfi"),
    ("Server-Side Template Injection", "ssti"),
    ("XML External Entity Injection", "xxe"),
    ("Command Injection", "command_injection"),
])
def test_explicit_type_dispatch_without_a_module(ftype, kind):
    assert finding_kind({"type": ftype}) == kind


@pytest.mark.parametrize("title,kind", [
    ("Local File Inclusion via URL parameter 'file'", "lfi"),
    ("Server-Side Template Injection via 'q'", "ssti"),
    ("XML External Entity Injection via 'xml'", "xxe"),
    ("Command Injection via 'host'", "command_injection"),
    ("Command Injection (Time-Based) via 'host'", "command_injection"),
])
def test_title_fallback_without_a_module_or_type(title, kind):
    assert finding_kind({"title": title}) == kind


# ── Catalogs ────────────────────────────────────────────────────────────────

def _catalogs():
    return load_builtin_catalogs()


@pytest.mark.parametrize("framework,control_id", [
    ("eu_ai_act", "Art.15"), ("nist_ai_rmf", "ME.2"),
    ("nist_ai_rmf", "MG.1.3"), ("iso_42001", "8.3"),
])
def test_the_four_controls_map_the_four_new_kinds(framework, control_id):
    control = _catalogs()[framework].control(control_id)
    kinds = [m.type for m in control.finding_types]
    for kind in KINDS:
        assert kind in kinds, f"{framework} {control_id} misses {kind}"
        rationale = control.rationale_for(kind)
        assert rationale and len(rationale) > 40
    assert len(kinds) == EXPECTED_COUNTS[(framework, control_id)]


def test_no_other_control_gained_the_new_kinds():
    for framework, catalog in _catalogs().items():
        for control in catalog.controls:
            if control.id in TARGET_CONTROLS[framework]:
                continue
            kinds = {m.type for m in control.finding_types}
            assert not kinds & set(KINDS), f"{framework} {control.id} maps a Phase 8 kind"


def test_other_controls_keep_their_mappings():
    catalogs = _catalogs()
    assert {m.type for m in catalogs["eu_ai_act"].control("Art.9").finding_types} == {
        "open_port", "known_vulnerability"}
    assert catalogs["eu_ai_act"].control("Art.17").finding_types == ()
    assert {m.type for m in catalogs["iso_42001"].control("8.4").finding_types} == {
        "information_disclosure", "secret_exposure"}
    assert {m.type for m in catalogs["nist_ai_rmf"].control("GV.6").finding_types} == {
        "known_vulnerability", "service_version"}


def test_catalog_versions_and_disclaimers_are_unchanged():
    for framework, catalog in _catalogs().items():
        assert catalog.version == "0.1-proposed", framework
        assert REQUIRED_DISCLAIMER_SUBSTRING in catalog.disclaimer.lower()
    assert REQUIRED_DISCLAIMER_SUBSTRING in NOT_LEGAL_ADVICE.lower()


# ── Zero fabricated mappings ────────────────────────────────────────────────

def _findings():
    return [
        {"module": "lfi", "type": "Local File Inclusion", "url": "http://x/f?f=1",
         "title": "Local File Inclusion via URL parameter 'f'", "severity": "HIGH",
         "cwe_id": "CWE-22", "evidence": "lfi: http://x/f?f=1 param f file passwd "
                                         "marker root:x:0:0:"},
        {"module": "ssti", "type": "Server-Side Template Injection",
         "url": "http://x/r?q=1",
         "title": "Server-Side Template Injection via URL parameter 'q'",
         "severity": "HIGH", "cwe_id": "CWE-1336", "payload": "{{7*7}}",
         "evidence": "ssti: http://x/r?q=1 param q expr {{7*7}} result 49"},
        {"module": "xxe", "type": "XML External Entity Injection",
         "url": "http://x/api/xml?xml=1",
         "title": "XML External Entity Injection via 'xml'", "severity": "HIGH",
         "cwe_id": "CWE-611", "evidence": "xxe: http://x/api/xml?xml=1 param xml "
                                          "file passwd marker root:x:0:0:"},
        {"module": "cmdi", "type": "Command Injection", "url": "http://x/p?h=1",
         "title": "Command Injection via 'h'", "severity": "CRITICAL",
         "cwe_id": "CWE-78", "evidence": "cmdi: http://x/p?h=1 param h marker uid="},
        {"module": "subdomains", "type": "subdomain_discovery", "url": "http://x/",
         "title": "Subdomain discovered: api.x.test", "severity": "INFO"},
    ]


def test_every_ref_names_a_real_control_or_the_no_obligation_fallback():
    findings = _findings()
    block = apply_compliance(findings, ["all"])
    catalogs = _catalogs()
    assert {fw.framework for fw in block.frameworks} == set(catalogs)

    for finding in findings:
        refs = finding["compliance_refs"]
        assert refs, "a finding is never left without a ref for a requested framework"
        for ref in refs:
            catalog = catalogs[ref["framework"]]
            if ref["control_id"] is None:
                assert ref["rationale"].startswith(NO_OBLIGATION_PREFIX)
                continue
            control = catalog.control(ref["control_id"])
            assert control is not None, f"invented control {ref['control_id']!r}"
            assert ref["rationale"] == control.rationale_for(finding_kind(finding))


def test_the_four_new_kinds_map_to_the_four_controls_per_framework():
    findings = _findings()[:4]
    block = apply_compliance(findings, ["all"])
    for finding in findings:
        by_fw = {ref["framework"]: ref["control_id"] for ref in finding["compliance_refs"]}
        assert by_fw["eu_ai_act"] == "Art.15"
        assert by_fw["iso_42001"] == "8.3"
        assert by_fw["nist_ai_rmf"] in ("ME.2", "MG.1.3")

    # the block reports Art.15 as "finding" with the four mapped findings
    eu = next(fw for fw in block.frameworks if fw.framework == "eu_ai_act")
    rows = {row.control_id: row for row in eu.controls_assessed}
    assert rows["Art.15"].status == "finding"
    assert rows["Art.15"].findings


def test_unmapped_kind_uses_the_no_obligation_rationale():
    finding = _findings()[-1]                       # subdomains: mapped by no built-in
    apply_compliance([finding], ["all"])
    refs = finding["compliance_refs"]
    assert len(refs) == 3
    assert all(ref["control_id"] is None for ref in refs)
    assert all(ref["rationale"].startswith(NO_OBLIGATION_PREFIX) for ref in refs)

