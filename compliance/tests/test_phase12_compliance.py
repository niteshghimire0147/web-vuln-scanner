"""Phase 12d compliance tests — the five new kinds, the catalogs and the
no-fabricated-mappings invariant (docs/AGENTIC_DESIGN.md §M.1, §M.12, §J.3, §J.6).

The five detection-depth kinds (`nosql_injection`, `ldap_injection`,
`xpath_injection`, `insecure_deserialization`, `graphql_issue`) are added to the
vocabulary (26 kinds, 25 mappable), the module/type/title dispatch and the four
"exploitable kinds" controls: EU AI Act Art.15, NIST ME.2 and MG.1.3, ISO 8.3.
The catalog version stays `0.1-proposed`.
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

KINDS = ("nosql_injection", "ldap_injection", "xpath_injection",
         "insecure_deserialization", "graphql_issue")
TARGET_CONTROLS = {
    "eu_ai_act": ["Art.15"],
    "nist_ai_rmf": ["ME.2", "MG.1.3"],
    "iso_42001": ["8.3"],
}
EXPECTED_COUNTS = {
    ("eu_ai_act", "Art.15"): 22,
    ("nist_ai_rmf", "ME.2"): 22,
    ("nist_ai_rmf", "MG.1.3"): 19,
    ("iso_42001", "8.3"): 19,
}


# ── Vocabulary ──────────────────────────────────────────────────────────────

def test_vocabulary_has_26_kinds_and_25_mappable():
    assert len(FINDING_KINDS) == 26
    assert len(MAPPABLE_KINDS) == 25
    for kind in KINDS:
        assert kind in FINDING_KINDS and kind in MAPPABLE_KINDS
    assert OTHER_KIND == "other" and OTHER_KIND not in MAPPABLE_KINDS
    # the Phase 12 group follows the Phase 8 injection group, in documentation order
    order = list(FINDING_KINDS)
    start = order.index("command_injection") + 1
    assert order[start:start + len(KINDS)] == list(KINDS)


@pytest.mark.parametrize("module,kind", [
    ("nosqli", "nosql_injection"), ("ldap", "ldap_injection"),
    ("xpath", "xpath_injection"), ("deser", "insecure_deserialization"),
    ("graphql", "graphql_issue"),
])
def test_module_dispatch_for_the_phase12_modules(module, kind):
    assert finding_kind({"module": module, "title": "anything"}) == kind


@pytest.mark.parametrize("ftype,kind", [
    ("NoSQL Injection", "nosql_injection"), ("LDAP Injection", "ldap_injection"),
    ("Insecure Deserialization", "insecure_deserialization"),
    ("XPath Injection", "xpath_injection"),
    ("GraphQL Issue", "graphql_issue"),
    ("GraphQL Introspection Enabled", "graphql_issue"),
    ("GraphQL Query Depth Not Limited", "graphql_issue"),
    ("GraphQL Alias Abuse Not Limited", "graphql_issue"),
    ("GraphQL Batching Abuse Not Limited", "graphql_issue"),
    ("GraphQL Error Disclosure", "graphql_issue"),
])
def test_explicit_type_dispatch_without_a_module(ftype, kind):
    assert finding_kind({"type": ftype}) == kind


@pytest.mark.parametrize("title,kind", [
    ("NoSQL Injection via URL parameter 'q'", "nosql_injection"),
    ("NoSQL Injection (Boolean-Based) via URL parameter 'q'", "nosql_injection"),
    ("LDAP Injection via URL parameter 'uid'", "ldap_injection"),
    ("XPath Injection via URL parameter 'title'", "xpath_injection"),
    ("Insecure Deserialization (java) at http://x/import", "insecure_deserialization"),
    ("Insecure Deserialization (pickle) at http://x/import", "insecure_deserialization"),
    ("GraphQL introspection enabled at http://x/graphql", "graphql_issue"),
    ("GraphQL query depth limit not enforced at http://x/graphql", "graphql_issue"),
    ("GraphQL alias abuse not limited at http://x/graphql", "graphql_issue"),
    ("GraphQL batching abuse not limited at http://x/graphql", "graphql_issue"),
    ("GraphQL verbose error disclosure at http://x/graphql", "graphql_issue"),
])
def test_title_fallback_without_a_module_or_type(title, kind):
    assert finding_kind({"title": title}) == kind


def test_nosql_titles_are_not_misread_as_sql_injection():
    # "nosql injection" contains "sql injection": the Phase 12 keyword must win
    assert finding_kind({"title": "NoSQL Injection via URL parameter 'q'"}) \
        == "nosql_injection"
    assert finding_kind({"title": "SQL Injection (Error-Based) in URL Parameter 'id'"}) \
        == "sql_injection"


# ── Catalogs ────────────────────────────────────────────────────────────────

def _catalogs():
    return load_builtin_catalogs()


@pytest.mark.parametrize("framework,control_id", [
    ("eu_ai_act", "Art.15"), ("nist_ai_rmf", "ME.2"),
    ("nist_ai_rmf", "MG.1.3"), ("iso_42001", "8.3"),
])
def test_the_four_controls_map_the_five_new_kinds(framework, control_id):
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
            assert not kinds & set(KINDS), f"{framework} {control.id} maps a Phase 12 kind"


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


def test_eu_ai_act_phase_in_dates_reach_the_new_rationales():
    catalog = _catalogs()["eu_ai_act"].control("Art.15")
    for kind in KINDS:
        rationale = catalog.rationale_for(kind)
        assert "2026-08-02" in rationale and "2027-08-02" in rationale, kind


# ── Zero fabricated mappings ────────────────────────────────────────────────

def _findings():
    return [
        {"module": "nosqli", "type": "NoSQL Injection", "url": "http://x/items?q=1",
         "title": "NoSQL Injection via URL parameter 'q'", "severity": "HIGH",
         "cwe_id": "CWE-943", "payload": "q[$ne]=",
         "evidence": "nosqli: http://x/items?q=1 param q marker Cast to ObjectId"},
        {"module": "ldap", "type": "LDAP Injection", "url": "http://x/dir?uid=1",
         "title": "LDAP Injection via URL parameter 'uid'", "severity": "HIGH",
         "cwe_id": "CWE-90", "payload": "*",
         "evidence": "ldap: http://x/dir?uid=1 param uid engine openldap marker ldap_search:"},
        {"module": "deser", "type": "Insecure Deserialization", "url": "http://x/import",
         "title": "Insecure Deserialization (java) at http://x/import", "severity": "HIGH",
         "cwe_id": "CWE-502",
         "evidence": "deser: http://x/import engine java marker java.io.InvalidClassException"},
        {"module": "xpath", "type": "XPath Injection", "url": "http://x/books?title=1",
         "title": "XPath Injection via URL parameter 'title'", "severity": "HIGH",
         "cwe_id": "CWE-643", "payload": "'",
         "evidence": "xpath: http://x/books?title=1 param title marker Invalid XPath"},
        {"module": "graphql", "type": "GraphQL Introspection Enabled",
         "url": "http://x/graphql",
         "title": "GraphQL introspection enabled at http://x/graphql",
         "severity": "INFORMATIONAL", "cwe_id": "CWE-200",
         "evidence": "graphql: http://x/graphql introspection types 7"},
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


def test_the_five_new_kinds_map_to_the_four_controls_per_framework():
    findings = _findings()[:5]
    block = apply_compliance(findings, ["all"])
    for finding in findings:
        by_fw = {ref["framework"]: ref["control_id"] for ref in finding["compliance_refs"]}
        assert by_fw["eu_ai_act"] == "Art.15"
        assert by_fw["iso_42001"] == "8.3"
        assert by_fw["nist_ai_rmf"] in ("ME.2", "MG.1.3")

    eu = next(fw for fw in block.frameworks if fw.framework == "eu_ai_act")
    rows = {row.control_id: row for row in eu.controls_assessed}
    assert rows["Art.15"].status == "finding"
    assert rows["Art.15"].findings
