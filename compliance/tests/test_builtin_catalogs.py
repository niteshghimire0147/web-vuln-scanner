"""The three built-in catalogs shipped in compliance/catalogs/ (§J.6).

Content assertions: every file parses, ships as ``0.1-proposed`` (never 1.0),
carries the framework's real effective date and source, keeps "not legal
advice" in its disclaimer, uses only real control ids, maps only mappable
finding kinds, and states the EU AI Act phase-in dates in its rationales.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from compliance.catalog import (BUILTIN_FRAMEWORKS, Catalog, builtin_catalog_dir,
                                load_builtin_catalogs, load_catalog)
from compliance.data_model import REQUIRED_DISCLAIMER_SUBSTRING
from compliance.engine import resolve_framework_names
from compliance.finding_kinds import FINDING_KINDS, MAPPABLE_KINDS, OTHER_KIND

#: The real obligations/subcategories/clauses each built-in catalog may use.
EXPECTED_CONTROL_IDS = {
    "eu_ai_act": ["Art.9", "Art.10", "Art.11", "Art.12", "Art.14", "Art.15", "Art.17"],
    "nist_ai_rmf": ["GV.6", "MP.4", "ME.2", "ME.3", "MG.1.3"],
    "iso_42001": ["6.1.2", "6.1.4", "8.3", "8.4", "9.1", "9.2"],
}

EXPECTED_DATES = {"eu_ai_act": "2024-08-01", "nist_ai_rmf": "2023-01-26",
                  "iso_42001": "2023-12-01"}

EXPECTED_SOURCE_FRAGMENTS = {"eu_ai_act": "Regulation (EU) 2024/1689",
                             "nist_ai_rmf": "AI RMF 1.0",
                             "iso_42001": "ISO/IEC 42001:2023"}

#: The exploitable-flaw kinds every built-in maps (the 10-kind core set).
CORE_KINDS = {"sql_injection", "xss", "ssrf", "access_control", "authentication",
              "api_security", "ai_risk", "transport_security", "secret_exposure",
              "known_vulnerability"}


def _catalogs() -> dict:
    catalogs = load_builtin_catalogs()
    assert set(catalogs) == set(BUILTIN_FRAMEWORKS)
    return catalogs


def _mapped_kinds(catalog: Catalog) -> set:
    return {m.type for control in catalog.controls for m in control.finding_types}


# ── Presence and identity ────────────────────────────────────────────────────
def test_all_three_builtin_catalogs_load():
    catalogs = _catalogs()
    assert sorted(catalogs) == ["eu_ai_act", "iso_42001", "nist_ai_rmf"]
    files = sorted(name for name in os.listdir(builtin_catalog_dir())
                   if name.endswith(".yaml"))
    assert files == ["eu_ai_act.yaml", "iso_42001.yaml", "nist_ai_rmf.yaml"]


def test_all_resolves_to_the_three_builtins():
    assert resolve_framework_names(["all"], _catalogs()) == [
        "eu_ai_act", "nist_ai_rmf", "iso_42001"]


@pytest.mark.parametrize("slug", list(BUILTIN_FRAMEWORKS))
def test_builtin_ships_as_proposed_not_certified(slug):
    catalog = _catalogs()[slug]
    assert catalog.framework == slug
    assert catalog.version == "0.1-proposed"
    assert "1.0" not in catalog.version and "certified" not in catalog.version


@pytest.mark.parametrize("slug,date", list(EXPECTED_DATES.items()))
def test_builtin_effective_date(slug, date):
    assert _catalogs()[slug].effective_date == date


@pytest.mark.parametrize("slug,fragment", list(EXPECTED_SOURCE_FRAGMENTS.items()))
def test_builtin_source(slug, fragment):
    assert fragment in _catalogs()[slug].source


def test_nist_catalog_names_the_rmf_version_it_maps_against():
    source = _catalogs()["nist_ai_rmf"].source
    assert "AI RMF 1.0" in source and "NIST AI 100-1" in source


@pytest.mark.parametrize("slug", list(BUILTIN_FRAMEWORKS))
def test_builtin_disclaimer_requires_not_legal_advice(slug):
    disclaimer = _catalogs()[slug].disclaimer
    assert REQUIRED_DISCLAIMER_SUBSTRING in disclaimer.lower()
    assert "0.1-proposed" in disclaimer


# ── Control ids and mapping discipline ───────────────────────────────────────
@pytest.mark.parametrize("slug", list(BUILTIN_FRAMEWORKS))
def test_control_ids_are_the_expected_real_obligations(slug):
    ids = [control.id for control in _catalogs()[slug].controls]
    assert ids == EXPECTED_CONTROL_IDS[slug]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("slug", list(BUILTIN_FRAMEWORKS))
def test_only_mappable_kinds_are_used(slug):
    kinds = _mapped_kinds(_catalogs()[slug])
    assert kinds <= set(MAPPABLE_KINDS)
    assert OTHER_KIND not in kinds                      # "other" is never mappable
    assert kinds <= set(FINDING_KINDS)


@pytest.mark.parametrize("slug", list(BUILTIN_FRAMEWORKS))
def test_core_web_finding_kinds_are_mapped(slug):
    assert CORE_KINDS <= _mapped_kinds(_catalogs()[slug])


@pytest.mark.parametrize("slug", list(BUILTIN_FRAMEWORKS))
def test_subdomain_discovery_is_left_unmapped(slug):
    # no built-in defensibly maps subdomain discovery: it falls back to None
    assert "subdomain_discovery" not in _mapped_kinds(_catalogs()[slug])


@pytest.mark.parametrize("slug", list(BUILTIN_FRAMEWORKS))
def test_unmapped_controls_explain_themselves(slug):
    catalog = _catalogs()[slug]
    unmapped = [c for c in catalog.controls if not c.finding_types]
    assert unmapped, f"{slug} lists obligations a web scan cannot evidence"
    for control in unmapped:
        assert control.description
        assert "No finding kind" in control.description


@pytest.mark.parametrize("slug", list(BUILTIN_FRAMEWORKS))
def test_every_mapping_carries_a_rationale(slug):
    for control in _catalogs()[slug].controls:
        for mapping in control.finding_types:
            assert mapping.rationale.strip()
            assert len(mapping.rationale) <= 500


# ── EU AI Act specifics: phase-in dates in the rationales ────────────────────
def test_eu_ai_act_rationales_state_the_phase_in_dates():
    catalog = _catalogs()["eu_ai_act"]
    rationales = [m.rationale for c in catalog.controls for m in c.finding_types]
    assert rationales
    for rationale in rationales:
        assert "2026-08-02" in rationale, rationale      # Annex III high-risk
        assert "2027-08-02" in rationale, rationale      # Annex I high-risk


def test_eu_ai_act_descriptions_state_the_phase_in_dates():
    for control in _catalogs()["eu_ai_act"].controls:
        assert "2026-08-02" in control.description, control.id


def test_eu_ai_act_maps_cybersecurity_and_risk_controls_only():
    catalog = _catalogs()["eu_ai_act"]
    mapped = [c.id for c in catalog.controls if c.finding_types]
    assert mapped == ["Art.9", "Art.15"]
    # 13 baseline → 17 (Phase 8) → 22 (Phase 12, §M.12).
    assert len(catalog.control("Art.15").finding_types) == 22
    assert {m.type for m in catalog.control("Art.9").finding_types} == {
        "open_port", "known_vulnerability"}


def test_iso_42001_covers_clauses_6_8_and_9():
    catalog = _catalogs()["iso_42001"]
    clauses = {control.id.split(".")[0] for control in catalog.controls}
    assert clauses == {"6", "8", "9"}


def test_nist_catalog_covers_all_four_functions():
    prefixes = {control.id.split(".")[0] for control in _catalogs()["nist_ai_rmf"].controls}
    assert prefixes == {"GV", "MP", "ME", "MG"}


def test_catalog_files_are_small_enough_to_ship():
    for name in ("eu_ai_act.yaml", "iso_42001.yaml", "nist_ai_rmf.yaml"):
        path = os.path.join(builtin_catalog_dir(), name)
        assert os.path.getsize(path) < 64 * 1024
        assert load_catalog(path).controls
