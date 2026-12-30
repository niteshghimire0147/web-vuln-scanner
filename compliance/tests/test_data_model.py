"""Tests for compliance/data_model.py and the package surface (§J.1)."""
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import compliance
from compliance.data_model import (NO_OBLIGATION_PREFIX, NOT_LEGAL_ADVICE,
                                   REQUIRED_DISCLAIMER_SUBSTRING, ComplianceRef,
                                   no_obligation_rationale)


def test_package_exports():
    assert compliance.ComplianceRef is ComplianceRef
    assert compliance.NOT_LEGAL_ADVICE == NOT_LEGAL_ADVICE


def test_not_legal_advice_constant():
    lowered = NOT_LEGAL_ADVICE.lower()
    assert REQUIRED_DISCLAIMER_SUBSTRING in lowered
    assert NOT_LEGAL_ADVICE == NOT_LEGAL_ADVICE.strip()
    assert 0 < len(NOT_LEGAL_ADVICE) <= 500
    # "no finding" is explicitly not compliance
    assert "no finding" in lowered and "non-compliant" in lowered


def test_ref_to_dict_is_json_serialisable_and_ordered():
    ref = ComplianceRef(framework="eu_ai_act", control_id="Art.15",
                        rationale="why it maps")
    data = ref.to_dict()
    assert data == {"framework": "eu_ai_act", "control_id": "Art.15",
                    "rationale": "why it maps"}
    assert list(data) == ["framework", "control_id", "rationale"]
    unmapped = ComplianceRef(framework="eu_ai_act", control_id=None,
                             rationale=no_obligation_rationale("open_port", "eu_ai_act",
                                                               "0.1-proposed"))
    assert unmapped.to_dict()["control_id"] is None
    assert unmapped.to_dict()["rationale"].startswith(NO_OBLIGATION_PREFIX)


def test_ref_is_frozen_and_hashable():
    ref = ComplianceRef(framework="fw", control_id=None, rationale="r")
    with pytest.raises(Exception):
        ref.control_id = "X"                                        # type: ignore[misc]
    assert {ref} == {ComplianceRef(framework="fw", control_id=None, rationale="r")}


@pytest.mark.parametrize("kwargs", [
    {"framework": "", "control_id": None, "rationale": "r"},
    {"framework": "  ", "control_id": None, "rationale": "r"},
    {"framework": None, "control_id": None, "rationale": "r"},
    {"framework": "fw", "control_id": "", "rationale": "r"},
    {"framework": "fw", "control_id": "   ", "rationale": "r"},
    {"framework": "fw", "control_id": "Art.15", "rationale": ""},
    {"framework": "fw", "control_id": "Art.15", "rationale": "   "},
    {"framework": "fw", "control_id": "Art.15", "rationale": None},
])
def test_invalid_refs_are_rejected(kwargs):
    with pytest.raises(ValueError):
        ComplianceRef(**kwargs)


def test_no_obligation_rationale_names_kind_and_catalog():
    text = no_obligation_rationale("subdomain_discovery", "eu_ai_act", "0.1-proposed")
    assert text == ("no direct obligation for finding kind 'subdomain_discovery' "
                    "in eu_ai_act 0.1-proposed")
    assert text.startswith(NO_OBLIGATION_PREFIX)
