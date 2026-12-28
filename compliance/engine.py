"""Deterministic compliance mapping engine (docs/AGENTIC_DESIGN.md §J.3, §J.4).

Pure function of (findings, catalogs, requested frameworks): no LLM, no network,
no clock, no randomness. Per finding and framework it emits a
:class:`~compliance.data_model.ComplianceRef` — a real catalog control id plus
that control's rationale for the finding's kind, or ``control_id=None`` with a
"no direct obligation" rationale (fail-closed; a control id is never invented).
Per catalog control it emits a :class:`~compliance.report_block.ControlResult`
row: the mapped findings (``status="finding"``) or ``status="no_finding"`` —
which means "no finding was raised during this scan", never "compliant".
"""
from __future__ import annotations

from typing import Any, Dict, List, Mapping, Sequence, Tuple

from core.result_collector import _fingerprint

from compliance.catalog import BUILTIN_FRAMEWORKS, Catalog, CatalogError, load_catalogs
from compliance.data_model import NOT_LEGAL_ADVICE, ComplianceRef, no_obligation_rationale
from compliance.finding_kinds import finding_kind
from compliance.report_block import (
    ComplianceBlock, ControlFinding, ControlResult, FrameworkReport,
    MAX_EVIDENCE_IDS, MAX_FINDINGS_PER_CONTROL, MAX_RATIONALE_CHARS, MAX_TITLE_CHARS,
    MAX_WITHOUT_CONTROL, STATUS_FINDING, STATUS_NO_FINDING, clip,
)

#: Framework-level note when the run captured no evidence ids (§J.4).
EVIDENCE_NOTE = (
    "no evidence ids were captured for this run (evidence refs are recorded when "
    "the agentic evidence store is active); findings were mapped from the scan "
    "results alone"
)


def _evidence_ids(finding: Mapping[str, Any]) -> List[str]:
    """The evidence ids a finding references (``evidence_ref`` / ``evidence_refs``)."""
    ids: List[str] = []
    single = finding.get("evidence_ref")
    if isinstance(single, str) and single.strip():
        ids.append(single.strip())
    many = finding.get("evidence_refs")
    if isinstance(many, (list, tuple)):
        for item in many:
            if isinstance(item, str) and item.strip():
                ids.append(item.strip())
    return ids


def _fingerprint_of(finding: Mapping[str, Any]) -> str:
    """The finding's stable fingerprint (pre-set ``fp``, else the collector's hash)."""
    preset = finding.get("fp")
    if isinstance(preset, str) and preset.strip():
        return preset.strip()
    return _fingerprint(dict(finding))


def resolve_framework_names(names: Sequence[str],
                            catalogs: Mapping[str, Catalog]) -> List[str]:
    """Expand ``all`` and validate framework names against the loaded catalogs (§J.5).

    ``all`` is every loaded framework: the built-ins in their documented order,
    then operator-supplied frameworks sorted by slug. Explicit names keep the
    order given (duplicates collapse). An unknown name raises :class:`CatalogError`.
    """
    if "all" in names:
        ordered = [fw for fw in BUILTIN_FRAMEWORKS if fw in catalogs]
        ordered += sorted(fw for fw in catalogs if fw not in BUILTIN_FRAMEWORKS)
        return ordered
    resolved: List[str] = []
    for name in names:
        if name not in catalogs:
            raise CatalogError(
                f"unknown compliance framework {name!r}; available: "
                f"{', '.join(sorted(catalogs)) or '(none)'}")
        if name not in resolved:
            resolved.append(name)
    return resolved


def _control_finding(finding: Mapping[str, Any], fingerprint: str,
                     rationale: str) -> ControlFinding:
    """The ``findings[]`` entry of one mapped finding (§J.4)."""
    ids = _evidence_ids(finding)
    return ControlFinding(
        finding_fingerprint=fingerprint,
        title=clip(finding.get("title"), MAX_TITLE_CHARS),
        severity=clip(finding.get("severity"), 40),
        verification_status=clip(finding.get("verification_status") or "unverified", 40),
        evidence_ref=ids[0] if ids else None,
        rationale=clip(rationale, MAX_RATIONALE_CHARS),
    )


def map_framework(findings: Sequence[Mapping[str, Any]],
                  catalog: Catalog
                  ) -> Tuple[FrameworkReport, List[List[ComplianceRef]]]:
    """Map *findings* onto one *catalog* (§J.3).

    Returns the framework block and, per finding (in finding order), its refs
    for this framework: one ref per control listing the finding's kind, or a
    single ``control_id=None`` ref when no control maps the kind. A finding is
    never left without a ref for a mapped framework.
    """
    findings = list(findings)
    kinds = [finding_kind(finding) for finding in findings]
    fingerprints = [_fingerprint_of(finding) for finding in findings]
    scan_evidence = sorted({eid for finding in findings
                            for eid in _evidence_ids(finding)})

    control_maps: List[Tuple[Any, Dict[str, str]]] = [
        (control, {m.type: m.rationale for m in control.finding_types})
        for control in catalog.controls
    ]

    rows: List[ControlResult] = []
    for control, mapping in control_maps:
        matched = [idx for idx, kind in enumerate(kinds) if kind in mapping]
        row_findings = [_control_finding(findings[idx], fingerprints[idx],
                                         mapping[kinds[idx]]) for idx in matched]
        row_findings.sort(key=lambda cf: (cf.finding_fingerprint, cf.title, cf.rationale))
        if matched:
            evidence = sorted({eid for idx in matched
                               for eid in _evidence_ids(findings[idx])})
        else:
            evidence = scan_evidence          # nothing mapped: the run's evidence
        rows.append(ControlResult(
            control_id=control.id,
            title=clip(control.title, MAX_TITLE_CHARS),
            status=STATUS_FINDING if matched else STATUS_NO_FINDING,
            findings=tuple(row_findings[:MAX_FINDINGS_PER_CONTROL]),
            evidence_collected=tuple(evidence[:MAX_EVIDENCE_IDS]),
            findings_total=len(matched),
        ))

    refs: List[List[ComplianceRef]] = []
    unmapped: List[Dict[str, str]] = []
    for idx, kind in enumerate(kinds):
        hits = [(control.id, mapping[kind]) for control, mapping in control_maps
                if kind in mapping]
        if hits:
            refs.append([ComplianceRef(catalog.framework, control_id,
                                       clip(rationale, MAX_RATIONALE_CHARS))
                         for control_id, rationale in hits])
        else:
            rationale = no_obligation_rationale(kind, catalog.framework,
                                                catalog.version)
            refs.append([ComplianceRef(catalog.framework, None, rationale)])
            unmapped.append({"finding_fingerprint": fingerprints[idx],
                             "finding_kind": kind, "rationale": rationale})
    unmapped.sort(key=lambda entry: (entry["finding_fingerprint"],
                                     entry["finding_kind"]))

    report = FrameworkReport(
        framework=catalog.framework,
        catalog_version=catalog.version,
        effective_date=catalog.effective_date,
        source=catalog.source,
        controls_assessed=tuple(rows),
        findings_without_control=tuple(unmapped[:MAX_WITHOUT_CONTROL]),
        disclaimer=NOT_LEGAL_ADVICE,
        evidence_note=None if scan_evidence else EVIDENCE_NOTE,
    )
    return report, refs


def build_compliance(
    findings: Sequence[Mapping[str, Any]],
    catalogs: Mapping[str, Catalog],
    frameworks: Sequence[str],
) -> Tuple[ComplianceBlock, List[List[ComplianceRef]]]:
    """The compliance block for *frameworks* (§J.4) plus per-finding refs (§J.1).

    ``frameworks`` are framework slugs already validated against *catalogs*
    (see :func:`resolve_framework_names`); block order follows the request.
    """
    reports: List[FrameworkReport] = []
    refs_by_finding: List[List[ComplianceRef]] = [[] for _ in findings]
    for name in frameworks:
        report, framework_refs = map_framework(findings, catalogs[name])
        reports.append(report)
        for index, per_finding in enumerate(framework_refs):
            refs_by_finding[index].extend(per_finding)
    return ComplianceBlock(frameworks=tuple(reports)), refs_by_finding


def attach_refs(findings: Sequence[Dict[str, Any]],
                refs_by_finding: Sequence[Sequence[ComplianceRef]]) -> None:
    """Attach ``compliance_refs`` to each finding (in place) — additive only (§J.1).

    Called only when ``--compliance`` is on; with no requested framework (or no
    refs) the findings are left untouched, so a run with compliance off stays
    byte-identical to the previous tag.
    """
    for finding, refs in zip(findings, refs_by_finding):
        if isinstance(finding, dict) and refs:
            finding["compliance_refs"] = [ref.to_dict() for ref in refs]


def apply_compliance(
    findings: Sequence[Dict[str, Any]],
    frameworks: Sequence[str],
    catalog_paths: Sequence[str] = (),
) -> ComplianceBlock:
    """Load the catalogs, build the block and attach the per-finding refs (§J.5).

    The block is built **before** the refs are attached, so the mapping sees the
    same finding dicts the reporters would print without compliance.
    """
    catalogs = load_catalogs(catalog_paths)
    names = resolve_framework_names(frameworks, catalogs)
    block, refs_by_finding = build_compliance(findings, catalogs, names)
    attach_refs(findings, refs_by_finding)
    return block
