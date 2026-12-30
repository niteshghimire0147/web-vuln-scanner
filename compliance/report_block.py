"""Output shapes of the compliance report block (docs/AGENTIC_DESIGN.md §J.4).

Pure data: these shapes are produced by :mod:`compliance.engine` and consumed by
the reporters (5b). There are **no timestamps** anywhere in the block, so the
block is a deterministic function of (findings, catalogs, requested frameworks).

Semantics (§J.4, §J.7): a ``no_finding`` row means *no finding was raised during
this scan for the findings mapped to this control* — it never means "compliant".
Every framework block carries the disclaimer; the block itself carries it once
more at the top.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from compliance.data_model import NOT_LEGAL_ADVICE

# ── Bounds (§J.4) ─────────────────────────────────────────────────────────────
MAX_FINDINGS_PER_CONTROL = 50
MAX_EVIDENCE_IDS = 200
MAX_WITHOUT_CONTROL = 200
MAX_RATIONALE_CHARS = 500
MAX_TITLE_CHARS = 200

#: Per-control status values (§J.3/§J.4).
STATUS_FINDING = "finding"
STATUS_NO_FINDING = "no_finding"

#: What a ``no_finding`` row means — "no finding was raised", never "compliant".
NO_FINDING_NOTE = ("no finding was raised during this scan; this does not mean "
                   "the control is satisfied")


def clip(text: Any, limit: int) -> str:
    """*text* as a string clipped to *limit* characters (deterministic)."""
    value = "" if text is None else str(text)
    return value if len(value) <= limit else value[:limit]


@dataclass(frozen=True)
class ControlFinding:
    """One finding mapped to one control (§J.4 ``findings[]`` entry)."""

    finding_fingerprint: str
    title: str
    severity: str
    verification_status: str
    evidence_ref: Optional[str]
    rationale: str

    def to_dict(self) -> Dict[str, Any]:
        """JSON-serialisable form."""
        return {"finding_fingerprint": self.finding_fingerprint, "title": self.title,
                "severity": self.severity,
                "verification_status": self.verification_status,
                "evidence_ref": self.evidence_ref, "rationale": self.rationale}


@dataclass(frozen=True)
class ControlResult:
    """One ``controls_assessed[]`` row (§J.4)."""

    control_id: str
    title: str
    status: str
    findings: Tuple[ControlFinding, ...]
    evidence_collected: Tuple[str, ...]
    findings_total: int = 0

    def to_dict(self) -> Dict[str, Any]:
        """JSON-serialisable form; ``findings_total`` is the pre-cap count."""
        return {"control_id": self.control_id, "title": self.title,
                "status": self.status, "findings_total": self.findings_total,
                "findings": [f.to_dict() for f in self.findings],
                "evidence_collected": list(self.evidence_collected)}


@dataclass(frozen=True)
class FrameworkReport:
    """One ``frameworks[]`` block (§J.4)."""

    framework: str
    catalog_version: str
    effective_date: str
    source: str
    controls_assessed: Tuple[ControlResult, ...]
    findings_without_control: Tuple[Dict[str, str], ...] = ()
    disclaimer: str = NOT_LEGAL_ADVICE
    evidence_note: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        """JSON-serialisable form (``evidence_note`` only when present)."""
        data: Dict[str, Any] = {
            "framework": self.framework,
            "catalog_version": self.catalog_version,
            "effective_date": self.effective_date,
            "source": self.source,
            "controls_assessed": [row.to_dict() for row in self.controls_assessed],
            "findings_without_control": [dict(entry)
                                         for entry in self.findings_without_control],
            "disclaimer": self.disclaimer,
        }
        if self.evidence_note is not None:
            data["evidence_note"] = self.evidence_note
        return data


@dataclass(frozen=True)
class ComplianceBlock:
    """The top-level compliance block (§J.4): disclaimer + one block per framework."""

    frameworks: Tuple[FrameworkReport, ...]
    disclaimer: str = NOT_LEGAL_ADVICE

    def to_dict(self) -> Dict[str, Any]:
        """JSON-serialisable form."""
        return {"disclaimer": self.disclaimer,
                "frameworks": [fw.to_dict() for fw in self.frameworks]}

    def framework_names(self) -> List[str]:
        """The framework slugs, in block order."""
        return [fw.framework for fw in self.frameworks]
