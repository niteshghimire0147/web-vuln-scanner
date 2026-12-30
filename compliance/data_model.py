"""Compliance data model — docs/AGENTIC_DESIGN.md §J.1.

``ComplianceRef`` is the per-finding mapping: a real control id of the loaded
catalog plus the catalog's rationale, or ``control_id=None`` with a
"no direct obligation" rationale (the fail-closed fallback, §J.3). A ref never
carries an invented control id.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Optional

#: The single "not legal advice" disclaimer used by every compliance report
#: block (and mirrored in every catalog's own ``disclaimer``). §J.1, §J.4, §J.7.
NOT_LEGAL_ADVICE = (
    "This report is not legal advice. Compliance determination requires "
    "independent legal review. A control reported as 'no finding' was assessed "
    "by this scan only: it may still be non-compliant for reasons this scan "
    "cannot observe."
)

#: Every catalog's ``disclaimer`` must contain this substring (§J.2).
REQUIRED_DISCLAIMER_SUBSTRING = "not legal advice"

#: The rationale of a ``control_id: None`` ref starts with this (§J.3 step 3).
NO_OBLIGATION_PREFIX = "no direct obligation"


def no_obligation_rationale(kind: str, framework: str, version: str) -> str:
    """The fail-closed rationale for a finding no control defensibly maps (§J.3)."""
    return (f"{NO_OBLIGATION_PREFIX} for finding kind {kind!r} in "
            f"{framework} {version}")


@dataclass(frozen=True)
class ComplianceRef:
    """One finding's mapping into one framework (§J.1).

    ``control_id`` is a control id of the catalog, or ``None`` together with a
    "no direct obligation" rationale — never a fabricated control.
    """

    framework: str
    control_id: Optional[str]
    rationale: str

    def __post_init__(self) -> None:
        if not isinstance(self.framework, str) or not self.framework.strip():
            raise ValueError("ComplianceRef.framework must be a non-empty string")
        if self.control_id is not None and (not isinstance(self.control_id, str)
                                            or not self.control_id.strip()):
            raise ValueError("ComplianceRef.control_id must be a non-empty string or None")
        if not isinstance(self.rationale, str) or not self.rationale.strip():
            raise ValueError("ComplianceRef.rationale must be a non-empty string")

    def to_dict(self) -> Dict[str, Any]:
        """JSON-serialisable form (the finding's ``compliance_refs`` entry)."""
        return {"framework": self.framework, "control_id": self.control_id,
                "rationale": self.rationale}
