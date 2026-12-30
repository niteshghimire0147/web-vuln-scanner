"""Compliance layer (Phase 5, Layer 3) — findings → framework controls (§J).

Deterministic, data-driven, additive. The package maps a run's findings onto the
obligations of a versioned catalog (built-in or operator-supplied) and produces
the compliance report block (docs/AGENTIC_DESIGN.md §J):

* :mod:`compliance.data_model` — ``ComplianceRef`` and ``NOT_LEGAL_ADVICE`` (§J.1);
* :mod:`compliance.finding_kinds` — the closed finding-kind vocabulary (§J.3);
* :mod:`compliance.catalog` — versioned, data-only catalog parsing/validation (§J.2);
* :mod:`compliance.report_block` — the report-block shapes (§J.4);
* :mod:`compliance.engine` — the deterministic mapping engine (§J.3/§J.4).

Nothing here changes a finding's verification status, a scanner module or a
native core file; with ``--compliance`` off none of this runs and the reports
are byte-identical to the previous tag (§J.7).
"""
from __future__ import annotations

from compliance.data_model import NOT_LEGAL_ADVICE, ComplianceRef

__all__ = ["ComplianceRef", "NOT_LEGAL_ADVICE"]
