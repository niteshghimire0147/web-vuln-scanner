"""
core/delta.py — Deterministic delta between two completed runs (Phase 7).

Compares a current finding set against a previous one using the same identity
as ResultCollector deduplication — (type, normalised URL, parameter) — and
reports what changed. It performs no network requests; it only diffs records
that were already collected. Output ordering is deterministic (sorted by
fingerprint) so repeated runs on unchanged input produce identical delta JSON.
"""
from __future__ import annotations

from core.result_collector import normalise_url


def _fingerprint(finding: dict) -> str:
    """Identity key, matching ResultCollector's dedup semantics."""
    return "|".join((
        " ".join(str(finding.get("type") or finding.get("title", "")).lower().split()),
        normalise_url(finding.get("url") or finding.get("endpoint", "")),
        str(finding.get("parameter", "")).strip(),
    ))


def _index(findings: list) -> dict:
    out = {}
    for f in findings or []:
        out[_fingerprint(f)] = f
    return out


def _brief(finding: dict) -> dict:
    return {
        "title": finding.get("title") or finding.get("type", ""),
        "url": finding.get("url") or finding.get("endpoint", ""),
        "parameter": finding.get("parameter", ""),
        "severity": finding.get("severity", ""),
        "verification_status": finding.get("verification_status", "unverified"),
    }


def compute_delta(current: list, previous: list) -> dict:
    """
    Return a deterministic delta dict:

        new                   findings present now, absent before
        resolved              findings present before, absent now
        unchanged             present in both, same severity + verification
        severity_changed      present in both, severity differs
        verification_changed  present in both, verification_status differs

    ``severity_changed`` / ``verification_changed`` entries record both values.
    A finding can appear in at most one of the "changed" lists; if both differ,
    it appears in both (they are independent facets).
    """
    cur, prev = _index(current), _index(previous)
    cur_keys, prev_keys = set(cur), set(prev)

    new_keys = sorted(cur_keys - prev_keys)
    resolved_keys = sorted(prev_keys - cur_keys)
    common = sorted(cur_keys & prev_keys)

    unchanged, sev_changed, ver_changed = [], [], []
    for k in common:
        c, p = cur[k], prev[k]
        c_sev, p_sev = c.get("severity", ""), p.get("severity", "")
        c_ver = c.get("verification_status", "unverified")
        p_ver = p.get("verification_status", "unverified")
        changed = False
        if c_sev != p_sev:
            entry = _brief(c)
            entry["previous_severity"] = p_sev
            sev_changed.append(entry)
            changed = True
        if c_ver != p_ver:
            entry = _brief(c)
            entry["previous_verification_status"] = p_ver
            ver_changed.append(entry)
            changed = True
        if not changed:
            unchanged.append(_brief(c))

    return {
        "new": [_brief(cur[k]) for k in new_keys],
        "resolved": [_brief(prev[k]) for k in resolved_keys],
        "unchanged": unchanged,
        "severity_changed": sev_changed,
        "verification_changed": ver_changed,
        "counts": {
            "new": len(new_keys),
            "resolved": len(resolved_keys),
            "unchanged": len(unchanged),
            "severity_changed": len(sev_changed),
            "verification_changed": len(ver_changed),
        },
    }
