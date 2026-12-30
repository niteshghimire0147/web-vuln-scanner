"""reporter/sarif_reporter.py — SARIF 2.1.0 output for web vulnerability scans.

Emits a single-run SARIF 2.1.0 log so findings can be consumed by GitHub Code
Scanning, IDEs and other SARIF-aware tooling. Findings are URL-level, so no
source ``region`` is emitted (no line numbers are invented). Verification status,
CVSS, CWE, OWASP and MITRE context are carried in result ``properties``.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_SARIF_VERSION = "2.1.0"
_SCHEMA_URI = ("https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
               "Schemata/sarif-schema-2.1.0.json")
_TOOL_NAME = "AWPTF"

# severity (scanner) → SARIF result level
_LEVEL = {
    "CRITICAL": "error", "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note", "INFORMATIONAL": "note",
}


def _rule_id(finding: dict) -> str:
    """Stable rule id for a finding: OWASP id if present, else the type/title."""
    rid = (finding.get("owasp_id") or finding.get("type")
           or finding.get("title") or "finding")
    return str(rid).strip() or "finding"


class SarifReporter:
    def render(self, data: dict[str, Any]) -> str:
        return json.dumps(self.build(data), indent=2, default=str)

    def build(self, data: dict[str, Any]) -> dict:
        findings = data.get("findings", [])
        version = str(data.get("scanner_version", "")) or "0.0.0"

        # One reportingDescriptor per distinct rule id, in first-seen order.
        rules: list[dict] = []
        rule_index: dict[str, int] = {}
        for f in findings:
            rid = _rule_id(f)
            if rid not in rule_index:
                rule_index[rid] = len(rules)
                rules.append({
                    "id": rid,
                    "name": str(f.get("type") or f.get("title") or rid),
                    "shortDescription": {"text": str(f.get("title") or rid)},
                })

        results = []
        for f in findings:
            rid = _rule_id(f)
            sev = str(f.get("severity", "LOW")).upper()
            reason = f.get("verification_reason") or ""
            msg = str(f.get("title", "")) or rid
            if reason:
                msg = f"{msg} — {reason}"

            props = {
                "severity": sev,
                "verification_status": f.get("verification_status", "unverified"),
                "verification_reason": reason,
                "source": f.get("source", "native"),
                "owasp": f.get("owasp_id", ""),
                "cwe": f.get("cwe_id", ""),
                "module": f.get("module", ""),
                # Canonical identity, so a re-import can match the native finding.
                "type": str(f.get("type") or f.get("title", "")),
                "parameter": f.get("parameter", ""),
            }
            cvss = f.get("cvss") or {}
            if cvss:
                props["cvss_score"] = cvss.get("cvss_score")
                props["cvss_vector"] = cvss.get("vector_string", "")
            mitre = f.get("mitre") or {}
            if mitre:
                props["mitre"] = mitre.get("technique_id", "")
            # Carry advisory LLM review through, clearly namespaced, if present.
            for k in ("llm_verdict", "llm_confidence", "llm_model"):
                if f.get(k) is not None:
                    props[k] = f.get(k)

            result = {
                "ruleId": rid,
                "ruleIndex": rule_index[rid],
                "level": _LEVEL.get(sev, "warning"),
                "message": {"text": msg},
                "properties": props,
            }
            uri = f.get("url") or f.get("endpoint")
            if uri:
                # URL-level finding: artifact location only, no invented region.
                result["locations"] = [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": str(uri)}
                    }
                }]
            results.append(result)

        run: dict[str, Any] = {
            "tool": {
                "driver": {
                    "name": _TOOL_NAME,
                    "informationUri": "https://owasp.org",
                    "version": version,
                    "rules": rules,
                }
            },
            "invocations": [{
                "executionSuccessful": True,
                # SARIF endTimeUtc must be a UTC date-time with a trailing Z.
                "endTimeUtc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }],
            "results": results,
        }

        # Phase 9: carry the rate-limit / network summary as a run-level property bag
        # (additive; SARIF permits run.properties). Findings are unaffected.
        network = data.get("network") or {}
        if network:
            rl = network.get("rate_limit", {})
            run["properties"] = {
                "rateLimit": {
                    "totalEvents": rl.get("total_events", 0),
                    "confirmedEvents": rl.get("confirmed_events", 0),
                    "suspectedEvents": rl.get("suspected_events", 0),
                    "pausedHosts": rl.get("paused_hosts", []),
                    "totalWaitSeconds": rl.get("total_wait_seconds", 0),
                },
            }

        # Phase 2 (Layer 2): the agentic_usage block travels as a run property
        # when present. Omitted entirely with --agentic off, so SARIF stays
        # byte-identical to v2.1.3 (docs/AGENTIC_DESIGN.md §E).
        agentic_usage = data.get("agentic_usage")
        if agentic_usage:
            run.setdefault("properties", {})["agenticUsage"] = agentic_usage

        # Layer 3 (compliance): the compliance block travels as a run property
        # together with the catalog identity of each framework. Omitted entirely
        # with --compliance off, so SARIF stays byte-identical to
        # v2.1.3-agentic-phase4 (docs/AGENTIC_DESIGN.md §J.7).
        compliance = data.get("compliance")
        if compliance:
            props = run.setdefault("properties", {})
            props["compliance"] = compliance
            props["compliance_catalog"] = [
                {"framework": fw.get("framework"),
                 "catalog_version": fw.get("catalog_version"),
                 "effective_date": fw.get("effective_date"),
                 "source": fw.get("source")}
                for fw in compliance.get("frameworks", [])
            ]

        return {
            "version": _SARIF_VERSION,
            "$schema": _SCHEMA_URI,
            "runs": [run],
        }

    def save(self, data: dict[str, Any], path: str | Path) -> Path:
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(self.render(data), encoding="utf-8")
        return out
