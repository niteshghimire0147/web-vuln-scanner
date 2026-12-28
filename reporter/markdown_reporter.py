"""reporter/markdown_reporter.py — GitHub-flavoured Markdown for web vuln scans."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


_SEV_EMOJI = {
    "CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡",
    "LOW": "🟢", "INFORMATIONAL": "🔵",
}

_VERIFY_EMOJI = {
    "confirmed": "✅", "suspected": "⚠️", "unverified": "❔",
}


def _cell(value: Any) -> str:
    """Text safe inside one Markdown table cell."""
    return " ".join(str("" if value is None else value).split()).replace("|", "\\|")


class MarkdownReporter:
    def render(self, data: dict[str, Any]) -> str:
        target   = data.get("target", data.get("url", "Unknown"))
        findings = data.get("findings", [])
        chains   = data.get("attack_chains", [])
        version  = data.get("scanner_version", "")
        ts       = (data.get("generated_at") or data.get("timestamp")
                    or datetime.now(timezone.utc).isoformat())

        counts: dict[str, int] = {}
        vcounts: dict[str, int] = {"confirmed": 0, "suspected": 0, "unverified": 0}
        for f in findings:
            sev = f.get("severity", "LOW")
            counts[sev] = counts.get(sev, 0) + 1
            vs = f.get("verification_status", "unverified")
            vcounts[vs] = vcounts.get(vs, 0) + 1

        lines = [
            "# Web Vulnerability Scan Report",
            "",
            f"**Target:** `{target}`  ",
            f"**Generated:** {ts}  ",
            f"**Total Findings:** {len(findings)}",
            "",
            "## Summary",
            "",
            "| Severity | Count |",
            "|----------|-------|",
        ]
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"):
            c = counts.get(sev, 0)
            emoji = _SEV_EMOJI.get(sev, "")
            lines.append(f"| {emoji} **{sev}** | {c} |")

        lines += [
            "",
            "| Verification | Count |",
            "|--------------|-------|",
        ]
        for vs in ("confirmed", "suspected", "unverified"):
            lines.append(f"| {_VERIFY_EMOJI.get(vs, '')} **{vs.capitalize()}** "
                         f"| {vcounts.get(vs, 0)} |")

        if chains:
            lines += ["", f"## Attack Chains ({len(chains)})", ""]
            for c in chains:
                lines.append(f"### [{c.get('risk', '')}] {c.get('chain', '')}")
                lines.append("")
                lines.append(c.get("description", ""))
                lines.append("")
                lines.append("**Contributing findings:**")
                for rf in c.get("related_findings", []):
                    lines.append(
                        f"- {rf.get('title') or rf.get('type', '')} "
                        f"(`{rf.get('url') or rf.get('endpoint', '')}`)"
                    )
                refs = list(c.get("owasp_refs", [])) + list(c.get("mitre_refs", []))
                if refs:
                    lines.append("")
                    lines.append(f"**References:** {', '.join(refs)}")
                lines.append("")
                lines.append(f"**Recommendation:** {c.get('recommendation', '')}")
                lines.append("")

        network = data.get("network") or {}
        if network:
            rl = network.get("rate_limit", {})
            health = network.get("connection_health", {})
            lines += ["", "## Network & Rate-Limit", ""]
            lines.append("_Diagnostics only — network events are never vulnerabilities._")
            lines.append("")
            lines.append("| Metric | Value |")
            lines.append("|--------|-------|")
            lines.append(f"| Rate-limit events | {rl.get('total_events', 0)} "
                         f"(confirmed {rl.get('confirmed_events', 0)}, "
                         f"suspected {rl.get('suspected_events', 0)}) |")
            lines.append(f"| Paused hosts | {', '.join(rl.get('paused_hosts', [])) or 'none'} |")
            lines.append(f"| Total wait | {rl.get('total_wait_seconds', 0)}s |")
            lines.append(f"| Requests | {health.get('total_requests', 0)} "
                         f"(timeouts {health.get('total_timeouts', 0)}, "
                         f"resets {health.get('total_resets', 0)}) |")
            events = network.get("events", [])
            if events:
                lines += ["", "| Event | Host | Module | Status | Retry-After | Class |",
                          "|-------|------|--------|--------|-------------|-------|"]
                for e in events:
                    lines.append(
                        f"| {e.get('event_id', '')} | `{e.get('host', '')}` | "
                        f"{e.get('module', '') or '—'} | {e.get('http_status', '') or '—'} | "
                        f"{e.get('retry_after_seconds', '') if e.get('retry_after_seconds') is not None else '—'} | "
                        f"{e.get('classification', '')} |")

        lines += ["", f"## Findings ({len(findings)})", ""]

        for i, f in enumerate(findings, 1):
            sev   = f.get("severity", "LOW")
            emoji = _SEV_EMOJI.get(sev, "")

            lines.append(f"### [{i:03d}] {emoji} {f.get('title', '')}")
            lines.append("")
            lines.append("| Field | Value |")
            lines.append("|-------|-------|")
            vs = f.get("verification_status", "unverified")
            lines.append(f"| **Severity** | `{sev}` |")
            lines.append(
                f"| **Verification** | {_VERIFY_EMOJI.get(vs, '')} `{vs}`"
                f"{' — ' + _cell(f.get('verification_reason')) if f.get('verification_reason') else ''} |"
            )
            lines.append(f"| **URL** | `{_cell(f.get('url', ''))}` |")
            lines.append(f"| **OWASP** | {f.get('owasp_id', 'N/A')} |")
            if f.get("cwe_id"):
                lines.append(f"| **CWE** | {f.get('cwe_id')} |")
            if f.get("parameter"):
                lines.append(f"| **Parameter** | `{_cell(f.get('parameter'))}` |")
            cvss = f.get("cvss") or {}
            if cvss:
                lines.append(
                    f"| **CVSS v3.1** | {cvss.get('cvss_score', '')} "
                    f"({cvss.get('severity', '')}) `{cvss.get('vector_string', '')}` |"
                )
            lines.append("")
            lines.append(f"**Description:** {f.get('description', '')}")
            lines.append("")
            if f.get("evidence"):
                lines.append("**Evidence:**")
                evidence = str(f.get("evidence", ""))
                # Fence must be longer than any backtick run inside the evidence
                longest = max((len(m) for m in re.findall(r"`+", evidence)), default=0)
                fence = "`" * max(3, longest + 1)
                lines.append(fence)
                lines.append(evidence)
                lines.append(fence)
                lines.append("")
            lines.append(f"**Recommendation:** {f.get('recommendation', '')}")
            lines.append("")

            if f.get("mitre"):
                m = f["mitre"]
                lines.append(
                    f"**MITRE ATT&CK:** [{m.get('technique_id','')} — "
                    f"{m.get('technique_name','')}]({m.get('url','#')}) "
                    f"({m.get('tactic','')})"
                )
                lines.append("")

            lines.append("---")
            lines.append("")

        lines += [
            f"> Generated by Web Vulnerability Scanner{' v' + version if version else ''}"
            " · Authorized testing only",
        ]
        return "\n".join(lines)

    def save(self, data: dict[str, Any], path: str | Path) -> Path:
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(self.render(data), encoding="utf-8")
        return out
