"""reporter/html_reporter.py — Self-contained HTML report for web vulnerability scans.

Every value taken from a finding is HTML-escaped before it is written into the
page. Findings routinely contain attack payloads and raw server responses in
their evidence, so writing them unescaped would make the report itself
execute that content when opened.
"""
from __future__ import annotations

import html
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


_SEV_COLOURS = {
    "CRITICAL": "#dc2626", "HIGH": "#ea580c",
    "MEDIUM": "#d97706",   "LOW": "#16a34a",
    "INFORMATIONAL": "#2563eb",
}

_RISK_COLOURS = {
    "CRITICAL": "#dc2626", "HIGH": "#ea580c", "MEDIUM": "#d97706", "LOW": "#16a34a",
}

_VERIFY_COLOURS = {
    "confirmed": "#15803d", "suspected": "#b45309", "unverified": "#64748b",
}

_OWASP_LABELS = {
    "A01:2021": "Broken Access Control",
    "A02:2021": "Cryptographic Failures",
    "A03:2021": "Injection",
    "A04:2021": "Insecure Design",
    "A05:2021": "Security Misconfiguration",
    "A06:2021": "Vulnerable Components",
    "A07:2021": "Authentication Failures",
    "A08:2021": "Software Integrity Failures",
    "A09:2021": "Logging Failures",
    "A10:2021": "SSRF",
}


def _e(value: Any) -> str:
    """HTML-escape any value (including quotes, for attribute safety)."""
    return html.escape("" if value is None else str(value), quote=True)


def _safe_href(url: Any) -> str:
    """Return an escaped http(s) URL, or '#' for anything else (e.g. javascript:)."""
    text = "" if url is None else str(url)
    if urlparse(text).scheme in ("http", "https"):
        return _e(text)
    return "#"


def _compliance_html(compliance: dict[str, Any]) -> str:
    """The compliance section (docs/AGENTIC_DESIGN.md §J.4): one card per framework.

    Each card carries the catalog identity, the disclaimer, one table row per
    assessed control (status, finding count, evidence ids), the mapped findings
    with their rationale, the findings without a control, and the evidence note.
    Returns "" when there is no compliance block, so a report generated with
    ``--compliance`` off is byte-identical to the previous release (§J.7).
    """
    frameworks = compliance.get("frameworks") or []
    if not frameworks:
        return ""
    cards = []
    for fw in frameworks:
        rows = []
        detail = []
        for row in fw.get("controls_assessed", []):
            control_id = row.get("control_id", "")
            title = row.get("title", "")
            status = str(row.get("status", ""))
            findings = row.get("findings", [])
            evidence = ", ".join(f"<code>{_e(e)}</code>"
                                 for e in row.get("evidence_collected", [])) or "—"
            rows.append(
                f"<tr><td><code>{_e(control_id)}</code></td><td>{_e(title)}</td>"
                f"<td>{_e(status)}</td>"
                f"<td>{_e(row.get('findings_total', len(findings)))}</td>"
                f"<td>{evidence}</td></tr>"
            )
            if not findings:
                continue
            items = "".join(
                f"<li><code>{_e(f.get('finding_fingerprint', ''))}</code> "
                f"{_e(f.get('title', ''))} <span class=\"muted\">("
                f"{_e(f.get('severity', ''))} · {_e(f.get('verification_status', ''))}"
                + (f" · {_e(f.get('evidence_ref'))}" if f.get("evidence_ref") else "")
                + f")</span> — {_e(f.get('rationale', ''))}</li>"
                for f in findings
            )
            detail.append(
                f"<p><strong><code>{_e(control_id)}</code> {_e(title)}</strong> "
                f"<span class=\"muted\">({_e(status)})</span></p>"
                f"<ul class=\"related\">{items}</ul>"
            )
        without = fw.get("findings_without_control") or []
        without_html = ""
        if without:
            items = "".join(
                f"<li><code>{_e(e.get('finding_fingerprint', ''))}</code> "
                f"<code>{_e(e.get('finding_kind', ''))}</code> — "
                f"{_e(e.get('rationale', ''))}</li>"
                for e in without
            )
            without_html = (
                f"<p><strong>Findings without a matching control "
                f"({len(without)}):</strong></p><ul class=\"related\">{items}</ul>"
            )
        note = fw.get("evidence_note") or ""
        note_html = f'<p class="muted">Note: {_e(note)}</p>' if note else ""
        cards.append(f"""
    <div class="card">
      <div class="card-header">
        <strong>{_e(fw.get('framework', ''))}</strong>
        <span class="owasp-tag">catalog {_e(fw.get('catalog_version', ''))} · effective
          {_e(fw.get('effective_date', ''))} · {_e(fw.get('source', ''))}</span>
      </div>
      <div class="card-body">
        <p class="muted">{_e(fw.get('disclaimer', ''))}</p>
        {note_html}
        <table class="net"><thead><tr><th>Control</th><th>Title</th><th>Status</th>
          <th>Findings</th><th>Evidence collected</th></tr></thead>
          <tbody>{''.join(rows)}</tbody></table>
        {''.join(detail)}
        {without_html}
      </div>
    </div>""")
    return f"""
  <section>
    <h2>Compliance Mapping</h2>
    <p class="muted">{_e(compliance.get('disclaimer', ''))}</p>
    {''.join(cards)}
  </section>"""


class HtmlReporter:
    def render(self, data: dict[str, Any]) -> str:
        target   = data.get("target", data.get("url", "Unknown"))
        findings = data.get("findings", [])
        chains   = data.get("attack_chains", [])
        version  = data.get("scanner_version", "")
        ts       = (data.get("generated_at") or data.get("timestamp")
                    or datetime.now(timezone.utc).isoformat())

        # ── Severity + verification counts ─────────────────────────────────
        counts: dict[str, int] = {}
        vcounts: dict[str, int] = {"confirmed": 0, "suspected": 0, "unverified": 0}
        for f in findings:
            sev = str(f.get("severity", "LOW")).upper()
            counts[sev] = counts.get(sev, 0) + 1
            vs = str(f.get("verification_status", "unverified"))
            vcounts[vs] = vcounts.get(vs, 0) + 1

        total = len(findings)
        risk_label = (
            "CRITICAL" if counts.get("CRITICAL", 0) > 0 else
            "HIGH"     if counts.get("HIGH", 0)     > 0 else
            "MEDIUM"   if counts.get("MEDIUM", 0)   > 0 else
            "LOW"
        )
        risk_colour = _SEV_COLOURS.get(risk_label, "#64748b")

        max_cvss = max(
            (f.get("cvss", {}).get("cvss_score", 0.0) for f in findings),
            default=0.0,
        )

        # ── Summary badges ─────────────────────────────────────────────────
        badges_html = " ".join(
            f'<span class="badge" style="background:{_SEV_COLOURS[s]}">'
            f'{counts[s]} {s}</span>'
            for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")
            if counts.get(s, 0) > 0
        )

        # ── Attack chains ──────────────────────────────────────────────────
        chain_cards = []
        for c in chains:
            risk = str(c.get("risk", "")).upper()
            colour = _RISK_COLOURS.get(risk, "#64748b")
            related = "".join(
                f"<li>{_e(rf.get('title') or rf.get('type', ''))} "
                f"<code>{_e(rf.get('url') or rf.get('endpoint', ''))}</code></li>"
                for rf in c.get("related_findings", [])
            )
            refs = " · ".join(_e(r) for r in
                              list(c.get("owasp_refs", [])) + list(c.get("mitre_refs", [])))
            chain_cards.append(f"""
      <div class="card">
        <div class="card-header" style="border-left:5px solid {colour}">
          <span class="badge" style="background:{colour}">{_e(risk)}</span>
          <strong>{_e(c.get("chain", ""))}</strong>
          <span class="owasp-tag">{refs}</span>
        </div>
        <div class="card-body">
          <p>{_e(c.get("description", ""))}</p>
          <p><strong>Contributing findings:</strong></p>
          <ul class="related">{related}</ul>
          <p><strong>Recommendation:</strong> {_e(c.get("recommendation", ""))}</p>
        </div>
      </div>""")
        chains_section = ""
        if chain_cards:
            chains_section = f"""
  <section>
    <h2>Attack Chains ({len(chain_cards)})</h2>
    {"".join(chain_cards)}
  </section>"""

        # ── Network & rate-limit diagnostics (Phase 9) ─────────────────────
        network = data.get("network") or {}
        network_section = ""
        if network:
            rl = network.get("rate_limit", {})
            health = network.get("connection_health", {})
            event_rows = "".join(
                f"<tr><td>{_e(e.get('event_id', ''))}</td>"
                f"<td><code>{_e(e.get('host', ''))}</code></td>"
                f"<td>{_e(e.get('module', '') or '—')}</td>"
                f"<td>{_e(e.get('http_status', '') or '—')}</td>"
                f"<td>{_e(e.get('retry_after_seconds') if e.get('retry_after_seconds') is not None else '—')}</td>"
                f"<td>{_e(e.get('classification', ''))}</td>"
                f"<td>{_e(e.get('reason', ''))}</td></tr>"
                for e in network.get("events", [])
            )
            events_table = (
                f'<table class="net"><thead><tr><th>#</th><th>Host</th><th>Module</th>'
                f'<th>Status</th><th>Retry-After</th><th>Class</th><th>Reason</th></tr></thead>'
                f'<tbody>{event_rows}</tbody></table>'
            ) if event_rows else '<p class="muted">No rate-limit events recorded.</p>'
            paused = ", ".join(_e(h) for h in rl.get("paused_hosts", [])) or "none"
            network_section = f"""
  <section>
    <h2>Network &amp; Rate-Limit</h2>
    <p class="muted">Diagnostics only — network events are never vulnerabilities.</p>
    <div style="margin:8px 0">
      <span class="badge" style="background:#64748b">{_e(rl.get('total_events', 0))} events</span>
      <span class="badge" style="background:#dc2626">{_e(rl.get('confirmed_events', 0))} confirmed</span>
      <span class="badge" style="background:#b45309">{_e(rl.get('suspected_events', 0))} suspected</span>
      <span class="badge" style="background:#0f172a">paused: {paused}</span>
      <span class="badge" style="background:#0f172a">wait {_e(rl.get('total_wait_seconds', 0))}s</span>
    </div>
    <p class="muted">Requests: {_e(health.get('total_requests', 0))} ·
      timeouts {_e(health.get('total_timeouts', 0))} ·
      resets {_e(health.get('total_resets', 0))}</p>
    {events_table}
  </section>"""

        # ── Compliance mapping (Layer 3, §J) ──────────────────────────────
        compliance_section = _compliance_html(data.get("compliance") or {})

        # ── Findings cards ─────────────────────────────────────────────────
        cards_html = []
        for i, f in enumerate(findings, 1):
            sev    = str(f.get("severity", "LOW")).upper()
            colour = _SEV_COLOURS.get(sev, "#64748b")
            owasp  = f.get("owasp_id", "")

            mitre_block = ""
            if f.get("mitre"):
                m = f["mitre"]
                mitre_block = (
                    f'<p><strong>MITRE:</strong> '
                    f'<a href="{_safe_href(m.get("url"))}" target="_blank" rel="noopener noreferrer">'
                    f'{_e(m.get("technique_id", ""))} — {_e(m.get("technique_name", ""))}'
                    f'</a> ({_e(m.get("tactic", ""))})</p>'
                )

            cvss_block = ""
            cvss = f.get("cvss") or {}
            if cvss:
                cvss_block = (
                    f'<p><strong>CVSS v3.1:</strong> {_e(cvss.get("cvss_score", ""))} '
                    f'({_e(cvss.get("severity", ""))}) '
                    f'<code>{_e(cvss.get("vector_string", ""))}</code>'
                    f'<span class="muted"> · scored from {_e(cvss.get("source", "preset"))}</span></p>'
                )

            extra = ""
            if f.get("parameter"):
                extra += f'<p><strong>Parameter:</strong> <code>{_e(f["parameter"])}</code></p>'
            if f.get("cwe_id"):
                extra += f'<p><strong>CWE:</strong> {_e(f["cwe_id"])}</p>'

            vstatus = str(f.get("verification_status", "unverified"))
            vcolour = _VERIFY_COLOURS.get(vstatus, "#64748b")
            vreason = f.get("verification_reason") or ""
            verify_block = (
                f'<p><strong>Verification:</strong> '
                f'<span class="badge" style="background:{vcolour}">{_e(vstatus)}</span>'
                f'{(" " + _e(vreason)) if vreason else ""}</p>'
            )

            cards_html.append(f"""
      <div class="card" data-verification="{_e(vstatus)}">
        <div class="card-header" style="border-left:5px solid {colour}">
          <span class="badge" style="background:{colour}">{_e(sev)}</span>
          <span class="badge" style="background:{vcolour}" title="verification status">{_e(vstatus)}</span>
          <strong>[F{i:03d}] {_e(f.get("title", ""))}</strong>
          <span class="owasp-tag">{_e(owasp)} {_e(_OWASP_LABELS.get(owasp, ""))}</span>
        </div>
        <div class="card-body">
          <p><strong>URL:</strong> <code>{_e(f.get("url", ""))}</code></p>
          {extra}
          {verify_block}
          {cvss_block}
          <p><strong>Description:</strong> {_e(f.get("description", ""))}</p>
          <p><strong>Evidence:</strong> <code class="evidence">{_e(f.get("evidence", ""))}</code></p>
          <p><strong>Recommendation:</strong> {_e(f.get("recommendation", ""))}</p>
          {mitre_block}
        </div>
      </div>""")

        findings_section = "".join(cards_html) if cards_html else "<p><em>No vulnerabilities found.</em></p>"
        version_text = f" v{_e(version)}" if version else ""

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
  <title>Web Vulnerability Scan — {_e(target)}</title>
  <style>
    *{{box-sizing:border-box;margin:0;padding:0}}
    body{{font-family:system-ui,-apple-system,sans-serif;background:#f1f5f9;color:#0f172a;padding:24px}}
    .page{{max-width:1100px;margin:auto}}
    header{{background:#0f172a;color:#f8fafc;padding:28px 32px;border-radius:10px;margin-bottom:24px}}
    header h1{{font-size:1.6rem;margin-bottom:6px}}
    header .meta{{opacity:.7;font-size:.9rem}}
    .summary{{display:flex;gap:16px;flex-wrap:wrap;margin-bottom:24px}}
    .stat-box{{background:#fff;border-radius:8px;padding:16px 24px;flex:1;min-width:140px;
               box-shadow:0 1px 3px rgba(0,0,0,.1);text-align:center}}
    .stat-box .num{{font-size:2rem;font-weight:700}}
    .stat-box .label{{font-size:.8rem;color:#64748b;text-transform:uppercase;letter-spacing:.05em}}
    .badge{{display:inline-block;padding:3px 10px;border-radius:4px;color:#fff;
            font-size:.75rem;font-weight:700;text-transform:uppercase}}
    .risk-banner{{background:#fff;border-radius:8px;padding:16px;margin-bottom:24px;
                  box-shadow:0 1px 3px rgba(0,0,0,.1);
                  border-left:6px solid {risk_colour}}}
    .risk-banner h2{{color:{risk_colour};font-size:1.1rem}}
    section{{margin-bottom:28px}}
    section h2{{margin-bottom:12px;font-size:1.2rem;color:#1e293b}}
    .card{{background:#fff;border-radius:8px;margin-bottom:12px;overflow:hidden;
           box-shadow:0 1px 3px rgba(0,0,0,.08)}}
    .card-header{{padding:12px 16px;background:#f8fafc;display:flex;
                  align-items:center;gap:10px;flex-wrap:wrap}}
    .owasp-tag{{margin-left:auto;color:#64748b;font-size:.8rem;font-family:monospace}}
    .card-body{{padding:14px 16px;font-size:.92rem;line-height:1.6}}
    .card-body p{{margin-bottom:8px}}
    .related{{margin:0 0 8px 20px}}
    .muted{{color:#64748b;font-size:.85em}}
    code{{background:#f1f5f9;padding:2px 6px;border-radius:3px;
          font-family:'Fira Code',monospace;font-size:.85em;word-break:break-all}}
    .evidence{{display:block;background:#1e293b;color:#7dd3fc;padding:8px 12px;
               border-radius:4px;white-space:pre-wrap;margin-top:4px}}
    table.net{{width:100%;border-collapse:collapse;background:#fff;font-size:.85rem;
               box-shadow:0 1px 3px rgba(0,0,0,.08);border-radius:8px;overflow:hidden}}
    table.net th,table.net td{{padding:8px 10px;text-align:left;border-bottom:1px solid #e2e8f0}}
    table.net th{{background:#f8fafc;color:#1e293b}}
    a{{color:#2563eb}}
    footer{{margin-top:32px;color:#94a3b8;font-size:.8rem;text-align:center}}
  </style>
</head>
<body>
<div class="page">
  <header>
    <h1>Web Vulnerability Scan Report</h1>
    <div class="meta">
      Target: <strong>{_e(target)}</strong> &nbsp;·&nbsp;
      Generated: {_e(ts)} &nbsp;·&nbsp;
      Total findings: {total}
    </div>
  </header>

  <div class="summary">
    <div class="stat-box">
      <div class="num">{total}</div>
      <div class="label">Total Findings</div>
    </div>
    {"".join(f'<div class="stat-box"><div class="num" style="color:{_SEV_COLOURS[s]}">{counts.get(s,0)}</div><div class="label">{s}</div></div>' for s in ("CRITICAL","HIGH","MEDIUM","LOW"))}
    <div class="stat-box">
      <div class="num">{_e(max_cvss)}</div>
      <div class="label">Max CVSS</div>
    </div>
    <div class="stat-box">
      <div class="num">{len(chains)}</div>
      <div class="label">Attack Chains</div>
    </div>
  </div>

  <div class="risk-banner">
    <h2>Overall Risk: {risk_label}</h2>
    <div style="margin-top:8px">{badges_html}</div>
    <div style="margin-top:10px">
      <strong class="muted">Verification:</strong>
      <span class="badge" style="background:{_VERIFY_COLOURS['confirmed']}">{vcounts.get('confirmed', 0)} confirmed</span>
      <span class="badge" style="background:{_VERIFY_COLOURS['suspected']}">{vcounts.get('suspected', 0)} suspected</span>
      <span class="badge" style="background:{_VERIFY_COLOURS['unverified']}">{vcounts.get('unverified', 0)} unverified</span>
    </div>
  </div>
{chains_section}
{network_section}{compliance_section}
  <section>
    <h2>Findings ({total})</h2>
    {findings_section}
  </section>

  <footer>
    Generated by Web Vulnerability Scanner{version_text} &nbsp;·&nbsp; Authorized testing only
  </footer>
</div>
</body>
</html>"""

    def save(self, data: dict[str, Any], path: str | Path) -> Path:
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(self.render(data), encoding="utf-8")
        return out
