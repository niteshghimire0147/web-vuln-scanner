"""Phase 5b tests: the compliance block in the four reporters (§J.4, §J.5).

Present when the run carried a compliance block, absent entirely when not, and
every framework block carries the "not legal advice" disclaimer. HTML and
Markdown escape what they render.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from compliance.data_model import NOT_LEGAL_ADVICE
from reporter import HtmlReporter, JsonReporter, MarkdownReporter, SarifReporter

FINDINGS = [
    {"title": "Missing Security Header: CSP", "type": "Missing Security Header: CSP",
     "severity": "MEDIUM", "verification_status": "unverified", "url": "http://t.test/",
     "endpoint": "http://t.test/", "parameter": "", "module": "headers",
     "description": "no CSP", "evidence": "x", "recommendation": "add CSP",
     "compliance_refs": [{"framework": "demo_fw", "control_id": "C-1",
                          "rationale": "Missing headers are a misconfiguration."}]},
    {"title": "Open port 8080/tcp", "type": "open_port", "severity": "LOW",
     "verification_status": "unverified", "url": "http://t.test:8080/",
     "endpoint": "http://t.test:8080/", "parameter": "", "module": "nmap",
     "description": "port open", "evidence": "x", "recommendation": "close it",
     "compliance_refs": [{"framework": "demo_fw", "control_id": None,
                          "rationale": "no direct obligation for finding kind "
                                       "'open_port' in demo_fw 0.1-proposed"}]},
]


def _framework(framework, control_id="C-1", with_note=False):
    block = {
        "framework": framework, "catalog_version": "0.1-proposed",
        "effective_date": "2024-08-01", "source": "Demo Regulation (EU) 2099/1",
        "controls_assessed": [
            {"control_id": control_id, "title": "Security configuration",
             "status": "finding", "findings_total": 1,
             "findings": [{"finding_fingerprint": "fp00000000000001",
                           "title": "Missing Security Header: CSP <script>",
                           "severity": "MEDIUM", "verification_status": "unverified",
                           "evidence_ref": "ev-000001-0123456789abcdef",
                           "rationale": "Missing headers are a misconfiguration."}],
             "evidence_collected": ["ev-000001-0123456789abcdef"]},
            {"control_id": "C-2", "title": "Input integrity", "status": "no_finding",
             "findings_total": 0, "findings": [], "evidence_collected": []},
        ],
        "findings_without_control": [
            {"finding_fingerprint": "fp00000000000002", "finding_kind": "open_port",
             "rationale": "no direct obligation for finding kind 'open_port' in "
                          f"{framework} 0.1-proposed"}],
        "disclaimer": NOT_LEGAL_ADVICE,
    }
    if with_note:
        block["evidence_note"] = "no evidence ids were captured for this run"
    return block


def _block(with_note=False):
    return {"disclaimer": NOT_LEGAL_ADVICE,
            "frameworks": [_framework("demo_fw", with_note=with_note),
                           _framework("other_fw", control_id="X-1")]}


def _data(with_compliance=True, with_note=False):
    data = {"target": "http://t.test/", "scanner_version": "2.1.3",
            "timestamp": "2026-01-01T00:00:00", "generated_at": "2026-01-01T00:00:00+00:00",
            "total_findings": len(FINDINGS), "summary": {}, "attack_chains": [],
            "findings": FINDINGS}
    if with_compliance:
        data["compliance"] = _block(with_note=with_note)
    return data


# ── JSON ─────────────────────────────────────────────────────────────────────
def test_json_carries_the_compliance_block_when_present():
    report = json.loads(JsonReporter().render(_data()))
    assert report["compliance"]["disclaimer"] == NOT_LEGAL_ADVICE
    assert [fw["framework"] for fw in report["compliance"]["frameworks"]] == [
        "demo_fw", "other_fw"]
    for fw in report["compliance"]["frameworks"]:
        assert "not legal advice" in fw["disclaimer"].lower()
    assert report["findings"][0]["compliance_refs"][0]["control_id"] == "C-1"


def test_json_has_no_compliance_key_when_off():
    data = _data(with_compliance=False)
    data["findings"] = [{k: v for k, v in f.items() if k != "compliance_refs"}
                        for f in FINDINGS]
    report = json.loads(JsonReporter().render(data))
    assert "compliance" not in report
    assert all("compliance_refs" not in f for f in report["findings"])


# ── SARIF ────────────────────────────────────────────────────────────────────
def test_sarif_carries_compliance_and_catalog_properties():
    sarif = SarifReporter().build(_data())
    props = sarif["runs"][0]["properties"]
    assert props["compliance"] == _block()
    assert props["compliance_catalog"] == [
        {"framework": "demo_fw", "catalog_version": "0.1-proposed",
         "effective_date": "2024-08-01", "source": "Demo Regulation (EU) 2099/1"},
        {"framework": "other_fw", "catalog_version": "0.1-proposed",
         "effective_date": "2024-08-01", "source": "Demo Regulation (EU) 2099/1"}]


def test_sarif_has_no_compliance_properties_when_off():
    sarif = SarifReporter().build(_data(with_compliance=False))
    props = sarif["runs"][0].get("properties", {})
    assert "compliance" not in props and "compliance_catalog" not in props
    rendered = SarifReporter().render(_data(with_compliance=False))
    assert "compliance" not in rendered.replace("compliance_refs", "")


# ── HTML ─────────────────────────────────────────────────────────────────────
def test_html_compliance_section_is_present_and_escaped():
    html = HtmlReporter().render(_data())
    assert "Compliance Mapping" in html
    assert "demo_fw" in html and "other_fw" in html
    assert "not legal advice" in html.lower()
    assert "catalog 0.1-proposed" in html and "2024-08-01" in html
    assert "Missing Security Header: CSP &lt;script&gt;" in html       # escaped
    assert "<script>" not in html
    assert "no_finding" in html
    assert "Findings without a matching control (1)" in html
    assert "ev-000001-0123456789abcdef" in html


def test_html_compliance_section_shows_the_evidence_note():
    html = HtmlReporter().render(_data(with_note=True))
    assert "no evidence ids were captured for this run" in html


def test_html_has_no_compliance_section_when_off():
    html = HtmlReporter().render(_data(with_compliance=False))
    assert "Compliance Mapping" not in html
    assert "compliance" not in html.lower()


# ── Markdown ─────────────────────────────────────────────────────────────────
def test_markdown_compliance_section_is_present():
    md = MarkdownReporter().render(_data())
    assert "## Compliance Mapping" in md
    assert "### demo_fw — catalog 0.1-proposed (effective 2024-08-01)" in md
    assert "### other_fw" in md
    assert "not legal advice" in md.lower()
    assert "| Control | Title | Status | Findings | Evidence collected |" in md
    assert "`C-1`" in md and "`no_finding`" in md
    assert "Findings without a matching control (1):" in md
    assert "Missing Security Header: CSP <script>" in md      # Markdown is text, not HTML
    assert "ev-000001-0123456789abcdef" in md
    # the compliance section sits before the findings section
    assert md.index("## Compliance Mapping") < md.index("## Findings (")


def test_markdown_compliance_section_shows_the_evidence_note():
    md = MarkdownReporter().render(_data(with_note=True))
    assert "_Note: no evidence ids were captured for this run_" in md


def test_markdown_has_no_compliance_section_when_off():
    md = MarkdownReporter().render(_data(with_compliance=False))
    assert "Compliance" not in md
    assert md.index("## Summary") < md.index("## Findings (")


def test_markdown_escapes_pipes_in_compliance_cells():
    data = _data()
    data["compliance"]["frameworks"][0]["controls_assessed"][0]["title"] = "a | b"
    md = MarkdownReporter().render(data)
    assert "a \\| b" in md
