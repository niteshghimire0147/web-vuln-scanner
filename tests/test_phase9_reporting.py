"""
Phase 9 tests: rate-limit / network data flows into every report format, remains
backward-compatible (reports without a network block are unchanged), and the SARIF
output still validates against the structural schema with the additive run property.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import jsonschema

from reporter import JsonReporter, MarkdownReporter, HtmlReporter, SarifReporter

_SCHEMA = os.path.join(os.path.dirname(__file__), "fixtures",
                       "sarif-2.1.0.structural.schema.json")


def _network():
    return {
        "rate_limit": {
            "enabled": True, "total_events": 2, "recorded_events": 2,
            "confirmed_events": 1, "suspected_events": 1,
            "affected_hosts": ["h:80"], "paused_hosts": ["h:80"],
            "total_wait_seconds": 5.0, "cancelled": False,
        },
        "events": [
            {"event_id": 1, "host": "h:80", "module": "sqli", "classification": "confirmed",
             "http_status": 429, "retry_after_seconds": 5.0, "reason": "HTTP 429",
             "timestamp": "2026-01-01T00:00:00Z"},
            {"event_id": 2, "host": "h:80", "module": "xss", "classification": "suspected",
             "http_status": 403, "retry_after_seconds": None, "reason": "HTTP 403",
             "timestamp": "2026-01-01T00:00:01Z"},
        ],
        "connection_health": {
            "hosts": {"h:80": {"requests": 10, "successes": 8, "timeouts": 1, "resets": 1,
                               "avg_latency_seconds": 0.12, "max_latency_seconds": 0.4,
                               "recovered": True}},
            "total_requests": 10, "total_successes": 8, "total_timeouts": 1,
            "total_resets": 1, "interruptions": 2,
        },
    }


def _data(network=None):
    d = {
        "target": "http://h", "scanner_version": "2.0.0",
        "findings": [{"title": "SQL Injection", "type": "sql injection", "severity": "CRITICAL",
                      "url": "http://h/a?id=1", "owasp_id": "A03:2021", "cwe_id": "CWE-89",
                      "verification_status": "confirmed", "parameter": "id"}],
    }
    if network is not None:
        d["network"] = network
    return d


def test_json_includes_network_block():
    rendered = JsonReporter().render(_data(_network()))
    loaded = json.loads(rendered)
    assert loaded["network"]["rate_limit"]["confirmed_events"] == 1
    assert loaded["network"]["connection_health"]["total_requests"] == 10


def test_markdown_includes_network_section():
    md = MarkdownReporter().render(_data(_network()))
    assert "## Network & Rate-Limit" in md
    assert "never vulnerabilities" in md
    assert "`h:80`" in md and "confirmed" in md


def test_html_includes_network_section_escaped():
    html = HtmlReporter().render(_data(_network()))
    assert "Network &amp; Rate-Limit" in html
    assert "h:80" in html


def test_sarif_carries_rate_limit_property_and_validates():
    doc = SarifReporter().build(_data(_network()))
    assert doc["runs"][0]["properties"]["rateLimit"]["confirmedEvents"] == 1
    assert doc["runs"][0]["properties"]["rateLimit"]["pausedHosts"] == ["h:80"]
    with open(_SCHEMA, encoding="utf-8") as fh:
        schema = json.load(fh)
    jsonschema.validate(doc, schema)                 # still valid SARIF (structural)


# ── Backward compatibility: no network block -> reports unchanged ─────────────

def test_reports_without_network_are_unchanged():
    md = MarkdownReporter().render(_data(None))
    assert "Network & Rate-Limit" not in md
    doc = SarifReporter().build(_data(None))
    assert "properties" not in doc["runs"][0]        # no additive property when absent
    with open(_SCHEMA, encoding="utf-8") as fh:
        jsonschema.validate(doc, json.load(fh))
    loaded = json.loads(JsonReporter().render(_data(None)))
    assert "network" not in loaded


def test_network_events_contain_no_secret_fields():
    # The report must never surface secret-shaped keys from an event.
    rendered = JsonReporter().render(_data(_network()))
    for key in ('"authorization"', '"cookie"', '"set-cookie"', '"token"', '"password"'):
        assert key.lower() not in rendered.lower()
