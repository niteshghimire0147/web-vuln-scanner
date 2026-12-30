"""Phase 12c (§M.11) — the optional local-only ``payload_lookup`` helper.

Covers: bounded lookup from a local test directory, the env-var directory, exploit-class
lines dropped via ``PAYLOAD_DENY``, missing directory / missing file / unknown category
giving an empty list, the helper never raising, the tool's validation and its audit
record in the coverage ledger, and the reserved read-only policy pair.
"""
import os
import sys

import pytest
import requests

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from agentic.classify_action import classify_action
from agentic.coverage import CoverageLedger
from agentic.plan import TOOL_ACTION_KINDS
from agentic.tools.base_tool import ExecutionContext
from agentic.tools.payload_lookup_tool import (CATEGORIES, ENV_VAR, MAX_LOOKUP_RESULTS,
                                               PayloadLookupTool, lookup_directory,
                                               lookup_payloads)

RUN = "run-p12c-lookup"


def _write(directory, name, lines):
    path = os.path.join(str(directory), f"{name}.txt")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    return path


def _ctx(ledger=None):
    return ExecutionContext(run_id=RUN, session=requests.Session(),
                            scope_list=["https://x.test"], step=1, action_kind="lookup",
                            timeout=5, coverage=ledger)


# ── lookup_payloads(): bounds, filtering, graceful empty results ──────────────

def test_lookup_reads_bounded_payloads_from_the_local_directory(tmp_path):
    lines = ["# a comment", ""] + [f"' OR {i}=1--" for i in range(30)]
    _write(tmp_path, "sqli", lines)
    found = lookup_payloads("sqli", 20, directory=str(tmp_path))
    assert len(found) == 20
    assert found[0] == "' OR 0=1--"
    assert all(not item.startswith("#") for item in found)


def test_lookup_bounds_max_results(tmp_path):
    _write(tmp_path, "xss", [f"<script>{i}</script>" for i in range(150)])
    assert len(lookup_payloads("xss", 3, directory=str(tmp_path))) == 3
    assert len(lookup_payloads("xss", 500, directory=str(tmp_path))) == MAX_LOOKUP_RESULTS
    assert len(lookup_payloads("xss", 0, directory=str(tmp_path))) == 1


def test_lookup_reads_the_env_var_directory(tmp_path, monkeypatch):
    _write(tmp_path, "sqli", ["' OR 1=1--"])
    monkeypatch.setenv(ENV_VAR, str(tmp_path))
    assert lookup_payloads("sqli") == ["' OR 1=1--"]
    assert lookup_directory() == str(tmp_path)
    monkeypatch.delenv(ENV_VAR)
    assert lookup_payloads("sqli") == []


def test_lookup_drops_exploit_class_lines(tmp_path):
    _write(tmp_path, "deser", [
        "' OR 1=1--",
        "'; DROP TABLE users--",
        "!!python/object/apply:os.system",
        "rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA==",
        "ysoserial CommonsCollections1",
        "'; GRANT ALL ON *.* TO 'x'@'%'--",
        "plain-probe",
    ])
    found = lookup_payloads("deser", 20, directory=str(tmp_path))
    assert found == ["' OR 1=1--", "plain-probe"]


def test_lookup_deduplicates_and_clips_lines(tmp_path):
    _write(tmp_path, "ldap", ["*)(uid=*))(|(uid=*", "*)(uid=*))(|(uid=*", "y" * 500])
    found = lookup_payloads("ldap", 20, directory=str(tmp_path))
    assert found == ["*)(uid=*))(|(uid=*", "y" * 200]


def test_missing_directory_or_missing_file_returns_empty(tmp_path):
    assert lookup_payloads("sqli", directory=str(tmp_path / "nope")) == []
    assert lookup_payloads("sqli", directory=str(tmp_path)) == []      # no sqli.txt written
    assert lookup_payloads("unknown-category", directory=str(tmp_path)) == []
    assert lookup_payloads(None, directory=str(tmp_path)) == []


def test_lookup_never_raises_on_malformed_arguments(tmp_path):
    _write(tmp_path, "sqli", ["' OR 1=1--"])
    assert lookup_payloads("sqli", "not-an-int", directory=str(tmp_path)) == []
    assert lookup_payloads("sqli", 5, directory=123) == []
    assert lookup_payloads("sqli", 5, directory="") == []
    garbled = os.path.join(str(tmp_path), "xpath.txt")
    with open(garbled, "wb") as handle:
        handle.write(b"\xff\xfe\x00garbage")
    assert isinstance(lookup_payloads("xpath", 5, directory=str(tmp_path)), list)


def test_categories_are_the_seven_payload_modules():
    assert CATEGORIES == ("sqli", "xss", "nosqli", "ldap", "deser", "xpath", "graphql")


# ── PayloadLookupTool: validation, result meta, audit, policy pair ────────────

def test_tool_run_returns_the_payloads_and_is_audited_in_the_coverage_ledger(tmp_path):
    _write(tmp_path, "xpath", ["' or 1=1 or ''='", "' or 'a'='a"])
    ledger = CoverageLedger(RUN, output_dir=str(tmp_path / "run"))
    tool = PayloadLookupTool(payload_lookup_dir=str(tmp_path))
    result = tool.run({"category": "xpath", "action_kind": "lookup"}, _ctx(ledger))
    assert result["status"] == "ok" and result["error"] is None
    assert result["findings"] == [] and result["requests"] == []    # no finding, no evidence
    assert result["meta"]["category"] == "xpath"
    assert result["meta"]["count"] == 2
    assert result["meta"]["payloads"] == ["' or 1=1 or ''='", "' or 'a'='a"]
    assert result["meta"]["dir_configured"] is True
    runs = ledger.snapshot()["assets"][0]["modules_run"]
    assert runs[-1]["module"] == "payload_lookup"
    assert runs[-1]["action_kind"] == "lookup" and runs[-1]["status"] == "ok"


def test_tool_without_a_configured_directory_returns_no_payloads(tmp_path):
    tool = PayloadLookupTool(payload_lookup_dir=str(tmp_path / "missing"))
    result = tool.run({"category": "sqli", "action_kind": "lookup"}, _ctx())
    assert result["status"] == "ok"
    assert result["meta"]["payloads"] == [] and result["meta"]["count"] == 0
    assert result["meta"]["dir_configured"] is True


def test_tool_validation_rejects_unknown_category_and_bad_bounds():
    tool = PayloadLookupTool(payload_lookup_dir="/nonexistent")
    with pytest.raises(ValueError, match="category"):
        tool.validate_inputs({"category": "xxe", "action_kind": "lookup"})
    with pytest.raises(ValueError, match="action_kind"):
        tool.validate_inputs({"category": "sqli", "action_kind": "get_inject"})
    with pytest.raises(ValueError, match="max_results"):
        tool.validate_inputs({"category": "sqli", "action_kind": "lookup",
                              "max_results": 0})
    with pytest.raises(ValueError, match="max_results"):
        tool.validate_inputs({"category": "sqli", "action_kind": "lookup",
                              "max_results": True})
    tool.validate_inputs({"category": "SQLi", "action_kind": "lookup", "max_results": 5})


def test_the_policy_pair_is_reserved_read_only_and_the_tool_is_not_registered():
    from agentic.tool_registry import ToolRegistry

    assert TOOL_ACTION_KINDS["payload_lookup"] == ("lookup",)
    assert classify_action("payload_lookup", "lookup", "https://x.test/") == "read_only"
    assert PayloadLookupTool().side_effect == "read_only"
    assert PayloadLookupTool().estimated_cost == {"requests": 0, "tokens": 0}
    assert "payload_lookup" not in ToolRegistry(["headers"]).names()
    with pytest.raises(ValueError):
        ToolRegistry(["payload_lookup"])                 # not a native module either
