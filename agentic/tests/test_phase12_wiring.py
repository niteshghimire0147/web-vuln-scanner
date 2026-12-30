"""Phase 12 wiring tests — the detection-depth modules (§M).

Proves the wiring the design names for the five new detection-only modules:
``classify_action`` policy rows, ``TOOL_ACTION_KINDS`` + descriptions,
``MODULE_SPECS`` entries, the native/agentic tool registry acceptance, the
``main.py`` registration and the ``data/<module>.txt`` payload files.
"""
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import main
from agentic.classify_action import classify_action
from agentic.plan import TOOL_ACTION_KINDS, _TOOL_DESCRIPTIONS, tool_catalog
from agentic.tool_registry import ToolRegistry
from agentic.tools.awptf_scan_tool import MODULE_SPECS, PAYLOAD_MODULES, AwptfScanTool
from modules.deser_scanner import DeserScanner
from modules.graphql_scanner import GraphqlScanner
from modules.ldap_scanner import LdapScanner
from modules.nosqli_scanner import NosqliScanner
from modules.xpath_scanner import XpathScanner
from utils.payload_loader import resolve_payloads

URL = "http://x.test/search?q=1"
NEW = ("nosqli", "ldap", "deser", "xpath", "graphql")
PARAM_MODULES = ("nosqli", "ldap", "xpath")


def test_get_inject_is_read_only_for_the_parameter_modules():
    for tool in PARAM_MODULES:
        assert classify_action(tool, "get_inject", URL) == "read_only"
        assert classify_action(tool, "post_form", URL) == "state_changing"
    assert classify_action("deser", "post_probe", URL) == "state_changing"
    assert classify_action("graphql", "query_probe", URL) == "read_only"


def test_every_kind_is_classified_and_admin_paths_still_denied():
    for tool in NEW:
        assert TOOL_ACTION_KINDS[tool]
        description = _TOOL_DESCRIPTIONS[tool]
        assert description and description != tool
        for kind in TOOL_ACTION_KINDS[tool]:
            assert classify_action(tool, kind, URL) != "deny"
        assert classify_action(tool, TOOL_ACTION_KINDS[tool][0],
                               "http://x.test/wp-admin/admin.php") == "deny"


def test_module_specs_entries_are_registered():
    expected = {"nosqli": (NosqliScanner, "state_changing"),
                "ldap": (LdapScanner, "state_changing"),
                "deser": (DeserScanner, "state_changing"),
                "xpath": (XpathScanner, "state_changing"),
                "graphql": (GraphqlScanner, "read_only")}
    for tool, (cls, side_effect) in expected.items():
        assert MODULE_SPECS[tool]["cls"] is cls
        assert MODULE_SPECS[tool]["side_effect"] == side_effect
        assert AwptfScanTool(tool).side_effect == side_effect


def test_payload_modules_are_unchanged_in_12a():
    # 12a kept the tuple at ("sqli", "xss"); Phase 12c (§M.10) extends it to the five
    # Phase 12 detection-depth modules — see agentic/tests/test_phase12c_payloads.py.
    assert PAYLOAD_MODULES == ("sqli", "xss", "nosqli", "ldap", "deser", "xpath", "graphql")


def test_native_and_agentic_registries_accept_the_new_modules():
    registry = ToolRegistry(list(MODULE_SPECS))
    assert set(NEW) <= set(registry.names())
    assert set(NEW) <= {entry["tool"] for entry in tool_catalog(registry)}
    agentic = ToolRegistry(list(NEW), agentic_tools=True)
    assert set(NEW) <= set(agentic.names())


def test_main_registers_the_new_modules():
    for tool in NEW:
        assert tool in main.ALL_MODULES
        assert tool in main.enabled_modules()
    assert main.MODULE_LABELS["nosqli"] == "NoSQL Injection (A03:2021)"
    assert main.MODULE_LABELS["ldap"] == "LDAP Injection (A03:2021)"
    assert main.MODULE_LABELS["deser"] == "Insecure Deserialization (A08:2021)"
    assert main.MODULE_LABELS["xpath"] == "XPath Injection (A03:2021)"
    assert main.MODULE_LABELS["graphql"] == "GraphQL Testing (API8:2023)"
    assert main._resolve_module_list(",".join(NEW)) == list(NEW)


def test_payload_files_are_wired_through_resolve_payloads():
    assert any("$ne" in p for p in resolve_payloads(None, "nosqli"))
    assert any("objectClass" in p for p in resolve_payloads(None, "ldap"))
    assert any("stdClass" in p for p in resolve_payloads(None, "deser"))
    assert any("' or '1'='1" in p for p in resolve_payloads(None, "xpath"))
    assert any("__schema" in p for p in resolve_payloads(None, "graphql"))
