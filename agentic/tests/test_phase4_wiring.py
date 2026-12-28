"""Tests for the Phase 4 registry/profile wiring (Batch 4d).

Covers: the four Phase 4 tools are registered only for agentic runs and only
when enabled; the native catalogue never contains them; the profile options
(``nmap_path``, ``subfinder_path``, ``vuln_db_path``, ``subdomain_cap``,
``subdomain_dns_fallback``) reach the tool constructors; profile validation
rejects bad values; and the CLI ``--modules`` list accepts the Phase 4 tool
names only with ``--agentic`` on.
"""
import os
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import main as awptf_main
from agentic.plan import TOOL_ACTION_KINDS, tool_catalog
from agentic.profile import AgenticProfile, ProfileError, parse_agentic_profile
from agentic.tool_registry import (MODULE_SPECS, PHASE4_TOOLS, ToolRegistry,
                                   build_phase4_tool)
from agentic.tools.nmap_tool import NmapTool
from agentic.tools.server_analysis_tool import ServerAnalysisTool
from agentic.tools.subdomain_tool import DEFAULT_SUBDOMAIN_CAP, SubdomainTool
from agentic.tools.vuln_lookup_tool import VulnLookupTool


def test_the_registry_accepts_phase4_tools_only_for_agentic_runs():
    agentic = ToolRegistry(["headers"] + list(PHASE4_TOOLS), agentic_tools=True)

    assert agentic.names() == ["headers"] + list(PHASE4_TOOLS)
    assert isinstance(agentic.get("nmap"), NmapTool)
    assert isinstance(agentic.get("subdomains"), SubdomainTool)
    assert isinstance(agentic.get("server_analysis"), ServerAnalysisTool)
    assert isinstance(agentic.get("vuln_lookup"), VulnLookupTool)
    assert agentic.get("headers").name == "headers"

    for name in PHASE4_TOOLS:
        with pytest.raises(ValueError, match="unknown module"):
            ToolRegistry([name])                       # native registry: rejected


def test_phase4_tools_are_opt_in_even_for_agentic_runs():
    registry = ToolRegistry(["headers"], agentic_tools=True)

    assert registry.names() == ["headers"]
    assert "nmap" not in registry and len(registry) == 1


def test_the_profile_options_reach_the_tools():
    options = {"nmap_path": "/opt/bin/nmap", "subfinder_path": "/opt/bin/subfinder",
               "vuln_db_path": "/data/vuln_db.json", "subdomain_cap": 7,
               "subdomain_dns_fallback": False}
    registry = ToolRegistry(list(PHASE4_TOOLS), agentic_tools=True,
                            tool_options=options)

    assert registry.get("nmap").nmap_path == "/opt/bin/nmap"
    subdomains = registry.get("subdomains")
    assert subdomains.subfinder_path == "/opt/bin/subfinder"
    assert subdomains.cap == 7 and subdomains.dns_fallback is False
    assert registry.get("vuln_lookup").vuln_db_path == "/data/vuln_db.json"


def test_the_defaults_apply_when_no_options_are_given():
    registry = ToolRegistry(list(PHASE4_TOOLS), agentic_tools=True)

    assert registry.get("nmap").nmap_path == "nmap"
    subdomains = registry.get("subdomains")
    assert subdomains.subfinder_path == "subfinder"
    assert subdomains.cap == DEFAULT_SUBDOMAIN_CAP == 50
    assert subdomains.dns_fallback is True
    assert registry.get("vuln_lookup").vuln_db_path is None
    with pytest.raises(ValueError, match="unknown Phase 4 tool"):
        build_phase4_tool("not-a-tool")


def test_the_native_catalogue_never_contains_a_phase4_tool():
    native = ToolRegistry(list(MODULE_SPECS))
    catalogued = {entry["tool"] for entry in tool_catalog(native)}

    assert catalogued == set(MODULE_SPECS)
    assert not (catalogued & set(PHASE4_TOOLS))


def test_an_agentic_registry_catalogues_the_phase4_tools():
    registry = ToolRegistry(["headers"] + list(PHASE4_TOOLS), agentic_tools=True)
    catalog = {entry["tool"]: entry for entry in tool_catalog(registry)}

    for name in PHASE4_TOOLS:
        entry = catalog[name]
        assert entry["action_kinds"] == list(TOOL_ACTION_KINDS[name])
        assert entry["action_kinds"], name
        assert entry["declared_side_effect"] == "read_only"
        assert entry["description"] and entry["description"] != name


def test_main_agentic_registry_builds_the_tools_from_the_profile():
    profile = AgenticProfile(nmap_path="/x/nmap", subfinder_path="/x/subfinder",
                             vuln_db_path="/x/db.json", subdomain_cap=12,
                             subdomain_dns_fallback=False)
    args = SimpleNamespace(modules=["headers"] + list(PHASE4_TOOLS),
                           _agentic_profile=profile)

    registry = awptf_main._agentic_registry(args)

    assert registry.names() == ["headers"] + list(PHASE4_TOOLS)
    assert registry.get("nmap").nmap_path == "/x/nmap"
    assert registry.get("subdomains").cap == 12
    assert registry.get("subdomains").dns_fallback is False
    assert registry.get("vuln_lookup").vuln_db_path == "/x/db.json"


def test_main_agentic_registry_falls_back_to_profile_defaults():
    args = SimpleNamespace(modules=["server_analysis"], _agentic_profile=None)

    registry = awptf_main._agentic_registry(args)

    assert registry.names() == ["server_analysis"]
    assert isinstance(registry.get("server_analysis"), ServerAnalysisTool)


# ── CLI --modules validation ─────────────────────────────────────────────────

def test_phase4_tool_names_are_accepted_in_modules_only_with_agentic():
    resolved = awptf_main._resolve_module_list("headers,nmap,subdomains",
                                               agentic=True)
    assert resolved == ["headers", "nmap", "subdomains"]
    with pytest.raises(ValueError, match="Unknown modules"):
        awptf_main._resolve_module_list("headers,nmap")
    assert awptf_main._resolve_module_list("headers,Info") == ["headers", "info"]
    assert awptf_main._resolve_module_list("") == []


def test_the_valid_module_set_is_unchanged_with_agentic_off():
    assert awptf_main._valid_module_names() == list(awptf_main.ALL_MODULES)
    with_agentic = awptf_main._valid_module_names(agentic=True)
    # Phase 6 adds the agentic-only ``browser`` tool to the agentic set (§K.1).
    assert with_agentic == (list(awptf_main.ALL_MODULES) + list(PHASE4_TOOLS)
                            + list(awptf_main.PHASE6_TOOLS))
    assert "browser" in awptf_main.PHASE6_TOOLS
    assert "browser" not in awptf_main._valid_module_names()


# ── profile validation for the Phase 4 keys ──────────────────────────────────

def test_the_phase4_profile_keys_parse_with_their_defaults():
    profile = parse_agentic_profile({})

    assert profile.nmap_path is None and profile.subfinder_path is None
    assert profile.vuln_db_path is None
    assert profile.subdomain_cap == 50 and profile.subdomain_dns_fallback is True

    explicit = parse_agentic_profile({
        "nmap_path": " /usr/bin/nmap ", "subfinder_path": "/usr/bin/subfinder",
        "vuln_db_path": " /data/db.json ", "subdomain_cap": 10000,
        "subdomain_dns_fallback": False})
    assert explicit.nmap_path == "/usr/bin/nmap"
    assert explicit.subfinder_path == "/usr/bin/subfinder"
    assert explicit.vuln_db_path == "/data/db.json"
    assert explicit.subdomain_cap == 10000, "the ceiling is 10000, not 500"
    assert explicit.subdomain_dns_fallback is False


@pytest.mark.parametrize("block", [
    {"nmap_path": ""},
    {"nmap_path": 5},
    {"subfinder_path": ["a"]},
    {"vuln_db_path": ""},
    {"subdomain_cap": 0},
    {"subdomain_cap": 10001},
    {"subdomain_cap": True},
    {"subdomain_cap": "50"},
    {"subdomain_dns_fallback": "yes"},
    {"subdomain_dns_fallback": 1},
])
def test_invalid_phase4_profile_values_are_rejected(block):
    with pytest.raises(ProfileError):
        parse_agentic_profile(block)


def test_the_config_yaml_placeholder_block_parses():
    import yaml

    with open(os.path.join(os.path.dirname(__file__), "..", "..", "config.yaml"),
              encoding="utf-8") as handle:
        block = yaml.safe_load(handle).get("agentic")

    profile = parse_agentic_profile(block)

    assert profile.nmap_path is None and profile.subfinder_path is None
    assert profile.vuln_db_path is None and profile.subdomain_cap == 50
    assert profile.subdomain_dns_fallback is True


def test_a_bad_phase4_profile_value_raises_before_any_scan(tmp_path):
    """main() maps ProfileError to exit 2 at run start (docs §E, §I.6)."""
    path = tmp_path / "bad-profile.yaml"
    path.write_text("subdomain_cap: 0\n", encoding="utf-8")
    with pytest.raises(ProfileError):
        awptf_main._agentic_profile(SimpleNamespace(agentic_profile=str(path)))