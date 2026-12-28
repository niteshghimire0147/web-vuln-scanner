"""Tool registry (Layer 2): maps enabled AWPTF module names to tool instances.

The registry is **restricted to the operator-enabled module set** (derived from
``--modules`` / the automation profile); unknown names are rejected. See
docs/AGENTIC_DESIGN.md §E (scope derivation, "tool registry restricted to the
enabled module set").

Phase 4 (§I.4) adds four **agentic-only** reconnaissance tools — ``nmap``,
``subdomains``, ``server_analysis`` and ``vuln_lookup``. They are only accepted
when the registry is built for an agentic run (``agentic_tools=True``); with
``--agentic`` off they are unknown names, never registered and never
catalogued, so the native scan is unchanged.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

from agentic.tools.awptf_scan_tool import MODULE_SPECS, AwptfScanTool
from agentic.tools.browser_tool import BrowserTool
from agentic.tools.nmap_tool import NmapTool
from agentic.tools.server_analysis_tool import ServerAnalysisTool
from agentic.tools.subdomain_tool import DEFAULT_SUBDOMAIN_CAP, SubdomainTool
from agentic.tools.vuln_lookup_tool import VulnLookupTool

#: The agentic-only Phase 4 tools (§I.4), in catalogue order.
PHASE4_TOOLS: tuple = ("nmap", "subdomains", "server_analysis", "vuln_lookup")

#: The agentic-only Phase 6 tool (§K.1), in catalogue order.
PHASE6_TOOLS: tuple = ("browser",)


def build_phase4_tool(name: str, options: Optional[Dict[str, Any]] = None) -> Any:
    """Construct one Phase 4 tool from the profile options (§I.4, §I.6).

    ``options`` carries ``nmap_path``, ``subfinder_path``, ``vuln_db_path``,
    ``subdomain_cap`` and ``subdomain_dns_fallback`` — all profile-supplied
    (``None`` / the documented default when absent).
    """
    opts = dict(options or {})
    if name == "nmap":
        return NmapTool(nmap_path=opts.get("nmap_path"))
    if name == "subdomains":
        return SubdomainTool(
            subfinder_path=opts.get("subfinder_path"),
            dns_fallback=bool(opts.get("subdomain_dns_fallback", True)),
            cap=int(opts.get("subdomain_cap") or DEFAULT_SUBDOMAIN_CAP))
    if name == "server_analysis":
        return ServerAnalysisTool()
    if name == "vuln_lookup":
        return VulnLookupTool(vuln_db_path=opts.get("vuln_db_path"))
    raise ValueError(f"unknown Phase 4 tool: {name!r}")


def build_browser_tool(options: Optional[Dict[str, Any]] = None) -> Any:
    """Construct the Phase 6 ``browser`` tool from the profile options (§K.6)."""
    opts = dict(options or {})
    kwargs: Dict[str, Any] = {}
    for key, argument in (("browser_timeout", "timeout"),
                          ("browser_page_timeout", "page_timeout"),
                          ("browser_networkidle_timeout", "networkidle_timeout"),
                          ("browser_js_bundle_cap", "js_bundle_cap"),
                          ("browser_network_cap", "network_cap")):
        if opts.get(key) is not None:
            kwargs[argument] = int(opts[key])
    return BrowserTool(**kwargs)


def build_phase6_tool(name: str, options: Optional[Dict[str, Any]] = None) -> Any:
    """Construct one Phase 6 tool from the profile options (§K.1, §K.6)."""
    if name == "browser":
        return build_browser_tool(options)
    raise ValueError(f"unknown Phase 6 tool: {name!r}")


class ToolRegistry:
    """Holds one tool per enabled module; rejects unknown module names."""

    def __init__(self, enabled_modules: Iterable[str], *,
                 agentic_tools: bool = False,
                 tool_options: Optional[Dict[str, Any]] = None) -> None:
        enabled = list(enabled_modules)
        allowed = set(MODULE_SPECS)
        if agentic_tools:
            allowed |= set(PHASE4_TOOLS) | set(PHASE6_TOOLS)
        unknown = [m for m in enabled if m not in allowed]
        if unknown:
            raise ValueError(
                f"unknown module(s): {sorted(set(unknown))}; "
                f"valid: {sorted(allowed)}"
            )
        self._tools: Dict[str, Any] = {
            m: (AwptfScanTool(m) if m in MODULE_SPECS
                else build_phase4_tool(m, tool_options) if m in PHASE4_TOOLS
                else build_phase6_tool(m, tool_options))
            for m in enabled
        }

    def names(self) -> List[str]:
        return list(self._tools)

    def get(self, name: str) -> AwptfScanTool:
        if name not in self._tools:
            raise KeyError(f"tool not enabled or unknown: {name!r}")
        return self._tools[name]

    def __contains__(self, name: str) -> bool:
        return name in self._tools

    def __len__(self) -> int:
        return len(self._tools)
