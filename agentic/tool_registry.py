"""Tool registry (Layer 2): maps enabled AWPTF module names to tool instances.

The registry is **restricted to the operator-enabled module set** (derived from
``--modules`` / the automation profile); unknown names are rejected. See
docs/AGENTIC_DESIGN.md §E (scope derivation, "tool registry restricted to the
enabled module set").
"""
from __future__ import annotations

from typing import Dict, Iterable, List

from agentic.tools.awptf_scan_tool import MODULE_SPECS, AwptfScanTool


class ToolRegistry:
    """Holds one tool per enabled module; rejects unknown module names."""

    def __init__(self, enabled_modules: Iterable[str]) -> None:
        enabled = list(enabled_modules)
        unknown = [m for m in enabled if m not in MODULE_SPECS]
        if unknown:
            raise ValueError(
                f"unknown module(s): {sorted(set(unknown))}; "
                f"valid: {sorted(MODULE_SPECS)}"
            )
        self._tools: Dict[str, AwptfScanTool] = {m: AwptfScanTool(m) for m in enabled}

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
