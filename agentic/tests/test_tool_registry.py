"""Tests for agentic/tool_registry.py — restricted to the enabled module set,
rejects unknown names, and every tool declares a valid side effect."""
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import pytest

from agentic.tool_registry import ToolRegistry
from agentic.tools.awptf_scan_tool import MODULE_SPECS


def test_registry_restricted_to_enabled_set():
    reg = ToolRegistry(["headers", "info"])
    assert set(reg.names()) == {"headers", "info"}
    assert "headers" in reg
    assert "sqli" not in reg          # not enabled, even though it is a valid module
    assert len(reg) == 2


def test_unknown_module_rejected():
    with pytest.raises(ValueError):
        ToolRegistry(["headers", "does_not_exist"])


def test_get_unknown_raises_keyerror():
    reg = ToolRegistry(["headers"])
    with pytest.raises(KeyError):
        reg.get("api")


def test_every_module_has_valid_side_effect():
    reg = ToolRegistry(list(MODULE_SPECS))
    for name in reg.names():
        tool = reg.get(name)
        assert tool.side_effect in ("read_only", "state_changing")
        assert tool.name == name
