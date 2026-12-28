"""Tests for agentic/profile.py (H.3) and the automation profile's agentic: block.

A profile is data only: unknown keys, execution-shaped keys, pre-approval keys
and scope expansion are rejected with ProfileError (exit code 2 in the CLI).
"""
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import pytest

from agentic.profile import (ProfileError, load_agentic_profile,
                             parse_agentic_profile)
from automation.profile_loader import ProfileError as AutomationProfileError
from automation.profile_loader import parse_profile
from core.scope import DEFAULT_BLOCK_HOSTS

VALID_MODULES = {"headers", "xss", "sqli"}


def test_defaults_are_the_documented_ones():
    p = parse_agentic_profile({})
    assert p.block_hosts == list(DEFAULT_BLOCK_HOSTS)
    assert p.allow_hosts is None
    assert (p.max_steps, p.max_tool_calls, p.max_wall_seconds, p.max_llm_tokens) == (
        20, 50, 600, 200000)
    assert p.tool_timeout_seconds == 60
    assert p.evidence_retention_days == 30
    assert p.evidence_max_bytes == 100 * 1024 * 1024
    assert p.api_key_env == "AGENTIC_API_KEY"
    assert parse_agentic_profile(None).block_hosts == list(DEFAULT_BLOCK_HOSTS)


def test_allow_and_block_lists_are_normalised_and_kept():
    p = parse_agentic_profile({"allow_hosts": ["API.Example.Test."],
                               "block_hosts": [".gov", ".internal"]})
    assert p.allow_hosts == ["api.example.test"]
    assert p.block_hosts == [".gov", ".internal"]


def test_explicit_empty_lists_are_valid():
    p = parse_agentic_profile({"allow_hosts": [], "block_hosts": []})
    assert p.allow_hosts == [] and p.block_hosts == []


def test_profile_is_not_a_mapping():
    with pytest.raises(ProfileError):
        parse_agentic_profile(["max_steps"])


@pytest.mark.parametrize("key", ["approved_actions", "approve", "approvals", "auto_approve"])
def test_preapproval_keys_are_rejected(key):
    with pytest.raises(ProfileError):
        parse_agentic_profile({key: [{"tool": "sqli", "url": "https://x.test"}]})


@pytest.mark.parametrize("key", [
    "run", "command", "commands", "exec", "execute", "shell", "script", "cmd",
    "hook", "hooks", "webhook", "callback", "post_to", "notify_url", "on_complete",
])
def test_execution_shaped_keys_are_rejected(key):
    with pytest.raises(ProfileError):
        parse_agentic_profile({key: "echo pwned"})


def test_nested_execution_key_is_rejected():
    with pytest.raises(ProfileError):
        parse_agentic_profile({"model": "x", "anything": {"hooks": "curl evil"}})


@pytest.mark.parametrize("key", ["scope", "target", "targets", "urls", "authorization",
                                 "domains", "seeds", "origins"])
def test_scope_expansion_is_rejected(key):
    with pytest.raises(ProfileError):
        parse_agentic_profile({key: ["https://evil.test"]})


def test_unknown_key_is_rejected():
    with pytest.raises(ProfileError):
        parse_agentic_profile({"colour": "blue"})


@pytest.mark.parametrize("value", [
    "example.com", ["https://example.com"], ["*.example.com"], ["example.com/path"],
    ["example.com:8080"], ["exa mple.com"], [123], [""],
])
def test_bad_host_entries_are_rejected(value):
    with pytest.raises(ProfileError):
        parse_agentic_profile({"allow_hosts": value})
    with pytest.raises(ProfileError):
        parse_agentic_profile({"block_hosts": value})


@pytest.mark.parametrize("value", ["1", 1.5, -1, 0, True, None])
def test_invalid_int_fields_are_rejected(value):
    with pytest.raises(ProfileError):
        parse_agentic_profile({"max_steps": value})


def test_valid_values_are_parsed():
    p = parse_agentic_profile({
        "max_steps": 5, "max_tool_calls": 7, "max_wall_seconds": 30,
        "max_llm_tokens": 100, "tool_timeout_seconds": 12,
        "evidence_retention_days": 0, "evidence_max_bytes": 2048,
        "api_key_env": "MY_KEY", "base_url": "https://llm.test/v1", "model": "m1",
    })
    assert p.max_steps == 5 and p.max_tool_calls == 7 and p.max_wall_seconds == 30
    assert p.max_llm_tokens == 100 and p.tool_timeout_seconds == 12
    assert p.evidence_retention_days == 0 and p.evidence_max_bytes == 2048
    assert p.api_key_env == "MY_KEY" and p.model == "m1"


def test_yaml_file_round_trip(tmp_path):
    path = tmp_path / "agentic.yaml"
    path.write_text("allow_hosts: [app.example.test]\nmax_steps: 5\n", encoding="utf-8")
    p = load_agentic_profile(str(path))
    assert p.allow_hosts == ["app.example.test"] and p.max_steps == 5


def test_load_missing_file_is_a_profile_error(tmp_path):
    with pytest.raises(ProfileError):
        load_agentic_profile(str(tmp_path / "nope.yaml"))


def test_load_invalid_yaml_is_a_profile_error(tmp_path):
    path = tmp_path / "bad.yaml"
    path.write_text("allow_hosts: [\n", encoding="utf-8")
    with pytest.raises(ProfileError):
        load_agentic_profile(str(path))


# ── automation profile: agentic: block ───────────────────────────────────────

def _profile(**over):
    prof = {
        "name": "lab", "target": "https://lab.test/app",
        "authorization": {"explicitly_authorized": True, "scope": ["https://lab.test"]},
        "execution": {"modules": ["headers"]},
    }
    prof.update(over)
    return {"profile": prof}


def test_automation_agentic_block_is_validated_and_kept():
    p = parse_profile(_profile(agentic={"allow_hosts": ["lab.test"],
                                        "block_hosts": [".gov"]}),
                      valid_modules=VALID_MODULES)
    assert p.agentic == {"allow_hosts": ["lab.test"], "block_hosts": [".gov"]}


@pytest.mark.parametrize("block", [
    {"approved_actions": ["sqli"]},
    {"run": "echo hi"},
    {"hooks": {"x": "y"}},
    {"scope": ["https://evil.test"]},
    {"unknown_key": 1},
    {"allow_hosts": "not-a-list"},
])
def test_automation_profile_rejects_a_bad_agentic_block(block):
    with pytest.raises(AutomationProfileError):
        parse_profile(_profile(agentic=block), valid_modules=VALID_MODULES)


def test_automation_profile_rejects_approved_actions_anywhere():
    with pytest.raises(AutomationProfileError):
        parse_profile(_profile(approved_actions=["x"]), valid_modules=VALID_MODULES)


# ── shipped config.yaml ──────────────────────────────────────────────────────

def test_shipped_config_yaml_agentic_block_is_schema_valid():
    from utils.config import load_config

    p = parse_agentic_profile(load_config().get("agentic"))
    assert p.max_steps == 20 and p.max_tool_calls == 50
    assert p.max_wall_seconds == 600 and p.max_llm_tokens == 200000
    assert p.tool_timeout_seconds == 60
    assert p.evidence_retention_days == 30
    assert p.evidence_max_bytes == 104857600
    assert p.block_hosts == [".gov", ".gov.cn", ".edu", ".edu.cn"]
    assert p.allow_hosts == []
    assert p.pricing is None                 # shipped config leaves the price table null


# ── Phase 3: optional LLM price table (agentic.pricing, §E) ──────────────────

def test_pricing_table_is_validated_and_normalised():
    p = parse_agentic_profile({"pricing": {"input_per_1m": 3, "output_per_1m": 15.0}})
    assert p.pricing == {"input_per_1m": 3.0, "output_per_1m": 15.0}
    assert parse_agentic_profile(
        {"pricing": {"input_per_1m": None, "output_per_1m": None}}).pricing is None
    assert parse_agentic_profile({"pricing": None}).pricing is None
    # an incomplete table is kept as-is; the client keeps estimated_cost null
    assert parse_agentic_profile({"pricing": {"input_per_1m": 1.0}}).pricing == {
        "input_per_1m": 1.0, "output_per_1m": None}


@pytest.mark.parametrize("bad", [
    {"input_per_1m": 1.0, "output_per_1m": 1.0, "other": 1},
    {"input_per_1m": "3"},
    {"input_per_1m": True},
    {"input_per_1m": -1},
    [1, 2],
])
def test_invalid_pricing_tables_are_rejected(bad):
    with pytest.raises(ProfileError):
        parse_agentic_profile({"pricing": bad})
