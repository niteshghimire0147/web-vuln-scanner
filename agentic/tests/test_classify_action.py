"""Tests for agentic/classify_action.py — one assertion per table row plus the
admin-path and unknown-pair deny rules (docs/AGENTIC_DESIGN.md §B)."""
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import pytest

from agentic.classify_action import classify_action, is_admin_path

URL = "https://app.example.test/x"

READ_ONLY = [
    ("headers", "get"),
    ("info", "get"),
    ("crawler", "get"),
    ("crypto", "get"),
    ("sqli", "get_inject"),
    ("xss", "get_inject"),
    ("ssrf", "get_probe"),
    ("api", "get"),
    ("api", "bola_enum"),
    ("rate", "paced"),
    ("bac", "get_browse"),
    ("ai", "chat_probe"),
]

STATE_CHANGING = [
    ("sqli", "post_form"),
    ("xss", "post_form"),
    ("ssrf", "metadata_probe"),
    ("api", "write_verb"),
    ("rate", "burst"),
    ("bac", "verb_tamper"),
    ("auth", "login_attempt"),
    ("ai", "live_post"),
]


@pytest.mark.parametrize("tool,action", READ_ONLY)
def test_read_only_rows(tool, action):
    assert classify_action(tool, action, URL) == "read_only"


@pytest.mark.parametrize("tool,action", STATE_CHANGING)
def test_state_changing_rows(tool, action):
    assert classify_action(tool, action, URL) == "state_changing"


def test_unknown_pair_denied():
    assert classify_action("headers", "post_form", URL) == "deny"
    assert classify_action("nope", "get", URL) == "deny"
    assert classify_action("ai", "unknown", URL) == "deny"


def test_admin_path_always_denied_even_for_read_only():
    # A row that is normally read_only becomes deny on an admin path.
    assert classify_action("headers", "get", "https://app.example.test/admin/") == "deny"
    assert classify_action("api", "get", "https://app.example.test/wp-admin/x") == "deny"


def test_is_admin_path():
    assert is_admin_path("https://x.test/admin")
    assert is_admin_path("https://x.test/manage/users")
    assert not is_admin_path("https://x.test/account")
