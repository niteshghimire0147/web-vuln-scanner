"""Side-effect classification for agentic tool actions (Layer 2 policy gate).

The table below is the policy source (docs/AGENTIC_DESIGN.md §B); this module
enforces it. Rules:

* Unknown ``(tool_name, action_kind)`` -> ``"deny"`` (fail closed).
* An **admin-path** endpoint -> ``"deny"`` regardless of tool or action kind.
* There is **no configuration-based pre-approval** anywhere in the system.

``read_only`` actions may run autonomously; ``state_changing`` actions require
interactive approval (default deny); ``deny`` actions never run.
"""
from __future__ import annotations

import re
from typing import Dict, Literal, Tuple
from urllib.parse import urlsplit

Classification = Literal["read_only", "state_changing", "deny"]

# Endpoints that are never auto-actionable. Matched case-insensitively against
# the URL path (and the raw string, to catch scheme-less inputs).
_ADMIN_PATH = re.compile(r"(?:^|/)(admin|administrator|wp-admin|manage|console)(?:/|$|\?|#)", re.I)

# (tool_name, action_kind) -> classification. See docs/AGENTIC_DESIGN.md §B.
_POLICY: Dict[Tuple[str, str], Classification] = {
    ("headers", "get"):          "read_only",
    ("info",    "get"):          "read_only",
    ("crawler", "get"):          "read_only",
    ("crypto",  "get"):          "read_only",
    ("sqli",    "get_inject"):   "read_only",
    ("sqli",    "post_form"):    "state_changing",
    ("xss",     "get_inject"):   "read_only",
    ("xss",     "post_form"):    "state_changing",
    ("ssrf",    "get_probe"):    "read_only",
    ("ssrf",    "metadata_probe"): "state_changing",
    ("api",     "get"):          "read_only",
    ("api",     "bola_enum"):    "read_only",
    ("api",     "write_verb"):   "state_changing",   # POST/PUT/PATCH/DELETE
    ("rate",    "paced"):        "read_only",
    ("rate",    "burst"):        "state_changing",    # explicitly NOT implemented
    ("bac",     "get_browse"):   "read_only",
    ("bac",     "verb_tamper"):  "state_changing",
    ("auth",    "login_attempt"): "state_changing",
    # ai: single-turn stateless discovery/query probe (verified 2026-12-28:
    # single turn, no history-endpoint write). The live POST to a discovered
    # chat endpoint reuses the shared session (may carry a target cookie), so it
    # is a separate, state_changing action_kind.
    ("ai",      "chat_probe"):   "read_only",
    ("ai",      "live_post"):    "state_changing",
}


def is_admin_path(endpoint: str) -> bool:
    """True if *endpoint*'s path targets an admin area (always denied)."""
    raw = endpoint or ""
    try:
        path = urlsplit(raw).path or ""
    except ValueError:
        path = raw
    return bool(_ADMIN_PATH.search(path) or _ADMIN_PATH.search(raw))


def classify_action(tool_name: str, action_kind: str, endpoint: str) -> Classification:
    """Classify one action as ``read_only`` / ``state_changing`` / ``deny``.

    Admin-path endpoints and unknown ``(tool_name, action_kind)`` pairs are
    denied.
    """
    if is_admin_path(endpoint):
        return "deny"
    return _POLICY.get((tool_name, action_kind), "deny")
