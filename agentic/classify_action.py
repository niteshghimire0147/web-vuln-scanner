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
    # nmap (Phase 4, §I.4): read-only reconnaissance of the one in-scope host.
    # ``safe_script`` runs only the frozen safe-category NSE allow-list in
    # ``agentic/tools/nmap_tool.py`` — never vuln/exploit/brute/dos/intrusive.
    ("nmap",    "port_scan"):    "read_only",
    ("nmap",    "version_scan"): "read_only",
    ("nmap",    "safe_script"):  "read_only",
    # subdomains (Phase 4, §I.4): DNS-only enumeration of the registered domain
    # derived from the authorised target — the one documented scope exception
    # (enforced in agentic/executor.py + agentic/domain_scope.py).
    ("subdomains", "enumerate"): "read_only",
    # server_analysis (Phase 4, §I.4, 4c): one read-only GET + local parse.
    ("server_analysis", "get"):  "read_only",
    # vuln_lookup (Phase 4, §I.4, 4c): offline lookup in the local operator DB —
    # no outbound request of any kind.
    ("vuln_lookup", "lookup"):   "read_only",
    # payload_lookup (Phase 12c, §M.11): offline lookup of local payload-list files —
    # no outbound request of any kind, read-only local file access only.
    ("payload_lookup", "lookup"): "read_only",
    # browser (Phase 6, §K.1): headless render + DOM/JS/network inspection only.
    # Read-only by construction: no form submission, no clicking, no typing; the
    # route handler aborts every out-of-scope request before it is sent (§K.2).
    ("browser", "render"):       "read_only",
    # lfi / ssti (Phase 8, §L.4): GET-only injection probes over URL parameters
    # and GET forms — read_only. post_form stays state_changing and is never
    # reached by the Phase 8 module code (GET-only, §L.0): the approval gate
    # refuses it (needs_approval) before the tool runs.
    ("lfi",     "get_inject"):   "read_only",
    ("lfi",     "post_form"):    "state_changing",
    ("ssti",    "get_inject"):   "read_only",
    ("ssti",    "post_form"):    "state_changing",
    # xxe / cmdi (Phase 8, §L.4): the same GET-only policy — get_inject is
    # read_only, post_form stays state_changing and is never reached by the
    # module code (GET-only, §L.0).
    ("xxe",     "get_inject"):   "read_only",
    ("xxe",     "post_form"):    "state_changing",
    ("cmdi",    "get_inject"):   "read_only",
    ("cmdi",    "post_form"):    "state_changing",
    # Phase 12 (§M): detection-depth modules — GET-only parameter probes keep the
    # Phase 8 policy (get_inject read_only, post_form state_changing, never reached).
    # deser POSTs benign serialized probe bodies (state_changing); graphql sends
    # read-only query probes (introspection / depth / alias / batch / malformed).
    ("nosqli",  "get_inject"):   "read_only",
    ("nosqli",  "post_form"):    "state_changing",
    ("ldap",    "get_inject"):   "read_only",
    ("ldap",    "post_form"):    "state_changing",
    ("xpath",   "get_inject"):   "read_only",
    ("xpath",   "post_form"):    "state_changing",
    ("deser",   "post_probe"):   "state_changing",
    ("graphql", "query_probe"):  "read_only",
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
