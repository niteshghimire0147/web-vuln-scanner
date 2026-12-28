"""Agentic profile schema (data only) — Phase 2.

The agentic profile is either a standalone YAML file (``--agentic-profile``) or
the ``agentic:`` block of an automation profile. Profiles are **data only**:
they are parsed with ``yaml.safe_load`` and every value is validated against an
explicit allow-list of keys.

Rejected outright (:class:`ProfileError`, exit code 2):

* pre-approval keys (``approved_actions``, ...) — there is no configuration-based
  pre-approval (docs/AGENTIC_DESIGN.md §A, §H.2);
* execution-shaped keys (``run``, ``command``, ``exec``, ``shell``, ``script``,
  ``hooks`` ...) — the same rule as ``automation/profile_loader.py``;
* any unknown key, including scope expansion (``scope``, ``authorization``,
  ``target``, ...);
* host lists that are not plain hostnames (no scheme, path, port or wildcard).

Host policy (docs/AGENTIC_DESIGN.md §H.3): ``block_hosts`` is checked before the
scope check and defaults to the conservative ``.gov`` / ``.edu`` list;
``allow_hosts`` is an additional restriction on top of scope.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import yaml

from core.scope import DEFAULT_BLOCK_HOSTS

# Keys that would imply execution or a pre-approval pattern. Rejected anywhere.
_FORBIDDEN_KEYS = {
    "on_complete", "on_finish", "hook", "hooks", "command", "commands", "cmd",
    "exec", "execute", "run", "script", "shell", "webhook", "callback",
    "post_to", "notify_url",
    "approved_actions", "approve", "approvals", "auto_approve",
}

# Keys that would widen the authorised scope — rejected with a specific message.
_SCOPE_KEYS = {
    "scope", "authorization", "target", "targets", "urls", "url", "seeds",
    "hosts", "domains", "allow_origin", "origins",
}

# A plain hostname (optionally dot-prefixed). No scheme, path, port or wildcard.
_HOSTNAME_RE = re.compile(
    r"^(?:\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)

# Budget and storage defaults (docs/AGENTIC_DESIGN.md §E, §G.1).
DEFAULT_MAX_STEPS = 20
DEFAULT_MAX_TOOL_CALLS = 50
DEFAULT_MAX_WALL_SECONDS = 600
DEFAULT_MAX_LLM_TOKENS = 200000
DEFAULT_TOOL_TIMEOUT_SECONDS = 60
DEFAULT_EVIDENCE_RETENTION_DAYS = 30
DEFAULT_EVIDENCE_MAX_BYTES = 100 * 1024 * 1024
DEFAULT_API_KEY_ENV = "AGENTIC_API_KEY"
# Phase 4 reconnaissance defaults (docs §I.4, §I.6).
DEFAULT_SUBDOMAIN_CAP = 50
DEFAULT_SUBDOMAIN_DNS_FALLBACK = True
# Phase 6 browser tool defaults (docs §K.6).
DEFAULT_BROWSER_TIMEOUT = 60
DEFAULT_BROWSER_PAGE_TIMEOUT = 30
DEFAULT_BROWSER_NETWORKIDLE_TIMEOUT = 15
DEFAULT_BROWSER_JS_BUNDLE_CAP = 1024 * 1024
DEFAULT_BROWSER_NETWORK_CAP = 100
_BROWSER_JS_BUNDLE_CAP_MAX = 16 * 1024 * 1024

_MAX_SECONDS = 24 * 60 * 60
_MAX_TOKENS = 1000000000
_MAX_RETENTION_DAYS = 3650
_MAX_BYTES = 1024 * 1024 * 1024 * 1024

_ALLOWED_KEYS = {
    "allow_hosts", "block_hosts", "max_steps", "max_tool_calls",
    "max_wall_seconds", "max_llm_tokens", "tool_timeout_seconds",
    "evidence_retention_days", "evidence_max_bytes", "api_key_env",
    "base_url", "model", "agentic_profile", "pricing",
    # Phase 4 reconnaissance keys (§I.6): additive, data-only.
    "vuln_db_path", "subdomain_cap", "subdomain_dns_fallback",
    "nmap_path", "subfinder_path",
    # Phase 6 browser tool keys (§K.6): additive, data-only.
    "browser_timeout", "browser_page_timeout", "browser_networkidle_timeout",
    "browser_js_bundle_cap", "browser_network_cap",
}

# Price-table keys (agentic.pricing). Operator-configured only: an absent or
# incomplete table keeps ``estimated_cost`` null — never fabricated (§E).
_PRICING_KEYS = ("input_per_1m", "output_per_1m")


class ProfileError(ValueError):
    """Raised when an agentic profile is missing, malformed or unsafe."""


@dataclass
class AgenticProfile:
    """Validated, data-only agentic settings with safe defaults."""

    allow_hosts: Optional[List[str]] = None
    block_hosts: List[str] = field(default_factory=lambda: list(DEFAULT_BLOCK_HOSTS))
    max_steps: int = DEFAULT_MAX_STEPS
    max_tool_calls: int = DEFAULT_MAX_TOOL_CALLS
    max_wall_seconds: int = DEFAULT_MAX_WALL_SECONDS
    max_llm_tokens: int = DEFAULT_MAX_LLM_TOKENS
    tool_timeout_seconds: int = DEFAULT_TOOL_TIMEOUT_SECONDS
    evidence_retention_days: int = DEFAULT_EVIDENCE_RETENTION_DAYS
    evidence_max_bytes: int = DEFAULT_EVIDENCE_MAX_BYTES
    api_key_env: str = DEFAULT_API_KEY_ENV
    base_url: Optional[str] = None
    model: Optional[str] = None
    pricing: Optional[Dict[str, Optional[float]]] = None   # {"input_per_1m", "output_per_1m"}
    agentic_profile: Optional[str] = None     # nested path (automation block only)
    # Phase 4 reconnaissance keys (§I.6): additive, data-only.
    vuln_db_path: Optional[str] = None                # offline CVE database (4c)
    subdomain_cap: int = DEFAULT_SUBDOMAIN_CAP        # per-target discovery cap
    subdomain_dns_fallback: bool = DEFAULT_SUBDOMAIN_DNS_FALLBACK
    nmap_path: Optional[str] = None                   # nmap binary (None = "nmap" on PATH)
    subfinder_path: Optional[str] = None              # subfinder binary (None = PATH)
    # Phase 6 browser tool keys (§K.6): additive, data-only.
    browser_timeout: int = DEFAULT_BROWSER_TIMEOUT
    browser_page_timeout: int = DEFAULT_BROWSER_PAGE_TIMEOUT
    browser_networkidle_timeout: int = DEFAULT_BROWSER_NETWORKIDLE_TIMEOUT
    browser_js_bundle_cap: int = DEFAULT_BROWSER_JS_BUNDLE_CAP
    browser_network_cap: int = DEFAULT_BROWSER_NETWORK_CAP


def _reject_forbidden(obj: Any, path: str = "agentic") -> None:
    """Recursively reject execution-shaped and pre-approval keys."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            if str(key).lower() in _FORBIDDEN_KEYS:
                raise ProfileError(
                    f"forbidden key '{key}' at {path}: agentic profiles are data-only "
                    "and there is no configuration-based pre-approval"
                )
            _reject_forbidden(value, f"{path}.{key}")
    elif isinstance(obj, list):
        for index, value in enumerate(obj):
            _reject_forbidden(value, f"{path}[{index}]")


def _host_list(value: Any, name: str) -> List[str]:
    """Validate a hostname list (no scheme, path, port or wildcard)."""
    if isinstance(value, str) or not isinstance(value, (list, tuple)):
        raise ProfileError(f"{name} must be a list of hostnames")
    result: List[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ProfileError(f"{name} entries must be strings")
        host = item.strip().lower().rstrip(".")
        if not host or not _HOSTNAME_RE.match(host):
            raise ProfileError(
                f"{name} entry {item!r} is not a hostname "
                "(no scheme, path, port or wildcard)"
            )
        result.append(host)
    return result


def _strict_int(value: Any, name: str, lo: int, hi: int) -> int:
    """Return *value* as an int inside [lo, hi]; reject bools and strings."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ProfileError(f"{name} must be an integer")
    if not lo <= value <= hi:
        raise ProfileError(f"{name} must be between {lo} and {hi}")
    return value


def _optional_str(value: Any, name: str) -> Optional[str]:
    """Return a stripped non-empty string, or ``None`` for null."""
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ProfileError(f"{name} must be a non-empty string or null")
    return value.strip()


def _pricing(value: Any, name: str = "pricing") -> Optional[Dict[str, Optional[float]]]:
    """Validate the optional LLM price table (``input_per_1m`` / ``output_per_1m``).

    Values may be ``null`` (not configured). A table with both values null — or
    no table at all — yields ``None``: ``estimated_cost`` then stays ``null``
    (docs/AGENTIC_DESIGN.md §E; never fabricated).
    """
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ProfileError(f"{name} must be a mapping")
    for key in value:
        if str(key) not in _PRICING_KEYS:
            raise ProfileError(
                f"unknown {name} key '{key}'; allowed: {list(_PRICING_KEYS)}"
            )
    table: Dict[str, Optional[float]] = {}
    for key in _PRICING_KEYS:
        raw = value.get(key)
        if raw is None:
            table[key] = None
            continue
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            raise ProfileError(f"{name}.{key} must be a number or null")
        if float(raw) < 0:
            raise ProfileError(f"{name}.{key} must be >= 0")
        table[key] = float(raw)
    if table.get("input_per_1m") is None and table.get("output_per_1m") is None:
        return None
    return table


def parse_agentic_profile(data: Any) -> AgenticProfile:
    """Validate an agentic profile mapping (or an ``agentic:`` block).

    ``None`` yields the defaults. Unknown keys, execution-shaped keys,
    pre-approval keys and scope expansion are rejected (docs/AGENTIC_DESIGN.md
    §A, §H.2, §H.3).
    """
    if data is None:
        return AgenticProfile()
    if not isinstance(data, dict):
        raise ProfileError("agentic profile must be a mapping")
    _reject_forbidden(data)
    for key in data:
        name = str(key).lower()
        if name in _SCOPE_KEYS:
            raise ProfileError(
                f"'{key}' is not allowed: the agentic profile cannot expand scope"
            )
        if name not in _ALLOWED_KEYS:
            raise ProfileError(f"unknown agentic profile key '{key}'")

    profile = AgenticProfile()
    if "allow_hosts" in data:
        profile.allow_hosts = _host_list(data["allow_hosts"], "allow_hosts")
    if "block_hosts" in data:
        profile.block_hosts = _host_list(data["block_hosts"], "block_hosts")
    if "max_steps" in data:
        profile.max_steps = _strict_int(data["max_steps"], "max_steps", 1, 10000)
    if "max_tool_calls" in data:
        profile.max_tool_calls = _strict_int(
            data["max_tool_calls"], "max_tool_calls", 1, 100000)
    if "max_wall_seconds" in data:
        profile.max_wall_seconds = _strict_int(
            data["max_wall_seconds"], "max_wall_seconds", 1, _MAX_SECONDS)
    if "max_llm_tokens" in data:
        profile.max_llm_tokens = _strict_int(
            data["max_llm_tokens"], "max_llm_tokens", 1, _MAX_TOKENS)
    if "tool_timeout_seconds" in data:
        profile.tool_timeout_seconds = _strict_int(
            data["tool_timeout_seconds"], "tool_timeout_seconds", 1, _MAX_SECONDS)
    if "evidence_retention_days" in data:
        profile.evidence_retention_days = _strict_int(
            data["evidence_retention_days"], "evidence_retention_days",
            0, _MAX_RETENTION_DAYS)
    if "evidence_max_bytes" in data:
        profile.evidence_max_bytes = _strict_int(
            data["evidence_max_bytes"], "evidence_max_bytes", 1, _MAX_BYTES)
    if "api_key_env" in data:
        env = _optional_str(data["api_key_env"], "api_key_env")
        if env is None:
            raise ProfileError("api_key_env must be a non-empty string")
        profile.api_key_env = env
    if "base_url" in data:
        profile.base_url = _optional_str(data["base_url"], "base_url")
    if "model" in data:
        profile.model = _optional_str(data["model"], "model")
    if "agentic_profile" in data:
        profile.agentic_profile = _optional_str(data["agentic_profile"], "agentic_profile")
    if "pricing" in data:
        profile.pricing = _pricing(data["pricing"])
    if "vuln_db_path" in data:
        profile.vuln_db_path = _optional_str(data["vuln_db_path"], "vuln_db_path")
    if "nmap_path" in data:
        profile.nmap_path = _optional_str(data["nmap_path"], "nmap_path")
    if "subfinder_path" in data:
        profile.subfinder_path = _optional_str(data["subfinder_path"], "subfinder_path")
    if "subdomain_cap" in data:
        profile.subdomain_cap = _strict_int(
            data["subdomain_cap"], "subdomain_cap", 1, 10000)
    if "subdomain_dns_fallback" in data:
        value = data["subdomain_dns_fallback"]
        if not isinstance(value, bool):
            raise ProfileError("subdomain_dns_fallback must be true or false")
        profile.subdomain_dns_fallback = value
    # Phase 6 browser tool keys (§K.6): additive, validated ranges.
    if "browser_timeout" in data:
        profile.browser_timeout = _strict_int(
            data["browser_timeout"], "browser_timeout", 1, 600)
    if "browser_page_timeout" in data:
        profile.browser_page_timeout = _strict_int(
            data["browser_page_timeout"], "browser_page_timeout", 1, 300)
    if "browser_networkidle_timeout" in data:
        profile.browser_networkidle_timeout = _strict_int(
            data["browser_networkidle_timeout"], "browser_networkidle_timeout", 1, 120)
    if "browser_js_bundle_cap" in data:
        profile.browser_js_bundle_cap = _strict_int(
            data["browser_js_bundle_cap"], "browser_js_bundle_cap", 1024,
            _BROWSER_JS_BUNDLE_CAP_MAX)
    if "browser_network_cap" in data:
        profile.browser_network_cap = _strict_int(
            data["browser_network_cap"], "browser_network_cap", 1, 1000)
    return profile


def load_agentic_profile(path: str) -> AgenticProfile:
    """Load and validate an agentic profile from a YAML file."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
    except OSError as exc:
        raise ProfileError(f"cannot read agentic profile: {exc}") from exc
    except yaml.YAMLError as exc:
        raise ProfileError(f"invalid YAML in agentic profile: {exc}") from exc
    return parse_agentic_profile(data or {})
