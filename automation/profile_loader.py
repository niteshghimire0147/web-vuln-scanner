"""
automation/profile_loader.py — declarative, validated automation profiles.

Profiles are DATA ONLY. They are parsed with yaml.safe_load (no arbitrary Python
objects), every value is validated, and any execution-shaped key (hooks,
commands, webhooks, callbacks) is rejected outright — a profile can never cause
a shell command, HTTP callback or code to run. The target must be explicitly
authorised and inside the configured scope.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlsplit

import yaml

_VALID_FAIL_ON = {"critical", "high", "medium", "none"}
_VALID_FORMATS = {"html", "json", "markdown", "sarif"}
_MAX_THREADS = 16
_MAX_PAGES = 10000
_MAX_DELAY = 60.0

# Keys that would imply code/command/callback execution — forbidden anywhere.
# Pre-approval keys ("approved_actions", ...) are forbidden too: approval is
# never configured (docs/AGENTIC_DESIGN.md §A, §H.2).
_FORBIDDEN_KEYS = {
    "on_complete", "on_finish", "hook", "hooks", "command", "commands", "cmd",
    "exec", "execute", "run", "script", "shell", "webhook", "callback",
    "post_to", "notify_url",
    "approved_actions", "approve", "approvals", "auto_approve",
}


class ProfileError(ValueError):
    """Raised when an automation profile is missing, malformed or unsafe."""


@dataclass
class AutomationProfile:
    name: str
    target: str
    scope: list
    modules: list
    threads: int = 4
    delay: float = 0.0
    max_pages: int = 50
    fail_on: str = "high"
    formats: list = field(default_factory=lambda: ["html"])
    agentic: dict = field(default_factory=dict)   # validated agentic: block (§H.3)

    def scan_args(self) -> dict:
        """CLI-equivalent settings for the scan pipeline."""
        return {
            "url": self.target,
            "modules": list(self.modules),
            "threads": self.threads,
            "delay": self.delay,
            "max_pages": self.max_pages,
            "fail_on": self.fail_on,
            "json": "json" in self.formats,
            "markdown": "markdown" in self.formats,
            "sarif": "sarif" in self.formats,
        }

    def key(self) -> str:
        """Stable ledger key: profile name + normalised target."""
        return f"{self.name}::{normalize_target(self.target)}"


def normalize_target(url: str) -> str:
    parts = urlsplit((url or "").strip())
    host = (parts.hostname or "").lower()
    netloc = host + (f":{parts.port}" if parts.port else "")
    path = (parts.path or "").rstrip("/")
    return f"{parts.scheme.lower()}://{netloc}{path}"


def _origin(url: str) -> str:
    parts = urlsplit((url or "").strip())
    return f"{parts.scheme.lower()}://{(parts.hostname or '').lower()}:{parts.port or ''}"


def _is_http_url(url: str) -> bool:
    parts = urlsplit((url or "").strip())
    return parts.scheme in ("http", "https") and bool(parts.hostname)


def _reject_forbidden(obj: object, path: str = "profile") -> None:
    """Recursively reject any execution-shaped key."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in _FORBIDDEN_KEYS:
                raise ProfileError(f"forbidden execution key '{k}' at {path} "
                                   "(profiles are data-only)")
            _reject_forbidden(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _reject_forbidden(v, f"{path}[{i}]")


def target_in_scope(target: str, scope: list) -> bool:
    nt = normalize_target(target)
    for entry in scope:
        ne = normalize_target(entry)
        if nt == ne or nt.startswith(ne.rstrip("/") + "/") or _origin(target) == _origin(entry):
            return True
    return False


def parse_profile(data: dict, valid_modules=None) -> AutomationProfile:
    """Validate a parsed profile mapping into an AutomationProfile."""
    if not isinstance(data, dict):
        raise ProfileError("profile must be a mapping")
    _reject_forbidden(data)

    prof = data.get("profile", data)
    if not isinstance(prof, dict):
        raise ProfileError("'profile' section must be a mapping")

    name = prof.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ProfileError("profile.name is required")

    target = prof.get("target")
    if not isinstance(target, str) or not _is_http_url(target):
        raise ProfileError("profile.target must be a valid http(s) URL")

    authz = prof.get("authorization", {})
    if not isinstance(authz, dict) or authz.get("explicitly_authorized") is not True:
        raise ProfileError("profile.authorization.explicitly_authorized must be true")
    scope = authz.get("scope")
    if not isinstance(scope, list) or not scope or not all(_is_http_url(s) for s in scope):
        raise ProfileError("profile.authorization.scope must be a non-empty list of http(s) URLs")
    if not target_in_scope(target, scope):
        raise ProfileError("profile.target is outside the authorized scope")

    execution = prof.get("execution", {})
    if not isinstance(execution, dict):
        raise ProfileError("profile.execution must be a mapping")

    modules = execution.get("modules", [])
    if not isinstance(modules, list) or not modules:
        raise ProfileError("profile.execution.modules must be a non-empty list")
    if valid_modules is not None:
        bad = [m for m in modules if m not in valid_modules]
        if bad:
            raise ProfileError(f"unknown module(s): {', '.join(map(str, bad))}")

    threads = _int_in(execution.get("threads", 4), 1, _MAX_THREADS, "threads")
    delay = _float_in(execution.get("delay", 0.0), 0.0, _MAX_DELAY, "delay")
    max_pages = _int_in(execution.get("max_pages", 50), 1, _MAX_PAGES, "max_pages")
    fail_on = execution.get("fail_on", "high")
    if fail_on not in _VALID_FAIL_ON:
        raise ProfileError(f"profile.execution.fail_on must be one of {sorted(_VALID_FAIL_ON)}")

    reporting = prof.get("reporting", {})
    formats = reporting.get("formats", ["html"]) if isinstance(reporting, dict) else ["html"]
    if not isinstance(formats, list) or not formats:
        raise ProfileError("profile.reporting.formats must be a non-empty list")
    bad_fmt = [f for f in formats if f not in _VALID_FORMATS]
    if bad_fmt:
        raise ProfileError(f"unsupported report format(s): {', '.join(map(str, bad_fmt))}")

    agentic_block = _parse_agentic_block(prof.get("agentic", {}))

    return AutomationProfile(name=name.strip(), target=target, scope=list(scope),
                             modules=list(modules), threads=threads, delay=delay,
                             max_pages=max_pages, fail_on=fail_on, formats=list(formats),
                             agentic=agentic_block)


def _parse_agentic_block(block: object) -> dict:
    """Validate the optional ``agentic:`` block (docs/AGENTIC_DESIGN.md §H.3).

    Data-only, same rules as a standalone agentic profile: unknown keys,
    execution-shaped keys, pre-approval keys and scope expansion raise
    :class:`ProfileError` (exit 2).
    """
    if not block:
        return {}
    if not isinstance(block, dict):
        raise ProfileError("profile.agentic must be a mapping")
    from agentic.profile import ProfileError as AgenticProfileError
    from agentic.profile import parse_agentic_profile

    try:
        parse_agentic_profile(block)
    except AgenticProfileError as exc:
        raise ProfileError(f"profile.agentic: {exc}") from exc
    return dict(block)


def load_profile(path: str, valid_modules=None) -> AutomationProfile:
    """Load and validate an automation profile from a YAML file."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
    except OSError as exc:
        raise ProfileError(f"cannot read profile: {exc}") from exc
    except yaml.YAMLError as exc:
        raise ProfileError(f"invalid YAML in profile: {exc}") from exc
    if valid_modules is None:
        try:
            import main
            valid_modules = set(main.ALL_MODULES)
        except Exception:
            valid_modules = None
    return parse_profile(data, valid_modules=valid_modules)


def _int_in(value, lo, hi, name):
    try:
        v = int(value)
    except (TypeError, ValueError):
        raise ProfileError(f"profile.execution.{name} must be an integer")
    if not (lo <= v <= hi):
        raise ProfileError(f"profile.execution.{name} must be between {lo} and {hi}")
    return v


def _float_in(value, lo, hi, name):
    try:
        v = float(value)
    except (TypeError, ValueError):
        raise ProfileError(f"profile.execution.{name} must be a number")
    if not (lo <= v <= hi):
        raise ProfileError(f"profile.execution.{name} must be between {lo} and {hi}")
    return v
