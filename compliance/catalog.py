"""Versioned, data-only compliance catalogs (docs/AGENTIC_DESIGN.md §J.2).

A catalog is a YAML or JSON document parsed with ``yaml.safe_load`` — pure
data: it names controls and lists the finding kinds each control maps, with a
rationale per kind. It cannot execute anything, and **execution-shaped keys are
rejected anywhere** in the document (``run``, ``command``, ``exec``, ``shell``,
``script``, ``hooks``, ``webhook``, ...), as is any key outside the allow-list.

``finding_types`` may be an empty list: a control that no finding kind
defensibly maps (e.g. an obligation a web scan cannot evidence) is still
assessed and is always reported ``no_finding``; such a control **must** carry a
``description`` saying why no finding kind maps to it.

Loading precedence (§J.2): built-in catalogs (``compliance/catalogs/*.yaml``),
then ``config.yaml`` ``compliance.catalog_paths`` (5b), then
``--compliance-catalog`` (5b); a catalog replaces a previous one with the same
``framework`` slug as a whole document (no merge). Any violation raises
:class:`CatalogError`, which the CLI turns into exit code 2 before the scan
starts (5b).
"""
from __future__ import annotations

import datetime
import os
import re
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import yaml

from compliance.data_model import REQUIRED_DISCLAIMER_SUBSTRING
from compliance.finding_kinds import FINDING_KINDS, MAPPABLE_KINDS, OTHER_KIND

# ── Bounds (§J.2) ─────────────────────────────────────────────────────────────
MAX_CATALOG_BYTES = 256 * 1024
MAX_CONTROLS = 200
MAX_FINDING_TYPES = 500
MAX_ID_CHARS = 64
MAX_SHORT_CHARS = 120
MAX_TITLE_CHARS = 200
MAX_DESCRIPTION_CHARS = 1000
MAX_DISCLAIMER_CHARS = 500
MAX_RATIONALE_CHARS = 500

FRAMEWORK_RE = re.compile(r"^[a-z0-9_]{1,64}$")
CONTROL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")

#: The only keys a catalog may carry, at each level (§J.2).
TOP_LEVEL_KEYS = ("framework", "version", "effective_date", "source", "disclaimer",
                  "controls")
CONTROL_KEYS = ("id", "title", "description", "finding_types")
FINDING_TYPE_KEYS = ("type", "rationale")

#: Execution-shaped keys rejected anywhere in the document (§J.2).
FORBIDDEN_KEYS = frozenset({
    "run", "runs", "command", "commands", "cmd", "exec", "execute", "shell",
    "script", "scripts", "hook", "hooks", "webhook", "webhooks", "callback",
    "callbacks", "post_to", "notify_url", "approved_actions", "approve",
    "approval", "auto_approve", "scope", "target", "targets", "payload",
    "payloads", "args", "argv", "env", "entrypoint",
})

#: The built-in framework slugs (§J.6) — the catalogs themselves ship in 5c.
BUILTIN_FRAMEWORKS: Tuple[str, ...] = ("eu_ai_act", "nist_ai_rmf", "iso_42001")


class CatalogError(ValueError):
    """A catalog is malformed, unsafe or out of bounds (§J.2)."""


@dataclass(frozen=True)
class FindingTypeMapping:
    """One ``finding_types[]`` entry: a finding kind and why the control covers it."""

    type: str
    rationale: str

    def to_dict(self) -> Dict[str, str]:
        """JSON-serialisable form."""
        return {"type": self.type, "rationale": self.rationale}


@dataclass(frozen=True)
class Control:
    """One control of a catalog (§J.2)."""

    id: str
    title: str
    description: str
    finding_types: Tuple[FindingTypeMapping, ...]

    def rationale_for(self, kind: str) -> Optional[str]:
        """The rationale for *kind*, or ``None`` when the control does not map it."""
        for mapping in self.finding_types:
            if mapping.type == kind:
                return mapping.rationale
        return None

    def to_dict(self) -> Dict[str, Any]:
        """JSON-serialisable form."""
        return {"id": self.id, "title": self.title, "description": self.description,
                "finding_types": [m.to_dict() for m in self.finding_types]}


@dataclass(frozen=True)
class Catalog:
    """A parsed, validated compliance catalog (§J.2)."""

    framework: str
    version: str
    effective_date: str
    source: str
    disclaimer: str
    controls: Tuple[Control, ...]

    def control(self, control_id: str) -> Optional[Control]:
        """The control with *control_id*, or ``None``."""
        for control in self.controls:
            if control.id == control_id:
                return control
        return None

    def summary(self) -> Dict[str, str]:
        """The framework-identifying fields of the report block (§J.4)."""
        return {"framework": self.framework, "catalog_version": self.version,
                "effective_date": self.effective_date, "source": self.source}


# ── Validation helpers ───────────────────────────────────────────────────────
def _reject_forbidden_keys(node: Any, path: str) -> None:
    """Fail on any execution-shaped key anywhere in the document (§J.2)."""
    if isinstance(node, Mapping):
        for key, value in node.items():
            name = str(key).strip().lower()
            if name in FORBIDDEN_KEYS:
                raise CatalogError(
                    f"catalog: execution-shaped key {key!r} is not allowed "
                    f"(at {path}); catalogs are data, not instructions")
            _reject_forbidden_keys(value, f"{path}.{key}")
    elif isinstance(node, (list, tuple)):
        for idx, item in enumerate(node):
            _reject_forbidden_keys(item, f"{path}[{idx}]")


def _check_keys(node: Mapping, allowed: Sequence[str], where: str) -> None:
    unknown = sorted(str(k) for k in node if k not in allowed)
    if unknown:
        raise CatalogError(
            f"catalog: unknown key(s) {', '.join(unknown)} at {where}; "
            f"allowed: {', '.join(allowed)}")


def _text(value: Any, field: str, limit: int, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CatalogError(f"catalog: {where}.{field} must be a non-empty string")
    if len(value) > limit:
        raise CatalogError(
            f"catalog: {where}.{field} is {len(value)} chars (limit {limit})")
    return value


def _parse_effective_date(value: Any, where: str) -> str:
    """``effective_date`` as an ISO date string.

    YAML parses an unquoted ``2024-08-01`` as a ``datetime.date``; accept it and
    normalise to ``YYYY-MM-DD`` so both quoted and unquoted spellings work.
    """
    if isinstance(value, datetime.datetime):
        value = value.date()
    if isinstance(value, datetime.date):
        return value.isoformat()
    return _text(value, "effective_date", MAX_SHORT_CHARS, where)


def _parse_finding_types(raw: Any, control_id: str) -> Tuple[FindingTypeMapping, ...]:
    where = f"controls[{control_id}].finding_types"
    if not isinstance(raw, list):
        raise CatalogError(f"catalog: {where} must be a list")
    if len(raw) > MAX_FINDING_TYPES:
        raise CatalogError(
            f"catalog: {where} has {len(raw)} entries (limit {MAX_FINDING_TYPES})")
    mappings: List[FindingTypeMapping] = []
    seen = set()
    for idx, entry in enumerate(raw):
        at = f"{where}[{idx}]"
        if not isinstance(entry, Mapping):
            raise CatalogError(f"catalog: {at} must be a mapping with type and rationale")
        _check_keys(entry, FINDING_TYPE_KEYS, at)
        kind = entry.get("type")
        if not isinstance(kind, str) or kind not in FINDING_KINDS:
            raise CatalogError(
                f"catalog: {at}.type {kind!r} is not a finding kind "
                f"(allowed: {', '.join(MAPPABLE_KINDS)})")
        if kind == OTHER_KIND:
            raise CatalogError(
                f"catalog: {at}.type 'other' is the unmapped fallback and is never "
                f"mappable")
        if kind in seen:
            raise CatalogError(
                f"catalog: {at}.type {kind!r} is listed twice for control "
                f"{control_id!r}")
        seen.add(kind)
        rationale = _text(entry.get("rationale"), "rationale", MAX_RATIONALE_CHARS, at)
        mappings.append(FindingTypeMapping(type=kind, rationale=rationale))
    return tuple(mappings)


def _parse_controls(raw: Any) -> Tuple[Control, ...]:
    if not isinstance(raw, list) or not raw:
        raise CatalogError("catalog: controls must be a non-empty list")
    if len(raw) > MAX_CONTROLS:
        raise CatalogError(f"catalog: {len(raw)} controls (limit {MAX_CONTROLS})")
    controls: List[Control] = []
    seen = set()
    for idx, entry in enumerate(raw):
        at = f"controls[{idx}]"
        if not isinstance(entry, Mapping):
            raise CatalogError(f"catalog: {at} must be a mapping")
        _check_keys(entry, CONTROL_KEYS, at)
        control_id = entry.get("id")
        if not isinstance(control_id, str) or not CONTROL_ID_RE.match(control_id):
            raise CatalogError(
                f"catalog: {at}.id {control_id!r} is not a valid control id "
                f"(letters, digits, '.', '_', ':', '-'; max {MAX_ID_CHARS} chars)")
        if control_id in seen:
            raise CatalogError(f"catalog: duplicate control id {control_id!r}")
        seen.add(control_id)
        title = _text(entry.get("title"), "title", MAX_TITLE_CHARS, at)
        description = ""
        if entry.get("description") is not None:
            description = _text(entry.get("description"), "description",
                                MAX_DESCRIPTION_CHARS, at)
        finding_types = _parse_finding_types(entry.get("finding_types"), control_id)
        if not finding_types and not description:
            raise CatalogError(
                f"catalog: {at} ({control_id}) lists no finding_types and has no "
                f"description; a control no finding kind maps to must say why in "
                f"its description")
        controls.append(Control(id=control_id, title=title, description=description,
                                finding_types=finding_types))
    return tuple(controls)


def parse_catalog(data: Any, *, origin: str = "<catalog>") -> Catalog:
    """Parse and validate a catalog document (§J.2); raise :class:`CatalogError`."""
    if not isinstance(data, Mapping):
        raise CatalogError(f"catalog {origin}: document must be a mapping")
    _reject_forbidden_keys(data, origin)
    _check_keys(data, TOP_LEVEL_KEYS, origin)

    framework = _text(data.get("framework"), "framework", MAX_ID_CHARS, origin)
    if not FRAMEWORK_RE.match(framework):
        raise CatalogError(
            f"catalog {origin}: framework {framework!r} must match {FRAMEWORK_RE.pattern}")
    version = _text(data.get("version"), "version", MAX_SHORT_CHARS, origin)
    effective_date = _parse_effective_date(data.get("effective_date"), origin)
    source = _text(data.get("source"), "source", MAX_SHORT_CHARS, origin)
    disclaimer = _text(data.get("disclaimer"), "disclaimer", MAX_DISCLAIMER_CHARS,
                       origin)
    if REQUIRED_DISCLAIMER_SUBSTRING not in disclaimer.lower():
        raise CatalogError(
            f"catalog {origin}: disclaimer must contain "
            f"{REQUIRED_DISCLAIMER_SUBSTRING!r}")
    return Catalog(framework=framework, version=version, effective_date=effective_date,
                   source=source, disclaimer=disclaimer,
                   controls=_parse_controls(data.get("controls")))


def load_catalog(path: str) -> Catalog:
    """Read, parse and validate the catalog file at *path* (§J.2)."""
    if not isinstance(path, str) or not path.strip():
        raise CatalogError("catalog: path must be a non-empty string")
    if not os.path.isfile(path):
        raise CatalogError(f"catalog: file not found: {path}")
    size = os.path.getsize(path)
    if size > MAX_CATALOG_BYTES:
        raise CatalogError(f"catalog {path}: {size} bytes (limit {MAX_CATALOG_BYTES})")
    try:
        with open(path, "r", encoding="utf-8") as handle:
            raw = yaml.safe_load(handle)
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise CatalogError(f"catalog {path}: cannot parse as YAML/JSON: {exc}") from exc
    return parse_catalog(raw, origin=str(path))


def builtin_catalog_dir() -> str:
    """Directory holding the built-in catalogs (``compliance/catalogs``)."""
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "catalogs")


def load_builtin_catalogs() -> Dict[str, Catalog]:
    """Load the built-in catalogs (§J.6); an absent directory yields ``{}``."""
    directory = builtin_catalog_dir()
    catalogs: Dict[str, Catalog] = {}
    if not os.path.isdir(directory):
        return catalogs
    for name in sorted(os.listdir(directory)):
        if not name.lower().endswith((".yaml", ".yml")):
            continue
        catalog = load_catalog(os.path.join(directory, name))
        if catalog.framework in catalogs:
            raise CatalogError(
                f"catalog: built-in framework {catalog.framework!r} is shipped twice")
        catalogs[catalog.framework] = catalog
    return catalogs


def load_catalogs(paths: Iterable[str] = ()) -> Dict[str, Catalog]:
    """Built-ins, then *paths* in order; a catalog replaces one with its slug (§J.2)."""
    catalogs = load_builtin_catalogs()
    for path in paths:
        catalog = load_catalog(path)
        catalogs[catalog.framework] = catalog
    return catalogs
