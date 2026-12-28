"""Scope and host policy for the agentic exploration plane (Layer 2).

`is_in_scope(url, scope_list)` is called before **every** agent action. It
compares the URL's origin (scheme, host, port) against an allow-list of origins.
Default ports are normalised the same way as
``core.result_collector.normalise_url`` so the two never disagree.

Phase 2 adds the per-task host policy (docs/AGENTIC_DESIGN.md §H.3):

* :func:`is_blocked` — a host block list (default ``.gov``, ``.gov.cn``,
  ``.edu``, ``.edu.cn``), checked **before** the scope check;
* :func:`is_allowed` — an optional ``allow_hosts`` intersection on top of scope;
* :func:`is_permitted` — the three checks in order: block -> allow -> scope.

Self-contained by design: the scanner must not depend on the web console's
validator. See docs/AGENTIC_DESIGN.md §F.
"""
from __future__ import annotations

from typing import Iterable, Optional, Tuple
from urllib.parse import urlsplit

_DEFAULT_PORTS = {"http": 80, "https": 443}

# Conservative v1 host block list (docs/AGENTIC_DESIGN.md §H.3). Entries are
# matched as DNS-label suffixes: ".gov" blocks "example.gov" and "a.b.gov".
DEFAULT_BLOCK_HOSTS: Tuple[str, ...] = (".gov", ".gov.cn", ".edu", ".edu.cn")


def _origin(url: str) -> Optional[Tuple[str, str, Optional[int]]]:
    """Return ``(scheme, host, port)`` with default ports resolved, or ``None``
    if *url* has no scheme/host. Mirrors the netloc/default-port handling in
    ``core.result_collector.normalise_url``."""
    text = (url or "").strip()
    try:
        parts = urlsplit(text)
    except ValueError:
        return None
    if not parts.scheme or not parts.netloc:
        return None
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if not host:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    if port is None:
        port = _DEFAULT_PORTS.get(scheme)
    return (scheme, host, port)


def is_in_scope(url: str, scope_list: Iterable[str]) -> bool:
    """True iff *url*'s origin matches an origin in *scope_list*.

    An empty or all-invalid scope list is out of scope for everything (fail
    closed). Paths and query strings are ignored — scope is origin-level.
    """
    target = _origin(url)
    if target is None:
        return False
    for entry in scope_list or ():
        if _origin(entry) == target:
            return True
    return False


def _host_of(url: str) -> Optional[str]:
    """Return the lower-case host of *url* (trailing dot stripped), or ``None``."""
    text = (url or "").strip()
    if not text:
        return None
    try:
        parts = urlsplit(text)
    except ValueError:
        return None
    host = (parts.hostname or "").lower().rstrip(".")
    return host or None


def host_matches(host: str, hosts: Iterable[str]) -> bool:
    """True when *host* equals, or is a subdomain of, an entry in *hosts*.

    Entries are hostnames (``example.test``) or dotted suffixes (``.gov``). The
    comparison is case-insensitive and tolerates a trailing dot, so a blocked
    host cannot be smuggled past the list as ``example.gov.``.
    """
    candidate = (host or "").strip().lower().rstrip(".")
    if not candidate:
        return False
    for entry in hosts or ():
        name = str(entry).strip().lower().rstrip(".").lstrip(".")
        if name and (candidate == name or candidate.endswith("." + name)):
            return True
    return False


def is_blocked(url: str, block_hosts: Optional[Iterable[str]] = None) -> bool:
    """True when *url*'s host is on the block list.

    ``block_hosts=None`` applies the conservative default list
    (:data:`DEFAULT_BLOCK_HOSTS`); an explicit empty list means "no block list"
    (the operator opted out). Checked **before** the scope check — a blocked
    host is refused even when it is in scope (docs/AGENTIC_DESIGN.md §H.3).
    """
    hosts = DEFAULT_BLOCK_HOSTS if block_hosts is None else block_hosts
    host = _host_of(url)
    return host is not None and host_matches(host, hosts)


def is_allowed(url: str, allow_hosts: Iterable[str]) -> bool:
    """True when *url*'s host matches an entry in *allow_hosts*."""
    host = _host_of(url)
    return host is not None and host_matches(host, allow_hosts)


def is_permitted(
    url: str,
    scope_list: Iterable[str],
    *,
    allow_hosts: Optional[Iterable[str]] = None,
    block_hosts: Optional[Iterable[str]] = None,
) -> bool:
    """Full agentic host policy: block -> allow -> scope, in that order.

    ``allow_hosts`` is an **additional** restriction on top of scope
    (intersection); an empty value means "no extra restriction". ``block_hosts``
    follows :func:`is_blocked` — ``None`` is the conservative default list, an
    explicit empty list means no block list.
    """
    if is_blocked(url, block_hosts):
        return False
    if allow_hosts and not is_allowed(url, allow_hosts):
        return False
    return is_in_scope(url, scope_list)
