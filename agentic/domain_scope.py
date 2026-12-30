"""Registered-domain scope for the ``subdomains`` tool — docs §I.4 amendment.

``subdomains:enumerate`` is the single explicit scope exception of the agentic
plane (docs/AGENTIC_DESIGN.md §I.4): its scope is the **registered domain**
derived from the authorised target's host (``app.example.com`` -> ``example.com``)
instead of the origin scope the executor enforces for every other action kind.
Discovered subdomains are **not** in scope: any other action against them is
refused as ``out_of_scope`` unless the operator widened ``authorization.scope``
or ``allow_hosts``.

The derivation is deliberately conservative (fail closed):

* IP literals and single-label hosts (``localhost``) have no registered domain,
  so no exception applies and the usual origin scope is used;
* a small fixed list of common two-part public suffixes (:data:`TWO_PART_SUFFIXES`)
  keeps three labels (`example.co.uk`); everything else keeps the last two.
  An over-wide derivation would widen the exception, so the list errs towards
  keeping the registrable label.

This module is agentic-only and knows nothing about HTTP, tools or findings.
"""
from __future__ import annotations

import re
from typing import Iterable, Optional
from urllib.parse import urlsplit

# Common two-part public suffixes (a fixed, conservative list — not a
# public-suffix database). Hosts under one of these keep three labels.
TWO_PART_SUFFIXES = frozenset({
    "ac.uk", "co.il", "co.in", "co.jp", "co.kr", "co.nz", "co.uk", "co.za",
    "com.ar", "com.au", "com.br", "com.cn", "com.co", "com.eg", "com.hk",
    "com.mx", "com.my", "com.ng", "com.pe", "com.ph", "com.pk", "com.sa",
    "com.sg", "com.tr", "com.tw", "com.ua", "com.vn", "gov.uk", "net.au",
    "org.au", "org.uk",
})

_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def host_of(url: object) -> str:
    """The lower-case host of *url* (or of a bare host string), '' when absent."""
    text = str(url or "").strip()
    if not text:
        return ""
    try:
        parts = urlsplit(text)
    except ValueError:
        return ""
    host = parts.hostname or ""
    if not host and ":" not in text and "/" not in text:
        host = text                      # a bare host, e.g. a scope entry
    return host.lower().strip(".")


def registered_domain(host: object) -> Optional[str]:
    """The registered domain of *host*, or ``None`` when it has none.

    ``None`` for IP literals, single-label hosts and malformed names: the
    caller then falls back to the ordinary origin scope (fail closed).
    """
    name = str(host or "").strip().lower().strip(".")
    if not name or len(name) > 253 or ":" in name or _IPV4_RE.match(name):
        return None
    labels = name.split(".")
    if len(labels) < 2 or any(not label for label in labels):
        return None
    if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def registered_domains_of(scope_list: Iterable[object]) -> set:
    """The registered domains of every entry in *scope_list* (empty set if none)."""
    domains = set()
    for entry in scope_list or ():
        domain = registered_domain(host_of(entry))
        if domain:
            domains.add(domain)
    return domains


def in_registered_scope(url: object, scope_list: Iterable[object]) -> bool:
    """True when *url*'s host lies under a registered domain of the scope list."""
    domain = registered_domain(host_of(url))
    if domain is None:
        return False
    return domain in registered_domains_of(scope_list)
