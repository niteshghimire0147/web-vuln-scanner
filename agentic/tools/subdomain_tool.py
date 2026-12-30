"""Read-only ``subdomains`` tool for the agentic plane (Layer 2) — §I.4 (Batch 4b-2).

Enumerates subdomains of the **registered domain** derived from the in-scope
``url`` and turns each discovery into an ``INFORMATIONAL`` finding:

* **scope exception (docs §I.4 amendment).** ``subdomains/enumerate`` is the one
  explicit scope exception: the executor re-validates this action kind against
  the registered domain of the authorised target (``app.example.com`` ->
  ``example.com``) instead of the origin scope, so the tool may be pointed at
  ``https://example.com/``. The scope is that registered domain, never a
  wildcard. **Discovered subdomains are not in scope**: any later step against
  them is refused ``out_of_scope`` unless the operator widened
  ``authorization.scope`` / ``allow_hosts``.
* **discovery order (Item 2 of the 4b-2 brief).**

  1. ``subfinder`` present -> ``subfinder -d <domain> -silent`` (argv list,
     never a shell); its stdout lines are the discoveries;
  2. ``subfinder`` cannot be executed **and** the DNS fallback is enabled
     (default) -> the pure-Python **DNS fallback**: ``socket.getaddrinfo`` of
     the frozen :data:`SUBDOMAIN_LABELS` list (20 labels). DNS only, no HTTP;
  3. ``subfinder`` cannot be executed **and** the DNS fallback is disabled
     (``agentic.subdomain_dns_fallback: false``) -> ``status="error"``,
     ``error="subfinder_not_installed"``;
  4. DNS fallback ran, no host resolved and **every** lookup failed with a
     *resolver* error (not "no such name") -> ``status="error"``,
     ``error="dns_failed"``. Lookups that merely answer "no such name" are a
     normal result: ``status="ok"`` with zero findings.

  A ``subfinder`` that is present but broken (timeout, non-zero exit, no output)
  is ``subfinder_failed``: the tool never degrades silently to DNS on a broken
  binary.
* **cap.** More than ``cap`` distinct discovered hosts (default 50,
  ``agentic.subdomain_cap``) -> ``status="error"``,
  ``error="subdomain_cap_exceeded"`` with nothing recorded — no partial,
  silently truncated discovery.

Every finding carries an evidence claim ``subdomains: <host> listed in <domain>
output`` and its own evidence entry holding the bounded output line; the
``subdomains`` gate extractor admits the claim only when the host (delimited,
not a substring of a longer name) appears in that recorded line (§0.6).
"""
from __future__ import annotations

import re
import socket
import subprocess
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from agentic.domain_scope import host_of, in_registered_scope, registered_domain
from agentic.tools.base_tool import ExecutionContext, ToolResult, make_result
from core.scope import is_allowed, is_blocked

NAME = "subdomains"
DEFAULT_SUBFINDER_PATH = "subfinder"

# The action kinds this tool implements (§I.4); ``read_only`` in
# ``agentic/classify_action.py`` and ``plan.TOOL_ACTION_KINDS``.
ACTION_KINDS: Tuple[str, ...] = ("enumerate",)

# The frozen, fixed label list of the DNS fallback (docs §I.4, 4b-2): 20 labels,
# one DNS lookup each. No other names are ever resolved.
SUBDOMAIN_LABELS: Tuple[str, ...] = (
    "www", "mail", "api", "admin", "dev", "staging", "test", "beta", "m", "app",
    "cdn", "static", "docs", "blog", "portal", "secure", "vpn", "git", "ci", "v2",
)

#: ``agentic.subdomain_cap`` default (per-target cap on discovered hosts).
DEFAULT_SUBDOMAIN_CAP = 50

ERROR_SUBFINDER_NOT_INSTALLED = "subfinder_not_installed"
ERROR_SUBFINDER_FAILED = "subfinder_failed"
ERROR_CAP_EXCEEDED = "subdomain_cap_exceeded"
ERROR_DNS_FAILED = "dns_failed"
ERROR_OUT_OF_SCOPE = "out_of_scope"

_LINE_CLIP = 200
_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
# ``socket.gaierror`` codes that mean "no such name" (a normal DNS answer).
_NAME_ERROR_CODES = {socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)}


def _default_resolve(host: str) -> List[str]:
    """Resolve *host* with the system resolver: DNS only, no HTTP, no session."""
    infos = socket.getaddrinfo(host, None)
    return sorted({str(info[4][0]) for info in infos if info and info[4]})


def _call_timeout(ctx: Any) -> float:
    """Seconds for the subfinder child process: the budget's per-call timeout."""
    value = getattr(ctx, "tool_timeout", None)
    if value is None:
        value = getattr(ctx, "timeout", None)
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        return 60.0
    return seconds if seconds > 0 else 60.0


class SubdomainTool:
    """The read-only ``subdomains`` tool (§I.4): subfinder, else the fixed DNS fallback."""

    def __init__(self, subfinder_path: Optional[str] = None, *,
                 dns_fallback: bool = True,
                 cap: int = DEFAULT_SUBDOMAIN_CAP,
                 resolver: Optional[Callable[[str], List[str]]] = None) -> None:
        self.name = NAME
        self.side_effect = "read_only"
        self.subfinder_path = str(subfinder_path or DEFAULT_SUBFINDER_PATH)
        self.dns_fallback = bool(dns_fallback)
        self.cap = max(1, int(cap))
        self._resolve = resolver or _default_resolve
        self.estimated_cost: Dict[str, int] = {"requests": 0, "tokens": 0}

    def validate_inputs(self, inputs: dict) -> None:
        """Require an http(s) URL whose host has a registered domain (§I.4)."""
        if not isinstance(inputs, dict):
            raise ValueError("inputs must be an object")
        url = inputs.get("url")
        if not isinstance(url, str) or not url.strip():
            raise ValueError("inputs['url'] (str) is required")
        try:
            parts = urlsplit(url.strip())
        except ValueError as exc:
            raise ValueError(f"inputs['url'] is not a valid URL: {url!r}") from exc
        if parts.scheme.lower() not in ("http", "https"):
            raise ValueError("inputs['url'] must be an http(s) URL")
        if parts.username or parts.password:
            raise ValueError("inputs['url'] must not carry credentials")
        if registered_domain(parts.hostname) is None:
            raise ValueError(
                "inputs['url'] host has no registered domain to enumerate "
                f"(got {parts.hostname!r})")
        if inputs.get("action_kind") not in ACTION_KINDS:
            raise ValueError(
                f"inputs['action_kind'] must be one of {list(ACTION_KINDS)}")

    def run(self, inputs: dict, ctx: ExecutionContext) -> ToolResult:
        """Enumerate subdomains of the registered domain; never raises."""
        self.validate_inputs(inputs)
        url = str(inputs["url"]).strip()
        domain = str(registered_domain(host_of(url)))
        action_kind = str(inputs["action_kind"])

        # Host policy re-validated before any lookup (docs §F, §H.3 + §I.4):
        # block list -> allow list -> the registered-domain scope exception.
        if is_blocked(url, ctx.block_hosts):
            return self._skipped(ctx, url, action_kind, ERROR_OUT_OF_SCOPE, "host blocked")
        if ctx.allow_hosts and not is_allowed(url, ctx.allow_hosts):
            return self._skipped(ctx, url, action_kind, "host_not_allowed",
                                 f"host not allowed: {url}")
        if not in_registered_scope(url, ctx.scope_list):
            return self._skipped(ctx, url, action_kind, ERROR_OUT_OF_SCOPE,
                                 f"target out of scope: {url}")

        outcome = self._discover(domain, _call_timeout(ctx))
        if isinstance(outcome, str):
            return self._error(ctx, url, action_kind, outcome, domain)
        source, rows = outcome
        hosts = self._clean(rows, domain)
        if len(hosts) > self.cap:
            return self._error(ctx, url, action_kind, ERROR_CAP_EXCEEDED, domain,
                               discovered=len(hosts), cap=self.cap)

        findings: List[Dict[str, Any]] = []
        refs: List[str] = []
        ledger = getattr(ctx, "coverage", None)
        for host, line in hosts:
            finding = self._finding(host, domain, source, ctx)
            eid = self._record_evidence(ctx, host, line, source)
            if eid:
                finding["evidence_ref"] = eid
                refs.append(eid)
            findings.append(finding)
            if ledger is not None:
                self._record_asset(ledger, host, action_kind, eid)
        self._record_coverage(ctx, url, action_kind, status="ok",
                              finding_count=len(findings), evidence_refs=refs)
        return make_result(findings=findings, requests=refs, status="ok", error=None,
                           meta={"domain": domain, "source": source,
                                 "count": len(hosts), "cap": self.cap})

    # ── discovery: subfinder first, the fixed DNS fallback second ───────────

    def _discover(self, domain: str, timeout: float) -> Any:
        """``(source, lines)`` on success, or an error-code string (Item 2, §I.4)."""
        try:
            proc = subprocess.run([self.subfinder_path, "-d", domain, "-silent"],
                                  capture_output=True, text=True, encoding="utf-8",
                                  errors="replace", timeout=timeout, check=False)
        except subprocess.TimeoutExpired:
            return ERROR_SUBFINDER_FAILED
        except OSError:
            # The binary cannot be executed (missing, not executable): the only
            # case in which the DNS fallback is used — or the error, when the
            # fallback is disabled by configuration.
            if not self.dns_fallback:
                return ERROR_SUBFINDER_NOT_INSTALLED
            return self._dns_discover(domain)
        lines = (proc.stdout or "").splitlines()
        if proc.returncode != 0 and not any(line.strip() for line in lines):
            return ERROR_SUBFINDER_FAILED
        return "subfinder", lines

    def _dns_discover(self, domain: str) -> Any:
        """Resolve the frozen label list (DNS only); ``dns_failed`` if DNS is down."""
        rows: List[str] = []
        name_errors = resolver_errors = 0
        for label in SUBDOMAIN_LABELS:
            host = f"{label}.{domain}"
            try:
                addresses = self._resolve(host)
            except socket.gaierror as exc:
                if exc.errno in _NAME_ERROR_CODES:
                    name_errors += 1
                else:
                    resolver_errors += 1
                continue
            except OSError:
                resolver_errors += 1
                continue
            if addresses:
                rows.append(f"{host} {addresses[0]}")
        if not rows and resolver_errors and not name_errors:
            return ERROR_DNS_FAILED
        return "dns", rows

    @staticmethod
    def _clean(rows: List[str], domain: str) -> List[Tuple[str, str]]:
        """Keep only distinct hosts strictly under *domain*: ``[(host, line)]``."""
        seen = set()
        cleaned: List[Tuple[str, str]] = []
        for raw in rows or []:
            line = " ".join(str(raw or "").split())[:_LINE_CLIP]
            if not line:
                continue
            host = line.split(" ", 1)[0].lower().rstrip(".")
            if host in seen or not host.endswith("." + domain):
                continue
            if not _HOST_RE.match(host):
                continue
            seen.add(host)
            cleaned.append((host, line))
        return cleaned

    # ── findings, evidence, coverage ─────────────────────────────────────────

    @staticmethod
    def _finding(host: str, domain: str, source: str,
                 ctx: ExecutionContext) -> Dict[str, Any]:
        """One ``subdomain_discovery`` finding (informational, evidence-bound)."""
        return {
            "type": "subdomain_discovery",
            "title": f"Subdomain discovered: {host}",
            "url": f"https://{host}",
            "target": host,
            "severity": "INFO",
            "cwe_id": "",
            "evidence": f"subdomains: {host} listed in {domain} output",
            "description": (f"{host} was listed in the {source} discovery output for "
                            f"{domain}. It is NOT in scope: testing it needs an "
                            "explicitly widened scope."),
            "recommendation": ("Review whether this host should be internet-facing and "
                               "add it to the authorised scope before testing it."),
            "discovery_source": source,
            "source": "agentic",
            "agentic_run_id": ctx.run_id,
            "agentic_step": ctx.step,
        }

    @staticmethod
    def _record_evidence(ctx: ExecutionContext, host: str, line: str,
                         source: str) -> Optional[str]:
        """Record the bounded output line behind one discovery; id or ``None``."""
        store = getattr(ctx, "evidence_store", None)
        if store is None:
            return None
        try:
            eid = store.record(step=ctx.step,
                               method="SUBFINDER" if source == "subfinder" else "DNS",
                               url=f"https://{host}", response_body=line)
        except Exception:                    # noqa: BLE001 - no capture, no ref
            return None
        return eid if isinstance(eid, str) and eid else None

    def _record_asset(self, ledger: Any, host: str, action_kind: str,
                      eid: Optional[str]) -> None:
        """Append the discovered host to the coverage ledger as its own asset."""
        try:
            ledger.record(url=f"https://{host}", parameter="", endpoint="/",
                          module=self.name, action_kind=action_kind, status="ok",
                          finding_count=1, evidence_refs=[eid] if eid else [])
        except Exception:                    # noqa: BLE001 - the ledger is advisory
            return

    def _record_coverage(self, ctx: ExecutionContext, url: str, action_kind: str, *,
                         status: str, finding_count: int,
                         evidence_refs: List[str]) -> None:
        """Append this tool call's outcome to the run coverage ledger (§H.1)."""
        ledger = getattr(ctx, "coverage", None)
        if ledger is None:
            return
        try:
            endpoint = urlsplit(url).path or "/"
        except ValueError:                   # pragma: no cover - defensive
            endpoint = ""
        try:
            ledger.record(url=url, parameter="", endpoint=endpoint, module=self.name,
                          action_kind=action_kind, status=status,
                          finding_count=finding_count, evidence_refs=evidence_refs)
        except Exception:                    # noqa: BLE001 - the ledger is advisory
            return

    def _skipped(self, ctx: ExecutionContext, url: str, action_kind: str,
                 error: str, reason: str) -> ToolResult:
        """Refuse the call before any lookup and record it in the ledger."""
        self._record_coverage(ctx, url, action_kind, status="skipped",
                              finding_count=0, evidence_refs=[])
        return make_result(status="skipped", error=error, meta={"reason": reason})

    def _error(self, ctx: ExecutionContext, url: str, action_kind: str, error: str,
               domain: str, **extra: Any) -> ToolResult:
        """Record the failed call in the coverage ledger and return an error result."""
        self._record_coverage(ctx, url, action_kind, status="error",
                              finding_count=0, evidence_refs=[])
        meta: Dict[str, Any] = {"domain": domain, "error": error}
        meta.update(extra)
        return make_result(status="error", error=error, meta=meta)