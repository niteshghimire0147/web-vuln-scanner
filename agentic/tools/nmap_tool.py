"""Read-only ``nmap`` tool for the agentic plane (Layer 2) — §I.4 (Batch 4b-1).

Runs the local ``nmap`` binary with an **argv list** (never through a shell)
against exactly one host — the host of the in-scope ``url`` — and turns nmap's
``-oX -`` XML into agentic findings:

==============  ==========================================================
action kind     argv tail
==============  ==========================================================
``port_scan``    ``-sT -Pn``                           (TCP connect scan)
``version_scan`` ``-sT -Pn -sV``                       (service/version probe)
``safe_script``  ``-sT -Pn --script <frozen list>``    (safe-category NSE only)
==============  ==========================================================

Every finding carries an ``evidence`` claim of the form
``nmap: <host> <port>/<proto> open[ <product> <version> | script <id>]`` (or
``nmap: <host> host script <id>``) and its own evidence entry holding a bounded,
redacted ``<port>`` block as XML. The deterministic ``nmap`` extractor in
``agentic/anti_hallucination.py`` re-parses that block and admits the claim only
when the host and the port/service/script facts match it exactly; findings enter
as ``suspected`` at most (§0.6).

Nothing here exploits anything (§I.0): ``--script`` is restricted to
:data:`SAFE_SCRIPTS`, which holds no ``vuln`` / ``exploit`` / ``brute`` /
``dos`` / ``intrusive`` / ``auth`` script, and the tool is not registered, not in
the catalogue and never runs when ``--agentic`` is off (§I.4).

A missing binary is not a failure of the run: the tool returns
``ToolResult(status="error", error="nmap_not_installed")`` and never raises.
"""
from __future__ import annotations

import re
import subprocess
# ElementTree only ever parses the stdout of the local nmap binary this tool ran
# (never network content); see ``_parse_scan`` for the size bound.
import xml.etree.ElementTree as ET     # nosec B405
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from agentic.tools.base_tool import ExecutionContext, ToolResult, make_result

NAME = "nmap"
DEFAULT_NMAP_PATH = "nmap"

# The action kinds this tool implements (§I.4); all ``read_only`` in
# ``agentic/classify_action.py`` and in ``plan.TOOL_ACTION_KINDS``.
ACTION_KINDS: Tuple[str, ...] = ("port_scan", "version_scan", "safe_script")

# The frozen, **safe-category only** NSE allow-list (docs/AGENTIC_DESIGN.md
# §I.4). No vuln / exploit / brute / dos / intrusive / auth script is ever
# passed to ``--script``.
SAFE_SCRIPTS: Tuple[str, ...] = (
    "http-title", "http-headers", "http-server-header", "http-date", "banner",
    "ssl-cert", "ssl-enum-ciphers", "ssl-dh-params", "ssh-hostkey",
    "ssh2-enum-algos", "smb-os-discovery", "nbstat",
)

# Substrings that must never appear in a script name this tool passes (§I.0).
FORBIDDEN_SCRIPT_WORDS: Tuple[str, ...] = ("vuln", "exploit", "brute", "dos",
                                           "intrusive")

ERROR_NOT_INSTALLED = "nmap_not_installed"
ERROR_TIMEOUT = "nmap_timeout"
ERROR_FAILED = "nmap_failed"

# Bounds: nmap XML accepted for parsing, findings emitted per call, and the
# clips that keep one evidence capture inside the store's 512-char excerpt cap.
MAX_XML_BYTES = 4 * 1024 * 1024
MAX_FINDINGS_PER_CALL = 200
_ADDR_CLIP = 40
_HOSTNAME_CLIP = 32
_SERVICE_CLIP = 32
_SCRIPT_CLIP = 32
_OUTPUT_CLIP = 64

_HOSTNAME_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_HOSTNAME_RE = re.compile(rf"^{_HOSTNAME_LABEL}(?:\.{_HOSTNAME_LABEL})*$")
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_IPV6_RE = re.compile(r"^[0-9A-Fa-f:]+$")
_IP_RANGE_RE = re.compile(r"^[0-9.\-]+$")
_CIDR_PATH_RE = re.compile(r"^/\d{1,3}$")


def _clip(value: Any, limit: int) -> str:
    """A bounded single-line string (whitespace collapsed, then clipped)."""
    text = " ".join(str(value if value is not None else "").split())
    return text[:limit]


def _is_ipv4(host: str) -> bool:
    """True for a dotted-quad IPv4 literal with every octet in 0..255."""
    if not _IPV4_RE.match(host):
        return False
    return all(0 <= int(octet) <= 255 for octet in host.split("."))


def _single_host(url: Any) -> str:
    """The one host a call may scan: ``url``'s host, validated as a single host.

    Raises :class:`ValueError` for anything that is not an http(s) URL with one
    hostname / IP literal: CIDR ranges, IP ranges, host lists, wildcards, hosts
    that look like nmap options, or a URL carrying credentials.
    """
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
    host = parts.hostname or ""
    if not host:
        raise ValueError("inputs['url'] has no host")
    if host.startswith("-"):
        raise ValueError(f"refusing a host that looks like an nmap option: {host!r}")
    if len(host) > 253:
        raise ValueError("inputs['url'] host is too long")
    if _is_ipv4(host) and _CIDR_PATH_RE.match(parts.path or ""):
        raise ValueError("CIDR subnets are not accepted — nmap scans exactly one host")
    if ":" in host:
        if not _IPV6_RE.match(host):
            raise ValueError(f"refusing a malformed IPv6 host: {host!r}")
    elif not (_is_ipv4(host) or _HOSTNAME_RE.match(host)):
        raise ValueError(f"refusing a host that is not a single host: {host!r}")
    if _IP_RANGE_RE.match(host) and not _is_ipv4(host):
        raise ValueError(f"IP ranges are not accepted — nmap scans one host: {host!r}")
    return host


# ── nmap XML → bounded structures ────────────────────────────────────────────

def _parse_scan(xml_text: str) -> List[Dict[str, Any]]:
    """Parse nmap ``-oX -`` output into one bounded dict per ``<host>`` (§I.4)."""
    if not isinstance(xml_text, str) or not xml_text.strip():
        raise ValueError("nmap produced no XML output")
    if len(xml_text) > MAX_XML_BYTES:
        raise ValueError("nmap XML output exceeds the accepted bound")
    # The document is the stdout of the local nmap binary this tool ran — never
    # an HTTP response body — and its size is bounded above.
    root = ET.fromstring(xml_text)        # nosec B314
    if root.tag != "nmaprun":
        raise ValueError("nmap output is not an nmaprun document")
    return [_host_node(host) for host in root.findall("host")]


def _host_node(host_el: ET.Element) -> Dict[str, Any]:
    """One ``<host>``: its addresses, hostnames, ports and host-level scripts."""
    addresses = [{"addr": _clip(el.get("addr"), _ADDR_CLIP),
                  "addrtype": _clip(el.get("addrtype"), 8)}
                 for el in host_el.findall("address") if el.get("addr")]
    hostnames = [_clip(el.get("name"), _HOSTNAME_CLIP)
                 for el in host_el.findall("hostnames/hostname") if el.get("name")]
    host_scripts = [node for node in
                    (_script_node(el) for el in host_el.findall("hostscript/script"))
                    if node]
    return {
        "addresses": addresses,
        "hostnames": hostnames,
        "ports": [_port_node(el) for el in host_el.findall("ports/port")],
        "host_scripts": host_scripts,
    }


def _port_node(port_el: ET.Element) -> Dict[str, Any]:
    """One ``<port>``: id, protocol, state, service attributes and scripts."""
    state = port_el.find("state")
    service = port_el.find("service")
    scripts = [node for node in (_script_node(el) for el in port_el.findall("script"))
               if node]

    def attr(element: Optional[ET.Element], name: str, limit: int) -> str:
        return _clip(element.get(name) if element is not None else "", limit)

    return {
        "portid": attr(port_el, "portid", 5),
        "protocol": attr(port_el, "protocol", 4),
        "state": attr(state, "state", 12),
        "service": {"name": attr(service, "name", _SERVICE_CLIP),
                    "product": attr(service, "product", _SERVICE_CLIP),
                    "version": attr(service, "version", _SERVICE_CLIP)},
        "scripts": scripts,
    }


def _script_node(script_el: ET.Element) -> Optional[Dict[str, Any]]:
    """One ``<script>``: its id and a clipped, single-line output excerpt."""
    script_id = _clip(script_el.get("id"), _SCRIPT_CLIP)
    if not script_id:
        return None
    return {"id": script_id, "output": _clip(script_el.get("output"), _OUTPUT_CLIP)}


def _claim_host(host: Dict[str, Any], fallback: str) -> str:
    """The host every claim in this block names: first address, else a hostname."""
    for address in host.get("addresses") or []:
        if address.get("addr"):
            return str(address["addr"])
    for name in host.get("hostnames") or []:
        if name:
            return str(name)
    return fallback


def _service_tail(service: Dict[str, Any]) -> str:
    """The claim tail for a service: ``<product> <version>`` (empty when unknown)."""
    return " ".join(value for value in (service.get("product"), service.get("version"))
                    if value)


# ── the evidence capture: one bounded, rebuilt ``<port>`` block per finding ──

def _capture(host: Dict[str, Any], port: Optional[Dict[str, Any]] = None,
             script: Optional[Dict[str, Any]] = None) -> str:
    """A bounded ``<nmap_host>`` XML block holding only this finding's facts.

    Built with ``xml.etree`` from the parsed scan (so attribute values are
    escaped correctly) and clipped to stay inside the evidence store's 512-char
    excerpt cap; the ``nmap`` extractor re-parses it to verify the claim.
    """
    root = ET.Element("nmap_host")
    addresses = host.get("addresses") or []
    if addresses:
        ET.SubElement(root, "address", {
            "addr": _clip(addresses[0].get("addr"), _ADDR_CLIP),
            "addrtype": _clip(addresses[0].get("addrtype"), 8)})
    for name in (host.get("hostnames") or [])[:1]:
        ET.SubElement(root, "hostname", {"name": _clip(name, _HOSTNAME_CLIP)})
    if port is not None:
        element = ET.SubElement(root, "port", {
            "protocol": _clip(port.get("protocol"), 4),
            "portid": _clip(port.get("portid"), 5)})
        ET.SubElement(element, "state", {"state": _clip(port.get("state"), 12)})
        service = port.get("service") or {}
        attributes = {key: _clip(service.get(key), _SERVICE_CLIP)
                      for key in ("name", "product", "version") if service.get(key)}
        if attributes:
            ET.SubElement(element, "service", attributes)
        if script is not None:
            ET.SubElement(element, "script", {
                "id": _clip(script.get("id"), _SCRIPT_CLIP),
                "output": _clip(script.get("output"), _OUTPUT_CLIP)})
    elif script is not None:
        ET.SubElement(root, "script", {
            "id": _clip(script.get("id"), _SCRIPT_CLIP),
            "output": _clip(script.get("output"), _OUTPUT_CLIP)})
    return ET.tostring(root, encoding="unicode")


def _finding(finding_type: str, title: str, url: str, target: str, severity: str,
             evidence: str, description: str, recommendation: str,
             **extra: Any) -> Dict[str, Any]:
    """One nmap finding in the usual shape (``cwe_id`` empty per §I.4)."""
    finding: Dict[str, Any] = {
        "type": finding_type, "title": title, "url": url, "target": target,
        "severity": severity, "cwe_id": "", "evidence": evidence,
        "description": description, "recommendation": recommendation,
    }
    finding.update(extra)
    return finding


def _call_timeout(ctx: Any) -> float:
    """Seconds for the nmap child process: the budget's per-call timeout, else ctx."""
    value = getattr(ctx, "tool_timeout", None)
    if value is None:
        value = getattr(ctx, "timeout", None)
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        return 60.0
    return seconds if seconds > 0 else 60.0


class NmapTool:
    """The read-only ``nmap`` tool (§I.4): one host, argv list, XML in, findings out."""

    def __init__(self, nmap_path: Optional[str] = None) -> None:
        self.name = NAME
        self.side_effect = "read_only"
        self.nmap_path = str(nmap_path or DEFAULT_NMAP_PATH)
        self.estimated_cost: Dict[str, int] = {"requests": 0, "tokens": 0}

    def validate_inputs(self, inputs: dict) -> None:
        """Reject anything but one in-scope host and a known action kind (§I.4)."""
        if not isinstance(inputs, dict):
            raise ValueError("inputs must be an object")
        host = _single_host(inputs.get("url"))
        action_kind = inputs.get("action_kind")
        if action_kind not in ACTION_KINDS:
            raise ValueError(
                f"inputs['action_kind'] must be one of {list(ACTION_KINDS)}")
        for key in ("target", "host"):
            value = inputs.get(key)
            if value is not None and (not isinstance(value, str)
                                      or value.strip().lower() != host.lower()):
                raise ValueError(
                    f"inputs[{key!r}] must be the URL's host {host!r} — nmap scans "
                    "exactly one host")

    def _argv(self, action_kind: str, host: str) -> List[str]:
        """The nmap command line as an **argv list** (never a shell string)."""
        if action_kind not in ACTION_KINDS:
            raise ValueError(f"unsupported action kind: {action_kind!r}")
        argv = [self.nmap_path, "-oX", "-", "-sT", "-Pn"]
        if action_kind == "version_scan":
            argv.append("-sV")
        elif action_kind == "safe_script":
            argv.extend(["--script", ",".join(SAFE_SCRIPTS)])
        argv.append(host)
        return argv

    def run(self, inputs: dict, ctx: ExecutionContext) -> ToolResult:
        """Run nmap once and return the findings; never raises for a missing binary."""
        self.validate_inputs(inputs)
        url = str(inputs["url"]).strip()
        host = _single_host(url)
        action_kind = str(inputs["action_kind"])
        argv = self._argv(action_kind, host)
        timeout = _call_timeout(ctx)
        try:
            proc = subprocess.run(argv, capture_output=True, text=True,
                                  encoding="utf-8", errors="replace",
                                  timeout=timeout, check=False)
        except FileNotFoundError:
            return self._error(ctx, url, ERROR_NOT_INSTALLED, host, action_kind)
        except subprocess.TimeoutExpired:
            return self._error(ctx, url, ERROR_TIMEOUT, host, action_kind,
                               timeout=timeout)
        except OSError:
            return self._error(ctx, url, ERROR_NOT_INSTALLED, host, action_kind)
        try:
            hosts = _parse_scan(proc.stdout or "")
        except Exception:                    # noqa: BLE001 - unparsable output
            return self._error(ctx, url, ERROR_FAILED, host, action_kind,
                               returncode=proc.returncode,
                               stderr=_clip(proc.stderr, _OUTPUT_CLIP))
        findings: List[Dict[str, Any]] = []
        requests: List[str] = []
        for host_node in hosts:
            self._collect(host_node, url, host, ctx, findings, requests)
        self._record_coverage(ctx, url, status="ok", finding_count=len(findings),
                              evidence_refs=list(requests))
        return make_result(findings=findings, requests=requests, status="ok",
                           error=None,
                           meta={"host": host, "action_kind": action_kind,
                                 "argv": argv, "returncode": proc.returncode,
                                 "hosts": len(hosts)})

    def _error(self, ctx: ExecutionContext, url: str, error: str, host: str,
               action_kind: str, **extra: Any) -> ToolResult:
        """Record the failed call in the coverage ledger and return an error result."""
        self._record_coverage(ctx, url, status="error", finding_count=0,
                              evidence_refs=[])
        meta: Dict[str, Any] = {"host": host, "action_kind": action_kind}
        meta.update(extra)
        return make_result(status="error", error=error, meta=meta)

    def _record_coverage(self, ctx: ExecutionContext, url: str, *, status: str,
                         finding_count: int, evidence_refs: List[str]) -> None:
        """Append this tool call's outcome to the run coverage ledger (§H.1)."""
        ledger = getattr(ctx, "coverage", None)
        if ledger is None:
            return
        try:
            endpoint = urlsplit(url).path or "/"
        except ValueError:                   # pragma: no cover - defensive
            endpoint = ""
        try:
            ledger.record(
                url=url, parameter="", endpoint=endpoint, module=self.name,
                action_kind=str(getattr(ctx, "action_kind", "") or ""),
                status=status, finding_count=finding_count,
                evidence_refs=evidence_refs)
        except Exception:                    # noqa: BLE001 - the ledger is advisory
            return

    def _collect(self, host_node: Dict[str, Any], url: str, target_host: str,
                 ctx: ExecutionContext, findings: List[Dict[str, Any]],
                 requests: List[str]) -> None:
        """Turn one parsed ``<host>`` block into findings, each with its capture."""
        claim_host = _claim_host(host_node, target_host)
        for port in host_node.get("ports") or []:
            if len(findings) >= MAX_FINDINGS_PER_CALL:
                return
            if port.get("state") != "open":
                continue
            where = f"{port['portid']}/{port['protocol']}"
            base = f"nmap: {claim_host} {where} open"
            service = port.get("service") or {}
            self._emit(
                ctx, findings, requests, url=url, capture=_capture(host_node, port=port),
                finding=_finding(
                    "open_port", f"Open port {where} on {claim_host}", url, claim_host,
                    "INFO", base, f"nmap reports {where} open on {claim_host}.",
                    "Confirm the service is meant to be reachable and restrict it to "
                    "trusted networks.",
                    port=port["portid"], protocol=port["protocol"]))
            tail = _service_tail(service)
            if tail:
                self._emit(
                    ctx, findings, requests, url=url,
                    capture=_capture(host_node, port=port),
                    finding=_finding(
                        "service_version",
                        f"Service version disclosed on {where} ({claim_host})", url,
                        claim_host, "LOW", f"{base} {tail}",
                        f"nmap identified the service on {where} as {tail}.",
                        "Hide or patch the disclosed software version.",
                        port=port["portid"], protocol=port["protocol"],
                        product=service.get("product") or None,
                        version=service.get("version") or None))
            for script in port.get("scripts") or []:
                if len(findings) >= MAX_FINDINGS_PER_CALL:
                    return
                self._emit(
                    ctx, findings, requests, url=url,
                    capture=_capture(host_node, port=port, script=script),
                    finding=_finding(
                        "nmap_script",
                        f"nmap script '{script['id']}' on {where} ({claim_host})", url,
                        claim_host, "INFO", f"{base} script {script['id']}",
                        f"nmap script {script['id']} reported: {script['output']}",
                        "Review the script output and harden the service.",
                        port=port["portid"], protocol=port["protocol"],
                        script=script["id"]))
        for script in host_node.get("host_scripts") or []:
            if len(findings) >= MAX_FINDINGS_PER_CALL:
                return
            self._emit(
                ctx, findings, requests, url=url,
                capture=_capture(host_node, script=script),
                finding=_finding(
                    "nmap_script",
                    f"nmap host script '{script['id']}' on {claim_host}", url,
                    claim_host, "INFO",
                    f"nmap: {claim_host} host script {script['id']}",
                    f"nmap script {script['id']} reported: {script['output']}",
                    "Review the script output and harden the host.",
                    script=script["id"]))

    @staticmethod
    def _emit(ctx: ExecutionContext, findings: List[Dict[str, Any]],
              requests: List[str], *, finding: Dict[str, Any], capture: str,
              url: str) -> None:
        """Record one evidence entry for *finding* (no capture, no evidence_ref)."""
        finding["source"] = "agentic"
        finding["agentic_run_id"] = ctx.run_id
        finding["agentic_step"] = ctx.step
        store = getattr(ctx, "evidence_store", None)
        if store is not None:
            try:
                eid = store.record(step=ctx.step, method="NMAP", url=url,
                                   response_body=capture)
            except Exception:                # noqa: BLE001 - no capture, no ref
                eid = None
            if isinstance(eid, str) and eid:
                finding["evidence_ref"] = eid
                requests.append(eid)
        findings.append(finding)
