"""
cmdi_scanner.py — OS command injection scanner (OWASP A03:2021 — Injection).

Phase 8 (docs/AGENTIC_DESIGN.md §L.1.4). Two detection paths, both
deterministic (§L.0 — no model call, no destructive payload):

* **output-based** — the frozen ``OUTPUT_MARKERS`` (``uid=``, ``gid=``,
  ``groups=``): a finding needs ``uid=<digits>(`` **and** one of
  ``gid=<digits>(`` / ``groups=<digits>(`` in the response body, so a page that
  merely documents ``uid=`` does not match;
* **time-based** — payloads carrying a timing command (``sleep``, ``ping -c``)
  are measured the SQLi way: harmless baseline, the payload, one repeat and one
  control that must stay fast. The delay is taken from the response ``elapsed``
  values (never wall-clock) and the finding carries
  ``measured_delay_seconds`` / ``delay_threshold_seconds`` for the §0.6 gate.

GET-only: POST forms are never submitted (§L.0).
"""
from __future__ import annotations

import re
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

import requests

from .scanner_base import ScannerBase, fill_form, injectable_inputs

#: Frozen output markers (§L.1.4, shared with the §0.6 gate's command_injection class).
OUTPUT_MARKERS: Tuple[str, ...] = ("uid=", "gid=", "groups=")

_UID_RE = re.compile(r"uid=\d+\(")
_GID_RE = re.compile(r"gid=\d+\(")
_GROUPS_RE = re.compile(r"groups=\d+\(")

#: Substrings that mark a payload as timing-based (measured, never output-matched).
TIME_HINTS: Tuple[str, ...] = ("sleep", "ping -c")

#: Payload list used when no payload file is passed (main.py passes data/cmdi.txt).
DEFAULT_PAYLOADS: Tuple[str, ...] = (
    ";id", "|id", "|| id", "& id", "&& id", "$(id)", "`id`", ";id;", "| id",
    "; sleep 5", "| sleep 5", "$(sleep 5)", "`sleep 5`",
)

#: Claim prefix the deterministic gate parses out of ``evidence`` (§L.5).
CLAIM_PREFIX = "cmdi:"

#: Output probes per parameter, and timing probes measured per parameter (§L.1).
MAX_OUTPUT_PAYLOADS = 25
MAX_TIME_PAYLOADS = 3


def match_cmdi_output(body: str) -> Optional[str]:
    """The output marker matched in *body*: ``"uid="`` or ``"groups="`` (or ``None``).

    Requires ``uid=<digits>(`` **and** one of ``gid=<digits>(`` /
    ``groups=<digits>(`` — the pair requirement rejects a page that merely
    documents ``uid=`` and a non-numeric pseudo-match.
    """
    if not body:
        return None
    if _UID_RE.search(body) is None:
        return None
    if _GID_RE.search(body) is not None:
        return "uid="
    if _GROUPS_RE.search(body) is not None:
        return "groups="
    return None


def is_time_payload(payload: str) -> bool:
    """True when the payload carries a timing command (routed to the time path)."""
    low = str(payload or "").lower()
    return any(hint in low for hint in TIME_HINTS)


class CmdiScanner(ScannerBase):
    """OWASP A03:2021 — OS command injection (output-based and time-based)."""

    name = "cmdi"
    owasp_id = "A03:2021"
    description = ("OS command injection probes — output markers (uid=/gid=/groups=) "
                   "and timing probes (sleep / ping) over URL parameters and GET forms")
    TIME_THRESHOLD = 4.0                       # seconds over the baseline (§L.1.4)
    MAX_OUTPUT_PAYLOADS = MAX_OUTPUT_PAYLOADS
    MAX_TIME_PAYLOADS = MAX_TIME_PAYLOADS
    OUTPUT_MARKERS = OUTPUT_MARKERS

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._emitted: set = set()

    # ── entry points ─────────────────────────────────────────────────────────

    def scan(self) -> List[dict]:
        """Test the query parameters of the target URL itself (agentic entry point)."""
        self.scan_url_params(self._url_params_of(self.target))
        return self.findings

    def scan_forms(self, forms: List[dict]) -> List[dict]:
        """Test GET forms only — a POST form is never submitted (§L.0)."""
        for form in forms or []:
            if str(form.get("method") or "GET").upper() == "POST":
                continue
            action = str(form.get("action") or "")
            inputs = [i for i in form.get("inputs", []) if i.get("name")]
            targets = injectable_inputs(inputs)
            if not action or not targets:
                continue
            param = ",".join(str(i["name"]) for i in targets)
            if (action, param) in self._emitted:
                continue
            self._probe(action, param, True,
                        lambda v, a=action, ins=inputs: self.session.get(
                            a, params=fill_form(ins, v), timeout=self.timeout))
        return self.findings

    def scan_url_params(self, url_params: List[dict]) -> List[dict]:
        """Test URL query parameters for OS command injection."""
        for param_info in url_params or []:
            url = str(param_info.get("url") or "")
            param = str(param_info.get("param_name") or "")
            if not url or not param or (url, param) in self._emitted:
                continue
            parsed = urlparse(url)
            base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
            query = {k: v[0] for k, v in
                     parse_qs(parsed.query, keep_blank_values=True).items()}

            def send(value: str, b: str = base, q: Dict[str, str] = query,
                     name: str = param) -> Any:
                merged = dict(q)
                merged[name] = value
                return self.session.get(b, params=merged, timeout=self.timeout)

            self._probe(url, param, False, send)
        return self.findings

    # ── internals ────────────────────────────────────────────────────────────

    @property
    def _output_payloads(self) -> List[str]:
        """The bounded output-marker probe list (file/``-w`` list or the defaults)."""
        pool = list(self.custom_payloads) if self.custom_payloads else list(DEFAULT_PAYLOADS)
        return [p for p in pool
                if isinstance(p, str) and p.strip()
                and not is_time_payload(p)][: self.MAX_OUTPUT_PAYLOADS]

    @property
    def _time_payloads(self) -> List[str]:
        """The bounded timing probe list — ``sleep`` rows first, then ``ping -c``."""
        pool = list(self.custom_payloads) if self.custom_payloads else list(DEFAULT_PAYLOADS)
        timing = [p for p in pool if isinstance(p, str) and p.strip() and is_time_payload(p)]
        sleeps = [p for p in timing if "sleep" in p.lower()]
        pings = [p for p in timing if "sleep" not in p.lower()]
        return (sleeps + pings)[: self.MAX_TIME_PAYLOADS]

    @staticmethod
    def _url_params_of(url: str) -> List[dict]:
        """``[{"url": url, "param_name": name}]`` for the URL's own query parameters."""
        try:
            query = urlparse(url).query
        except ValueError:
            return []
        return [{"url": url, "param_name": name}
                for name in dict.fromkeys(parse_qs(query, keep_blank_values=True)) if name]

    def _send_timed(self, send: Callable[[str], Any],
                    value: str) -> Tuple[Any, float, bool]:
        """Return ``(response, elapsed_seconds, timed_out)`` for one request.

        ``elapsed`` is the response's own ``elapsed`` value (plus any redirect
        history), so a wait added by the rate-limit guard before the request is
        not counted as a command delay; wall-clock time is used only to detect
        a timeout.
        """
        self._pause()
        start = time.monotonic()
        try:
            resp = send(value)
        except requests.Timeout:
            return None, time.monotonic() - start, True
        except requests.RequestException:
            return None, 0.0, False
        return resp, sum((r.elapsed.total_seconds() for r in [*resp.history, resp]), 0.0), False

    def _probe(self, url: str, param: str, form: bool, send: Callable[[str], Any]) -> None:
        """Run the output-marker probes, then the timing probes, for one parameter."""
        if (url, param) in self._emitted:
            return
        base_resp, base_elapsed, base_timeout = self._send_timed(send, "1")
        if base_timeout:
            return                            # slow host: a timeout proves nothing
        baseline = (base_resp.text or "") if base_resp is not None else None

        # ── output-based (§L.1.4) ────────────────────────────────────────────
        for payload in self._output_payloads:
            resp, _, timed_out = self._send_timed(send, payload)
            if resp is None or timed_out:
                continue
            if int(getattr(resp, "status_code", 500) or 500) >= 400:
                continue
            body = resp.text or ""
            if baseline is not None and body == baseline:
                continue                      # identical to the harmless baseline
            marker = match_cmdi_output(body)
            if marker is None:
                continue
            if marker in payload:
                continue                      # reflection guard: the payload itself has it
            if baseline is not None and match_cmdi_output(baseline) is not None:
                continue                      # static page already prints id-like output
            self._emitted.add((url, param))
            self.findings.append(self.attach_response_context(
                self._finding_for(marker, url=url, param=param, payload=payload, form=form),
                resp, payload))
            return

        # ── time-based (§L.1.4 — baseline, payload, repeat, control) ─────────
        for payload in self._time_payloads:
            resp, elapsed, _ = self._send_timed(send, payload)
            body = (resp.text or "") if resp is not None else ""
            if payload in body:
                continue                      # a reflection is not a time-based finding
            if elapsed - base_elapsed < self.TIME_THRESHOLD:
                continue
            again_resp, again, _ = self._send_timed(send, payload)
            again_body = (again_resp.text or "") if again_resp is not None else ""
            if payload in again_body:
                continue
            _, control, control_timeout = self._send_timed(send, "hello")
            if (again - base_elapsed < self.TIME_THRESHOLD or control_timeout
                    or control - base_elapsed >= self.TIME_THRESHOLD):
                continue                      # the delay must repeat; the control must stay fast
            measured = min(elapsed, again) - max(base_elapsed, control)
            if measured < self.TIME_THRESHOLD:
                continue
            self._emitted.add((url, param))
            self.findings.append(self.attach_response_context(
                self._time_finding(url=url, param=param, payload=payload, measured=measured,
                                   baseline=base_elapsed, form=form), resp, payload))
            return

    def _finding_for(self, marker: str, *, url: str, param: str, payload: str,
                     form: bool = False) -> dict:
        """Output-based finding (the ``evidence`` is the gate claim line, §L.5)."""
        where = "GET form" if form else f"'{param}'"
        finding = self._finding(
            title=f"Command Injection via {where}",
            severity="CRITICAL",
            description=(
                f"The command output marker {marker!r} appeared in the response after the "
                f"payload {payload!r} was injected into {where}, together with the confirming "
                "id output. The application executes shell commands built from user input."),
            evidence=f"cmdi: {url} param {param} marker {marker}",
            recommendation=(
                "Never pass user input to a shell. Use argument arrays with no shell "
                "(subprocess.run([...], shell=False)) and an allow-list of permitted values."),
            owasp_id=self.owasp_id, url=url, cwe_id="CWE-78", parameter=param,
            payload=payload,
        )
        finding["type"] = "Command Injection"
        finding["module"] = self.name          # routes the §0.6 gate to command_injection
        return finding

    def _time_finding(self, *, url: str, param: str, payload: str, measured: float,
                      baseline: float, form: bool = False) -> dict:
        """Time-based finding — carries the §L.5 delay fields (floats) for the gate."""
        where = "GET form" if form else f"'{param}'"
        finding = self._finding(
            title=f"Command Injection (Time-Based) via {where}",
            severity="CRITICAL",
            description=(
                f"The response took {measured:.1f}s longer than the {baseline:.1f}s baseline "
                f"after the timing payload {payload!r} was injected into {where}; the delay "
                "repeated and a harmless value stayed fast. This indicates blind command "
                "injection."),
            evidence=f"cmdi: {url} param {param} time {payload} delay {measured:.2f}",
            recommendation=(
                "Never pass user input to a shell. Use argument arrays with no shell "
                "(subprocess.run([...], shell=False)) and an allow-list of permitted values."),
            owasp_id=self.owasp_id, url=url, cwe_id="CWE-78", parameter=param,
            payload=payload,
        )
        finding["type"] = "Command Injection"
        finding["module"] = self.name
        finding["verification_status"] = "suspected"
        finding["verification_reason"] = (
            f"Delay of {measured:.1f}s over the {baseline:.1f}s baseline, measured by the "
            "cmdi module from the response elapsed values; no command output was captured")
        finding["measured_delay_seconds"] = round(float(measured), 3)
        finding["delay_threshold_seconds"] = float(self.TIME_THRESHOLD)
        return finding

