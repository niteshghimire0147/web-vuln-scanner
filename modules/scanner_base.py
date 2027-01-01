"""
scanner_base.py — Abstract base class for all OWASP scanner modules.

Every scanner inherits from ScannerBase and implements scan().
"""
import sys
import time
from abc import ABC, abstractmethod
from typing import List, Optional
import requests

# Response-context header allowlist: only these headers are retained on a
# finding (keeps evidence small and avoids storing sensitive headers).
_CTX_HEADERS = ("Content-Type", "Content-Length", "Location", "Server")

# Fallback caps used when config.yaml is unavailable.
_DEFAULT_BODY_MAX_BYTES = 65536
_DEFAULT_EXCERPT_MAX_CHARS = 4096

# Form controls that keep the value the page gave them (anti-CSRF tokens, submit
# buttons, ...). Overwriting them makes the server reject the request before the
# tested field is ever used.
PRESERVED_INPUT_TYPES = frozenset({
    "hidden", "submit", "button", "image", "reset", "checkbox", "radio", "file",
})


def injectable_inputs(inputs: List[dict]) -> List[dict]:
    """Named form controls a payload may be written to."""
    return [i for i in inputs if i.get("name")
            and str(i.get("type") or "text").lower() not in PRESERVED_INPUT_TYPES]


def fill_form(inputs: List[dict], payload: str) -> dict:
    """Form data with *payload* in every injectable field and the original value
    in every other named field."""
    targets = {id(i) for i in injectable_inputs(inputs)}
    return {i["name"]: payload if id(i) in targets else (i.get("value") or "")
            for i in inputs if i.get("name")}


class ScannerBase(ABC):
    """
    Abstract base class for all web vulnerability scanner modules.

    Each module scans for one OWASP Top 10 category and returns a
    standardized list of finding dictionaries.
    """

    def __init__(
        self,
        session: requests.Session,
        target_url: str,
        verbose: bool = False,
        timeout: int = 10,
        delay: float = 0.0,
        custom_payloads: Optional[List[str]] = None,
        time_budget: Optional[float] = None,
        max_requests: Optional[int] = None,
    ):
        """
        Args:
            session: Shared requests.Session (with cookies, headers, auth).
            target_url: Base URL of the target.
            verbose: If True, print progress to stderr.
            timeout: HTTP request timeout in seconds.
            delay: Seconds to sleep between requests (rate limiting).
            custom_payloads: Override payload list from -w / data/<module>.txt.
                             Empty list means "no override — use module defaults."
            time_budget: Optional per-module wall-clock budget in seconds (Phase 25).
                         None = no cap (existing modules keep their exact behaviour).
            max_requests: Optional per-module request cap (Phase 25). None = no cap.
        """
        self.session = session
        self.target = target_url.rstrip("/")
        self.verbose = verbose
        self.timeout = timeout
        self.delay = delay
        self.custom_payloads: List[str] = custom_payloads or []
        self.findings: List[dict] = []
        # ── Phase 25: per-module budget (cooperative — a module stops itself) ──
        self.time_budget: Optional[float] = time_budget
        self.max_requests: Optional[int] = max_requests
        self._budget_started: float = time.monotonic()
        self.requests_made: int = 0
        #: True once the module stopped early because its budget was spent.
        self.time_capped: bool = False

    @abstractmethod
    def scan(self) -> List[dict]:
        """
        Run all checks for this scanner module.

        Returns:
            List of finding dicts with standardized keys.
        """

    def _finding(
        self,
        title: str,
        severity: str,
        description: str,
        evidence: str,
        recommendation: str,
        owasp_id: str,
        url: Optional[str] = None,
        cwe_id: str = "",
        parameter: str = "",
        payload: str = "",
    ) -> dict:
        """
        Create a standardized finding dictionary.

        Args:
            title: Short finding title.
            severity: CRITICAL / HIGH / MEDIUM / LOW / INFORMATIONAL
            description: Detailed technical description.
            evidence: Proof — what was observed (response snippet, timing, etc.).
            recommendation: How to fix the issue.
            owasp_id: OWASP Top 10 identifier (e.g. "A03:2021").
            url: Specific URL where the issue was found (defaults to target).
            cwe_id: CWE identifier (e.g. "CWE-89").
            parameter: The parameter/field that was tested.
            payload: The payload that triggered the issue.

        Returns:
            Standardized finding dict.
        """
        return {
            "title": title,
            "severity": severity.upper(),
            "description": description,
            "evidence": evidence,
            "recommendation": recommendation,
            "owasp_id": owasp_id,
            "url": url or self.target,
            "cwe_id": cwe_id,
            "parameter": parameter,
            "payload": payload,
            # Verification taxonomy (Phase 2). Default is the honest, lowest
            # claim; modules / FP filter / the central classifier upgrade it.
            "verification_status": "unverified",
            "verification_reason": "",
            "source": "native",
        }

    def _log(self, msg: str) -> None:
        """Print a verbose progress message to stderr if verbose mode is on."""
        if self.verbose:
            print(f"  [*] {msg}", file=sys.stderr)

    def _pause(self) -> None:
        """Honour --delay between requests."""
        if self.delay > 0:
            time.sleep(self.delay)

    # ── Per-module time / request budget (Phase 25) ───────────────────────────

    def budget_left(self) -> Optional[float]:
        """Seconds left in this module's wall-clock budget (None = no time budget)."""
        if not self.time_budget or self.time_budget <= 0:
            return None
        return max(0.0, self.time_budget - (time.monotonic() - self._budget_started))

    def out_of_budget(self) -> bool:
        """True when the module's time or request budget is spent.

        Marks ``time_capped`` so the caller (main.py) can record a 'time-capped — partial
        results' note. Modules without a budget are never capped.
        """
        left = self.budget_left()
        spent = ((left is not None and left <= 0.0)
                 or (self.max_requests is not None and self.max_requests > 0
                     and self.requests_made >= self.max_requests))
        if spent:
            self.time_capped = True
        return spent

    def _request(self, method: str, url: str, **kwargs):
        """Budget-aware ``session.request``. Returns ``None`` once the budget is spent.

        Without a budget it is a plain pass-through (existing modules are unchanged). With a
        budget the per-request timeout is clamped to the remaining time and the request count
        is enforced — the module returns its partial findings instead of running until the
        global scan kill.
        """
        if self.out_of_budget():
            return None
        left = self.budget_left()
        if left is not None:
            timeout = kwargs.get("timeout") or self.timeout
            kwargs["timeout"] = max(1, min(float(timeout), max(1.0, left)))
        try:
            return self.session.request(method, url, **kwargs)
        finally:
            self.requests_made += 1

    # ── Response context (Phase 1: evidence capture for FP verification) ──────

    def _fp_caps(self) -> tuple:
        """
        Resolve (response_body_max_bytes, excerpt_max_chars) from config.yaml,
        cached per scanner instance. Falls back to defaults if config is
        unavailable. Caps are never hard-coded in the individual scanner modules.
        """
        caps = getattr(self, "_fp_caps_cache", None)
        if caps is None:
            try:
                from utils.config import load_config
                cfg = load_config()
                caps = (
                    int(cfg.get("false_positive.response_body_max_bytes",
                                _DEFAULT_BODY_MAX_BYTES)),
                    int(cfg.get("false_positive.excerpt_max_chars",
                                _DEFAULT_EXCERPT_MAX_CHARS)),
                )
            except Exception:
                caps = (_DEFAULT_BODY_MAX_BYTES, _DEFAULT_EXCERPT_MAX_CHARS)
            self._fp_caps_cache = caps
        return caps

    def attach_response_context(
        self,
        finding: Optional[dict],
        response: object,
        payload: Optional[str] = None,
    ) -> Optional[dict]:
        """
        Attach the HTTP response context used by the false-positive filter to
        verify a finding, and return the (mutated) finding so callers can wrap
        it inline:

            results.append(self.attach_response_context(self._finding(...), resp, payload))

        This is pure evidence capture — it never changes detection logic. Keys
        added (all optional in the schema):
          response_status, response_headers (allowlisted), response_body_excerpt,
          payload_sent, and the internal _response_body_full (stripped before
          serialization by core.result_collector.strip_internal_fields).
        """
        if finding is None:
            return finding

        body_cap, excerpt_cap = self._fp_caps()

        finding["response_status"] = getattr(response, "status_code", None)

        headers = {}
        try:
            for name in _CTX_HEADERS:
                value = response.headers.get(name)
                if value is not None:
                    headers[name] = value
        except Exception:
            headers = {}
        finding["response_headers"] = headers or None

        body = None
        try:
            body = response.text
        except Exception:
            body = None
        if body is not None:
            full = body[:body_cap]
            finding["_response_body_full"] = full
            finding["response_body_excerpt"] = full[:excerpt_cap]
        else:
            finding["_response_body_full"] = None
            finding["response_body_excerpt"] = None

        if payload is not None:
            finding["payload_sent"] = payload
        elif finding.get("payload"):
            finding["payload_sent"] = finding.get("payload")

        return finding
