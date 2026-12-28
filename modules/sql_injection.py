"""
sql_injection.py — SQL Injection scanner (OWASP A03:2021 Injection).

Tests for error-based and time-based blind SQL injection in:
- HTML form fields (POST and GET)
- URL query parameters
"""
import time
from typing import List
from urllib.parse import urlparse, parse_qs

import requests
from .scanner_base import ScannerBase, fill_form, injectable_inputs


class SQLiScanner(ScannerBase):
    """
    OWASP A03:2021 — Injection (SQL Injection)

    Techniques:
    - Error-based: Inject SQL syntax and look for database error messages in response
    - Time-based blind: Inject SLEEP()/WAITFOR DELAY and measure response time
    """

    # Database error signatures for error-based detection
    ERROR_SIGNATURES = [
        "you have an error in your sql syntax",
        "warning: mysql",
        "unclosed quotation mark after the character string",
        "quoted string not properly terminated",
        "microsoft ole db provider for sql server",
        "odbc microsoft access driver",
        "ora-01756",  # Oracle
        "ora-00933",  # Oracle
        "pg::syntaxerror",  # PostgreSQL
        "psql error",
        "sqlite_error",
        "sqlite error",
        "syntax error in query expression",
        "data type mismatch in criteria expression",
        "[microsoft][odbc",
        "[mysql][odbc",
        "supplied argument is not a valid mysql",
        "mysql_fetch",
    ]
    # Generic strings such as "division by zero", "invalid use of null" and
    # "num_rows" were removed in 2.1.3: they appear in ordinary application
    # errors and produced false positives.

    # Substrings that mark a payload as time-based (run with a timing baseline).
    _TIME_MARKERS = ("sleep(", "waitfor delay", "pg_sleep", "benchmark(", "dbms_pipe.receive_message")
    MAX_PAYLOADS = 12  # per target, error-based

    # Error-based payloads
    ERROR_PAYLOADS = [
        "'",
        "''",
        "' OR '1'='1",
        "' OR 1=1--",
        "' OR 1=1#",
        "\" OR \"1\"=\"1",
        "1' ORDER BY 1--",
        "1' ORDER BY 100--",
        "'; SELECT SLEEP(0)--",
        "1 AND 1=1",
        "1 AND 1=2",
    ]

    # Time-based payloads (look for response time > threshold)
    TIME_PAYLOADS = [
        "' OR SLEEP(5)-- -",
        "1'; WAITFOR DELAY '0:0:5'--",
        "'; SELECT pg_sleep(5)--",
        "1 UNION SELECT SLEEP(5)--",
    ]

    TIME_THRESHOLD = 4.0  # seconds

    def scan(self) -> List[dict]:
        """
        Run SQLi checks. Call this after setting self.forms and self.url_params
        via the orchestrator.
        """
        return self.findings

    def scan_forms(self, forms: List[dict]) -> List[dict]:
        """Test all discovered forms for SQL injection."""
        for form in forms:
            if form.get("method", "GET").upper() == "POST":
                findings = self._test_form_post(form)
            else:
                findings = self._test_form_get(form)
            self.findings.extend(findings)
        return self.findings

    def scan_url_params(self, url_params: List[dict]) -> List[dict]:
        """Test URL query parameters for SQL injection."""
        for param_info in url_params:
            findings = self._test_url_param(param_info)
            self.findings.extend(findings)
        return self.findings

    @classmethod
    def _is_time_payload(cls, payload: str) -> bool:
        low = payload.lower()
        return any(m in low for m in cls._TIME_MARKERS)

    @property
    def _error_payloads(self) -> List[str]:
        pool = self.custom_payloads if self.custom_payloads else self.ERROR_PAYLOADS
        return [p for p in pool if not self._is_time_payload(p)]

    @property
    def _time_payloads(self) -> List[str]:
        # Time-based payloads in a loaded payload list are not sent as plain error
        # probes; they are routed here and measured against a baseline. A custom
        # list without any is respected: no built-in payload is added to it.
        if self.custom_payloads:
            return [p for p in self.custom_payloads if self._is_time_payload(p)]
        return list(self.TIME_PAYLOADS)

    def _timed(self, send) -> tuple:
        """Return (elapsed_seconds, timed_out) for one request."""
        self._pause()
        start = time.monotonic()
        try:
            resp = send()
        except requests.Timeout:
            return time.monotonic() - start, True
        except requests.RequestException:
            return 0.0, False
        # Response.elapsed excludes any wait the rate-limit guard added before
        # the request was sent; wall-clock time would count it as a SQL delay.
        return sum((r.elapsed.total_seconds() for r in [*resp.history, resp]), 0.0), False

    def _time_finding(self, kind: str, url: str, param: str, payload: str,
                      elapsed: float, baseline: float, timed_out: bool) -> dict:
        title = {"form": "SQL Injection (Time-Based Blind) in Form",
                 "param": f"SQL Injection (Time-Based Blind) in URL Parameter '{param}'"}[kind]
        f = self._finding(
            title=title,
            severity="HIGH",
            description=(f"The response took {elapsed:.1f}s after a time-delay payload, against a "
                         f"{baseline:.1f}s baseline for a harmless value in '{param}'. "
                         "This indicates blind SQL injection."),
            evidence=(f"Payload: {payload!r} -> {'timed out' if timed_out else f'{elapsed:.1f}s'} "
                      f"(baseline {baseline:.1f}s)"),
            recommendation="Use parameterized queries / prepared statements for all database queries.",
            owasp_id="A03:2021", url=url, cwe_id="CWE-89", parameter=param, payload=payload,
        )
        f["verification_status"] = "suspected"
        f["verification_reason"] = (
            f"Delay of {elapsed - baseline:.1f}s over a {baseline:.1f}s baseline; "
            "no database error signature captured")
        return f

    def _time_scan(self, url: str, param: str, kind: str, send_for) -> List[dict]:
        """Shared time-based check. ``send_for(value)`` performs one request."""
        payloads = self._time_payloads[: self.MAX_PAYLOADS]
        if not payloads:
            return []
        base_elapsed, base_timeout = self._timed(lambda: send_for("1"))
        if base_timeout:
            return []                       # slow host: a timeout proves nothing
        for payload in payloads:
            elapsed, timed_out = self._timed(lambda p=payload: send_for(p))
            if elapsed - base_elapsed >= self.TIME_THRESHOLD:
                # One slow answer can be network jitter: the delay must repeat,
                # and a harmless value must still be fast.
                again, _ = self._timed(lambda p=payload: send_for(p))
                control, control_timeout = self._timed(lambda: send_for("1"))
                if (again - base_elapsed < self.TIME_THRESHOLD or control_timeout
                        or control - base_elapsed >= self.TIME_THRESHOLD):
                    continue
                return [self._time_finding(kind, url, param, payload, elapsed,
                                           base_elapsed, timed_out)]
        return []

    def _test_form_post(self, form: dict) -> List[dict]:
        """Test a POST form for SQLi."""
        results = []
        inputs = [i for i in form.get("inputs", []) if i.get("name")]
        targets = injectable_inputs(inputs)
        if not targets:
            return results
        param_names = ", ".join(i["name"] for i in targets)

        for payload in self._error_payloads[: self.MAX_PAYLOADS]:
            data = fill_form(inputs, payload)
            try:
                resp = self.session.post(
                    form["action"], data=data, timeout=self.timeout, allow_redirects=True
                )
            except requests.RequestException:
                continue
            self._pause()
            body_lower = resp.text.lower()
            for sig in self.ERROR_SIGNATURES:
                if sig in body_lower:
                    results.append(self._finding(
                        title="SQL Injection (Error-Based) in Form",
                        severity="CRITICAL",
                        description=(
                            f"A SQL error was returned when injecting into form fields: {param_names}. "
                            f"Error-based SQL injection allows attackers to extract database content."
                        ),
                        evidence=f"Payload: {payload!r} → Response contained: '{sig}'",
                        recommendation=(
                            "Use parameterized queries / prepared statements. "
                            "Never concatenate user input into SQL strings."
                        ),
                        owasp_id="A03:2021",
                        url=form["action"],
                        cwe_id="CWE-89",
                        parameter=param_names,
                        payload=payload,
                    ))
                    self.attach_response_context(results[-1], resp, payload)
                    return results  # One finding per form is enough

        action = form["action"]
        return self._time_scan(
            action, param_names, "form",
            lambda v: self.session.post(action, data=fill_form(inputs, v),
                                        timeout=self.TIME_THRESHOLD + 3, allow_redirects=True))

    def _test_form_get(self, form: dict) -> List[dict]:
        """Test a GET form by appending params to URL."""
        results = []
        inputs = [i for i in form.get("inputs", []) if i.get("name")]
        targets = injectable_inputs(inputs)
        if not targets:
            return results
        param_names = ", ".join(i["name"] for i in targets)

        for payload in self._error_payloads[: self.MAX_PAYLOADS]:
            params = fill_form(inputs, payload)
            try:
                resp = self.session.get(
                    form["action"], params=params, timeout=self.timeout
                )
                self._pause()
                body_lower = resp.text.lower()
                for sig in self.ERROR_SIGNATURES:
                    if sig in body_lower:
                        results.append(self.attach_response_context(self._finding(
                            title="SQL Injection (Error-Based) in GET Form",
                            severity="CRITICAL",
                            description="SQL error returned from GET form submission.",
                            evidence=f"Payload: {payload!r} → Response: '{sig}'",
                            recommendation="Use parameterized queries.",
                            owasp_id="A03:2021",
                            url=form["action"],
                            cwe_id="CWE-89",
                            parameter=param_names,
                            payload=payload,
                        ), resp, payload))
                        return results
            except requests.RequestException:
                continue
        action = form["action"]
        return self._time_scan(
            action, param_names, "form",
            lambda v: self.session.get(action, params=fill_form(inputs, v),
                                       timeout=self.TIME_THRESHOLD + 3))

    def _test_url_param(self, param_info: dict) -> List[dict]:
        """Test a URL parameter for SQLi."""
        results = []
        url = param_info["url"]
        param = param_info["param_name"]
        parsed = urlparse(url)
        params = parse_qs(parsed.query, keep_blank_values=True)

        for payload in self._error_payloads[: self.MAX_PAYLOADS]:
            test_params = dict(params)
            test_params[param] = [payload]
            try:
                resp = self.session.get(
                    f"{parsed.scheme}://{parsed.netloc}{parsed.path}",
                    params={k: v[0] for k, v in test_params.items()},
                    timeout=self.timeout,
                )
                self._pause()
                for sig in self.ERROR_SIGNATURES:
                    if sig in resp.text.lower():
                        results.append(self.attach_response_context(self._finding(
                            title=f"SQL Injection (Error-Based) in URL Parameter '{param}'",
                            severity="CRITICAL",
                            description=f"SQL error returned when injecting into URL parameter '{param}'.",
                            evidence=f"Payload: {payload!r} → Response: '{sig}'",
                            recommendation="Use parameterized queries.",
                            owasp_id="A03:2021",
                            url=url,
                            cwe_id="CWE-89",
                            parameter=param,
                            payload=payload,
                        ), resp, payload))
                        return results
            except requests.RequestException:
                continue
        base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

        def send(value):
            q = {k: v[0] for k, v in params.items()}
            q[param] = value
            return self.session.get(base, params=q, timeout=self.TIME_THRESHOLD + 3)

        return self._time_scan(url, param, "param", send)
