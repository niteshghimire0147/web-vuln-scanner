"""
main.py - Web Application Vulnerability Scanner v2.1.3

Scans web applications for:
  OWASP Web Application Top 10 (2021)
  OWASP API Security Top 10 (2023)
  OWASP AI Security Top 10 (2025)

AUTHORIZED TESTING ONLY - Always obtain written permission before scanning.

Usage:
    python main.py --url http://localhost:8080 -v
    python main.py --url http://target.com --depth 2 --modules sqli,xss,headers,bac,crypto
    python main.py --url http://api.target.com --modules api,ai --json --markdown --sarif
    python main.py --url http://target.com --cookie "PHPSESSID=abc123" -o report
"""
import sys
import os
import json
import time
import secrets
import argparse
from datetime import datetime
from typing import Optional
from urllib.parse import urlparse, urlsplit

sys.path.insert(0, os.path.dirname(__file__))

import requests
from modules.crawler                import WebCrawler
from modules.header_auditor         import HeaderAuditor
from modules.sql_injection          import SQLiScanner
from modules.xss_scanner            import XSSScanner
from modules.lfi_scanner            import LfiScanner
from modules.ssti_scanner           import SstiScanner
from modules.xxe_scanner            import XxeScanner
from modules.cmdi_scanner           import CmdiScanner
from modules.nosqli_scanner         import NosqliScanner
from modules.ldap_scanner           import LdapScanner
from modules.deser_scanner          import DeserScanner
from modules.xpath_scanner          import XpathScanner
from modules.graphql_scanner        import GraphqlScanner
from modules.info_disclosure        import InfoDisclosureScanner
from modules.false_positive_filter  import FalsePositiveFilter
from modules.broken_access_control  import BrokenAccessControlScanner
from modules.cryptographic_failures import CryptographicFailuresScanner
from modules.ssrf_scanner           import SSRFScanner
from modules.broken_auth_scanner    import BrokenAuthScanner
from modules.api_scanner            import APIScanner
from modules.ai_scanner             import AIScanner
from utils.logger          import get_logger, configure_root
from utils.config          import load_config
from utils.mitre           import get_dict as mitre_get, classify as mitre_classify
from utils.payload_loader  import resolve_payloads
from core.result_collector import ResultCollector, strip_internal_fields
from core.attack_chain     import AttackChainEngine
from core.scanner_engine   import run_jobs, JobResult
from core.verification     import apply_verification_defaults, verification_counts
from core.llm_verifier      import LLMVerifyConfig, LLMVerifier
from core.delta             import compute_delta
from core.rate_limit_manager import RateLimitConfig, RateLimitManager, guard_session
from core.network_monitor    import NetworkMonitor
from modules.rate_limit_detector import RateLimitDetector
from ingest                 import import_reports, ReportIngestError
from compliance.catalog     import CatalogError, load_catalogs
from compliance.engine      import apply_compliance, resolve_framework_names
from automation             import (load_profile, AutomationRunner, ScanOutcome,
                                    run_schedule, ProfileError, ScheduleError,
                                    normalize_target)
from automation             import state as _auto_state
from automation.execution_history import worst_exit_code
from agentic.approval       import ApprovalController, ApprovalError, approve_action
from agentic.profile        import (AgenticProfile, load_agentic_profile,
                                    parse_agentic_profile,
                                    ProfileError as AgenticProfileError)
from agentic                import replay as _agentic_replay
from agentic.budget         import Budget
from agentic.coverage       import CoverageLedger
from agentic.evidence_store import EvidenceStore
from agentic.llm_client     import LLMConfig, LLMConfigError, OpenAICompatibleClient
from agentic.orchestrator   import Orchestrator, ReplayClientAdapter, replay_registry
from agentic.planner        import DEFAULT_GOAL as AGENTIC_GOAL
from agentic.tool_registry  import PHASE4_TOOLS, PHASE6_TOOLS, ToolRegistry

log = get_logger(__name__)

try:
    from colorama import Fore, Style, init as colorama_init
    colorama_init(autoreset=True)
    C_GREEN   = Fore.GREEN
    C_RED     = Fore.RED
    C_YELLOW  = Fore.YELLOW
    C_CYAN    = Fore.CYAN
    C_BOLD    = Style.BRIGHT
    C_RESET   = Style.RESET_ALL
    C_MAGENTA = Fore.MAGENTA
    C_BLUE    = Fore.BLUE
except ImportError:
    C_GREEN = C_RED = C_YELLOW = C_CYAN = C_BOLD = C_RESET = C_MAGENTA = C_BLUE = ""

VERSION = "2.1.3"
MAX_THREADS = 16
BANNER = f"""\
{C_CYAN}{C_BOLD}
  +==================================================================+
  |       Web Application Vulnerability Scanner  v{VERSION}            |
  |                                                                  |
  |  OWASP Web Top 10 (2021)  -  OWASP API Top 10 (2023)            |
  |  OWASP AI / LLM Top 10 (2025)                                   |
  |                                                                  |
  |  *** AUTHORIZED TESTING ONLY ***                                 |
  +==================================================================+
{C_RESET}"""

SEVERITY_COLORS = {
    "CRITICAL":      C_RED + C_BOLD,
    "HIGH":          C_RED,
    "MEDIUM":        C_YELLOW,
    "LOW":           C_GREEN,
    "INFORMATIONAL": C_CYAN,
}

# Severities that trigger exit code 1 per --fail-on threshold.
# "none" means the scanner always exits 0 (audit-only mode).
_FAIL_SEVERITIES: dict[str, set] = {
    "critical": {"CRITICAL"},
    "high":     {"CRITICAL", "HIGH"},
    "medium":   {"CRITICAL", "HIGH", "MEDIUM"},
    "none":     set(),
}

ALL_MODULES = [
    "headers",
    "info",
    "sqli",
    "xss",
    "bac",
    "crypto",
    "auth",
    "ssrf",
    "api",
    "ai",
    "lfi",
    "ssti",
    "xxe",
    "cmdi",
    "nosqli",
    "ldap",
    "deser",
    "xpath",
    "graphql",
]

#: Phase 25 — modules that are opt-in for ``--modules all`` (never in the default set:
#: full-site scans run them only when named, e.g. ``--modules all,ai``). The AI/LLM module
#: was a 28-minute bottleneck on a 19-module scan; see ``modules/ai_scanner.py``.
OPT_IN_MODULES = ("ai",)

#: Phase 25 — the modules that need the crawler (their endpoint-level checks are skipped
#: together with it when a ``--time-limit`` is reached before the crawl).
CRAWL_MODULES = ("sqli", "xss", "bac", "ssrf", "lfi", "ssti", "xxe", "nosqli", "ldap",
                 "deser", "xpath")

MODULE_LABELS = {
    "headers": "Security Headers (A05:2021)",
    "info":    "Information Disclosure (A05:2021)",
    "sqli":    "SQL Injection (A03:2021)",
    "xss":     "Cross-Site Scripting (A03:2021)",
    "bac":     "Broken Access Control (A01:2021)",
    "crypto":  "Cryptographic Failures (A02:2021)",
    "auth":    "Broken Authentication (A07:2021)",
    "ssrf":    "SSRF (A10:2021)",
    "api":     "API Security Top 10 (2023)",
    "ai":      "AI / LLM Top 10 (2025)",
    "lfi":     "Local File Inclusion (A01:2021)",
    "ssti":    "Server-Side Template Injection (A03:2021)",
    "xxe":     "XML External Entity Injection (A05:2021)",
    "cmdi":    "Command Injection (A03:2021)",
    "nosqli":  "NoSQL Injection (A03:2021)",
    "ldap":    "LDAP Injection (A03:2021)",
    "deser":   "Insecure Deserialization (A08:2021)",
    "xpath":   "XPath Injection (A03:2021)",
    "graphql": "GraphQL Testing (API8:2023)",
}

def _tag(findings: list, module: str) -> list:
    """Record which module produced each finding (used for grouping/dedup)."""
    for f in findings:
        f.setdefault("module", module)
    return findings


def attach_mitre(findings: list) -> None:
    """Attach MITRE ATT&CK / ATLAS context where a confident mapping exists."""
    for f in findings:
        key = mitre_classify(f)
        if key:
            data = mitre_get(key)
            if data:
                f.setdefault("mitre", data)


def post_process(findings: list, fp_config: object = None) -> tuple[list, list, dict]:
    """
    Deduplicate, CVSS-score, false-positive-verify, and correlate findings.

    Order (Phase 1): collection (dedup + CVSS) → false-positive stage →
    attack-chain correlation. The FP stage runs here, after collection and
    before correlation, so it sees the response context the modules attached.

    Args:
        fp_config: a Config-like object with ``.get()``; when provided and
                   ``false_positive.enabled`` is true, the FP verification
                   stage runs. When None (e.g. in unit tests), it is skipped.

    Returns:
        (findings sorted by CVSS desc, attack chains, summary dict)
    """
    collector = ResultCollector()
    for f in findings:
        collector.add(f, module=f.get("module", ""))
    scored = collector.all()

    filtered_out: list = []
    if fp_config is not None and fp_config.get("false_positive.enabled", True):
        fp_filter = FalsePositiveFilter(
            min_body_diff=fp_config.get("false_positive.min_body_diff_bytes", 50),
            reflection_threshold=fp_config.get("false_positive.reflection_threshold", 0.8),
        )
        scored, filtered_out = fp_filter.filter_findings(scored)

    # Verification taxonomy: guarantee every finding has an explicit status.
    apply_verification_defaults(scored)

    chains = AttackChainEngine().correlate(scored)
    summary = collector.summary()
    summary["filtered_out"] = len(filtered_out)
    summary["verification_counts"] = verification_counts(scored)
    return scored, chains, summary


def _cookie_domain(url: str) -> str:
    """Cookie-jar domain for the target host. A cookie without a domain is sent to
    every host, so an off-site redirect would leak the operator's session."""
    host = (urlparse(url or "").hostname or "").lower()
    # http.cookiejar stores dotless hosts ("localhost") under "<host>.local".
    return f"{host}.local" if host and "." not in host and ":" not in host else host


def build_session(args: argparse.Namespace) -> requests.Session:
    session = requests.Session()
    # TLS certificates are verified unless the user explicitly opts out.
    session.verify = not getattr(args, "insecure", False)
    session.headers.update({
        "User-Agent": (
            f"WebVulnScanner/{VERSION} (authorized-security-testing)"
        ),
    })
    if args.cookie:
        domain = _cookie_domain(getattr(args, "url", ""))
        for cookie in args.cookie.split(";"):
            if "=" in cookie:
                name, _, value = cookie.strip().partition("=")
                session.cookies.set(name.strip(), value.strip(), domain=domain)
    if args.header:
        for h in args.header:
            if ":" in h:
                name, _, value = h.partition(":")
                session.headers[name.strip()] = value.strip()
    if args.proxy:
        session.proxies = {"http": args.proxy, "https": args.proxy}
    return session


def _print_summary(findings: list, elapsed: float) -> None:
    counts: dict = {}
    for f in findings:
        sev = f.get("severity", "LOW")
        counts[sev] = counts.get(sev, 0) + 1

    print(file=sys.stderr)
    print(f"{C_BOLD}{'=' * 60}{C_RESET}", file=sys.stderr)
    print(f"{C_BOLD}  Scan Summary{C_RESET}", file=sys.stderr)
    print(f"{'=' * 60}", file=sys.stderr)
    print(f"  Total findings : {len(findings)}", file=sys.stderr)
    print(f"  Elapsed time   : {elapsed:.1f}s", file=sys.stderr)
    print(file=sys.stderr)
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"):
        c = counts.get(sev, 0)
        if c:
            color = SEVERITY_COLORS.get(sev, "")
            print(f"  {color}{sev:<15}{c}{C_RESET}", file=sys.stderr)
    print(f"{C_BOLD}{'=' * 60}{C_RESET}", file=sys.stderr)
    print(file=sys.stderr)


def _install_rate_limit(session: requests.Session, args: argparse.Namespace):
    """Phase 9: attach native rate-limit governance + network monitoring to the scan
    session. Returns (manager, monitor) or None when disabled. CLI flags override
    config.yaml. Guarding wraps session.request only — no module is modified and no
    extra request is ever issued for detection.

    Phase 15/2B: ``--rate-limit-disable`` (the console passes it for a target whose
    ``rate_limit_disabled`` flag the operator enabled) constructs the manager with
    ``disabled=True`` — it still counts events for the report but no longer honours
    Retry-After, backs off on 429/503 or pauses a host. The flag is announced loudly on
    stderr + the log so the choice stays auditable.
    """
    cfg = load_config()
    overrides = {
        "request_delay_seconds": getattr(args, "rate_limit_delay", None),
        "maximum_wait_seconds":  getattr(args, "rate_limit_max_wait", None),
        "maximum_events":        getattr(args, "rate_limit_max_events", None),
    }
    rl_cfg = RateLimitConfig.from_config(cfg, overrides)
    disabled = bool(getattr(args, "rate_limit_disable", False))
    if disabled:
        print("WARNING: rate limit respect disabled — this scan may cause IP bans on "
              "aggressive targets", file=sys.stderr)
        log.warning("RATE LIMIT DISABLED for this scan — per-target flag from console")
    if not rl_cfg.enabled and not disabled:
        return None
    manager  = RateLimitManager(rl_cfg, logger=log, disabled=disabled)
    monitor  = NetworkMonitor(logger=log)
    detector = RateLimitDetector()
    guard_session(session, manager, monitor, detector)
    return (manager, monitor)


def _compliance_catalog_paths(args: argparse.Namespace) -> list:
    """Catalog paths for this run (§J.5): ``--compliance-catalog``, else config.

    ``--compliance-catalog`` replaces the ``config.yaml`` ``compliance.catalog_paths``
    list entirely. A malformed config value is a :class:`CatalogError` (exit 2).
    """
    cli_paths = getattr(args, "compliance_catalog", None)
    if cli_paths:
        return [str(p).strip() for p in cli_paths if str(p).strip()]
    raw = load_config().get("compliance.catalog_paths", []) or []
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list) or any(not isinstance(p, str) or not p.strip()
                                        for p in raw):
        raise CatalogError("config.yaml: compliance.catalog_paths must be a list of paths")
    return [p.strip() for p in raw]


def _compliance_frameworks(args: argparse.Namespace) -> tuple:
    """Resolve ``--compliance`` at run start (§J.5) -> ``(framework_names, paths)``.

    Loads the catalogs (built-ins, then the operator catalogs) and resolves the
    requested names; ``all`` is every loaded framework. Raises
    :class:`CatalogError` -> exit 2 for a malformed catalog, an unknown framework
    name, or ``all`` with no catalog loaded at all.
    """
    requested = [name.strip().lower()
                 for name in str(getattr(args, "compliance", "") or "").split(",")
                 if name.strip()]
    if not requested:
        raise CatalogError("--compliance needs at least one framework name or 'all'")
    paths = _compliance_catalog_paths(args)
    catalogs = load_catalogs(paths)
    names = resolve_framework_names(requested, catalogs)
    if not names:
        raise CatalogError(
            "no compliance catalogs loaded; supply --compliance-catalog or use "
            "built-in catalogs (available from Phase 5c)")
    return names, paths


def run_scan(args: argparse.Namespace, collect: bool = False):
    print(BANNER, file=sys.stderr)
    log.info("Target : %s", args.url)
    log.info("Modules: %s", ", ".join(args.modules))
    print(file=sys.stderr)

    session      = build_session(args)
    netctx       = _install_rate_limit(session, args)
    all_findings = []
    start_time   = time.time()
    # Phase 25 — whole-scan wall-clock budget: when reached, the remaining phases are
    # skipped and the report is still written (summary.partial = true). 0 = no limit.
    time_limit = int(getattr(args, "time_limit", 0) or 0)
    deadline = (start_time + time_limit) if time_limit > 0 else None

    def _past_deadline() -> bool:
        return deadline is not None and time.time() >= deadline

    partial = False
    skipped_modules: list = []
    module_notes: dict = {}
    started_iso  = _auto_state.now_iso()
    threads      = max(1, min(int(getattr(args, "threads", 4) or 1), MAX_THREADS))

    # Options shared by every module. Each job receives its own cloned
    # session (see core.scanner_engine.clone_session) for thread safety.
    def opts(sess: requests.Session) -> dict:
        return dict(
            session=sess,
            target_url=args.url,
            verbose=args.verbose,
            timeout=args.timeout,
            delay=args.delay,
        )

    # Resolve OWASP-mapped (or -w override) payloads for injection modules
    w = getattr(args, "wordlist", None)
    _sqli_payloads = resolve_payloads(w, "sqli")
    _xss_payloads  = resolve_payloads(w, "xss")
    _ssrf_payloads = resolve_payloads(w, "ssrf")
    _lfi_payloads  = resolve_payloads(w, "lfi")
    _ssti_payloads = resolve_payloads(w, "ssti")
    _xxe_payloads  = resolve_payloads(w, "xxe")
    _cmdi_payloads = resolve_payloads(w, "cmdi")
    _nosqli_payloads  = resolve_payloads(w, "nosqli")
    _ldap_payloads    = resolve_payloads(w, "ldap")
    _deser_payloads   = resolve_payloads(w, "deser")
    _xpath_payloads   = resolve_payloads(w, "xpath")
    _graphql_payloads = resolve_payloads(w, "graphql")

    module_errors: dict = {}
    module_stats:  dict = {}

    def _on_done(res: JobResult) -> None:
        label = MODULE_LABELS.get(res.name.split(":")[0], res.name)
        if res.error:
            print(f"      {C_RED}[!] {label}: module error — {res.error}{C_RESET}",
                  file=sys.stderr)
        else:
            colour = C_RED if res.findings else C_GREEN
            print(f"      {colour}[done] {label}: {len(res.findings)} finding(s) "
                  f"in {res.elapsed:.1f}s{C_RESET}", file=sys.stderr)

    def _collect(results: list) -> None:
        for res in results:                      # job order, not completion order
            module = res.name.split(":")[0]
            all_findings.extend(_tag(res.findings, module))
            stats = module_stats.setdefault(module, {"findings": 0, "seconds": 0.0})
            stats["findings"] += len(res.findings)
            stats["seconds"]  = round(stats["seconds"] + res.elapsed, 2)
            if res.error:
                module_errors[res.name] = res.error

    # ── Phase 1: target-level modules (no crawl needed) ──────────────────────
    # Phase 25 — the AI/LLM module gets a per-module budget (see modules/ai_scanner.py):
    # it stops at the budget and reports its partial findings + a time-capped note.
    ai_state: dict = {}
    ai_budget = float(getattr(args, "ai_time_budget", 300.0) or 0)
    ai_max_requests = int(getattr(args, "ai_max_requests", 200) or 0)

    def _ai_job(s):
        scanner = AIScanner(
            **opts(s),
            time_budget=(ai_budget if ai_budget > 0 else None),
            max_requests=(ai_max_requests if ai_max_requests > 0 else None),
        )
        findings = scanner.scan()
        ai_state["time_capped"] = bool(getattr(scanner, "time_capped", False))
        ai_state["requests"] = int(getattr(scanner, "requests_made", 0))
        return findings

    passive_factories = {
        "headers": lambda s: HeaderAuditor(**opts(s)).scan(),
        "info":    lambda s: InfoDisclosureScanner(**opts(s)).scan(),
        "bac":     lambda s: BrokenAccessControlScanner(**opts(s)).scan(),
        "crypto":  lambda s: CryptographicFailuresScanner(**opts(s)).scan(),
        "auth":    lambda s: BrokenAuthScanner(**opts(s)).scan(),
        "ssrf":    lambda s: SSRFScanner(**opts(s), custom_payloads=_ssrf_payloads).scan(),
        "api":     lambda s: APIScanner(**opts(s)).scan(),
        "ai":      _ai_job,
    }
    phase1 = {m: f for m, f in passive_factories.items() if m in args.modules}
    if phase1:
        print(f"{C_CYAN}[1/3] Target-level checks: {', '.join(phase1)} "
              f"(threads={threads}){C_RESET}", file=sys.stderr)
        _collect(run_jobs(phase1, session, threads=threads, on_done=_on_done))

    if ai_state.get("time_capped"):
        note = (f"AI module time-capped after {ai_state.get('requests', 0)} request(s) "
                "— partial results returned")
        module_notes["ai"] = [note]
        print(f"      {C_YELLOW}[!] {note}{C_RESET}", file=sys.stderr)

    # ── Phase 2: crawler (feeds SQLi, XSS, BAC, SSRF; crypto reuses its URLs) ──
    forms      = []
    url_params = []
    urls       = []
    needs_crawl = any(m in args.modules for m in CRAWL_MODULES)
    if needs_crawl and _past_deadline():
        partial = True
        skipped_modules.extend(m for m in CRAWL_MODULES if m in args.modules)
        needs_crawl = False
        print(f"{C_YELLOW}[!] Time limit reached — skipping the crawler and the "
              f"endpoint-level checks ({', '.join(skipped_modules)}) — partial report"
              f"{C_RESET}", file=sys.stderr)
    if needs_crawl:
        print(f"{C_CYAN}[2/3] Crawler...{C_RESET}", file=sys.stderr)
        crawler = WebCrawler(
            base_url=args.url,
            session=session,
            max_depth=args.depth,
            max_pages=args.max_pages,
            timeout=args.timeout,
            delay=args.delay,
            verbose=args.verbose,
        )
        try:
            urls, forms = crawler.crawl()
            url_params  = crawler.extract_url_params(urls)
            print(f"      {C_GREEN}Discovered {len(urls)} URL(s), "
                  f"{len(forms)} form(s), "
                  f"{len(url_params)} URL parameter(s){C_RESET}",
                  file=sys.stderr)
        except Exception as exc:  # crawler failure must not abort the report
            module_errors["crawler"] = f"{type(exc).__name__}: {exc}"
            print(f"      {C_RED}[!] Crawler error — {exc}{C_RESET}", file=sys.stderr)

    # ── Phase 3: endpoint-level modules (use crawl results) ─────────────────
    def _sqli(s):
        sc = SQLiScanner(**opts(s), custom_payloads=_sqli_payloads)
        sc.scan_forms(forms)
        sc.scan_url_params(url_params)
        return sc.findings

    def _xss(s):
        sc = XSSScanner(**opts(s), custom_payloads=_xss_payloads)
        sc.scan_forms(forms)
        sc.scan_url_params(url_params)
        return sc.findings

    def _lfi(s):
        sc = LfiScanner(**opts(s), custom_payloads=_lfi_payloads)
        sc.scan_forms(forms)
        sc.scan_url_params(url_params)
        return sc.findings

    def _ssti(s):
        sc = SstiScanner(**opts(s), custom_payloads=_ssti_payloads)
        sc.scan_forms(forms)
        sc.scan_url_params(url_params)
        return sc.findings

    def _xxe(s):
        sc = XxeScanner(**opts(s), custom_payloads=_xxe_payloads)
        sc.scan_forms(forms)
        sc.scan_url_params(url_params)
        return sc.findings

    def _cmdi(s):
        sc = CmdiScanner(**opts(s), custom_payloads=_cmdi_payloads)
        sc.scan()                       # the target URL's own query parameters (§L.4)
        sc.scan_forms(forms)            # crawler output, when another module crawled
        sc.scan_url_params(url_params)
        return sc.findings

    def _nosqli(s):
        sc = NosqliScanner(**opts(s), custom_payloads=_nosqli_payloads)
        sc.scan()
        sc.scan_forms(forms)
        sc.scan_url_params(url_params)
        return sc.findings

    def _ldap(s):
        sc = LdapScanner(**opts(s), custom_payloads=_ldap_payloads)
        sc.scan()
        sc.scan_forms(forms)
        sc.scan_url_params(url_params)
        return sc.findings

    def _deser(s):
        sc = DeserScanner(**opts(s), custom_payloads=_deser_payloads)
        sc.scan()
        sc.scan_urls(urls)
        return sc.findings

    def _xpath(s):
        sc = XpathScanner(**opts(s), custom_payloads=_xpath_payloads)
        sc.scan()
        sc.scan_forms(forms)
        sc.scan_url_params(url_params)
        return sc.findings

    def _graphql(s):
        sc = GraphqlScanner(**opts(s), custom_payloads=_graphql_payloads)
        sc.scan()
        return sc.findings

    def _params(cls, **extra):
        def job(s):
            sc = cls(**opts(s), **extra)
            sc.scan_url_params(url_params)
            return sc.findings
        return job

    phase3 = {}
    if "sqli" in args.modules:
        phase3["sqli"] = _sqli
    if "xss" in args.modules:
        phase3["xss"] = _xss
    if "lfi" in args.modules:
        phase3["lfi"] = _lfi
    if "ssti" in args.modules:
        phase3["ssti"] = _ssti
    if "xxe" in args.modules:
        phase3["xxe"] = _xxe
    if "cmdi" in args.modules:
        phase3["cmdi"] = _cmdi
    if "nosqli" in args.modules:
        phase3["nosqli"] = _nosqli
    if "ldap" in args.modules:
        phase3["ldap"] = _ldap
    if "deser" in args.modules:
        phase3["deser"] = _deser
    if "xpath" in args.modules:
        phase3["xpath"] = _xpath
    if "graphql" in args.modules:
        phase3["graphql"] = _graphql
    if url_params:
        if "bac" in args.modules:
            phase3["bac:params"] = _params(BrokenAccessControlScanner)
        if "ssrf" in args.modules:
            phase3["ssrf:params"] = _params(SSRFScanner, custom_payloads=_ssrf_payloads)
        if "crypto" in args.modules:
            phase3["crypto:params"] = _params(CryptographicFailuresScanner)
    if phase3 and _past_deadline():
        partial = True
        skipped_modules.extend(name.split(":")[0] for name in phase3)
        print(f"{C_YELLOW}[!] Time limit reached — skipping endpoint-level checks: "
              f"{', '.join(phase3)} — partial report{C_RESET}", file=sys.stderr)
        phase3 = {}
    if phase3:
        print(f"{C_CYAN}[3/3] Endpoint-level checks: {', '.join(phase3)}{C_RESET}",
              file=sys.stderr)
        _collect(run_jobs(phase3, session, threads=threads, on_done=_on_done))

    elapsed = time.time() - start_time

    # Attach MITRE ATT&CK context
    attach_mitre(all_findings)

    # External report ingestion (Phase 7): merge imported findings so they go
    # through the same dedup / verification / chain pipeline. Imported findings
    # are already source="imported", verification_status="suspected".
    ingest_error = False
    import_paths = getattr(args, "import_report", None) or []
    if import_paths:
        try:
            imported = import_reports(import_paths)
            all_findings.extend(imported)
            print(f"  {C_CYAN}Imported       : {len(imported)} finding(s) from "
                  f"{len(import_paths)} report(s){C_RESET}", file=sys.stderr)
        except ReportIngestError as exc:
            ingest_error = True
            log.error("report ingestion failed: %s", exc)

    # Collection (dedup + CVSS) → false-positive verification → attack chains.
    # The FP stage runs inside post_process, after collection and before
    # correlation, so it consumes the response context attached by the modules.
    cfg = load_config()
    raw_count = len(all_findings)
    all_findings, chains, summary = post_process(all_findings, fp_config=cfg)
    if raw_count != len(all_findings):
        log.debug("Dedup removed %d duplicate finding(s)", raw_count - len(all_findings))

    # Strip internal (underscore-prefixed) keys before findings reach reporters.
    strip_internal_fields(all_findings)

    # Optional, operator-enabled advisory LLM review (disabled by default).
    # Adds llm_* fields only; never changes the scanner's own verification.
    llm_cfg = LLMVerifyConfig.from_config(
        cfg,
        cli_enable=getattr(args, "llm_verify", False),
        cli_promote=getattr(args, "llm_promote", False),
    )
    if llm_cfg.enabled:
        reviewed = LLMVerifier(llm_cfg, logger=log).verify(all_findings)
        if reviewed:
            mode = "advisory + PROMOTION" if llm_cfg.promote else "advisory — not authoritative"
            print(f"  {C_CYAN}LLM review     : {reviewed} finding(s) reviewed "
                  f"({mode}){C_RESET}", file=sys.stderr)

    # Agentic plane (Phase 3): the orchestrator runs after the native pipeline,
    # with the native findings as planner context. It never fails the scan —
    # provider errors and internal failures are logged and the loop stops
    # (docs/AGENTIC_DESIGN.md §0.2, §0.6, §E). With --agentic off nothing here
    # runs and the report stays byte-identical to v2.1.3.
    agentic_result = None
    if getattr(args, "agentic", False) and _past_deadline():
        partial = True
        skipped_modules.append("agentic")
        print(f"{C_YELLOW}[!] Time limit reached — skipping the agentic plane — "
              f"partial report{C_RESET}", file=sys.stderr)
    elif getattr(args, "agentic", False):
        agentic_result = _run_agentic_plane(
            args, all_findings, session,
            rate_limiter=netctx[0] if netctx is not None else None)
        if agentic_result is not None:
            all_findings = _merge_agentic_findings(all_findings, agentic_result.findings)
            if agentic_result.findings:
                _recount_summary(summary, all_findings)

    # Compliance layer (Layer 3, §J): map the final findings onto the requested
    # framework catalogs and attach compliance_refs to each finding (additive).
    # With --compliance off none of this runs, so every report stays
    # byte-identical to v2.1.3-agentic-phase4 (§J.7). Compliance does not need
    # --agentic (native-only findings map too, with an evidence_note).
    compliance_block = None
    compliance_error = False
    compliance_frameworks = list(getattr(args, "_compliance_frameworks", None) or [])
    if compliance_frameworks:
        try:
            compliance_block = apply_compliance(
                all_findings, compliance_frameworks,
                catalog_paths=list(getattr(args, "_compliance_catalog_paths", None) or []))
        except CatalogError as exc:
            compliance_error = True
            log.error("compliance mapping failed: %s", exc)
        else:
            print(f"  {C_BOLD}Compliance{C_RESET}    : "
                  f"{', '.join(compliance_block.framework_names())}", file=sys.stderr)

    _print_summary(all_findings, elapsed)
    vc = summary.get("verification_counts", {})
    if all_findings:
        print(f"  {C_BOLD}Verification{C_RESET}   : "
              f"{C_GREEN}Confirmed {vc.get('confirmed', 0)}{C_RESET} · "
              f"{C_YELLOW}Suspected {vc.get('suspected', 0)}{C_RESET} · "
              f"Unverified {vc.get('unverified', 0)}", file=sys.stderr)
    if chains:
        print(f"  {C_MAGENTA}{C_BOLD}Attack chains  : {len(chains)}{C_RESET}", file=sys.stderr)
        for c in chains:
            print(f"    - [{c['risk']}] {c['chain']}", file=sys.stderr)
        print(file=sys.stderr)
    summary["module_stats"]  = module_stats
    summary["module_errors"] = module_errors
    summary["raw_findings"]  = raw_count
    if module_notes:                     # Phase 25 — e.g. the AI module stopped at budget
        summary["module_notes"] = module_notes
    if partial:                          # Phase 25 — the report is partial, not failed
        _mark_partial(summary, time_limit, skipped_modules)
        print(f"  {C_YELLOW}Partial report : time limit {time_limit}s reached — skipped "
              f"{', '.join(dict.fromkeys(skipped_modules)) or 'none'}{C_RESET}",
              file=sys.stderr)

    # Delta vs the previous completed run for this profile+target (Phase 7).
    # Uses only the stored previous findings — no extra target requests.
    base = _compute_base(args)
    delta = None
    if getattr(args, "delta", False):
        args.json = True            # ensure a JSON reference exists for next time
        delta = _compute_delta(args, all_findings)
        dc = delta["counts"]
        print(f"  {C_BOLD}Delta{C_RESET}          : "
              f"New {dc['new']} · Resolved {dc['resolved']} · Unchanged {dc['unchanged']} · "
              f"Sev-changed {dc['severity_changed']} · Verif-changed {dc['verification_changed']}",
              file=sys.stderr)
        summary["delta_counts"] = dc

    # Agentic plane (Phase 2): the usage block and the supplementary delta are
    # added only with --agentic on — omitted entirely when off, so the report
    # stays byte-identical to v2.1.3 (docs/AGENTIC_DESIGN.md §E, §D).
    agentic_usage: Optional[dict] = None
    agentic_delta: Optional[dict] = None
    if getattr(args, "agentic", False):
        agentic_usage = (agentic_result.agentic_usage if agentic_result is not None
                         else _agentic_replay.agentic_usage_block(
                             getattr(args, "_agentic_profile", None)))
        if getattr(args, "delta", False):
            agentic_delta = _compute_agentic_delta(args, all_findings)
            if agentic_delta.get("available"):
                print(f"  {C_BOLD}Agentic delta{C_RESET}  : "
                      f"previous {agentic_delta['previous_run_id']} · "
                      f"findings {agentic_delta['findings_delta']:+d} · "
                      f"absent = {agentic_delta['absent']}", file=sys.stderr)
            else:
                print(f"  {C_BOLD}Agentic delta{C_RESET}  : {agentic_delta['reason']}",
                      file=sys.stderr)

    # Rate-limit / network diagnostics (Phase 9). Separate from findings — a timeout
    # or a server restriction is never a vulnerability. Timing is runtime diagnostics;
    # the findings/summary/chains/delta above remain deterministic.
    network = None
    if netctx is not None:
        manager, monitor = netctx
        rl_summary = manager.summary()
        network = {
            "rate_limit":        rl_summary,
            "events":            manager.events(),
            "connection_health": monitor.aggregate(),
        }
        summary["rate_limit"] = rl_summary
        if rl_summary["total_events"] or rl_summary["paused_hosts"]:
            print(f"  {C_BOLD}Rate-limit{C_RESET}     : "
                  f"{rl_summary['total_events']} event(s) · "
                  f"{C_RED}confirmed {rl_summary['confirmed_events']}{C_RESET} · "
                  f"{C_YELLOW}suspected {rl_summary['suspected_events']}{C_RESET} · "
                  f"paused {len(rl_summary['paused_hosts'])} host(s) · "
                  f"waited {rl_summary['total_wait_seconds']:.1f}s", file=sys.stderr)

    if module_errors:
        print(f"  {C_RED}Module errors  : {len(module_errors)} "
              f"({', '.join(module_errors)}){C_RESET}", file=sys.stderr)
    _write_output(all_findings, args, chains=chains, summary=summary, delta=delta,
                  base=base, network=network, agentic_usage=agentic_usage,
                  agentic_delta=agentic_delta,
                  compliance=(compliance_block.to_dict()
                              if compliance_block is not None else None))

    fail_on   = getattr(args, "fail_on", "high")
    fail_sevs = _FAIL_SEVERITIES.get(fail_on, {"CRITICAL", "HIGH"})
    if ingest_error or compliance_error:
        exit_code = 2                    # malformed import / compliance = config failure
    elif any(f.get("severity") in fail_sevs for f in _fail_on_findings(args, all_findings)):
        exit_code = 1
    else:
        exit_code = 0

    # Record this run in the automation ledger when delta/automation is in play.
    if getattr(args, "delta", False) or getattr(args, "_automation", False):
        _record_ledger(args, base, summary, exit_code, started_iso)

    if collect:
        return {"exit_code": exit_code, "base": base, "findings": all_findings,
                "summary": summary, "chains": chains, "delta": delta}
    return exit_code


# ── Automation / delta ledger helpers (Phase 7) ──────────────────────────────

def _output_dir() -> str:
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "output")


def _ledger_key(args: argparse.Namespace) -> str:
    profile = getattr(args, "_profile_name", None) or "cli"
    return f"{profile}::{normalize_target(args.url)}"


def _compute_delta(args: argparse.Namespace, findings: list) -> dict:
    out_dir = _output_dir()
    state_file = _auto_state.state_path(out_dir)
    st = _auto_state.load_state(state_file)
    prev_ref = _auto_state.previous_report_ref(st, _ledger_key(args))
    previous: list = []
    if prev_ref:
        prev_path = os.path.join(out_dir, prev_ref)
        try:
            with open(prev_path, encoding="utf-8") as fh:
                previous = json.load(fh).get("findings", [])
        except (OSError, json.JSONDecodeError):
            previous = []
    return compute_delta(findings, previous)


def _compute_agentic_delta(args: argparse.Namespace, findings: list) -> dict:
    """The agentic half of ``--delta`` (docs/AGENTIC_DESIGN.md §D).

    It reads the agentic ledger (``output/.agentic/state.json``) — a different
    file from the native automation ledger — and reports the agentic change
    separately. A finding absent from a later run is "not observed", never
    "resolved".
    """
    out_dir = _output_dir()
    state = _agentic_replay.load_state(out_dir)
    current_run = getattr(args, "_agentic_run_id", None)
    if current_run:
        # The orchestrator appends this run's own summary line before the delta is
        # computed; the delta compares against the PREVIOUS run, so skip it.
        state = dict(state, runs=[r for r in (state.get("runs") or [])
                                  if isinstance(r, dict) and r.get("run_id") != current_run])
    previous = _agentic_replay.previous_run(state, target=args.url)
    agentic = [f for f in findings if f.get("source") == "agentic"]
    current = {
        "findings_count": len(agentic),
        "verification_summary": verification_counts(agentic) if agentic else {},
    }
    return _agentic_replay.agentic_delta(previous, current)


def _record_ledger(args: argparse.Namespace, base: str, summary: dict,
                   exit_code: int, started: Optional[str] = None) -> None:
    out_dir = _output_dir()
    state_file = _auto_state.state_path(out_dir)
    st = _auto_state.load_state(state_file)
    json_path = f"{base}.json"
    try:
        report_ref = os.path.relpath(json_path, out_dir)
    except ValueError:
        report_ref = os.path.basename(json_path)
    now = _auto_state.now_iso()
    _auto_state.record_run(
        st, _ledger_key(args),
        profile=getattr(args, "_profile_name", None) or "cli",
        target=args.url, started=started or now, completed=now,
        exit_code=exit_code, report_ref=report_ref,
        findings_summary=summary.get("severity_counts", {}),
        verification_summary=summary.get("verification_counts", {}),
    )
    _auto_state.save_state(state_file, st)


def _default_output_base(target_url: str) -> str:
    hostname = urlparse(target_url).hostname or "target"
    hostname = hostname.replace(":", "_").replace("/", "_")
    ts       = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir  = os.path.join(os.path.dirname(os.path.abspath(__file__)), "output")
    os.makedirs(out_dir, exist_ok=True)
    return os.path.join(out_dir, f"scan_{hostname}_{ts}")


def _resolve_output_base(raw: str) -> str:
    """
    Resolve the -o value to an absolute base path inside output/.

    Rules:
    - Absolute path            -> use as-is (advanced override)
    - Path with a directory    -> use as-is (user chose their own folder)
    - Bare filename / no value -> always land in output/<name>
    """
    from pathlib import Path
    p = Path(raw)
    if p.is_absolute() or len(p.parts) > 1:
        p.parent.mkdir(parents=True, exist_ok=True)
        return str(p)
    out_dir = Path(os.path.dirname(os.path.abspath(__file__))) / "output"
    out_dir.mkdir(exist_ok=True)
    return str(out_dir / p)


def _compute_base(args: argparse.Namespace) -> str:
    return (_resolve_output_base(args.output) if args.output
            else _default_output_base(args.url))


def _write_output(
    findings: list,
    args: argparse.Namespace,
    chains: Optional[list] = None,
    summary: Optional[dict] = None,
    delta: Optional[dict] = None,
    base: Optional[str] = None,
    network: Optional[dict] = None,
    agentic_usage: Optional[dict] = None,
    agentic_delta: Optional[dict] = None,
    compliance: Optional[dict] = None,
) -> None:
    from reporter import JsonReporter, HtmlReporter, MarkdownReporter, SarifReporter
    base = base or _compute_base(args)
    data = {
        "target":          args.url,
        "modules":         args.modules,
        "scanner_version": VERSION,
        "timestamp":       datetime.now().isoformat(),
        "total_findings":  len(findings),
        "summary":         summary or {},
        "attack_chains":   chains or [],
        "findings":        findings,
    }
    if delta is not None:
        data["delta"] = delta
    if network is not None:
        data["network"] = network
    if agentic_usage is not None:
        data["agentic_usage"] = agentic_usage
    if agentic_delta is not None:
        data["agentic_delta"] = agentic_delta
    # Layer 3 (compliance, §J): present only with --compliance on — omitted
    # entirely when off so every report stays byte-identical (§J.7).
    if compliance is not None:
        data["compliance"] = compliance
    # HTML is always generated
    path = HtmlReporter().save(data, f"{base}.html")
    log.info("%s[+] HTML  : %s%s", C_GREEN, path, C_RESET)
    # Optional extras
    if getattr(args, "json", False):
        path = JsonReporter().save(data, f"{base}.json")
        log.info("%s[+] JSON  : %s%s", C_GREEN, path, C_RESET)
    if getattr(args, "markdown", False):
        path = MarkdownReporter().save(data, f"{base}.md")
        log.info("%s[+] MD    : %s%s", C_GREEN, path, C_RESET)
    if getattr(args, "sarif", False):
        path = SarifReporter().save(data, f"{base}.sarif")
        log.info("%s[+] SARIF : %s%s", C_GREEN, path, C_RESET)


def _config_number(cfg, key: str, default, cast, minimum):
    """A numeric config.yaml value, or *default* (with a warning) when unusable."""
    raw = cfg.get(key, default)
    try:
        value = cast(raw)
    except (TypeError, ValueError):
        value = None
    if value is None or isinstance(raw, bool) or value < minimum:
        log.warning("config.yaml: %s=%r is invalid; using %s", key, raw, default)
        return default
    return value


def enabled_modules(cfg=None, *, include_opt_in: bool = False) -> list:
    """Modules that ``--modules all`` runs: every one not switched off in config.yaml.

    Phase 25: the slow AI/LLM module is opt-in for full-site scans — it is excluded from
    ``all`` unless *include_opt_in* is True (``--modules all,ai``); naming it explicitly
    (``--modules ai,sqli``) still runs it.
    """
    cfg = cfg if cfg is not None else load_config()
    return [m for m in ALL_MODULES
            if cfg.get(f"modules.{m}", True) is not False
            and (include_opt_in or m not in OPT_IN_MODULES)]


def _mark_partial(summary: dict, time_limit: int, skipped_modules: list) -> None:
    """Phase 25 — annotate *summary* for a time-limited (partial) scan.

    The findings gathered so far stay in the report; consumers (the console) read
    ``summary.partial`` to record the scan as ``partial`` instead of a hard failure.
    """
    skipped = list(dict.fromkeys(skipped_modules))
    summary["partial"] = True
    summary["time_limit_seconds"] = int(time_limit or 0)
    summary["partial_reason"] = ("time limit reached — partial results (skipped: "
                                 + (", ".join(skipped) or "none") + ")")
    if skipped:
        summary["skipped_modules"] = skipped


def _valid_module_names(agentic: bool = False) -> list:
    """Names accepted in ``--modules``: the native modules, plus the Phase 4
    reconnaissance tools **only** with ``--agentic`` on (§I.4)."""
    return list(ALL_MODULES) + ((list(PHASE4_TOOLS) + list(PHASE6_TOOLS))
                                if agentic else [])


def _resolve_module_list(text: str, *, agentic: bool = False) -> list:
    """``--modules`` (comma-separated) -> a validated list of module names.

    Raises :class:`ValueError` for a name that is not valid for this run (the
    Phase 4 tools are agentic-only, so they are rejected with ``--agentic`` off).
    """
    names = [m.strip().lower() for m in str(text or "").split(",") if m.strip()]
    valid = _valid_module_names(agentic)
    invalid = sorted(set(names) - set(valid))
    if invalid:
        raise ValueError(f"Unknown modules: {invalid}. Valid: {valid}")
    return names


def build_parser() -> argparse.ArgumentParser:
    # config.yaml supplies the defaults; a command-line flag always wins.
    cfg       = load_config()
    depth     = _config_number(cfg, "scan.depth", 2, int, 0)
    max_pages = _config_number(cfg, "scan.max_pages", 50, int, 1)
    timeout   = _config_number(cfg, "scan.timeout", 10, int, 1)
    delay     = _config_number(cfg, "scan.delay", 0.0, float, 0)
    threads   = _config_number(cfg, "scan.threads", 4, int, 1)
    parser = argparse.ArgumentParser(
        prog="web-vuln-scanner",
        allow_abbrev=False,      # e.g. --agentic-approve must NOT abbreviate
        description=(
            "OWASP Web Top 10 (2021) - API Top 10 (2023) - AI Top 10 (2025)\n"
            "AUTHORIZED TESTING ONLY"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Modules:
  headers  Security headers             (OWASP A05:2021)
  info     Information disclosure       (OWASP A05:2021)
  sqli     SQL Injection                (OWASP A03:2021)
  xss      Cross-Site Scripting         (OWASP A03:2021)
  bac      Broken Access Control / IDOR (OWASP A01:2021)
  crypto   Cryptographic Failures       (OWASP A02:2021)
  auth     Broken Authentication / JWT  (OWASP A07:2021)
  ssrf     Server-Side Request Forgery  (OWASP A10:2021)
  api      API Security Top 10 (2023)
  ai       AI / LLM Top 10 (2025)

Examples:
  python main.py --url http://localhost:8080                              # -> output/scan_localhost_<ts>.html
  python main.py --url http://target.com -o myreport                     # -> output/myreport.html
  python main.py --url http://target.com -o myreport --json --markdown   # -> .html + .json + .md
  python main.py --url http://dvwa.local --cookie "security=low; PHPSESSID=abc"
  python main.py --url http://api.target.com --modules api,ai,ssrf
  python main.py --url http://target.com --modules all --depth 3 --max-pages 100
  python main.py --url http://target.com --proxy http://127.0.0.1:8080
        """
    )
    parser.add_argument("--url", "-u", required=False,
                        help="Target URL (required unless --automation is used)")
    parser.add_argument("--modules", default="all",
                        help=(f"Comma-separated modules. Options: {','.join(ALL_MODULES)}. "
                              "'all' (default) runs every module enabled in config.yaml "
                              "except the opt-in 'ai' module; 'all,ai' adds it; "
                              "a module named here runs even if disabled there."))
    parser.add_argument("--ai-time-budget", type=float, default=300.0,
                        dest="ai_time_budget", metavar="SECONDS",
                        help="Per-module wall-clock budget for the AI/LLM module (default: "
                             "%(default)s; 0 = no cap). At the budget the module stops and "
                             "returns its partial results with a time-capped note.")
    parser.add_argument("--ai-max-requests", type=int, default=200,
                        dest="ai_max_requests", metavar="N",
                        help="Per-module request cap for the AI/LLM module (default: "
                             "%(default)s; 0 = no cap).")
    parser.add_argument("--time-limit", type=int, default=0, dest="time_limit",
                        metavar="SECONDS",
                        help="Whole-scan wall-clock budget (default 0 = off). When reached, "
                             "the remaining phases are skipped and the report is written as "
                             "PARTIAL (summary.partial = true) with the findings gathered.")
    parser.add_argument("--depth", type=int, default=depth,
                        help="Crawler depth (default: %(default)s)")
    parser.add_argument("--max-pages", type=int, default=max_pages, dest="max_pages",
                        help="Maximum pages to crawl (default: %(default)s)")
    parser.add_argument("--timeout", type=int, default=timeout,
                        help="HTTP timeout in seconds (default: %(default)s)")
    parser.add_argument("--delay", type=float, default=delay,
                        help="Delay between requests in seconds (default: %(default)s)")
    parser.add_argument("--cookie",
                        help="Session cookies (e.g. 'PHPSESSID=abc; role=admin')")
    parser.add_argument("--header", action="append", metavar="NAME:VALUE",
                        help="Extra HTTP header (repeatable)")
    parser.add_argument("--proxy",
                        help="HTTP/HTTPS proxy URL (e.g. http://127.0.0.1:8080)")
    parser.add_argument("--threads", type=int, default=threads,
                        help=("Maximum modules run concurrently (default: %(default)s, "
                              f"max: {MAX_THREADS}; 1 = sequential). Each module's "
                              "own requests stay sequential and honour --delay."))
    parser.add_argument("--llm-verify", action="store_true", default=False, dest="llm_verify",
                        help=("Enable the optional advisory LLM review of findings "
                              "(off by default; also needs llm_verify.base_url and the "
                              "API-key env var). Sends redacted finding evidence to a "
                              "user-configured provider; never changes scanner verdicts."))
    parser.add_argument("--llm-promote", action="store_true", default=False, dest="llm_promote",
                        help=("Opt-in: allow a high-confidence LLM verdict (>=0.7) to change the "
                              "authoritative verification_status (true_positive->confirmed, "
                              "false_positive->flagged). Implies --llm-verify. Off by default; "
                              "the prior status is recorded for audit."))
    parser.add_argument("-k", "--insecure", action="store_true", default=False,
                        help=("Disable TLS certificate verification (e.g. for a "
                              "local lab with a self-signed certificate). "
                              "Off by default."))
    parser.add_argument(
        "-o", "--output",
        metavar="NAME",
        help=(
            "Report base name, saved inside output/ (default: scan_<host>_<ts>). "
            "Use a bare name like 'myreport' -> output/myreport.html. "
            "Absolute or relative paths with directories are used as-is."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Also save a JSON report alongside the HTML (output/<name>.json).",
    )
    parser.add_argument(
        "--markdown",
        action="store_true",
        default=False,
        help="Also save a Markdown report alongside the HTML (output/<name>.md).",
    )
    parser.add_argument(
        "--sarif",
        action="store_true",
        default=False,
        help="Also save a SARIF 2.1.0 report (output/<name>.sarif) for GitHub Code Scanning / IDEs.",
    )
    parser.add_argument(
        "--import-report", action="append", default=None, dest="import_report",
        metavar="PATH",
        help=("Merge findings from an external report (SARIF 2.1.0 or AWPTF native JSON). "
              "Repeatable. Imported findings are marked source=imported / suspected and are "
              "never auto-confirmed."),
    )
    parser.add_argument(
        "--compliance", default=None, metavar="NAMES",
        help=("Map findings onto compliance framework controls (Layer 3; "
              "docs/AGENTIC_DESIGN.md §J). Comma-separated framework names, or "
              "'all' for every loaded catalog. Unknown name, malformed catalog, "
              "or 'all' with no catalog = exit 2. Off by default; does not "
              "require --agentic. Not legal advice."),
    )
    parser.add_argument(
        "--compliance-catalog", action="append", default=None,
        metavar="PATH", dest="compliance_catalog",
        help=("Load an operator compliance catalog (data-only YAML/JSON; §J.2). "
              "Repeatable; replaces the config.yaml compliance.catalog_paths list "
              "and any catalog with the same framework slug."),
    )
    parser.add_argument(
        "--delta", action="store_true", default=False,
        help=("Compare this run against the previous completed run for the same target/profile "
              "(uses the automation state ledger; makes no extra target requests)."),
    )
    parser.add_argument(
        "--automation", metavar="PROFILE.yaml", default=None,
        help="Run a declarative automation profile (data-only; explicit authorization + scope).",
    )
    parser.add_argument(
        "--schedule", metavar="INTERVAL", default=None,
        help="With --automation: run on an interval (e.g. 15m, 1h, 24h). Requires --schedule-max-runs.",
    )
    parser.add_argument(
        "--schedule-max-runs", type=int, default=None, dest="schedule_max_runs",
        metavar="N",
        help="Mandatory hard cap on scheduled runs when --schedule is used.",
    )
    parser.add_argument(
        "--rate-limit-delay", type=float, default=None, dest="rate_limit_delay",
        metavar="SECONDS",
        help=("Polite fixed delay (seconds) before each request per host, overriding "
              "config.yaml (default from config; 0 = off). Respects observed server "
              "restrictions; does NOT rotate IP/MAC/proxy."),
    )
    parser.add_argument(
        "--rate-limit-max-wait", type=float, default=None, dest="rate_limit_max_wait",
        metavar="SECONDS",
        help=("Maximum single wait (seconds) honoured before the host is paused for an "
              "authorized resume instead of waiting longer (overrides config)."),
    )
    parser.add_argument(
        "--rate-limit-max-events", type=int, default=None, dest="rate_limit_max_events",
        metavar="N",
        help="Maximum rate-limit events recorded in the report ledger (overrides config).",
    )
    parser.add_argument(
        "--rate-limit-disable", action="store_true", default=False,
        dest="rate_limit_disable",
        help=("Per-target flag from the console: disable rate-limit respect for this scan "
              "(no Retry-After wait, no 429/503 backoff, no host pause — events are still "
              "counted for the report). Use only on targets you own."),
    )
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Verbose output")
    parser.add_argument("--fail-on",
                        choices=["critical", "high", "medium", "none"],
                        default="high",
                        dest="fail_on",
                        help=(
                            "Exit code 1 threshold (default: high). "
                            "Use 'none' to always exit 0 — suitable for "
                            "audit-only CI steps where findings are reported "
                            "but the pipeline must not be blocked."
                        ))
    parser.add_argument(
        "-w", "--wordlist",
        default=None,
        metavar="PATH_OR_STRING",
        help=(
            "Custom payload source. Accepts: a .txt file path, a directory "
            "(loads all *.txt inside), or a literal payload string. "
            "Overrides OWASP-mapped defaults in data/ for all active modules. "
            "Omit to use built-in data/<module>.txt files automatically."
        ),
    )
    # ── Agentic exploration plane (Layer 2) — off by default ─────────────────
    # See docs/AGENTIC_DESIGN.md. Phase 1 wires the opt-in flags and the two
    # run-start guards; the orchestrator is added in Phase 3.
    parser.add_argument("--agentic", action="store_true", default=False,
                        help="Enable the agentic exploration plane (Layer 2). "
                             "Off by default; existing behaviour is unchanged.")
    parser.add_argument("--agentic-interactive", action="store_true",
                        default=False, dest="agentic_interactive",
                        help="Prompt on stderr before each state-changing agentic "
                             "action (timeout = deny). Without it, state-changing "
                             "actions are denied. Not allowed with --schedule.")
    parser.add_argument("--fail-on-include",
                        choices=["native", "agentic", "both"],
                        default="native", dest="fail_on_include",
                        help="Which findings count toward --fail-on "
                             "(default: native). 'agentic'/'both' require --agentic.")
    parser.add_argument("--agentic-profile", metavar="PATH", default=None,
                        dest="agentic_profile",
                        help="Declarative agentic profile (data-only YAML; same "
                             "validation as an automation profile). Requires --agentic.")
    parser.add_argument("--agentic-max-steps", metavar="N", type=int, default=None,
                        dest="agentic_max_steps",
                        help="Override the agentic max_steps budget cap. "
                             "Requires --agentic.")
    parser.add_argument("--agentic-replay", metavar="RUN_ID", default=None,
                        dest="agentic_replay",
                        help="Replay a recorded run (recorded LLM responses and "
                             "approval decisions only; no target requests). "
                             "Requires --agentic.")
    parser.add_argument("--agentic-approve-action", nargs=2, default=None,
                        metavar=("ACTION_ID", "RUN_ID"),
                        dest="agentic_approve_action",
                        help="Approve ONE exact pending action_id in RUN_ID's queue "
                             "and exit. Per-action only: no patterns, no wildcards, "
                             "no host/path globs.")
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {VERSION}")
    return parser


# Flags that only make sense with the agentic plane enabled (§E).
_AGENTIC_ONLY_FLAGS = (
    ("agentic_profile", "--agentic-profile"),
    ("agentic_max_steps", "--agentic-max-steps"),
    ("agentic_replay", "--agentic-replay"),
)


def _agentic_guard(args: argparse.Namespace) -> int:
    """Run-start validation for agentic opt-in flags.

    Returns 2 if an invalid combination is requested (configuration error),
    else 0. See docs/AGENTIC_DESIGN.md §C, §E and §H.2.
    """
    if getattr(args, "fail_on_include", "native") in ("agentic", "both") \
            and not getattr(args, "agentic", False):
        log.error("--fail-on-include %s requires --agentic", args.fail_on_include)
        return 2
    if getattr(args, "agentic_interactive", False) and getattr(args, "schedule", None) is not None:
        log.error("--agentic-interactive cannot be combined with --schedule")
        return 2
    for attr, flag in _AGENTIC_ONLY_FLAGS:
        if getattr(args, attr, None) is not None and not getattr(args, "agentic", False):
            log.error("%s requires --agentic", flag)
            return 2
    max_steps = getattr(args, "agentic_max_steps", None)
    if max_steps is not None and int(max_steps) < 1:
        log.error("--agentic-max-steps must be >= 1")
        return 2
    return 0


def _agentic_profile(args: argparse.Namespace) -> AgenticProfile:
    """The effective agentic profile for this run.

    Precedence: CLI flags > ``--agentic-profile`` > the ``config.yaml``
    ``agentic:`` block > schema defaults. A ``--agentic-profile`` file is the
    whole profile and wins; without it the effective profile is built from the
    ``agentic:`` block of config.yaml. ``--agentic-max-steps`` overrides the
    budget cap last. Raises :class:`agentic.profile.ProfileError` for a
    malformed or unsafe profile (the caller maps that to exit code 2).
    See docs/AGENTIC_DESIGN.md §E and §H.3.
    """
    if getattr(args, "agentic_profile", None):
        profile = load_agentic_profile(args.agentic_profile)
    else:
        block = load_config().get("agentic", None)
        profile = parse_agentic_profile(block if isinstance(block, dict) else {})
    max_steps = getattr(args, "agentic_max_steps", None)
    if max_steps is not None:
        profile.max_steps = int(max_steps)
    return profile


def _agentic_llm_config(args: argparse.Namespace) -> LLMConfig:
    """Validate the LLM provider config at run start (docs §F.2).

    ``base_url`` and ``model`` must be configured and the API key environment
    variable must be set: a live ``--agentic`` run fails with exit code 2 before
    any target request rather than mid-run. Raises
    :class:`agentic.llm_client.LLMConfigError` otherwise.
    """
    profile = getattr(args, "_agentic_profile", None) or AgenticProfile()
    config = LLMConfig.from_profile(profile)
    if not str(os.environ.get(config.api_key_env, "") or "").strip():
        raise LLMConfigError(
            f"missing API key: set the {config.api_key_env} environment variable "
            "(the key is read from the environment only)")
    return config


# ── Agentic plane (Phase 3): CLI wiring for the orchestrator ─────────────────

def _agentic_run_id() -> str:
    """A run id for this orchestrator run: ``run-<UTC stamp>-<6 hex>``."""
    return "run-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + secrets.token_hex(3)


def _agentic_modules(args: argparse.Namespace) -> list:
    """The enabled module set for the run's tool registry (§E)."""
    raw = getattr(args, "modules", None)
    if isinstance(raw, list):
        return list(raw)
    text = str(raw or "").strip().lower()
    if not text or text == "all":
        return enabled_modules()
    return [m.strip().lower() for m in text.split(",") if m.strip()]


def _agentic_tool_options(profile: AgenticProfile) -> dict:
    """Profile options for the Phase 4 / Phase 6 tools (§I.4, §I.6, §K.6)."""
    return {
        "nmap_path": profile.nmap_path,
        "subfinder_path": profile.subfinder_path,
        "vuln_db_path": profile.vuln_db_path,
        "subdomain_cap": profile.subdomain_cap,
        "subdomain_dns_fallback": profile.subdomain_dns_fallback,
        # Phase 6 browser tool options (§K.6).
        "browser_timeout": profile.browser_timeout,
        "browser_page_timeout": profile.browser_page_timeout,
        "browser_networkidle_timeout": profile.browser_networkidle_timeout,
        "browser_js_bundle_cap": profile.browser_js_bundle_cap,
        "browser_network_cap": profile.browser_network_cap,
    }


def _agentic_registry(args: argparse.Namespace) -> ToolRegistry:
    """The agentic tool registry: the enabled modules **plus** any enabled
    Phase 4 / Phase 6 tool (§E, §I.4, §K.1).

    The four Phase 4 tools (``nmap``, ``subdomains``, ``server_analysis``,
    ``vuln_lookup``) and the Phase 6 read-only ``browser`` tool are agentic-only:
    they are accepted here only because this registry is built for an agentic
    run, and only when named in the run's enabled module set (``--modules``).
    Their options come from the effective profile (``nmap_path``,
    ``subfinder_path``, ``vuln_db_path``, ``subdomain_cap``,
    ``subdomain_dns_fallback``, and the five ``browser_*`` keys).
    """
    profile = getattr(args, "_agentic_profile", None) or AgenticProfile()
    return ToolRegistry(_agentic_modules(args), agentic_tools=True,
                        tool_options=_agentic_tool_options(profile))


def _agentic_scope(args: argparse.Namespace) -> list:
    """The authorised scope for a live agentic run (docs §E, §F.1).

    CLI ``--agentic --url`` -> the URL's origin only, same-origin; an automation
    profile -> its ``authorization.scope`` list, which the agentic plane cannot
    widen.
    """
    explicit = getattr(args, "_agentic_scope", None)
    if explicit:
        return [str(entry) for entry in explicit]
    if getattr(args, "automation", None):
        scope = _agentic_replay_scope(args)
        if scope:
            return scope
    parts = urlsplit(str(getattr(args, "url", "") or ""))
    if parts.scheme and parts.netloc:
        return [f"{parts.scheme.lower()}://{parts.netloc}"]
    return []


def _agentic_evidence_summary(findings: list) -> dict:
    """What the planner sees of the native scan: counts, modules and titles.

    Titles are target-derived text and are treated as untrusted data by the
    planner prompt (they are wrapped in the TARGET DATA block).
    """
    titles = []
    for finding in findings[:40]:
        title = str(finding.get("title") or "").strip()
        if title:
            titles.append(title[:200])
    return {
        "source": "native_scan",
        "findings_total": len(findings),
        "titles": titles,
        "verification_counts": verification_counts(findings) if findings else {},
    }


def _run_agentic_plane(args: argparse.Namespace, native_findings: list, session,
                       rate_limiter=None, registry=None, output_dir=None):
    """Run the agentic loop after the native scan (docs §0.2, §0.6, §E).

    Uses the same rate-limit-guarded session as the native scan. Returns the
    :class:`agentic.orchestrator.OrchestratorResult`, or ``None`` when the
    agentic run could not start — the native report is written either way.
    """
    profile = getattr(args, "_agentic_profile", None) or AgenticProfile()
    llm_config = getattr(args, "_agentic_llm_config", None) or LLMConfig.from_profile(profile)
    out_dir = output_dir or _output_dir()
    run_id = getattr(args, "_agentic_run_id", None) or _agentic_run_id()
    args._agentic_run_id = run_id
    interactive = bool(getattr(args, "agentic_interactive", False))
    try:
        orchestrator = Orchestrator(
            run_id=run_id, goal=AGENTIC_GOAL, target=str(getattr(args, "url", "") or ""),
            scope=_agentic_scope(args),
            registry=registry if registry is not None else _agentic_registry(args),
            budget=Budget.from_profile(profile),
            llm_client=OpenAICompatibleClient(llm_config),
            profile=profile,
            evidence_store=EvidenceStore(
                run_id, output_dir=out_dir, max_total_bytes=profile.evidence_max_bytes,
                retention_days=profile.evidence_retention_days),
            approval_gate=ApprovalController(run_id, interactive=interactive,
                                            output_dir=out_dir),
            coverage=CoverageLedger(run_id, output_dir=out_dir,
                                    retention_days=profile.evidence_retention_days),
            session=session, rate_limiter=rate_limiter, output_dir=out_dir,
            evidence_summary=_agentic_evidence_summary(native_findings),
            interactive=interactive, verbose=bool(getattr(args, "verbose", False)),
            delay=float(getattr(args, "delay", 0.0) or 0.0))
    except Exception as exc:                    # the native report is written regardless
        log.error("agentic plane could not start: %s: %s", type(exc).__name__, exc)
        return None
    result = orchestrator.run()
    _print_agentic_run(result)
    return result


def _print_agentic_run(result) -> None:
    """One stderr summary line for the agentic run, plus any recorded errors."""
    usage = result.agentic_usage
    summary = result.findings_summary
    cost = usage.get("estimated_cost")
    cost_text = f"${cost:.6f}" if isinstance(cost, (int, float)) else "n/a"
    print(f"  {C_BOLD}Agentic run{C_RESET}    : {result.run_id} · stop {result.stop_reason} · "
          f"{summary.get('admitted', 0)} admitted / {summary.get('dropped', 0)} dropped · "
          f"{usage.get('llm_calls', 0)} LLM call(s) · "
          f"{usage.get('total_tokens', 0)} tokens · cost {cost_text}", file=sys.stderr)
    for error in result.errors:
        print(f"      {C_YELLOW}agentic: {error}{C_RESET}", file=sys.stderr)


def _merge_agentic_findings(native_findings: list, agentic_findings: list) -> list:
    """Merge admitted agentic findings into the finding set (docs §D).

    Agentic and native findings dedup by the existing
    ``(type, normalised_url, parameter)`` fingerprint and the **native finding
    wins** on collision: an agentic duplicate never replaces native evidence.
    New agentic findings are normalised and CVSS-scored by the same collector
    the native pipeline uses; the merged report is ordered by fingerprint.
    """
    from core.result_collector import _fingerprint
    taken = {f.get("fp") or _fingerprint(f) for f in native_findings}
    merged = list(native_findings)
    if agentic_findings:
        collector = ResultCollector()
        for finding in agentic_findings:
            collector.add(finding, module=finding.get("module", ""))
        added = []
        for finding in collector.all():
            fp = finding.get("fp") or _fingerprint(finding)
            if fp in taken:
                continue                        # native evidence wins on collision (§D)
            taken.add(fp)
            added.append(finding)
        # The native pass stripped its internal (``_``-prefixed) keys before the
        # agentic merge; do the same for the agentic side so no captured body
        # excerpt ever reaches a report.
        strip_internal_fields(added)
        merged.extend(added)
    merged.sort(key=lambda f: str(f.get("fp") or ""))
    return merged


def _recount_summary(summary: dict, findings: list) -> None:
    """Refresh the finding-dependent summary fields after an agentic merge."""
    severity: dict = {}
    modules: dict = {}
    scores: list = []
    for finding in findings:
        sev = finding.get("severity", "")
        severity[sev] = severity.get(sev, 0) + 1
        module = finding.get("module", "")
        if module:
            modules[module] = modules.get(module, 0) + 1
        score = (finding.get("cvss") or {}).get("cvss_score")
        if score is not None:
            scores.append(score)
    summary["total_findings"] = len(findings)
    summary["severity_counts"] = severity
    summary["module_counts"] = modules
    summary["max_cvss"] = max(scores, default=0.0)
    summary["avg_cvss"] = round(sum(scores) / len(scores), 2) if scores else 0.0
    summary["verification_counts"] = verification_counts(findings)


def _fail_on_findings(args: argparse.Namespace, findings: list) -> list:
    """The findings that count toward ``--fail-on`` (docs §C).

    * ``native`` (default): native / imported findings only — an agentic finding
      never counts;
    * ``agentic``: only agentic findings promoted to ``confirmed`` by the
      existing verification pipeline;
    * ``both``: native findings plus confirmed agentic findings.
    """
    include = getattr(args, "fail_on_include", "native") or "native"
    counting = []
    for finding in findings:
        if finding.get("source") != "agentic":
            if include in ("native", "both"):
                counting.append(finding)
        elif include in ("agentic", "both") and finding.get("verification_status") == "confirmed":
            counting.append(finding)
    return counting



def run_agentic_approve_action(args: argparse.Namespace) -> int:
    """``--agentic-approve-action <action_id> <run_id>``: out-of-band approval.

    No scan and no target request: records the approval for exactly one action
    id in that run's queue (never a pattern) and exits 0, or 2 when refused.
    """
    action_id, run_id = args.agentic_approve_action
    try:
        entry = approve_action(action_id, run_id, output_dir=_output_dir())
    except (ApprovalError, ValueError) as exc:
        log.error("agentic approval rejected: %s", exc)
        return 2
    log.info("approved agentic action %s in run %s", entry.get("action_id"), run_id)
    return 0


def _agentic_replay_scope(args: argparse.Namespace) -> list:
    """The CURRENT scope a replay is validated against: profile scope or --url."""
    if getattr(args, "automation", None):
        try:
            profile = load_profile(args.automation, valid_modules=set(ALL_MODULES))
        except ProfileError as exc:
            log.error("automation profile rejected: %s", exc)
            return []
        return list(profile.scope)
    url = getattr(args, "url", None)
    return [url] if url else []


def run_agentic_replay(args: argparse.Namespace) -> int:
    """``--agentic-replay <run_id>``: replay a recorded run (docs §E).

    Reuses the recorded planner/evaluator exchanges (``ReplayLLMClient``), the
    recorded approval decisions (``ReplayApprovalGate``) and the recorded
    tool-call outcomes (``replay_registry``): no provider call and no request to
    the target. The scope is revalidated against the CURRENT scope (``--url`` or
    the automation profile) and a mismatch refuses the replay (exit 2). The
    recorded run record, state ledger and approval queue are not written to.
    Exit 0 when the replay completes.
    """
    out_dir = _output_dir()
    try:
        ready = _agentic_replay.replay(args.agentic_replay, _agentic_replay_scope(args),
                                       output_dir=out_dir)
    except _agentic_replay.ReplayError as exc:
        log.error("%s", exc)
        return 2
    profile = getattr(args, "_agentic_profile", None) or AgenticProfile()
    recorded_plan = ready.record.plan if isinstance(ready.record.plan, dict) else {}
    recorded_seed = recorded_plan.get("seed")
    seed = recorded_seed if isinstance(recorded_seed, int) and not isinstance(recorded_seed, bool) else 0
    goal = str(recorded_plan.get("goal") or AGENTIC_GOAL)
    try:
        orchestrator = Orchestrator(
            run_id=ready.run_id, goal=goal, target=ready.record.target, seed=seed,
            scope=list(ready.record.scope),
            registry=replay_registry(_agentic_registry(args), ready.record),
            budget=Budget.from_profile(profile),
            llm_client=ReplayClientAdapter(ready.llm_client),
            approval_gate=ready.gate, profile=profile, evidence_store=None,
            coverage=None, output_dir=out_dir, persist=False,
            verbose=bool(getattr(args, "verbose", False)),
            delay=float(getattr(args, "delay", 0.0) or 0.0))
    except (ValueError, KeyError) as exc:
        log.error("replay refused: %s", exc)
        return 2
    result = orchestrator.run()
    summary = ready.summary()
    print(f"  {C_BOLD}Agentic replay{C_RESET} : run {summary['run_id']} · "
          f"{len(result.record.tool_calls)} tool call(s) · "
          f"{summary['llm_exchanges']} LLM exchange(s) · "
          f"{summary['approvals']} approval(s) · "
          f"stop {result.stop_reason or summary['stop_reason'] or 'none'}", file=sys.stderr)
    for error in result.errors:
        print(f"      {C_YELLOW}agentic replay: {error}{C_RESET}", file=sys.stderr)
    return 0


def main() -> int:
    parser = build_parser()
    args   = parser.parse_args()
    configure_root(verbose=args.verbose)

    # Agentic opt-in guards fire at run start, before any scan or automation.
    rc = _agentic_guard(args)
    if rc:
        return rc

    # Compliance layer (Layer 3, §J.5): catalogs are loaded and the requested
    # frameworks resolved at run start, before any target request. A malformed
    # catalog, an unknown framework or "--compliance all" with no catalog loaded
    # is a configuration error (exit 2).
    if getattr(args, "compliance", None):
        try:
            args._compliance_frameworks, args._compliance_catalog_paths = \
                _compliance_frameworks(args)
        except CatalogError as exc:
            log.error("compliance configuration rejected: %s", exc)
            return 2
    elif getattr(args, "compliance_catalog", None):
        log.warning("--compliance-catalog has no effect without --compliance")

    # Out-of-band approval: one helper action, no scan and no target request.
    if args.agentic_approve_action:
        return run_agentic_approve_action(args)

    if args.insecure:
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        log.warning("TLS certificate verification is DISABLED (--insecure)")

    # The agentic profile is validated at run start (data-only; §E, §H.3).
    if args.agentic:
        try:
            args._agentic_profile = _agentic_profile(args)
        except AgenticProfileError as exc:
            log.error("agentic profile rejected: %s", exc)
            return 2
        if args.agentic_replay:
            return run_agentic_replay(args)
        # Live run: the LLM provider config and the API key are validated at run
        # start, before any target request (docs/AGENTIC_DESIGN.md §F.2). A
        # replay makes no provider call, so it needs no key.
        try:
            args._agentic_llm_config = _agentic_llm_config(args)
        except LLMConfigError as exc:
            log.error("agentic LLM configuration rejected: %s", exc)
            return 2

    # Automation mode: the profile supplies the target/modules/etc.
    if args.automation:
        return run_automation(args)

    if not args.url:
        parser.error("--url is required (unless --automation is used)")

    raw_modules = str(args.modules or "").strip().lower()
    if raw_modules == "all" or raw_modules.startswith("all,"):
        # Phase 25 — 'all' = every enabled module except the opt-in AI/LLM module;
        # 'all,ai' adds it back (any name after 'all,' is forced in even if config disables it).
        extra = [m.strip() for m in raw_modules.split(",")[1:] if m.strip()]
        unknown = [m for m in extra if m not in ALL_MODULES]
        if unknown:
            log.error("unknown module(s): %s", ", ".join(unknown))
            return 2
        chosen = enabled_modules(include_opt_in=bool(extra))
        for name in extra:
            if name not in chosen:
                chosen.append(name)
        args.modules = chosen
        if not args.modules:
            log.error("Every module is disabled in config.yaml")
            return 2
    else:
        try:
            args.modules = _resolve_module_list(
                args.modules, agentic=bool(getattr(args, "agentic", False)))
        except ValueError as exc:
            log.error("%s", exc)
            return 2                        # configuration error, not "findings"

    return run_scan(args)


def _profile_scan_fn(args: argparse.Namespace):
    """Build a scan function that runs one profile through the real pipeline."""
    def scan_fn(profile) -> ScanOutcome:
        ns = argparse.Namespace(**vars(args))
        sa = profile.scan_args()
        ns.url = sa["url"]
        ns.modules = sa["modules"]
        ns.threads = sa["threads"]
        ns.delay = sa["delay"]
        ns.max_pages = sa["max_pages"]
        ns.fail_on = sa["fail_on"]
        ns.json = sa["json"] or ns.json
        ns.markdown = sa["markdown"] or ns.markdown
        ns.sarif = sa["sarif"] or ns.sarif
        ns.automation = None
        ns._automation = True
        ns._profile_name = profile.name
        ns._agentic_scope = list(profile.scope)
        res = run_scan(ns, collect=True)
        return ScanOutcome(exit_code=res["exit_code"], report_ref=res["base"],
                           findings=res["findings"], summary=res["summary"])
    return scan_fn


def run_automation(args: argparse.Namespace) -> int:
    """Run a declarative automation profile, optionally on a bounded schedule."""
    try:
        profile = load_profile(args.automation, valid_modules=set(ALL_MODULES))
    except ProfileError as exc:
        log.error("automation profile rejected: %s", exc)
        return 2

    out_dir = _output_dir()
    state_file = _auto_state.state_path(out_dir)
    runner = AutomationRunner(profile, _profile_scan_fn(args), state_file, logger=log)

    log.info("Automation profile: %s  target: %s", profile.name, profile.target)

    if args.schedule is not None:
        if args.schedule_max_runs is None:
            log.error("--schedule requires --schedule-max-runs")
            return 2
        try:
            outcomes = run_schedule(runner, args.schedule, args.schedule_max_runs, logger=log)
        except ScheduleError as exc:
            log.error("invalid schedule: %s", exc)
            return 2
        if not outcomes:
            return 2
        return worst_exit_code([o.exit_code for o in outcomes])

    try:
        outcome = runner.run_once()
    except ProfileError as exc:
        log.error("automation run refused: %s", exc)
        return 2
    return outcome.exit_code


if __name__ == "__main__":
    sys.exit(main())
