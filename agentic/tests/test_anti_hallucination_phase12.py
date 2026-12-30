"""Phase 12 gate tests — the ``nosqli``, ``ldap``, ``deser``, ``xpath`` and ``graphql``
extractors and the SQLi / SSTI proof extensions (§M.5–§M.7).

Deterministic claim parsing over the finding's ``evidence`` line, verified against
the stored evidence entry; ``suspected`` at most; a mocked "confirmed" verdict
cannot admit an unsupported finding; the gate still imports no LLM client.
"""
import ast
import inspect
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from agentic import anti_hallucination as gate
from agentic.anti_hallucination import SUSPECTED, UNVERIFIED, admit, finding_class
from agentic.evidence_store import EvidenceStore

RUN = "run-p12"
NOSQLI_URL = "http://x.test/items?q=1"
LDAP_URL = "http://x.test/dir?uid=1"
DESER_URL = "http://x.test/api/import"
XPATH_URL = "http://x.test/books?title=1"
GQL_URL = "http://x.test/graphql"
SQLI_URL = "http://x.test/item?id=1"
SSTI_URL = "http://x.test/render?q=1"

NOSQLI_ERR = f"nosqli: {NOSQLI_URL} param q marker Cast to ObjectId"
NOSQLI_TIME = f"nosqli: {NOSQLI_URL} param q time ' || sleep(5000) || ' delay 4.20"
NOSQLI_BOOL = (f"nosqli: {NOSQLI_URL} param q boolean contrast "
               '{"$ne": "__awptf_probe__"} {"$eq": "__awptf_probe__"}')
LDAP_CLAIM = f"ldap: {LDAP_URL} param uid engine openldap marker ldap_search:"
DESER_JAVA = f"deser: {DESER_URL} engine java marker java.io.InvalidClassException"
DESER_PICKLE = f"deser: {DESER_URL} engine pickle marker _pickle.UnpicklingError"
XPATH_CLAIM = f"xpath: {XPATH_URL} param title marker Invalid XPath"
GQL_INTRO = f"graphql: {GQL_URL} introspection types 7"
GQL_DEPTH = f"graphql: {GQL_URL} depth 10"
GQL_ALIAS = f"graphql: {GQL_URL} alias count 100"
GQL_BATCH = f"graphql: {GQL_URL} batch size 3"
GQL_ERR = f"graphql: {GQL_URL} error disclosure traceback"
SSTI_CLAIM = f"ssti: {SSTI_URL} param q expr {{{{7*7}}}} result 49"
SSTI_BODY = "Config {DEBUG: [REDACTED], SECRET_KEY: [REDACTED]}"

MOCKED_CONFIRMED = {"llm_verdict": "confirmed", "llm_confidence": 1.0,
                    "verification_status": "confirmed", "confirmed_by": "evaluator"}


def _store(tmp_path):
    return EvidenceStore(RUN, output_dir=str(tmp_path))


def _entry(store, body, *, url=GQL_URL, request_body=None, status=200):
    return store.record(step=1, method="GET", url=url, response_status=status,
                        response_body=body, request_body=request_body)


def _finding(module, url, evidence, ref, **extra):
    finding = {"title": f"{module} finding", "url": url, "severity": "HIGH",
               "module": module, "evidence": evidence, "evidence_ref": ref}
    finding.update(extra)
    return finding


# ── Class resolution + claim parsing ────────────────────────────────────────

def test_finding_class_maps_the_phase12_modules():
    for module in ("nosqli", "ldap", "deser", "xpath", "graphql"):
        assert finding_class({"module": module, "title": "x"}) == module
        assert module in gate.EXTRACTORS
        assert module in gate._CLAIM_CLASSES and module in gate._CLAIM_PARSERS
        assert module in gate._EXTRACTORS


def test_claim_parsers_parse_the_documented_shapes():
    assert gate._parse_nosqli_claim(NOSQLI_ERR) == {
        "kind": "error", "url": NOSQLI_URL, "param": "q", "marker": "Cast to ObjectId"}
    assert gate._parse_nosqli_claim(NOSQLI_TIME) == {
        "kind": "time", "url": NOSQLI_URL, "param": "q",
        "payload": "' || sleep(5000) || '", "delay": "4.20"}
    assert gate._parse_nosqli_claim(NOSQLI_BOOL) == {
        "kind": "boolean", "url": NOSQLI_URL, "param": "q",
        "true_payload": '{"$ne": "__awptf_probe__"}',
        "false_payload": '{"$eq": "__awptf_probe__"}'}
    assert gate._parse_ldap_claim(LDAP_CLAIM) == {
        "kind": "error", "url": LDAP_URL, "param": "uid", "engine": "openldap",
        "marker": "ldap_search:"}
    assert gate._parse_deser_claim(DESER_JAVA) == {
        "kind": "error", "url": DESER_URL, "engine": "java",
        "marker": "java.io.InvalidClassException"}
    assert gate._parse_xpath_claim(XPATH_CLAIM) == {
        "kind": "error", "url": XPATH_URL, "param": "title", "marker": "Invalid XPath"}
    assert gate._parse_graphql_claim(GQL_INTRO) == {
        "kind": "introspection", "url": GQL_URL, "types": "7"}
    assert gate._parse_graphql_claim(GQL_DEPTH) == {
        "kind": "depth", "url": GQL_URL, "levels": "10"}
    assert gate._parse_graphql_claim(GQL_ALIAS) == {
        "kind": "alias", "url": GQL_URL, "count": "100"}
    assert gate._parse_graphql_claim(GQL_BATCH) == {
        "kind": "batch", "url": GQL_URL, "size": "3"}
    assert gate._parse_graphql_claim(GQL_ERR) == {
        "kind": "error_disclosure", "url": GQL_URL, "tag": "traceback"}
    assert gate._parse_nosqli_claim("not a claim") is None
    assert gate._parse_graphql_claim(f"graphql: {GQL_URL} unknown 1") is None
    assert gate._parse_ldap_claim("ldap: no shape") is None


# ── nosqli: error marker, time rule, boolean contrast ───────────────────────

def test_nosqli_error_marker_verbatim_is_admitted_as_suspected(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, '<p>Cast to ObjectId failed for value "x" at path "q"</p>',
                 url=NOSQLI_URL)
    finding = _finding("nosqli", NOSQLI_URL, NOSQLI_ERR, ref, payload='{"$ne": ""}')
    result = admit(finding, store, RUN)
    assert result.admitted is True and result.extractor == "nosqli"
    assert result.verification_status_hint == SUSPECTED
    assert "Cast to ObjectId" in result.reason


def test_nosqli_error_marker_missing_or_in_the_payload_is_refused(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>ok</p>", url=NOSQLI_URL)
    finding = _finding("nosqli", NOSQLI_URL, NOSQLI_ERR, ref, payload='{"$ne": ""}')
    result = admit(finding, store, RUN)
    assert result.admitted is False and "does not appear verbatim" in result.reason

    ref2 = _entry(store, "<p>Cast to ObjectId</p>", url=NOSQLI_URL)
    echoed = _finding("nosqli", NOSQLI_URL, NOSQLI_ERR, ref2, payload="Cast to ObjectId")
    result = admit(echoed, store, RUN)
    assert result.admitted is False and "part of the payload" in result.reason


def test_nosqli_unknown_error_marker_is_refused_by_the_frozen_table(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>Cast to ObjectId</p>", url=NOSQLI_URL)
    finding = _finding("nosqli", NOSQLI_URL, f"nosqli: {NOSQLI_URL} param q marker foo",
                       ref, payload='{"$ne": ""}')
    result = admit(finding, store, RUN)
    assert result.admitted is False and result.extractor == "nosqli"
    assert "frozen NoSQL error table" in result.reason
    # An evidence line in no known claim shape still falls back to the generic rule.
    plain = _finding("nosqli", NOSQLI_URL, "not a nosqli claim", ref)
    assert admit(plain, store, RUN).extractor == "generic"


def test_nosqli_time_claim_reuses_the_time_rule(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>ok</p>", url=NOSQLI_URL, request_body="' || sleep(5000) || '")
    finding = _finding("nosqli", NOSQLI_URL, NOSQLI_TIME, ref,
                       payload="' || sleep(5000) || '", measured_delay_seconds=4.2,
                       delay_threshold_seconds=4.0)
    result = admit(finding, store, RUN)
    assert result.admitted is True and result.extractor == "nosqli"
    assert result.verification_status_hint == SUSPECTED and "not re-measured" in result.reason

    missing = _finding("nosqli", NOSQLI_URL, NOSQLI_TIME, ref,
                       payload="' || sleep(5000) || '")
    assert admit(missing, store, RUN).admitted is False


def test_nosqli_boolean_contrast_uses_the_module_contrast_fields(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>" + "x" * 300 + "</p>", url=NOSQLI_URL)
    finding = _finding("nosqli", NOSQLI_URL, NOSQLI_BOOL, ref,
                       payload='{"$ne": "__awptf_probe__"}',
                       contrast_delta_bytes=280, contrast_threshold_bytes=50)
    result = admit(finding, store, RUN)
    assert result.admitted is True and result.extractor == "nosqli"
    assert result.verification_status_hint == SUSPECTED
    assert "not re-measured" in result.reason


def test_nosqli_boolean_contrast_fails_closed_without_or_below_the_fields(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>ok</p>", url=NOSQLI_URL)
    for extra in ({}, {"contrast_delta_bytes": True, "contrast_threshold_bytes": 50},
                  {"contrast_delta_bytes": "280", "contrast_threshold_bytes": 50},
                  {"contrast_delta_bytes": 280, "contrast_threshold_bytes": 0}):
        finding = _finding("nosqli", NOSQLI_URL, NOSQLI_BOOL, ref, **extra)
        assert admit(finding, store, RUN).admitted is False
    low = _finding("nosqli", NOSQLI_URL, NOSQLI_BOOL, ref,
                   contrast_delta_bytes=10, contrast_threshold_bytes=50)
    assert admit(low, store, RUN).admitted is False


def test_nosqli_boolean_contrast_with_a_reflected_payload_is_refused(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, '<p>{"$ne": "__awptf_probe__"}</p>', url=NOSQLI_URL)
    finding = _finding("nosqli", NOSQLI_URL, NOSQLI_BOOL, ref,
                       contrast_delta_bytes=280, contrast_threshold_bytes=50)
    result = admit(finding, store, RUN)
    assert result.admitted is False and "reflection is not a boolean contrast" in result.reason


# ── ldap: frozen marker pair (signature + confirm) ──────────────────────────

def test_ldap_marker_pair_is_admitted_as_suspected(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<pre>ldap_search: Invalid DN syntax (34)</pre>", url=LDAP_URL)
    finding = _finding("ldap", LDAP_URL, LDAP_CLAIM, ref, payload="*)(uid=*")
    result = admit(finding, store, RUN)
    assert result.admitted is True and result.extractor == "ldap"
    assert result.verification_status_hint == SUSPECTED
    assert "marker pair" in result.reason


def test_ldap_signature_without_a_confirm_string_is_refused(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<pre>ldap_search: something odd</pre>", url=LDAP_URL)
    finding = _finding("ldap", LDAP_URL, LDAP_CLAIM, ref, payload="*)(uid=*")
    result = admit(finding, store, RUN)
    assert result.admitted is False and "marker pair is incomplete" in result.reason


def test_ldap_unknown_pair_and_payload_signature_are_refused(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<pre>ldap_search: Invalid DN syntax (34)</pre>", url=LDAP_URL)
    unknown = _finding("ldap", LDAP_URL,
                       f"ldap: {LDAP_URL} param uid engine openldap marker foo", ref)
    result = admit(unknown, store, RUN)
    assert result.admitted is False and "not in the frozen LDAP marker table" in result.reason

    echoed = _finding("ldap", LDAP_URL, LDAP_CLAIM, ref, payload="ldap_search: injected")
    result = admit(echoed, store, RUN)
    assert result.admitted is False and "part of the payload" in result.reason


# ── deser: engine-specific frozen marker ────────────────────────────────────

def test_deser_java_marker_verbatim_is_admitted_as_suspected(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>java.io.InvalidClassException: awptf.probe.NoSuchClass</p>",
                 url=DESER_URL)
    finding = _finding("deser", DESER_URL, DESER_JAVA, ref, payload="AC ED 00 05 ...")
    result = admit(finding, store, RUN)
    assert result.admitted is True and result.extractor == "deser"
    assert result.verification_status_hint == SUSPECTED
    assert "InvalidClassException" in result.reason


def test_deser_pickle_marker_is_admitted(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>_pickle.UnpicklingError: invalid load key</p>", url=DESER_URL)
    finding = _finding("deser", DESER_URL, DESER_PICKLE, ref, payload="gASV...")
    result = admit(finding, store, RUN)
    assert result.admitted is True and result.extractor == "deser"


def test_deser_marker_in_the_payload_and_unknown_engine_are_refused(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>java.io.InvalidClassException</p>", url=DESER_URL)
    echoed = _finding("deser", DESER_URL, DESER_JAVA, ref,
                      payload="java.io.InvalidClassException")
    result = admit(echoed, store, RUN)
    assert result.admitted is False and "part of the payload" in result.reason

    unknown = _finding("deser", DESER_URL, f"deser: {DESER_URL} engine cobol marker Nope", ref)
    result = admit(unknown, store, RUN)
    assert result.admitted is False and "not in the frozen deserialization" in result.reason

    ref2 = _entry(store, "<p>ok</p>", url=DESER_URL)
    missing = _finding("deser", DESER_URL, DESER_JAVA, ref2, payload="AC ED 00 05")
    result = admit(missing, store, RUN)
    assert result.admitted is False and "does not appear verbatim" in result.reason


# ── xpath: marker + captured error status ───────────────────────────────────

def test_xpath_marker_on_an_error_response_is_admitted(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>Invalid XPath expression near '1</p>", url=XPATH_URL, status=500)
    finding = _finding("xpath", XPATH_URL, XPATH_CLAIM, ref, payload="'")
    result = admit(finding, store, RUN)
    assert result.admitted is True and result.extractor == "xpath"
    assert result.verification_status_hint == SUSPECTED
    assert "XPath error context" in result.reason


def test_xpath_engine_specific_marker_on_a_200_response_is_admitted(tmp_path):
    """Phase 12c ruling (§M.3, option b): an engine-specific signature is evidence on ANY
    status — the application may swallow the error and answer 200 with the message."""
    store = _store(tmp_path)
    ref = _entry(store, "<p>Invalid XPath expression near '1</p>", url=XPATH_URL, status=200)
    finding = _finding("xpath", XPATH_URL, XPATH_CLAIM, ref, payload="'")
    result = admit(finding, store, RUN)
    assert result.admitted is True and result.extractor == "xpath"
    assert result.verification_status_hint == SUSPECTED
    assert "engine-specific XPath marker" in result.reason
    assert "status 200" in result.reason


def test_xpath_generic_marker_keeps_the_error_status_and_context_rule(tmp_path):
    store = _store(tmp_path)
    generic_claim = f"xpath: {XPATH_URL} param title marker Invalid expression"
    # generic marker on a 200: refused (needs an error status)
    ref200 = _entry(store, "<p>Invalid expression in the XPath query</p>", url=XPATH_URL,
                    status=200)
    result = admit(_finding("xpath", XPATH_URL, generic_claim, ref200, payload="'"), store, RUN)
    assert result.admitted is False and "not >= 400" in result.reason
    # generic marker on an error status with the XPath context: admitted
    ref500 = _entry(store, "<p>Invalid expression in the XPath query</p>", url=XPATH_URL,
                    status=500)
    result = admit(_finding("xpath", XPATH_URL, generic_claim, ref500, payload="'"), store, RUN)
    assert result.admitted is True and "generic XPath marker" in result.reason
    # generic marker without any XPath context: refused even on an error status
    no_ctx = _entry(store, "<p>Invalid expression while parsing</p>", url=XPATH_URL, status=500)
    result = admit(_finding("xpath", XPATH_URL, generic_claim, no_ctx, payload="'"), store, RUN)
    assert result.admitted is False and "needs the XPath error context" in result.reason


def test_xpath_module_and_gate_agree_on_every_frozen_marker(tmp_path):
    """Same fixture → the module's own filter and the §0.6 extractor admit/refuse together."""
    from modules.xpath_scanner import (XPATH_GENERIC_MARKERS, XPATH_SPECIFIC_MARKERS,
                                       match_xpath_marker)

    store = _store(tmp_path)
    markers = [marker for _engine, marker in XPATH_SPECIFIC_MARKERS] + list(XPATH_GENERIC_MARKERS)
    for marker in markers:
        for status in (200, 403, 500):
            body = f"<p>{marker} while evaluating the query</p>"
            module_match = match_xpath_marker(body, status_code=status, payload="'")
            ref = _entry(store, body, url=XPATH_URL, status=status)
            claim = f"xpath: {XPATH_URL} param title marker {marker}"
            result = admit(_finding("xpath", XPATH_URL, claim, ref, payload="'"), store, RUN)
            assert (module_match is not None) == result.admitted, (marker, status, result.reason)
            if result.admitted:
                assert result.extractor == "xpath"
                assert result.verification_status_hint == SUSPECTED


def test_xpath_unknown_marker_and_payload_marker_are_refused(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>Invalid XPath</p>", url=XPATH_URL, status=500)
    unknown = _finding("xpath", XPATH_URL,
                       f"xpath: {XPATH_URL} param title marker Bogus", ref)
    result = admit(unknown, store, RUN)
    assert result.admitted is False and "not in the frozen XPath marker table" in result.reason

    echoed = _finding("xpath", XPATH_URL, XPATH_CLAIM, ref, payload="Invalid XPath")
    result = admit(echoed, store, RUN)
    assert result.admitted is False and "part of the payload" in result.reason


# ── graphql: introspection / depth / alias / batch / error disclosure ───────

def test_graphql_introspection_markers_are_admitted(tmp_path):
    store = _store(tmp_path)
    body = '{"data": {"__schema": {"types": [{"name": "Query"}]}}}'
    ref = _entry(store, body, url=GQL_URL)
    finding = _finding("graphql", GQL_URL, GQL_INTRO, ref, severity="INFORMATIONAL")
    result = admit(finding, store, RUN)
    assert result.admitted is True and result.extractor == "graphql"
    assert result.verification_status_hint == SUSPECTED
    assert "__schema" in result.reason

    ref2 = _entry(store, '{"data": {"__schema": {}}}', url=GQL_URL)   # no "types"
    finding2 = _finding("graphql", GQL_URL, GQL_INTRO, ref2)
    assert admit(finding2, store, RUN).admitted is False


def test_graphql_depth_claim_needs_a_schema_response_without_errors(tmp_path):
    store = _store(tmp_path)
    ok_ref = _entry(store, '{"data": {"__schema": {"types": []}}}', url=GQL_URL)
    finding = _finding("graphql", GQL_URL, GQL_DEPTH, ok_ref)
    result = admit(finding, store, RUN)
    assert result.admitted is True and result.extractor == "graphql"

    err_ref = _entry(store, '{"data": null, "errors": [{"message": "depth limit"}]}',
                     url=GQL_URL)
    refused = _finding("graphql", GQL_URL, GQL_DEPTH, err_ref)
    result = admit(refused, store, RUN)
    assert result.admitted is False and "errors block" in result.reason


def test_graphql_alias_claim_needs_an_accepted_a1_response(tmp_path):
    store = _store(tmp_path)
    ok_ref = _entry(store, '{"data": {"a1": {"__typename": "Query"}}}', url=GQL_URL)
    finding = _finding("graphql", GQL_URL, GQL_ALIAS, ok_ref)
    result = admit(finding, store, RUN)
    assert result.admitted is True and result.extractor == "graphql"

    err_ref = _entry(store, '{"data": {"a1": null}, "errors": [{"message": "alias limit"}]}',
                     url=GQL_URL)
    refused = _finding("graphql", GQL_URL, GQL_ALIAS, err_ref)
    assert admit(refused, store, RUN).admitted is False


def test_graphql_batch_claim_needs_a_json_array_of_the_claimed_size(tmp_path):
    store = _store(tmp_path)
    ok_ref = _entry(store, '[{"data": {"__typename": "Query"}}, {"data": {}}, '
                           '{"data": {}}]', url=GQL_URL)
    finding = _finding("graphql", GQL_URL, GQL_BATCH, ok_ref)
    result = admit(finding, store, RUN)
    assert result.admitted is True and result.extractor == "graphql"
    assert "3 batch results" in result.reason

    short_ref = _entry(store, '[{"data": {}}, {"data": {}}]', url=GQL_URL)
    assert admit(_finding("graphql", GQL_URL, GQL_BATCH, short_ref), store, RUN).admitted is False

    html_ref = _entry(store, "<html>not json</html>", url=GQL_URL)
    result = admit(_finding("graphql", GQL_URL, GQL_BATCH, html_ref), store, RUN)
    assert result.admitted is False and "not JSON" in result.reason


def test_graphql_error_disclosure_needs_the_stack_trace_and_a_graphql_marker(tmp_path):
    store = _store(tmp_path)
    body = ('{"errors": [{"message": "Syntax Error: Unexpected", "extensions": '
            '{"stacktrace": ["Traceback (most recent call last):"]}}]}')
    ref = _entry(store, body, url=GQL_URL)
    finding = _finding("graphql", GQL_URL, GQL_ERR, ref)
    result = admit(finding, store, RUN)
    assert result.admitted is True and result.extractor == "graphql"
    assert "traceback" in result.reason

    bare_ref = _entry(store, "Traceback (most recent call last): boom", url=GQL_URL)
    result = admit(_finding("graphql", GQL_URL, GQL_ERR, bare_ref), store, RUN)
    assert result.admitted is False and "GraphQL error" in result.reason

    unknown = _finding("graphql", GQL_URL, f"graphql: {GQL_URL} error disclosure nope", ref)
    result = admit(unknown, store, RUN)
    assert result.admitted is False and "unknown stack-trace tag" in result.reason


# ── SQLi: union_select_metadata proof extension ──────────────────────────────

def _sqli_finding(ref, **extra):
    finding = {"title": "SQL Injection (Error-Based) in URL Parameter 'id'", "url": SQLI_URL,
               "severity": "CRITICAL", "cwe_id": "CWE-89", "payload": "'", "payload_sent": "'",
               "module": "sqli", "evidence": "Payload: \"'\" → Response: 'mysql error'",
               "evidence_ref": ref}
    finding.update(extra)
    return finding


def test_sqli_union_proof_is_admitted_when_the_version_is_verbatim(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<pre>MySQL 8.0.35</pre>", url=SQLI_URL)
    finding = _sqli_finding(ref, proof="union_select_metadata",
                            db_version={"engine": "MySQL/MariaDB", "version": "8.0.35"})
    result = admit(finding, store, RUN)
    assert result.admitted is True and result.extractor == "sqli"
    assert result.verification_status_hint == SUSPECTED
    assert "union_select_metadata" in result.reason and "8.0.35" in result.reason


def test_sqli_union_proof_that_is_not_bound_is_refused_fail_closed(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<pre>MySQL 8.0.34</pre>", url=SQLI_URL)      # a different version
    finding = _sqli_finding(ref, proof="union_select_metadata",
                            db_version={"engine": "MySQL/MariaDB", "version": "8.0.35"})
    result = admit(finding, store, RUN)
    assert result.admitted is False and "not bound" in result.reason

    ref2 = _entry(store, "<pre>PostgreSQL 15.4</pre>", url=SQLI_URL)
    no_fields = _sqli_finding(ref2, proof="union_select_metadata")
    result = admit(no_fields, store, RUN)
    assert result.admitted is False and "fail closed" in result.reason

    unknown = _sqli_finding(ref2, proof="union_select_metadata",
                            db_version={"engine": "DB2", "version": "15.4"})
    result = admit(unknown, store, RUN)
    assert result.admitted is False and "unknown DB engine" in result.reason


def test_sqli_without_a_proof_still_uses_the_existing_db_error_validator(tmp_path):
    store = _store(tmp_path)
    body = ("You have an error in your SQL syntax; check the manual that corresponds to "
            "your MySQL server version near 'x''' at line 1")
    good = _entry(store, body, url=SQLI_URL)
    assert admit(_sqli_finding(good), store, RUN).admitted is True
    plain = _entry(store, "<p>no results</p>", url=SQLI_URL)
    result = admit(_sqli_finding(plain), store, RUN)
    assert result.admitted is False and result.extractor == "sqli"


def test_sqli_unbound_union_proof_is_not_rescued_by_a_db_error_signature(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "You have an error in your SQL syntax near 'x'''", url=SQLI_URL)
    finding = _sqli_finding(ref, proof="union_select_metadata",
                            db_version={"engine": "MySQL/MariaDB", "version": "8.0.35"})
    result = admit(finding, store, RUN)
    assert result.admitted is False and "not bound" in result.reason
    assert "union_select_metadata" in result.reason


# ── SSTI: ssti_config_access proof extension ────────────────────────────────

def _ssti_finding(ref, **extra):
    finding = {"title": "Server-Side Template Injection via 'q'", "url": SSTI_URL,
               "severity": "HIGH", "cwe_id": "CWE-1336", "module": "ssti",
               "parameter": "q", "payload": "{{7*7}}", "payload_sent": "{{7*7}}",
               "evidence": SSTI_CLAIM, "evidence_ref": ref}
    finding.update(extra)
    return finding


def test_ssti_config_proof_with_field_names_verbatim_is_admitted(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, SSTI_BODY, url=SSTI_URL)
    finding = _ssti_finding(ref, proof="ssti_config_access", config_signature="Config {",
                            config_fields=["DEBUG", "SECRET_KEY"])
    result = admit(finding, store, RUN)
    assert result.admitted is True and result.extractor == "ssti"
    assert result.verification_status_hint == SUSPECTED
    assert "config-access proof" in result.reason


def test_ssti_config_proof_class_name_marker_is_admitted_without_fields(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<class 'flask.config.Config'>", url=SSTI_URL)
    finding = _ssti_finding(ref, proof="ssti_config_access",
                            config_signature="flask.config.Config", config_fields=[])
    result = admit(finding, store, RUN)
    assert result.admitted is True and result.extractor == "ssti"
    assert "0 field name(s)" in result.reason


def test_ssti_config_proof_refuses_a_secret_shaped_value_in_the_evidence(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, SSTI_BODY, url=SSTI_URL)
    finding = _ssti_finding(ref, proof="ssti_config_access", config_signature="Config {",
                            config_fields=["DEBUG", "SECRET_KEY=abc123xyz"])
    result = admit(finding, store, RUN)
    assert result.admitted is False and "secret-shaped" in result.reason


def test_ssti_config_proof_needs_the_marker_and_each_field_name_verbatim(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "Config {DEBUG: [REDACTED]}", url=SSTI_URL)
    missing_field = _ssti_finding(ref, proof="ssti_config_access",
                                  config_signature="Config {",
                                  config_fields=["DEBUG", "SECRET_KEY"])
    result = admit(missing_field, store, RUN)
    assert result.admitted is False and "SECRET_KEY" in result.reason

    wrong_sig = _ssti_finding(ref, proof="ssti_config_access",
                              config_signature="flask.config.Config",
                              config_fields=["DEBUG"])
    result = admit(wrong_sig, store, RUN)
    assert result.admitted is False and "does not appear verbatim" in result.reason

    empty = _ssti_finding(ref, proof="ssti_config_access", config_signature="Config {",
                          config_fields=[])
    result = admit(empty, store, RUN)
    assert result.admitted is False and "neither config field names" in result.reason

    non_list = _ssti_finding(ref, proof="ssti_config_access", config_signature="Config {",
                             config_fields="DEBUG")
    assert admit(non_list, store, RUN).admitted is False


def test_ssti_without_a_proof_still_requires_the_arithmetic_result(tmp_path):
    store = _store(tmp_path)
    good = _entry(store, "<p>answer: 49</p>", url=SSTI_URL)
    assert admit(_ssti_finding(good), store, RUN).admitted is True
    plain = _entry(store, "<p>answer: 0</p>", url=SSTI_URL)
    assert admit(_ssti_finding(plain), store, RUN).admitted is False


# ── Cross-module guarantees ──────────────────────────────────────────────────

def test_every_phase12_extractor_admits_only_suspected(tmp_path):
    store = _store(tmp_path)
    cases = [
        ("nosqli", _finding("nosqli", NOSQLI_URL, NOSQLI_ERR,
                            _entry(store, "Cast to ObjectId", url=NOSQLI_URL),
                            payload='{"$ne": ""}')),
        ("ldap", _finding("ldap", LDAP_URL, LDAP_CLAIM,
                          _entry(store, "ldap_search: Invalid DN syntax", url=LDAP_URL),
                          payload="*)(uid=*")),
        ("deser", _finding("deser", DESER_URL, DESER_JAVA,
                           _entry(store, "java.io.InvalidClassException", url=DESER_URL),
                           payload="AC ED 00 05")),
        ("xpath", _finding("xpath", XPATH_URL, XPATH_CLAIM,
                           _entry(store, "Invalid XPath", url=XPATH_URL, status=500),
                           payload="'")),
        ("graphql", _finding("graphql", GQL_URL, GQL_INTRO,
                             _entry(store, '{"data": {"__schema": {"types": []}}}',
                                    url=GQL_URL))),
    ]
    for extractor, finding in cases:
        result = admit(finding, store, RUN)
        assert result.admitted is True, f"{extractor}: {result.reason}"
        assert result.extractor == extractor
        assert result.verification_status_hint == SUSPECTED
        assert result.verification_status_hint != "confirmed"


def test_a_mocked_confirmed_verdict_cannot_admit_unsupported_phase12_findings(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>nothing here</p>", url=GQL_URL)
    findings = [
        _finding("nosqli", NOSQLI_URL, NOSQLI_ERR, ref, **MOCKED_CONFIRMED),
        _finding("ldap", LDAP_URL, LDAP_CLAIM, ref, **MOCKED_CONFIRMED),
        _finding("deser", DESER_URL, DESER_JAVA, ref, **MOCKED_CONFIRMED),
        _finding("xpath", XPATH_URL, XPATH_CLAIM, ref, **MOCKED_CONFIRMED),
        _finding("graphql", GQL_URL, GQL_INTRO, ref, **MOCKED_CONFIRMED),
        _sqli_finding(ref, proof="union_select_metadata",
                      db_version={"engine": "MySQL/MariaDB", "version": "8.0.35"},
                      **MOCKED_CONFIRMED),
        _ssti_finding(ref, proof="ssti_config_access", config_signature="Config {",
                      config_fields=["DEBUG"], **MOCKED_CONFIRMED),
    ]
    for finding in findings:
        result = admit(finding, store, RUN)
        assert result.admitted is False
        assert result.verification_status_hint == UNVERIFIED


_LLM_MODULES = {"agentic.llm_client", "agentic.planner", "agentic.evaluator",
                "agentic.orchestrator", "openai", "anthropic"}


def test_the_gate_still_imports_no_llm_client_after_phase12():
    tree = ast.parse(inspect.getsource(gate))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            names.add(base)
            names.update(f"{base}.{alias.name}" for alias in node.names)
    assert not (names & _LLM_MODULES), f"gate imports an LLM module: {names & _LLM_MODULES}"
    assert "modules.false_positive_filter" in names
    assert {"modules.nosqli_scanner", "modules.ldap_scanner", "modules.deser_scanner",
            "modules.xpath_scanner", "modules.graphql_scanner"} <= names
