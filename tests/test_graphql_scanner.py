"""
Software-quality unit tests for modules/graphql_scanner.py (Phase 12, §M.5).

Covers endpoint discovery, introspection (INFORMATIONAL), query-depth / alias /
batching abuse (INFORMATIONAL rate indicators) and verbose error disclosure
(INFORMATIONAL, requires a stack trace); the probe-set classification and the
``data/graphql.txt`` payload file; the FP guards (non-GraphQL JSON ignored,
errors without a stack are not disclosure). All HTTP is mocked with ``responses``.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import requests
import responses as rmock

from modules.graphql_scanner import (ALIAS_COUNT, BATCH_SIZE, DEPTH_LEVELS, GRAPHQL_PATHS,
                                     INTROSPECTION_QUERY, GraphqlScanner, alias_query,
                                     batch_payload, classify_probe, depth_query,
                                     framework_marker, stack_trace_tag)
from utils.payload_loader import load_payload_lines

TARGET = "http://gql.local"
GQL = f"{TARGET}/graphql"


def make_scanner(**kw):
    return GraphqlScanner(session=requests.Session(), target_url=TARGET, verbose=False, **kw)


def _serve_gql(fragment):
    """Callback on POST /graphql; ``fragment(payload)`` -> (status, obj_or_text)."""
    def callback(request):
        raw = request.body or "{}"
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", errors="ignore")
        try:
            payload = json.loads(raw)
        except ValueError:
            payload = None
        status, body = fragment(payload)
        if isinstance(body, str):
            return (status, {"Content-Type": "text/html"}, body)
        return (status, {"Content-Type": "application/json"}, json.dumps(body))

    rmock.add_callback(rmock.POST, GQL, callback=callback)


def _query(payload):
    return payload.get("query") if isinstance(payload, dict) else None


SCHEMA = {"data": {"__schema": {"types": [{"name": "Query"}, {"name": "User"}]}}}
DEPTH_OK = {"data": {"__schema": {"types": []}}}


def _by_query(payload, *, depth=None, alias=None, batch=None, malformed=None):
    """Route by probe to the per-check response overrides (``None`` = GraphQL error)."""
    query = _query(payload)
    if isinstance(payload, list):
        return batch if batch is not None else {"errors": [{"message": "batching off"}]}
    if query is None:
        return {"errors": [{"message": "missing query"}]}
    if "__schema" in query and query.count("{") <= 3:
        return SCHEMA if query == INTROSPECTION_QUERY else (depth or
                                                            {"errors": [{"message": "x"}]})
    if "__schema" in query and query.count("{") > 3:
        return depth if depth is not None else {"errors": [{"message": "Query depth limit"}]}
    if "__typename" in query:
        return alias if alias is not None else {"errors": [{"message": "alias limit"}]}
    return malformed if malformed is not None else {"errors": [{"message": "Syntax Error"}]}


# ── Frozen constants + probe builders ────────────────────────────────────────

def test_graphql_paths_and_limits_are_frozen():
    assert GRAPHQL_PATHS == ("/graphql", "/graphiql", "/api/graphql", "/v1/graphql",
                             "/query", "/_graphql", "/gql")
    assert (DEPTH_LEVELS, ALIAS_COUNT, BATCH_SIZE) == (10, 100, 50)
    assert INTROSPECTION_QUERY == "{ __schema { types { name } } }"


def test_depth_query_is_balanced_and_nested():
    q = depth_query()
    assert q.startswith("{ __schema { types ")
    depth = max_depth = 0
    for ch in q:
        if ch == "{":
            depth += 1
            max_depth = max(max_depth, depth)
        elif ch == "}":
            depth -= 1
    assert depth == 0 and max_depth >= DEPTH_LEVELS
    assert classify_probe(q) == "depth"


def test_alias_query_and_batch_payload_shape():
    assert alias_query(3) == "{a1: __typename, a2: __typename, a3: __typename}"
    assert alias_query().count("__typename") == ALIAS_COUNT
    batch = batch_payload()
    assert len(batch) == BATCH_SIZE and all(q == {"query": "{ __typename }"} for q in batch)
    assert classify_probe(json.dumps(batch)) == "batch"


@pytest.mark.parametrize("line,category", [
    (json.dumps(batch_payload()), "batch"),
    (INTROSPECTION_QUERY, "introspection"),
    (depth_query(), "depth"),
    (alias_query(), "alias"),
    ("{", "malformed"),
    ("{ __schema {", "malformed"),
    ("query {", "malformed"),
])
def test_classify_probe_categories(line, category):
    assert classify_probe(line) == category


def test_stack_trace_and_framework_markers():
    assert stack_trace_tag("Traceback (most recent call last):\n  File x") == "traceback"
    assert stack_trace_tag('File "/app/server.py", line 42') == "file-line"
    assert stack_trace_tag("at /app/index.js:12") == "source-loc"
    assert stack_trace_tag("at Object.<anonymous> (/app/x.js:3:5)") == "js-frame"
    assert stack_trace_tag("plain message") is None
    assert framework_marker('{"error": "graphene-django failed"}') == "graphene-django"
    assert framework_marker("nothing here") is None


def test_data_file_categories_load():
    lines = load_payload_lines("graphql", cap=200)
    counts = {}
    for line in lines:
        counts[classify_probe(line)] = counts.get(classify_probe(line), 0) + 1
    assert counts == {"introspection": 3, "malformed": 3, "depth": 1, "alias": 1, "batch": 1}


# ── Discovery + introspection ────────────────────────────────────────────────

@rmock.activate
def test_introspection_enabled_is_an_informational_finding():
    _serve_gql(lambda payload: (200, _by_query(payload)))
    s = make_scanner()
    s.scan()

    assert s.endpoints == [GQL]
    assert len(s.findings) == 1
    f = s.findings[0]
    assert f["type"] == "GraphQL Introspection Enabled" and f["module"] == "graphql"
    assert f["severity"] == "INFORMATIONAL" and f["cwe_id"] == "CWE-200"
    assert f["owasp_id"] == "API8:2023" and f["graphql_issue"] == "introspection"
    assert f["types_exposed"] == 2
    assert f["evidence"] == f"graphql: {GQL} introspection types 2"
    assert f["verification_status"] == "unverified" and f["source"] == "native"
    json.dumps(f)


@rmock.activate
def test_introspection_disabled_is_not_a_finding():
    _serve_gql(lambda payload: (200, {"errors": [
        {"message": "GraphQL introspection is disabled"}]}))
    s = make_scanner()
    s.scan()
    assert s.endpoints == [GQL]            # endpoint found via the GraphQL error shape
    assert s.findings == []


@rmock.activate
def test_non_graphql_json_is_ignored():
    _serve_gql(lambda payload: (200, {"ok": True}))
    s = make_scanner()
    s.scan()
    assert s.endpoints == [] and s.findings == []


@rmock.activate
def test_first_probe_is_the_introspection_query():
    seen = []

    def callback(request):
        payload = json.loads(request.body)
        query = payload.get("query") if isinstance(payload, dict) else None
        if query is not None:
            seen.append(query)
        return (200, {"Content-Type": "application/json"}, json.dumps(_by_query(payload)))

    rmock.add_callback(rmock.POST, GQL, callback=callback)
    s = make_scanner()
    s.scan()
    assert seen and seen[0] == INTROSPECTION_QUERY


@rmock.activate
def test_custom_payloads_override_the_probe_set():
    _serve_gql(lambda payload: (200, _by_query(payload)))
    s = make_scanner(custom_payloads=[INTROSPECTION_QUERY, "{", "query {"])
    cats = s._categories()
    assert cats["introspection"] == [INTROSPECTION_QUERY]
    assert cats["malformed"] == ["{", "query {"]
    assert cats["depth"] == [depth_query()]          # defaults fill the missing categories
    s.scan()
    assert [f["graphql_issue"] for f in s.findings] == ["introspection"]


# ── Depth / alias abuse ──────────────────────────────────────────────────────

@rmock.activate
def test_depth_not_limited_is_an_informational_finding():
    _serve_gql(lambda payload: (200, _by_query(payload, depth=DEPTH_OK)))
    s = make_scanner()
    s.scan()

    hits = [f for f in s.findings if f.get("graphql_issue") == "depth"]
    assert len(hits) == 1
    f = hits[0]
    assert f["type"] == "GraphQL Query Depth Not Limited"
    assert f["severity"] == "INFORMATIONAL" and f["cwe_id"] == "CWE-770"
    assert f["owasp_id"] == "API4:2023"
    assert f["evidence"] == f"graphql: {GQL} depth {DEPTH_LEVELS}"


@rmock.activate
def test_depth_limit_error_is_not_a_finding():
    _serve_gql(lambda payload: (200, _by_query(
        payload, depth={"errors": [{"message": "Query depth limit exceeded"}]})))
    s = make_scanner()
    s.scan()
    assert not [f for f in s.findings if f.get("graphql_issue") == "depth"]


@rmock.activate
def test_alias_abuse_is_an_informational_finding():
    _serve_gql(lambda payload: (200, _by_query(
        payload, alias={"data": {"a1": "Query", "a2": "Query"}})))
    s = make_scanner()
    s.scan()

    hits = [f for f in s.findings if f.get("graphql_issue") == "alias"]
    assert len(hits) == 1
    f = hits[0]
    assert f["type"] == "GraphQL Alias Abuse Not Limited"
    assert f["severity"] == "INFORMATIONAL" and f["cwe_id"] == "CWE-770"
    assert f["evidence"] == f"graphql: {GQL} alias count {ALIAS_COUNT}"


@rmock.activate
def test_alias_error_is_not_a_finding():
    _serve_gql(lambda payload: (200, _by_query(
        payload, alias={"errors": [{"message": "alias limit exceeded"}]})))
    s = make_scanner()
    s.scan()
    assert not [f for f in s.findings if f.get("graphql_issue") == "alias"]


# ── Batching ─────────────────────────────────────────────────────────────────

@rmock.activate
def test_batch_abuse_is_an_informational_finding():
    _serve_gql(lambda payload: (200, _by_query(
        payload, batch=[{"data": {"__typename": "Query"}}] * BATCH_SIZE)))
    s = make_scanner()
    s.scan()

    hits = [f for f in s.findings if f.get("graphql_issue") == "batch"]
    assert len(hits) == 1
    f = hits[0]
    assert f["type"] == "GraphQL Batching Abuse Not Limited"
    assert f["severity"] == "INFORMATIONAL" and f["cwe_id"] == "CWE-770"
    assert f["evidence"] == f"graphql: {GQL} batch size {BATCH_SIZE}"


@rmock.activate
def test_batch_rejected_is_not_a_finding():
    _serve_gql(lambda payload: (200, _by_query(payload, batch=[
        {"errors": [{"message": "batching disabled"}]}])))
    s = make_scanner()
    s.scan()
    assert not [f for f in s.findings if f.get("graphql_issue") == "batch"]


# ── Error disclosure ─────────────────────────────────────────────────────────

@rmock.activate
def test_verbose_error_with_a_stack_trace_is_an_informational_finding():
    text = ("Syntax Error: Unexpected <EOF>\n"
            "Traceback (most recent call last):\n"
            '  File "/app/graphql_server.py", line 42, in execute\n'
            "    return schema.execute(query)")
    _serve_gql(lambda payload: (200, text) if "__schema" not in json.dumps(payload)
               else (200, _by_query(payload)))
    s = make_scanner()
    s.scan()

    hits = [f for f in s.findings if f.get("graphql_issue") == "error_disclosure"]
    assert len(hits) == 1
    f = hits[0]
    assert f["type"] == "GraphQL Error Disclosure"
    assert f["severity"] == "INFORMATIONAL" and f["cwe_id"] == "CWE-209"
    assert f["evidence"] == f"graphql: {GQL} error disclosure traceback"


@rmock.activate
def test_stack_trace_without_graphql_context_is_not_a_disclosure():
    text = ("Traceback (most recent call last):\n"
            '  File "/app/worker.py", line 7, in run\n'
            "KeyError: 'x'")
    _serve_gql(lambda payload: (200, text) if "__schema" not in json.dumps(payload)
               else (200, _by_query(payload)))
    s = make_scanner()
    s.scan()
    assert not [f for f in s.findings if f.get("graphql_issue") == "error_disclosure"]


@rmock.activate
def test_plain_graphql_error_without_a_stack_is_not_a_disclosure():
    _serve_gql(lambda payload: (200, _by_query(payload)))
    s = make_scanner()
    s.scan()
    assert not [f for f in s.findings if f.get("graphql_issue") == "error_disclosure"]


# ── Errors / robustness ──────────────────────────────────────────────────────

@rmock.activate
def test_request_exception_is_skipped():
    rmock.add(rmock.POST, GQL, body=requests.ConnectionError("boom"))
    s = make_scanner()
    s.scan()
    assert s.endpoints == [] and s.findings == []


@rmock.activate
def test_scan_reports_every_issue_kind_for_an_open_endpoint():
    _serve_gql(lambda payload: (200, _by_query(
        payload, depth=DEPTH_OK, alias={"data": {"a1": "Q"}},
        batch=[{"data": {"__typename": "Query"}}] * BATCH_SIZE)))
    s = make_scanner()
    s.scan()
    assert sorted(f["graphql_issue"] for f in s.findings) == [
        "alias", "batch", "depth", "introspection"]
    assert all(f["severity"] == "INFORMATIONAL" for f in s.findings)
    assert {f["module"] for f in s.findings} == {"graphql"}


