"""Phase 8b gate tests — the ``xxe`` and ``command_injection`` extractors (§L.5).

Deterministic claim parsing over the finding's ``evidence`` line, verified
against the stored evidence entry; ``suspected`` at most; a mocked "confirmed"
verdict cannot admit an unsupported finding. The ``command_injection`` time
path is the first real consumer of the ``measured_delay_seconds`` /
``delay_threshold_seconds`` schema (C6) and is exercised here with a finding
produced by the real module against a delayed loopback server (no canned
finding dict — see ``test_phase8b_wiring.py``), plus the refusal cases below.
"""
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from agentic import anti_hallucination as gate
from agentic.anti_hallucination import SUSPECTED, UNVERIFIED, admit, finding_class
from agentic.evidence_store import EvidenceStore

RUN = "run-p8b"
XXE_URL = "http://x.test/api/xml?xml=1"
CMDI_URL = "http://x.test/ping?host=127.0.0.1"
PASSWD = ("root:x:0:0:root:/root:/bin/bash\n"
          "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
ID_OUTPUT = "uid=33(www-data) gid=33(www-data) groups=33(www-data)"
XML_PAYLOAD = ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM '
               '"file:///etc/passwd">]><root>&xxe;</root>')
XXE_CLAIM = f"xxe: {XXE_URL} param xml file passwd marker root:x:0:0:"
CMDI_CLAIM = f"cmdi: {CMDI_URL} param host marker uid="
TIME_CLAIM = f"cmdi: {CMDI_URL} param host time ;sleep 5 delay 0.42"


def _store(tmp_path):
    return EvidenceStore(RUN, output_dir=str(tmp_path))


def _entry(store, body, *, url=XXE_URL, request_body=None):
    return store.record(step=1, method="GET", url=url, response_status=200,
                        response_body=body, request_body=request_body)


def _xxe_finding(ref, **extra):
    finding = {"title": "XML External Entity Injection via 'xml'", "url": XXE_URL,
               "severity": "HIGH", "cwe_id": "CWE-611", "module": "xxe",
               "type": "XML External Entity Injection", "parameter": "xml",
               "payload": XML_PAYLOAD, "payload_sent": XML_PAYLOAD,
               "evidence": XXE_CLAIM, "evidence_ref": ref}
    finding.update(extra)
    return finding


def _cmdi_finding(ref, **extra):
    finding = {"title": "Command Injection via 'host'", "url": CMDI_URL,
               "severity": "CRITICAL", "cwe_id": "CWE-78", "module": "cmdi",
               "type": "Command Injection", "parameter": "host",
               "payload": ";id", "payload_sent": ";id",
               "evidence": CMDI_CLAIM, "evidence_ref": ref}
    finding.update(extra)
    return finding


def _cmdi_time_finding(ref, **extra):
    finding = {"title": "Command Injection (Time-Based) via 'host'", "url": CMDI_URL,
               "severity": "CRITICAL", "cwe_id": "CWE-78", "module": "cmdi",
               "type": "Command Injection", "parameter": "host",
               "payload": ";sleep 5", "payload_sent": ";sleep 5",
               "measured_delay_seconds": 0.42, "delay_threshold_seconds": 0.3,
               "evidence": TIME_CLAIM, "evidence_ref": ref}
    finding.update(extra)
    return finding


# ── Class resolution + claim parsing ────────────────────────────────────────

def test_finding_class_maps_the_8b_modules():
    assert finding_class({"module": "xxe", "title": "x"}) == "xxe"
    assert finding_class({"module": "cmdi", "title": "x"}) == "command_injection"
    assert "xxe" in gate.EXTRACTORS and "command_injection" in gate.EXTRACTORS
    assert gate._CMDI_MARKERS == ("uid=", "gid=", "groups=")


def test_claim_parsers_parse_the_documented_shapes():
    assert gate._parse_xxe_claim(XXE_CLAIM) == {
        "kind": "file", "url": XXE_URL, "param": "xml", "file_id": "passwd",
        "signature": "root:x:0:0:"}
    assert gate._parse_cmdi_claim(CMDI_CLAIM) == {
        "kind": "output", "url": CMDI_URL, "param": "host", "marker": "uid="}
    assert gate._parse_cmdi_claim(f"cmdi: {CMDI_URL} param host marker groups=") == {
        "kind": "output", "url": CMDI_URL, "param": "host", "marker": "groups="}
    assert gate._parse_cmdi_claim(TIME_CLAIM) == {
        "kind": "time", "url": CMDI_URL, "param": "host", "payload": ";sleep 5",
        "delay": "0.42"}
    assert gate._parse_cmdi_claim(f"cmdi: {CMDI_URL} param host marker foo=") is None
    assert gate._parse_xxe_claim("not a claim") is None


# ── xxe extractor ───────────────────────────────────────────────────────────

def test_xxe_marker_pair_for_an_entity_payload_is_admitted(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, f'<?xml version="1.0"?><r>{PASSWD}</r>')
    result = admit(_xxe_finding(ref), store, RUN)

    assert result.admitted is True and result.extractor == "xxe"
    assert result.verification_status_hint == SUSPECTED
    assert "root:x:0:0:" in result.reason


def test_xxe_requires_an_external_entity_payload(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, PASSWD)
    finding = _xxe_finding(ref, payload="../../etc/passwd", payload_sent="../../etc/passwd")
    result = admit(finding, store, RUN)
    assert result.admitted is False and "<!ENTITY" in result.reason


def test_xxe_marker_pair_and_url_are_required(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, '<?xml version="1.0"?><r>root:x:0:0: truncated</r>')
    assert admit(_xxe_finding(ref), store, RUN).admitted is False

    ref2 = _entry(store, PASSWD)
    wrong = _xxe_finding(ref2, evidence=f"xxe: {XXE_URL} param xml file passwd marker /bin/")
    result = admit(wrong, store, RUN)
    assert result.admitted is False and "is not the signature" in result.reason

    other = _xxe_finding(
        ref2, evidence="xxe: http://other.test/api/xml?xml=1 param xml file passwd "
                       "marker root:x:0:0:")
    assert admit(other, store, RUN).admitted is False


def test_xxe_unparsed_claim_falls_back_to_generic(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "some odd evidence text")
    assert admit(_xxe_finding(ref, evidence="some odd evidence text"), store,
                 RUN).extractor == "generic"
    assert admit(_xxe_finding(ref, evidence="not in the body"), store, RUN).admitted is False


def test_a_mocked_confirmed_verdict_cannot_admit_an_unsupported_xxe(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<r>nothing</r>")
    finding = _xxe_finding(ref, llm_verdict="confirmed", llm_confidence=1.0,
                           verification_status="confirmed", confirmed_by="evaluator")
    result = admit(finding, store, RUN)
    assert result.admitted is False and result.verification_status_hint == UNVERIFIED


# ── command_injection: output marker ────────────────────────────────────────

def test_cmdi_output_marker_is_admitted_as_suspected(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, f"<pre>{ID_OUTPUT}</pre>", url=CMDI_URL)
    result = admit(_cmdi_finding(ref), store, RUN)

    assert result.admitted is True and result.extractor == "command_injection"
    assert result.verification_status_hint == SUSPECTED
    assert "uid=" in result.reason


def test_cmdi_output_marker_missing_from_the_body_is_refused(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>host ok</p>", url=CMDI_URL)
    result = admit(_cmdi_finding(ref), store, RUN)
    assert result.admitted is False and "does not appear verbatim" in result.reason


def test_cmdi_marker_inside_the_payload_is_refused(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, f"<pre>{ID_OUTPUT}</pre>", url=CMDI_URL)
    finding = _cmdi_finding(ref, payload="echo uid= gid=", payload_sent="echo uid= gid=")
    result = admit(finding, store, RUN)
    assert result.admitted is False and "part of the payload" in result.reason


def test_cmdi_unknown_marker_falls_back_to_generic_and_is_refused(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, f"<pre>{ID_OUTPUT}</pre>", url=CMDI_URL)
    finding = _cmdi_finding(
        ref, evidence=f"cmdi: {CMDI_URL} param host marker foo=")
    result = admit(finding, store, RUN)
    assert result.admitted is False and result.extractor == "generic"


def test_cmdi_without_a_payload_or_with_a_wrong_url_is_refused(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, f"<pre>{ID_OUTPUT}</pre>", url=CMDI_URL)
    no_payload = _cmdi_finding(ref, payload="", payload_sent="")
    assert admit(no_payload, store, RUN).admitted is False

    other = _cmdi_finding(ref, evidence="cmdi: http://other.test/ping?host=127.0.0.1 "
                                        "param host marker uid=")
    result = admit(other, store, RUN)
    assert result.admitted is False and "does not match" in result.reason


def test_a_mocked_confirmed_verdict_cannot_admit_an_unsupported_cmdi(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>host ok</p>", url=CMDI_URL)
    finding = _cmdi_finding(ref, llm_verdict="confirmed", llm_confidence=1.0,
                            verification_status="confirmed", confirmed_by="evaluator")
    result = admit(finding, store, RUN)
    assert result.admitted is False and result.verification_status_hint == UNVERIFIED


# ── command_injection: time-based rule (C6) — the refusal cases ─────────────
# The admission path with a finding produced by the real module against a
# delayed loopback server is in test_phase8b_wiring.py (live, not canned).

def test_cmdi_time_claim_with_both_fields_is_admitted(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>ok</p>", url=CMDI_URL, request_body=";sleep 5")
    result = admit(_cmdi_time_finding(ref), store, RUN)

    assert result.admitted is True and result.extractor == "command_injection"
    assert result.verification_status_hint == SUSPECTED
    assert "0.42s" in result.reason and "0.30s" in result.reason
    assert "not re-measured" in result.reason


def test_cmdi_time_claim_without_the_delay_fields_is_refused(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>ok</p>", url=CMDI_URL, request_body=";sleep 5")
    finding = _cmdi_time_finding(ref)
    finding.pop("measured_delay_seconds")
    finding.pop("delay_threshold_seconds")
    result = admit(finding, store, RUN)
    assert result.admitted is False
    assert "measured_delay_seconds" in result.reason and "fail closed" in result.reason


def test_cmdi_time_claim_with_non_numeric_or_boolean_fields_is_refused(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>ok</p>", url=CMDI_URL, request_body=";sleep 5")
    for extra in ({"measured_delay_seconds": True}, {"delay_threshold_seconds": True},
                  {"measured_delay_seconds": "5.0"}, {"delay_threshold_seconds": None}):
        assert admit(_cmdi_time_finding(ref, **extra), store, RUN).admitted is False


def test_cmdi_time_claim_below_or_with_a_non_positive_threshold_is_refused(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>ok</p>", url=CMDI_URL, request_body=";sleep 5")
    low = _cmdi_time_finding(ref, measured_delay_seconds=0.2)
    result = admit(low, store, RUN)
    assert result.admitted is False and "below its threshold" in result.reason

    zero = _cmdi_time_finding(ref, delay_threshold_seconds=0.0)
    result = admit(zero, store, RUN)
    assert result.admitted is False and "not a positive threshold" in result.reason


def test_cmdi_time_claim_with_a_reflected_payload_is_refused(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>you said: ;sleep 5</p>", url=CMDI_URL,
                 request_body=";sleep 5")
    result = admit(_cmdi_time_finding(ref), store, RUN)
    assert result.admitted is False and "reflection is not a time-based" in result.reason


def test_cmdi_time_claim_needs_the_payload_in_the_recorded_request(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>ok</p>", url=CMDI_URL, request_body="harmless")
    result = admit(_cmdi_time_finding(ref), store, RUN)
    assert result.admitted is False and "recorded request body" in result.reason
