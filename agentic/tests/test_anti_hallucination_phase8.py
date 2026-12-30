"""Phase 8 gate tests — the ``lfi`` and ``ssti`` extractors (§L.5).

Every extractor is deterministic: a fixed parse of the finding's ``evidence``
line, verified against the stored evidence entry. Admission is ``suspected`` at
most; a mismatch drops the finding with a stated reason; a mocked "confirmed"
verdict cannot admit an unsupported finding. The time-based admission rule
(C6) reads the finding's ``measured_delay_seconds`` / ``delay_threshold_seconds``
fields and never re-measures the delay.
"""
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from agentic import anti_hallucination as gate
from agentic.anti_hallucination import SUSPECTED, UNVERIFIED, admit, finding_class
from agentic.evidence_store import EvidenceStore

RUN = "run-p8"
URL = "http://x.test/show?file=index"
PASSWD = ("root:x:0:0:root:/root:/bin/bash\n"
          "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
LFI_CLAIM = f"lfi: {URL} param file file passwd marker root:x:0:0:"
SSTI_CLAIM = f"ssti: {URL} param file expr {{{{7*7}}}} result 49"
TIME_CLAIM = f"ssti: {URL} param file time ; sleep 5 delay 5.2"


def _store(tmp_path):
    return EvidenceStore(RUN, output_dir=str(tmp_path))


def _entry(store, body, *, url=URL, request_body=None):
    return store.record(step=1, method="GET", url=url, response_status=200,
                        response_body=body, request_body=request_body)


def _lfi_finding(ref, **extra):
    finding = {"title": "Local File Inclusion via URL parameter 'file'", "url": URL,
               "severity": "HIGH", "cwe_id": "CWE-22", "module": "lfi",
               "type": "Local File Inclusion", "parameter": "file",
               "payload": "../../etc/passwd", "payload_sent": "../../etc/passwd",
               "evidence": LFI_CLAIM, "evidence_ref": ref}
    finding.update(extra)
    return finding


def _ssti_finding(ref, **extra):
    finding = {"title": "Server-Side Template Injection via URL parameter 'file'",
               "url": URL, "severity": "HIGH", "cwe_id": "CWE-1336", "module": "ssti",
               "type": "Server-Side Template Injection", "parameter": "file",
               "payload": "{{7*7}}", "payload_sent": "{{7*7}}",
               "evidence": SSTI_CLAIM, "evidence_ref": ref}
    finding.update(extra)
    return finding


def _time_finding(ref, **extra):
    finding = {"title": "Server-Side Template Injection (Time-Based) via 'file'",
               "url": URL, "severity": "HIGH", "cwe_id": "CWE-1336", "module": "ssti",
               "type": "Server-Side Template Injection", "parameter": "file",
               "payload": "; sleep 5", "payload_sent": "; sleep 5",
               "measured_delay_seconds": 5.2, "delay_threshold_seconds": 4.0,
               "evidence": TIME_CLAIM, "evidence_ref": ref}
    finding.update(extra)
    return finding


# ── Class resolution ────────────────────────────────────────────────────────

def test_finding_class_maps_the_phase8_modules():
    assert finding_class({"module": "lfi", "title": "x"}) == "lfi"
    assert finding_class({"module": "ssti", "title": "x"}) == "ssti"
    assert "lfi" in gate.EXTRACTORS and "ssti" in gate.EXTRACTORS
    assert "lfi" in gate._CLAIM_CLASSES and "ssti" in gate._CLAIM_CLASSES


def test_claim_parsers_parse_the_documented_shapes():
    assert gate._parse_lfi_claim(LFI_CLAIM) == {
        "kind": "file", "url": URL, "param": "file", "file_id": "passwd",
        "signature": "root:x:0:0:"}
    assert gate._parse_ssti_claim(SSTI_CLAIM) == {
        "kind": "expr", "url": URL, "param": "file", "expr": "{{7*7}}", "result": "49"}
    assert gate._parse_ssti_claim(TIME_CLAIM) == {
        "kind": "time", "url": URL, "param": "file", "payload": "; sleep 5",
        "delay": "5.2"}
    assert gate._parse_ssti_claim(f"ssti: {URL} param q expr <%= 7*7 %> result 49") == {
        "kind": "expr", "url": URL, "param": "q", "expr": "<%= 7*7 %>", "result": "49"}
    assert gate._parse_lfi_claim("not a claim") is None
    assert gate._parse_ssti_claim("") is None


# ── lfi extractor ───────────────────────────────────────────────────────────

def test_lfi_marker_pair_is_admitted_as_suspected(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, PASSWD)
    result = admit(_lfi_finding(ref), store, RUN)

    assert result.admitted is True and result.extractor == "lfi"
    assert result.verification_status_hint == SUSPECTED
    assert "root:x:0:0:" in result.reason


def test_lfi_without_the_confirm_string_is_refused(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "root:x:0:0: truncated")
    result = admit(_lfi_finding(ref), store, RUN)

    assert result.admitted is False and result.verification_status_hint == UNVERIFIED
    assert "marker pair is incomplete" in result.reason


def test_lfi_without_the_signature_is_refused(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "listing /bin/ and /sbin/ only")
    result = admit(_lfi_finding(ref), store, RUN)

    assert result.admitted is False and "does not appear verbatim" in result.reason


def test_lfi_unknown_file_id_or_wrong_signature_is_refused(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, PASSWD)
    unknown = _lfi_finding(ref, evidence=f"lfi: {URL} param file file hosts marker x:")
    result = admit(unknown, store, RUN)
    assert result.admitted is False and "not in the frozen marker table" in result.reason

    wrong = _lfi_finding(ref, evidence=f"lfi: {URL} param file file passwd marker /bin/")
    result = admit(wrong, store, RUN)
    assert result.admitted is False and "is not the signature" in result.reason


def test_lfi_url_mismatch_is_refused(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, PASSWD)
    other = _lfi_finding(
        ref, evidence="lfi: http://other.test/show?file=index param file file passwd "
                      "marker root:x:0:0:")
    result = admit(other, store, RUN)
    assert result.admitted is False and "does not match" in result.reason


def test_lfi_without_a_captured_body_is_refused(tmp_path):
    store = _store(tmp_path)
    ref = store.record(step=1, method="GET", url=URL, response_status=200,
                       response_body=None)
    assert admit(_lfi_finding(ref), store, RUN).admitted is False


def test_lfi_unparsed_claim_falls_back_to_generic(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "some odd evidence text")
    admitted = admit(_lfi_finding(ref, evidence="some odd evidence text"), store, RUN)
    assert admitted.admitted is True and admitted.extractor == "generic"
    refused = admit(_lfi_finding(ref, evidence="text not in the body"), store, RUN)
    assert refused.admitted is False


def test_a_mocked_confirmed_verdict_cannot_admit_an_unsupported_lfi(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "nothing to see here")
    finding = _lfi_finding(ref, llm_verdict="confirmed", llm_confidence=1.0,
                           verification_status="confirmed", confirmed_by="evaluator")
    result = admit(finding, store, RUN)
    assert result.admitted is False
    assert result.verification_status_hint == UNVERIFIED


def test_an_admitted_lfi_finding_is_only_ever_suspected(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, PASSWD)
    result = admit(_lfi_finding(ref, llm_verdict="confirmed", confirmed_by="evaluator"),
                   store, RUN)
    assert result.admitted is True and result.verification_status_hint == SUSPECTED
    assert result.verification_status_hint != "confirmed"


# ── ssti extractor (expression / result) ───────────────────────────────────

def test_ssti_computed_result_is_admitted_as_suspected(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>answer: 49</p>")
    result = admit(_ssti_finding(ref), store, RUN)

    assert result.admitted is True and result.extractor == "ssti"
    assert result.verification_status_hint == SUSPECTED
    assert "49" in result.reason


def test_ssti_wrong_result_is_refused(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>answer: 49</p>")
    finding = _ssti_finding(
        ref, evidence=f"ssti: {URL} param file expr {{{{7*7}}}} result 48")
    result = admit(finding, store, RUN)
    assert result.admitted is False and "is not 7*7 = '49'" in result.reason


def test_ssti_result_missing_from_the_body_is_refused(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>you said: {{7*7}}</p>")
    result = admit(_ssti_finding(ref), store, RUN)
    assert result.admitted is False and "does not appear in the captured" in result.reason


def test_ssti_expression_must_equal_the_finding_payload(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>answer: 49</p>")
    finding = _ssti_finding(ref, payload="{{7*7}}", payload_sent="${7*7}")
    result = admit(finding, store, RUN)
    assert result.admitted is False and "does not match the finding's payload" in result.reason


def test_ssti_expression_without_a_product_is_refused(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>answer: .</p>")
    finding = _ssti_finding(
        ref, payload="{{.}}", payload_sent="{{.}}",
        evidence=f"ssti: {URL} param file expr {{{{.}}}} result 49")
    result = admit(finding, store, RUN)
    assert result.admitted is False and "carries no numeric product" in result.reason


def test_ssti_number_boundary_rejects_a_longer_number(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>id 1490</p>")
    result = admit(_ssti_finding(ref), store, RUN)
    assert result.admitted is False


# ── time-based admission rule (C6) — canned finding, no live payloads ──────

def test_time_based_claim_with_both_fields_is_admitted(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>ok</p>", request_body="; sleep 5")
    result = admit(_time_finding(ref), store, RUN)

    assert result.admitted is True and result.extractor == "ssti"
    assert result.verification_status_hint == SUSPECTED
    assert "5.20s" in result.reason and "4.00s" in result.reason
    assert "not re-measured" in result.reason


def test_time_based_claim_without_the_delay_fields_is_refused(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>ok</p>", request_body="; sleep 5")
    finding = _time_finding(ref)
    finding.pop("measured_delay_seconds")
    finding.pop("delay_threshold_seconds")
    result = admit(finding, store, RUN)

    assert result.admitted is False
    assert "measured_delay_seconds" in result.reason and "fail closed" in result.reason


def test_time_based_claim_with_boolean_fields_is_refused(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>ok</p>", request_body="; sleep 5")
    finding = _time_finding(ref, measured_delay_seconds=True,
                            delay_threshold_seconds=True)
    assert admit(finding, store, RUN).admitted is False


def test_time_based_claim_below_the_threshold_is_refused(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>ok</p>", request_body="; sleep 5")
    finding = _time_finding(ref, measured_delay_seconds=3.9)
    result = admit(finding, store, RUN)
    assert result.admitted is False and "below its threshold" in result.reason


def test_time_based_claim_with_a_non_positive_threshold_is_refused(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>ok</p>", request_body="; sleep 5")
    finding = _time_finding(ref, delay_threshold_seconds=0.0)
    result = admit(finding, store, RUN)
    assert result.admitted is False and "not a positive threshold" in result.reason


def test_time_based_claim_with_a_reflected_payload_is_refused(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>you said: ; sleep 5</p>", request_body="; sleep 5")
    result = admit(_time_finding(ref), store, RUN)
    assert result.admitted is False and "reflection is not a time-based" in result.reason


def test_time_based_claim_needs_the_payload_in_the_recorded_request(tmp_path):
    store = _store(tmp_path)
    ref = _entry(store, "<p>ok</p>", request_body="harmless")
    result = admit(_time_finding(ref), store, RUN)
    assert result.admitted is False and "recorded request body" in result.reason


def test_shared_time_rule_is_the_same_helper_for_cmdi_later():
    # The rule lives in one shared helper: ssti dispatches to it and the cmdi
    # extractor (batch 8b) will use the same function (§L.5).
    assert gate._extract_time_claim.__module__ == gate.__name__
    assert ("uid=", "gid=", "groups=") == gate._CMDI_MARKERS
