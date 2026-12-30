"""Tests for agentic/evidence_store.py — traversal-safe ids, redaction of both
request and response bodies/headers, cookies never stored, bounded excerpts."""
import json
import os
import re
import stat
import sys
import time

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from agentic.evidence_store import (RESPONSE_HEADER_RETENTION, EvidenceCapExceeded,
                                    EvidenceStore, EvidenceStoreError, redact)

_ID_RE = re.compile(r"^ev-\d{6}-[0-9a-f]{16}$")


def test_ids_are_traversal_safe_and_unique(tmp_path):
    store = EvidenceStore("run1", output_dir=str(tmp_path))
    ids = [store.record(step=0, method="GET", url="https://x.test/") for _ in range(5)]
    assert len(set(ids)) == 5
    for eid in ids:
        assert _ID_RE.match(eid)
        assert "/" not in eid and "\\" not in eid and ".." not in eid


def test_redacts_request_and_response_bodies(tmp_path):
    store = EvidenceStore("run1", output_dir=str(tmp_path))
    secret_req = "username=admin&password=hunter2&api_key=ABCDEF12345"
    secret_resp = ("Authorization: Bearer abc.def.ghi\n"
                   "token=eyJhbGciOiAiSFMyNTYi.payloadpart.signaturepart")
    eid = store.record(
        step=1, method="POST", url="https://x.test/login",
        request_body=secret_req, response_body=secret_resp,
    )
    entry = store.get(eid)
    req = entry["request"]["body_excerpt"]
    resp = entry["response"]["body_excerpt"]
    assert "hunter2" not in req and "ABCDEF12345" not in req
    assert "[REDACTED]" in req
    assert "Bearer abc.def.ghi" not in resp
    assert "eyJhbGciOiAiSFMyNTYi.payloadpart.signaturepart" not in resp


def test_cookies_and_auth_headers_never_stored(tmp_path):
    store = EvidenceStore("run1", output_dir=str(tmp_path))
    eid = store.record(
        step=0, method="GET", url="https://x.test/",
        request_headers={"Cookie": "session=abc", "Content-Type": "text/html"},
        response_headers={"Set-Cookie": "session=xyz; HttpOnly",
                          "Server": "nginx", "Content-Type": "text/html"},
    )
    entry = store.get(eid)
    assert "Cookie" not in entry["request"]["headers"]
    assert "Set-Cookie" not in entry["response"]["headers"]
    assert entry["response"]["headers"].get("Server") == "nginx"
    assert entry["request"]["headers"].get("Content-Type") == "text/html"


def test_excerpt_is_bounded():
    assert len(redact("A" * 5000)) == 512
    assert redact(None) is None


def test_len_and_ids(tmp_path):
    store = EvidenceStore("run1", output_dir=str(tmp_path))
    store.record(step=0, method="GET", url="https://x.test/")
    store.record(step=0, method="GET", url="https://x.test/y")
    assert len(store) == 2
    assert len(store.ids()) == 2


# ── Phase 2: per-request persistence (§G.1) ──────────────────────────────────

def _store(tmp_path, **kw):
    return EvidenceStore("run1", output_dir=str(tmp_path), **kw)


def _run_dir(tmp_path, run_id="run1"):
    return tmp_path / ".agentic" / "evidence" / run_id


def test_one_file_per_request_under_the_run_directory(tmp_path):
    store = _store(tmp_path)
    ids = [store.record(step=i, method="GET", url=f"https://x.test/{i}") for i in range(3)]
    run_dir = _run_dir(tmp_path)
    assert store.run_dir == str(run_dir)
    assert sorted(p.name for p in run_dir.iterdir()) == sorted(f"{eid}.json" for eid in ids)
    for eid in ids:
        doc = json.loads((run_dir / f"{eid}.json").read_text(encoding="utf-8"))
        assert doc["id"] == eid and doc["run_id"] == "run1"
        assert doc["request"]["url"].startswith("https://x.test/")


def test_file_name_comes_from_the_generated_id_not_the_url(tmp_path):
    store = _store(tmp_path)
    eid = store.record(step=0, method="GET", url="https://x.test/../../etc/passwd?q=a")
    assert "/" not in eid and "\\" not in eid and ".." not in eid and "passwd" not in eid
    assert (_run_dir(tmp_path) / f"{eid}.json").is_file()


@pytest.mark.parametrize("bad", ["../evil", "a/b", "a\\b", "..", ".", "", "x" * 65,
                                 "run id", "run\x00id", "run%2fid"])
def test_run_id_is_validated_against_traversal(tmp_path, bad):
    with pytest.raises(ValueError):
        EvidenceStore(bad, output_dir=str(tmp_path))


def test_get_rejects_traversal_shaped_ids(tmp_path):
    store = _store(tmp_path)
    assert store.get("../../etc/passwd") is None
    assert store.get("ev-000001-0000000000000000.json") is None
    with pytest.raises(EvidenceStoreError):
        store._entry_path("../../etc/passwd")


def test_redaction_happens_before_persistence(tmp_path):
    store = _store(tmp_path)
    eid = store.record(
        step=1, method="POST", url="https://x.test/login",
        request_headers={"Content-Type": "application/x-www-form-urlencoded",
                         "Cookie": "session=abc123"},
        request_body="username=admin&password=hunter2&api_key=ABCDEF12345",
        response_status=200,
        response_headers={"Set-Cookie": "session=xyz789; HttpOnly", "Server": "nginx"},
        response_body=("Authorization: Bearer abc.def.ghi\n"
                       "token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop\n"
                       "AKIAIOSFODNN7EXAMPLE"),
    )
    raw = (_run_dir(tmp_path) / f"{eid}.json").read_text(encoding="utf-8")
    for secret in ("hunter2", "ABCDEF12345", "abc123", "xyz789", "abc.def.ghi",
                   "eyJhbGciOiJIUzI1NiJ9", "AKIAIOSFODNN7EXAMPLE"):
        assert secret not in raw
    assert "[REDACTED]" in raw
    doc = json.loads(raw)
    assert "Cookie" not in doc["request"]["headers"]
    assert "Set-Cookie" not in doc["response"]["headers"]
    assert doc["response"]["headers"]["Server"] == "nginx"


_SECRETS = [
    ("Authorization: Bearer abc.def.ghi", "abc.def.ghi"),
    ("Bearer abc.def.ghi", "abc.def.ghi"),
    ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop", "eyJhbGciOiJIUzI1NiJ9"),
    ("api_key=ABCDEF12345", "ABCDEF12345"),
    ("password=hunter2", "hunter2"),
    ("token=abc123def456", "abc123def456"),
    ("AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
]


@pytest.mark.parametrize("payload,secret", _SECRETS)
def test_required_secrets_are_redacted_in_request_and_response(tmp_path, payload, secret):
    store = _store(tmp_path)
    eid = store.record(step=0, method="POST", url="https://x.test/",
                       request_body=payload, response_body=payload)
    doc = json.loads((_run_dir(tmp_path) / f"{eid}.json").read_text(encoding="utf-8"))
    for side in ("request", "response"):
        excerpt = doc[side]["body_excerpt"]
        assert secret not in excerpt
        assert "[REDACTED]" in excerpt


def test_excerpt_is_capped_at_512_after_scrubbing(tmp_path):
    store = _store(tmp_path)
    eid = store.record(step=0, method="GET", url="https://x.test/",
                       response_body="A" * 499 + " AKIAIOSFODNN7EXAMPLE")
    excerpt = store.get(eid)["response"]["body_excerpt"]
    # Scrubbed first (the whole key is gone), then bounded to 512 chars.
    assert excerpt == "A" * 499 + " [REDACTED]"
    assert len(excerpt) <= 512
    assert "AKIA" not in excerpt and "IOSF" not in excerpt


def test_redact_truncates_to_512_without_leaking_a_straddling_key():
    out = redact("A" * 499 + " AKIAIOSFODNN7EXAMPLE")
    assert out == "A" * 499 + " [REDACTED]"
    assert len(redact("B" * 5000)) == 512


def test_size_cap_stops_cleanly_and_records_stop_reason(tmp_path):
    store = _store(tmp_path)
    first = store.record(step=0, method="GET", url="https://x.test/", response_body="x" * 100)
    assert store.total_bytes > 0 and store.stop_reason is None
    store.max_total_bytes = store.total_bytes + 10      # just above the first entry
    with pytest.raises(EvidenceCapExceeded):
        store.record(step=1, method="GET", url="https://x.test/2", response_body="y" * 100)
    assert store.stop_reason == "evidence_cap"
    assert len(store) == 1
    assert sorted(p.name for p in _run_dir(tmp_path).iterdir()) == [f"{first}.json"]
    # The store stays closed: later calls fail with the same reason and write nothing.
    with pytest.raises(EvidenceCapExceeded):
        store.record(step=2, method="GET", url="https://x.test/3")
    assert sorted(p.name for p in _run_dir(tmp_path).iterdir()) == [f"{first}.json"]


def test_cap_can_be_hit_by_the_very_first_entry(tmp_path):
    store = _store(tmp_path, max_total_bytes=10)
    with pytest.raises(EvidenceCapExceeded):
        store.record(step=0, method="GET", url="https://x.test/")
    assert store.stop_reason == "evidence_cap"
    assert list(_run_dir(tmp_path).iterdir()) == []


def test_retention_prunes_old_run_directories_on_start(tmp_path):
    root = tmp_path / ".agentic" / "evidence"
    old = root / "old-run"
    old.mkdir(parents=True)
    (old / "x.json").write_text("{}", encoding="utf-8")
    fresh = root / "fresh-run"
    fresh.mkdir(parents=True)
    stale = time.time() - 31 * 86400
    os.utime(old, (stale, stale))

    _store(tmp_path)

    assert not old.exists()
    assert fresh.exists()
    assert (root / "run1").is_dir()


def test_retention_can_be_disabled(tmp_path):
    root = tmp_path / ".agentic" / "evidence"
    old = root / "old-run"
    old.mkdir(parents=True)
    stale = time.time() - 31 * 86400
    os.utime(old, (stale, stale))
    _store(tmp_path, retention_days=0)
    assert old.exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_files_and_directories_are_private(tmp_path):
    store = _store(tmp_path)
    eid = store.record(step=0, method="GET", url="https://x.test/")
    root = tmp_path / ".agentic" / "evidence"
    assert stat.S_IMODE(os.stat(tmp_path / ".agentic").st_mode) == 0o700
    assert stat.S_IMODE(os.stat(root).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(root / "run1").st_mode) == 0o700
    assert stat.S_IMODE(os.stat(root / "run1" / f"{eid}.json").st_mode) == 0o600


def test_symlinked_run_directory_is_refused(tmp_path):
    root = tmp_path / ".agentic" / "evidence"
    root.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    try:
        os.symlink(outside, root / "run1", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available on this platform")
    with pytest.raises(EvidenceStoreError):
        EvidenceStore("run1", output_dir=str(tmp_path))
    assert list(outside.iterdir()) == []


def test_symlinked_evidence_root_is_refused(tmp_path):
    root = tmp_path / ".agentic" / "evidence"
    root.parent.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    try:
        os.symlink(outside, root, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available on this platform")
    with pytest.raises(EvidenceStoreError):
        EvidenceStore("run1", output_dir=str(tmp_path))


def test_entry_is_readable_from_disk_by_a_new_store(tmp_path):
    store = _store(tmp_path)
    eid = store.record(step=0, method="GET", url="https://x.test/", response_body="ok")
    fresh = EvidenceStore("run1", output_dir=str(tmp_path))
    assert eid not in fresh.ids()
    assert fresh.get(eid)["response"]["body_excerpt"] == "ok"


# ── Phase 4 (§I.2): widened response-header retention + headers_scope ────────

_AUDITED_RESPONSE_HEADERS = {
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'self'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=()",
    "Strict-Transport-Security": "max-age=31536000",
    "X-XSS-Protection": "0",
    "X-Powered-By": "PHP/8.1.0",
    "X-AspNet-Version": "4.0.30319",
    "X-AspNetMvc-Version": "5.2",
    "Via": "1.1 proxy",
}


def test_response_headers_retain_the_audited_set_but_never_secrets(tmp_path):
    store = _store(tmp_path)
    headers = dict(_AUDITED_RESPONSE_HEADERS)
    headers.update({"Set-Cookie": "session=xyz; HttpOnly", "Cookie": "a=b",
                    "Authorization": "Bearer abc.def.ghi", "X-Custom-Internal": "nope"})
    eid = store.record(step=0, method="GET", url="https://x.test/",
                       response_headers=headers, response_status=200)
    stored = store.get(eid)["response"]["headers"]

    assert stored == _AUDITED_RESPONSE_HEADERS
    assert "Set-Cookie" not in stored and "Authorization" not in stored
    assert "X-Custom-Internal" not in stored
    assert RESPONSE_HEADER_RETENTION == {name.lower() for name in _AUDITED_RESPONSE_HEADERS} | {
        "content-type", "content-length", "location", "server"}


def test_request_headers_keep_the_narrow_allow_list(tmp_path):
    store = _store(tmp_path)
    eid = store.record(step=0, method="GET", url="https://x.test/",
                       request_headers={"Content-Type": "application/json",
                                        "X-Frame-Options": "DENY",
                                        "Authorization": "Bearer abc.def.ghi"})
    assert store.get(eid)["request"]["headers"] == {"Content-Type": "application/json"}


def test_headers_scope_defaults_to_allowlist_and_marks_complete_captures(tmp_path):
    store = _store(tmp_path)
    partial = store.record(step=0, method="GET", url="https://x.test/",
                           response_headers={"Server": "nginx"})
    complete = store.record(step=1, method="GET", url="https://x.test/",
                            response_headers={"Server": "nginx"},
                            response_headers_complete=True)

    assert store.get(partial)["response"]["headers_scope"] == "allowlist"
    assert store.get(complete)["response"]["headers_scope"] == "complete"
    # The scope marker is persisted alongside the entry:
    raw = (_run_dir(tmp_path) / f"{complete}.json").read_text(encoding="utf-8")
    assert json.loads(raw)["response"]["headers_scope"] == "complete"
