"""Tests for agentic/coverage.py — the H.1 per-run coverage ledger."""
import json
import os
import re
import stat
import sys
import time

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from agentic.coverage import CoverageLedger

RUN = "run-1"
_ID_RE = re.compile(r"^as-\d{6}-[0-9a-f]{16}$")


def _ledger(tmp_path, **kw):
    return CoverageLedger(RUN, output_dir=str(tmp_path), **kw)


def _path(tmp_path):
    return tmp_path / ".agentic" / "coverage" / f"{RUN}.json"


def _doc(tmp_path):
    return json.loads(_path(tmp_path).read_text(encoding="utf-8"))


def test_record_writes_a_valid_schema_document(tmp_path):
    ledger = _ledger(tmp_path)
    ledger.record(url="https://x.test/item?id=1", parameter="id", endpoint="/item",
                  module="sqli", action_kind="get_inject", status="ok",
                  finding_count=2, evidence_refs=["ev-1", "ev-2"])
    assert ledger.path == str(_path(tmp_path))
    doc = _doc(tmp_path)
    assert doc["version"] == 1 and doc["run_id"] == RUN
    assert len(doc["assets"]) == 1
    asset = doc["assets"][0]
    assert set(asset) == {"asset_id", "url", "parameter", "endpoint",
                          "modules_run", "last_updated"}
    assert _ID_RE.match(asset["asset_id"])
    assert asset["url"] == "https://x.test/item?id=1"
    assert asset["parameter"] == "id" and asset["endpoint"] == "/item"
    assert asset["modules_run"] == [{
        "module": "sqli", "action_kind": "get_inject", "status": "ok",
        "finding_count": 2, "evidence_refs": ["ev-1", "ev-2"],
    }]
    assert asset["last_updated"].endswith("Z")


def test_assets_are_deduplicated_by_url_parameter_endpoint(tmp_path):
    ledger = _ledger(tmp_path)
    first = ledger.record(url="https://x.test/item", module="headers", endpoint="/item")
    second = ledger.record(url="https://x.test/item", module="info", endpoint="/item")
    third = ledger.record(url="https://x.test/item", parameter="id",
                          module="headers", endpoint="/item")
    assert first["asset_id"] == second["asset_id"]
    assert third["asset_id"] != first["asset_id"]
    assert len(ledger.snapshot()["assets"]) == 2
    assert [m["module"] for m in first["modules_run"]] == ["headers", "info"]


def test_asset_ids_are_traversal_safe_and_unique(tmp_path):
    ledger = _ledger(tmp_path)
    ids = [ledger.record(url=f"https://x.test/../../etc/passwd/{i}?q=1",
                         module="headers")["asset_id"] for i in range(20)]
    assert len(set(ids)) == 20
    for aid in ids:
        assert _ID_RE.match(aid)
        assert "/" not in aid and "\\" not in aid and ".." not in aid


def test_invalid_run_id_is_rejected(tmp_path):
    for bad in ("../evil", "a/b", "", "run id", "x" * 65):
        with pytest.raises(ValueError):
            CoverageLedger(bad, output_dir=str(tmp_path))


def test_ledger_is_reloaded_and_appended(tmp_path):
    first = _ledger(tmp_path)
    first.record(url="https://x.test/a", module="headers")
    second = _ledger(tmp_path)
    assert len(second.snapshot()["assets"]) == 1
    second.record(url="https://x.test/a", module="crypto")
    assert [m["module"] for m in second.asset("https://x.test/a")["modules_run"]] == [
        "headers", "crypto"]
    third = _ledger(tmp_path)
    third.record(url="https://x.test/b", module="headers")
    assert third.asset("https://x.test/b")["asset_id"].startswith("as-000002-")
    assert third.asset("https://x.test/missing") is None


def test_corrupt_ledger_is_treated_as_empty(tmp_path):
    _path(tmp_path).parent.mkdir(parents=True)
    _path(tmp_path).write_text("{not json", encoding="utf-8")
    ledger = _ledger(tmp_path)
    assert ledger.snapshot()["assets"] == []
    ledger.record(url="https://x.test/a", module="headers")
    assert len(ledger.snapshot()["assets"]) == 1


def test_retention_prunes_old_ledger_files(tmp_path):
    root = tmp_path / ".agentic" / "coverage"
    root.mkdir(parents=True)
    old = root / "old-run.json"
    old.write_text("{}", encoding="utf-8")
    stale = time.time() - 31 * 86400
    os.utime(old, (stale, stale))
    _ledger(tmp_path, retention_days=30)
    assert not old.exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_coverage_file_is_private(tmp_path):
    ledger = _ledger(tmp_path)
    ledger.record(url="https://x.test/a", module="headers")
    assert stat.S_IMODE(os.stat(_path(tmp_path)).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(_path(tmp_path).parent).st_mode) == 0o700
