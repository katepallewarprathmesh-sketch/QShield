from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from benchmarks.holdout_evaluate import load_and_score  # noqa: E402, I001


PROVENANCE = {
    "dataset_id": "test-fixture",
    "dataset_version": "0.1",
    "source": "synthetic unit-test inputs",
    "collection_method": "authored for evaluator tests",
    "collection_date": "2026-11-12",
    "labeling_method": "declared test label",
    "labeler": "test suite",
    "split_policy": "one distinct file per split",
    "license_or_terms": "internal test fixture",
}


def _case(root: Path, name: str, split: str, label: str | None, source: str) -> dict:
    path = root / name
    path.write_text(source, encoding="utf-8")
    return {
        "file": name,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "split": split,
        "expected_threat": label,
    }


def _write_manifest(root: Path, cases: list[dict], **updates) -> Path:
    payload = {**PROVENANCE, "cases": cases, **updates}
    path = root / "manifest.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_holdout_report_declares_provenance_as_unverified(tmp_path: Path) -> None:
    clean = "OPENQASM 2.0;\nqreg q[1];\ncreg c[1];\nh q[0];\nmeasure q -> c;\n"
    changed = "OPENQASM 2.0;\nqreg q[1];\ncreg c[1];\nx q[0];\nmeasure q -> c;\n"
    cases = [
        _case(tmp_path, "clean.qasm", "clean", None, clean),
        _case(tmp_path, "changed.qasm", "malicious", "T2.3", changed),
    ]
    report = load_and_score(_write_manifest(tmp_path, cases))
    assert report["spec_version"] == "qshield-holdout-v1"
    assert report["provenance_declared_not_independently_verified"]["source"] == PROVENANCE["source"]
    assert report["dataset_counts"] == {"clean": 1, "malicious": 1}
    assert len(report["dataset_sha256"]) == 64
    assert any("not a production error rate" in item for item in report["limitations"])


def test_holdout_rejects_missing_provenance_and_path_traversal(tmp_path: Path) -> None:
    path = _write_manifest(tmp_path, [], source="")
    with pytest.raises(ValueError, match="source"):
        load_and_score(path)

    path = _write_manifest(tmp_path, [{"file": "../outside.qasm", "split": "clean", "sha256": "0" * 64}])
    with pytest.raises(ValueError, match="manifest directory"):
        load_and_score(path)


def test_holdout_rejects_hash_mismatch_and_duplicate_content(tmp_path: Path) -> None:
    source = "OPENQASM 2.0;\nqreg q[1];\n"
    item = _case(tmp_path, "one.qasm", "clean", None, source)
    item["sha256"] = "0" * 64
    with pytest.raises(ValueError, match="sha256 mismatch"):
        load_and_score(_write_manifest(tmp_path, [item]))

    first = _case(tmp_path, "one.qasm", "clean", None, source)
    second = _case(tmp_path, "two.qasm", "clean", None, source)
    with pytest.raises(ValueError, match=r"duplicate holdout path|duplicate circuit content"):
        load_and_score(_write_manifest(tmp_path, [first, second]))
