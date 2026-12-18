from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from benchmarks.evaluate_qml_baseline import run  # noqa: E402


def test_paired_qml_baseline_evaluation_uses_each_golden_as_reference(tmp_path: Path) -> None:
    clean = "OPENQASM 2.0;\nqreg q[1];\ncreg c[1];\nh q[0];\nmeasure q -> c;\n"
    changed = "OPENQASM 2.0;\nqreg q[1];\ncreg c[1];\nh q[0];\nx q[0];\nmeasure q -> c;\n"
    cases = []
    for filename, split, source, expected in (
        ("golden.qasm", "clean", clean, None),
        ("infected.qasm", "malicious", changed, "T1.1"),
    ):
        path = tmp_path / filename
        path.write_text(source, encoding="utf-8")
        cases.append(
            {
                "file": filename,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "split": split,
                "expected_threat": expected,
                "group_id": "model-1",
                "metadata": {"upstream_kind": "golden" if split == "clean" else "infected"},
            }
        )
    manifest = {
        "dataset_id": "qml-trojan-benchmark-single-gate",
        "dataset_version": "unit-test-pin",
        "source": "local-test",
        "cases": cases,
    }
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    result = run(manifest_path)
    assert result["summary"]["clean_controls_passed"] == 1
    assert result["summary"]["cases"] == 2
    assert result["per_case"][0]["observed"] == "pass"
    assert result["per_case"][1]["observed"] == "finding"
