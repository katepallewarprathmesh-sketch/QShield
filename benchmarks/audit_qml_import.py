#!/usr/bin/env python3
"""Audit provenance and measured semantics of the pinned QML QASM import.

This does not run QShield detection or its holdout evaluator. It compares each
source QASM 3 circuit against its frozen converted QASM 2 file with a small,
independent statevector oracle for the dataset's reviewed gate subset.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "benchmarks"))
from qml_semantics_oracle import measurement_probabilities, simulate  # noqa: E402

from qshield import __version__  # noqa: E402

DATASET_COMMIT = "33b3f67743f4760031e0ccc71e1692a55bb070fc"
ARCHIVE_SHA256 = "a2b183766f082790b5b400409b44e591e04110bec33f18df1f868d5830f41f76"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def audit(source_root: Path, converted_root: Path, archive: Path | None = None) -> dict[str, Any]:
    source_root = source_root.resolve()
    converted_root = converted_root.resolve()
    inventory_path = source_root / "inventory.csv"
    manifest_path = converted_root / "manifest.json"
    inventory_bytes = inventory_path.read_bytes()
    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes)
    if manifest.get("dataset_version") != DATASET_COMMIT:
        raise ValueError("converted manifest is not for the pinned dataset revision")
    if manifest.get("dataset_id") != "qml-trojan-benchmark-single-gate":
        raise ValueError("converted manifest has unexpected dataset_id")
    if archive is not None and sha256(archive.read_bytes()) != ARCHIVE_SHA256:
        raise ValueError("upstream archive SHA-256 mismatch")

    rows = list(csv.DictReader(inventory_path.open(newline="", encoding="utf-8")))
    selected = [row for row in rows if row.get("kind") in {"golden", "infected"}]
    source_counts = Counter(row["kind"] for row in selected)
    if source_counts != Counter({"golden": 108, "infected": 1620}):
        raise ValueError(f"unexpected frozen source inventory: {dict(source_counts)}")

    cases = manifest.get("cases")
    if not isinstance(cases, list):
        raise TypeError("converted manifest cases must be a list")
    converted_by_source: dict[tuple[str, str], tuple[str, str]] = {}
    for case in cases:
        metadata = case["metadata"]
        key = (metadata["upstream_kind"], metadata["upstream_file"])
        if key in converted_by_source:
            raise ValueError(f"duplicate manifest source identity: {key}")
        converted_by_source[key] = (case["file"], case["sha256"])
    duplicates = manifest.get("import_metadata", {}).get("excluded_exact_duplicates", [])
    for duplicate in duplicates:
        key = ("infected", duplicate["source_file"])
        if key in converted_by_source:
            raise ValueError(f"deduplicated source also included as a case: {key}")
        converted_by_source[key] = (duplicate["canonical_file"], duplicate["converted_sha256"])
    if len(converted_by_source) != len(selected):
        raise ValueError("manifest plus duplicate records do not cover the source inventory")

    max_probability_difference = 0.0
    checked = 0
    for row in selected:
        key = (row["kind"], row["file"])
        relative_path, expected_converted_sha = converted_by_source[key]
        source_path = source_root / row["kind"] / row["file"]
        converted_path = converted_root / relative_path
        source_bytes = source_path.read_bytes()
        converted_bytes = converted_path.read_bytes()
        if sha256(source_bytes) != row["sha256"]:
            raise ValueError(f"source inventory hash mismatch: {row['file']}")
        if sha256(converted_bytes) != expected_converted_sha:
            raise ValueError(f"converted circuit hash mismatch: {relative_path}")
        source_state, source_measurements = simulate(source_bytes.decode("utf-8"), qasm3=True)
        converted_state, converted_measurements = simulate(converted_bytes.decode("utf-8"), qasm3=False)
        source_probs = measurement_probabilities(source_state, source_measurements)
        converted_probs = measurement_probabilities(converted_state, converted_measurements)
        if source_probs.shape != converted_probs.shape:
            raise ValueError(f"measurement width mismatch: {row['file']}")
        difference = float(abs(source_probs - converted_probs).max())
        max_probability_difference = max(max_probability_difference, difference)
        if difference > 1e-12:
            raise ValueError(f"measured semantics mismatch ({difference:g}): {row['file']}")
        checked += 1

    try:
        git_commit = subprocess.check_output(  # noqa: S603
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True  # noqa: S607
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        git_commit = "unknown"
    return {
        "spec_version": "qshield-qml-import-compatibility-v1",
        "qshield_version": __version__,
        "qshield_git_commit": git_commit,
        "dataset_id": manifest["dataset_id"],
        "dataset_commit": DATASET_COMMIT,
        "upstream_archive_sha256": ARCHIVE_SHA256,
        "source_inventory_sha256": sha256(inventory_bytes),
        "converted_manifest_sha256": sha256(manifest_bytes),
        "source_inventory": {key: source_counts[key] for key in ("golden", "infected")},
        "converted_unique": manifest["import_metadata"]["included_after_exact_deduplication"],
        "exact_duplicates_excluded": len(duplicates),
        "source_circuits_semantically_checked": checked,
        "maximum_absolute_measurement_probability_difference": max_probability_difference,
        "semantic_oracle": {
            "implementation": "benchmarks/qml_semantics_oracle.py; independent of QShield parser/evaluator",
            "supported_gates": ["h", "p", "ry", "cx", "x", "y", "z", "t"],
            "feature_binding": "input float at index i -> 0.137 * (i + 1)",
            "comparison": "full measured-outcome probability vectors; absolute tolerance 1e-12",
            "limitations": [
                "Specialized to this dataset's two-qubit circuits and reviewed gate subset.",
                "Checks measured distributions at one deterministic feature vector, not all input values or full unitary equivalence.",
                "Does not run QShield detector or holdout performance evaluation.",
            ],
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_root", type=Path, help="upstream results/full directory")
    parser.add_argument("converted_root", type=Path, help="directory containing converted manifest and circuits")
    parser.add_argument("--archive", type=Path, help="optional pinned upstream tarball to verify")
    parser.add_argument("--output", type=Path, help="write deterministic JSON report to this path")
    args = parser.parse_args()
    try:
        report = audit(args.source_root, args.converted_root, args.archive)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, KeyError) as exc:
        print(f"QML import compatibility audit failed: {exc}", file=sys.stderr)
        return 2
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
        print(f"verified {report['source_circuits_semantically_checked']} circuits; report: {args.output}")
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
