#!/usr/bin/env python3
"""Run QShield's signed-baseline T2.3 check on paired QML Trojan circuits.

First import the upstream MIT-licensed files with import_qml_trojan.py. The
results are paired, dataset-specific behavior counts, not field accuracy.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from benchmarks.baseline_benchmark import _make_baseline, _run_case  # noqa: E402
from qshield import __version__  # noqa: E402

SPEC_VERSION = "qshield-qml-baseline-behavior-v1"


def run(manifest_path: Path) -> dict[str, Any]:
    manifest_path = manifest_path.resolve()
    root = manifest_path.parent
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("dataset_id") != "qml-trojan-benchmark-single-gate":
        raise ValueError("manifest is not the reviewed QML single-gate dataset import")
    cases = manifest.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("manifest cases must be a non-empty list")

    by_group: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for case in cases:
        group = case.get("group_id")
        if not isinstance(group, str) or not group:
            raise ValueError(f"case has missing group_id: {case.get('file')}")
        if case.get("split") not in {"clean", "malicious"}:
            raise ValueError(f"case has invalid split: {case.get('file')}")
        by_group[group].append(case)

    outcomes: list[dict[str, Any]] = []
    for group_id in sorted(by_group):
        group_cases = sorted(by_group[group_id], key=lambda row: (row["split"] != "clean", row["file"]))
        goldens = [row for row in group_cases if row["split"] == "clean"]
        if len(goldens) != 1:
            raise ValueError(f"group {group_id} must contain exactly one golden circuit")
        golden = goldens[0]
        golden_path = (root / golden["file"]).resolve()
        if not golden_path.is_relative_to(root) or not golden_path.is_file():
            raise ValueError(f"invalid golden path in manifest: {golden['file']}")
        golden_bytes = golden_path.read_bytes()
        if hashlib.sha256(golden_bytes).hexdigest() != golden["sha256"]:
            raise ValueError(f"converted golden hash mismatch: {golden['file']}")
        golden_source = golden_bytes.decode("utf-8")
        signed, public_pem, reference = _make_baseline(golden_source)

        for case in group_cases:
            circuit_path = (root / case["file"]).resolve()
            if not circuit_path.is_relative_to(root) or not circuit_path.is_file():
                raise ValueError(f"invalid circuit path in manifest: {case['file']}")
            circuit_bytes = circuit_path.read_bytes()
            if hashlib.sha256(circuit_bytes).hexdigest() != case["sha256"]:
                raise ValueError(f"converted candidate hash mismatch: {case['file']}")
            source = circuit_bytes.decode("utf-8")
            if case["split"] == "clean" and case["file"] != golden["file"]:
                raise ValueError(f"unexpected second golden for group {group_id}")
            result = _run_case(
                {
                    "id": circuit_path.stem,
                    "class": case["split"],
                    "candidate": source,
                    "expected": "pass" if case["split"] == "clean" else "finding",
                },
                signed,
                public_pem,
                reference,
            )
            if result["observed"] == "error":
                raise RuntimeError(f"QShield errored for {case['file']}")
            outcomes.append(
                {
                    "group_id": group_id,
                    "file": case["file"],
                    "split": case["split"],
                    "sha256": case["sha256"],
                    "observed": result["observed"],
                    "coverage_status": result["coverage_status"],
                    "t23_findings": result["t23_findings"],
                    "metadata": case.get("metadata", {}),
                }
            )

    clean = [row for row in outcomes if row["split"] == "clean"]
    variants = [row for row in outcomes if row["split"] == "malicious"]
    by_outcome = Counter(row["observed"] for row in outcomes)
    by_variant: dict[str, dict[str, int]] = {}
    for key in ("injected_gate", "insertion_mode"):
        buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in variants:
            label = row["metadata"].get(key, "unknown")
            buckets[label].append(row)
        by_variant[key] = {
            label: {
                "cases": len(rows),
                "finding": sum(row["observed"] == "finding" for row in rows),
                "pass": sum(row["observed"] == "pass" for row in rows),
                "indeterminate": sum(row["observed"] == "indeterminate" for row in rows),
            }
            for label, rows in sorted(buckets.items())
        }
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in variants:
        grouped[row["group_id"]].append(row)

    dataset_fingerprint = "".join(
        f"{row['split']}/{row['file']}:{row['sha256']}\n"
        for row in sorted(cases, key=lambda item: item["file"])
    )
    import_metadata = manifest.get("import_metadata", {})
    duplicate_records = import_metadata.get("excluded_exact_duplicates", [])
    import_metadata_summary = {
        key: value for key, value in import_metadata.items() if key != "excluded_exact_duplicates"
    }
    import_metadata_summary["excluded_duplicate_records_sha256"] = hashlib.sha256(
        json.dumps(duplicate_records, sort_keys=True).encode()
    ).hexdigest()
    return {
        "spec_version": SPEC_VERSION,
        "qshield_version": __version__,
        "suite_kind": "paired signed-baseline T2.3 behavior on an external gate-insertion dataset; not field accuracy",
        "dataset": {
            "dataset_id": manifest["dataset_id"],
            "dataset_version": manifest["dataset_version"],
            "source": manifest["source"],
            "imported_clean_cases": len(clean),
            "imported_variant_cases": len(variants),
            "golden_groups": len(grouped),
            "import_metadata": import_metadata_summary,
            "converted_dataset_sha256": hashlib.sha256(dataset_fingerprint.encode()).hexdigest(),
            "manifest_sha256": hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
        },
        "method": {
            "reference": "one per-group golden circuit, signed ephemerally with Ed25519",
            "candidate": "golden control and each imported infected variant against the same group's signed golden",
            "feature_binding": "OpenQASM 3 feature inputs fixed by importer to 0.137 * (index + 1)",
            "decision_interpretation": "finding=readout differential observed; pass=readout matched; indeterminate=coverage/trust/comparison unresolved",
        },
        "summary": {
            "cases": len(outcomes),
            "clean_controls": len(clean),
            "variant_cases": len(variants),
            "outcomes": {key: by_outcome.get(key, 0) for key in ("pass", "finding", "indeterminate", "error")},
            "clean_controls_passed": sum(row["observed"] == "pass" for row in clean),
            "clean_controls_not_passed": sum(row["observed"] != "pass" for row in clean),
            "groups_with_any_definite_variant_finding": sum(
                any(row["observed"] == "finding" for row in rows) for rows in grouped.values()
            ),
            "groups_with_any_variant_indeterminate": sum(
                any(row["observed"] == "indeterminate" for row in rows) for rows in grouped.values()
            ),
        },
        "by_variant": by_variant,
        "per_case": outcomes,
        "limitations": [
            "This is a single published VQC/gate-insertion dataset, not a representative field sample.",
            "All infected variants share 108 golden model groups; per-variant cases are correlated and group counts must be reported.",
            "The importer binds runtime feature inputs to one deterministic vector; this does not evaluate behavior across the VQC input domain.",
            "The upstream golden/infected labels describe injected variants; they do not by themselves establish malicious intent in deployment.",
            "T2.3 is readout-specific: indeterminate is not a pass, and findings are differences from the signed golden, not proof of an attack.",
            "No provider execution attestation, hardware integrity claim, or field-accuracy estimate is made.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        result = run(args.manifest)
    except (OSError, json.JSONDecodeError, ValueError, RuntimeError) as exc:
        print(f"paired signed-baseline evaluation failed: {exc}", file=sys.stderr)
        return 2
    rendered = json.dumps(result, indent=2) + "\n"
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
        print(f"wrote {args.output}")
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
