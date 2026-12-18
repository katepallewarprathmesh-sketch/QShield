#!/usr/bin/env python3
"""Convert the pinned QML Trojan benchmark into QShield's declared holdout format.

The conversion binds feature inputs to deterministic constants so QShield's
static QASM 2 parser can analyze gate structure. This is a structural check,
not a runtime VQC evaluation. The source dataset and license are not bundled.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from qshield.core.parsers.qasm_parser import parse_qasm  # noqa: E402

UPSTREAM_URL = "https://github.com/DanielRamon10/qml-trojan-benchmark"
DATASET_COMMIT = "33b3f67743f4760031e0ccc71e1692a55bb070fc"
UPSTREAM_ARCHIVE_SHA256 = "a2b183766f082790b5b400409b44e591e04110bec33f18df1f868d5830f41f76"
DATASET_ID = "qml-trojan-benchmark-single-gate"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def convert_qasm3_to_qasm2(source: str) -> str:
    """Normalize this dataset's simple QASM 3 declarations and bind inputs.

    This intentionally accepts only the reviewed syntax in the pinned dataset:
    individual named qubits, one bit register, scalar float inputs, standard
    gates, barriers, and measurement assignments. Unknown structure fails
    closed rather than being dropped by a broad text rewrite.
    """
    qubits = re.findall(r"(?m)^\s*qubit\s+([A-Za-z_]\w*)\s*;\s*$", source)
    if not qubits or len(set(qubits)) != len(qubits):
        raise ValueError("expected unique scalar qubit declarations")
    bit_decls = re.findall(r"(?m)^\s*bit\[(\d+)\]\s+([A-Za-z_]\w*)\s*;\s*$", source)
    if len(bit_decls) != 1:
        raise ValueError("expected exactly one sized bit declaration")
    bit_width, bit_name = bit_decls[0]
    inputs = re.findall(r"(?m)^\s*input\s+float\[\d+\]\s+([A-Za-z_]\w*)\s*;\s*$", source)

    text = re.sub(r"(?m)^\s*input\s+float\[\d+\]\s+[A-Za-z_]\w*\s*;\s*$", "", source)
    for index, name in enumerate(inputs):
        # A deterministic representative feature vector, identical for each
        # golden/variant pair and independent of attack labels.
        value = f"{(index + 1) * 0.137:.6f}"
        text = re.sub(rf"\b{re.escape(name)}\b", value, text)

    text = re.sub(r"(?m)^\s*qubit\s+[A-Za-z_]\w*\s*;\s*$", "", text)
    text = re.sub(r"(?m)^\s*bit\[\d+\]\s+[A-Za-z_]\w*\s*;\s*$", "", text)
    text = re.sub(r"(?m)^\s*OPENQASM\s+3(?:\.0)?\s*;\s*$", "", text)
    text = re.sub(r'(?m)^\s*include\s+"stdgates\.inc"\s*;\s*$', "", text)

    qreg_map = {name: f"q[{index}]" for index, name in enumerate(qubits)}
    for name, index_ref in qreg_map.items():
        text = re.sub(rf"\b{re.escape(name)}\b", index_ref, text)

    measure_pattern = rf"\b{re.escape(bit_name)}\[(\d+)\]\s*=\s*measure\s+q\[(\d+)\]\s*;"
    text, measurement_count = re.subn(
        measure_pattern,
        r"measure q[\2] -> c[\1];",
        text,
    )
    if measurement_count != int(bit_width):
        raise ValueError(f"expected {bit_width} measurement assignments, found {measurement_count}")

    # There should be no dataset-specific identifiers left after the closed
    # transformations above. Parse each converted artifact immediately.
    header = (
        "OPENQASM 2.0;\ninclude \"qelib1.inc\";\n"
        f"qreg q[{len(qubits)}];\ncreg c[{bit_width}];\n"
    )
    converted = header + text
    circuit = parse_qasm(converted, name="qml-trojan-import")
    if circuit.metadata.get("warnings"):
        raise ValueError(f"converted QASM has parser warnings: {circuit.metadata['warnings']}")
    return converted


def build_holdout(source_root: Path, output_root: Path) -> dict[str, Any]:
    """Convert goldens and single-gate infected files; write a manifest."""
    source_root = source_root.resolve()
    output_root = output_root.resolve()
    inventory_path = source_root / "inventory.csv"
    if not inventory_path.is_file():
        raise FileNotFoundError(f"missing dataset inventory: {inventory_path}")

    output_root.mkdir(parents=True, exist_ok=True)
    circuits_dir = output_root / "circuits"
    circuits_dir.mkdir(parents=True, exist_ok=True)
    entries: list[dict[str, str]] = []
    excluded_duplicates: list[dict[str, str]] = []
    seen_converted: dict[str, dict[str, str]] = {}
    seen_output_names: set[str] = set()
    source_counts = {"golden": 0, "infected": 0}

    with inventory_path.open(newline="", encoding="utf-8") as handle:
        rows = csv.DictReader(handle)
        if not {"kind", "file", "sha256"}.issubset(rows.fieldnames or []):
            raise ValueError("upstream inventory is missing kind/file/sha256 columns")
        selected = [row for row in rows if row["kind"] in ("golden", "infected")]

    for row in sorted(selected, key=lambda item: (item["kind"], item["file"])):
        kind = row["kind"]
        source_counts[kind] += 1
        original_path = source_root / kind / row["file"]
        if not original_path.is_file():
            raise FileNotFoundError(f"inventory references missing file: {original_path}")
        original_bytes = original_path.read_bytes()
        original_sha = _sha256(original_bytes)
        if original_sha != row["sha256"]:
            raise ValueError(f"upstream source hash mismatch: {row['file']}")
        converted = convert_qasm3_to_qasm2(original_bytes.decode("utf-8"))
        converted_bytes = converted.encode("utf-8")
        converted_sha = _sha256(converted_bytes)
        split = "clean" if kind == "golden" else "malicious"
        group_id = Path(row["file"]).stem.split("__", 1)[0]
        metadata: dict[str, str] = {"upstream_kind": kind, "upstream_file": row["file"]}
        if kind == "infected":
            suffix = Path(row["file"]).stem.split("__", 1)[1]
            parts = suffix.split("_")
            metadata["injected_gate"] = parts[0]
            metadata["insertion_mode"] = parts[1]

        if converted_sha in seen_converted:
            canonical = seen_converted[converted_sha]
            if canonical["split"] != split:
                raise ValueError(f"converted clean/malicious collision: {row['file']}")
            excluded_duplicates.append(
                {
                    "source_file": row["file"],
                    "source_sha256": original_sha,
                    "converted_sha256": converted_sha,
                    "canonical_file": canonical["file"],
                    "reason": "exact converted-content duplicate; not double-counted",
                }
            )
            continue

        output_name = f"{split}-{Path(row['file']).stem}.qasm"
        if output_name in seen_output_names:
            output_name = f"{split}-{Path(row['file']).stem}-{original_sha[:8]}.qasm"
        seen_output_names.add(output_name)
        relative = f"circuits/{output_name}"
        (output_root / relative).write_bytes(converted_bytes)
        case: dict[str, Any] = {
            "file": relative,
            "sha256": converted_sha,
            "split": split,
            "expected_threat": None if split == "clean" else "T1.1",
            "source_sha256": original_sha,
            "group_id": group_id,
            "metadata": metadata,
        }
        entries.append(case)
        seen_converted[converted_sha] = {"file": relative, "split": split}

    if not source_counts["golden"] or not source_counts["infected"]:
        raise ValueError("upstream inventory must contain golden and infected cases")

    manifest = {
        "dataset_id": DATASET_ID,
        "dataset_version": DATASET_COMMIT,
        "source": f"{UPSTREAM_URL}/tree/{DATASET_COMMIT}",
        "collection_method": (
            "Pinned upstream full results; imported goldens and single-gate infected circuits only. "
            "Backdoor examples are excluded. OpenQASM 3 input features are deterministically bound "
            "to 0.137, 0.274, 0.411, ... for structural parsing."
        ),
        "collection_date": "2026-11-12 retrieval from pinned public revision",
        "labeling_method": "upstream inventory labels: golden=clean, infected=single-gate transpiler insertion",
        "labeler": "upstream dataset authors; QShield importer preserves the published labels",
        "split_policy": "all variants retained with their golden model group_id; file-level cases are clustered",
        "license_or_terms": "MIT license in upstream repository; preserve upstream LICENSE with the dataset",
        "cases": entries,
        "import_metadata": {
            "source_inventory": "results/full/inventory.csv",
            "upstream_archive_sha256": UPSTREAM_ARCHIVE_SHA256,
            "source_file_counts": source_counts,
            "included_after_exact_deduplication": {
                split: sum(1 for entry in entries if entry["split"] == split)
                for split in ("clean", "malicious")
            },
            "excluded_exact_duplicates": excluded_duplicates,
            "exact_duplicates_excluded": len(excluded_duplicates),
            "feature_binding": "input float index i -> 0.137 * (i + 1)",
        },
    }
    (output_root / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_root", type=Path, help="upstream results/full directory")
    parser.add_argument("output_root", type=Path, help="destination for converted circuits and manifest")
    args = parser.parse_args()
    try:
        manifest = build_holdout(args.source_root, args.output_root)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        print(f"QML Trojan import failed: {exc}", file=sys.stderr)
        return 2
    print(
        f"imported {len(manifest['cases'])} unique QASM circuits; "
        f"excluded {manifest['import_metadata']['exact_duplicates_excluded']} exact duplicates; "
        f"manifest: {args.output_root / 'manifest.json'}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
