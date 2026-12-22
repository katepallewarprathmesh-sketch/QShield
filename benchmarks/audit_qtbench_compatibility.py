#!/usr/bin/env python3
"""Verify the pinned QTBench V1-E archive and QASM compatibility by source.

This is a provenance/compatibility audit only. It does not score QShield
findings, train a detector, or process RevLib-derived circuits semantically.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path, PurePosixPath
from typing import Any
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from qshield import __version__  # noqa: E402
from qshield.core.parsers.qasm_parser import parse_qasm  # noqa: E402

TAG = "qtbench-v1-e-r1"
COMMIT = "c2e2d94ff3479ca5f99cb811c4758bcc71a04663"
MANIFEST_SHA256 = "4534f66eeed1834664ecdda64a8f08f539cab8a2e704e76a76f5c96b513695dd"
DATASET_PREFIX = "results/datasets/dataset_trojan_v1e/"
EXPECTED_SOURCE_ROWS = {
    "QASMBench": {"golden": 82, "infected": 820},
    "other": {"golden": 176, "infected": 1760},
    "revlib": {"golden": 226, "infected": 2260},
}


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def audit_archive(archive_path: Path) -> dict[str, Any]:
    archive_path = archive_path.resolve()
    archive_sha = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    with ZipFile(archive_path) as archive:
        names = archive.namelist()
        roots = {name.split("/", 1)[0] for name in names if "/" in name}
        if len(roots) != 1:
            raise ValueError("archive must contain one repository root directory")
        root_name = roots.pop()
        if root_name != f"IC-QT-2026-{COMMIT}":
            raise ValueError(f"archive root does not match pinned commit: {root_name}")
        root = root_name + "/"
        manifest_path = root + DATASET_PREFIX + "MANIFEST.sha256"
        metadata_path = root + DATASET_PREFIX + "full/metadata_erratum.csv"
        license_path = root + "LICENSE-DATA"
        for required in (manifest_path, metadata_path, license_path):
            if required not in names:
                raise ValueError(f"missing required archive file: {required}")

        manifest_bytes = archive.read(manifest_path)
        manifest_sha = _sha256(manifest_bytes)
        if manifest_sha != MANIFEST_SHA256:
            raise ValueError("dataset manifest checksum does not match maintainer-provided value")
        file_hashes: dict[str, str] = {}
        for line in manifest_bytes.decode("utf-8").splitlines():
            expected, relative = line.split("  ", 1)
            manifest_path_obj = PurePosixPath(relative)
            if manifest_path_obj.is_absolute() or ".." in manifest_path_obj.parts or relative in file_hashes:
                raise ValueError(f"unsafe or duplicate manifest path: {relative}")
            file_hashes[relative] = expected
        if len(file_hashes) != 5326:
            raise ValueError(f"expected 5,326 manifest entries, found {len(file_hashes)}")

        verified_files = 0
        for relative, expected in file_hashes.items():
            path = root + DATASET_PREFIX + relative
            try:
                data = archive.read(path)
            except KeyError as exc:
                raise ValueError(f"manifest file missing from archive: {relative}") from exc
            if _sha256(data) != expected:
                raise ValueError(f"file hash mismatch: {relative}")
            verified_files += 1

        metadata_bytes = archive.read(metadata_path)
        rows = list(csv.DictReader(io.StringIO(metadata_bytes.decode("utf-8"))))
        if len(rows) != 5324:
            raise ValueError(f"expected 5,324 metadata rows, found {len(rows)}")
        source_counts: dict[str, Counter[str]] = {}
        for row in rows:
            source_counts.setdefault(row["source_dataset"], Counter())[row["variant_type"]] += 1
        observed_source_counts = {
            source: {kind: source_counts[source][kind] for kind in ("golden", "infected")}
            for source in EXPECTED_SOURCE_ROWS
        }
        expected_source_counts = {
            source: dict(counts) for source, counts in EXPECTED_SOURCE_ROWS.items()
        }
        if observed_source_counts != expected_source_counts:
            raise ValueError(f"metadata source counts differ: {observed_source_counts}")

        data_license = archive.read(license_path).decode("utf-8")
        if "CC BY 4.0" not in data_license or "Part 2 - Third-party material" not in data_license:
            raise ValueError("LICENSE-DATA does not contain expected data-license terms")

        selected_rows = [row for row in rows if row["source_dataset"] in ("QASMBench", "other")]
        files_to_parse: dict[str, tuple[str, str]] = {}
        for row in selected_rows:
            if row["source_dataset"] == "QASMBench" and not row["source_file_path"].startswith("QASMBench/"):
                raise ValueError(f"unexpected QASMBench source path: {row['source_file_path']}")
            if row["source_dataset"] == "other" and not row["source_file_path"].startswith("Benchmark/"):
                raise ValueError(f"unexpected VeriQBench source path: {row['source_file_path']}")
            files_to_parse[row["original_path"]] = (row["source_dataset"], "golden")
            if row["infected_path"]:
                files_to_parse[row["infected_path"]] = (row["source_dataset"], "infected")

        parse_counts: dict[str, Counter[str]] = {
            source: Counter() for source in ("QASMBench", "other")
        }
        novel_gate_counts: Counter[str] = Counter()
        logical_groups: dict[str, set[str]] = {source: set() for source in ("QASMBench", "other")}
        for row in selected_rows:
            source = row["source_dataset"]
            logical_groups[source].add(row["logical_group_id"])
            if row["variant_type"] == "infected" and json.loads(row["novel_gate_names"] or "[]"):
                novel_gate_counts[source] += 1
        selected_fingerprint = "".join(
            f"full/{relative}:{file_hashes['full/' + relative]}\\n"
            for relative in sorted(files_to_parse)
        )
        selected_inventory_sha = _sha256(selected_fingerprint.encode("utf-8"))
        gate_counts: Counter[str] = Counter()
        warning_files: list[str] = []
        for relative, (source, kind) in files_to_parse.items():
            path = "full/" + relative
            data = archive.read(root + DATASET_PREFIX + path)
            if _sha256(data) != file_hashes[path]:
                raise ValueError(f"parser input hash mismatch: {path}")
            circuit = parse_qasm(data.decode("utf-8"), name=f"{source}:{relative}")
            if circuit.metadata.get("warnings"):
                warning_files.append(relative)
            parse_counts[source][kind] += 1
            for gate in circuit.gates:
                gate_counts[gate.gate_name] += 1
        if warning_files:
            raise ValueError(f"QASM parser warnings in {len(warning_files)} selected circuits")

    try:
        qshield_commit = subprocess.check_output(  # noqa: S603
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True  # noqa: S607
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        qshield_commit = "unknown"
    return {
        "spec_version": "qshield-qtbench-v1-e-r1-compatibility-v1",
        "dataset": "QTBench V1-E",
        "tag": TAG,
        "dataset_commit": COMMIT,
        "qshield_commit": qshield_commit,
        "source_archive_sha256": archive_sha,
        "source_archive_kind": "GitHub codeload ZIP for the immutable release commit; not the release-asset ZIP",
        "dataset_manifest_sha256": manifest_sha,
        "manifest_entries_verified": verified_files,
        "metadata_sha256": _sha256(metadata_bytes),
        "metadata_rows": len(rows),
        "selected_inventory_sha256": selected_inventory_sha,
        "qshield_version": __version__,
        "semantic_parser": "QShield QASM 2 parser; parse-only compatibility check, not semantic equivalence or detector scoring",
        "all_source_counts": observed_source_counts,
        "selected_licensed_sources": {
            "QASMBench": {
                "upstream_commit": "357b942396d5c2b7cbc1c229c585a6ef5ccaebac",
                "license": "BSD-style Battelle Memorial Institute terms, as reproduced in LICENSE-DATA",
                "circuits_parsed": sum(parse_counts["QASMBench"].values()),
                "golden": parse_counts["QASMBench"]["golden"],
                "infected": parse_counts["QASMBench"]["infected"],
                "logical_groups": len(logical_groups["QASMBench"]),
                "infected_with_novel_gate_names": novel_gate_counts["QASMBench"],
            },
            "VeriQBench": {
                "upstream_commit": "dc2651cacf01367ae8ffa54e4e81c0afdcc11c71",
                "license": "MIT, as documented in LICENSE-DATA",
                "circuits_parsed": sum(parse_counts["other"].values()),
                "golden": parse_counts["other"]["golden"],
                "infected": parse_counts["other"]["infected"],
                "logical_groups": len(logical_groups["other"]),
                "infected_with_novel_gate_names": novel_gate_counts["other"],
            },
        },
        "excluded_source_for_this_audit": {
            "source": "RevLib",
            "golden": EXPECTED_SOURCE_ROWS["revlib"]["golden"],
            "infected": EXPECTED_SOURCE_ROWS["revlib"]["infected"],
            "reason": "upstream terms are ambiguous; excluded from parser compatibility subset pending direct confirmation",
        },
        "compatibility": {
            "selected_unique_files_parsed": len(files_to_parse),
            "parser_warnings": len(warning_files),
            "gate_counts": dict(sorted(gate_counts.items())),
        },
        "detector_performance_run": False,
        "limitations": [
            "This confirms QASM parse compatibility only; it does not establish semantic equivalence or detection performance.",
            "The selected subset excludes RevLib-derived circuits.",
            "No circuit files are copied into or published with this report.",
        ],
        "attribution": [
            "QTBench V1-E authors: Wildisley José de Souza Filho, Bryan Kano Ferreira, and Victor Takashi Hayashi; CC BY 4.0 for QTBench-owned data, metadata, labels, pairings, and arrangement.",
            "Also cite QASMBench and VeriQBench for their respective selected circuit subsets; details are in QTBench LICENSE-DATA and CITATION.cff.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="ZIP archive of the pinned repository commit")
    parser.add_argument("--output", type=Path, help="write JSON report")
    args = parser.parse_args()
    try:
        report = audit_archive(args.archive)
    except (OSError, UnicodeDecodeError, ValueError, KeyError) as exc:
        print(f"QTBench compatibility audit failed: {exc}", file=sys.stderr)
        return 2
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
        print(f"verified manifest and parsed {report['compatibility']['selected_unique_files_parsed']} licensed-subset circuits")
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
