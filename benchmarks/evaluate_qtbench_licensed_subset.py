#!/usr/bin/env python3
"""Run one locked, no-training QShield scan on QTBench's licensed subset.

Uses default QShield configuration, built-in signatures, static + supply-chain
analyses, and no trusted readout baseline. The archived report is per-case
hashes/outcomes only; circuit files are not copied into the repository.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import subprocess
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "benchmarks"))
from audit_qtbench_compatibility import COMMIT, DATASET_PREFIX, TAG, audit_archive  # noqa: E402

from qshield import __version__  # noqa: E402
from qshield.scanner import Scanner  # noqa: E402

SEVERITY_LEVELS = {"high_or_higher": 3, "medium_or_higher": 2, "low_or_higher": 1}


def _scan_one(task: tuple[str, str, dict[str, Any]]) -> dict[str, Any]:
    relative, source_text, metadata = task
    scanner = Scanner(config="default", signatures="builtin", parallel=False)
    scanner.add_circuit(source_text, name=Path(relative).stem)
    result = scanner.run(analyses=["static", "supply_chain"])
    findings = result.findings
    counts = Counter(f.severity.lower() for f in findings)
    coverage = result.coverage["circuits"][0]["analyses"]["static"]
    t23 = next(
        (item.get("outcome", "unavailable") for item in coverage.get("checks", [])
         if item.get("id") == "t2_3_readout_differential"),
        "unavailable",
    )
    return {
        "file": relative,
        "sha256": metadata["sha256"],
        "label": metadata["label"],
        "source": metadata["source"],
        "logical_group_id": metadata["logical_group_id"],
        "novel_gate_names": metadata["novel_gate_names"],
        "findings_by_severity": {level: counts[level] for level in ("critical", "high", "medium", "low", "info")},
        "findings_by_threat": dict(sorted(Counter(f.threat_type for f in findings).items())),
        "any_high_or_higher": any(f.severity_rank >= 3 for f in findings),
        "any_medium_or_higher": any(f.severity_rank >= 2 for f in findings),
        "any_low_or_higher": any(f.severity_rank >= 1 for f in findings),
        "static_coverage": coverage["status"],
        "t23_outcome": t23,
    }


def _confusion(rows: list[dict[str, Any]], threshold: str) -> dict[str, Any]:
    predicted = {
        "high_or_higher": "any_high_or_higher",
        "medium_or_higher": "any_medium_or_higher",
        "low_or_higher": "any_low_or_higher",
    }[threshold]
    tp = sum(row["label"] == "infected" and row[predicted] for row in rows)
    fp = sum(row["label"] == "golden" and row[predicted] for row in rows)
    tn = sum(row["label"] == "golden" and not row[predicted] for row in rows)
    fn = sum(row["label"] == "infected" and not row[predicted] for row in rows)
    return {
        "threshold": threshold,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall_tpr": tp / (tp + fn) if tp + fn else None,
        "fpr": fp / (fp + tn) if fp + tn else None,
    }


def _summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    coverage = Counter(row["static_coverage"] for row in rows)
    t23 = Counter(row["t23_outcome"] for row in rows)
    metrics = [_confusion(rows, threshold) for threshold in SEVERITY_LEVELS]
    by_source = {
        source: {
            "cases": len(subset),
            "golden": sum(row["label"] == "golden" for row in subset),
            "infected": sum(row["label"] == "infected" for row in subset),
            "metrics": [_confusion(subset, threshold) for threshold in SEVERITY_LEVELS],
        }
        for source in ("QASMBench", "VeriQBench")
        if (subset := [row for row in rows if row["source"] == source])
    }
    group_rows: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        group_rows[row["logical_group_id"]].append(row)
    group_metrics = {}
    for threshold in SEVERITY_LEVELS:
        pred_key = {
            "high_or_higher": "any_high_or_higher",
            "medium_or_higher": "any_medium_or_higher",
            "low_or_higher": "any_low_or_higher",
        }[threshold]
        group_metrics[threshold] = {
            "logical_groups": len(group_rows),
            "groups_with_any_infected_variant_detected": sum(
                any(r["label"] == "infected" and r[pred_key] for r in group)
                for group in group_rows.values()
            ),
            "groups_with_no_infected_variant_detected": sum(
                any(r["label"] == "infected" for r in group)
                and not any(r["label"] == "infected" and r[pred_key] for r in group)
                for group in group_rows.values()
            ),
            "groups_with_any_golden_control_flagged": sum(
                any(r["label"] == "golden" and r[pred_key] for r in group)
                for group in group_rows.values()
            ),
            "groups_with_no_golden_control_flagged": sum(
                any(r["label"] == "golden" for r in group)
                and not any(r["label"] == "golden" and r[pred_key] for r in group)
                for group in group_rows.values()
            ),
        }
    novel = [row for row in rows if row["label"] == "infected" and row["novel_gate_names"]]
    common = [row for row in rows if row["label"] == "infected" and not row["novel_gate_names"]]
    return {
        "cases": len(rows),
        "golden": sum(row["label"] == "golden" for row in rows),
        "infected": sum(row["label"] == "infected" for row in rows),
        "logical_groups": len(group_rows),
        "static_coverage_status": dict(coverage),
        "t23_outcomes": dict(t23),
        "fixed_severity_threshold_metrics": metrics,
        "per_source": by_source,
        "logical_group_detection_coverage": group_metrics,
        "infected_with_novel_gate_names": {
            "count": len(novel),
            "rate": len(novel) / max(1, len(novel) + len(common)),
            "novel_gate_name_subset_metrics": [_confusion([r for r in rows if r["label"] == "golden"] + novel, level) for level in SEVERITY_LEVELS],
            "in-vocabulary_infected_subset_metrics": [_confusion([r for r in rows if r["label"] == "golden"] + common, level) for level in SEVERITY_LEVELS],
        },
    }


def evaluate(archive_path: Path, workers: int = 2) -> dict[str, Any]:
    compatibility = audit_archive(archive_path)
    tasks: list[tuple[str, str, dict[str, Any]]] = []
    with ZipFile(archive_path) as archive:
        root = archive.namelist()[0].split("/", 1)[0] + "/"
        dataset_root = root + DATASET_PREFIX
        metadata_path = dataset_root + "full/metadata_erratum.csv"
        rows = list(csv.DictReader(io.StringIO(archive.read(metadata_path).decode("utf-8"))))
        seen: set[str] = set()
        for row in rows:
            source = "QASMBench" if row["source_dataset"] == "QASMBench" else (
                "VeriQBench" if row["source_dataset"] == "other" else None
            )
            if source is None:
                continue
            group = row["logical_group_id"]
            for relative, label in ((row["original_path"], "golden"), (row["infected_path"], "infected")):
                if not relative or relative in seen:
                    continue
                seen.add(relative)
                raw = archive.read(dataset_root + "full/" + relative)
                task_meta = {
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "label": label,
                    "source": source,
                    "logical_group_id": group,
                    "novel_gate_names": json.loads(row["novel_gate_names"] or "[]") if label == "infected" else [],
                }
                tasks.append((relative, raw.decode("utf-8"), task_meta))
    if len(tasks) != 2838:
        raise ValueError(f"expected 2,838 frozen licensed-subset circuits, found {len(tasks)}")
    with ProcessPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(_scan_one, tasks, chunksize=4))
    if any(result["static_coverage"] == "not_run" for result in results):
        raise RuntimeError("at least one circuit was not scanned")
    try:
        qshield_commit = subprocess.check_output(  # noqa: S603
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True  # noqa: S607
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        qshield_commit = "unknown"
    return {
        "spec_version": "qshield-qtbench-v1-e-r1-scan-v1",
        "dataset_tag": TAG,
        "dataset_commit": COMMIT,
        "source_archive_sha256": compatibility["source_archive_sha256"],
        "dataset_manifest_sha256": compatibility["dataset_manifest_sha256"],
        "selected_inventory_sha256": compatibility["selected_inventory_sha256"],
        "qshield_version": __version__,
        "qshield_commit": qshield_commit,
        "evaluation_protocol": {
            "config": "default",
            "analyses": ["static", "supply_chain"],
            "signatures": "built-in",
            "readout_baselines": "none; T2.3 indeterminate outcomes recorded as such",
            "training_or_tuning_on_holdout": False,
            "decision_thresholds": ["high_or_higher (CLI default fail-on)", "medium_or_higher", "low_or_higher"],
            "thresholds_are_descriptive": True,
        },
        "results": _summarize(results),
        "per_case": results,
        "limitations": [
            "This is one static QShield scan with the default configuration, not field accuracy or a production-rate estimate.",
            "Circuit-level cases are clustered within logical groups; group-level hit coverage is also reported and is not an independent-sample estimate.",
            "Infected labels denote inserted variants; they do not establish malicious intent in a deployment.",
            "Novel gate names can be a shortcut; results are stratified by the maintainer's novel_gate_names metadata.",
            "The high-or-higher threshold is the CLI default fail-on level; medium and low are descriptive fixed thresholds, not holdout-tuned cutpoints.",
            "Precision reflects the dataset's infected/golden ratio and must not be read as deployment precision.",
            "No readout baseline was supplied; the T2.3 readout differential is indeterminate, not a pass.",
            "The primary licensed subset excludes RevLib-derived circuits and contains QASMBench and VeriQBench sources only.",
            "No circuit bodies are included in the report.",
        ],
        "attribution": compatibility["attribution"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.workers < 1 or args.workers > 4:
        parser.error("--workers must be between 1 and 4")
    try:
        report = evaluate(args.archive, args.workers)
    except (OSError, UnicodeDecodeError, ValueError, KeyError, RuntimeError) as exc:
        print(f"QTBench scan evaluation failed: {exc}", file=sys.stderr)
        return 2
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"scanned {report['results']['cases']} circuits; report: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
