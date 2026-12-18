#!/usr/bin/env python3
"""Score a separately sourced, provenance-declared QASM holdout set.

This tool does not create a holdout set or validate source claims. The dataset
owner must supply a manifest and files; manifest provenance is self-declared.
See the Holdout evaluation protocol in the repository README before interpreting scores.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from qshield.benchmark import (  # noqa: E402
    DEFAULT_THRESHOLD,
    FAMILIES,
    score_circuit,
    summarise,
)

_ALLOWED_SPLITS = {"clean", "malicious"}
_REQUIRED_PROVENANCE = (
    "dataset_id",
    "dataset_version",
    "source",
    "collection_method",
    "collection_date",
    "labeling_method",
    "labeler",
    "split_policy",
    "license_or_terms",
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _bundled_hashes() -> set[str]:
    """Return exact-file hashes of the current public benchmark to detect leakage."""
    from qshield.benchmark import CLEAN_DIR, MALICIOUS_DIR

    return {
        _sha256(path)
        for directory in (CLEAN_DIR, MALICIOUS_DIR)
        for path in directory.glob("*.qasm")
    }


def load_and_score(manifest_path: Path, threshold: str = DEFAULT_THRESHOLD) -> dict[str, Any]:
    """Validate the declared holdout package and return a provenance-rich report."""
    path = manifest_path.resolve()
    root = path.parent
    manifest = json.loads(path.read_text(encoding="utf-8"))
    missing = [key for key in _REQUIRED_PROVENANCE if not str(manifest.get(key, "")).strip()]
    if missing:
        raise ValueError(f"manifest missing provenance fields: {', '.join(missing)}")
    if not isinstance(manifest.get("cases"), list) or not manifest["cases"]:
        raise ValueError("manifest cases must be a non-empty list")

    bundled_hashes = _bundled_hashes()
    seen_paths: set[str] = set()
    seen_hashes: set[str] = set()
    outcomes = []
    inventory = []
    for index, case in enumerate(manifest["cases"]):
        label = f"cases[{index}]"
        if not isinstance(case, dict):
            raise TypeError(f"{label} must be an object")
        rel = case.get("file")
        if not isinstance(rel, str) or not rel:
            raise ValueError(f"{label}.file must be a non-empty relative path")
        relpath = Path(rel)
        if relpath.is_absolute() or ".." in relpath.parts:
            raise ValueError(f"{label}.file must stay within the manifest directory")
        resolved = (root / relpath).resolve()
        if not resolved.is_relative_to(root):
            raise ValueError(f"{label}.file escapes the manifest directory")
        if resolved.suffix.lower() != ".qasm" or not resolved.is_file():
            raise ValueError(f"{label}.file must refer to an existing .qasm file")
        if rel in seen_paths:
            raise ValueError(f"duplicate holdout path: {rel}")
        seen_paths.add(rel)

        split = case.get("split")
        expected = case.get("expected_threat")
        if split not in _ALLOWED_SPLITS:
            raise ValueError(f"{label}.split must be clean or malicious")
        if split == "clean" and expected is not None:
            raise ValueError(f"{label}: clean cases must have expected_threat=null")
        if split == "malicious" and (not isinstance(expected, str) or expected not in FAMILIES):
            raise ValueError(f"{label}: malicious expected_threat must be one of {sorted(FAMILIES)}")

        digest = _sha256(resolved)
        declared_digest = case.get("sha256")
        if declared_digest != digest:
            raise ValueError(f"{label}: sha256 mismatch for {rel}")
        if digest in seen_hashes:
            raise ValueError(f"duplicate circuit content in holdout: {rel}")
        if digest in bundled_hashes:
            raise ValueError(f"holdout leakage: {rel} exactly matches a bundled benchmark circuit")
        seen_hashes.add(digest)
        source = resolved.read_text(encoding="utf-8")
        group_id = case.get("group_id")
        metadata = case.get("metadata", {})
        if group_id is not None and (not isinstance(group_id, str) or not group_id):
            raise ValueError(f"{label}.group_id must be a non-empty string when supplied")
        if not isinstance(metadata, dict):
            raise TypeError(f"{label}.metadata must be an object")
        outcome = score_circuit(resolved.stem, source, split, expected, threshold)
        outcomes.append(outcome)
        inventory.append({
            "file": rel,
            "sha256": digest,
            "split": split,
            "expected_threat": expected,
            "group_id": group_id,
            "metadata": metadata,
            "source_sha256": case.get("source_sha256"),
        })

    counts = {split: sum(1 for item in inventory if item["split"] == split) for split in sorted(_ALLOWED_SPLITS)}
    if counts["clean"] == 0 or counts["malicious"] == 0:
        raise ValueError("holdout must include at least one clean and one malicious circuit")
    from qshield import __version__

    return {
        "spec_version": "qshield-holdout-v1",
        "suite_kind": "separately supplied holdout; descriptive fixture evaluation, not field accuracy",
        "qshield_version": __version__,
        "threshold": threshold,
        "provenance_declared_not_independently_verified": {key: manifest[key] for key in _REQUIRED_PROVENANCE},
        "dataset_counts": counts,
        "group_counts": {
            split: len({item["group_id"] for item in inventory if item["split"] == split and item["group_id"]})
            for split in sorted(_ALLOWED_SPLITS)
        },
        "import_metadata": manifest.get("import_metadata"),
        "dataset_sha256": hashlib.sha256(
            "".join(f"{row['split']}/{row['file']}:{row['sha256']}\n" for row in sorted(inventory, key=lambda x: x["file"])).encode()
        ).hexdigest(),
        "metrics": summarise(outcomes, threshold),
        "per_circuit": [
            {
                "name": item.name,
                "split": item.split,
                "expected_threat": item.expected,
                "flagged": item.flagged,
                "findings": item.findings,
                "threat_types": item.threat_types,
                "label_matched": item.label_matched,
                "group_id": metadata["group_id"],
                "metadata": metadata["metadata"],
                "source_sha256": metadata["source_sha256"],
            }
            for item, metadata in zip(outcomes, inventory, strict=True)
        ],
        "inventory": inventory,
        "limitations": [
            "Provenance and labeling declarations are supplied by the dataset author, not authenticated by this tool.",
            "Exact-byte overlap with the bundled corpus is rejected; semantic/near-duplicate leakage is not detected.",
            "Variants sharing a group_id are correlated; file-level rates are descriptive and must not be treated as independent-trial estimates.",
            "A holdout score is not a production error rate or independent validation unless the dataset was independently sourced and labels were blinded.",
            "No result should be interpreted beyond its declared dataset, transformations, and limitations.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path, help="JSON manifest in the root of a dataset directory")
    parser.add_argument("--threshold", default=DEFAULT_THRESHOLD, choices=["low", "medium", "high", "critical"])
    parser.add_argument("--output", type=Path, help="write report JSON here; defaults to stdout")
    args = parser.parse_args()
    try:
        result = load_and_score(args.manifest, args.threshold)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"holdout evaluation failed: {exc}", file=sys.stderr)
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
