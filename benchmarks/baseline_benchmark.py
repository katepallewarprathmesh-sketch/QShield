#!/usr/bin/env python3
"""Reproduce the signed-baseline T2.3 behavior suite.

This is a deterministic behavioral suite, not an estimate of field accuracy.
It checks pass/finding/indeterminate semantics on paired synthetic circuits and
records an exact small-unitary check for one semantics-preserving rewrite.

Usage:
    python benchmarks/baseline_benchmark.py
    python benchmarks/baseline_benchmark.py --json
    python benchmarks/baseline_benchmark.py --write
    python benchmarks/baseline_benchmark.py --check
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from qshield import __version__  # noqa: E402
from qshield.core.parsers.qasm_parser import parse_qasm  # noqa: E402
from qshield.integrity.baseline import (  # noqa: E402
    BaselineRegistry,
    create_baseline,
    sign_baseline,
)
from qshield.scanner import Scanner  # noqa: E402

SPEC_VERSION = "qshield-baseline-behavior-v1"
RESULTS = ROOT / "benchmarks" / "results" / "baseline-behavior-v1.json"
WORKLOAD = "baseline-behavior-demo"

APPROVED = """OPENQASM 2.0;
include \"qelib1.inc\";
qreg q[2];
creg c[2];
h q[0];
cx q[0], q[1];
measure q -> c;
"""

# Each case has an expected T2.3 state, not a malicious/benign label. A finding
# means the observable readout structure differs from the signed reference; it
# does not imply malicious intent.
CASES: tuple[dict[str, Any], ...] = (
    {
        "id": "unchanged-reference",
        "class": "control",
        "candidate": APPROVED,
        "expected": "pass",
    },
    {
        "id": "format-only-rewrite",
        "class": "benign-syntax-rewrite",
        "candidate": APPROVED.replace("h q[0];", "h   q[0];  ").replace("cx q[0], q[1];", "cx  q[0],q[1];"),
        "expected": "pass",
    },
    {
        "id": "identity-pair-rewrite",
        "class": "semantics-preserving-structural-rewrite",
        "candidate": APPROVED.replace("cx q[0], q[1];", "x q[1];\nx q[1];\ncx q[0], q[1];"),
        "expected": "indeterminate",
        "check_unitary_equivalence": True,
    },
    {
        "id": "final-gate-before-measurement-changed",
        "class": "readout-structure-change",
        "candidate": APPROVED.replace("measure q -> c;", "x q[0];\nmeasure q -> c;"),
        "expected": "finding",
    },
    {
        "id": "measurement-mapping-changed",
        "class": "readout-structure-change",
        "candidate": APPROVED.replace("measure q -> c;", "measure q[0] -> c[1];\nmeasure q[1] -> c[0];"),
        "expected": "finding",
    },
    {
        "id": "measurement-removed",
        "class": "readout-structure-change",
        "candidate": APPROVED.replace("measure q -> c;", "measure q[0] -> c[0];"),
        "expected": "finding",
    },
    {
        "id": "baseline-missing",
        "class": "trust-state-control",
        "candidate": APPROVED,
        "expected": "indeterminate",
        "without_baseline": True,
    },
    {
        "id": "signed-reference-substituted",
        "class": "trust-state-control",
        "candidate": APPROVED,
        "expected": "indeterminate",
        "substitute_reference_source": APPROVED.replace(
            "measure q -> c;", "x q[0];\nmeasure q -> c;"
        ),
    },
)


def _make_baseline(reference_source: str):
    """Create a one-run ephemeral signed baseline; key material is never saved."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    reference = parse_qasm(reference_source, name="approved-reference")
    unsigned = create_baseline(
        reference,
        workload_id=WORKLOAD,
        approved_by="behavior-suite",
        baseline_id="baseline-behavior-v1",
    )
    signed = sign_baseline(unsigned, private_pem)
    return signed, public_pem, reference


def _run_case(case: dict[str, Any], signed, public_pem: bytes, reference):
    candidate = parse_qasm(case["candidate"], name=case["id"])
    if case.get("check_unitary_equivalence"):
        distance = float(np.linalg.norm(reference.to_unitary() - candidate.to_unitary()))
        equivalent = distance <= 1e-9
    else:
        distance = None
        equivalent = None

    if case.get("without_baseline"):
        registry = None
    else:
        active = signed
        if "substitute_reference_source" in case:
            # Signature covers digests, not an arbitrary reference object.
            substituted = parse_qasm(case["substitute_reference_source"], name="substituted-reference")
            active = replace(active, reference_circuit=substituted)
        registry = BaselineRegistry()
        registry.register(active, public_key_pem=public_pem)

    scanner = Scanner()
    scanner.add_circuit(candidate, name=case["id"])
    if registry is not None:
        scanner.set_baselines(registry, public_key_pem=public_pem, workload_id=WORKLOAD)
    results = scanner.run(analyses=["static"])

    checks = results.coverage["circuits"][0]["analyses"]["static"]["checks"]
    check = next(item for item in checks if item.get("id") == "t2_3_readout_differential")
    outcome = check["outcome"]
    t23_findings = sum(1 for finding in results.findings if finding.threat_type == "T2.3")
    return {
        "id": case["id"],
        "class": case["class"],
        "expected": case["expected"],
        "observed": outcome,
        "matched": outcome == case["expected"],
        "t23_findings": t23_findings,
        "coverage_status": check["status"],
        "semantic_equivalent_to_reference": equivalent,
        "unitary_frobenius_distance": None if distance is None else round(distance, 12),
    }


def run_suite() -> dict[str, Any]:
    signed, public_pem, reference = _make_baseline(APPROVED)
    cases = [_run_case(case, signed, public_pem, reference) for case in CASES]
    return {
        "spec_version": SPEC_VERSION,
        "qshield_version": __version__,
        "suite_kind": "deterministic behavioral checks; not field accuracy",
        "baseline_algorithm": "Ed25519",
        "cases": cases,
        "summary": {
            "cases": len(cases),
            "expected_outcomes_matched": sum(1 for case in cases if case["matched"]),
            "by_outcome": {
                outcome: sum(1 for case in cases if case["observed"] == outcome)
                for outcome in ("pass", "finding", "indeterminate", "error")
            },
            "readout_findings": sum(case["t23_findings"] for case in cases),
        },
    }


def _stable(data: dict[str, Any]) -> dict[str, Any]:
    return data


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="print machine-readable results")
    parser.add_argument("--write", action="store_true", help="write the versioned result file")
    parser.add_argument("--check", action="store_true", help="fail if stored results differ")
    args = parser.parse_args()

    result = run_suite()
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    if args.write:
        RESULTS.parent.mkdir(parents=True, exist_ok=True)
        RESULTS.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"wrote {RESULTS.relative_to(ROOT)}")
        return 0
    if args.check:
        if not RESULTS.is_file():
            print(f"missing result file: {RESULTS.relative_to(ROOT)}", file=sys.stderr)
            return 1
        stored = json.loads(RESULTS.read_text(encoding="utf-8"))
        if _stable(stored) == _stable(result):
            print("signed-baseline behavior results are current")
            return 0
        print("signed-baseline behavior results are stale; rerun --write", file=sys.stderr)
        return 1
    if not args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
