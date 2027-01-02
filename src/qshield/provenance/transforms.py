"""Transpilation-stage identity and equivalence reports (v1)."""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np

from qshield import __version__
from qshield.core.canonicalization import CANONICALIZATION_SPEC, canonical_circuit_hash_v1
from qshield.core.parsers.qasm_parser import parse_qasm

TRANSFORM_REPORT_SPEC = "qshield-transform-report-v1"
_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


class TransformReportError(ValueError):
    """Invalid transformation report request or unreadable circuit."""


def _identity(path: Path) -> tuple[Any, dict[str, str]]:
    if not path.is_file():
        raise TransformReportError(f"circuit is not a file: {path}")
    if path.suffix.lower() not in {".qasm", ".qasm2", ".qasm3", ".q"}:
        raise TransformReportError(f"unsupported circuit extension: {path.suffix}")
    try:
        raw = path.read_bytes()
        source = raw.decode("utf-8")
        ir = parse_qasm(source, name=path.stem)
        digest = canonical_circuit_hash_v1(ir)
    except (OSError, UnicodeError, ValueError) as exc:
        raise TransformReportError(f"could not parse {path.name}: {exc}") from exc
    header = re.search(rb"\bOPENQASM\s+([0-9]+(?:\.[0-9]+)?)\s*;", raw, re.IGNORECASE)
    fmt = "openqasm-" + (header.group(1).decode("ascii") if header else ("3" if path.suffix.lower() == ".qasm3" else "2"))
    return ir, {"format": fmt, "source_sha256": hashlib.sha256(raw).hexdigest(), "circuit_sha256": digest}


def _decision(before: Any, after: Any, *, tolerance: float, prefer_formal: bool) -> dict[str, str]:
    unsupported_measurement = ("post_measurement_gates", "unsupported_measurement_mapping")
    if any((ir.metadata or {}).get(flag) for ir in (before, after) for flag in unsupported_measurement):
        return {
            "status": "inconclusive",
            "method": "unsupported_measurement_order",
            "scope": "none",
            "message": "CircuitIR does not preserve measurement positions or overwritten classical-bit semantics; equivalence is not established",
        }
    if before.num_qubits != after.num_qubits:
        return {
            "status": "inconclusive",
            "method": "unavailable",
            "scope": "none",
            "message": f"qubit-width mismatch ({before.num_qubits} vs {after.num_qubits}); no embedding policy is defined",
        }
    if before.num_classical_bits != after.num_classical_bits or before.measurements != after.measurements:
        return {
            "status": "inconclusive",
            "method": "unavailable",
            "scope": "none",
            "message": "classical output width or measurement mapping differs; comparison does not infer an output remapping",
        }

    if canonical_circuit_hash_v1(before) == canonical_circuit_hash_v1(after):
        return {
            "status": "equivalent",
            "method": "canonical_identity",
            "scope": "exact structural identity under qshield-circuit-c14n-v1",
            "message": "canonical circuit digests match; this is identity evidence, not a separate semantic proof",
        }

    def try_formal() -> dict[str, str] | None:
        from qshield.formal import zx_equivalence_check

        result = zx_equivalence_check(before, after)
        if result.equivalent is None:
            return None
        return {
            "status": "equivalent" if result.equivalent else "not_equivalent",
            "method": result.method,
            "scope": "ZX-calculus or bounded exact tensor fallback",
            "message": result.message,
        }

    formal_error: str | None = None
    if prefer_formal:
        try:
            formal = try_formal()
            if formal is not None:
                return formal
        except Exception as exc:
            # The bounded exact comparison below can still decide small cases.
            formal_error = str(exc)

    if before.measurements == after.measurements:
        unitary_before = before.to_unitary()
        unitary_after = after.to_unitary()
        if (unitary_before is not None and unitary_after is not None
                and unitary_before.shape == unitary_after.shape):
            overlap = np.vdot(unitary_after, unitary_before)
            phase = overlap / abs(overlap) if abs(overlap) else 1.0
            distance = float(np.linalg.norm(unitary_before - phase * unitary_after))
            equivalent = distance <= tolerance
            return {
                "status": "equivalent" if equivalent else "not_equivalent",
                "method": "exact_unitary",
                "scope": f"full unitary matrix up to global phase; Frobenius distance {distance:.12g}, tolerance {tolerance:.12g}",
                "message": "unitaries match within tolerance" if equivalent else "unitaries differ beyond tolerance",
            }

    if not prefer_formal:
        try:
            formal = try_formal()
            if formal is not None:
                return formal
        except Exception as exc:
            formal_error = str(exc)
    message = "no available comparison method decided this pair; do not treat as equivalent"
    if formal_error:
        message += f"; formal checker error: {formal_error}"
    return {
        "status": "inconclusive",
        "method": "unavailable_or_over_limit",
        "scope": "none",
        "message": "no available comparison method decided this pair; do not treat as equivalent",
    }


def _workflow_input_identities(inputs: Sequence[tuple[str, str | Path]]) -> list[dict[str, Any]]:
    identities: list[dict[str, Any]] = []
    labels: set[str] = set()
    for label, source_path in inputs:
        if not _LABEL_RE.fullmatch(label):
            raise TransformReportError(f"invalid workflow-input label {label!r}; use 1-64 letters, digits, dot, underscore, or hyphen")
        if label in labels:
            raise TransformReportError(f"duplicate workflow-input label: {label}")
        labels.add(label)
        path = Path(source_path)
        if not path.is_file():
            raise TransformReportError(f"workflow input is not a file: {label}")
        try:
            with path.open("rb") as stream:
                raw = stream.read(16 * 1024 * 1024 + 1)
        except OSError as exc:
            raise TransformReportError(f"could not read workflow input {label}: {exc}") from exc
        if len(raw) > 16 * 1024 * 1024:
            raise TransformReportError(f"workflow input exceeds the 16 MiB limit: {label}")
        identities.append({"label": label, "sha256": hashlib.sha256(raw).hexdigest(), "size_bytes": len(raw)})
    return identities


def _provider_snapshot_identity(source_path: str | Path) -> dict[str, str]:
    """Bind an existing Braket metadata snapshot by digest, without authenticating it."""
    import json

    path = Path(source_path)
    try:
        with path.open("rb") as stream:
            raw = stream.read(1_048_577)
    except OSError as exc:
        raise TransformReportError(f"could not read provider snapshot: {exc}") from exc
    if len(raw) > 1_048_576:
        raise TransformReportError("provider snapshot exceeds the 1 MiB limit")
    def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON field: {key}")
            result[key] = value
        return result

    try:
        snapshot = json.loads(raw.decode("utf-8"), object_pairs_hook=reject_duplicate_keys)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise TransformReportError("provider snapshot must be valid UTF-8 JSON") from exc
    if (
        not isinstance(snapshot, dict)
        or snapshot.get("spec_version") != "qshield-braket-task-snapshot-v1"
    ):
        raise TransformReportError("provider snapshot must use qshield-braket-task-snapshot-v1")
    if (
        snapshot.get("provider") != "amazon-braket"
        or snapshot.get("evidence_class") != "unverified_provider_metadata"
    ):
        raise TransformReportError(
            "provider snapshot must be explicitly classified as unverified Braket metadata"
        )
    source_digest = snapshot.get("source_metadata_sha256")
    task = snapshot.get("task")
    if not isinstance(source_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", source_digest):
        raise TransformReportError("provider snapshot has an invalid source metadata digest")
    task_arn = task.get("quantum_task_arn") if isinstance(task, dict) else None
    if not isinstance(task_arn, str) or not re.fullmatch(
        r"arn:[A-Za-z0-9-]+:braket:[A-Za-z0-9-]*:[0-9]{12}:quantum-task/[A-Za-z0-9-]+",
        task_arn,
    ):
        raise TransformReportError("provider snapshot has no valid Braket task identifier")
    status = task.get("status") if isinstance(task, dict) else None
    if not isinstance(status, str) or status not in {
        "CREATED", "QUEUED", "RUNNING", "COMPLETED", "FAILED", "CANCELLING", "CANCELLED",
    }:
        raise TransformReportError("provider snapshot has an unsupported task status")
    return {
        "spec_version": "qshield-braket-task-snapshot-v1",
        "provider": "amazon-braket",
        "evidence_class": "unverified_provider_metadata",
        "snapshot_sha256": hashlib.sha256(raw).hexdigest(),
        "source_metadata_sha256": source_digest,
        "quantum_task_arn": task_arn,
        "status": status,
    }


def build_transform_report(
    original_path: str | Path,
    stages: Sequence[tuple[str, str | Path]],
    *,
    tolerance: float = 1e-6,
    prefer_formal: bool = False,
    workflow_inputs: Sequence[tuple[str, str | Path]] = (),
    provider_snapshot: str | Path | None = None,
) -> dict[str, Any]:
    """Build an ordered report comparing each user-supplied pipeline stage.

    Each stage is a label and a circuit file produced after that pass. QSHIELD
    does not run a transpiler; callers provide the pass outputs they want audited.
    Optional workflow inputs record only labeled byte digests and sizes; they do
    not prove the build or runtime consumed those exact inputs.
    """
    if not math.isfinite(tolerance) or tolerance <= 0:
        raise TransformReportError("tolerance must be a finite positive number")
    if not stages:
        raise TransformReportError("at least one --stage LABEL=FILE is required")

    workflow_input_identities = _workflow_input_identities(workflow_inputs)
    provider_identity = (
        _provider_snapshot_identity(provider_snapshot) if provider_snapshot is not None else None
    )
    original = Path(original_path)
    previous_ir, previous_identity = _identity(original)
    transforms: list[dict[str, Any]] = []
    labels: set[str] = set()
    for label, stage_path in stages:
        if not _LABEL_RE.fullmatch(label):
            raise TransformReportError(f"invalid stage label {label!r}; use 1-64 letters, digits, dot, underscore, or hyphen")
        if label in labels:
            raise TransformReportError(f"duplicate stage label: {label}")
        labels.add(label)
        current_ir, current_identity = _identity(Path(stage_path))
        comparison = _decision(previous_ir, current_ir, tolerance=tolerance, prefer_formal=prefer_formal)
        transforms.append({
            "pass": label,
            "before": previous_identity,
            "after": current_identity,
            "comparison": comparison,
        })
        previous_ir, previous_identity = current_ir, current_identity

    statuses = [item["comparison"]["status"] for item in transforms]
    limitations = [
        "A randomized comparison is not used to claim equivalence.",
        "Inconclusive results are reported separately from a pass.",
        "QSHIELD records supplied pass outputs but does not execute or attest to the transpiler itself.",
    ]
    if provider_identity is not None:
        limitations.append(
            "Provider task metadata is caller-supplied and unauthenticated; its digest binds the file bytes only."
        )
    overall = "not_equivalent" if "not_equivalent" in statuses else (
        "inconclusive" if "inconclusive" in statuses else "equivalent"
    )
    return {
        "spec_version": TRANSFORM_REPORT_SPEC,
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "canonicalization_spec": CANONICALIZATION_SPEC,
        "overall_status": overall,
        "toolchain": {"qshield_version": __version__},
        "comparison_policy": {
            "prefer_formal": prefer_formal,
            "unitary_frobenius_tolerance": tolerance,
            "global_phase_ignored": True,
            "measurement_order": "inconclusive_when_not_preserved_by_ir",
        },
        "workflow_inputs": workflow_input_identities,
        "provider_snapshot": provider_identity,
        "original": previous_identity if not transforms else transforms[0]["before"],
        "transforms": transforms,
        "limitations": limitations,
    }
