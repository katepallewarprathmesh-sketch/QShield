"""Offline, explicitly unverified snapshots of Amazon Braket task metadata."""

from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BRAKET_SNAPSHOT_SPEC = "qshield-braket-task-snapshot-v1"
BRAKET_TASK_STATUSES = {
    "CREATED", "QUEUED", "RUNNING", "COMPLETED", "FAILED", "CANCELLING", "CANCELLED",
}
_MAX_INPUT_BYTES = 1_048_576
_ARN_RE = re.compile(r"^arn:[A-Za-z0-9-]+:braket:[A-Za-z0-9-]*:[0-9]{12}:quantum-task/[A-Za-z0-9-]+$")


class BraketSnapshotError(ValueError):
    """Invalid or unsupported Amazon Braket task metadata snapshot input."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise BraketSnapshotError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def _bounded_string(value: Any, field: str, *, required: bool = False) -> str | None:
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value or len(value) > 1024 or "\x00" in value:
        raise BraketSnapshotError(f"{field} must be a non-empty string of at most 1024 characters")
    return value


def _timestamp(value: Any, field: str) -> str | None:
    text = _bounded_string(value, field)
    if text is None:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise BraketSnapshotError(f"{field} must be an ISO 8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise BraketSnapshotError(f"{field} must include a timezone")
    return text


def build_braket_snapshot(metadata: dict[str, Any], *, source_sha256: str) -> dict[str, Any]:
    """Normalize documented Braket task fields without implying authenticity.

    Unknown provider fields are intentionally omitted. ``source_sha256`` hashes
    the caller-supplied JSON file bytes; it proves neither who produced the file
    nor that a task executed on physical hardware.
    """
    if not isinstance(metadata, dict):
        raise BraketSnapshotError("metadata root must be a JSON object")
    if not re.fullmatch(r"[0-9a-f]{64}", source_sha256):
        raise BraketSnapshotError("source_sha256 must be a lowercase SHA-256 digest")

    task_arn = _bounded_string(metadata.get("quantumTaskArn"), "quantumTaskArn", required=True)
    if task_arn is None:
        raise BraketSnapshotError("quantumTaskArn is required")
    if len(task_arn) > 256 or not _ARN_RE.fullmatch(task_arn):
        raise BraketSnapshotError("quantumTaskArn is not a recognized Amazon Braket quantum-task ARN")

    device_identifier = _bounded_string(metadata.get("deviceArn"), "deviceArn")
    if device_identifier is None:
        device_identifier = _bounded_string(metadata.get("deviceId"), "deviceId")
    if device_identifier is not None and len(device_identifier) > 256:
        raise BraketSnapshotError("device identifier must be at most 256 characters")

    status = _bounded_string(metadata.get("status"), "status", required=True)
    if status is None:
        raise BraketSnapshotError("status is required")
    if status not in BRAKET_TASK_STATUSES:
        raise BraketSnapshotError(f"unsupported Braket task status: {status!r}")

    shots = metadata.get("shots")
    if isinstance(shots, bool) or not isinstance(shots, int) or not 0 <= shots <= (2**63 - 1):
        raise BraketSnapshotError("shots must be a non-negative 64-bit integer")

    return {
        "spec_version": BRAKET_SNAPSHOT_SPEC,
        "provider": "amazon-braket",
        "evidence_class": "unverified_provider_metadata",
        "collected_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "source_metadata_sha256": source_sha256,
        "task": {
            "quantum_task_arn": task_arn,
            "device_identifier": device_identifier,
            "status": status,
            "shots": shots,
            "created_at": _timestamp(metadata.get("createdAt"), "createdAt"),
            "ended_at": _timestamp(metadata.get("endedAt"), "endedAt"),
        },
        "limitations": [
            "Metadata was supplied by the caller and is not cryptographically authenticated by QShield.",
            "The source digest detects byte changes only when compared with a separately retained digest; it does not authenticate the provider or prove task execution.",
            "This snapshot does not attest to physical hardware, firmware, calibration state, decoder behavior, or the circuit actually executed.",
        ],
    }


def create_braket_snapshot_file(metadata_path: str | Path, output_path: str | Path) -> dict[str, Any]:
    """Read an exported ``AwsQuantumTask.metadata()`` JSON file and write a snapshot.

    No AWS SDK, credentials, or network access are used. Output paths are
    created exclusively so an existing evidence file cannot be overwritten.
    """
    source_path, destination = Path(metadata_path), Path(output_path)
    try:
        with source_path.open("rb") as stream:
            raw = stream.read(_MAX_INPUT_BYTES + 1)
    except OSError as exc:
        raise BraketSnapshotError(f"could not read metadata file: {exc}") from exc
    if len(raw) > _MAX_INPUT_BYTES:
        raise BraketSnapshotError(f"metadata file exceeds {_MAX_INPUT_BYTES} bytes")
    try:
        metadata = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except BraketSnapshotError:
        raise
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise BraketSnapshotError(f"metadata file must contain valid bounded UTF-8 JSON: {exc}") from exc

    snapshot = build_braket_snapshot(metadata, source_sha256=hashlib.sha256(raw).hexdigest())
    encoded = (json.dumps(snapshot, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    except OSError as exc:
        raise BraketSnapshotError(f"could not create snapshot without overwriting: {exc}") from exc
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        destination.unlink(missing_ok=True)
        raise
    return snapshot
