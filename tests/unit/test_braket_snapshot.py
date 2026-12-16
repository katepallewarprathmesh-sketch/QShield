"""Local Amazon Braket metadata snapshots remain explicitly unverified."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from qshield.cli.main import app
from qshield.provenance.braket_snapshot import (
    BRAKET_SNAPSHOT_SPEC,
    BraketSnapshotError,
    build_braket_snapshot,
    create_braket_snapshot_file,
)

runner = CliRunner()


def _metadata() -> dict[str, object]:
    return {
        "quantumTaskArn": "arn:aws:braket:us-east-1:123456789012:quantum-task/12345678-abcd-1234-abcd-123456789012",
        "deviceArn": "arn:aws:braket:us-east-1::device/qpu/example/device-1",
        "status": "COMPLETED",
        "shots": 1000,
        "createdAt": "2026-11-12T10:00:00Z",
        "endedAt": "2026-11-12T10:01:00Z",
        "outputS3Bucket": "sensitive-results-bucket",
        "outputS3Directory": "private/results/prefix",
        "ResponseMetadata": {"HTTPHeaders": {"authorization": "not-to-copy"}},
    }


def test_braket_snapshot_allowlists_metadata_and_disclaims_attestation():
    raw = json.dumps(_metadata(), sort_keys=True).encode()
    snapshot = build_braket_snapshot(_metadata(), source_sha256=hashlib.sha256(raw).hexdigest())

    assert snapshot["spec_version"] == BRAKET_SNAPSHOT_SPEC
    assert snapshot["evidence_class"] == "unverified_provider_metadata"
    assert snapshot["source_metadata_sha256"] == hashlib.sha256(raw).hexdigest()
    assert snapshot["task"] == {
        "quantum_task_arn": _metadata()["quantumTaskArn"],
        "device_identifier": _metadata()["deviceArn"],
        "status": "COMPLETED",
        "shots": 1000,
        "created_at": "2026-11-12T10:00:00Z",
        "ended_at": "2026-11-12T10:01:00Z",
    }
    serialized = json.dumps(snapshot)
    assert "sensitive-results-bucket" not in serialized
    assert "private/results/prefix" not in serialized
    assert "authorization" not in serialized
    assert any("not cryptographically authenticated" in item for item in snapshot["limitations"])

    jsonschema = pytest.importorskip("jsonschema")
    schema_path = Path(__file__).parents[2] / "src/qshield/provenance/braket-task-snapshot-v1.schema.json"
    jsonschema.validate(snapshot, json.loads(schema_path.read_text(encoding="utf-8")))


def test_braket_snapshot_rejects_invalid_status_and_shots():
    metadata = _metadata()
    metadata["status"] = "DONE"
    with pytest.raises(BraketSnapshotError, match="unsupported Braket task status"):
        build_braket_snapshot(metadata, source_sha256="a" * 64)

    metadata = _metadata()
    metadata["shots"] = True
    with pytest.raises(BraketSnapshotError, match="64-bit integer"):
        build_braket_snapshot(metadata, source_sha256="a" * 64)

    metadata = _metadata()
    metadata["shots"] = 2**63
    with pytest.raises(BraketSnapshotError, match="64-bit integer"):
        build_braket_snapshot(metadata, source_sha256="a" * 64)


def test_braket_snapshot_cli_reads_local_file_and_never_overwrites(tmp_path):
    metadata_path = tmp_path / "task-metadata.json"
    output_path = tmp_path / "task-snapshot.json"
    metadata_path.write_text(json.dumps(_metadata()), encoding="utf-8")

    result = runner.invoke(app, [
        "provenance", "braket-snapshot", str(metadata_path), "--output", str(output_path),
    ])
    assert result.exit_code == 0, result.output
    assert "unverified provider metadata snapshot" in result.output
    assert "No AWS request was made" in result.output
    snapshot = json.loads(output_path.read_text(encoding="utf-8"))
    assert snapshot["evidence_class"] == "unverified_provider_metadata"
    assert "sensitive-results-bucket" not in output_path.read_text(encoding="utf-8")

    output_path.write_text("preserve", encoding="utf-8")
    result = runner.invoke(app, [
        "provenance", "braket-snapshot", str(metadata_path), "--output", str(output_path),
    ])
    assert result.exit_code == 2
    assert output_path.read_text(encoding="utf-8") == "preserve"


def test_braket_snapshot_rejects_duplicate_json_fields(tmp_path):
    metadata_path = tmp_path / "duplicate.json"
    metadata_path.write_text('{"quantumTaskArn":"a","quantumTaskArn":"b"}', encoding="utf-8")
    with pytest.raises(BraketSnapshotError, match="duplicate JSON field"):
        create_braket_snapshot_file(metadata_path, tmp_path / "snapshot.json")

    metadata_path.write_text('{"shots":' + "9" * 5000 + '}', encoding="utf-8")
    with pytest.raises(BraketSnapshotError, match="bounded UTF-8 JSON"):
        create_braket_snapshot_file(metadata_path, tmp_path / "snapshot.json")
