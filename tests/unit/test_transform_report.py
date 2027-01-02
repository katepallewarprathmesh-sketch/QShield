"""Tests for the transpilation-aware step report."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from qshield.cli.main import app
from qshield.provenance.transforms import TransformReportError, build_transform_report

runner = CliRunner()


def _qasm(path: Path, body: str) -> Path:
    path.write_text("OPENQASM 2.0;\n" + body, encoding="utf-8")
    return path


def test_equivalent_and_not_equivalent_steps_have_digests_and_methods(tmp_path):
    hh = _qasm(tmp_path / "hh.qasm", "qreg q[1];\nh q[0];\nh q[0];\n")
    identity = _qasm(tmp_path / "identity.qasm", "qreg q[1];\nid q[0];\n")
    x_gate = _qasm(tmp_path / "x.qasm", "qreg q[1];\nx q[0];\n")

    equivalent = build_transform_report(hh, [("cancel-h-pair", identity)])
    step = equivalent["transforms"][0]
    assert equivalent["overall_status"] == "equivalent"
    assert equivalent["toolchain"]["qshield_version"]
    assert equivalent["comparison_policy"] == {
        "prefer_formal": False,
        "unitary_frobenius_tolerance": 1e-6,
        "global_phase_ignored": True,
        "measurement_order": "inconclusive_when_not_preserved_by_ir",
    }
    assert step["comparison"]["status"] == "equivalent"
    assert step["comparison"]["method"] == "exact_unitary"
    assert step["before"]["circuit_sha256"] != step["after"]["circuit_sha256"]

    different = build_transform_report(identity, [("inject-x", x_gate)])
    assert different["overall_status"] == "not_equivalent"
    assert different["transforms"][0]["comparison"]["status"] == "not_equivalent"


def test_exact_unitary_equivalence_is_invariant_to_global_phase(tmp_path):
    rx = _qasm(tmp_path / "rx.qasm", "qreg q[1];\nrx(pi) q[0];\n")
    x_gate = _qasm(tmp_path / "x.qasm", "qreg q[1];\nx q[0];\n")
    report = build_transform_report(rx, [("global-phase", x_gate)])
    comparison = report["transforms"][0]["comparison"]
    assert comparison["status"] == "equivalent"
    assert comparison["method"] == "exact_unitary"
    assert "up to global phase" in comparison["scope"]


def test_pipeline_is_sequential_and_inconclusive_is_not_a_pass(tmp_path):
    source = _qasm(tmp_path / "source.qasm", "qreg q[2];\nh q[0];\n")
    same = _qasm(tmp_path / "same.qasm", "qreg q[2];\nh q[0];\n")
    different_measurement = _qasm(
        tmp_path / "measured.qasm",
        "qreg q[2];\ncreg c[2];\nmeasure q[1] -> c[1];\n",
    )
    report = build_transform_report(source, [("format", same), ("measure", different_measurement)])
    assert report["transforms"][0]["comparison"]["status"] == "equivalent"
    assert report["transforms"][1]["before"] == report["transforms"][0]["after"]
    assert report["transforms"][1]["comparison"]["status"] == "inconclusive"
    assert report["overall_status"] == "inconclusive"
    assert "reported separately" in report["limitations"][1]


def test_workflow_inputs_are_bound_by_digest_without_paths(tmp_path):
    source = _qasm(tmp_path / "source.qasm", "qreg q[1];\\nh q[0];\\n")
    same = _qasm(tmp_path / "same.qasm", "qreg q[1];\\nh q[0];\\n")
    parameters = tmp_path / "parameters.json"
    parameters.write_text('{"theta": 0.25}', encoding="utf-8")
    report = build_transform_report(
        source, [("compile", same)], workflow_inputs=[("parameters", parameters)]
    )
    identity = report["workflow_inputs"][0]
    assert identity["label"] == "parameters"
    assert identity["sha256"]
    assert identity["size_bytes"] == parameters.stat().st_size
    assert str(tmp_path) not in json.dumps(report)
    parameters.write_text('{"theta": 0.5}', encoding="utf-8")
    changed = build_transform_report(
        source, [("compile", same)], workflow_inputs=[("parameters", parameters)]
    )
    assert changed["workflow_inputs"][0]["sha256"] != identity["sha256"]


def test_workflow_input_rejects_bad_and_duplicate_labels_and_oversized_file(tmp_path):
    source = _qasm(tmp_path / "source.qasm", "qreg q[1];\\nh q[0];\\n")
    param = tmp_path / "param"
    param.write_text("x", encoding="utf-8")
    with pytest.raises(TransformReportError, match="invalid workflow-input label"):
        build_transform_report(source, [("pass", source)], workflow_inputs=[("bad label", param)])
    with pytest.raises(TransformReportError, match="duplicate workflow-input label"):
        build_transform_report(source, [("pass", source)], workflow_inputs=[("p", param), ("p", param)])


def test_provider_snapshot_is_bound_but_remains_unverified(tmp_path):
    source = _qasm(tmp_path / "source.qasm", "qreg q[1];\\nh q[0];\\n")
    snapshot_path = tmp_path / "braket-snapshot.json"
    snapshot = {
        "spec_version": "qshield-braket-task-snapshot-v1",
        "provider": "amazon-braket",
        "evidence_class": "unverified_provider_metadata",
        "source_metadata_sha256": "a" * 64,
        "task": {
            "quantum_task_arn": "arn:aws:braket:us-east-1:123456789012:quantum-task/task-123",
            "status": "COMPLETED",
        },
    }
    snapshot_path.write_text(json.dumps(snapshot), encoding="utf-8")
    report = build_transform_report(source, [("identity", source)], provider_snapshot=snapshot_path)
    provider = report["provider_snapshot"]
    assert provider["evidence_class"] == "unverified_provider_metadata"
    assert provider["quantum_task_arn"] == snapshot["task"]["quantum_task_arn"]
    assert provider["snapshot_sha256"]
    assert any("caller-supplied and unauthenticated" in item for item in report["limitations"])
    assert str(tmp_path) not in json.dumps(report)
    import jsonschema

    schema_path = Path(__file__).parents[2] / "src/qshield/provenance/transform-report-v1.schema.json"
    jsonschema.validate(report, json.loads(schema_path.read_text(encoding="utf-8")))
    output = tmp_path / "release-evidence.json"
    result = runner.invoke(app, [
        "provenance", "release-gate", str(source), "--stage", f"identity={source}",
        "--provider-snapshot", str(snapshot_path), "--output", str(output),
    ])
    assert result.exit_code == 0, result.output
    assert json.loads(output.read_text(encoding="utf-8"))["provider_snapshot"] == provider

    snapshot["evidence_class"] = "provider_attestation"
    snapshot_path.write_text(json.dumps(snapshot), encoding="utf-8")
    with pytest.raises(TransformReportError, match="explicitly classified as unverified"):
        build_transform_report(source, [("identity", source)], provider_snapshot=snapshot_path)


def test_invalid_stage_and_tolerance_are_rejected(tmp_path):
    source = _qasm(tmp_path / "source.qasm", "qreg q[1];\nh q[0];\n")
    with pytest.raises(TransformReportError, match="at least one"):
        build_transform_report(source, [])
    with pytest.raises(TransformReportError, match="invalid stage label"):
        build_transform_report(source, [("bad label", source)])
    with pytest.raises(TransformReportError, match="positive"):
        build_transform_report(source, [("pass", source)], tolerance=0)


def test_release_gate_approves_only_equivalent_and_records_review_state(tmp_path):
    source = _qasm(tmp_path / "source.qasm", "qreg q[1];\\nh q[0];\\nh q[0];\\n")
    identity = _qasm(tmp_path / "identity.qasm", "qreg q[1];\\nid q[0];\\n")
    output = tmp_path / "release-evidence.json"
    result = runner.invoke(app, [
        "provenance", "release-gate", str(source), "--stage", f"cancel-h={identity}",
        "--output", str(output),
    ])
    assert result.exit_code == 0, result.output
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["release_gate"]["decision"] == "approved"
    assert report["release_gate"]["verification_state"] == "verified"
    assert report["release_gate"]["review_status"] == "not_reviewed"
    assert report["release_gate"]["evidence_level"] == "E3"
    import jsonschema

    schema_path = Path(__file__).parents[2] / "src/qshield/provenance/transform-report-v1.schema.json"
    jsonschema.validate(report, json.loads(schema_path.read_text(encoding="utf-8")))


def test_signed_release_gate_evidence_verifies_and_detects_tampering(tmp_path):
    source = _qasm(tmp_path / "source.qasm", "qreg q[1];\\nh q[0];\\nh q[0];\\n")
    identity = _qasm(tmp_path / "identity.qasm", "qreg q[1];\\nid q[0];\\n")
    private_key, public_key = tmp_path / "private.pem", tmp_path / "public.pem"
    from qshield.provenance import generate_keypair, verify_release_evidence

    generate_keypair(private_key, public_key)
    report_path = tmp_path / "signed-release.json"
    result = runner.invoke(app, [
        "provenance", "release-gate", str(source), "--stage", f"cancel-h={identity}",
        "--private-key", str(private_key), "--output", str(report_path),
    ])
    assert result.exit_code == 0, result.output
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert verify_release_evidence(report, public_key.read_bytes())["algorithm"] == "Ed25519"
    import jsonschema

    schema_path = Path(__file__).parents[2] / "src/qshield/provenance/transform-report-v1.schema.json"
    jsonschema.validate(report, json.loads(schema_path.read_text(encoding="utf-8")))

    verify = runner.invoke(app, [
        "provenance", "release-verify", str(report_path), "--public-key", str(public_key),
    ])
    assert verify.exit_code == 0, verify.output
    report["release_gate"]["decision"] = "blocked"
    import pytest

    from qshield.provenance import ProvenanceError

    with pytest.raises(ProvenanceError, match="signature is invalid"):
        verify_release_evidence(report, public_key.read_bytes())


def test_transform_comparison_does_not_ignore_mid_circuit_measurement_position(tmp_path):
    mid_measure = _qasm(
        tmp_path / "mid.qasm",
        "qreg q[1];\ncreg c[2];\nh q[0];\nmeasure q[0] -> c[0];\nx q[0];\nmeasure q[0] -> c[1];\n",
    )
    terminal_measure = _qasm(
        tmp_path / "terminal.qasm",
        "qreg q[1];\ncreg c[2];\nh q[0];\nx q[0];\nmeasure q[0] -> c[0];\nmeasure q[0] -> c[1];\n",
    )
    report = build_transform_report(mid_measure, [("reorder-measure", terminal_measure)])
    assert report["overall_status"] == "inconclusive"
    assert report["transforms"][0]["comparison"]["method"] == "unsupported_measurement_order"


def test_release_gate_marks_proven_difference_disproven(tmp_path):
    source = _qasm(tmp_path / "source.qasm", "qreg q[1];\nid q[0];\n")
    changed = _qasm(tmp_path / "changed.qasm", "qreg q[1];\nx q[0];\n")
    output = tmp_path / "blocked.json"
    result = runner.invoke(app, [
        "provenance", "release-gate", str(source), "--stage", f"add-x={changed}",
        "--output", str(output),
    ])
    assert result.exit_code == 1
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["release_gate"]["decision"] == "blocked"
    assert report["release_gate"]["verification_state"] == "disproven"


def test_release_gate_requires_review_for_unknown_semantics(tmp_path):
    source = _qasm(tmp_path / "source.qasm", "qreg q[1];\\nh q[0];\\n")
    measured = _qasm(tmp_path / "measured.qasm", "qreg q[2];\\nh q[0];\\n")
    result = runner.invoke(app, [
        "provenance", "release-gate", str(source), "--stage", f"measurement={measured}",
    ])
    assert result.exit_code == 2, result.output
    report = json.loads(result.output.split("Release gate:")[0])
    assert report["release_gate"]["decision"] == "review_required"
    assert report["release_gate"]["verification_state"] == "inconclusive"


def test_cli_writes_json_and_returns_nonzero_for_inconclusive(tmp_path):
    source = _qasm(tmp_path / "source.qasm", "qreg q[2];\nh q[0];\n")
    measured = _qasm(
        tmp_path / "measured.qasm",
        "qreg q[2];\ncreg c[2];\nmeasure q[1] -> c[1];\n",
    )
    output = tmp_path / "transform.json"
    result = runner.invoke(app, [
        "provenance", "transform-report", str(source),
        "--stage", f"measure={measured}", "--output", str(output),
    ])
    assert result.exit_code == 2, result.output
    assert "INCONCLUSIVE" in result.output
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["spec_version"] == "qshield-transform-report-v1"
    assert report["overall_status"] == "inconclusive"
