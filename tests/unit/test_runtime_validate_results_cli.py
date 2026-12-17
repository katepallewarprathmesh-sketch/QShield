"""Offline runtime result check CLI behavior and honest verdict semantics."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from qshield.cli.main import app

runner = CliRunner()
BELL = "OPENQASM 2.0;\nqreg q[2];\ncreg c[2];\nh q[0];\ncx q[0], q[1];\nmeasure q -> c;\n"


def _files(tmp_path: Path, counts: str) -> tuple[Path, Path]:
    circuit = tmp_path / "bell.qasm"
    circuit.write_text(BELL, encoding="utf-8")
    result_file = tmp_path / "counts.json"
    result_file.write_text(counts, encoding="utf-8")
    return circuit, result_file


def test_validate_results_reports_simulator_match_as_not_attestation(tmp_path):
    circuit, counts = _files(tmp_path, '{"00": 502, "11": 498}')
    result = runner.invoke(app, ["runtime", "validate-results", str(circuit), str(counts), "--json"])

    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert data["verdict"] == "match"
    assert data["shots"] == 1000
    assert data["bit_order"] == "msb"
    assert any("does not prove" in limitation for limitation in data["limitations"])


def test_validate_results_mismatch_is_separate_from_attack_claim(tmp_path):
    circuit, counts = _files(tmp_path, '{"01": 500, "10": 500}')
    result = runner.invoke(app, ["runtime", "validate-results", str(circuit), str(counts), "--json"])

    assert result.exit_code == 1
    data = json.loads(result.output)
    assert data["verdict"] == "mismatch"
    assert "not proof of an attack" in data["limitations"][1]


def test_validate_results_zero_probability_outcome_emits_strict_json(tmp_path):
    circuit, counts = _files(tmp_path, '{"00": 10}')
    circuit.write_text(
        "OPENQASM 2.0;\nqreg q[1];\ncreg c[1];\nx q[0];\nmeasure q -> c;\n",
        encoding="utf-8",
    )
    counts.write_text('{"0": 10}', encoding="utf-8")
    result = runner.invoke(app, ["runtime", "validate-results", str(circuit), str(counts), "--json"])
    assert result.exit_code == 1
    data = json.loads(result.output, parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))
    assert data["verdict"] == "mismatch"
    assert data["chi2"] is None
    assert data["p_value"] == 0.0


def test_validate_results_unavailable_is_not_pass(tmp_path):
    circuit, counts = _files(
        tmp_path,
        '{"00": 10}',
    )
    circuit.write_text(
        "OPENQASM 2.0;\nqreg q[1];\ncreg c[1];\nx q[0];\nif (c == 1) x q[0];\nmeasure q -> c;\n",
        encoding="utf-8",
    )
    result = runner.invoke(app, ["runtime", "validate-results", str(circuit), str(counts), "--json"])

    assert result.exit_code == 2
    assert json.loads(result.output)["verdict"] == "unavailable"


def test_validate_results_rejects_duplicate_and_boolean_counts(tmp_path):
    circuit, counts = _files(tmp_path, '{"00": 1, "00": 2}')
    duplicate = runner.invoke(app, ["runtime", "validate-results", str(circuit), str(counts), "--json"])
    assert duplicate.exit_code == 2
    assert "duplicate JSON key" in duplicate.output

    counts.write_text('{"00": true}', encoding="utf-8")
    boolean = runner.invoke(app, ["runtime", "validate-results", str(circuit), str(counts), "--json"])
    assert boolean.exit_code == 2
    assert "booleans are not counts" in boolean.output
