"""Cross-process release evidence workflow smoke test."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from qshield.provenance import generate_keypair


def _qasm(path: Path, body: str) -> Path:
    path.write_text("OPENQASM 2.0;\n" + body, encoding="utf-8")
    return path


def _cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - command is the current Python interpreter plus fixed CLI bootstrap
        [sys.executable, "-c", "from qshield.cli.main import app; app()", *args],
        check=False,
        capture_output=True,
        text=True,
    )


def test_release_evidence_generate_verify_tamper_in_separate_processes(tmp_path):
    approved = _qasm(tmp_path / "approved.qasm", "qreg q[1];\nh q[0];\nh q[0];\n")
    transpiled = _qasm(tmp_path / "transpiled.qasm", "qreg q[1];\nid q[0];\n")
    private_key, public_key = tmp_path / "private.pem", tmp_path / "public.pem"
    generate_keypair(private_key, public_key)
    report = tmp_path / "release-evidence.json"

    generated = _cli(
        "provenance", "release-gate", str(approved),
        "--stage", f"cancel-h={transpiled}",
        "--private-key", str(private_key), "--output", str(report),
    )
    assert generated.returncode == 0, generated.stdout + generated.stderr
    assert json.loads(report.read_text(encoding="utf-8"))["release_gate"]["review_status"] == "not_reviewed"

    verified = _cli(
        "provenance", "release-verify", str(report), "--public-key", str(public_key),
    )
    assert verified.returncode == 0, verified.stdout + verified.stderr

    payload = json.loads(report.read_text(encoding="utf-8"))
    payload["release_gate"]["decision"] = "blocked"
    report.write_text(json.dumps(payload), encoding="utf-8")
    rejected = _cli(
        "provenance", "release-verify", str(report), "--public-key", str(public_key),
    )
    assert rejected.returncode == 1
    assert "signature is invalid" in rejected.stdout
