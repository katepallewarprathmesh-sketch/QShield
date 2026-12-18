"""Independent semantics checks for the reviewed QML QASM 3 import subset."""
from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "benchmarks"))
from qml_semantics_oracle import measurement_probabilities, simulate  # noqa: E402

from benchmarks.import_qml_trojan import convert_qasm3_to_qasm2  # noqa: E402


@pytest.mark.parametrize("injected", [False, True])
def test_named_qubit_import_preserves_measured_semantics(injected: bool) -> None:
    injection = "x alice;\n" if injected else ""
    source = f'''OPENQASM 3.0;
include "stdgates.inc";
input float[64] _x_0_;
qubit alice;
qubit bob;
bit[2] meas;
h alice;
ry(2*_x_0_) alice;
cx alice, bob;
{injection}ry(-0.31) bob;
meas[0] = measure alice;
meas[1] = measure bob;
'''
    converted = convert_qasm3_to_qasm2(source)
    source_state, source_measurement = simulate(source, qasm3=True)
    converted_state, converted_measurement = simulate(converted, qasm3=False)
    np.testing.assert_allclose(
        measurement_probabilities(source_state, source_measurement),
        measurement_probabilities(converted_state, converted_measurement),
        rtol=0,
        atol=1e-12,
    )


def test_semantics_oracle_fails_closed_on_unreviewed_gate() -> None:
    source = '''OPENQASM 3.0;
qubit alice;
bit[1] meas;
ccx alice, alice, alice;
meas[0] = measure alice;
'''
    with pytest.raises(ValueError, match="unreviewed gate"):
        simulate(source, qasm3=True)
