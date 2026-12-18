from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from benchmarks.import_qml_trojan import convert_qasm3_to_qasm2  # noqa: E402


def test_qml_qasm3_converter_binds_features_and_preserves_measurements() -> None:
    source = '''OPENQASM 3.0;
include "stdgates.inc";
input float[64] _x_0_;
qubit _qubit0;
bit[1] meas;
h _qubit0;
ry(2*_x_0_) _qubit0;
meas[0] = measure _qubit0;
'''
    converted = convert_qasm3_to_qasm2(source)
    assert converted.startswith('OPENQASM 2.0;\ninclude "qelib1.inc";')
    assert "ry(2*0.137000) q[0];" in converted
    assert "measure q[0] -> c[0];" in converted
    assert "_x_0_" not in converted


def test_qml_qasm3_converter_fails_closed_on_unreviewed_constructs() -> None:
    source = '''OPENQASM 3.0;
include "stdgates.inc";
qubit _qubit0;
bit[1] meas;
defcalgrammar "openpulse";
meas[0] = measure _qubit0;
'''
    with pytest.raises(ValueError):
        convert_qasm3_to_qasm2(source)
