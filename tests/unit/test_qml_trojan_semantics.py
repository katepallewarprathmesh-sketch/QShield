"""Independent semantics checks for the reviewed QML QASM 3 import subset.

This tiny interpreter deliberately does not call QShield's parser or evaluator:
it compares statevectors obtained directly from source QASM 3 and converted
QASM 2 for named wires, feature binding, controlled gates, and measurements.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from benchmarks.import_qml_trojan import convert_qasm3_to_qasm2  # noqa: E402


def _single_gate(name: str, angle: float | None = None) -> np.ndarray:
    if name == "h":
        return np.array([[1, 1], [1, -1]], dtype=complex) / np.sqrt(2)
    if name == "x":
        return np.array([[0, 1], [1, 0]], dtype=complex)
    if name == "y":
        return np.array([[0, -1j], [1j, 0]], dtype=complex)
    if name == "z":
        return np.diag([1, -1]).astype(complex)
    if name == "t":
        return np.diag([1, np.exp(1j * np.pi / 4)])
    if name == "ry":
        assert angle is not None
        return np.array(
            [[np.cos(angle / 2), -np.sin(angle / 2)], [np.sin(angle / 2), np.cos(angle / 2)]],
            dtype=complex,
        )
    if name == "p":
        assert angle is not None
        return np.diag([1, np.exp(1j * angle)])
    raise AssertionError(f"unreviewed gate in semantic fixture: {name}")


def _simulate(text: str, *, qasm3: bool) -> tuple[np.ndarray, list[int]]:
    if qasm3:
        wires = re.findall(r"(?m)^qubit\s+([A-Za-z_]\w*)\s*;\s*$", text)
        measurements = {
            int(bit): wires.index(wire)
            for bit, wire in re.findall(r"(?m)^meas\[(\d+)\]\s*=\s*measure\s+([A-Za-z_]\w*)\s*;\s*$", text)
        }
        features = re.findall(r"(?m)^input\s+float\[\d+\]\s+([A-Za-z_]\w*)\s*;\s*$", text)
        for index, feature in enumerate(features):
            text = re.sub(rf"\b{re.escape(feature)}\b", f"{(index + 1) * 0.137:.6f}", text)
        wire_index = {wire: index for index, wire in enumerate(wires)}
        gate_re = re.compile(r"^\s*(h|x|y|z|t|ry|p|cx)(?:\(([^)]*)\))?\s+([^;]+);\s*$")
    else:
        width = int(re.search(r"(?m)^qreg\s+q\[(\d+)\];$", text).group(1))
        wires = [f"q[{index}]" for index in range(width)]
        measurements = {
            int(bit): int(wire)
            for wire, bit in re.findall(r"(?m)^measure\s+q\[(\d+)\]\s*->\s*c\[(\d+)\];$", text)
        }
        wire_index = {wire: index for index, wire in enumerate(wires)}
        gate_re = re.compile(r"^\s*(h|x|y|z|t|ry|p|cx)(?:\(([^)]*)\))?\s+([^;]+);\s*$")

    state = np.zeros(2 ** len(wires), dtype=complex)
    state[0] = 1
    for line in text.splitlines():
        match = gate_re.match(line)
        if not match:
            continue
        name, parameter, operands = match.groups()
        operand_names = [item.strip() for item in operands.split(",")]
        indices = [wire_index[item] for item in operand_names]
        if name == "cx":
            control, target = indices
            for basis in range(len(state)):
                if (basis >> control) & 1 and not ((basis >> target) & 1):
                    paired = basis | (1 << target)
                    state[basis], state[paired] = state[paired], state[basis]
            continue
        angle = None
        if parameter is not None:
            product = re.fullmatch(r"\s*([-+\d.eE]+)\s*\*\s*([-+\d.eE]+)\s*", parameter)
            angle = float(product.group(1)) * float(product.group(2)) if product else float(parameter)
        matrix = _single_gate(name, angle)
        bit = indices[0]
        for basis in range(len(state)):
            if not ((basis >> bit) & 1):
                paired = basis | (1 << bit)
                a, b = state[basis], state[paired]
                state[basis] = matrix[0, 0] * a + matrix[0, 1] * b
                state[paired] = matrix[1, 0] * a + matrix[1, 1] * b
    return state, [measurements[index] for index in sorted(measurements)]


def _measurement_probabilities(state: np.ndarray, measured_wires: list[int]) -> np.ndarray:
    probabilities = np.zeros(2 ** len(measured_wires))
    for basis, amplitude in enumerate(state):
        outcome = sum(((basis >> wire) & 1) << index for index, wire in enumerate(measured_wires))
        probabilities[outcome] += abs(amplitude) ** 2
    return probabilities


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
    source_state, source_measurement = _simulate(source, qasm3=True)
    converted_state, converted_measurement = _simulate(converted, qasm3=False)
    np.testing.assert_allclose(
        _measurement_probabilities(source_state, source_measurement),
        _measurement_probabilities(converted_state, converted_measurement),
        rtol=0,
        atol=1e-12,
    )
