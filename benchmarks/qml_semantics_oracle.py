"""Small independent statevector oracle for the pinned QML import gate subset.

This code intentionally does not use QShield's parser or evaluator. It is not a
universal OpenQASM simulator; it accepts only the reviewed gates in this dataset.
"""
from __future__ import annotations

import ast
import math
import re

import numpy as np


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
    raise ValueError(f"unreviewed gate in semantic audit: {name}")


def _angle_value(expression: str) -> float:
    """Evaluate only arithmetic and pi from the reviewed OpenQASM angle subset."""
    tree = ast.parse(expression, mode="eval")

    def visit(node: ast.AST) -> float:
        if isinstance(node, ast.Expression):
            return visit(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return float(node.value)
        if isinstance(node, ast.Name) and node.id == "pi":
            return math.pi
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
            value = visit(node.operand)
            return value if isinstance(node.op, ast.UAdd) else -value
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub, ast.Mult, ast.Div)):
            left, right = visit(node.left), visit(node.right)
            if isinstance(node.op, ast.Add):
                return left + right
            if isinstance(node.op, ast.Sub):
                return left - right
            if isinstance(node.op, ast.Mult):
                return left * right
            return left / right
        raise ValueError(f"unsupported angle expression: {expression}")

    return visit(tree)


def simulate(text: str, *, qasm3: bool) -> tuple[np.ndarray, list[int]]:
    """Return final state and measured-wire order for the reviewed subset."""
    if qasm3:
        wires = re.findall(r"(?m)^qubit\s+([A-Za-z_]\w*)\s*;\s*$", text)
        if not wires or len(set(wires)) != len(wires):
            raise ValueError("QASM 3 must have unique scalar qubit declarations")
        measurements = {
            int(bit): wires.index(wire)
            for bit, wire in re.findall(r"(?m)^meas\[(\d+)\]\s*=\s*measure\s+([A-Za-z_]\w*)\s*;\s*$", text)
        }
        features = re.findall(r"(?m)^input\s+float\[\d+\]\s+([A-Za-z_]\w*)\s*;\s*$", text)
        for index, feature in enumerate(features):
            text = re.sub(rf"\b{re.escape(feature)}\b", f"{(index + 1) * 0.137:.6f}", text)
        wire_index = {wire: index for index, wire in enumerate(wires)}
    else:
        width_match = re.search(r"(?m)^qreg\s+q\[(\d+)\];$", text)
        if width_match is None:
            raise ValueError("QASM 2 must declare qreg q[N]")
        width = int(width_match.group(1))
        wires = [f"q[{index}]" for index in range(width)]
        measurements = {
            int(bit): int(wire)
            for wire, bit in re.findall(r"(?m)^measure\s+q\[(\d+)\]\s*->\s*c\[(\d+)\];$", text)
        }
        wire_index = {wire: index for index, wire in enumerate(wires)}
    if not measurements or set(measurements) != set(range(len(measurements))):
        raise ValueError("all classical measurement bits must be assigned exactly once")

    gate_re = re.compile(r"^\s*(h|x|y|z|t|ry|p|cx)(?:\((.*)\))?\s+([^;]+);\s*$")
    state = np.zeros(2 ** len(wires), dtype=complex)
    state[0] = 1
    for line in text.splitlines():
        match = gate_re.match(line)
        if not match:
            stripped = line.strip()
            if (
                stripped
                and stripped.endswith(";")
                and not stripped.startswith(
                    ("OPENQASM", "include", "input", "qubit", "bit[", "qreg", "creg", "barrier", "measure", "meas[", "//")
                )
            ):
                raise ValueError(f"unreviewed gate or statement: {stripped}")
            continue
        name, parameter, operands = match.groups()
        try:
            indices = [wire_index[item.strip()] for item in operands.split(",")]
        except KeyError as exc:
            raise ValueError(f"undeclared wire in gate: {line}") from exc
        if name == "cx":
            if len(indices) != 2:
                raise ValueError("cx requires two wires")
            control, target = indices
            for basis in range(len(state)):
                if (basis >> control) & 1 and not ((basis >> target) & 1):
                    paired = basis | (1 << target)
                    state[basis], state[paired] = state[paired], state[basis]
            continue
        if len(indices) != 1:
            raise ValueError(f"single-qubit gate requires one wire: {line}")
        angle = None
        if parameter is not None:
            angle = _angle_value(parameter)
        matrix = _single_gate(name, angle)
        bit = indices[0]
        for basis in range(len(state)):
            if not ((basis >> bit) & 1):
                paired = basis | (1 << bit)
                a, b = state[basis], state[paired]
                state[basis] = matrix[0, 0] * a + matrix[0, 1] * b
                state[paired] = matrix[1, 0] * a + matrix[1, 1] * b
    return state, [measurements[index] for index in sorted(measurements)]


def measurement_probabilities(state: np.ndarray, measured_wires: list[int]) -> np.ndarray:
    probabilities = np.zeros(2 ** len(measured_wires))
    for basis, amplitude in enumerate(state):
        outcome = sum(((basis >> wire) & 1) << index for index, wire in enumerate(measured_wires))
        probabilities[outcome] += abs(amplitude) ** 2
    return probabilities
