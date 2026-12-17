"""Result validation against ideal predictions.

When a backend returns a counts histogram we can ask: is this consistent
with the circuit's Born distribution? QSHIELD computes the ideal
distribution *exactly* for supported terminal-measurement circuits up to 12
qubits. Mid-circuit measurements followed by gates, overwritten measurement
outputs, classically conditional operations, resets, and unsupported gates
return ``unavailable`` — never a guess.

Both provider bit-order conventions are tried (MSB: qubit 0 leftmost,
matching the sandbox; LSB: reversed, matching Qiskit/Cirq counts keys).
A match under either convention is reported with the convention noted.

Honesty notes:

- This is a *goodness-of-fit* check against exact ideal probabilities, so
  the M2.2 caveat (goodness-of-fit against *empirical* probes double-counts
  sampling error) does not apply; still, honest device noise will fail this
  test at large shot counts — exactly like drift-vs-ideal in M2.2, that is
  drift, not an attack. Use this check to catch *implausible* results
  (rigged backends, corrupted transport), not as a device-noise FPR.
- Statistical equivalence is necessary, not sufficient: a rigged backend
  returning exactly the ideal histogram passes. The differential tester
  covers that case; the formal layer covers semantics.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np

from qshield.core.circuit_ir import CircuitIR

DEFAULT_SIGNIFICANCE = 0.01


@dataclass
class ResultVerdict:
    status: str                      # "match" | "mismatch" | "unavailable"
    chi2: float | None = None
    p_value: float | None = None
    reason: str = ""
    shots: int = 0
    bit_order: str | None = None     # "msb" | "lsb" | None
    details: dict = field(default_factory=dict)


def ideal_probabilities(ir: CircuitIR, *, max_qubits: int = 12) -> dict[str, float] | None:
    """Exact distribution over clbit strings, or None when not computable.

    CircuitIR stores terminal measurement mappings separately from its gate
    list, but otherwise discards measurement positions. Therefore this exact
    method accepts only circuits whose measurements are terminal and whose
    classical-bit mapping is unambiguous. Mid-circuit measurements followed by
    gates are rejected: simply deleting measurement from a sequence is not
    generally semantics-preserving because measurement dephases the state.
    Classically conditional operations, resets, and overwritten classical
    measurement targets are also rejected.
    """
    from qshield.core.circuit_ir import embed_gate_matrix
    from qshield.core.gate_database import GATE_DB

    metadata = ir.metadata or {}
    if (
        metadata.get("conditional_ops")
        or metadata.get("resets")
        or metadata.get("post_measurement_gates")
        or metadata.get("unsupported_measurement_mapping")
    ):
        return None
    if not ir.measurements:
        return None
    n = ir.num_qubits
    if n > max_qubits:
        return None
    state = np.zeros(1 << n, dtype=complex)
    state[0] = 1.0
    for gate in ir.gates:
        matrix = gate.unitary
        if matrix is None:
            matrix = GATE_DB.matrix(gate.gate_name, gate.parameters)
        if matrix is None:
            return None
        state = embed_gate_matrix(matrix, gate.qubits, n) @ state
    probs = np.abs(state) ** 2

    num_clbits = int(ir.num_classical_bits)
    dist: dict[str, float] = {}
    for basis, p in enumerate(probs):
        if p == 0.0:
            continue
        key_chars = ["0"] * num_clbits
        for qubit, clbit in ir.measurements:
            if clbit >= num_clbits:
                return None
            bit = (basis >> (n - 1 - qubit)) & 1   # qubit 0 is the MSB (sandbox convention)
            key_chars[clbit] = str(bit)
        key = "".join(key_chars)
        dist[key] = dist.get(key, 0.0) + float(p)
    return dist


def _monte_carlo_gof(
    observed: dict[str, int],
    probabilities: dict[str, float],
    *,
    replicates: int,
    seed: int,
) -> tuple[float, float, tuple[float, float], float]:
    """Multinomial Pearson GOF with a simulation p-value and Wilson interval."""
    keys = sorted(set(probabilities) | set(observed))
    p = np.array([probabilities.get(key, 0.0) for key in keys], dtype=float)
    obs = np.array([observed.get(key, 0) for key in keys], dtype=float)
    total = int(obs.sum())
    if total <= 0:
        return float("inf"), 0.0, (0.0, 0.0), float("inf")
    if np.any(obs[p == 0] > 0):
        # The null assigns exactly zero probability to an observed outcome, so
        # this is a mathematical zero p-value, not a Monte Carlo estimate.
        tv = float(0.5 * np.sum(np.abs(obs / total - p)))
        return float("inf"), 0.0, (0.0, 0.0), tv
    support = p > 0
    p = p[support]
    p /= p.sum()
    obs = obs[support]
    expected = total * p
    statistic = float(np.sum((obs - expected) ** 2 / expected))
    rng = np.random.default_rng(seed)
    exceed = 0
    batch_size = 128
    for start in range(0, replicates, batch_size):
        batch = min(batch_size, replicates - start)
        draws = rng.multinomial(total, p, size=batch)
        stats = np.sum((draws - expected) ** 2 / expected, axis=1)
        exceed += int(np.count_nonzero(stats >= statistic - 1e-12))
    # Add-one estimate avoids a zero Monte Carlo p-value.
    estimate = (exceed + 1) / (replicates + 1)
    # Each of two bit-order tests gets a 97.5% Wilson interval; Bonferroni
    # yields at least 95% simultaneous coverage before scaling the selected
    # candidate's endpoints by two for the adjusted p-value.
    z = 2.241402727604947
    empirical_rate = exceed / replicates
    denom = 1 + z * z / replicates
    center = (empirical_rate + z * z / (2 * replicates)) / denom
    half = z * np.sqrt(empirical_rate * (1 - empirical_rate) / replicates + z * z / (4 * replicates**2)) / denom
    return statistic, estimate, (max(0.0, center - half), min(1.0, center + half)), float(np.mean(np.abs(obs / total - p)))


def validate_counts(
    ir: CircuitIR,
    counts: dict[str, int],
    *,
    max_qubits: int = 12,
    significance: float = DEFAULT_SIGNIFICANCE,
    monte_carlo_replicates: int = 9999,
    seed: int | None = 0,
) -> ResultVerdict:
    """Compare an observed counts histogram with the ideal Born distribution."""
    if not isinstance(counts, dict) or not counts:
        return ResultVerdict(status="unavailable", reason="empty or invalid counts histogram", shots=0)
    if any(not isinstance(key, str) or type(value) is not int or value < 0 for key, value in counts.items()):
        return ResultVerdict(status="unavailable", reason="count keys must be strings and values non-negative integers", shots=0)
    total = sum(counts.values())
    if total > 2**63 - 1:
        return ResultVerdict(status="unavailable", reason="total shot count exceeds supported 64-bit range", shots=total)
    if total == 0:
        return ResultVerdict(status="unavailable", reason="empty counts histogram", shots=0)
    probs = ideal_probabilities(ir, max_qubits=max_qubits)
    if probs is None:
        return ResultVerdict(
            status="unavailable",
            reason=(
                f"exact prediction unavailable (unsupported semantics, nonterminal or ambiguous measurements, "
                f"or > {max_qubits} qubits)"
            ),
            shots=total,
        )
    if not 999 <= monte_carlo_replicates <= 100_000:
        return ResultVerdict(status="unavailable", reason="Monte Carlo replicates must be between 999 and 100000", shots=total)
    if not 0 < significance < 1:
        return ResultVerdict(status="unavailable", reason="significance must be strictly between 0 and 1", shots=total)

    expected_width = len(next(iter(probs)))
    if any(len(key) != expected_width or any(bit not in "01" for bit in key) for key in counts):
        return ResultVerdict(status="unavailable", reason="counts keys must be bitstrings matching the measured classical width", shots=total)
    # A fresh CLI seed limits p-value gaming against a known, fixed Monte Carlo
    # reference. Library callers may supply a seed for reproducible experiments.
    import secrets

    actual_seed = secrets.randbits(64) if seed is None else seed
    if type(actual_seed) is not int or not 0 <= actual_seed < 2**64:
        return ResultVerdict(status="unavailable", reason="Monte Carlo seed must be an unsigned 64-bit integer", shots=total)

    # Trying both bit orders and retaining the better p-value is a two-test
    # selection procedure. Bonferroni adjustment keeps the requested family-wise
    # significance level valid despite that choice. Monte Carlo calibration
    # avoids the asymptotic chi-square approximation for sparse bins.
    candidates: list[tuple[str, float, float, tuple[float, float], float]] = []
    for order, mapped in (("msb", counts), ("lsb", {key[::-1]: value for key, value in counts.items()})):
        statistic, raw_p, interval, tv = _monte_carlo_gof(
            mapped, probs, replicates=monte_carlo_replicates, seed=actual_seed
        )
        candidates.append((order, statistic, raw_p, interval, tv))
    if not candidates:
        return ResultVerdict(status="unavailable", reason="counts keys are not bitstrings", shots=total)
    order, chi2, raw_p, p_interval, total_variation = max(candidates, key=lambda candidate: candidate[2])
    p = min(1.0, 2.0 * raw_p)
    adjusted_interval = (min(1.0, 2.0 * p_interval[0]), min(1.0, 2.0 * p_interval[1]))
    ok = p >= significance
    return ResultVerdict(
        status="match" if ok else "mismatch",
        chi2=float(chi2) if np.isfinite(chi2) else None,
        p_value=float(p),
        reason="counts are statistically consistent with the ideal Born distribution" if ok
               else f"counts deviate from the ideal Born distribution (χ²={chi2:.2f}, p={p:.2e}); "
                    f"drift vs ideal is not an attack — see module docstring",
        shots=total,
        bit_order=order,
        details={
            "significance": significance,
            "bins": len(probs),
            "raw_p_value": float(raw_p),
            "adjusted_p_value_wilson_95_ci": [float(adjusted_interval[0]), float(adjusted_interval[1])],
            "total_variation_distance": float(total_variation),
            "monte_carlo_replicates": monte_carlo_replicates,
            "monte_carlo_seed": actual_seed,
            "bit_order_tests": 2,
            "p_value_adjustment": "Bonferroni",
            "test_method": "Monte Carlo multinomial Pearson goodness-of-fit; add-one p-value estimate",
        },
    )
