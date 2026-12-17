"""Deterministic Monte Carlo calibration guardrails for sparse multinomial counts."""

from __future__ import annotations

import numpy as np
from scipy.stats import binom

from qshield.core.parsers.qasm_parser import parse_qasm
from qshield.runtime.validation import validate_counts

MEASURED_QUBIT = parse_qasm(
    "OPENQASM 2.0;\nqreg q[1];\ncreg c[1];\nh q[0];\nmeasure q -> c;\n"
)


def test_sparse_binomial_null_is_not_rejected_at_an_excessive_rate():
    # Independent null samples and independently seeded Monte Carlo references.
    # This is a regression guard, not a publication-grade calibration study.
    rng = np.random.default_rng(20261112)
    rejected = 0
    trials = 120
    for index in range(trials):
        ones = int(rng.binomial(20, 0.5))
        counts = {"0": 20 - ones, "1": ones}
        result = validate_counts(
            MEASURED_QUBIT,
            counts,
            significance=0.05,
            monte_carlo_replicates=999,
            seed=10_000 + index,
        )
        rejected += result.status == "mismatch"
        assert result.details["monte_carlo_seed"] == 10_000 + index
        assert result.details["test_method"].startswith("Monte Carlo multinomial")

    # Loose binomial tolerance catches gross anti-conservatism without making
    # this finite test suite pretend to prove nominal level control.
    assert rejected <= 12


def test_monte_carlo_p_value_agrees_with_exact_sparse_binomial_tail():
    observed = {"0": 15, "1": 5}
    result = validate_counts(
        MEASURED_QUBIT,
        observed,
        monte_carlo_replicates=9999,
        seed=4102,
    )
    # For Binomial(n=20, p=.5), this Pearson statistic has an exact symmetric
    # tail at |X-10| >= 5. This is a small exact oracle, not broad validation.
    exact_tail = float(2 * binom.cdf(5, 20, 0.5))
    raw_interval = result.details["adjusted_p_value_wilson_95_ci"]
    assert abs(result.details["raw_p_value"] - exact_tail) < 0.02
    assert raw_interval[0] <= exact_tail * 2 <= raw_interval[1]


def test_counts_with_wrong_classical_width_are_unavailable_not_impossible_outcomes():
    result = validate_counts(MEASURED_QUBIT, {"00": 50}, monte_carlo_replicates=999)
    assert result.status == "unavailable"
    assert "classical width" in result.reason


def test_impossible_zero_probability_outcome_has_exact_zero_p_and_bounded_effect_size():
    deterministic = parse_qasm(
        "OPENQASM 2.0;\nqreg q[1];\ncreg c[1];\nmeasure q -> c;\n"
    )
    result = validate_counts(
        deterministic,
        {"1": 20},
        monte_carlo_replicates=999,
        seed=3,
    )
    assert result.status == "mismatch"
    assert result.p_value == 0.0
    assert result.details["total_variation_distance"] == 1.0
    assert result.details["adjusted_p_value_wilson_95_ci"] == [0.0, 0.0]


def test_api_rejects_boolean_counts():
    result = validate_counts(MEASURED_QUBIT, {"0": True}, monte_carlo_replicates=999)
    assert result.status == "unavailable"
    assert "non-negative integers" in result.reason


def test_random_seed_mode_records_replayable_seed():
    result = validate_counts(
        MEASURED_QUBIT,
        {"0": 20, "1": 20},
        monte_carlo_replicates=999,
        seed=None,
    )
    assert 0 <= result.details["monte_carlo_seed"] < 2**64
