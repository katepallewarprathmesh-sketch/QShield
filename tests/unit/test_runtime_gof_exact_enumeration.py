"""Small exact multinomial oracle for the Monte Carlo goodness-of-fit method."""

from __future__ import annotations

from math import factorial

from qshield.runtime.validation import _monte_carlo_gof


def _compositions(total: int, bins: int):
    if bins == 1:
        yield (total,)
        return
    for head in range(total + 1):
        for tail in _compositions(total - head, bins - 1):
            yield (head, *tail)


def _exact_pearson_tail(observed: tuple[int, ...], probabilities: tuple[float, ...]) -> float:
    n = sum(observed)
    expected = tuple(n * p for p in probabilities)
    statistic = sum((count - mean) ** 2 / mean for count, mean in zip(observed, expected, strict=True))
    tail = 0.0
    for counts in _compositions(n, len(probabilities)):
        candidate = sum((count - mean) ** 2 / mean for count, mean in zip(counts, expected, strict=True))
        if candidate >= statistic - 1e-12:
            mass = factorial(n)
            for count in counts:
                mass /= factorial(count)
            for count, p in zip(counts, probabilities, strict=True):
                mass *= p**count
            tail += mass
    return tail


def test_monte_carlo_pvalues_track_exact_three_bin_multinomial_tails():
    probabilities = (0.7, 0.2, 0.1)
    expected = {"a": probabilities[0], "b": probabilities[1], "c": probabilities[2]}
    histograms = list(_compositions(10, 3))
    # Exhaust every possible observed histogram for a small sparse multinomial.
    # This is calibration against an exact oracle, not a production-scale proof.
    covered = 0
    for index, counts_tuple in enumerate(histograms):
        counts = dict(zip(("a", "b", "c"), counts_tuple, strict=True))
        _, estimate, interval, _ = _monte_carlo_gof(
            counts, expected, replicates=4999, seed=70_000 + index
        )
        exact = _exact_pearson_tail(counts_tuple, probabilities)
        assert abs(estimate - exact) < 0.04
        covered += interval[0] <= exact <= interval[1]
    # 66 intervals need not all cover a nominal 95% target; allow a broad
    # finite-sample tolerance while catching materially bad interval math.
    assert covered >= 60
