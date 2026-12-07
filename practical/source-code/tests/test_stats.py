import numpy as np
import pytest
from scipy.stats import spearmanr
from statsmodels.stats.proportion import proportion_confint

from pwm.metrics.stats import error_rates, mcnemar_exact, weighted_spearman, wilson


@pytest.mark.parametrize("k,n", [(0, 10), (3, 10), (51, 1108), (500, 1000), (1000, 1000)])
def test_wilson_matches_statsmodels(k, n):
    p, lo, hi = wilson(k, n)
    lo2, hi2 = proportion_confint(k, n, alpha=0.05, method="wilson")
    assert p == pytest.approx(k / n)
    assert lo == pytest.approx(lo2, abs=1e-4) and hi == pytest.approx(hi2, abs=1e-4)


def test_wilson_half_width_bounds_of_paper():
    # values given in the theoretical part (Sec. IV-D)
    for n, bound in ((1000, 0.031), (300, 0.056)):
        p, lo, hi = wilson(n // 2, n)
        assert round((hi - lo) / 2, 3) <= bound


def test_error_rates_toy_example():
    strong = np.array([1, 1, 0, 0, 1, 0], bool)
    guessed = np.array([1, 0, 1, 0, 1, 0], bool)
    w = np.array([2, 1, 3, 4, 1, 1])
    e = error_rates(strong, guessed, w)
    assert e["n_guessed"] == 6 and e["fp"] == 3
    assert e["fpr"] == pytest.approx(3 / 6)
    assert e["n_unguessed"] == 6 and e["fn"] == 5
    assert e["fnr"] == pytest.approx(5 / 6)
    assert e["strong_rate"] == pytest.approx(4 / 12)


def test_weighted_spearman_equals_spearman_on_expanded_data():
    rng = np.random.default_rng(1)
    x = rng.integers(0, 20, 300).astype(float)  # many ties
    y = x + rng.normal(0, 5, 300)
    y[::7] = np.inf  # not guessed
    w = rng.integers(1, 6, 300)
    ex_x, ex_y = np.repeat(x, w), np.repeat(np.where(np.isinf(y), 1e9, y), w)
    ref = spearmanr(ex_x, ex_y).statistic
    assert weighted_spearman(x, np.where(np.isinf(y), 1e9, y), w) == pytest.approx(ref, abs=1e-12)


def test_mcnemar_exact():
    s1 = np.array([1] * 8 + [0] * 2 + [1] * 5, bool)
    s2 = np.array([0] * 8 + [1] * 2 + [1] * 5, bool)
    r = mcnemar_exact(s1, s2, np.ones(15))
    assert (r["b"], r["c"]) == (8, 2)
    assert r["p"] == pytest.approx(0.109375)  # 2 * P(Bin(10, 0.5) <= 2)
