"""Statistics of Sec. IV-D: FPR/FNR (Eqs. 6-7), Wilson interval (Eq. 8), exact McNemar,
weighted Spearman (Eq. 9). All functions take account weights w (a password used by c
accounts counts c times)."""
from __future__ import annotations

import math

import numpy as np
from scipy import stats as st

from .. import config as C


def wilson(k: float, n: float, z: float = C.WILSON_Z) -> tuple[float, float, float]:
    """Eq. (8). Returns (p_hat, low, high); NaNs when n == 0."""
    if n <= 0:
        return (math.nan, math.nan, math.nan)
    p = k / n
    centre = p + z * z / (2 * n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    den = 1 + z * z / n
    return (p, (centre - half) / den, (centre + half) / den)


def error_rates(strong: np.ndarray, guessed: np.ndarray, w: np.ndarray) -> dict:
    """Eqs. (6)-(7) for one meter, one population, one budget.

    strong  : bool, meter verdict == strong
    guessed : bool, y_theta(p) = 1[G(p) <= theta]
    w       : account weights
    """
    strong, guessed, w = np.asarray(strong, bool), np.asarray(guessed, bool), np.asarray(w, float)
    n_g, n_u = w[guessed].sum(), w[~guessed].sum()
    fp = w[strong & guessed].sum()
    fn = w[~strong & ~guessed].sum()
    n = w.sum()
    fpr, fpr_lo, fpr_hi = wilson(fp, n_g)
    fnr, fnr_lo, fnr_hi = wilson(fn, n_u)
    sr, sr_lo, sr_hi = wilson(w[strong].sum(), n)
    return {"n": n, "n_guessed": n_g, "n_unguessed": n_u, "fp": fp, "fn": fn,
            "fpr": fpr, "fpr_lo": fpr_lo, "fpr_hi": fpr_hi,
            "fnr": fnr, "fnr_lo": fnr_lo, "fnr_hi": fnr_hi,
            "strong_rate": sr, "strong_lo": sr_lo, "strong_hi": sr_hi}


def mcnemar_exact(strong1, strong2, w) -> dict:
    """Exact McNemar on the guessed passwords: b = strong by M1 only, c = strong by M2 only;
    under H0, b ~ Bin(b + c, 1/2)."""
    s1, s2, w = np.asarray(strong1, bool), np.asarray(strong2, bool), np.asarray(w, int)
    b, c = int(w[s1 & ~s2].sum()), int(w[~s1 & s2].sum())
    p = st.binomtest(b, b + c, 0.5).pvalue if b + c > 0 else 1.0
    return {"b": b, "c": c, "p": float(p)}


def weighted_spearman(x, y, w) -> float:
    """Eq. (9): weighted Pearson correlation of account-level average ranks.

    Equals Spearman's coefficient on the data expanded to one row per account."""
    x, y, w = np.asarray(x, float), np.asarray(y, float), np.asarray(w, float)
    rx, ry = _weighted_avg_ranks(x, w), _weighted_avg_ranks(y, w)
    mx, my = np.average(rx, weights=w), np.average(ry, weights=w)
    cov = np.sum(w * (rx - mx) * (ry - my))
    den = math.sqrt(np.sum(w * (rx - mx) ** 2) * np.sum(w * (ry - my) ** 2))
    return float(cov / den) if den > 0 else math.nan      # undefined for a constant output


def _weighted_avg_ranks(v, w):
    """Average rank among accounts: a value held by accounts (a+1 .. a+m) gets (2a+m+1)/2."""
    order = np.argsort(v, kind="mergesort")
    vs, ws = v[order], w[order]
    uniq, start = np.unique(vs, return_index=True)
    tot = np.add.reduceat(ws, start)
    before = np.concatenate([[0], np.cumsum(tot)[:-1]])
    rank_of_val = before + (tot + 1) / 2
    ranks = np.empty_like(v)
    ranks[order] = np.repeat(rank_of_val, np.diff(np.append(start, len(vs))))
    return ranks
