"""The five meters of Table II. Each returns a graded output and/or a binary verdict.

zxcvbn       score >= 3 (guess estimate >= 1e8), REFERENCE_YEAR pinned to 2026
composition  length >= 8 and >= 3 of 4 character classes
pwscore      libpwquality, default configuration, strong iff accepted (exit code 0)
pwqcheck     passwdqc, default configuration, strong iff accepted ("OK")
hibp         see hibp.py (strong iff count == 0)
"""
from __future__ import annotations

import math
import multiprocessing as mp
import subprocess
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor

from zxcvbn import scoring as _zx_scoring
from zxcvbn import zxcvbn as _zxcvbn

from .. import config as C

_zx_scoring.REFERENCE_YEAR = C.ZXCVBN_REFERENCE_YEAR   # parity with the JS reference (Sec. V-A)

ZX_THRESHOLDS = (1e3, 1e6, 1e8, 1e10)
ZX_DELTA = 5


# --- zxcvbn ---------------------------------------------------------------------
def zxcvbn_eval(pw: str) -> tuple[int, float]:
    """Return (score 0-4, log10 of the guess estimate)."""
    r = _zxcvbn(pw, max_length=C.MAX_LEN)
    g = r["guesses"]
    log10 = float(g.log10()) if hasattr(g, "log10") else math.log10(float(g))
    return int(r["score"]), log10


def zxcvbn_score_from_guesses(g: float) -> int:
    """Eq. (2): number of thresholds t with g >= t + 5."""
    return sum(g >= t + ZX_DELTA for t in ZX_THRESHOLDS)


def zxcvbn_batch(pws: list[str], workers: int = 0) -> list[tuple[int, float]]:
    workers = workers or None
    with ProcessPoolExecutor(workers, mp_context=mp.get_context("forkserver")) as ex:
        return list(ex.map(zxcvbn_eval, pws, chunksize=500))


# --- composition (LUDS) -------------------------------------------------------
def char_classes(pw: str) -> int:
    return sum([any(c.islower() for c in pw), any(c.isupper() for c in pw),
                any(c.isdigit() for c in pw), any(not c.isalnum() for c in pw)])


def composition_strong(pw: str) -> bool:
    return len(pw) >= 8 and char_classes(pw) >= 3


# --- libpwquality: pwscore ----------------------------------------------------
def pwscore_eval(pw: str) -> int:
    """Return the pwscore score (0-100) if accepted, -1 if rejected."""
    p = subprocess.run(["pwscore"], input=pw + "\n", capture_output=True, text=True)
    if p.returncode != 0:
        return -1
    try:
        return int(p.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return -1


def pwscore_batch(pws: list[str], workers: int = 8) -> list[int]:
    with ThreadPoolExecutor(workers) as ex:
        return list(ex.map(pwscore_eval, pws, chunksize=200))


# --- passwdqc: pwqcheck ---------------------------------------------------------
def pwqcheck_chunk(pws: list[str]) -> list[bool]:
    p = subprocess.run(["pwqcheck", "--multi", "-1"], input="".join(x + "\n" for x in pws),
                       capture_output=True, text=True)
    lines = p.stdout.splitlines()
    if len(lines) != len(pws):
        raise RuntimeError(f"pwqcheck returned {len(lines)} lines for {len(pws)} inputs")
    return [ln.startswith("OK: ") for ln in lines]


def pwqcheck_batch(pws: list[str], workers: int = 4, chunk: int = 5000) -> list[bool]:
    chunks = [pws[i:i + chunk] for i in range(0, len(pws), chunk)]
    with ThreadPoolExecutor(workers) as ex:
        return [v for part in ex.map(pwqcheck_chunk, chunks) for v in part]
