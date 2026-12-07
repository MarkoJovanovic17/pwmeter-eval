import json
import secrets
import shutil
from pathlib import Path

import pytest

from pwm import config as C
from pwm.meters import core

FIX = Path(__file__).parent / "fixtures"
needs_pwscore = pytest.mark.skipif(not shutil.which("pwscore"), reason="libpwquality-tools missing")
needs_pwqcheck = pytest.mark.skipif(not shutil.which("pwqcheck"), reason="passwdqc missing")


def test_reference_year_pinned():
    from zxcvbn import scoring
    assert scoring.REFERENCE_YEAR == C.ZXCVBN_REFERENCE_YEAR == 2026


def test_eq2_matches_package_on_random_passwords():
    # Eq. (2) must give the same score as the package
    alphabet = C.R_SYMBOLS + "abcdefghijklmnopqrstuvwxyz" * 3
    for _ in range(500):
        pw = "".join(secrets.choice(alphabet) for _ in range(secrets.choice(range(4, 20))))
        score, log10 = core.zxcvbn_eval(pw)
        assert core.zxcvbn_score_from_guesses(10 ** log10) == score


def test_zxcvbn_parity_with_javascript_reference():
    # same results as zxcvbn.js 4.4.2 (fixture made with node)
    fx = json.loads((FIX / "zxcvbn_js_parity.json").read_text())
    assert fx["year"] == C.ZXCVBN_REFERENCE_YEAR
    for case in fx["cases"]:
        score, log10 = core.zxcvbn_eval(case["password"])
        assert score == case["score"], case
        assert abs(log10 - case["guesses_log10"]) < 1e-9, case


@pytest.mark.parametrize("pw,expected", [
    ("password", False), ("Password1", True), ("Pass word", True), ("Pa1!", False),
    ("abcdefg1!", True), ("ABCDEFGH12", False), ("Abcdefgh", False),
])
def test_composition(pw, expected):
    assert core.composition_strong(pw) is expected


@needs_pwscore
def test_pwscore_rejects_dictionary_word_and_accepts_random():
    assert core.pwscore_eval("password") == -1
    assert core.pwscore_eval("Xk9#mP2vLq7!") >= 0
    assert core.pwscore_batch(["password", "Xk9#mP2vLq7!"]) == \
        [core.pwscore_eval("password"), core.pwscore_eval("Xk9#mP2vLq7!")]


@needs_pwqcheck
def test_pwqcheck_batch_keeps_order():
    pws = ["password", "Correct-Horse-Battery-77", "abc12345", "Xk9#mP2vLq7!w"] * 3
    got = core.pwqcheck_batch(pws, chunk=5)
    assert got == [False, True, False, True] * 3
