# Runs the whole pipeline on a small fake dataset.
# A1/A2 results are fake files so the test is fast (no hashcat).
import json
import shutil

import numpy as np
import pandas as pd
import pytest

from pwm import config as C

pytestmark = pytest.mark.skipif(not (shutil.which("pwscore") and shutil.which("pwqcheck")),
                                reason="Linux meters missing")


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    for name in ("PROC", "LLM_RAW", "RESULTS", "CACHE"):
        d = tmp_path / name.lower()
        d.mkdir()
        monkeypatch.setattr(C, name, d)
    return tmp_path


def _llm_jsonl(path, model, prompt, set_, answers):
    with open(path, "w") as f:
        for a in answers:
            f.write(json.dumps({"model": model, "prompt": prompt, "set": set_, "response": a,
                                "eval_count": 20, "eval_duration_ns": 1e9,
                                "total_duration_ns": 2e9, "host": "toy"}) + "\n")


def test_full_pipeline_on_toy_data(sandbox):
    from pwm.attackers.run import attack_a4
    from pwm.data import universe
    from pwm.io import write_parquet
    from pwm.llm import build
    from pwm.meters import run as meters_run
    from pwm.metrics import evaluate
    from pwm.report import make

    H = pd.DataFrame({"password": ["password1", "iloveyou12", "Dragon2020!", "kT7#pW9!xQ2z",
                                   "monkey123", "Sunshine99"], "count": [50, 20, 5, 1, 9, 3]})
    write_parquet(H, "H")
    R = pd.DataFrame({"password": ["aB3$dE6^", "Zq9!Lm2#Pk7&", "Xy7%Wv5@Tu3!Rs1^"], "length": [8, 12, 16]})
    write_parquet(R, "R")
    for set_, answers in (("train", ["Here: `Tr0ub4dor&3x`"] * 6 + ["`Blue$ky2024!`"] * 3 + ["`Qx9!mZ2#Lp`"]),
                          ("test", ["Sure! `Tr0ub4dor&3x`"] * 4 + ["**Blue$ky2024!**"] * 2
                           + ["`Unseen#Pass77`", "I can't."])):
        _llm_jsonl(C.LLM_RAW / f"toy__neutral__{set_}.jsonl", "toy:1b", "neutral", set_, answers)

    build.main()
    universe.main()
    meters_run.main()
    uni = pd.read_parquet(C.PROC / "universe.parquet")["password"]
    rng = np.random.default_rng(0)
    for a in ("A1", "A2a", "A2b"):
        G = rng.choice([np.nan, 1e3, 1e5, 1e7, 5e9], size=len(uni))
        write_parquet(pd.DataFrame({"password": uni, "G": G}), f"gt_{a}")
    write_parquet(pd.DataFrame({"password": uni, "hibp_count": [0] * len(uni)}), "hibp")
    attack_a4()

    a4 = pd.read_parquet(C.PROC / "gt_A4.parquet").set_index("password")["G"]
    assert a4["Tr0ub4dor&3x"] == 1 and a4["Blue$ky2024!"] == 2 and np.isnan(a4["Unseen#Pass77"])

    evaluate.main()
    S = json.loads((C.RESULTS / "summary.json").read_text())
    assert set(S["config"]["meters"]) == set(C.METERS)
    assert {"H", "R8", "R12", "R16", "L:all", "L:toy:1b:neutral"} <= set(S["populations"])
    L = S["populations"]["L:toy:1b:neutral"]
    assert L["accounts"] == 7  # 8 answers, 1 without password
    assert L["guessed"]["1e+04"]["A4"] == pytest.approx(6 / 7)
    st = S["llm"]["toy:1b|neutral|test"]
    assert st["valid"] == 7 and st["distinct"] == 3 and st["max_count"] == 4
    assert S["llm"]["toy:1b|neutral|overlap"]["test_in_train_share"] == pytest.approx(6 / 7)
    assert S["populations"]["H"]["accounts"] == 88

    make.FIG, make.TAB = C.RESULTS / "figures", C.RESULTS / "tables"
    make.main()
    assert (make.TAB / "master.tex").exists() and (make.FIG / "fpr_by_population.pdf").exists()
