"""Step: run the four local meters on every password of the universe (incremental).

    python -m pwm.meters.run

Writes data/processed/verdicts.parquet. Passwords already scored are skipped, so the step
can be re-run cheaply when the LLM population arrives.
"""
from __future__ import annotations

import time

import pandas as pd

from .. import config as C
from ..io import read_parquet, write_json, write_parquet
from . import core

COLS = ["password", "zxcvbn_score", "zxcvbn_log10", "composition", "pwscore", "pwqcheck"]


def main():
    uni = read_parquet("universe")
    path = C.PROC / "verdicts.parquet"
    old = pd.read_parquet(path) if path.exists() else pd.DataFrame(columns=COLS)
    todo = sorted(set(uni["password"]) - set(old["password"]))
    print(f"{len(todo):,} passwords to score ({len(old):,} cached)")
    timing = {}
    if todo:
        t = time.time()
        zx = core.zxcvbn_batch(todo)
        timing["zxcvbn_s"] = time.time() - t
        t = time.time()
        comp = [core.composition_strong(p) for p in todo]
        timing["composition_s"] = time.time() - t
        t = time.time()
        pws = core.pwscore_batch(todo)
        timing["pwscore_s"] = time.time() - t
        t = time.time()
        pqc = core.pwqcheck_batch(todo)
        timing["pwqcheck_s"] = time.time() - t
        new = pd.DataFrame({"password": todo,
                            "zxcvbn_score": [s for s, _ in zx], "zxcvbn_log10": [g for _, g in zx],
                            "composition": comp, "pwscore": pws, "pwqcheck": pqc})
        out = pd.concat([old, new], ignore_index=True) if len(old) else new
        write_parquet(out, "verdicts")
        timing["n"] = len(todo)
        print({k: round(v, 1) for k, v in timing.items()})
        write_json(timing, C.RESULTS / f"meta_meters_{int(time.time())}.json")


if __name__ == "__main__":
    main()
