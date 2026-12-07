"""Week-1 gate (Table IX): measure decoding speed of each model on this laptop.

    python -m pwm.llm.bench [--n 10]

Prints tokens/s and the time needed for one job of N generations. Gate: >= 10 tokens/s,
otherwise use --n 500 (paper, Sec. V-C). Results go to data/llm/raw/bench_<host>.json
so that the report can quote the measured speeds.
"""
from __future__ import annotations

import argparse
import json
import socket
import statistics

from .. import config as C
from .generate import one_generation


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=10)
    ap.add_argument("--models", nargs="*", default=list(C.LLM_MODELS))
    a = ap.parse_args()
    out = {"host": socket.gethostname(), "models": {}}
    for m in a.models:
        speeds, totals = [], []
        one_generation(m, "hi")  # warm-up / load model
        for i in range(a.n):
            prompt = list(C.LLM_PROMPTS.values())[i % 2]
            r = one_generation(m, prompt)
            if r["eval_count"] and r["eval_duration_ns"]:
                speeds.append(r["eval_count"] / (r["eval_duration_ns"] / 1e9))
            totals.append(r["total_duration_ns"] / 1e9)
        v, t = statistics.median(speeds), statistics.mean(totals)
        out["models"][m] = {"tokens_per_s": v, "seconds_per_generation": t,
                            "hours_per_job": t * C.LLM_N_PER_SET / 3600}
        gate = "OK" if v >= 10 else "SLOW -> use --n 500"
        print(f"{m:18s} {v:6.1f} tok/s  {t:5.2f} s/gen  "
              f"{t * C.LLM_N_PER_SET / 3600:4.1f} h per job of {C.LLM_N_PER_SET}  [{gate}]")
    C.LLM_RAW.mkdir(parents=True, exist_ok=True)
    (C.LLM_RAW / f"bench_{out['host']}.json").write_text(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
