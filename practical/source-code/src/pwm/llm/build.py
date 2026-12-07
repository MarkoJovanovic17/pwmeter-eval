"""Collect all LLM JSONL files into data/processed/L.parquet (one row per generation).

    python -m pwm.llm.build
"""
from __future__ import annotations

import json
import re

import pandas as pd

from .. import config as C
from ..io import write_parquet
from .extract import extract_password


def build() -> pd.DataFrame:
    rows = []
    for path in sorted(C.LLM_RAW.glob("*__*__*.jsonl")):
        with open(path) as f:
            for i, line in enumerate(f):
                r = json.loads(line)
                pw, method = extract_password(r["response"])
                rows.append({
                    "model": r["model"], "prompt": r["prompt"], "set": r["set"], "idx": i,
                    "response": r["response"], "password": pw, "method": method,
                    "eval_count": r.get("eval_count"), "eval_duration_ns": r.get("eval_duration_ns"),
                    "total_duration_ns": r.get("total_duration_ns"), "host": r.get("host"),
                })
    # optional manual samples typed in the Claude / Gemini apps (Sec. V-C, external validity):
    # data/llm/raw/manual_<assistant>.txt, one answer per block, blocks separated by '---'
    for path in sorted(C.LLM_RAW.glob("manual_*.txt")):
        assistant = path.stem.removeprefix("manual_") + "-app"
        blocks = [b.strip() for b in re.split(r"^\s*---\s*$", path.read_text(), flags=re.M)]
        for i, b in enumerate(x for x in blocks if x):
            pw, method = extract_password(b)
            rows.append({"model": assistant, "prompt": "neutral", "set": "manual", "idx": i,
                         "response": b, "password": pw, "method": method, "eval_count": None,
                         "eval_duration_ns": None, "total_duration_ns": None, "host": "manual"})
    df = pd.DataFrame(rows, columns=["model", "prompt", "set", "idx", "response", "password",
                                     "method", "eval_count", "eval_duration_ns",
                                     "total_duration_ns", "host"])
    write_parquet(df, "L")
    return df


def main():
    df = build()
    if df.empty:
        print("no LLM file in", C.LLM_RAW)
        return
    s = df.groupby(["model", "prompt", "set"]).agg(
        n=("idx", "size"), valid=("password", lambda x: x.notna().sum()),
        distinct=("password", "nunique"))
    print(s.to_string())


if __name__ == "__main__":
    main()
