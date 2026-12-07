"""Step: ground-truth attackers of Table IV (incremental).

    python -m pwm.attackers.run [--only A1 A2a A2b A4]

A1   RockYou list by decreasing frequency (position = rank in the list)
A2a  hashcat best64 on the full RockYou list           (~1.1e9 candidates)
A2b  hashcat dive on the top 1e5 RockYou words          (~9.9e9 candidates, ~40 min)
A4   LLM-aware: outputs of the same (model, prompt) in L-train by decreasing frequency;
     ties get the END of their tie group (conservative)

Each attacker writes data/processed/gt_<A>.parquet (password, G); G is NaN when the
password is not produced within the budget. A1/A2 only process passwords of the universe
that they have not searched before.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import time

import numpy as np
import pandas as pd

from .. import config as C
from ..io import read_parquet, write_json, write_parquet
from .consumer import scan_stream


def _load_gt(name):
    p = C.PROC / f"gt_{name}.parquet"
    return pd.read_parquet(p) if p.exists() else pd.DataFrame({"password": [], "G": []})


def _save_gt(name, old, new_pw, found):
    new = pd.DataFrame({"password": new_pw,
                        "G": [found.get(p.encode(), np.nan) for p in new_pw]}).astype({"G": float})
    out = pd.concat([old, new], ignore_index=True) if len(old) else new
    write_parquet(out, f"gt_{name}")
    return out


def _todo(name):
    uni = set(read_parquet("universe")["password"])
    old = _load_gt(name)
    return old, sorted(uni - set(old["password"]))


def attack_a1():
    old, todo = _todo("A1")
    if not todo:
        return {"skipped": True}
    t0 = time.time()
    with open(C.PROC / "rockyou_full.txt", "rb") as f:
        found, n, _ = scan_stream(f, {p.encode() for p in todo}, C.BUDGET, progress_every=0)
    _save_gt("A1", old, todo, found)
    return {"candidates": n, "seconds": time.time() - t0, "searched": len(todo), "found": len(found)}


def attack_hashcat(name, rule, wordlist):
    old, todo = _todo(name)
    if not todo:
        return {"skipped": True}
    cmd = ["hashcat", "--stdout", f"--session=pwm_{name}_{os.getpid()}",
           "-r", str(C.HASHCAT_RULES / rule), str(wordlist)]
    print(f"  {name}: {' '.join(cmd)}  ({len(todo):,} targets)")
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
    found, n, secs = scan_stream(proc.stdout, {p.encode() for p in todo}, C.BUDGET)
    proc.stdout.close()
    proc.kill()
    proc.wait()
    _save_gt(name, old, todo, found)
    return {"candidates": n, "seconds": secs, "rate_per_s": n / secs, "rule": rule,
            "wordlist": wordlist.name, "searched": len(todo), "found": len(found)}


def a4_ranks(train_passwords: pd.Series) -> dict[str, int]:
    """Rank by decreasing frequency; a password's rank is the end of its tie group."""
    vc = train_passwords.value_counts()
    ranks, seen = {}, 0
    for freq, grp in vc.groupby(vc.values, sort=False):
        seen += len(grp)
        for pw in grp.index:
            ranks[pw] = seen
    return ranks


def attack_a4():
    if not (C.PROC / "L.parquet").exists():
        return {"skipped": True}
    L = read_parquet("L")
    L = L[L["password"].notna()]
    rows, meta = [], {}
    for (model, prompt), g in L.groupby(["model", "prompt"]):
        ranks = a4_ranks(g.loc[g["set"] == "train", "password"])
        test = g.loc[g["set"] == "test", "password"].drop_duplicates()
        for pw in test:
            rows.append((model, prompt, pw, float(ranks.get(pw, np.nan))))
        meta[f"{model}|{prompt}"] = {"list_size": len(ranks)}
    df = pd.DataFrame(rows, columns=["model", "prompt", "password", "G"])
    write_parquet(df, "gt_A4")
    return meta


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", nargs="*", default=["A1", "A2a", "A2b", "A4"])
    a = ap.parse_args()
    meta = {}
    for name in a.only:
        print(f"[{name}]")
        t = time.time()
        if name == "A1":
            meta[name] = attack_a1()
        elif name == "A2a":
            meta[name] = attack_hashcat("A2a", C.A2A_RULE, C.PROC / "rockyou_full.txt")
        elif name == "A2b":
            meta[name] = attack_hashcat("A2b", C.A2B_RULE, C.PROC / "rockyou_top1e5.txt")
        elif name == "A4":
            meta[name] = attack_a4()
        print(f"  {meta[name]}  ({time.time() - t:.0f} s)")
    write_json(meta, C.RESULTS / f"meta_attackers_{int(time.time())}.json")


if __name__ == "__main__":
    main()
