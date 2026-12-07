"""Robustness check (Sec. V-A): raw stream position vs deduplicated rank, on a prefix of A2b.

hashcat repeats candidates, so the raw position G_A over-states the rank a deduplicating
attacker would need. On the first N candidates of the A2b stream (words are the outer loop,
so this is the dive stream of the most frequent words), we compute for every target guessed
there its exact deduplicated rank = number of distinct candidates up to its first occurrence.

    python -m pwm.attackers.dedup [--prefix 50000000]

Writes results/dedup.json. Memory ~ 16 bytes per candidate.
"""
from __future__ import annotations

import argparse
import os
import subprocess

import numpy as np
import pandas as pd

from .. import config as C
from ..io import read_parquet, write_json


def dedup_ranks(stream, n_max: int, positions: np.ndarray) -> tuple[np.ndarray, int, int]:
    """Distinct-candidate rank for each raw (1-based) position <= n_max."""
    hashes = []
    read = 0
    carry = b""
    while read < n_max:
        buf = stream.read(1 << 24)
        if not buf:
            lines = [carry] if carry else []
        else:
            lines = (carry + buf).split(b"\n")
            carry = lines.pop()
        lines = lines[: n_max - read]
        hashes.append(np.fromiter(map(hash, lines), dtype=np.int64, count=len(lines)))
        read += len(lines)
        if not buf:
            break
    h = np.concatenate(hashes) if hashes else np.empty(0, np.int64)
    _, first_idx = np.unique(h, return_index=True)       # first occurrence of each value
    first_idx.sort()
    # rank of position p (1-based) = number of first occurrences at index <= p-1
    return np.searchsorted(first_idx, positions - 1, side="right"), len(h), len(first_idx)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--prefix", type=float, default=5e7)
    a = ap.parse_args()
    n_max = int(a.prefix)
    gt = read_parquet("gt_A2b")
    sel = gt[gt["G"].notna() & (gt["G"] <= n_max)]
    pos = sel["G"].to_numpy(dtype=np.int64)
    cmd = ["hashcat", "--stdout", f"--session=pwm_dedup_{os.getpid()}", "-r", str(C.HASHCAT_RULES / C.A2B_RULE),
           str(C.PROC / "rockyou_top1e5.txt")]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
    ranks, n_read, n_unique = dedup_ranks(proc.stdout, n_max, pos)
    proc.kill()
    proc.wait()
    ratio = pos / np.maximum(ranks, 1)
    out = {
        "prefix_candidates": n_read, "prefix_unique": n_unique,
        "unique_share": n_unique / n_read if n_read else None,
        "targets_in_prefix": int(len(pos)),
        "raw_over_dedup_ratio": {
            "median": float(np.median(ratio)) if len(ratio) else None,
            "p90": float(np.percentile(ratio, 90)) if len(ratio) else None,
            "max": float(ratio.max()) if len(ratio) else None,
            "mean_log10": float(np.mean(np.log10(ratio))) if len(ratio) else None,
        },
    }
    write_json(out, C.RESULTS / "dedup.json")
    print(out)


if __name__ == "__main__":
    main()
