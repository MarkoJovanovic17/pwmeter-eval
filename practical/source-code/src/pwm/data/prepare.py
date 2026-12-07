"""Step 1: download the leaks, build H, the RockYou wordlists and the random control R.

    python -m pwm.data.prepare [--download] [--skip-random]
"""
from __future__ import annotations

import argparse
import secrets
import tarfile
import urllib.request

import pandas as pd

from .. import config as C
from ..io import is_valid_password, iter_withcount, write_json, write_parquet


def download() -> None:
    C.RAW.mkdir(parents=True, exist_ok=True)
    if not C.PHPBB_FILE.exists():
        print("downloading phpBB ...")
        urllib.request.urlretrieve(f"{C.SECLISTS}/phpbb-withcount.txt", C.PHPBB_FILE)
    if not C.ROCKYOU_FILE.exists():
        tgz = C.RAW / "rockyou-withcount.txt.tar.gz"
        if not tgz.exists():
            print("downloading RockYou (56 MB) ...")
            urllib.request.urlretrieve(f"{C.SECLISTS}/rockyou-withcount.txt.tar.gz", tgz)
        with tarfile.open(tgz) as t:
            t.extractall(C.RAW, filter="data")


def build_H() -> dict:
    """phpBB test population H: ASCII 8-64, one row per unique password with its account count."""
    rows, n_unique_all, n_acc_all = [], 0, 0
    for count, pw in iter_withcount(C.PHPBB_FILE):
        n_unique_all += 1
        n_acc_all += count
        if is_valid_password(pw):
            rows.append((pw.decode("ascii"), count))
    df = pd.DataFrame(rows, columns=["password", "count"])
    df = df.groupby("password", as_index=False)["count"].sum()
    write_parquet(df, "H")
    return {"unique_before": n_unique_all, "accounts_before": n_acc_all,
            "unique_after": len(df), "accounts_after": int(df["count"].sum())}


def build_rockyou_wordlists() -> dict:
    """RockYou in decreasing-frequency order (file order), as raw bytes for hashcat.

    rockyou_full.txt  -> A1 ranks and A2a (best64)
    rockyou_top1e5.txt -> A2b (dive)
    """
    full = C.PROC / "rockyou_full.txt"
    top = C.PROC / "rockyou_top1e5.txt"
    C.PROC.mkdir(parents=True, exist_ok=True)
    n = acc = 0
    last = None
    with open(full, "wb") as ff, open(top, "wb") as ft:
        for count, pw in iter_withcount(C.ROCKYOU_FILE):
            assert last is None or count <= last, "RockYou file is not sorted by frequency"
            last = count
            ff.write(pw + b"\n")
            if n < C.A2B_TOP:
                ft.write(pw + b"\n")
            n += 1
            acc += count
    return {"unique": n, "accounts": acc}


def build_R() -> dict:
    """Random control: uniform over 94 symbols with `secrets` (CSPRNG, not seedable on purpose)."""
    rows = [("".join(secrets.choice(C.R_SYMBOLS) for _ in range(L)), L)
            for L in C.R_LENGTHS for _ in range(C.R_SIZE)]
    df = pd.DataFrame(rows, columns=["password", "length"])
    write_parquet(df, "R")
    return {"size": len(df), "distinct": int(df["password"].nunique())}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--download", action="store_true")
    ap.add_argument("--skip-random", action="store_true", help="keep an existing R.parquet")
    a = ap.parse_args()
    if a.download:
        download()
    meta = {"H": build_H(), "RockYou": build_rockyou_wordlists()}
    if not (a.skip_random and (C.PROC / "R.parquet").exists()):
        meta["R"] = build_R()
    write_json(meta, C.RESULTS / "meta_data.json")
    print(meta)


if __name__ == "__main__":
    main()
