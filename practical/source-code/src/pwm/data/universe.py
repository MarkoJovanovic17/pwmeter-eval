"""Union of all test passwords (H, R, L) = the set every meter and attacker must process.

    python -m pwm.data.universe
"""
from __future__ import annotations

import pandas as pd

from .. import config as C
from ..io import read_parquet, write_parquet


def load_populations() -> dict[str, pd.DataFrame]:
    pops = {"H": read_parquet("H"), "R": read_parquet("R")}
    if (C.PROC / "L.parquet").exists():
        L = read_parquet("L")
        pops["L"] = L[L["password"].notna()]
    return pops


def build() -> pd.DataFrame:
    pops = load_populations()
    pw = pd.concat([p["password"] for p in pops.values()], ignore_index=True)
    uni = pd.DataFrame({"password": pw.drop_duplicates().sort_values().reset_index(drop=True)})
    write_parquet(uni, "universe")
    return uni


def main():
    uni = build()
    print(f"universe: {len(uni):,} unique passwords")


if __name__ == "__main__":
    main()
