"""Step: ground truth G(p) = min over attackers (Eq. 4), labels y_theta, and every metric.

    python -m pwm.metrics.evaluate

Writes results/summary.json (aggregated counts only, no password from the leaks) and
results/master_table.csv. summary.json is the single input of the figures, the tables and
the paper.
"""
from __future__ import annotations

import datetime as dt
import glob
import importlib.metadata as md
import itertools
import json
import math
import os
import platform
import subprocess

import numpy as np
import pandas as pd

from .. import config as C
from ..io import read_parquet, write_json
from .stats import error_rates, mcnemar_exact, weighted_spearman

INF = np.inf
BASE_ATTACKERS = ("A1", "A2a", "A2b")


# --------------------------------------------------------------------------- loading
def load_verdicts() -> pd.DataFrame:
    v = read_parquet("verdicts")
    if (C.PROC / "hibp.parquet").exists():
        v = v.merge(read_parquet("hibp"), on="password", how="left")
    else:
        v["hibp_count"] = np.nan
    v["s_zxcvbn"] = v["zxcvbn_score"] >= C.ZXCVBN_STRONG_SCORE
    v["s_composition"] = v["composition"].astype(bool)
    v["s_pwscore"] = v["pwscore"] >= 0
    v["s_pwqcheck"] = v["pwqcheck"].astype(bool)
    v["s_hibp"] = (v["hibp_count"] == 0).where(v["hibp_count"].notna())   # NaN if not looked up
    return v


def load_gt() -> pd.DataFrame:
    g = None
    for a in BASE_ATTACKERS:
        p = C.PROC / f"gt_{a}.parquet"
        if not p.exists():
            continue
        d = pd.read_parquet(p).rename(columns={"G": f"G_{a}"})
        g = d if g is None else g.merge(d, on="password", how="outer")
    for a in BASE_ATTACKERS:
        if f"G_{a}" not in g:
            g[f"G_{a}"] = np.nan
    return g


def meters_available(v) -> list[str]:
    return [m for m in C.METERS if not (m == "hibp" and v["hibp_count"].isna().all())]


def build_populations(v, gt) -> dict[str, pd.DataFrame]:
    def attach(df):
        df = df.merge(gt, on="password", how="left").merge(v, on="password", how="left")
        for a in BASE_ATTACKERS:
            df[f"G_{a}"] = df[f"G_{a}"].fillna(INF)
        if "G_A4" not in df:
            df["G_A4"] = INF
        df["G_A4"] = df["G_A4"].fillna(INF)
        df["G"] = df[[f"G_{a}" for a in (*BASE_ATTACKERS, "A4")]].min(axis=1)
        return df

    pops = {}
    H = read_parquet("H").rename(columns={"count": "w"})
    pops["H"] = attach(H)
    R = read_parquet("R")
    for L_ in C.R_LENGTHS:
        r = R[R["length"] == L_][["password"]].assign(w=1)
        pops[f"R{L_}"] = attach(r)
    if (C.PROC / "L.parquet").exists():
        L_all = read_parquet("L")
        L = L_all[(L_all["set"] == "test") & L_all["password"].notna()]
        M = L_all[(L_all["set"] == "manual") & L_all["password"].notna()]
        for model, g in M.groupby("model"):       # manual samples: no A4 (paper, Sec. V-C)
            pops[f"M:{model}"] = attach(g.groupby("password").size().rename("w").reset_index())
        a4 = read_parquet("gt_A4") if (C.PROC / "gt_A4.parquet").exists() else None
        parts = []
        for (model, prompt), g in L.groupby(["model", "prompt"]):
            d = g.groupby("password").size().rename("w").reset_index()
            if a4 is not None:
                a = a4[(a4["model"] == model) & (a4["prompt"] == prompt)][["password", "G"]]
                d = d.merge(a.rename(columns={"G": "G_A4"}), on="password", how="left")
            d = attach(d)
            pops[f"L:{model}:{prompt}"] = d
            parts.append(d)
        if parts:
            pops["L:all"] = pd.concat(parts, ignore_index=True)
            for prompt in C.LLM_PROMPTS:
                sub = [pops[k] for k in pops
                       if k.startswith("L:") and not k.startswith("L:all") and k.endswith(f":{prompt}")]
                if sub:
                    pops[f"L:all:{prompt}"] = pd.concat(sub, ignore_index=True)
    return pops


# --------------------------------------------------------------------------- metrics
def pop_metrics(df, meters) -> dict:
    w = df["w"].to_numpy(float)
    out = {"accounts": float(w.sum()), "unique": int(len(df)), "guessed": {}, "errors": {},
           "mcnemar": {}}
    for th in C.THETAS:
        key = f"{th:.0e}"
        gu = {"min": float(w[df["G"] <= th].sum() / w.sum())}
        for a in (*BASE_ATTACKERS, "A4"):
            gu[a] = float(w[df[f"G_{a}"] <= th].sum() / w.sum())
        out["guessed"][key] = gu
        out["errors"][key] = {}
        guessed = (df["G"] <= th).to_numpy()
        for m in meters:
            ok = df[f"s_{m}"].notna().to_numpy()
            out["errors"][key][m] = error_rates(df[f"s_{m}"].to_numpy(bool)[ok], guessed[ok], w[ok])
    for th in (C.THETA_ON, C.THETA_OFF):
        key = f"{th:.0e}"
        g = (df["G"] <= th).to_numpy()
        out["mcnemar"][key] = {}
        for m1, m2 in itertools.combinations(meters, 2):
            ok = g & df[f"s_{m1}"].notna().to_numpy() & df[f"s_{m2}"].notna().to_numpy()
            out["mcnemar"][key][f"{m1}|{m2}"] = mcnemar_exact(
                df.loc[ok, f"s_{m1}"].to_numpy(bool), df.loc[ok, f"s_{m2}"].to_numpy(bool), w[ok])
    return out


def sweeps(df) -> dict:
    """FPR/FNR when the graded meters are thresholded differently (RQ3)."""
    w = df["w"].to_numpy(float)
    res = {}
    for th in (C.THETA_ON, C.THETA_OFF):
        g = (df["G"] <= th).to_numpy()
        key = f"{th:.0e}"
        res[key] = {"zxcvbn_log10": [], "zxcvbn_score": [], "pwscore": []}
        for t in np.arange(0, 20.5, 0.5):
            e = error_rates((df["zxcvbn_log10"] >= t).to_numpy(), g, w)
            res[key]["zxcvbn_log10"].append({"t": float(t), "fpr": e["fpr"], "fnr": e["fnr"],
                                             "strong_rate": e["strong_rate"]})
        for s in range(0, 5):
            e = error_rates((df["zxcvbn_score"] >= s).to_numpy(), g, w)
            res[key]["zxcvbn_score"].append({"t": s, "fpr": e["fpr"], "fnr": e["fnr"],
                                             "strong_rate": e["strong_rate"]})
        for t in range(0, 101, 5):
            e = error_rates((df["pwscore"] >= t).to_numpy(), g, w)
            res[key]["pwscore"].append({"t": t, "fpr": e["fpr"], "fnr": e["fnr"],
                                        "strong_rate": e["strong_rate"]})
    return res


def correlations(df) -> dict:
    w = df["w"].to_numpy(float)
    lg = np.log10(df["G"].to_numpy(float))          # inf stays inf: tied at the top rank
    lg = np.where(np.isinf(lg), 99.0, lg)
    out = {"zxcvbn_log10": weighted_spearman(df["zxcvbn_log10"], lg, w),
           "pwscore": weighted_spearman(df["pwscore"], lg, w)}
    if df["hibp_count"].notna().all():
        out["hibp_neg_count"] = weighted_spearman(-df["hibp_count"].to_numpy(float), lg, w)
    return out


def wheeler_gap(df) -> dict:
    """Gap between zxcvbn's estimate and ground truth in orders of magnitude (as in [5])."""
    d = df[np.isfinite(df["G"])]
    out = {}
    for name, sel in (("below_1e6", d["G"] < 1e6), ("above_1e6", d["G"] >= 1e6), ("all", d["G"] > 0)):
        x = d[sel]
        if len(x) == 0:
            continue
        diff = x["zxcvbn_log10"] - np.log10(x["G"])
        w = x["w"]
        out[name] = {"n_accounts": float(w.sum()),
                     "mean_abs": float(np.average(diff.abs(), weights=w)),
                     "mean_signed": float(np.average(diff, weights=w)),
                     "share_over": float(w[diff > 0].sum() / w.sum())}
    return out


def golla_check(df) -> dict:
    """Share of zxcvbn score-4 accounts with G <= 1e10 (compare with 51/1,108 = 4.6 % read from [1])."""
    s4 = df[df["zxcvbn_score"] == 4]
    w = s4["w"]
    k = w[s4["G"] <= 1e10].sum()
    return {"score4_accounts": float(w.sum()), "guessed_1e10": float(k),
            "share": float(k / w.sum()) if w.sum() else None}


def llm_stats() -> dict:
    if not (C.PROC / "L.parquet").exists():
        return {}
    L = read_parquet("L")
    out = {}
    for (model, prompt, set_), g in L.groupby(["model", "prompt", "set"]):
        v = g["password"].dropna()
        vc = v.value_counts()
        p = vc / vc.sum() if len(vc) else vc
        tok = g["eval_count"] / (g["eval_duration_ns"] / 1e9)
        out[f"{model}|{prompt}|{set_}"] = {
            "model": model, "prompt": prompt, "set": set_,
            "n": int(len(g)), "valid": int(len(v)), "methods": g["method"].value_counts().to_dict(),
            "distinct": int(vc.size), "distinct_share": float(vc.size / len(v)) if len(v) else None,
            "top": [[pw, int(c)] for pw, c in vc.head(3).items()],
            "max_count": int(vc.iloc[0]) if len(vc) else 0,
            "empirical_entropy_bits": float(-(p * np.log2(p)).sum()) if len(p) else None,
            "mean_length": float(v.str.len().mean()) if len(v) else None,
            "length_mode": int(v.str.len().mode().iloc[0]) if len(v) else None,
            "tokens_per_s_median": float(tok.median()) if tok.notna().any() else None,
            "seconds_per_gen_mean": float((g["total_duration_ns"] / 1e9).mean())
            if g["total_duration_ns"].notna().any() else None,
            "hosts": sorted(g["host"].dropna().unique().tolist()),
        }
    # train/test overlap per (model, prompt)
    for (model, prompt), g in L.dropna(subset=["password"]).groupby(["model", "prompt"]):
        tr = set(g.loc[g["set"] == "train", "password"])
        te = g.loc[g["set"] == "test", "password"]
        out[f"{model}|{prompt}|overlap"] = {"test_in_train_share": float(te.isin(tr).mean())
                                            if len(te) else None}
    return out


def environment() -> dict:
    def ver(cmd):
        try:
            return subprocess.run(cmd, capture_output=True, text=True).stdout.strip()
        except OSError:
            return None

    def pkg(name):
        try:
            return md.version(name)
        except md.PackageNotFoundError:
            return None

    dpkg = ver(["dpkg-query", "-W", "-f=${Package} ${Version}\n",
                "libpwquality-tools", "passwdqc", "cracklib-runtime", "hashcat"])
    return {
        "date": dt.datetime.now().isoformat(timespec="seconds"),
        "python": platform.python_version(), "platform": platform.platform(),
        "cpus": os.cpu_count(),
        "mem_gb": round(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2**30, 1),
        "packages": {p: pkg(p) for p in ("zxcvbn", "numpy", "pandas", "scipy", "statsmodels")},
        "system_packages": dpkg, "hashcat": ver(["hashcat", "--version"]),
    }


def collect_meta() -> dict:
    meta = {}
    for kind in ("attackers", "meters"):
        merged = {}
        for f in sorted(glob.glob(str(C.RESULTS / f"meta_{kind}_*.json"))):
            for k, v in json.load(open(f)).items():
                if isinstance(v, dict) and v.get("skipped"):
                    continue
                if kind == "attackers" and k in merged and isinstance(merged[k], dict) \
                        and merged[k].get("candidates", 0) > v.get("candidates", 0):
                    continue
                merged[k] = v
        meta[kind] = merged
    for name in ("meta_data", "dedup"):
        p = C.RESULTS / f"{name}.json"
        if p.exists():
            meta[name] = json.load(open(p))
    meta["llm_bench"] = [json.load(open(f)) for f in sorted(glob.glob(str(C.LLM_RAW / "bench_*.json")))]
    return meta


def clean(o):
    if isinstance(o, dict):
        return {str(k): clean(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [clean(x) for x in o]
    if isinstance(o, (float, np.floating)):
        return None if (math.isnan(o) or math.isinf(o)) else float(o)
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, np.bool_):
        return bool(o)
    return o


def main():
    v = load_verdicts()
    gt = load_gt()
    meters = meters_available(v)
    pops = build_populations(v, gt)
    summary = {"config": {"thetas": list(C.THETAS), "theta_on": C.THETA_ON, "theta_off": C.THETA_OFF,
                          "budget": C.BUDGET, "meters": meters, "llm_models": list(C.LLM_MODELS),
                          "llm_prompts": C.LLM_PROMPTS, "zxcvbn_strong_score": C.ZXCVBN_STRONG_SCORE},
               "populations": {}, "sweeps": {}, "correlations": {}, "wheeler": {}}
    rows = []
    for name, df in pops.items():
        missing = df["zxcvbn_score"].isna().sum()
        if missing:
            raise SystemExit(f"{name}: {missing} passwords have no verdict - run `make meters`")
        summary["populations"][name] = pop_metrics(df, meters)
        for th, ms in summary["populations"][name]["errors"].items():
            for m, e in ms.items():
                rows.append({"population": name, "theta": th, "meter": m, **e})
        if name in ("H", "L:all") or name.startswith("L:all:"):
            summary["sweeps"][name] = sweeps(df)
            summary["correlations"][name] = correlations(df)
            summary["wheeler"][name] = wheeler_gap(df)
    summary["golla_check_H"] = golla_check(pops["H"])
    if "hibp" in meters:
        h = pops["H"]
        summary["hibp_contamination_H"] = float(h.loc[h["hibp_count"] > 0, "w"].sum() / h["w"].sum())
    summary["llm"] = llm_stats()
    summary["meta"] = collect_meta()
    summary["environment"] = environment()
    write_json(clean(summary), C.RESULTS / "summary.json")
    pd.DataFrame(rows).to_csv(C.RESULTS / "master_table.csv", index=False)
    print(f"populations: {list(pops)}")
    print(f"meters: {meters}")
    print("written results/summary.json and results/master_table.csv")


if __name__ == "__main__":
    main()
