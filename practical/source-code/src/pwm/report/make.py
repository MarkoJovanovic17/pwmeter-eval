"""Step: figures (PDF) and LaTeX tables from results/summary.json only.

    python -m pwm.report.make
"""
from __future__ import annotations

import json

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from .. import config as C  # noqa: E402

LABEL = {"zxcvbn": "zxcvbn", "composition": "Composition", "pwscore": "pwscore",
         "pwqcheck": "pwqcheck", "hibp": "HIBP"}
COLOR = {"zxcvbn": "#2a6fdb", "composition": "#e07b00", "pwscore": "#2e9e5b",
         "pwqcheck": "#8e44ad", "hibp": "#c0392b"}
FIG, TAB = C.RESULTS / "figures", C.RESULTS / "tables"


def pct(x, d=1):
    return "--" if x is None else f"{100 * x:.{d}f}"


def pop_label(p):
    if p.startswith("L:all:"):
        return f"L (all, {p.split(':')[2]})"
    if p == "L:all":
        return "L (all)"
    if p.startswith("L:"):
        m, pr = p[2:].rsplit(":", 1)        # model names contain ':' (llama3.2:3b)
        return f"{m} / {pr}"
    return p


def l_groups(S):
    return [p for p in S["populations"] if p.startswith("L:") and not p.startswith("L:all")]


# ------------------------------------------------------------------ figures
def fig_fpr_vs_theta(S, pop="H"):
    P = S["populations"].get(pop)
    if not P:
        return
    ths = S["config"]["thetas"]
    fig, ax = plt.subplots(1, 2, figsize=(7.2, 2.8), sharex=True)
    for m in S["config"]["meters"]:
        fpr = [P["errors"][f"{t:.0e}"][m]["fpr"] for t in ths]
        fnr = [P["errors"][f"{t:.0e}"][m]["fnr"] for t in ths]
        ax[0].plot(ths, [100 * (x or 0) for x in fpr], "o-", color=COLOR[m], label=LABEL[m])
        ax[1].plot(ths, [100 * (x or 0) for x in fnr], "o-", color=COLOR[m], label=LABEL[m])
    for a, t in zip(ax, ("Dangerous FPR (%)", "FNR (%)")):
        a.set_xscale("log")
        a.set_xlabel(r"budget $\theta$ (guesses)")
        a.set_title(t, fontsize=9)
        a.grid(alpha=.3)
    ax[0].legend(fontsize=7)
    fig.suptitle(f"Population {pop_label(pop)}", fontsize=9)
    fig.tight_layout()
    fig.savefig(FIG / f"fpr_fnr_theta_{pop.replace(':', '_')}.pdf")
    plt.close(fig)


def fig_tradeoff(S, pop="H"):
    sw = S["sweeps"].get(pop)
    if not sw:
        return
    fig, ax = plt.subplots(1, 2, figsize=(7.2, 3.0))
    for a, th in zip(ax, (f"{C.THETA_ON:.0e}", f"{C.THETA_OFF:.0e}")):
        z = sw[th]["zxcvbn_log10"]
        a.plot([100 * (p["fnr"] or 0) for p in z], [100 * (p["fpr"] or 0) for p in z], "-",
               color=COLOR["zxcvbn"], label=r"zxcvbn $\hat g \geq 10^t$")
        for p in sw[th]["zxcvbn_score"][1:]:
            a.annotate(f"s>={p['t']}", (100 * (p["fnr"] or 0), 100 * (p["fpr"] or 0)), fontsize=6)
        q = sw[th]["pwscore"]
        a.plot([100 * (p["fnr"] or 0) for p in q], [100 * (p["fpr"] or 0) for p in q], "--",
               color=COLOR["pwscore"], label="pwscore score >= t")
        for m in S["config"]["meters"]:
            e = S["populations"][pop]["errors"][th][m]
            a.plot(100 * (e["fnr"] or 0), 100 * (e["fpr"] or 0), "o", color=COLOR[m], label=LABEL[m])
        a.set_xlabel("FNR (%): strong passwords rejected")
        a.set_ylabel("dangerous FPR (%)")
        a.set_title(rf"$\theta$ = {th}", fontsize=9)
        a.grid(alpha=.3)
    ax[0].legend(fontsize=6)
    fig.tight_layout()
    fig.savefig(FIG / f"tradeoff_{pop.replace(':', '_')}.pdf")
    plt.close(fig)


def fig_populations(S):
    """FPR at theta_off per population and meter; strong rate for R (FPR undefined)."""
    pops = ["H"] + (["L:all"] if "L:all" in S["populations"] else []) + l_groups(S)
    th = f"{C.THETA_OFF:.0e}"
    meters = S["config"]["meters"]
    fig, ax = plt.subplots(figsize=(7.2, 2.9))
    wbar = 0.8 / len(meters)
    for i, m in enumerate(meters):
        ys = [100 * (S["populations"][p]["errors"][th][m]["fpr"] or 0) for p in pops]
        ax.bar([k + i * wbar for k in range(len(pops))], ys, wbar, color=COLOR[m], label=LABEL[m])
    ax.set_xticks([k + 0.4 - wbar / 2 for k in range(len(pops))])
    ax.set_xticklabels([pop_label(p) for p in pops], rotation=25, ha="right", fontsize=7)
    ax.set_ylabel(rf"dangerous FPR at $\theta$={th} (%)")
    ax.legend(fontsize=7, ncol=5)
    ax.grid(axis="y", alpha=.3)
    fig.tight_layout()
    fig.savefig(FIG / "fpr_by_population.pdf")
    plt.close(fig)


def fig_llm_distinct(S):
    rows = [v for k, v in S.get("llm", {}).items() if k.endswith("|test")]
    if not rows:
        return
    fig, ax = plt.subplots(figsize=(7.2, 2.6))
    labels = [f"{r['model']}\n{r['prompt']}" for r in rows]
    ax.bar(range(len(rows)), [100 * (r["distinct_share"] or 0) for r in rows], color="#555")
    ax.set_xticks(range(len(rows)))
    ax.set_xticklabels(labels, fontsize=6)
    ax.set_ylabel("distinct passwords (%)")
    ax.axhline(100, ls=":", c="k")
    ax.grid(axis="y", alpha=.3)
    fig.tight_layout()
    fig.savefig(FIG / "llm_distinct.pdf")
    plt.close(fig)


# ------------------------------------------------------------------ tables
def tab_master(S):
    on, off = f"{C.THETA_ON:.0e}", f"{C.THETA_OFF:.0e}"
    pops = [p for p in S["populations"] if not p.startswith("L:") or p.startswith("L:all")]
    lines = [r"\begin{tabular}{llrrrrr}", r"\toprule",
             r"Pop. & Meter & Strong & FPR$_{10^6}$ & FPR$_{10^{10}}$ & FNR$_{10^6}$ & FNR$_{10^{10}}$\\",
             r"\midrule"]
    for p in pops:
        P = S["populations"][p]
        for i, m in enumerate(S["config"]["meters"]):
            a, b = P["errors"][on][m], P["errors"][off][m]
            lines.append(f"{pop_label(p) if i == 0 else ''} & {LABEL[m]} & {pct(a['strong_rate'])} & "
                         f"{pct(a['fpr'])} & {pct(b['fpr'])} & {pct(a['fnr'])} & {pct(b['fnr'])}\\\\")
        lines.append(r"\midrule")
    lines[-1] = r"\bottomrule"
    lines.append(r"\end{tabular}")
    (TAB / "master.tex").write_text("\n".join(lines))


def tab_guessed(S):
    lines = [r"\begin{tabular}{lrrrrrr}", r"\toprule",
             r"Pop. & accounts & A1 & A2a & A2b & A4 & min\\", r"\midrule"]
    th = f"{C.THETA_OFF:.0e}"
    for p, P in S["populations"].items():
        g = P["guessed"][th]
        lines.append(f"{pop_label(p)} & {P['accounts']:,.0f} & {pct(g['A1'])} & {pct(g['A2a'])} & "
                     f"{pct(g['A2b'])} & {pct(g['A4'])} & {pct(g['min'])}\\\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    (TAB / "guessed.tex").write_text("\n".join(lines))


def tab_llm(S):
    rows = [v for k, v in S.get("llm", {}).items() if k.endswith("|test")]
    if not rows:
        return
    lines = [r"\begin{tabular}{llrrrrr}", r"\toprule",
             r"Model & Prompt & valid & distinct & max & $H_{emp}$ & in train\\", r"\midrule"]
    for r in rows:
        ov = S["llm"].get(f"{r['model']}|{r['prompt']}|overlap", {}).get("test_in_train_share")
        lines.append(f"{r['model']} & {r['prompt']} & {r['valid']}/{r['n']} & {r['distinct']} & "
                     f"{r['max_count']} & {r['empirical_entropy_bits']:.1f} & {pct(ov)}\\\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    (TAB / "llm.tex").write_text("\n".join(lines))


def tab_mcnemar(S, pop="H"):
    P = S["populations"].get(pop)
    if not P:
        return
    on, off = f"{C.THETA_ON:.0e}", f"{C.THETA_OFF:.0e}"
    lines = [r"\begin{tabular}{lrrrrrr}", r"\toprule",
             r"Pair & $b_{10^6}$ & $c_{10^6}$ & $p_{10^6}$ & $b_{10^{10}}$ & $c_{10^{10}}$ & $p_{10^{10}}$\\",
             r"\midrule"]
    for pair in P["mcnemar"][on]:
        a, b = P["mcnemar"][on][pair], P["mcnemar"][off][pair]
        m1, m2 = pair.split("|")
        lines.append(f"{LABEL[m1]}--{LABEL[m2]} & {a['b']} & {a['c']} & {a['p']:.1e} & "
                     f"{b['b']} & {b['c']} & {b['p']:.1e}\\\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    (TAB / f"mcnemar_{pop.replace(':', '_')}.tex").write_text("\n".join(lines))


def main():
    S = json.loads((C.RESULTS / "summary.json").read_text())
    FIG.mkdir(parents=True, exist_ok=True)
    TAB.mkdir(parents=True, exist_ok=True)
    for pop in ("H", "L:all"):
        fig_fpr_vs_theta(S, pop)
        fig_tradeoff(S, pop)
        tab_mcnemar(S, pop)
    fig_populations(S)
    fig_llm_distinct(S)
    tab_master(S)
    tab_guessed(S)
    tab_llm(S)
    print("figures ->", FIG, "\ntables  ->", TAB)


if __name__ == "__main__":
    main()
