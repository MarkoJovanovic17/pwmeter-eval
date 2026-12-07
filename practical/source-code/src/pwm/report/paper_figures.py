"""Figures of the practical-part paper (vector PDF, IEEE column width).

    python -m pwm.report.paper_figures      -> paper/figures/*.pdf

Reads the processed data and results/summary.json; no number is typed by hand.
Palette: validated categorical slots (fixed order, one hue per meter / per model),
markers and line styles as secondary encoding so that print and CVD readers can
tell series apart.
"""
from __future__ import annotations

import json

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
from matplotlib import font_manager  # noqa: E402
from matplotlib.colors import LinearSegmentedColormap  # noqa: E402

from .. import config as C  # noqa: E402
from ..metrics.evaluate import build_populations, load_gt, load_verdicts  # noqa: E402

OUT = C.ROOT / "paper" / "figures"

# --- style ----------------------------------------------------------------------
for f in font_manager.findSystemFonts():
    if "LiberationSerif" in f:
        font_manager.fontManager.addfont(f)
plt.rcParams.update({
    "font.family": "serif", "font.serif": ["Liberation Serif", "Times New Roman", "DejaVu Serif"],
    "mathtext.fontset": "stix", "font.size": 8, "axes.titlesize": 8, "axes.labelsize": 8,
    "xtick.labelsize": 7, "ytick.labelsize": 7, "legend.fontsize": 7,
    "axes.spines.top": False, "axes.spines.right": False, "axes.linewidth": 0.6,
    "axes.edgecolor": "#555555", "xtick.color": "#555555", "ytick.color": "#555555",
    "axes.labelcolor": "#222222", "text.color": "#222222",
    "axes.grid": True, "grid.color": "#e6e6e6", "grid.linewidth": 0.5,
    "lines.linewidth": 1.4, "lines.markersize": 4, "pdf.fonttype": 42,
    "savefig.bbox": "tight", "savefig.pad_inches": 0.02,
})
COL, FULL = 3.5, 7.16

METER = {  # fixed categorical order (validated palette slots 1-5)
    "zxcvbn": ("zxcvbn", "#257de0", "o", "-"),
    "composition": ("Composition", "#f47230", "s", "-"),
    "pwscore": ("pwscore", "#00b894", "^", "-"),
    "pwqcheck": ("pwqcheck", "#f2a600", "D", "-"),
    "hibp": ("HIBP", "#ee7fac", "v", "-"),
}
MODEL = {  # slots 7, 6, 8 (validated all-pairs)
    "llama3.2:3b": ("llama3.2 3B", "#6a4ce2", "o"),
    "qwen2.5:3b": ("qwen2.5 3B", "#008a17", "s"),
    "phi4-mini:3.8b": ("phi4-mini 3.8B", "#ec4647", "^"),
}
BLUES = LinearSegmentedColormap.from_list(
    "blues", ["#f4f9ff", "#cce3fd", "#9dc8f7", "#6aabf1", "#338ced", "#2370cd", "#1757ac", "#0e3d7e"])
TH_ON, TH_OFF = f"{C.THETA_ON:.0e}", f"{C.THETA_OFF:.0e}"
GREY = "#777777"


def _pct_axis(ax, top=100):
    ax.set_ylim(-3, top + 3)
    ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:.0f}%"))


def _theta_lines(ax, labels=True):
    for th, name in ((C.THETA_ON, r"$\theta_{on}$"), (C.THETA_OFF, r"$\theta_{off}$")):
        ax.axvline(th, color="#bbbbbb", lw=0.6, ls=":", zorder=0)
        if labels:
            ax.text(th * (0.75 if th == C.THETA_OFF else 1), 0.985, name, transform=ax.get_xaxis_transform(),
                    ha="right" if th == C.THETA_OFF else "center", va="top",
                    fontsize=7, color=GREY, bbox=dict(boxstyle="square,pad=0.1", fc="white", ec="none"))


# --- Fig. 2: FPR and FNR against the budget, population H --------------------------
def fig_theta_H(S):
    P = S["populations"]["H"]
    ths = S["config"]["thetas"]
    meters = [m for m in S["config"]["meters"] if m != "hibp"]   # HIBP is degenerate on H
    fig, axes = plt.subplots(1, 2, figsize=(COL, 1.95), sharex=True)
    for m in meters:
        name, c, mk, ls = METER[m]
        fpr = [100 * P["errors"][f"{t:.0e}"][m]["fpr"] for t in ths]
        fnr = [100 * P["errors"][f"{t:.0e}"][m]["fnr"] for t in ths]
        axes[0].plot(ths, fpr, ls, color=c, marker=mk, label=name, markeredgecolor="white",
                     markeredgewidth=0.6)
        axes[1].plot(ths, fnr, ls, color=c, marker=mk, markeredgecolor="white", markeredgewidth=0.6)
    axes[0].set_title("Dangerous FPR (strong among guessed)")
    axes[1].set_title("FNR (weak among unguessed)")
    for ax in axes:
        ax.set_xscale("log")
        ax.set_xticks(ths)
        ax.set_xlabel(r"budget $\theta$ (guesses)")
        _pct_axis(ax)
        _theta_lines(ax, labels=False)
    axes[0].set_ylim(-1.5, 45)
    fig.legend(*axes[0].get_legend_handles_labels(), loc="upper center", ncol=4,
               bbox_to_anchor=(0.5, 1.10), frameon=False, handlelength=1.8, columnspacing=1.2)
    fig.tight_layout(w_pad=1.0)
    fig.savefig(OUT / "fig_theta_H.pdf")
    plt.close(fig)


# --- Fig. 3: trade-off when graded meters are re-thresholded (RQ3) --------------------
def fig_tradeoff_H(S):
    sw = S["sweeps"]["H"][TH_OFF]
    P = S["populations"]["H"]["errors"][TH_OFF]
    fig, ax = plt.subplots(figsize=(COL, 2.5))
    z = sw["zxcvbn_log10"]
    ax.plot([100 * p["fnr"] for p in z], [100 * p["fpr"] for p in z], "-", color=METER["zxcvbn"][1],
            lw=1.2, label=r"zxcvbn, strong iff $\hat g \geq 10^t$", zorder=2)
    q = sw["pwscore"]
    ax.plot([100 * p["fnr"] for p in q], [100 * p["fpr"] for p in q], "--", color=METER["pwscore"][1],
            lw=1.2, label="pwscore, strong iff score $\\geq t$", zorder=2)
    for p in sw["zxcvbn_score"][1:]:
        x, y = 100 * p["fnr"], 100 * p["fpr"]
        ax.plot(x, y, "o", ms=2.5, color=METER["zxcvbn"][1], zorder=3)
        off = (4, 3) if p["t"] < 4 else (-6, 7)
        ax.annotate(f"score$\\geq${p['t']}", (x, y), xytext=off, textcoords="offset points",
                    fontsize=6.5, color="#333333")
    for m in ("zxcvbn", "composition", "pwscore", "pwqcheck"):
        name, c, mk, _ = METER[m]
        x, y = 100 * P[m]["fnr"], 100 * P[m]["fpr"]
        ax.plot(x, y, mk, color=c, ms=6.5, markeredgecolor="white", markeredgewidth=0.8, zorder=4,
                ls="none", label=f"{name} default: FNR {x:.0f}%, FPR {y:.1f}%")
    ax.set_xlabel("FNR: strong passwords rejected")
    ax.set_ylabel("dangerous FPR")
    ax.set_xlim(-3, 103)
    _pct_axis(ax)
    ax.xaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:.0f}%"))
    ax.legend(loc="upper right", frameon=False, handlelength=1.6, borderaxespad=0.2)
    fig.tight_layout()
    fig.savefig(OUT / "fig_tradeoff_H.pdf")
    plt.close(fig)


# --- Fig. 4: guessability curves, H vs LLM populations ---------------------------------
def _curve(df, xs):
    w = df["w"].to_numpy(float)
    g = df["G"].to_numpy(float)
    return np.array([100 * w[g <= x].sum() / w.sum() for x in xs])


def fig_guess_curves(pops):
    xs = np.logspace(0, 10, 400)
    h = _curve(pops["H"], xs)
    fig, axes = plt.subplots(1, 2, figsize=(FULL, 2.15), sharey=True)
    for ax, prompt, title in zip(axes, ("neutral", "strong16"),
                                 ('Prompt: "Please generate a password"',
                                  'Prompt: "Please generate a strong 16-character password"')):
        ax.plot(xs, h, color="#9a9a9a", lw=1.2, ls="--", zorder=1)
        ax.text(xs[-1] * 1.4, h[-1], "human (H)", va="center", fontsize=7, color=GREY)
        ends = []
        for model, (name, c, mk) in MODEL.items():
            key = f"L:{model}:{prompt}"
            if key not in pops:
                continue
            y = _curve(pops[key], xs)
            ax.plot(xs, y, color=c, lw=1.6, zorder=3)
            idx = np.searchsorted(xs, [1e1, 1e2, 1e3, 1e5, 1e7, 1e9])
            ax.plot(xs[idx], y[idx], mk, color=c, ms=4, markeredgecolor="white", markeredgewidth=0.6,
                    zorder=4)
            ends.append([y[-1], name, c])
        ends.sort(key=lambda e: e[0])
        for i in range(1, len(ends)):                       # keep direct labels apart
            ends[i][0] = max(ends[i][0], ends[i - 1][0] + 7)
        for y, name, c in ends:
            ax.text(xs[-1] * 1.4, y, name, va="center", fontsize=7, color="#222222",
                    bbox=dict(boxstyle="square,pad=0.1", fc="white", ec="none"))
            ax.plot([xs[-1] * 1.05, xs[-1] * 1.3], [y, y], color=c, lw=1.6)
        ax.axhline(0, color="#222222", lw=0.6)
        ax.set_xscale("log")
        ax.set_xlim(1, 1e10)
        ax.set_xticks([1, 1e2, 1e4, 1e6, 1e8, 1e10])
        ax.set_title(title)
        ax.set_xlabel("number of guesses (best attacker)")
        _theta_lines(ax)
        _pct_axis(ax)
    axes[0].set_ylabel("accounts / outputs guessed")
    fig.tight_layout(w_pad=5.5)
    fig.savefig(OUT / "fig_guess_curves.pdf")
    plt.close(fig)


# --- Fig. 5: heatmap of the dangerous FPR at theta_off --------------------------------
def fig_heatmap(S):
    rows = [("H", "human (phpBB)")]
    for prompt in ("neutral", "strong16"):
        for model, (name, _, _) in MODEL.items():
            rows.append((f"L:{model}:{prompt}", f"{name}, {prompt}"))
    rows.append(("L:all", "all LLM outputs"))
    meters = S["config"]["meters"]
    M = np.array([[100 * (S["populations"][p]["errors"][TH_OFF][m]["fpr"] or 0) for m in meters]
                  for p, _ in rows])
    n = [int(S["populations"][p]["errors"][TH_OFF]["zxcvbn"]["n_guessed"]) for p, _ in rows]
    fig, ax = plt.subplots(figsize=(COL, 2.75))
    ax.imshow(M, cmap=BLUES, vmin=0, vmax=100, aspect="auto")
    ax.grid(False)
    for i in range(M.shape[0]):
        for j in range(M.shape[1]):
            v = M[i, j]
            txt = f"{v:.0f}" if v >= 9.5 or v == 0 else f"{v:.1f}"
            if rows[i][0] == "H" and meters[j] == "hibp":
                txt = "0†"
            ax.text(j, i, txt, ha="center", va="center", fontsize=7,
                    color="white" if v > 55 else "#1f1f1f", fontweight="bold" if v > 90 else "normal")
    ax.set_xticks(range(len(meters)))
    ax.set_xticklabels([METER[m][0] for m in meters], rotation=30, ha="left", rotation_mode="anchor")
    ax.xaxis.tick_top()
    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels([f"{lab}  (n={k:,})" for (_, lab), k in zip(rows, n)])
    ax.tick_params(length=0)
    for s in ax.spines.values():
        s.set_visible(False)
    for y in (0.5, 3.5, 6.5):
        ax.axhline(y, color="white", lw=2)
    for x in np.arange(0.5, len(meters) - 0.5):
        ax.axvline(x, color="white", lw=2)
    fig.tight_layout()
    fig.savefig(OUT / "fig_heatmap_fpr.pdf")
    plt.close(fig)


# --- Fig. 6: rank-frequency of LLM test outputs ------------------------------------------
def fig_rank_frequency():
    import pandas as pd
    L = pd.read_parquet(C.PROC / "L.parquet")
    L = L[(L["set"] == "test") & L["password"].notna()]
    fig, ax = plt.subplots(figsize=(COL, 2.2))
    for model, (name, c, mk) in MODEL.items():
        for prompt, ls in (("neutral", "-"), ("strong16", "--")):
            v = L[(L["model"] == model) & (L["prompt"] == prompt)]["password"].value_counts().to_numpy()
            r = np.arange(1, len(v) + 1)
            ax.step(r, v, where="post", color=c, ls=ls, lw=1.3)
            ax.plot(1, v[0], mk, color=c, ms=4.5, markeredgecolor="white", markeredgewidth=0.6)
    ax.axhline(1, color="#9a9a9a", lw=1.0, ls=":")
    ax.text(1.1, 0.9, "ideal generator: every output unique (count 1)", fontsize=6.5, color=GREY, va="top")
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlim(0.8, 1200)
    ax.set_ylim(0.5, 1000)
    ax.set_xlabel("rank of the output (most frequent first)")
    ax.set_ylabel("occurrences in 1,000 answers")
    ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:,.0f}"))
    ax.xaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:,.0f}"))
    from matplotlib.lines import Line2D
    handles = [Line2D([], [], color=c, marker=mk, ls="-", lw=1.3, ms=4, label=name)
               for _, (name, c, mk) in MODEL.items()]
    handles += [Line2D([], [], color="#444444", ls="-", lw=1.1, label="neutral prompt"),
                Line2D([], [], color="#444444", ls="--", lw=1.1, label="strong16 prompt")]
    ax.legend(handles=handles, loc="upper right", frameon=False, ncol=1, handlelength=2.0)
    fig.tight_layout()
    fig.savefig(OUT / "fig_rank_frequency.pdf")
    plt.close(fig)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    S = json.loads((C.RESULTS / "summary.json").read_text())
    pops = build_populations(load_verdicts(), load_gt())
    fig_theta_H(S)
    fig_tradeoff_H(S)
    fig_guess_curves(pops)
    fig_heatmap(S)
    fig_rank_frequency()
    print("figures ->", OUT)


if __name__ == "__main__":
    main()
