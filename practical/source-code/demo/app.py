"""Interactive prototype: type a password, see the five meter verdicts and the attackers.

    pip install streamlit && make demo

Ground-truth ranks are shown when the password belongs to the evaluated universe; for any
other password the demo looks it up in the RockYou list (attacker A1, top 1e6 entries).
HIBP is queried live with k-anonymity (only 5 hex characters of the SHA-1 leave the machine).
"""
import sys
from pathlib import Path

import pandas as pd
import requests
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from pwm import config as C  # noqa: E402
from pwm.meters import core  # noqa: E402
from pwm.meters.hibp import parse_range, sha1_hex  # noqa: E402

st.set_page_config(page_title="Password meters vs attackers", layout="centered")
st.title("Do password meters agree with attackers?")
st.caption("Iscte - Network and Information Systems Security - prototype of the practical part")


@st.cache_resource
def rockyou_top(n=1_000_000):
    ranks = {}
    with open(C.PROC / "rockyou_full.txt", "rb") as f:
        for i, line in enumerate(f, 1):
            ranks[line.rstrip(b"\n")] = i
            if i >= n:
                break
    return ranks


@st.cache_resource
def ground_truth():
    out = {}
    for a in ("A1", "A2a", "A2b"):
        p = C.PROC / f"gt_{a}.parquet"
        if p.exists():
            out[a] = pd.read_parquet(p).set_index("password")["G"]
    return out


def hibp_count(pw):
    h = sha1_hex(pw)
    r = requests.get(C.HIBP_URL.format(h[:5]), timeout=10,
                     headers={"Add-Padding": "true", "User-Agent": C.HIBP_UA})
    return parse_range(r.text).get(h[5:], 0)


pw = st.text_input("Password", type="password")
if pw:
    score, log10 = core.zxcvbn_eval(pw)
    try:
        hb = hibp_count(pw)
    except Exception:
        hb = None
    pws = core.pwscore_eval(pw)
    verdicts = {
        "zxcvbn": (score >= 3, f"score {score}/4, ĝ = 10^{log10:.1f}"),
        "Composition": (core.composition_strong(pw), f"{len(pw)} chars, {core.char_classes(pw)} classes"),
        "pwscore": (pws >= 0, f"score {pws}" if pws >= 0 else "rejected"),
        "pwqcheck": (core.pwqcheck_chunk([pw])[0], ""),
        "HIBP": (None if hb is None else hb == 0, "offline" if hb is None else f"{hb:,} breaches"),
    }
    st.subheader("Meters")
    for name, (ok, info) in verdicts.items():
        icon = "❔" if ok is None else ("🟢 strong" if ok else "🔴 weak")
        st.write(f"**{name}**: {icon}  \n<small>{info}</small>", unsafe_allow_html=True)
    st.subheader("Attackers")
    gt = ground_truth()
    ranks = {a: s.get(pw) for a, s in gt.items() if pw in s.index}
    if ranks:
        for a, g in ranks.items():
            st.write(f"**{a}**: " + ("not guessed within 10^10" if pd.isna(g) else f"guess #{int(g):,}"))
    else:
        r = rockyou_top().get(pw.encode())
        st.write("**A1 (RockYou top 1M)**: " + (f"guess #{r:,}" if r else "not in the top 10^6"))
        st.caption("Rule-based attackers A2a/A2b are only precomputed for the evaluated passwords.")
