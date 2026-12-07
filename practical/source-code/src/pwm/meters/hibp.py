"""Have I Been Pwned meter via the k-anonymity range API (ref. [9]).

Only the first 5 hex characters of each SHA-1 hash leave the machine; responses are padded
(Add-Padding: true). Progress is kept in data/cache/hibp.sqlite, so the step resumes after a
network failure. The step works on SHA-1 hashes, so it can run on any machine (Windows,
macOS, Linux) without the leaks:

  pipeline machine:  python -m pwm.meters.hibp --export-hashes results/hibp_hashes.txt
  any machine:       python -m pwm.meters.hibp --hashes hibp_hashes.txt --with-llm
                     -> results/hibp_counts.csv (sha1,count)
  pipeline machine:  python -m pwm.meters.hibp --import-counts hibp_counts.csv
                     -> data/processed/hibp.parquet (password, hibp_count)

or simply `python -m pwm.meters.hibp` on a machine that has everything.
Strong iff count == 0.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sqlite3
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests

from .. import config as C


def sha1_hex(pw: str) -> str:
    return hashlib.sha1(pw.encode("utf-8")).hexdigest().upper()


def parse_range(body: str) -> dict[str, int]:
    """Parse 'SUFFIX:COUNT' lines; padding entries have count 0 and are dropped."""
    out = {}
    for line in body.splitlines():
        if ":" in line:
            suf, cnt = line.strip().split(":", 1)
            c = int(cnt)
            if c > 0:
                out[suf.upper()] = c
    return out


def count_for(pw: str, ranges: dict[str, dict[str, int]]) -> int:
    h = sha1_hex(pw)
    return ranges[h[:5]].get(h[5:], 0)


def fetch(session, prefix, tries=8):
    for k in range(tries):
        try:
            r = session.get(C.HIBP_URL.format(prefix), timeout=30,
                            headers={"Add-Padding": "true", "User-Agent": C.HIBP_UA})
            if r.status_code == 200:
                return r.text
            if r.status_code in (429, 500, 502, 503, 504):
                time.sleep(min(2 ** k, 60))
                continue
            r.raise_for_status()
        except requests.RequestException:
            time.sleep(min(2 ** k, 60))
    raise RuntimeError(f"HIBP: giving up on prefix {prefix}")


def lookup(hashes: set[str], workers: int = 16) -> dict[str, int]:
    """Return {sha1: count} for every hash, using and filling the sqlite progress cache."""
    C.CACHE.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(C.CACHE / "hibp.sqlite")
    db.execute("CREATE TABLE IF NOT EXISTS counts (sha1 TEXT PRIMARY KEY, count INTEGER)")
    db.execute("CREATE TABLE IF NOT EXISTS done (prefix TEXT PRIMARY KEY)")
    have = {r[0] for r in db.execute("SELECT sha1 FROM counts")}
    by_prefix = defaultdict(list)
    for h in hashes - have:
        by_prefix[h[:5]].append(h)
    print(f"{len(hashes):,} hashes, {len(by_prefix):,} prefixes to query")
    t0 = time.time()
    session = requests.Session()
    with ThreadPoolExecutor(workers) as ex:
        futs = {ex.submit(fetch, session, p): p for p in by_prefix}
        for i, f in enumerate(as_completed(futs), 1):
            p = futs[f]
            found = parse_range(f.result())
            db.executemany("INSERT OR REPLACE INTO counts VALUES (?,?)",
                           [(h, found.get(h[5:], 0)) for h in by_prefix[p]])
            if i % 500 == 0 or i == len(futs):
                db.commit()
            if i % 2000 == 0:
                r = i / (time.time() - t0)
                print(f"  {i:,}/{len(futs):,}  {r:.0f} req/s  ETA {(len(futs) - i) / r / 60:.0f} min",
                      flush=True)
    db.commit()
    out = {h: c for h, c in db.execute("SELECT sha1, count FROM counts") if h in hashes}
    meta = {"hashes": len(hashes), "queried_prefixes": len(by_prefix),
            "seconds": time.time() - t0, "date": time.strftime("%Y-%m-%d")}
    (C.RESULTS).mkdir(parents=True, exist_ok=True)
    (C.RESULTS / "meta_hibp.json").write_text(json.dumps(meta, indent=2))
    return out


def llm_hashes() -> set[str]:
    from ..llm.extract import extract_password
    hs = set()
    for path in C.LLM_RAW.glob("*__*__*.jsonl"):
        for line in open(path):
            pw, _ = extract_password(json.loads(line)["response"])
            if pw:
                hs.add(sha1_hex(pw))
    return hs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=16)
    ap.add_argument("--export-hashes", metavar="FILE", help="write SHA-1 of the universe and stop")
    ap.add_argument("--hashes", metavar="FILE", help="look up these SHA-1 hashes only")
    ap.add_argument("--with-llm", action="store_true", help="add passwords of data/llm/raw/*.jsonl")
    ap.add_argument("--import-counts", metavar="FILE", help="build hibp.parquet from a counts CSV")
    a = ap.parse_args()

    if a.export_hashes:
        from ..io import read_parquet
        hs = sorted({sha1_hex(p) for p in read_parquet("universe")["password"]})
        with open(a.export_hashes, "w") as f:
            f.write("\n".join(hs) + "\n")
        print(f"{len(hs):,} hashes -> {a.export_hashes}")
        return

    if a.hashes:                      # portable mode: no leak, no pandas needed
        hs = {ln.strip().upper() for ln in open(a.hashes) if ln.strip()}
        if a.with_llm:
            hs |= llm_hashes()
        counts = lookup(hs, a.workers)
        out = C.RESULTS / "hibp_counts.csv"
        with open(out, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["sha1", "count"])
            w.writerows(sorted(counts.items()))
        print(f"{len(counts):,} counts -> {out}  ({sum(c > 0 for c in counts.values()):,} pwned)")
        return

    import pandas as pd

    from ..io import read_parquet, write_parquet
    pws = read_parquet("universe")["password"].tolist()
    if a.import_counts:
        counts = dict(pd.read_csv(a.import_counts).itertuples(index=False, name=None))
    else:
        counts = lookup({sha1_hex(p) for p in pws}, a.workers)
    sha = [sha1_hex(p) for p in pws]
    missing = sum(h not in counts for h in sha)
    df = pd.DataFrame({"password": pws, "hibp_count": [counts.get(h) for h in sha]})
    write_parquet(df, "hibp")
    print(f"hibp.parquet: {len(df):,} passwords, {missing:,} without a count, "
          f"{(df.hibp_count > 0).mean():.1%} pwned")


if __name__ == "__main__":
    main()
