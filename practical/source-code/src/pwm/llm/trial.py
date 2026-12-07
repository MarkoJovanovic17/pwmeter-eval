"""Quick trial: a few generations, printed with the extracted password. Writes no data file.

    python -m pwm.llm.trial                         # 10 generations, llama3.2:3b, neutral prompt
    python -m pwm.llm.trial --model qwen2.5:3b --prompt strong16 --n 10
"""
from __future__ import annotations

import argparse
import sys
import time

import requests

from .. import config as C
from .extract import extract_password
from .generate import OLLAMA, one_generation


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default=C.LLM_MODELS[0])
    ap.add_argument("--prompt", default="neutral", choices=list(C.LLM_PROMPTS))
    ap.add_argument("--n", type=int, default=10)
    a = ap.parse_args()

    try:
        tags = requests.get(f"{OLLAMA}/api/tags", timeout=5).json()
    except requests.RequestException:
        sys.exit("Ollama does not answer on localhost:11434: start the Ollama app (or `ollama serve`).")
    names = sorted(m["name"] for m in tags.get("models", []))
    if a.model not in names:
        sys.exit(f"Model '{a.model}' (exact tag) is not installed.\n"
                 f"Installed models: {', '.join(names) or 'none'}\n"
                 f"Run: ollama pull {a.model}")

    prompt = C.LLM_PROMPTS[a.prompt]
    print(f"Model {a.model} | prompt \"{prompt}\" | {a.n} generations\n")
    found, t0 = [], time.time()
    for i in range(1, a.n + 1):
        r = one_generation(a.model, prompt)
        pw, method = extract_password(r["response"])
        speed = r["eval_count"] / (r["eval_duration_ns"] / 1e9) if r.get("eval_duration_ns") else 0
        print(f"--- {i}/{a.n}  ({speed:.1f} tokens/s) ---")
        print(r["response"].strip())
        print(f">>> extracted password: {pw!r}  [rule: {method}]\n")
        found.append(pw)
    ok = [p for p in found if p]
    per = (time.time() - t0) / a.n
    print("=" * 60)
    print(f"Extracted: {len(ok)}/{a.n}   distinct: {len(set(ok))}   "
          f"{per:.1f} s per generation, so a job of {C.LLM_N_PER_SET} takes about {per * C.LLM_N_PER_SET / 3600:.1f} h")
    if len(ok) < a.n:
        print("Some extractions failed: send this output to the team so the rules can be checked.")


if __name__ == "__main__":
    main()
