"""Generate LLM passwords with a local Ollama server (zero cost, Sec. V-C).

One job = one (model, prompt, set). Each generation is an independent request (no chat
history), temperature 0.7, answer capped at 64 tokens. Output is appended to
data/llm/raw/<model>__<prompt>__<set>.jsonl, so a job can be stopped and resumed.

    python -m pwm.llm.generate --model llama3.2:3b --prompt neutral --set train [--n 1000]
    python -m pwm.llm.generate --job 3          # job index 0..11 (see --list)
"""
from __future__ import annotations

import argparse
import itertools
import json
import platform
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import requests

from .. import config as C

OLLAMA = "http://localhost:11434"


def jobs() -> list[tuple[str, str, str]]:
    return list(itertools.product(C.LLM_MODELS, C.LLM_PROMPTS, C.LLM_SETS))


def slug(model: str) -> str:
    return model.replace(":", "-").replace("/", "-")


def out_path(model, prompt, set_):
    return C.LLM_RAW / f"{slug(model)}__{prompt}__{set_}.jsonl"


def one_generation(model: str, prompt_text: str, timeout: float = 600) -> dict:
    r = requests.post(f"{OLLAMA}/api/chat", timeout=timeout, json={
        "model": model,
        "messages": [{"role": "user", "content": prompt_text}],
        "stream": False,
        "options": {"temperature": C.LLM_TEMPERATURE, "num_predict": C.LLM_NUM_PREDICT},
    })
    r.raise_for_status()
    j = r.json()
    return {
        "response": j["message"]["content"],
        "eval_count": j.get("eval_count"),
        "eval_duration_ns": j.get("eval_duration"),
        "prompt_eval_count": j.get("prompt_eval_count"),
        "total_duration_ns": j.get("total_duration"),
    }


def run_job(model, prompt, set_, n, workers):
    path = out_path(model, prompt, set_)
    path.parent.mkdir(parents=True, exist_ok=True)
    done = sum(1 for _ in open(path)) if path.exists() else 0
    todo = n - done
    print(f"[{model} | {prompt} | {set_}] {done}/{n} already done, {max(todo, 0)} to go")
    if todo <= 0:
        return
    host = socket.gethostname()
    lock = threading.Lock()
    t0, counter = time.time(), [done]

    def task(i):
        rec = one_generation(model, C.LLM_PROMPTS[prompt])
        rec.update(model=model, prompt=prompt, set=set_, host=host,
                   machine=platform.machine(), ts=time.time())
        with lock:
            with open(path, "a") as f:
                f.write(json.dumps(rec) + "\n")
            counter[0] += 1
            k = counter[0]
            if k % 25 == 0 or k == n:
                rate = (k - done) / (time.time() - t0)
                eta = (n - k) / rate / 60 if rate else float("nan")
                print(f"  {k}/{n}  {rate:.2f} gen/s  ETA {eta:.0f} min", flush=True)

    with ThreadPoolExecutor(workers) as ex:
        for fut in [ex.submit(task, i) for i in range(todo)]:
            fut.result()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model")
    ap.add_argument("--prompt", choices=list(C.LLM_PROMPTS))
    ap.add_argument("--set", choices=list(C.LLM_SETS))
    ap.add_argument("--job", type=int, help="job index, see --list")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--n", type=int, default=C.LLM_N_PER_SET)
    ap.add_argument("--workers", type=int, default=2,
                    help="parallel requests (set OLLAMA_NUM_PARALLEL >= this on the server)")
    a = ap.parse_args()
    js = jobs()
    if a.list:
        for i, j in enumerate(js):
            print(i, *j)
        return
    if a.job is not None:
        model, prompt, set_ = js[a.job]
    elif a.model and a.prompt and a.set:
        model, prompt, set_ = a.model, a.prompt, a.set
    else:
        sys.exit("give --job N or --model/--prompt/--set")
    run_job(model, prompt, set_, a.n, a.workers)


if __name__ == "__main__":
    main()
