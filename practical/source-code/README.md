# Evaluating Password Strength Meters Against Simulated Guessing Attackers

Practical part of the project *"Evaluating Password Strength Meters Against Simulated Guessing
Attackers: Human, Random and AI-Generated Passwords"* - Iscte, Network and Information
Systems Security (Prof. José André Moura).
AINOUCHE Rayan · JOVANOVIC Marko · GERMAIN Valentine · ADYEL Ilyes

The code implements the protocol of the theoretical part (Sec. IV) one-to-one:

| Paper | Code |
|---|---|
| Populations H, R, L (Table III) | `src/pwm/data/prepare.py`, `src/pwm/llm/` |
| Meters zxcvbn, composition, pwscore, pwqcheck, HIBP (Table II, Eqs. 1-2) | `src/pwm/meters/` |
| Attackers A1, A2a, A2b, A4 (Table IV, Eq. 3) | `src/pwm/attackers/` |
| Ground truth `G(p) = min_A G_A(p)`, labels `y_θ` (Eq. 4) | `src/pwm/metrics/evaluate.py` |
| FPR, FNR, Wilson, McNemar, weighted Spearman (Eqs. 6-9) | `src/pwm/metrics/stats.py` |
| Tables and figures | `src/pwm/report/make.py` → `results/` |
| Robustness: deduplicated ranks, HIBP contamination | `src/pwm/attackers/dedup.py`, `evaluate.py` |
| Interactive prototype | `demo/app.py` |

## Quick start (Ubuntu / Debian / WSL)

```bash
make sysdeps setup      # hashcat, libpwquality-tools, passwdqc + pinned Python packages
make test               # 59 unit and integration tests
make data               # SecLists leaks -> H (116,289 accounts), RockYou wordlists, R
make attacks meters     # A1/A2a/A2b with hashcat (~45 min, CPU only) and 4 local meters (~5 min)
make hibp               # Have I Been Pwned range API, k-anonymity (~30 min, internet)
make metrics report paper   # results/summary.json, tables, figures, paper/practical.pdf
```

LLM population (any machine with [Ollama](https://ollama.com), CPU is enough):

```bash
ollama pull llama3.2:3b && ollama pull qwen2.5:3b && ollama pull phi4-mini:3.8b
make bench              # week-1 gate: tokens/s per model
make llm-list           # the 12 jobs (3 models x 2 prompts x {train, test})
make llm JOB=0          # resumable; writes data/llm/raw/<model>__<prompt>__<set>.jsonl
```

Step-by-step instructions for each OS: [LLM_GENERATION_GUIDE.md](LLM_GENERATION_GUIDE.md).

Copy every `data/llm/raw/*.jsonl` to the pipeline machine and run `make all` again: every step
is incremental and only processes the new passwords.

## Data included in the repository

| Path | Content | Why it is included |
|---|---|---|
| `data/llm/raw/*.jsonl` | the 12,000 LLM answers (12 jobs x 1,000) with timings | LLM outputs cannot be regenerated identically |
| `data/processed/R.parquet` | the 30,000 random passwords of the control R | drawn with `secrets`, so not reproducible |
| `results/summary.json` | every aggregated number of the paper | input of all tables and figures |
| `results/master_table.csv`, `results/tables/`, `results/figures/` | tables and figures | output of `make report` |
| `results/dedup.json`, `results/meta_*.json` | robustness check, run times, versions | used in the validation section |
| `paper/` | LaTeX source, figures and PDF | `make paper` |

Not included, on purpose: the leaks (`make data` downloads them from SecLists), every per-password file
derived from them (`data/processed/`, rebuilt by `make attacks meters`), and the HIBP hash list and counts
(SHA-1 of leaked passwords; `make hibp` rebuilds them with the public API in about 30 min).

With these files, `make data attacks meters hibp build-l metrics report paper` rebuilds every number of the
paper without running the LLMs again.

## Design notes

* **Account-level evaluation.** A password used by *c* accounts counts *c* times (Golla & Dürmuth).
* **Raw stream positions.** `G_A` is the raw position in the hashcat stream (words outer loop, rules
  inner loop, duplicates included); `make dedup` measures the over-statement on a prefix of A2b.
* **zxcvbn parity.** `REFERENCE_YEAR` is pinned to 2026; `tests/test_meters.py` checks the Python
  port against zxcvbn.js 4.4.2 on 312 strings (fixture generated with node).
* **LLM answers** are free text; `src/pwm/llm/extract.py` extracts the password (code block,
  backticks, bold, quotes, "password:" label, single-token line) and records the rule used, so the
  parse-failure rate is reported.
* **Ethics.** Only public leaks from SecLists; raw leaks and every file derived from them stay out of
  the repository (`.gitignore`); `results/summary.json` holds aggregated counts only; HIBP receives only
  5-hex-character SHA-1 prefixes. No paid service is used.

## Repository layout

```
src/pwm/{data,meters,attackers,llm,metrics,report}   pipeline
tests/                                               pytest (+ zxcvbn.js parity fixture)
demo/app.py                                          streamlit prototype
results/                                             summary.json, master_table.csv, tables, figures
paper/                                               LaTeX report of the practical part
```
