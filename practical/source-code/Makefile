# Reproduces every table and figure of the paper.  `make help` lists the targets.
SHELL  := /bin/bash
PY     ?= python3
export PYTHONPATH := src

.PHONY: help setup sysdeps data llm-list try bench paper llm build-l universe meters hibp attacks \
        dedup metrics report all test demo clean-results

help:            ## show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-12s\033[0m %s\n",$$1,$$2}'

sysdeps:         ## install hashcat, libpwquality-tools, passwdqc (Debian/Ubuntu/WSL, needs sudo)
	sudo apt-get update && sudo apt-get install -y hashcat libpwquality-tools passwdqc

setup:           ## install pinned Python dependencies
	$(PY) -m pip install -r requirements.txt

data:            ## download SecLists leaks, build H, RockYou wordlists and random control R
	$(PY) -m pwm.data.prepare --download --skip-random

# ---------- LLM population (run on every laptop with Ollama) ----------------------
llm-list:        ## list the 12 LLM jobs (model x prompt x set)
	$(PY) -m pwm.llm.generate --list

try:             ## quick trial, writes nothing: make try [MODEL=qwen2.5:3b] [PROMPT=strong16] [N=10]
	$(PY) -m pwm.llm.trial $(if $(MODEL),--model $(MODEL),) $(if $(PROMPT),--prompt $(PROMPT),) $(if $(N),--n $(N),)

bench:           ## week-1 gate: decoding speed of each model on this laptop
	$(PY) -m pwm.llm.bench

llm:             ## run one LLM job: make llm JOB=0  [N=500]
	$(PY) -m pwm.llm.generate --job $(JOB) $(if $(N),--n $(N),)

# ---------- pipeline (one Linux machine) ------------------------------------------
build-l:         ## parse all data/llm/raw/*.jsonl into L.parquet
	$(PY) -m pwm.llm.build

universe: build-l ## union of H, R and L
	$(PY) -m pwm.data.universe

meters: universe ## zxcvbn, composition, pwscore, pwqcheck (incremental)
	$(PY) -m pwm.meters.run

hibp: universe   ## Have I Been Pwned k-anonymity lookups (incremental, needs internet)
	$(PY) -m pwm.meters.hibp

attacks: universe ## A1, A2a, A2b (hashcat, ~45 min the first time) and A4 (incremental)
	$(PY) -u -m pwm.attackers.run

dedup:           ## robustness: raw vs deduplicated rank on a prefix of the A2b stream
	$(PY) -m pwm.attackers.dedup

metrics:         ## ground truth, FPR/FNR, Wilson, McNemar, sweeps -> results/summary.json
	$(PY) -m pwm.metrics.evaluate

report:          ## figures and LaTeX tables from results/summary.json
	$(PY) -m pwm.report.make

all: meters attacks dedup metrics report ## full pipeline (hibp is run separately)

paper:           ## figures of the paper + LaTeX PDF (paper/practical.pdf)
	$(PY) -m pwm.report.paper_figures
	cd paper && pdflatex -interaction=nonstopmode practical.tex >/dev/null && pdflatex -interaction=nonstopmode practical.tex >/dev/null
	@echo "paper/practical.pdf"

test:            ## unit tests
	$(PY) -m pytest -q

demo:            ## interactive demo (streamlit)
	streamlit run demo/app.py

clean-results:   ## remove generated results (keeps data and caches)
	rm -rf results/figures/* results/tables/* results/summary.json results/master_table.csv
