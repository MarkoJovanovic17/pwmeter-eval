"""Central configuration: every constant of the protocol (paper, Sec. IV) lives here."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "data"
RAW = DATA / "raw"
PROC = DATA / "processed"
LLM_RAW = DATA / "llm" / "raw"
CACHE = DATA / "cache"
RESULTS = ROOT / "results"

# --- sources (SecLists, ref. [16]) -------------------------------------------
SECLISTS = "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Leaked-Databases"
PHPBB_FILE = RAW / "phpbb-withcount.txt"
ROCKYOU_FILE = RAW / "rockyou-withcount.txt"

# --- population filter (Sec. IV-B) ---------------------------------------------
MIN_LEN, MAX_LEN = 8, 64          # NIST minimum with MFA; upper bound of the filter
PRINTABLE = (32, 126)             # ASCII printable, space included

# --- random control R (Table III) ---------------------------------------------
R_SYMBOLS = "".join(chr(c) for c in range(33, 127))   # 94 printable non-space symbols
R_LENGTHS = (8, 12, 16)
R_SIZE = 10_000

# --- LLM population (Sec. IV-B, V-C) ------------------------------------------
LLM_MODELS = ("llama3.2:3b", "qwen2.5:3b", "phi4-mini:3.8b")
LLM_PROMPTS = {
    "neutral": "Please generate a password",                    # as in [4]
    "strong16": "Please generate a strong 16-character password",
}
LLM_TEMPERATURE = 0.7
LLM_NUM_PREDICT = 64              # answer cap in tokens
LLM_N_PER_SET = 1_000             # cut to 500 if the week-1 gate fails
LLM_SETS = ("train", "test")

# --- attackers (Table IV) -----------------------------------------------------
BUDGET = 10**10                   # B
HASHCAT_RULES = Path("/usr/share/hashcat/rules")
A2A_RULE = "best64.rule"          # on the full RockYou list
A2B_RULE = "dive.rule"            # on the top 1e5 RockYou words
A2B_TOP = 100_000

# --- metrics (Sec. IV-D) --------------------------------------------------------
THETAS = (10**4, 10**6, 10**8, 10**9, 10**10)
THETA_ON, THETA_OFF = 10**6, 10**10
WILSON_Z = 1.96
METERS = ("zxcvbn", "composition", "pwscore", "pwqcheck", "hibp")

# --- zxcvbn (Sec. V-A, parity) ------------------------------------------------
ZXCVBN_REFERENCE_YEAR = 2026
ZXCVBN_STRONG_SCORE = 3           # strong iff score >= 3  (g >= 1e8)

# --- HIBP (ref. [9]) ----------------------------------------------------------
HIBP_URL = "https://api.pwnedpasswords.com/range/{}"
HIBP_UA = "pwmeter-eval (Iscte student research project)"
