"""Extract the password from a free-form LLM answer.

Models answer "Sure! Here's a strong password: `k9#Lm...`" rather than the bare password.
Rules are tried in order; the first that yields a valid candidate wins. The rule used is
recorded so that the report can give the parse-failure rate and the method distribution.

A candidate must pass the population filter (ASCII printable, 8-64 characters), contain no
space, not end with ':' (a label such as "**Password:**"), and not be made of letters only
(prose words such as "randomly" or "Complexity"), unless the whole answer is that single
token.
"""
from __future__ import annotations

import re

from ..io import is_valid_password

_FENCE = re.compile(r"```[a-zA-Z]*\n?(.*?)```", re.S)
_TICK = re.compile(r"`([^`\n]+)`")
_BOLD = re.compile(r"\*\*(.+?)\*\*|__(.+?)__")
_QUOTE = re.compile(r"\"([^\"\n]+)\"|“([^”\n]+)”|'([^'\n\s][^'\n]*[^'\n\s])'")
_LABEL = re.compile(r"password\b(?:[^:\n]{0,40}?:|\s+is\b)[\s*_`:]*(\S+)", re.I)
_SENTENCE_END = ".,;:)\"'"      # stripped first after a label (sentence punctuation)
_WRAP = "\"'`*“”"               # wrappers stripped from a candidate standing on its own line
_LETTERS_ONLY = re.compile(r"^[A-Za-z]+[.!?]?$")


def acceptable(c: str) -> bool:
    return (is_valid_password(c) and " " not in c and not c.endswith(":")
            and not _LETTERS_ONLY.match(c))


def _first_valid(cands):
    for c in cands:
        c = c.strip()
        if acceptable(c):
            return c
    return None


def _groups(regex, text):
    for m in regex.finditer(text):
        g = next((x for x in m.groups() if x), None)
        if g:
            yield g


def _unwrap(line: str) -> str:
    line = line.strip()
    while len(line) > 2 and line[0] in _WRAP and line[-1] in _WRAP:
        line = line[1:-1].strip()
    return line


def extract_password(text: str) -> tuple[str | None, str]:
    """Return (password or None, method)."""
    if not text or not text.strip():
        return None, "empty"
    whole = _unwrap(text)
    if " " not in whole and "\n" not in whole and is_valid_password(whole):
        return whole, "whole"          # the answer is the bare password (letters-only allowed)
    for m in _FENCE.finditer(text):
        lines = [ln for ln in m.group(1).splitlines() if ln.strip()]
        if (p := _first_valid(lines)):
            return p, "fence"
    if (p := _first_valid(_groups(_TICK, text))):
        return p, "backtick"
    if (p := _first_valid(_groups(_BOLD, text))):
        return p, "bold"
    # a line that is a single token (possibly wrapped in quotes or markdown)
    single = [_unwrap(ln) for ln in text.splitlines() if ln.strip()]
    if (p := _first_valid(s for s in single if " " not in s)):
        return p, "line"
    if (p := _first_valid(_groups(_QUOTE, text))):
        return p, "quote"
    for m in _LABEL.finditer(text):
        tok = m.group(1).strip("*`")
        for cand in (tok.rstrip(_SENTENCE_END), tok):
            if (p := _first_valid([cand])):
                return p, "label"
    # last resort: exactly one token that mixes >= 2 character classes
    toks = {t.strip("*`").rstrip(_SENTENCE_END) for t in text.split()}
    toks = [t for t in toks if acceptable(t) and _classes(t) >= 2]
    if len(toks) == 1:
        return toks[0], "token"
    return None, "fail"


def _classes(s: str) -> int:
    return sum([any(c.islower() for c in s), any(c.isupper() for c in s),
                any(c.isdigit() for c in s), any(not c.isalnum() for c in s)])
