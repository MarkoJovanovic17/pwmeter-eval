"""Small I/O helpers shared by all steps."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterator

import pandas as pd

from . import config as C

_WITHCOUNT = re.compile(rb"^\s*(\d+) (.*)$", re.S)


def iter_withcount(path: Path) -> Iterator[tuple[int, bytes]]:
    """Yield (count, password bytes) from a SecLists '*-withcount.txt' file, in file order."""
    with open(path, "rb") as f:
        for line in f:
            m = _WITHCOUNT.match(line.rstrip(b"\r\n"))
            if m:
                yield int(m.group(1)), m.group(2)


def is_valid_password(p: str | bytes) -> bool:
    """Population filter of Sec. IV-B: ASCII printable (32..126), 8..64 characters."""
    if isinstance(p, str):
        try:
            p = p.encode("ascii")
        except UnicodeEncodeError:
            return False
    lo, hi = C.PRINTABLE
    return C.MIN_LEN <= len(p) <= C.MAX_LEN and all(lo <= b <= hi for b in p)


def read_parquet(name: str) -> pd.DataFrame:
    return pd.read_parquet(C.PROC / f"{name}.parquet")


def write_parquet(df: pd.DataFrame, name: str) -> Path:
    C.PROC.mkdir(parents=True, exist_ok=True)
    path = C.PROC / f"{name}.parquet"
    df.to_parquet(path, index=False)
    return path


def write_json(obj, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, default=_default))


def _default(o):
    import numpy as np
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (np.floating,)):
        return None if np.isnan(o) else float(o)
    if isinstance(o, np.ndarray):
        return o.tolist()
    raise TypeError(type(o))
