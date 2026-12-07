"""Streaming consumer: position of the first occurrence of each target in a candidate stream.

Implements G_A(p) of Eq. (3): the 1-based raw position of p in the stream (c1, c2, ...),
truncated at the budget B; passwords not seen get no position (infinity).
The stream is read in large blocks and intersected with the target set in C (set
intersection), which keeps up with hashcat --stdout at several million candidates/s.
"""
from __future__ import annotations

import time
from typing import BinaryIO

BLOCK = 1 << 24  # 16 MiB


def scan_stream(stream: BinaryIO, targets: set[bytes], budget: int,
                progress_every: float = 60.0) -> tuple[dict[bytes, int], int, float]:
    """Return ({target: position}, candidates consumed, seconds)."""
    remaining = set(targets)
    found: dict[bytes, int] = {}
    base, carry = 0, b""
    t0 = last = time.time()
    done = False
    while not done:
        buf = stream.read(BLOCK)
        if not buf:
            lines = [carry] if carry else []
            done = True
        else:
            lines = (carry + buf).split(b"\n")
            carry = lines.pop()
        if base + len(lines) >= budget:
            lines = lines[: budget - base]
            done = True
        if remaining and lines:
            hits = remaining.intersection(lines)
            if hits:
                if len(hits) <= 4:
                    for h in hits:
                        found[h] = base + lines.index(h) + 1
                else:
                    need = set(hits)
                    for i, ln in enumerate(lines):
                        if ln in need:
                            found[ln] = base + i + 1
                            need.discard(ln)
                            if not need:
                                break
                remaining -= hits
        base += len(lines)
        if progress_every and time.time() - last > progress_every:
            last = time.time()
            rate = base / (last - t0)
            print(f"    {base:.3e} candidates, {rate / 1e6:.2f} M/s, {len(found):,} found", flush=True)
    return found, base, time.time() - t0
