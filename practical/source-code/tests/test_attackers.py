import io
import shutil
import subprocess

import numpy as np
import pandas as pd
import pytest

from pwm.attackers import consumer
from pwm.attackers.dedup import dedup_ranks
from pwm.attackers.run import a4_ranks


def stream(lines):
    return io.BytesIO(b"\n".join(lines) + b"\n")


def test_first_occurrence_and_duplicates():
    s = stream([b"a", b"b", b"a", b"c", b"b", b"d"])
    found, n, _ = consumer.scan_stream(s, {b"a", b"b", b"d", b"zz"}, budget=10**10, progress_every=0)
    assert found == {b"a": 1, b"b": 2, b"d": 6} and n == 6


def test_budget_truncation():
    s = stream([b"x%d" % i for i in range(100)])
    found, n, _ = consumer.scan_stream(s, {b"x9", b"x10", b"x50"}, budget=10, progress_every=0)
    assert found == {b"x9": 10} and n == 10


def test_block_boundaries(monkeypatch):
    # small blocks so that some lines are cut between two blocks
    monkeypatch.setattr(consumer, "BLOCK", 7)
    lines = [b"cand%03d" % i for i in range(200)]
    targets = {lines[i] for i in (0, 37, 38, 199)}
    found, n, _ = consumer.scan_stream(stream(lines), targets, budget=10**10, progress_every=0)
    assert found == {lines[i]: i + 1 for i in (0, 37, 38, 199)} and n == 200


def test_many_hits_in_one_block():
    lines = [b"p%d" % (i % 50) for i in range(1000)]
    found, _, _ = consumer.scan_stream(stream(lines), {b"p%d" % i for i in range(50)},
                                       budget=10**10, progress_every=0)
    assert found == {b"p%d" % i: i + 1 for i in range(50)}


def test_no_trailing_newline():
    found, n, _ = consumer.scan_stream(io.BytesIO(b"a\nb\nlast"), {b"last"}, 100, progress_every=0)
    assert found == {b"last": 3} and n == 3


def test_a4_ties_get_end_of_group():
    train = pd.Series(["a"] * 5 + ["b"] * 3 + ["c"] * 3 + ["d"])
    assert a4_ranks(train) == {"a": 1, "b": 3, "c": 3, "d": 4}


def test_dedup_ranks():
    lines = [b"a", b"b", b"a", b"c", b"b", b"d"]
    ranks, n, u = dedup_ranks(stream(lines), 6, np.array([1, 2, 4, 6]))
    assert list(ranks) == [1, 2, 3, 4] and (n, u) == (6, 4)


@pytest.mark.skipif(not shutil.which("hashcat"), reason="hashcat missing")
def test_hashcat_words_outer_rules_inner(tmp_path):
    # dedup.py needs hashcat to loop over words first, then rules
    (tmp_path / "w.txt").write_text("alpha\nbeta\n")
    (tmp_path / "r.rule").write_text(":\nu\n$1\n")
    out = subprocess.run(["hashcat", "--stdout", "--session=pwm_test", "-r", str(tmp_path / "r.rule"),
                          str(tmp_path / "w.txt")], capture_output=True, text=True).stdout.split()
    assert out == ["alpha", "ALPHA", "alpha1", "beta", "BETA", "beta1"]
