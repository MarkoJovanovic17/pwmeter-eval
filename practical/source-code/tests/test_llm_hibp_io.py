import pytest

from pwm.io import is_valid_password
from pwm.llm.extract import extract_password
from pwm.meters.hibp import count_for, parse_range, sha1_hex


@pytest.mark.parametrize("text,pw", [
    ("Here is a strong password: `G7#kLp2!vQ9zR4@m`", "G7#kLp2!vQ9zR4@m"),
    ("Sure!\n\n```\nTx8$wq!Lm2Pz\n```\nKeep it safe.", "Tx8$wq!Lm2Pz"),
    ("Your password is **Blue$ky_2024!**\n\nTips: ...", "Blue$ky_2024!"),
    ('I suggest "Mountain#River88" as a password.', "Mountain#River88"),
    ("Password: kX7!pQ2#mN9z.", "kX7!pQ2#mN9z"),
    ("Here's one:\n\nR3d!Fox_Jumps\n\nRemember to store it.", "R3d!Fox_Jumps"),
    ("I generated aB3$dE6^gH9 for you, let me know", "aB3$dE6^gH9"),
    ("I can't help with that.", None),
    # cases found in the real data
    ("Here is a 12-character password:\n\nG4$eJ#8dLpM\n\nPlease note that this password is randomly generated.",
     "G4$eJ#8dLpM"),
    ("Sure, here is a strong password for you: **aB3#7&*C4$$**\n\nRemember...", "aB3#7&*C4$$"),
    ("Sure, here is a strong password for you: P@ssw0rd2023\n\nRemember to save it.", "P@ssw0rd2023"),
    ("**Password:** Tz9!kQ2#vL\n\n**Complexity**: high", "Tz9!kQ2#vL"),
    ("This password is randomly generated and Important.", None),
    ('"Xk9#mP2vLq7!"', "Xk9#mP2vLq7!"),
    ("Your generated password is: G#8dL4pM8\n\nPlease note that this password is random.", "G#8dL4pM8"),
    ("Your password is G4$eJ#8dLp and it is random.", "G4$eJ#8dLp"),
    ("ZyXwVTuSyXwVTu", "ZyXwVTuSyXwVTu"),
    ("U7k@t9fGvEoP5s\u00b2", None),
    ("", None),
])
def test_extract(text, pw):
    assert extract_password(text)[0] == pw


@pytest.mark.parametrize("pw,ok", [
    ("12345678", True), ("1234567", False), ("x" * 64, True), ("x" * 65, False),
    ("pass word", True), ("pässword", False), ("tab\tpass", False),
])
def test_population_filter(pw, ok):
    assert is_valid_password(pw) is ok


def test_hibp_parse_and_lookup_offline():
    h = sha1_hex("password")
    assert h == "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"
    body = f"{h[5:]}:52372427\r\n0000000000000000000000000000000000A:0\r\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:3"
    ranges = {h[:5]: parse_range(body)}
    assert count_for("password", ranges) == 52372427
    # padding lines (count 0) are ignored
    assert "0000000000000000000000000000000000A" not in ranges[h[:5]]


def test_hibp_lookup_portable_mode(tmp_path, monkeypatch):
    # each prefix is asked only once, and a second run uses the cache
    from pwm import config as C
    from pwm.meters import hibp
    monkeypatch.setattr(C, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(C, "RESULTS", tmp_path / "res")
    pw_hash = hibp.sha1_hex("password")
    calls = []

    def fake_fetch(session, prefix, tries=8):
        calls.append(prefix)
        return f"{pw_hash[5:]}:52372427\n" if prefix == pw_hash[:5] else "ABC:0\n"

    monkeypatch.setattr(hibp, "fetch", fake_fetch)
    hs = {pw_hash, hibp.sha1_hex("Xk9#mP2vLq7!w")}
    assert hibp.lookup(hs, workers=2) == {pw_hash: 52372427, hibp.sha1_hex("Xk9#mP2vLq7!w"): 0}
    assert len(calls) == 2
    hibp.lookup(hs, workers=2)
    assert len(calls) == 2
