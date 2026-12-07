import json, pandas as pd
from pwm import config as C
def test_manual(tmp_path, monkeypatch):
    for n in ("PROC","LLM_RAW"):
        d=tmp_path/n; d.mkdir(); monkeypatch.setattr(C,n,d)
    (C.LLM_RAW/"manual_claude.txt").write_text("Here: `Abc#12345xyz`\n---\nSure! **Q9!zLm2#Pk**\n---\n\n---\n")
    from pwm.llm import build
    df=build.build()
    assert list(df.password)==["Abc#12345xyz","Q9!zLm2#Pk"] and set(df.model)=={"claude-app"} and set(df.set)=={"manual"}
