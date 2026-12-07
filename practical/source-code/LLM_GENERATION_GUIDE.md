# Generating your 3,000 LLM passwords

Each person runs **3 jobs of 1,000 generations**. Time: from 30 min (recent machine) to a few hours (PC without a graphics card). Everything runs locally and for free.

Instructions are given for **Windows**, **Linux** and **Mac**: only follow the ones for your system.

## Who does what

| Person | Model to install | Jobs |
|---|---|---|
| **A** | `llama3.2:3b` | **2**, 0, 1 |
| **B** | `qwen2.5:3b` | **6**, 4, 5 |
| **C** | `phi4-mini:3.8b` | **10**, 8, 9 |
| D | (done) | 3, 7, 11 ✓ |

Jobs in **bold** come first: they are the "train" sets that match the test sets already generated.

> ⚠️ **The model name must be exact, including the tag** (`:3b`, `:3.8b`). Never type `ollama pull qwen2.5` without `:3b`: it downloads the 7B model, which is outside the protocol.

---

## 1. Installation (once)

First unzip `pwmeter-eval.zip` (latest version).

### Windows

1. **Python 3.10+**: https://www.python.org/downloads/ - tick **"Add python.exe to PATH"** during the installation.
2. **Ollama**: https://ollama.com/download - start the app (it then runs in the background).
3. Open **PowerShell in the `pwmeter-eval` folder** (right click in the folder, then "Open in Terminal"), then:
   ```powershell
   pip install -r requirements.txt
   ollama pull llama3.2:3b        # A  (B: qwen2.5:3b, C: phi4-mini:3.8b)
   ```

### Linux (Ubuntu / Debian)

1. Python, `make` and the virtual environment:
   ```bash
   sudo apt update && sudo apt install -y python3 python3-venv python3-pip make curl
   ```
2. **Ollama** (the service starts by itself after the installation):
   ```bash
   curl -fsSL https://ollama.com/install.sh | sh
   ```
3. In the `pwmeter-eval` folder:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ollama pull llama3.2:3b        # A  (B: qwen2.5:3b, C: phi4-mini:3.8b)
   ```

> On Linux, run `source .venv/bin/activate` again **in every new terminal** before the next commands. Without the venv, `pip install` can fail with the error `externally-managed-environment`.

### Mac

1. **Python**: https://www.python.org/downloads/ (or already installed: `python3 --version`).
2. **Ollama**: https://ollama.com/download - start the app.
3. In the Terminal, from the `pwmeter-eval` folder:
   ```bash
   pip3 install -r requirements.txt
   ollama pull llama3.2:3b        # A  (B: qwen2.5:3b, C: phi4-mini:3.8b)
   ```

### Check the model (all systems)

```
ollama list
```
The name must appear **exactly** as in the table (e.g. `llama3.2:3b`).

---

## 2. Quick test (2 min, saves nothing)

Replace `llama3.2:3b` with your model.

| System | Command |
|---|---|
| **Windows** (PowerShell) | `$env:PYTHONPATH="src"; python -m pwm.llm.trial --model llama3.2:3b --n 10` |
| **Linux** | `make try MODEL=llama3.2:3b` |
| **Mac** | `make try MODEL=llama3.2:3b` |

Check that:
- each block ends with `>>> extracted password: '...'` showing a real password;
- the last line gives the **estimated time for a job of 1,000**.

If the estimate is more than **3 h per job**, send it to the team before going on: we will reduce the job size to 500.

---

## 3. Run the 3 jobs

Keep the computer **plugged in**. The examples are for **A**: replace the numbers with yours (B: `6 4 5`, C: `10 8 9`).

### Windows (PowerShell)

```powershell
powercfg /change standby-timeout-ac 0
$env:PYTHONPATH="src"; foreach ($j in 2,0,1) { python -m pwm.llm.generate --job $j }
powercfg /change standby-timeout-ac 30
```
The first line turns off sleep mode; the third one turns it back on (30 min) at the end.

### Linux

```bash
systemd-inhibit --what=sleep:idle --why="LLM jobs" bash -c 'for j in 2 0 1; do make llm JOB=$j || exit 1; done'
```
`systemd-inhibit` blocks sleep mode only while the jobs run. The venv must be active.

### Mac

```bash
caffeinate -i bash -c 'for j in 2 0 1; do make llm JOB=$j || exit 1; done'
```

During the run, the progress is printed every 25 generations with the remaining time (`ETA`).

**If it stops** (power cut, sleep mode, terminal closed): run **exactly the same command** again. Each job continues where it stopped, without losing or duplicating anything.

---

## 4. Send the results

The files are in `data/llm/raw/` (Windows: `data\llm\raw\`): one `.jsonl` file per job, so **3 files**. For example, for A:

```
llama3.2-3b__strong16__train.jsonl
llama3.2-3b__neutral__train.jsonl
llama3.2-3b__neutral__test.jsonl
```

Send these 3 files to Rayan. Each one is a few hundred KB.

---

## Common problems

| Message / symptom | System | Solution |
|---|---|---|
| `python` is not recognized | Windows | Replace `python` with `py` in the commands |
| `pip` is not recognized | Windows | `py -m pip install -r requirements.txt` |
| `externally-managed-environment` | Linux | You are not in the venv: `source .venv/bin/activate` |
| `make: command not found` | Linux | `sudo apt install -y make` |
| `No module named pwm` | All | You are not in the `pwmeter-eval` folder (Windows: or you forgot `$env:PYTHONPATH="src"`) |
| `Ollama does not answer` | Windows / Mac | Start the Ollama app |
| `Ollama does not answer` | Linux | `sudo systemctl start ollama` (or `ollama serve` in another terminal) |
| `Model ... is not installed` | All | `ollama list` to see the exact name. If it is `llama3.2:latest`: `ollama cp llama3.2:latest llama3.2:3b` (same for `phi4-mini` with `:3.8b`). **Never use `cp` for qwen**: run `ollama pull qwen2.5:3b` |
| `make: No rule to make target` | Linux / Mac | Old version of the zip: take the latest one |
| Very slow | All | Close heavy applications. If it takes more than 3 h per job, tell the team before going on |

For any other error message, **copy it in full** and send it to the team. Do not change the code.
