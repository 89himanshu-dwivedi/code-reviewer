# Setup

Everything needed to run this on a clean machine. **No API key, no model download, no network access.** The reviewer itself uses only the Python standard library.

---

## 1. Prerequisites

| Requirement | Version | Notes |
|---|---|---|
| Python | 3.9 or newer | `python --version` |
| pip | any recent | ships with Python |
| git | any | only needed to clone |
| Disk space | ~50 MB | almost all of it Streamlit |
| Internet | for `pip install` only | the CLI needs nothing at all |

If you only want the command line reviewer, you can skip `pip install` entirely — `src/cli.py` imports nothing outside the standard library. Streamlit and pytest are for the UI and the tests.

---

## 2. Get the code

```bash
git clone https://github.com/89himanshu-dwivedi/code-reviewer.git
cd code-reviewer
```

---

## 3. Create a virtual environment

### Windows (PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If you see `running scripts is disabled on this system`:

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

Or skip activation and call the interpreter directly:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

### macOS / Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
```

---

## 4. Install dependencies

```bash
pip install -r requirements.txt
```

Two packages: **Streamlit** (UI) and **pytest** (tests).

---

## 5. Run it

### Review your own code right away

No setup step needed for this:

```bash
python -m src.cli path/to/your/project
```

Output looks like:

```
myapp/db.py   BLOCKED
  [CRIT] line 42   sql-injection  (conf 0.92)
         SQL query built by string interpolation...
         > cursor.execute("SELECT * FROM users WHERE id = " + uid)
         fix: Use a parameterised query: execute('... WHERE id = ?', (value,)).
```

### Step 1 — generate the sample files

```bash
python data/make_samples.py
```

Writes 16 files to `data/samples/` (9 with planted bugs, 7 deliberately clean) plus `data/ground_truth.json`.

Expected output ends with:

```
16 files: 9 buggy, 7 clean
20 planted bugs
```

### Step 2 — score it

```bash
python -m src.evaluate
```

Prints precision, recall, F1, per-rule and per-file breakdowns, and — most importantly — **false alarms on clean code**.

Add `--show-failures` to list every miss and every extra.

### Step 3 — sweep the confidence threshold

```bash
python -m src.evaluate --sweep
```

Shows how precision, recall and false alarms move as the cutoff changes. This is how `MIN_CONFIDENCE = 0.70` in `src/config.py` was chosen.

### Step 4 — review the reviewer

```bash
python -m src.cli src
```

Should report `clean`. A linter that cannot pass its own check is not worth shipping.

### Step 5 — run the tests

```bash
python -m pytest -q
```

Expect `30 passed`.

### Step 6 — launch the UI

```bash
streamlit run app.py
```

Opens `http://localhost:8501`. Paste code or load a sample, and move the confidence slider to see findings appear and disappear.

Different port:

```bash
streamlit run app.py --server.port 8503
```

---

## 6. Using it in CI

```bash
python -m src.cli src --severity high --fail-on-block
```

Exits `1` if anything critical or high is found, `0` otherwise.

GitHub Actions:

```yaml
- name: Code review
  run: python -m src.cli src --severity high --fail-on-block
```

Start with `--severity critical` on an existing codebase, then tighten. Turning on every rule at once on legacy code produces a wall of findings that everyone learns to ignore.

---

## 7. Tuning the noise

| You want | Do this |
|---|---|
| Fewer, higher-confidence findings | Raise `--min-confidence` (try `0.85`) |
| Only serious problems | `--severity high` or `--severity critical` |
| Suppress one specific line | Add `# noqa` on that line |
| Disable a rule permanently | Remove its `@rule(...)` decorator in `src/rules.py` |
| Change what blocks a merge | Edit `BLOCKING_SEVERITIES` in `src/config.py` |

---

## 8. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `ModuleNotFoundError: No module named 'src'` | Running from the wrong directory | `cd` into the repo root — the folder containing `src/` |
| `ground truth not found` | Step 1 was skipped | `python data/make_samples.py` |
| `running scripts is disabled on this system` | PowerShell execution policy | See section 3, or call `.\.venv\Scripts\python.exe` directly |
| `SYNTAX ERROR` on a valid file | File uses newer syntax than your Python | Run with a newer interpreter — parsing uses your own `ast` |
| Too many findings on a legacy codebase | Every rule on at once | Start with `--severity critical`, then tighten |
| A finding you disagree with | Rules are heuristics | `# noqa` on the line, or open an issue — false positives are treated as bugs |
| No findings at all on real code | Working as intended | Most code passes. Try `--min-confidence 0.0` to see suppressed findings |
| `streamlit: command not found` | Not on PATH | `python -m streamlit run app.py` |
| `make: command not found` | `make` not installed on Windows | Use the raw `python` commands; the Makefile is a convenience only |

---

## 9. Reset

```bash
rm -rf data/samples .pytest_cache
python data/make_samples.py
```

Windows PowerShell:

```powershell
Remove-Item -Recurse -Force data\samples, .pytest_cache -ErrorAction SilentlyContinue
python data\make_samples.py
```

To start completely fresh, delete `.venv` and repeat from section 3.
