# Code Reviewer

Static analysis for Python that reports a **severity, a confidence and a suggested fix** for every finding — and, more importantly, **stays quiet on code that only looks suspicious**.

Pure standard library (`ast`). No API key, no model, no network.

```
source ─▶ ast.parse ─▶ 12 rules ─▶ confidence filter ─▶ verdict
                                                          ├─ blocked  (critical/high)
                                                          ├─ advisory (medium/low)
                                                          └─ clean
```

---

## Results

Measured against 20 bugs planted across 16 files, where I know the exact line of every bug.

| Metric | Result |
|---|---|
| True positives | 20 |
| False positives | 0 |
| Missed bugs | 0 |
| Precision | 1.000 |
| Recall | 1.000 |
| **False alarms on clean code** | **0** |

30 tests, all passing.

### That 1.000 is the least interesting number here

I wrote the bugs *and* the rules, so of course it scores 1.000. The planted set is a **regression harness**, not evidence.

Here is the evidence that actually matters — the reviewer run on code it was never tuned against:

| Codebase | Files | Findings | False positives |
|---|---|---|---|
| `sentiment-analyzer/src` | 7 | 0 | 0 |
| `resume-parser/src` | 7 | 0 | 0 |
| `rag-from-scratch/src` | 7 | 0 | 0 |
| An unrelated job-scraper project | 11 | **2** | **0** |
| Its own source | 6 | **2** | **0** |

Both findings in the unrelated project were genuine `except ...: pass` blocks. Both findings in its own source were genuinely unused imports — which I then removed, so it now reports itself clean.

**And the planted test set said 1.000 while the tool was actually broken.** See below.

---

## Precision is worth more than recall

This is the design principle the whole project is built around.

> A reviewer with 100% recall and 60% precision gets switched off within a week — after which its recall is effectively zero.

So every rule is written to **stay quiet when the pattern is ambiguous**, and the false-alarm count on clean code is reported as a headline number rather than being buried inside precision.

Roughly half the sample files are **clean files that look guilty**. Each is a trap for a lazy rule:

| Looks like | Actually |
|---|---|
| `except ValueError:` | not a bare except |
| `x is None` | not `== None` |
| `requests.get(u, timeout=5)` | has a timeout |
| `def f(x=())` | immutable default |
| `API_KEY = os.environ[...]` | not a hardcoded secret |
| `execute("... WHERE id = ?", (uid,))` | parameterised, not injection |
| `eval("2 + 2")` | a literal, not user input |
| `requests.get(u, **kwargs)` | timeout may be in kwargs |

Firing on any of these counts as a false positive.

---

## The rules

| Rule | Severity | Why it matters |
|---|---|---|
| `hardcoded-secret` | critical | Committed secrets live in git history forever |
| `sql-injection` | critical | String-interpolated SQL |
| `dangerous-eval` | critical | `eval`/`exec` on a runtime value is RCE |
| `mutable-default-arg` | high | Created once, shared across every call |
| `bare-except` | high | Swallows `KeyboardInterrupt`; Ctrl+C stops working |
| `request-without-timeout` | high | Default is to wait **forever** |
| `silenced-exception` | medium | `except: pass` leaves no trace of failures |
| `open-without-context` | medium | Leaked handles; file stays locked on Windows |
| `assert-for-validation` | medium | `assert` is stripped entirely under `python -O` |
| `compare-none-eq` | low | `__eq__` can be overridden; `is None` cannot be faked |
| `shadowed-builtin` | low | Later code expecting the real builtin breaks confusingly |
| `unused-import` | low | Dead code |

---

## Quickstart

```bash
pip install -r requirements.txt
python data/make_samples.py       # generate files with planted bugs
python -m src.evaluate            # precision / recall
python -m src.cli data/samples    # review them
python -m src.cli src             # review the reviewer itself
streamlit run app.py              # UI
```

Use it on your own code:

```bash
python -m src.cli path/to/project
python -m src.cli path/to/project --json
python -m src.cli path/to/project --severity high --fail-on-block   # for CI
```

`--fail-on-block` exits 1 when anything critical or high is found, so it drops straight into a pipeline.

Full per-OS instructions are in [SETUP.md](SETUP.md).

---

## What broke while building this

**1. A perfect score hid a tool that was unusable.** The planted set reported precision `1.000`, recall `1.000`, zero false alarms. Then I pointed the reviewer at real code and it produced **18 false positives instantly** — every single `from __future__ import annotations` in every file.

That import is a **compiler directive**. Nothing ever references it by name, so a naive unused-import check flags it in every modern Python file. None of my clean samples happened to contain one, so the test set was blind to it.

This is the sharpest lesson in the whole series so far: **a test set you wrote yourself only tests what you thought of**. Dogfooding on unseen code found in ten seconds what a 1.000 score could not.

**2. My ground truth pointed at the wrong lines.** The network sample expected findings on lines 4 and 8 — the `def` lines — but the calls are on 5 and 9. The rule was right and my labels were wrong. That is now the **third** time in this series that a "failure" turned out to be a broken test rather than broken code.

**3. `PASSWORD_FIELD = "password"` is not a secret.** The first version of the secret rule matched on the variable name plus any string. It fired on a column name in perfectly correct code — exactly the noise that gets a security linter disabled. Fixed with two guards: a label-suffix check (`_field`, `_name`, `_header`, …) and a real entropy test (length ≥ 12 and at least two character classes). `"password"` is eight lowercase letters and now passes cleanly.

**4. The reviewer found two unused imports in its own source.** `asdict` in `review.py`, `field` in `rules.py`. Both real. I removed them, and it now reports itself clean. A linter that cannot pass its own check is not worth shipping.

---

## Project layout

```
src/config.py     severities, thresholds, secret heuristics
src/rules.py      12 AST rules, each with severity + confidence
src/review.py     orchestration, confidence filter, verdicts
src/evaluate.py   precision / recall vs planted bugs, confidence sweep
src/cli.py        command line entry point, CI exit code
data/make_samples.py   generates buggy AND deliberately-clean files
tests/            30 tests, several pinned to the bugs above
app.py            Streamlit UI
```

---

## Limitations

- **Single-file, single-pass.** No cross-file analysis, no type inference, no call-graph. It cannot tell whether a function is ever actually called with untrusted input.
- **Syntactic, not semantic.** `sql-injection` matches interpolation into something that *looks* like SQL. A query built in a helper three files away is invisible.
- Python only, and only what `ast` can see — no runtime behaviour.
- 12 rules. Real linters have hundreds.
- The planted corpus is small (20 bugs). The dogfooding numbers are the meaningful ones.

## Roadmap

- Cross-file taint tracking so `sql-injection` can follow a variable to its source
- Auto-fix for the mechanical rules (`is None`, unused imports)
- A `--baseline` mode that reports only findings new since a given commit
- Run it across a large public repo and hand-audit a sample to get an honest precision figure on code nobody tuned for
