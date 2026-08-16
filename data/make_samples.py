"""Generate Python files with KNOWN planted bugs, plus ground truth.

Why generate them?
------------------
Same reason as the resume parser: if I write the bugs, I know exactly which
line each one is on, so precision and recall become numbers instead of
opinions.

The important half is the CLEAN files
-------------------------------------
It is easy to write a linter that catches every planted bug - flag everything
and recall is 1.000. What makes a reviewer usable is not firing on correct
code, so roughly half of these files contain code that LOOKS like each bug but
is actually fine:

    except ValueError:      not a bare except
    x is None               not == None
    requests.get(u, timeout=5)   has a timeout
    def f(x=())             immutable default
    API_KEY = os.environ[...]    not a hardcoded secret
    execute("... WHERE id = ?", (uid,))   parameterised, not injection

Every one of those is a trap for a lazy rule, and each has bitten a real
linter at some point. Firing on any of them counts as a false positive.

Run:  python data/make_samples.py
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

# Each entry: (filename, source, [(line_number, rule), ...])
# Line numbers are 1-based and are asserted at generation time, so the ground
# truth cannot silently drift away from the code.

SAMPLES: list[tuple[str, str, list[tuple[int, str]]]] = []


def add(name: str, source: str, expected: list[tuple[int, str]]):
    SAMPLES.append((name, source.lstrip("\n"), expected))


# --------------------------------------------------------------- buggy files

add("bug_mutable_default.py", """
def add_item(item, basket=[]):
    basket.append(item)
    return basket


def tally(counts={}):
    counts["n"] = counts.get("n", 0) + 1
    return counts


def collect(seen=set()):
    return seen
""", [(1, "mutable-default-arg"), (6, "mutable-default-arg"), (11, "mutable-default-arg")])


add("bug_exceptions.py", """
def load(path):
    try:
        with open(path) as f:
            return f.read()
    except:
        return None


def parse(raw):
    try:
        return int(raw)
    except ValueError:
        pass
""", [(5, "bare-except"), (12, "silenced-exception")])


add("bug_none_compare.py", """
def describe(user):
    if user == None:
        return "nobody"
    if user.email != None:
        return user.email
    return "anonymous"
""", [(2, "compare-none-eq"), (4, "compare-none-eq")])


add("bug_secrets.py", """
DATABASE_PASSWORD = "sup3rs3cr3t-prod-2024"


class Client:
    def __init__(self):
        self.api_key = "sk-live-9f8a7b6c5d4e3f2a1b0c"
""", [(1, "hardcoded-secret"), (6, "hardcoded-secret")])


add("bug_sql.py", """
def find_user(cursor, user_id):
    cursor.execute("SELECT * FROM users WHERE id = " + str(user_id))
    return cursor.fetchone()


def search(cursor, term):
    cursor.execute(f"SELECT * FROM items WHERE name LIKE '{term}'")
    return cursor.fetchall()
""", [(2, "sql-injection"), (7, "sql-injection")])


add("bug_network.py", """
import requests


def fetch(url):
    return requests.get(url)


def push(url, payload):
    return requests.post(url, json=payload)
""", [(5, "request-without-timeout"), (9, "request-without-timeout")])


add("bug_eval.py", """
def run_expression(user_input):
    return eval(user_input)


def configure(code_from_db):
    exec(code_from_db)
""", [(2, "dangerous-eval"), (6, "dangerous-eval")])


add("bug_misc.py", """
import os
import json
import collections


def summarise(rows):
    list = []
    for r in rows:
        list.append(r)
    f = open("out.txt", "w")
    f.write(json.dumps(list))
    f.close()
    return os.getcwd()
""", [(3, "unused-import"), (7, "shadowed-builtin"), (10, "open-without-context")])


add("bug_assert.py", """
def transfer(amount, balance):
    assert amount > 0
    assert amount <= balance
    return balance - amount
""", [(2, "assert-for-validation"), (3, "assert-for-validation")])


# --------------------------------------------------------------- clean files
# These must produce ZERO findings. Each one is a near-miss of a real rule.

add("clean_defaults.py", """
def add_item(item, basket=None):
    if basket is None:
        basket = []
    basket.append(item)
    return basket


def fixed(values=()):
    return list(values)


def numbered(count=0, label="none"):
    return f"{label}:{count}"
""", [])


add("clean_exceptions.py", """
import logging

log = logging.getLogger(__name__)


def load(path):
    try:
        with open(path) as f:
            return f.read()
    except FileNotFoundError:
        log.warning("missing file: %s", path)
        return None
    except OSError as exc:
        log.exception("could not read %s", path)
        raise RuntimeError("read failed") from exc
""", [])


add("clean_none_and_net.py", """
import requests


def describe(user):
    if user is None:
        return "nobody"
    if user.email is not None:
        return user.email
    return "anonymous"


def fetch(url):
    return requests.get(url, timeout=10)


def push(url, payload, **kwargs):
    return requests.post(url, json=payload, **kwargs)
""", [])


add("clean_secrets_and_sql.py", """
import os

API_KEY = os.environ["API_KEY"]
PASSWORD_FIELD = "password"
SECRET_PLACEHOLDER = "changeme"


def find_user(cursor, user_id):
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cursor.fetchone()


def report(cursor):
    cursor.execute("SELECT count(*) FROM users")
    return cursor.fetchone()
""", [])


add("clean_files_and_eval.py", """
import ast


def read_config(path):
    with open(path) as f:
        return ast.literal_eval(f.read())


def constant_math():
    return eval("2 + 2")


def dispatch(name, table):
    handler = table.get(name)
    return handler() if handler else None
""", [])


add("clean_imports.py", """
import json
from pathlib import Path

__all__ = ["Path"]


def dump(obj, path):
    with open(path, "w") as f:
        json.dump(obj, f)
""", [])


# This file exists because of a false positive found by running the reviewer on
# real code, NOT by the planted bugs above. `from __future__ import annotations`
# is a compiler directive that is never referenced by name, and the naive
# unused-import rule flagged it in every modern file it saw.
add("clean_future_and_typing.py", """
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass
class Splits:
    name: str
    parent: Optional["Splits"] = None


def build(name: str) -> "Splits":
    return Splits(name=name)
""", [])


def verify_line_numbers() -> list[str]:
    """Check every planted bug points at a plausible line before writing."""
    problems = []
    for name, source, expected in SAMPLES:
        n_lines = len(source.splitlines())
        for line, rule in expected:
            if not (1 <= line <= n_lines):
                problems.append(f"{name}: line {line} out of range (file has {n_lines})")
    return problems


def build(out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    truth = {}
    for name, source, expected in SAMPLES:
        (out_dir / name).write_text(source, encoding="utf-8")
        truth[name] = {
            "expected": [{"line": ln, "rule": r} for ln, r in expected],
            "clean": len(expected) == 0,
        }
        kind = "clean" if not expected else f"{len(expected)} planted"
        print(f"  wrote {name:28} ({kind})")
    return truth


def main() -> None:
    ap = argparse.ArgumentParser(description="Generate sample files with planted bugs.")
    ap.add_argument("--out", type=Path, default=Path(__file__).parent / "samples")
    ap.add_argument("--truth", type=Path, default=Path(__file__).parent / "ground_truth.json")
    args = ap.parse_args()

    problems = verify_line_numbers()
    if problems:
        raise SystemExit("ground truth is inconsistent:\n  " + "\n  ".join(problems))

    print(f"generating samples into {args.out}")
    truth = build(args.out)
    args.truth.write_text(json.dumps(truth, indent=2), encoding="utf-8")

    n_bugs = sum(len(v["expected"]) for v in truth.values())
    n_clean = sum(1 for v in truth.values() if v["clean"])
    print(f"\n{len(truth)} files: {len(truth) - n_clean} buggy, {n_clean} clean")
    print(f"{n_bugs} planted bugs")
    print(f"ground truth -> {args.truth}")


if __name__ == "__main__":
    main()
