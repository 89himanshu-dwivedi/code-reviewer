"""AST-based rules.

Every rule returns Findings with a line number, a severity and a confidence.
Confidence is not decoration - anything under MIN_CONFIDENCE is suppressed,
because a reviewer that cries wolf gets switched off entirely.

Each rule is written to be CONSERVATIVE. Where a pattern is ambiguous the rule
stays quiet rather than guessing. Missing a real bug costs one bug; a stream of
false positives costs you the whole tool.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from typing import Any

from .config import (
    MIN_SECRET_CHAR_CLASSES, MIN_SECRET_LENGTH, NETWORK_CALLS,
    SECRET_LABEL_SUFFIXES, SECRET_NAME_HINTS, SECRET_VALUE_ALLOWLIST,
    SHADOWED_BUILTINS,
)


@dataclass
class Finding:
    rule: str
    line: int
    col: int
    severity: str
    confidence: float
    message: str
    suggestion: str = ""
    snippet: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule, "line": self.line, "col": self.col,
            "severity": self.severity, "confidence": round(self.confidence, 2),
            "message": self.message, "suggestion": self.suggestion,
            "snippet": self.snippet,
        }


RULES: dict[str, str] = {}          # rule name -> one line description
_REGISTRY: list = []

_WORD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def rule(name: str, description: str):
    def deco(fn):
        RULES[name] = description
        _REGISTRY.append((name, fn))
        return fn
    return deco


# --- helpers ---------------------------------------------------------------

def _dotted(node: ast.AST) -> str:
    """Reconstruct a dotted name from an attribute chain: requests.get."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _has_noqa(line_text: str) -> bool:
    return "noqa" in line_text.lower()


def _looks_like_a_real_secret(value: str) -> bool:
    """Length plus character-class diversity, rather than just "is a string".

    The naive version of this rule fires on PASSWORD_FIELD = "password", which
    is a column name. Real credentials are long and mix classes; the word
    "password" is 8 lowercase letters and nothing else.
    """
    if len(value) < MIN_SECRET_LENGTH:
        return False
    classes = sum([
        any(c.islower() for c in value),
        any(c.isupper() for c in value),
        any(c.isdigit() for c in value),
        any(not c.isalnum() for c in value),
    ])
    return classes >= MIN_SECRET_CHAR_CLASSES


# --- rules -----------------------------------------------------------------

@rule("mutable-default-arg", "Mutable object used as a default argument")
def mutable_default_arg(tree, lines):
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        defaults = list(node.args.defaults) + [d for d in node.args.kw_defaults if d]
        for d in defaults:
            bad = isinstance(d, (ast.List, ast.Dict, ast.Set))
            if isinstance(d, ast.Call) and isinstance(d.func, ast.Name):
                bad = bad or d.func.id in {"list", "dict", "set"}
            if bad:
                out.append(Finding(
                    rule="mutable-default-arg", line=d.lineno, col=d.col_offset,
                    severity="high", confidence=0.97,
                    message=f"Mutable default argument in {node.name}(). It is created ONCE "
                            "and shared across every call, so state leaks between calls.",
                    suggestion="Use None as the default and build the object inside the function.",
                ))
    return out


@rule("bare-except", "except: with no exception type")
def bare_except(tree, lines):
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler) and node.type is None:
            out.append(Finding(
                rule="bare-except", line=node.lineno, col=node.col_offset,
                severity="high", confidence=0.95,
                message="Bare except catches everything, including KeyboardInterrupt and "
                        "SystemExit, so Ctrl+C stops working and real crashes are hidden.",
                suggestion="Catch the specific exception, or `except Exception` if you must.",
            ))
    return out


@rule("silenced-exception", "except ... : pass swallows the error")
def silenced_exception(tree, lines):
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.ExceptHandler):
            continue
        body = [s for s in node.body if not isinstance(s, ast.Pass)]
        if body:
            continue
        # `except X: pass` with nothing else at all
        out.append(Finding(
            rule="silenced-exception", line=node.lineno, col=node.col_offset,
            severity="medium", confidence=0.88,
            message="Exception is caught and silently discarded. When this fails in "
                    "production there will be no trace of why.",
            suggestion="Log the exception, or re-raise it, or add a comment explaining why it is safe.",
        ))
    return out


@rule("compare-none-eq", "Comparing to None with == instead of is")
def compare_none_eq(tree, lines):
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Compare):
            continue
        for op, comp in zip(node.ops, node.comparators):
            if not isinstance(op, (ast.Eq, ast.NotEq)):
                continue
            if isinstance(comp, ast.Constant) and comp.value is None:
                out.append(Finding(
                    rule="compare-none-eq", line=node.lineno, col=node.col_offset,
                    severity="low", confidence=0.93,
                    message="Comparing to None with == calls __eq__, which a class can "
                            "override. `is None` is an identity check and cannot be faked.",
                    suggestion="Use `is None` / `is not None`.",
                ))
    return out


@rule("hardcoded-secret", "Secret-looking value assigned as a literal")
def hardcoded_secret(tree, lines):
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        if not isinstance(node.value, ast.Constant) or not isinstance(node.value.value, str):
            continue
        value = node.value.value
        for target in node.targets:
            name = target.id.lower() if isinstance(target, ast.Name) else (
                target.attr.lower() if isinstance(target, ast.Attribute) else "")
            if not name or not any(h in name for h in SECRET_NAME_HINTS):
                continue
            # PASSWORD_FIELD = "password" names a column; it is not a credential.
            if name.endswith(SECRET_LABEL_SUFFIXES):
                continue
            # Placeholders are not secrets. Flagging them is exactly the noise
            # that gets a security linter turned off.
            if value.strip().lower() in SECRET_VALUE_ALLOWLIST:
                continue
            if value.startswith(("${", "{{", "<")) or value.endswith("}"):
                continue
            if not _looks_like_a_real_secret(value):
                continue
            out.append(Finding(
                rule="hardcoded-secret", line=node.lineno, col=node.col_offset,
                severity="critical", confidence=0.90,
                message=f"Secret-looking value assigned directly to `{name}`. Committed "
                        "secrets stay in git history forever, even after you delete the line.",
                suggestion="Read it from an environment variable or a secret manager.",
            ))
    return out


@rule("sql-injection", "SQL query built by string concatenation or f-string")
def sql_injection(tree, lines):
    out = []
    sql_words = ("select ", "insert ", "update ", "delete ", "drop ", "where ")

    def looks_like_sql(node) -> bool:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return any(w in node.value.lower() for w in sql_words)
        if isinstance(node, ast.JoinedStr):
            for v in node.values:
                if isinstance(v, ast.Constant) and isinstance(v.value, str):
                    if any(w in v.value.lower() for w in sql_words):
                        return True
        if isinstance(node, ast.BinOp):
            return looks_like_sql(node.left) or looks_like_sql(node.right)
        return False

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fname = _dotted(node.func)
        if not fname.endswith(("execute", "executemany", "executescript")):
            continue
        if not node.args:
            continue
        arg = node.args[0]

        interpolated = False
        if isinstance(arg, ast.JoinedStr):
            interpolated = any(isinstance(v, ast.FormattedValue) for v in arg.values)
        elif isinstance(arg, ast.BinOp) and isinstance(arg.op, (ast.Add, ast.Mod)):
            interpolated = True
        elif isinstance(arg, ast.Call) and _dotted(arg.func).endswith("format"):
            interpolated = True

        if interpolated and looks_like_sql(arg):
            out.append(Finding(
                rule="sql-injection", line=node.lineno, col=node.col_offset,
                severity="critical", confidence=0.92,
                message="SQL query built by string interpolation. Any quote in the input "
                        "changes the meaning of the query - this is SQL injection.",
                suggestion="Use a parameterised query: execute('... WHERE id = ?', (value,)).",
            ))
    return out


@rule("request-without-timeout", "Network call with no timeout")
def request_without_timeout(tree, lines):
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fname = _dotted(node.func)
        if "." not in fname:
            continue
        mod, _, func = fname.rpartition(".")
        if (mod, func) not in NETWORK_CALLS:
            continue
        if any(k.arg == "timeout" for k in node.keywords):
            continue
        # **kwargs might carry a timeout, so stay quiet.
        if any(k.arg is None for k in node.keywords):
            continue
        out.append(Finding(
            rule="request-without-timeout", line=node.lineno, col=node.col_offset,
            severity="high", confidence=0.90,
            message=f"{fname}() has no timeout. The default is to wait FOREVER, so one "
                    "slow dependency can hang every worker you have.",
            suggestion="Pass an explicit timeout, e.g. timeout=10.",
        ))
    return out


@rule("dangerous-eval", "eval or exec on a non-literal")
def dangerous_eval(tree, lines):
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
            continue
        if node.func.id not in {"eval", "exec"}:
            continue
        # eval("2+2") on a literal is pointless but not a vulnerability.
        if node.args and isinstance(node.args[0], ast.Constant):
            continue
        out.append(Finding(
            rule="dangerous-eval", line=node.lineno, col=node.col_offset,
            severity="critical", confidence=0.93,
            message=f"{node.func.id}() on a runtime value executes whatever the input "
                    "contains. If any of it comes from a user, this is remote code execution.",
            suggestion="Use ast.literal_eval for data, or an explicit dispatch dict.",
        ))
    return out


@rule("shadowed-builtin", "Assignment shadows a builtin name")
def shadowed_builtin(tree, lines):
    out = []
    for node in ast.walk(tree):
        targets = []
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            targets = [ast.Name(id=a.arg, lineno=node.lineno, col_offset=node.col_offset)
                       for a in node.args.args]
        for t in targets:
            if isinstance(t, ast.Name) and t.id in SHADOWED_BUILTINS:
                out.append(Finding(
                    rule="shadowed-builtin", line=getattr(t, "lineno", node.lineno),
                    col=getattr(t, "col_offset", 0),
                    severity="low", confidence=0.80,
                    message=f"`{t.id}` shadows a builtin. Later code in this scope that "
                            f"expects the real {t.id}() will break in a confusing way.",
                    suggestion=f"Rename it, e.g. {t.id}_ or something more descriptive.",
                ))
    return out


@rule("unused-import", "Imported name is never used")
def unused_import(tree, lines):
    imported: dict[str, tuple[int, int]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname is None and "." in a.name:
                    continue                      # import a.b binds 'a'
                name = a.asname or a.name
                imported[name] = (node.lineno, node.col_offset)
        elif isinstance(node, ast.ImportFrom):
            if node.names and node.names[0].name == "*":
                return []                          # cannot reason about star imports
            # `from __future__ import annotations` is a COMPILER DIRECTIVE, not a
            # normal import. Nothing ever references it by name, so a naive
            # unused-import check flags every modern Python file that has one.
            #
            # This is the bug that a perfect score on the planted test set
            # completely hid: none of my clean samples had a __future__ import,
            # so precision read 1.000 while the tool produced 18 false positives
            # the moment it was pointed at real code.
            if node.module == "__future__":
                continue
            for a in node.names:
                imported[a.asname or a.name] = (node.lineno, node.col_offset)

    used: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            used.add(node.id)
        elif isinstance(node, ast.Attribute):
            base = _dotted(node).split(".")[0]
            if base:
                used.add(base)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            # A name can be used only inside a string annotation, e.g.
            #   def f() -> "Splits": ...
            # Treating that as unused would be wrong, so any imported name that
            # appears as a word in any string literal counts as used.
            for token in _WORD_RE.findall(node.value):
                used.add(token)

    # __all__ re-exports count as usage.
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id == "__all__":
                    if isinstance(node.value, (ast.List, ast.Tuple)):
                        for e in node.value.elts:
                            if isinstance(e, ast.Constant) and isinstance(e.value, str):
                                used.add(e.value)

    out = []
    for name, (line, col) in sorted(imported.items(), key=lambda kv: kv[1]):
        if name in used:
            continue
        if line - 1 < len(lines) and _has_noqa(lines[line - 1]):
            continue
        out.append(Finding(
            rule="unused-import", line=line, col=col,
            severity="low", confidence=0.85,
            message=f"`{name}` is imported but never used.",
            suggestion="Remove the import.",
        ))
    return out


@rule("open-without-context", "open() not used as a context manager")
def open_without_context(tree, lines):
    managed: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                for sub in ast.walk(item.context_expr):
                    if isinstance(sub, ast.Call):
                        managed.add(id(sub))

    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
            continue
        if node.func.id != "open" or id(node) in managed:
            continue
        out.append(Finding(
            rule="open-without-context", line=node.lineno, col=node.col_offset,
            severity="medium", confidence=0.82,
            message="open() outside a `with` block. If anything raises before close(), "
                    "the file handle leaks and on Windows the file stays locked.",
            suggestion="Use `with open(...) as f:`.",
        ))
    return out


@rule("assert-for-validation", "assert used outside tests")
def assert_for_validation(tree, lines):
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert):
            out.append(Finding(
                rule="assert-for-validation", line=node.lineno, col=node.col_offset,
                severity="medium", confidence=0.75,
                message="assert is stripped entirely when Python runs with -O, so this "
                        "check may simply not exist in production.",
                suggestion="Raise an explicit exception instead.",
            ))
    return out


def analyse(source: str, filename: str = "<string>") -> tuple[list[Finding], str | None]:
    """Run every rule. Returns (findings, syntax_error_message)."""
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError as exc:
        return [], f"line {exc.lineno}: {exc.msg}"

    lines = source.splitlines()
    findings: list[Finding] = []
    for _name, fn in _REGISTRY:
        findings.extend(fn(tree, lines))

    for f in findings:
        if 0 < f.line <= len(lines):
            f.snippet = lines[f.line - 1].strip()

    # Respect inline suppressions.
    findings = [f for f in findings
                if not (0 < f.line <= len(lines) and _has_noqa(lines[f.line - 1]))]

    findings.sort(key=lambda f: (f.line, f.rule))
    return findings, None
