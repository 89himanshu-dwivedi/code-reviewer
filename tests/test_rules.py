"""Tests.

The ones marked REGRESSION exist because the bug actually happened - most
importantly the __future__ import false positive, which a perfect score on the
planted test set completely failed to catch.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.config import GROUND_TRUTH, SAMPLE_DIR
from src.review import review_file, review_source, summarise
from src.rules import RULES, analyse


def rules_for(source: str) -> list[str]:
    findings, err = analyse(source)
    assert err is None, err
    return [f.rule for f in findings]


# --- individual rules ------------------------------------------------------

def test_mutable_default_detected():
    assert "mutable-default-arg" in rules_for("def f(a=[]):\n    return a\n")


def test_none_default_is_fine():
    assert rules_for("def f(a=None):\n    return a or []\n") == []


def test_immutable_default_is_fine():
    assert rules_for("def f(a=()):\n    return list(a)\n") == []


def test_bare_except_detected():
    assert "bare-except" in rules_for("try:\n    x = 1\nexcept:\n    pass\n")


def test_specific_except_is_fine():
    src = "import logging\ntry:\n    x = 1\nexcept ValueError:\n    logging.exception('bad')\n"
    assert "bare-except" not in rules_for(src)


def test_eq_none_detected():
    assert "compare-none-eq" in rules_for("x = 1\nif x == None:\n    pass\n")


def test_is_none_is_fine():
    assert rules_for("x = 1\nif x is None:\n    x = 2\n") == []


def test_sql_fstring_detected():
    src = 'def q(c, t):\n    c.execute(f"SELECT * FROM x WHERE n = \'{t}\'")\n'
    assert "sql-injection" in rules_for(src)


def test_parameterised_sql_is_fine():
    src = 'def q(c, t):\n    c.execute("SELECT * FROM x WHERE n = ?", (t,))\n'
    assert "sql-injection" not in rules_for(src)


def test_request_without_timeout_detected():
    assert "request-without-timeout" in rules_for("import requests\nrequests.get('u')\n")


def test_request_with_timeout_is_fine():
    src = "import requests\nrequests.get('u', timeout=5)\n"
    assert "request-without-timeout" not in rules_for(src)


def test_request_with_kwargs_is_not_flagged():
    # **kwargs may carry a timeout, so the rule must stay quiet.
    src = "import requests\ndef f(u, **kw):\n    return requests.get(u, **kw)\n"
    assert "request-without-timeout" not in rules_for(src)


def test_eval_on_variable_detected():
    assert "dangerous-eval" in rules_for("def f(s):\n    return eval(s)\n")


def test_eval_on_literal_is_not_flagged():
    assert "dangerous-eval" not in rules_for("x = eval('2 + 2')\n")


# --- secrets ---------------------------------------------------------------

def test_real_secret_detected():
    assert "hardcoded-secret" in rules_for('API_KEY = "sk-live-9f8a7b6c5d4e3f2a"\n')


def test_env_lookup_is_fine():
    src = 'import os\nAPI_KEY = os.environ["API_KEY"]\n'
    assert "hardcoded-secret" not in rules_for(src)


def test_field_name_is_not_a_secret():
    # REGRESSION: PASSWORD_FIELD = "password" is a column name. Flagging it is
    # the kind of noise that gets a security linter switched off for good.
    assert "hardcoded-secret" not in rules_for('PASSWORD_FIELD = "password"\n')


def test_placeholder_is_not_a_secret():
    assert "hardcoded-secret" not in rules_for('PASSWORD = "changeme"\n')


# --- imports ---------------------------------------------------------------

def test_unused_import_detected():
    assert "unused-import" in rules_for("import json\nx = 1\n")


def test_future_import_is_never_unused():
    # REGRESSION: this single bug produced 18 false positives the first time the
    # reviewer was pointed at real code, while the planted test set still
    # reported precision 1.000. A __future__ import is a compiler directive and
    # is never referenced by name.
    assert rules_for("from __future__ import annotations\nx = 1\n") == []


def test_name_used_only_in_string_annotation_counts_as_used():
    src = ('from typing import Optional\n'
           'def f() -> "Optional[int]":\n'
           '    return None\n')
    assert "unused-import" not in rules_for(src)


def test_dunder_all_counts_as_usage():
    src = 'from pathlib import Path\n__all__ = ["Path"]\n'
    assert "unused-import" not in rules_for(src)


def test_noqa_suppresses():
    assert rules_for("import json  # noqa\nx = 1\n") == []


# --- engine ----------------------------------------------------------------

def test_syntax_error_is_reported_not_crashed():
    review = review_source("def f(:\n    pass\n", "bad.py")
    assert review.verdict == "error"
    assert review.syntax_error


def test_low_confidence_is_suppressed():
    src = "def f(a=[]):\n    return a\n"
    strict = review_source(src, min_confidence=0.99)
    loose = review_source(src, min_confidence=0.0)
    assert len(loose.findings) >= len(strict.findings)


def test_blocking_vs_advisory():
    blocked = review_source('API_KEY = "sk-live-9f8a7b6c5d4e3f2a"\n')
    advisory = review_source("x = 1\nif x == None:\n    pass\n")
    assert blocked.verdict == "blocked"
    assert advisory.verdict == "advisory"


def test_every_rule_has_a_description():
    assert all(isinstance(v, str) and v for v in RULES.values())


# --- end to end ------------------------------------------------------------

pytestmark_e2e = pytest.mark.skipif(
    not GROUND_TRUTH.exists(),
    reason="samples not generated - run: python data/make_samples.py",
)


@pytestmark_e2e
def test_all_clean_samples_produce_no_findings():
    truth = json.loads(Path(GROUND_TRUTH).read_text(encoding="utf-8"))
    for name, meta in truth.items():
        if not meta["clean"]:
            continue
        review = review_file(SAMPLE_DIR / name)
        assert review.findings == [], f"{name} should be clean, got {review.findings}"


@pytestmark_e2e
def test_all_planted_bugs_are_found():
    truth = json.loads(Path(GROUND_TRUTH).read_text(encoding="utf-8"))
    for name, meta in truth.items():
        review = review_file(SAMPLE_DIR / name)
        got = {(f.line, f.rule) for f in review.findings}
        for e in meta["expected"]:
            assert (e["line"], e["rule"]) in got, f"{name}: missed {e}"


@pytestmark_e2e
def test_summary_shape():
    review = review_file(SAMPLE_DIR / "bug_sql.py")
    s = summarise([review])
    assert s["files"] == 1 and s["total_findings"] >= 2
