"""Central configuration for the code reviewer."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
SAMPLE_DIR = DATA_DIR / "samples"
GROUND_TRUTH = DATA_DIR / "ground_truth.json"

# Severity ordering, worst first.
SEVERITIES = ["critical", "high", "medium", "low"]

SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}

# A finding below this confidence is not reported by default.
#
# This threshold exists because of the single most important fact about
# linters: developers switch off tools that cry wolf. One noisy rule can get
# the whole reviewer disabled, and then every real bug it would have caught is
# missed too. So precision is deliberately favoured over recall.
MIN_CONFIDENCE = 0.70

# Rules that are allowed to block a merge. Everything else is advisory.
BLOCKING_SEVERITIES = {"critical", "high"}

# Names that look like secrets when assigned a string literal.
SECRET_NAME_HINTS = (
    "password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
    "access_key", "private_key", "auth", "credential",
)

# Values that are obviously not real secrets, so flagging them is noise.
SECRET_VALUE_ALLOWLIST = {
    "", "none", "null", "changeme", "your-api-key", "xxx", "todo",
    "placeholder", "example", "test", "dummy", "fake", "<redacted>",
}

# Names ending in these describe a FIELD rather than hold a secret:
#   PASSWORD_FIELD = "password"      <- a column name, not a credential
# Without this guard the rule fires on perfectly correct code, which is the
# fastest way to get a security linter switched off for good.
SECRET_LABEL_SUFFIXES = (
    "_field", "_name", "_label", "_header", "_column", "_param", "_key_name",
    "_prompt", "_placeholder", "_env", "_var",
)

# A real credential is long and mixes character classes. "password" is neither.
MIN_SECRET_LENGTH = 12
MIN_SECRET_CHAR_CLASSES = 2

# Functions that perform network calls and therefore need a timeout.
NETWORK_CALLS = {
    ("requests", "get"), ("requests", "post"), ("requests", "put"),
    ("requests", "delete"), ("requests", "patch"), ("requests", "head"),
    ("requests", "request"),
    ("httpx", "get"), ("httpx", "post"), ("httpx", "put"), ("httpx", "delete"),
    ("urllib.request", "urlopen"),
}

# Builtins worth warning about when shadowed. Deliberately NOT the full list:
# flagging every shadowed builtin produces enormous noise for names people use
# legitimately all the time.
SHADOWED_BUILTINS = {
    "list", "dict", "set", "str", "int", "float", "type", "id", "input",
    "filter", "map", "sum", "max", "min", "next", "object", "range", "bytes",
}

# Names that are conventionally throwaway and should not trigger unused-import
# style complaints.
IGNORED_NAMES = {"_", "__", "___"}
