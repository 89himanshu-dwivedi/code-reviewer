"""Review orchestration: file/directory in, filtered findings out."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .config import BLOCKING_SEVERITIES, MIN_CONFIDENCE, SEVERITY_RANK
from .rules import Finding, analyse


@dataclass
class FileReview:
    path: str
    findings: list[Finding] = field(default_factory=list)
    syntax_error: str | None = None
    suppressed: int = 0

    @property
    def blocking(self) -> list[Finding]:
        return [f for f in self.findings if f.severity in BLOCKING_SEVERITIES]

    @property
    def verdict(self) -> str:
        if self.syntax_error:
            return "error"
        if self.blocking:
            return "blocked"
        if self.findings:
            return "advisory"
        return "clean"

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "verdict": self.verdict,
            "syntax_error": self.syntax_error,
            "suppressed": self.suppressed,
            "findings": [f.as_dict() for f in self.findings],
        }


def review_source(source: str, path: str = "<string>",
                  min_confidence: float = MIN_CONFIDENCE) -> FileReview:
    findings, syntax_error = analyse(source, path)
    if syntax_error:
        return FileReview(path=path, syntax_error=syntax_error)

    kept = [f for f in findings if f.confidence >= min_confidence]
    kept.sort(key=lambda f: (SEVERITY_RANK[f.severity], f.line))
    return FileReview(path=path, findings=kept, suppressed=len(findings) - len(kept))


def review_file(path: str | Path, min_confidence: float = MIN_CONFIDENCE) -> FileReview:
    path = Path(path)
    source = path.read_text(encoding="utf-8")
    return review_source(source, str(path), min_confidence=min_confidence)


def review_path(target: str | Path, min_confidence: float = MIN_CONFIDENCE) -> list[FileReview]:
    target = Path(target)
    if target.is_file():
        return [review_file(target, min_confidence)]
    files = sorted(p for p in target.rglob("*.py")
                   if "__pycache__" not in p.parts and ".venv" not in p.parts)
    return [review_file(p, min_confidence) for p in files]


def summarise(reviews: list[FileReview]) -> dict:
    counts: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    for r in reviews:
        counts[r.verdict] = counts.get(r.verdict, 0) + 1
        for f in r.findings:
            by_rule[f.rule] = by_rule.get(f.rule, 0) + 1
    return {
        "files": len(reviews),
        "verdicts": counts,
        "total_findings": sum(len(r.findings) for r in reviews),
        "by_rule": dict(sorted(by_rule.items(), key=lambda kv: -kv[1])),
        "blocking": sum(len(r.blocking) for r in reviews),
    }


def to_json(reviews: list[FileReview], indent: int = 2) -> str:
    return json.dumps({
        "summary": summarise(reviews),
        "files": [r.to_dict() for r in reviews],
    }, indent=indent)
