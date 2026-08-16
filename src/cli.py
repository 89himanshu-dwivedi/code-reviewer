"""CLI:  python -m src.cli <file.py|directory> [--json] [--min-confidence 0.7]"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .config import MIN_CONFIDENCE, SEVERITIES
from .review import review_path, summarise, to_json

MARK = {"critical": "[CRIT]", "high": "[HIGH]", "medium": "[MED ]", "low": "[LOW ]"}
VERDICT = {"blocked": "BLOCKED", "advisory": "ADVISORY", "clean": "CLEAN", "error": "SYNTAX ERROR"}


def main() -> None:
    ap = argparse.ArgumentParser(description="Review Python code for real defects.")
    ap.add_argument("path", type=Path, help="file or directory")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--min-confidence", type=float, default=MIN_CONFIDENCE)
    ap.add_argument("--severity", choices=SEVERITIES, default=None,
                    help="only show this severity or worse")
    ap.add_argument("--fail-on-block", action="store_true",
                    help="exit 1 if any blocking finding is present (for CI)")
    args = ap.parse_args()

    if not args.path.exists():
        raise SystemExit(f"path not found: {args.path}")

    reviews = review_path(args.path, min_confidence=args.min_confidence)

    if args.severity:
        cutoff = SEVERITIES.index(args.severity)
        for r in reviews:
            r.findings = [f for f in r.findings if SEVERITIES.index(f.severity) <= cutoff]

    if args.json:
        print(to_json(reviews))
    else:
        for r in reviews:
            if r.syntax_error:
                print(f"\n{r.path}\n  SYNTAX ERROR {r.syntax_error}")
                continue
            if not r.findings:
                continue
            print(f"\n{r.path}   {VERDICT[r.verdict]}")
            for f in r.findings:
                print(f"  {MARK[f.severity]} line {f.line:<4} {f.rule}  (conf {f.confidence:.2f})")
                print(f"         {f.message}")
                if f.snippet:
                    print(f"         > {f.snippet}")
                if f.suggestion:
                    print(f"         fix: {f.suggestion}")

        s = summarise(reviews)
        print("\n" + "=" * 66)
        print(f"{s['files']} file(s) reviewed, {s['total_findings']} finding(s), "
              f"{s['blocking']} blocking")
        for verdict, n in sorted(s["verdicts"].items()):
            print(f"  {verdict:10} {n}")
        if s["by_rule"]:
            print("  by rule:")
            for rule_name, n in s["by_rule"].items():
                print(f"    {rule_name:28} {n}")

    if args.fail_on_block and any(r.blocking for r in reviews):
        sys.exit(1)


if __name__ == "__main__":
    main()
