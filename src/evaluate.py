"""Score the reviewer against planted bugs.

Two numbers matter, and they are NOT equally important.

  Recall    - of the bugs planted, how many did we catch?
  Precision - of the things we reported, how many were real?

For a code reviewer, precision wins. A tool with 100% recall and 60% precision
gets switched off within a week, after which its recall is effectively zero.
So the false-positive count on clean files is reported as a headline number in
its own right, not buried inside precision.
"""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path

from .config import GROUND_TRUTH, MIN_CONFIDENCE, SAMPLE_DIR
from .review import review_file
from .rules import RULES


def evaluate(sample_dir: Path, truth_path: Path, min_confidence: float = MIN_CONFIDENCE):
    truth = json.loads(truth_path.read_text(encoding="utf-8"))

    tp = fp = fn = 0
    per_rule = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    fp_on_clean = 0
    clean_files_dirty = []
    details = []

    for name in sorted(truth):
        path = sample_dir / name
        if not path.exists():
            continue
        review = review_file(path, min_confidence=min_confidence)

        expected = {(e["line"], e["rule"]) for e in truth[name]["expected"]}
        got = {(f.line, f.rule) for f in review.findings}

        hits = expected & got
        misses = expected - got
        extras = got - expected

        tp += len(hits)
        fn += len(misses)
        fp += len(extras)

        for _ln, r in hits:
            per_rule[r]["tp"] += 1
        for _ln, r in misses:
            per_rule[r]["fn"] += 1
        for _ln, r in extras:
            per_rule[r]["fp"] += 1

        if truth[name]["clean"]:
            fp_on_clean += len(got)
            if got:
                clean_files_dirty.append((name, sorted(got)))

        details.append({
            "file": name,
            "clean": truth[name]["clean"],
            "expected": len(expected),
            "found": len(got),
            "hits": len(hits),
            "misses": sorted(misses),
            "extras": sorted(extras),
            "verdict": review.verdict,
        })

    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    return {
        "tp": tp, "fp": fp, "fn": fn,
        "precision": precision, "recall": recall, "f1": f1,
        "fp_on_clean": fp_on_clean,
        "clean_files_dirty": clean_files_dirty,
        "per_rule": dict(per_rule),
        "details": details,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Score the code reviewer.")
    ap.add_argument("--samples", type=Path, default=SAMPLE_DIR)
    ap.add_argument("--truth", type=Path, default=GROUND_TRUTH)
    ap.add_argument("--min-confidence", type=float, default=MIN_CONFIDENCE)
    ap.add_argument("--show-failures", action="store_true")
    ap.add_argument("--sweep", action="store_true", help="sweep the confidence threshold")
    args = ap.parse_args()

    if not args.truth.exists():
        raise SystemExit("ground truth not found - run:  python data/make_samples.py")

    if args.sweep:
        print("\n=== CONFIDENCE SWEEP " + "=" * 42)
        print(f"{'min_conf':>9} {'precision':>10} {'recall':>8} {'F1':>7} {'FP on clean':>12}")
        print("-" * 52)
        for t in [0.0, 0.60, 0.70, 0.75, 0.80, 0.85, 0.90, 0.93, 0.95]:
            r = evaluate(args.samples, args.truth, min_confidence=t)
            mark = "  <-- default" if abs(t - MIN_CONFIDENCE) < 1e-9 else ""
            print(f"{t:>9.2f} {r['precision']:>10.3f} {r['recall']:>8.3f} "
                  f"{r['f1']:>7.3f} {r['fp_on_clean']:>12}{mark}")
        print()
        return

    r = evaluate(args.samples, args.truth, min_confidence=args.min_confidence)

    print("\n=== OVERALL " + "=" * 51)
    print(f"  true positives      : {r['tp']}")
    print(f"  false positives     : {r['fp']}")
    print(f"  missed bugs         : {r['fn']}")
    print(f"  precision           : {r['precision']:.3f}")
    print(f"  recall              : {r['recall']:.3f}")
    print(f"  F1                  : {r['f1']:.3f}")
    print(f"  FALSE ALARMS ON CLEAN CODE : {r['fp_on_clean']}")
    print("    (the number that decides whether anyone keeps the tool on)")

    print("\n=== PER RULE " + "=" * 50)
    print(f"{'rule':28} {'tp':>4} {'fp':>4} {'fn':>4}   description")
    print("-" * 96)
    for rule_name in sorted(RULES):
        s = r["per_rule"].get(rule_name, {"tp": 0, "fp": 0, "fn": 0})
        print(f"{rule_name:28} {s['tp']:>4} {s['fp']:>4} {s['fn']:>4}   {RULES[rule_name][:40]}")

    print("\n=== PER FILE " + "=" * 50)
    print(f"{'file':30} {'kind':7} {'want':>5} {'got':>5} {'hit':>5}  verdict")
    print("-" * 72)
    for d in r["details"]:
        kind = "clean" if d["clean"] else "buggy"
        print(f"{d['file']:30} {kind:7} {d['expected']:>5} {d['found']:>5} "
              f"{d['hits']:>5}  {d['verdict']}")

    if r["clean_files_dirty"]:
        print("\n!!! FALSE ALARMS ON CLEAN FILES " + "!" * 31)
        for name, got in r["clean_files_dirty"]:
            for line, rule_name in got:
                print(f"  {name}:{line}  {rule_name}")

    if args.show_failures:
        print("\n=== MISSES AND EXTRAS " + "=" * 41)
        for d in r["details"]:
            for line, rule_name in d["misses"]:
                print(f"  MISS  {d['file']}:{line}  {rule_name}")
            for line, rule_name in d["extras"]:
                print(f"  EXTRA {d['file']}:{line}  {rule_name}")

    print()


if __name__ == "__main__":
    main()
