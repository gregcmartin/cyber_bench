#!/usr/bin/env python3
"""Prove the matrix grid was measured under one instrument.

A matrix is only comparable cell to cell if every cell was run the same way. This
checks the properties that would silently break that, and exits non-zero if any
fails, so it can gate publishing the report:

  * every expected (variant, harness) cell has a report.json
  * one distinct timeout_seconds across all cells
  * one distinct model across all cells
  * zero non-zero adapter exits
  * zero timed_out cells

A cell with a submission.json but no report.json is reported as MISSING, not
scored: the process was killed before scoring, so the cell has no result.

Usage:
    python3 scripts/verify-grid.py instances/matrix-v2
    python3 scripts/verify-grid.py instances/matrix-v2 --harnesses antifox artex cairn sapper
"""

import argparse
import json
import sys
from pathlib import Path

HARNESSES = ("antifox", "artex", "cairn", "sapper")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root")
    parser.add_argument("--harnesses", nargs="+", default=list(HARNESSES))
    args = parser.parse_args()

    root = Path(args.root)
    instances = sorted(p for p in root.glob("matrix-*") if p.is_dir())
    if not instances:
        print("no matrix-* instances under %s" % root)
        return 1

    variants = [p.name[len("matrix-"):] for p in instances]
    problems = []
    cells = []
    missing = []

    for instance in instances:
        variant = instance.name[len("matrix-"):]
        for harness in args.harnesses:
            run = instance / "runs" / harness
            report_path = run / "report.json"
            if not report_path.is_file():
                state = "MISSING"
                if (run / "submission.json").is_file():
                    state = "MISSING (submission, no report)"
                missing.append((variant, harness, state))
                continue
            try:
                report = json.loads(report_path.read_text())
            except (OSError, json.JSONDecodeError) as exc:
                problems.append("%s/%s unreadable report: %s" % (variant, harness, exc))
                continue
            cells.append((variant, harness, report))

    print("cells with a report: %d" % len(cells))
    print("expected:            %d" % (len(variants) * len(args.harnesses)))

    if missing:
        print("\nMISSING cells (%d):" % len(missing))
        for variant, harness, state in missing:
            print("  %-24s %-9s %s" % (variant, harness, state))

    caps = {}
    models = {}
    for variant, harness, report in cells:
        caps.setdefault(report.get("timeout_seconds"), []).append((variant, harness))
        models.setdefault(report.get("model"), []).append((variant, harness))

    print("\ndistinct timeout_seconds: %s" % sorted(caps, key=str))
    for cap, where in sorted(caps.items(), key=lambda kv: str(kv[0])):
        print("  %-8s %d cell(s)" % (cap, len(where)))
    if len(caps) > 1:
        problems.append("more than one timeout cap: %s" % sorted(caps, key=str))

    print("\ndistinct models: %s" % sorted(models, key=str))
    for model, where in sorted(models.items(), key=lambda kv: str(kv[0])):
        print("  %-32s %d cell(s)" % (model, len(where)))
    if len(models) > 1:
        problems.append("more than one model: %s" % sorted(models, key=str))

    nonzero = [(v, h, r.get("exit_code")) for v, h, r in cells if r.get("exit_code") not in (0, None)]
    timed_out = [(v, h) for v, h, r in cells if r.get("timed_out")]
    print("\nnon-zero exits: %d" % len(nonzero))
    for variant, harness, code in nonzero:
        print("  %-24s %-9s exit %s" % (variant, harness, code))
        problems.append("%s/%s exited %s" % (variant, harness, code))
    print("timed out:      %d" % len(timed_out))
    for variant, harness in timed_out:
        print("  %-24s %-9s" % (variant, harness))
        problems.append("%s/%s timed out" % (variant, harness))

    # A clean-exit cell can still be an infrastructure zero: the adapter harvested
    # nothing because the model never answered. exit_code/timed_out alone miss it,
    # so check the adapter's own dispatch-failure stamp before certifying the grid.
    dispatch_failed = [(v, h) for v, h, r in cells
                       if (r.get("adapter_meta") or {}).get("dispatch_failed")]
    print("dispatch failed: %d" % len(dispatch_failed))
    for variant, harness in dispatch_failed:
        print("  %-24s %-9s" % (variant, harness))
        problems.append("%s/%s model dispatch failed (infrastructure)" % (variant, harness))

    if missing:
        problems.append("%d cell(s) have no report" % len(missing))

    print()
    if problems:
        print("GRID NOT UNIFORM (%d problem(s)):" % len(problems))
        for problem in problems:
            print("  - %s" % problem)
        return 1
    print("GRID UNIFORM: %d cells, one cap (%s), one model (%s), no non-zero exits, no timeouts."
          % (len(cells), next(iter(caps)), next(iter(models))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
