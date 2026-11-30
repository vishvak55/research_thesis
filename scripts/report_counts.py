#!/usr/bin/env python3
"""Print the derived counts that the report states in its text: python3 scripts/report_counts.py <run_dir>

- compound insecure modules whose deciding (partner) resource is missing, found by comparing each
  module's resources with those of its secure sibling;
- for each stage, the patterns the Friedman test can use (tier values not all equal);
- the median half-width of the per-category pattern-bootstrap recall intervals;
- the Wilson 95% half-width at p = 0.5 for the overall, per-tier and per-category sample sizes.
"""
from __future__ import annotations

import csv
import json
import math
import re
import statistics
import sys
from pathlib import Path

import openpyxl

ROOT = Path(__file__).resolve().parents[1]
STAGES = ["checklist", "checkov", "tfsec", "opa"]
TIERS = ["obvious", "compound", "indirect"]


def resources(row: dict) -> set:
    text = "".join(p.read_text() for p in (ROOT / "corpus" / row["rel_dir"]).rglob("*.tf"))
    return set(re.findall(r'resource\s+"([^"]+)"\s+"([^"]+)"', text))


def wilson_half(n: int, p: float = 0.5, z: float = 1.959964) -> float:
    d = 1 + z * z / n
    return z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d


def main() -> int:
    run = Path(sys.argv[1])
    labels = {r["module_id"]: r for r in csv.DictReader(open(ROOT / "corpus" / "labels.csv"))}

    missing = [m for m, r in labels.items() if r["tier"] == "compound" and r["label"] == "insecure"
               and resources(labels[r["sibling_id"]]) - resources(r)]
    print(f"compound insecure modules with a missing partner resource: {len(missing)} of 140")

    for s in STAGES:
        pred = {v["module_id"]: v["predicted"]
                for v in json.load(open(run / "results" / f"{s}_verdicts.json"))["verdicts"]}
        cells: dict = {}
        for m, r in labels.items():
            if r["label"] == "insecure":
                cells.setdefault(r["pattern_id"], {}).setdefault(r["tier"], []).append(pred[m])
        used = sum(1 for t in cells.values() if len({sum(t[x]) / len(t[x]) for x in TIERS}) > 1)
        print(f"{s:10s} patterns usable by the Friedman test: {used} of {len(cells)}")

    wb = openpyxl.load_workbook(run / "results" / "results.xlsx", read_only=True, data_only=True)
    rows = list(wb["metrics"].iter_rows(values_only=True))
    head = rows[0]
    half = [(r[head.index("recall_boot95_hi")] - r[head.index("recall_boot95_lo")]) / 2 for r in rows[1:]
            if r[head.index("group")] == "category" and r[head.index("stage")] in STAGES]
    print(f"median half-width of per-category bootstrap intervals: {statistics.median(half):.3f}")

    for name, n in (("overall", 420), ("per tier", 140), ("per category", 60)):
        print(f"Wilson 95% half-width at p = 0.5, {name} (n = {n}): {wilson_half(n):.3f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
