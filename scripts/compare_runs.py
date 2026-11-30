"""Compare evaluation runs downloaded from runs/<execution-id>/: python3 scripts/compare_runs.py <run_dir>...
Reports module-by-module verdict + evidence agreement across evaluation runs, the majority verdict
for any module whose verdict differs (listed, with recall recalculated without those modules),
mean/SD of stage times, and the seed stability of the pattern bootstrap (first run, 20 other seeds).
Each run_dir holds results/*_verdicts.json and corpus/labels.csv (as stored under runs/<id>/)."""
import csv, itertools, json, sys, statistics
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.metrics import cluster_bootstrap_ci  # noqa: E402

EV = {"checklist": "hits", "checkov": "mapped_check_ids", "tfsec": "mapped_check_ids", "opa": "denies",
      "opa_tfvars": "denies"}  # the last: OPA run again with the variables-file values supplied
FOUR = ["checklist", "checkov", "tfsec", "opa"]  # the stages whose intervals are reported
SEEDS = range(1, 21)  # compared with the fixed seed in cluster_bootstrap_ci
runs = [Path(d) for d in sys.argv[1:]]
labels = list(csv.DictReader((runs[0] / "corpus" / "labels.csv").open()))
insecure = [r for r in labels if r["label"] == "insecure"]
ok = True
preds = {}  # stage -> module -> majority verdict
for st, k in EV.items():
    maps = []
    for r in runs:
        v = json.loads((r / "results" / f"{st}_verdicts.json").read_text())
        maps.append({m["module_id"]: (m["predicted"], tuple(sorted(map(str, m[k]))), tuple(m.get("categories_hit", [])), m.get("error")) for m in v["verdicts"]})
    diff = [mid for mid in maps[0] if any(m.get(mid) != maps[0][mid] for m in maps[1:])]
    ok &= not diff and all(len(m) == 700 for m in maps)
    preds[st] = {mid: Counter(int(m[mid][0]) for m in maps).most_common(1)[0][0] for mid in maps[0]}
    split = [mid for mid in diff if len({m[mid][0] for m in maps}) > 1]  # the verdict itself differs
    kept = [r for r in insecure if r["module_id"] not in split]
    recall = sum(preds[st][r["module_id"]] for r in insecure) / len(insecure)
    recall_kept = sum(preds[st][r["module_id"]] for r in kept) / len(kept) if kept else None
    print(f"{st:10s} modules={[len(m) for m in maps]} differing={len(diff)} {diff[:5]} "
          f"verdict_differs={split} majority_recall={recall:.4f} recall_without_differing={recall_kept}")
for st in EV:
    vals = []
    for r in runs:
        v = json.loads((r / "results" / f"{st}_verdicts.json").read_text())
        t = [s["seconds"] for s in v.get("module_times") or [] if s["seconds"] is not None]
        vals.append(sum(t) / len(t) if t else None)
    good = [x for x in vals if x is not None]
    sd = statistics.stdev(good) if len(good) > 1 else None
    print(f"{st:10s} mean per-module time per run={[round(x,4) if x else 'N/A' for x in vals]} mean={statistics.mean(good):.4f} sd={'N/A' if sd is None else round(sd,4)}")
for r in runs:
    print(r.name, json.loads((r / "results" / "rq_summary.json").read_text())["identified_pct"])
print("ALL VERDICTS IDENTICAL" if ok else "DIFFERENCES FOUND")


def per_pattern(rows, f):
    acc = {}
    for r in rows:
        a = acc.setdefault(r["pattern_id"], [0, 0])
        a[0] += f(r)
        a[1] += 1
    return list(map(tuple, acc.values()))


def spread(clusters, n):
    """Largest move of either interval end across the seeds, in modules."""
    cis = [cluster_bootstrap_ci(clusters, seed=s) for s in SEEDS] + [cluster_bootstrap_ci(clusters)]
    return round(max(max(c[i] for c in cis) - min(c[i] for c in cis) for i in (0, 1)) * n, 2)


# Seed stability of the pattern bootstrap, on the majority verdicts (same scopes as the reported intervals).
scopes = [("all", "ALL")] + [("tier", t) for t in ("obvious", "compound", "indirect")] + \
         [("category", c) for c in sorted({r["category"] for r in labels})]
for lvl, val in scopes:
    rows = [r for r in insecure if lvl == "all" or r[lvl] == val]
    worst = max(spread(per_pattern(rows, lambda r: preds[st][r["module_id"]]), len(rows)) for st in FOUR)
    if lvl in ("all", "tier"):
        worst = max([worst] + [spread(per_pattern(rows, lambda r: preds[a][r["module_id"]] - preds[b][r["module_id"]]), len(rows))
                               for a, b in itertools.combinations(FOUR, 2)])
    print(f"bootstrap seed stability {lvl}={val}: interval ends moved by at most {worst} modules across the fixed seed and {len(SEEDS)} others")
