#!/usr/bin/env python3
"""Score each stage against the labels; write metrics per category and tier. No apply.

Formal tests over the four stages (checklist, Checkov, tfsec, OPA), Holm-Bonferroni at alpha 0.05:
- Cochran's Q, overall and per tier (one family of 4);
- Friedman over the 70 pattern blocks for the same question (each pattern's share flagged per stage),
  overall and per tier (one family of 4), so modules of one pattern are not treated as independent;
- exact McNemar per stage pair, with the recall difference (one family of 6 per scope:
  overall and each tier);
- Friedman per stage over the 70 pattern blocks: does recall differ between the three
  tiers of the same pattern? (Kendall's W; one family of 4).
Recall and precision carry a Wilson 95% CI (modules independent); recall also has a pattern-bootstrap 95% CI
(modules of one pattern resampled together). Defect-separating recall sits beside recall:
a hit counts only when some of its evidence is not also raised on the secure sibling.
Sensitivity: a module counts as flagged when any category flags it.
Descriptive: recall per indirect form (n01, n02) and the
indirect_follow sheet (literal form flagged -> indirect form still flagged?).
opa_with_tfvars: the same OPA policies run with each module's terraform.tfvars values in place of
the var references, beside the main OPA verdicts (input coverage versus policy capability).
scanner_miss_reasons: each insecure module, per scanner, as flagged (separating or not) or missed,
and for a miss whether an in-category rule flagged another insecure form of the same pattern.
Undefined values (e.g. precision when a stage flags nothing) are written as N/A.
"""

from __future__ import annotations

import itertools
import json
import platform
import shutil
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import xlsxwriter

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.io_util import RESULTS, load_labels  # noqa: E402
from src.metrics import (  # noqa: E402
    cluster_bootstrap_ci, cochran_q, confusion, friedman, holm_bonferroni, mcnemar, paired_diff_ci, rates, wilson_ci,
)

STAGES = (
    ("checklist", "checklist_verdicts.json", "scripted_checklist"),
    ("checkov", "checkov_verdicts.json", "checkov"),
    ("tfsec", "tfsec_verdicts.json", "tfsec"),
    ("static_union", None, "checkov_union_tfsec"),
    ("opa", "opa_verdicts.json", "opa_rego_gate"),
)
TIERS = ("obvious", "compound", "indirect")
OMNIBUS = ("checklist", "checkov", "tfsec", "opa")  # the four stages compared; static_union is descriptive only
PAIRS = tuple((a, b) for i, a in enumerate(OMNIBUS) for b in OMNIBUS[i + 1:])  # all six pairs, Holm per family
EVIDENCE = {"checklist": "hits", "checkov": "mapped_check_ids", "tfsec": "mapped_check_ids", "opa": "denies"}
NA = "N/A"
INDIRECT_FORMS = ("n01", "n02")  # n01: value in terraform.tfvars; n02: value passed into a local child module


def load_verdict_map(filename: str) -> tuple[dict[str, dict], dict]:
    raw = json.loads((RESULTS / filename).read_text(encoding="utf-8"))
    return {v["module_id"]: v for v in raw["verdicts"]}, raw


def stage_predictions(rows, checkov, tfsec, checklist, opa):
    """Return (preds, errors). A module where the tool failed has predicted 0
    and errors[stage][mid] True, so it stays in the denominator as a miss and is
    also counted separately; no module is ever dropped."""
    preds = {s: {} for s, _, _ in STAGES}
    errors = {s: {} for s, _, _ in STAGES}
    for r in rows:
        mid = r["module_id"]
        for stage, verdict in (
            ("checklist", checklist), ("checkov", checkov), ("tfsec", tfsec), ("opa", opa)
        ):
            preds[stage][mid] = int(verdict[mid]["predicted"])
            errors[stage][mid] = bool(verdict[mid].get("error"))
        preds["static_union"][mid] = int(preds["checkov"][mid] or preds["tfsec"][mid])
        errors["static_union"][mid] = not preds["static_union"][mid] and (
            errors["checkov"][mid] or errors["tfsec"][mid]
        )
    return preds, errors


def per_pattern(subset, f) -> list[tuple[int, int]]:
    """(sum of f, insecure modules) per pattern, for the pattern bootstrap."""
    acc = defaultdict(lambda: [0, 0])
    for r in subset:
        if r["label"] == "insecure":
            acc[r["pattern_id"]][0] += f(r)
            acc[r["pattern_id"]][1] += 1
    return [tuple(v) for v in acc.values()]


def score(rows, preds, errors, evidence, stage: str, group: str = "all", value: str = "ALL") -> dict:
    """Metrics for one stage over rows matching group (all, category, tier or category_tier)."""
    def keep(r):
        if group == "all":
            return True
        if group == "category_tier":
            return f"{r['category']}/{r['tier']}" == value
        return r[group] == value

    subset = [r for r in rows if keep(r)]
    y_true = [1 if r["label"] == "insecure" else 0 for r in subset]
    y_pred = [preds[stage][r["module_id"]] for r in subset]
    c = confusion(y_true, y_pred)
    lo, hi = wilson_ci(c["tp"], c["tp"] + c["fn"])
    # Precision gets the same Wilson interval; N/A when the stage flags nothing in the group.
    plo, phi = wilson_ci(c["tp"], c["tp"] + c["fp"]) if c["tp"] + c["fp"] else (None, None)
    err_insecure = sum(errors[stage][r["module_id"]] for r in subset if r["label"] == "insecure")
    scored = c["tp"] + c["fn"] - err_insecure
    blo, bhi = cluster_bootstrap_ci(per_pattern(subset, lambda r: preds[stage][r["module_id"]]))
    # A hit separates the defect when some of its evidence is not also raised on the secure sibling.
    sep = sum(1 for r in subset if r["label"] == "insecure" and preds[stage][r["module_id"]]
              and evidence[stage][r["module_id"]] - evidence[stage][r["sibling_id"]])
    return {
        "stage": stage,
        "group": group,
        "group_value": value,
        **c,
        **rates(c),
        "precision_ci95_lo": plo,
        "precision_ci95_hi": phi,
        "recall_ci95_lo": lo,
        "recall_ci95_hi": hi,
        "recall_boot95_lo": blo,
        "recall_boot95_hi": bhi,
        "separating_tp": sep,
        "separating_recall": sep / (c["tp"] + c["fn"]) if c["tp"] + c["fn"] else None,
        "n_error": sum(errors[stage][r["module_id"]] for r in subset),
        "n_error_insecure": err_insecure,
        # Sensitivity view: recall over insecure modules the tool did not fail on.
        "recall_excluding_errors": c["tp"] / scored if scored else None,
    }


def paired_mcnemar(rows, preds, stage_a: str, stage_b: str, tier: str = "ALL") -> dict:
    """Compare two stages on the same insecure modules (caught vs missed)."""
    insecure = [r for r in rows if r["label"] == "insecure" and tier in ("ALL", r["tier"])]
    b = sum(1 for r in insecure if preds[stage_a][r["module_id"]] and not preds[stage_b][r["module_id"]])
    c = sum(1 for r in insecure if preds[stage_b][r["module_id"]] and not preds[stage_a][r["module_id"]])
    d, lo, hi = paired_diff_ci(b, c, len(insecure))
    diffs = per_pattern(insecure, lambda r: preds[stage_a][r["module_id"]] - preds[stage_b][r["module_id"]])
    blo, bhi = cluster_bootstrap_ci(diffs)
    # Pattern-level sign test: patterns, not modules, are the independent units (modules of a
    # pattern share a template). Exact binomial on patterns where one stage caught more.
    pa, pb = sum(1 for x, _ in diffs if x > 0), sum(1 for x, _ in diffs if x < 0)
    return {"stage_a": stage_a, "stage_b": stage_b, "tier": tier, "n_insecure": len(insecure), **mcnemar(b, c),
            "recall_diff_a_minus_b": d, "diff_ci95_lo": lo, "diff_ci95_hi": hi,
            "diff_boot95_lo": blo, "diff_boot95_hi": bhi,
            "patterns_a_higher": pa, "patterns_b_higher": pb, "pattern_sign_p": mcnemar(pa, pb)["p_two_sided"]}


def omnibus_q(rows, preds, tier: str = "ALL") -> dict:
    insecure = [r for r in rows if r["label"] == "insecure" and tier in ("ALL", r["tier"])]
    table = [[preds[s][r["module_id"]] for s in OMNIBUS] for r in insecure]
    return {"stages": "+".join(OMNIBUS), "tier": tier, "n_insecure": len(insecure),
            **{f"recall_{s}": sum(row[i] for row in table) / len(table) for i, s in enumerate(OMNIBUS)},
            **cochran_q(table)}


def tier_test(rows, preds, stage: str) -> dict:
    """Friedman over pattern blocks: each pattern gives its recall in each tier (2 modules per tier),
    so the tiers are compared within the same pattern."""
    cell = defaultdict(lambda: defaultdict(list))
    for r in rows:
        if r["label"] == "insecure":
            cell[r["pattern_id"]][r["tier"]].append(preds[stage][r["module_id"]])
    blocks = [[sum(cell[p][t]) / len(cell[p][t]) for t in TIERS] for p in sorted(cell)]
    return {"stage": stage, **{f"recall_{t}": sum(b[i] for b in blocks) / len(blocks) for i, t in enumerate(TIERS)},
            **friedman(blocks)}


def stage_test_patterns(rows, preds, tier: str = "ALL") -> dict:
    """Friedman over pattern blocks for H1: each pattern gives each stage's share of its insecure modules
    flagged (in one tier, or all tiers), so the four stages are compared within the same pattern and the
    modules of one pattern are not treated as independent."""
    cell = defaultdict(lambda: defaultdict(list))
    for r in rows:
        if r["label"] == "insecure" and tier in ("ALL", r["tier"]):
            for s in OMNIBUS:
                cell[r["pattern_id"]][s].append(preds[s][r["module_id"]])
    blocks = [[sum(cell[p][s]) / len(cell[p][s]) for s in OMNIBUS] for p in sorted(cell)]
    return {"tier": tier, **friedman(blocks)}


def coverage(rows, preds) -> list[dict]:
    """Descriptive: what every stage misses, what each
    stage alone catches, stage combinations with their false alarms, and per-pattern breadth."""
    ins = [r for r in rows if r["label"] == "insecure"]
    sec = [r for r in rows if r["label"] == "secure"]
    hit = lambda r, ss: any(preds[s][r["module_id"]] for s in ss)  # noqa: E731
    out = []
    for k in range(1, len(OMNIBUS) + 1):
        for combo in itertools.combinations(OMNIBUS, k):
            tp, fp = sum(hit(r, combo) for r in ins), sum(hit(r, combo) for r in sec)
            out.append({"row": "combination", "stages": "+".join(combo), "insecure_flagged": tp,
                        "recall": tp / len(ins), "secure_flagged": fp, "precision": tp / (tp + fp) if tp + fp else None})
    for s in OMNIBUS:
        others = [o for o in OMNIBUS if o != s]
        out.append({"row": "caught_only_by", "stages": s,
                    "insecure_flagged": sum(preds[s][r["module_id"]] and not hit(r, others) for r in ins)})
    missed = [r for r in ins if not hit(r, OMNIBUS)]
    out.append({"row": "missed_by_all", "stages": "all", "insecure_flagged": len(missed)})
    for key in ("tier", "category"):
        for v in sorted({r[key] for r in missed}):
            out.append({"row": f"missed_by_all_{key}", "stages": v, "insecure_flagged": sum(r[key] == v for r in missed)})
    pats = defaultdict(list)
    for r in ins:
        pats[r["pattern_id"]].append(r)
    for s in OMNIBUS:
        k = [sum(preds[s][r["module_id"]] for r in v) for v in pats.values()]
        out.append({"row": "patterns_any_caught", "stages": s, "insecure_flagged": sum(x > 0 for x in k)})
        out.append({"row": "patterns_all_caught", "stages": s, "insecure_flagged": sum(x == len(v) for x, v in zip(k, pats.values()))})
    for p, v in sorted(pats.items()):
        if not any(hit(r, OMNIBUS) for r in v):
            out.append({"row": "pattern_missed_by_all", "stages": p, "insecure_flagged": 0})
    return out


def indirect_follow(rows, preds) -> list[dict]:
    """Descriptive: of the patterns where a stage flags a literal form (o01 or o02), how many
    indirect forms it still flags. Separates a missing rule from a value the stage did not follow."""
    by = {(r["pattern_id"], r["variant_id"]): r["module_id"] for r in rows}
    pats = sorted({r["pattern_id"] for r in rows})
    out = []
    for s in OMNIBUS:
        lit = [p for p in pats if preds[s][by[(p, "o01")]] or preds[s][by[(p, "o02")]]]
        for f in INDIRECT_FORMS:
            hit = sum(preds[s][by[(p, f)]] for p in lit)
            out.append({"stage": s, "form": f, "patterns": len(pats), "literal_flagged": len(lit),
                        "indirect_also_flagged": hit, "indirect_missed": len(lit) - hit,
                        "share_followed": hit / len(lit) if lit else None})
    return out


def opa_with_tfvars(rows, preds, opa_tf) -> list[dict]:
    """OPA without and with the variables file, for the modules that have one and for all modules."""
    has_tfvars = {r["module_id"] for r in rows if (ROOT / "corpus" / r["rel_dir"] / "terraform.tfvars").exists()}
    groups = [("variables-file insecure (n01)", lambda r: r["variant_id"] == "n01"),
              ("variables-file secure (s04)", lambda r: r["variant_id"] == "s04" and r["module_id"] in has_tfvars),
              ("all insecure", lambda r: r["label"] == "insecure"),
              ("all secure", lambda r: r["label"] == "secure")]
    out = []
    for name, keep in groups:
        sub = [r for r in rows if keep(r)]
        without = sum(preds["opa"][r["module_id"]] for r in sub)
        with_tf = sum(int(opa_tf[r["module_id"]]["predicted"]) for r in sub)
        out.append({"group": name, "label": sub[0]["label"], "n_modules": len(sub),
                    "flagged_without_tfvars": without, "flagged_with_tfvars": with_tf,
                    "share_without": without / len(sub), "share_with": with_tf / len(sub),
                    "tool_errors_with_tfvars": sum(bool(opa_tf[r["module_id"]].get("error")) for r in sub)})
    return out


MISS_REASONS = ("flagged, finding not on secure sibling", "flagged, same finding on secure sibling",
                "missed, rule fired on another insecure form", "missed, no rule fired on any insecure form")


def scanner_miss_reasons(rows, preds, evidence) -> list[dict]:
    """Per scanner and tier: why each insecure module was or was not flagged, from the stored findings."""
    by_pattern = defaultdict(list)
    for r in rows:
        if r["label"] == "insecure":
            by_pattern[r["pattern_id"]].append(r["module_id"])
    out = []
    for s in ("checkov", "tfsec"):
        counts = defaultdict(lambda: dict.fromkeys(MISS_REASONS, 0))
        for r in rows:
            if r["label"] != "insecure":
                continue
            mid = r["module_id"]
            if preds[s][mid]:
                reason = MISS_REASONS[0] if evidence[s][mid] - evidence[s][r["sibling_id"]] else MISS_REASONS[1]
            elif any(preds[s][m] for m in by_pattern[r["pattern_id"]] if m != mid):
                reason = MISS_REASONS[2]
            else:
                reason = MISS_REASONS[3]
            for scope in ("ALL", r["tier"]):
                counts[scope][reason] += 1
        for scope in ("ALL", *TIERS):
            out.append({"stage": s, "tier": scope, **counts[scope]})
    return out


def tool_versions(*payloads: dict) -> dict:
    """Versions as recorded by each stage for the binary it actually ran."""
    versions = {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "recorded_at": datetime.now(timezone.utc).isoformat(),
        **{p["tool"]: p.get("version", NA) for p in payloads},
    }
    tf = shutil.which("terraform")
    try:  # terraform validate (run_all.py) uses the terraform on PATH
        versions["terraform"] = subprocess.check_output([tf, "version"], text=True).splitlines()[0] if tf else NA
    except (OSError, subprocess.CalledProcessError) as exc:
        versions["terraform"] = f"error:{exc}"
    return versions


def write_workbook(path: Path, sheets: dict[str, list[dict]]) -> None:
    """One .xlsx, one tab per table: bold header row that stays visible when scrolling, filter, readable widths."""
    with xlsxwriter.Workbook(path, {"nan_inf_to_errors": True}) as wb:
        bold = wb.add_format({"bold": True, "bottom": 1})
        for name, rows in sheets.items():
            ws = wb.add_worksheet(name[:31])
            if not rows:
                ws.write(0, 0, NA)
                continue
            cols = list(rows[0].keys())
            ws.write_row(0, 0, cols, bold)
            for i, row in enumerate(rows, start=1):
                ws.write_row(i, 0, [NA if row.get(c) is None else row.get(c) for c in cols])
            for j, c in enumerate(cols):
                width = max(len(str(c)), *(len(str(r.get(c, ""))) for r in rows[:200]))
                ws.set_column(j, j, min(max(width, 8), 60) + 2)
            ws.freeze_panes(1, 0)
            ws.autofilter(0, 0, len(rows), len(cols) - 1)


def mean(xs: list[float]) -> float | None:
    return sum(xs) / len(xs) if xs else None


def main() -> int:
    rows = load_labels()
    checkov, checkov_raw = load_verdict_map("checkov_verdicts.json")
    tfsec, tfsec_raw = load_verdict_map("tfsec_verdicts.json")
    checklist, checklist_raw = load_verdict_map("checklist_verdicts.json")
    opa, opa_raw = load_verdict_map("opa_verdicts.json")
    opa_tf, _ = load_verdict_map("opa_tfvars_verdicts.json")
    preds, errors = stage_predictions(rows, checkov, tfsec, checklist, opa)

    categories = sorted({r["category"] for r in rows})
    groups = [("all", "ALL")]
    groups += [("tier", t) for t in TIERS]
    groups += [("category", c) for c in categories]
    groups += [("category_tier", f"{c}/{t}") for c in categories for t in TIERS]
    groups += [("variant_id", v) for v in INDIRECT_FORMS]
    evidence = {s: {mid: set(v[EVIDENCE[s]]) for mid, v in vm.items()}
                for s, vm in (("checklist", checklist), ("checkov", checkov), ("tfsec", tfsec), ("opa", opa))}
    evidence["static_union"] = {mid: evidence["checkov"][mid] | evidence["tfsec"][mid] for mid in evidence["checkov"]}
    metric_rows = [score(rows, preds, errors, evidence, stage, g, v) for stage, _, _ in STAGES for g, v in groups]

    # Sensitivity: flagged when any category flags the module, not only its own.
    hit_any = {s: {mid: bool(v.get("categories_hit")) for mid, v in vm.items()}
               for s, vm in (("checklist", checklist), ("checkov", checkov), ("tfsec", tfsec), ("opa", opa))}
    hit_any["static_union"] = {mid: hit_any["checkov"][mid] or hit_any["tfsec"][mid] for mid in hit_any["checkov"]}
    preds_any = {s: {mid: int(v) for mid, v in m.items()} for s, m in hit_any.items()}
    any_rows = [{k: v for k, v in score(rows, preds_any, errors, evidence, stage, g, val).items()
                 if not k.startswith("separating")}
                for stage, _, _ in STAGES for g, val in groups if g in ("all", "category")]

    time_rows = []
    for raw in (checklist_raw, checkov_raw, tfsec_raw, opa_raw):
        by_cat = defaultdict(list)
        failed = defaultdict(int)
        for s in raw.get("module_times") or []:
            if s["seconds"] is None:  # the tool failed on this module: no time, never 0
                failed[s["category"]] += 1
            else:
                by_cat[s["category"]].append(float(s["seconds"]))
        for cat in sorted(set(by_cat) | set(failed)):
            vals = by_cat[cat]
            time_rows.append({
                "tool": raw["tool"], "category": cat, "n_timed": len(vals), "n_timing_failed": failed[cat],
                "mean_seconds": mean(vals), "min_seconds": min(vals) if vals else None,
                "max_seconds": max(vals) if vals else None,
                "total_seconds": raw.get("total_seconds"),
            })

    mcnemar_rows = [paired_mcnemar(rows, preds, a, b, t) for t in ("ALL", *TIERS) for a, b in PAIRS]
    holm_rows = [h for t in ("ALL", *TIERS) for h in holm_bonferroni([m for m in mcnemar_rows if m["tier"] == t])]
    for t in ("ALL", *TIERS):  # Holm per scope for the pattern-level sign tests as well
        scope = [h for h in holm_rows if h["tier"] == t]
        for h, s in zip(scope, holm_bonferroni([{"p_two_sided": h["pattern_sign_p"]} for h in scope])):
            h["pattern_sign_holm_p"], h["pattern_sign_holm_reject"] = s["holm_adjusted_p"], s["holm_reject_alpha_0_05"]
    coverage_rows = coverage(rows, preds)
    cochran_rows = holm_bonferroni([omnibus_q(rows, preds, t) for t in ("ALL", *TIERS)], alpha=0.05)
    tier_rows = holm_bonferroni([tier_test(rows, preds, s) for s in OMNIBUS], alpha=0.05)
    stage_pattern_rows = holm_bonferroni([stage_test_patterns(rows, preds, t) for t in ("ALL", *TIERS)], alpha=0.05)

    def pct(stage, group="all", value="ALL"):
        return next(m["identified_pct"] for m in metric_rows
                    if m["stage"] == stage and m["group"] == group and m["group_value"] == value)

    rq = {
        "n_modules": len(rows),
        "n_insecure": sum(r["label"] == "insecure" for r in rows),
        "identified_pct": {s: pct(s) for s, _, _ in STAGES},
        "identified_pct_by_tier": {s: {t: pct(s, "tier", t) for t in TIERS} for s, _, _ in STAGES},
        "modules_with_tool_error": {s: sum(errors[s].values()) for s, _, _ in STAGES},
        "checkov_parsing_errors": NA if checkov_raw.get("parsing_errors") is None else checkov_raw["parsing_errors"],
        # OPA run as an enforcing gate: modules where the gate's block/allow decision differs from the verdict
        "opa_gate_modules_checked": sum(v.get("gate_blocked") is not None for v in opa.values()),
        "opa_gate_blocked": sum(bool(v.get("gate_blocked")) for v in opa.values()),
        "opa_gate_mismatches": sum(v.get("gate_blocked") is not None and bool(v["gate_blocked"]) != bool(v["predicted"])
                                   for v in opa.values()),
    }

    tfvars_rows = opa_with_tfvars(rows, preds, opa_tf)
    rq["opa_variables_file_insecure_flagged"] = {k: tfvars_rows[0][k] for k in
                                                ("n_modules", "flagged_without_tfvars", "flagged_with_tfvars")}

    RESULTS.mkdir(parents=True, exist_ok=True)
    versions = tool_versions(checklist_raw, checkov_raw, tfsec_raw, opa_raw)
    (RESULTS / "tool_versions.json").write_text(json.dumps(versions, indent=2) + "\n", encoding="utf-8")
    (RESULTS / "rq_summary.json").write_text(json.dumps(rq, indent=2) + "\n", encoding="utf-8")

    verdict_rows = []
    for r in rows:
        mid = r["module_id"]
        verdict_rows.append({
            "module_id": mid, "category": r["category"], "pattern_id": r["pattern_id"],
            "variant_id": r["variant_id"], "label": r["label"], "tier": r["tier"], "form": r["form"],
            "y_true": int(r["label"] == "insecure"),
            **{s: preds[s][mid] for s, _, _ in STAGES},
            **{f"{s}_error": int(errors[s][mid]) for s in ("checklist", "checkov", "tfsec", "opa")},
        })
    validate_path = RESULTS / "terraform_validate.json"
    validate_rows = json.loads(validate_path.read_text(encoding="utf-8")) if validate_path.exists() else []
    write_workbook(RESULTS / "results.xlsx", {
        "about": [{"item": k, "value": json.dumps(v) if isinstance(v, (dict, list)) else v}
                  for k, v in {**rq, **{f"version_{k}": v for k, v in versions.items()}}.items()],
        "metrics": metric_rows,
        "stage_tests_cochran_q": cochran_rows,
        "pair_tests_mcnemar": holm_rows,
        "coverage_combined": coverage_rows,
        "indirect_follow": indirect_follow(rows, preds),
        "tier_tests_friedman": tier_rows,
        "stage_tests_friedman_patterns": stage_pattern_rows,
        "opa_with_tfvars": tfvars_rows,
        "scanner_miss_reasons": scanner_miss_reasons(rows, preds, evidence),
        "sensitivity_any_category": any_rows,
        "scan_times": time_rows,
        "verdicts": verdict_rows,
        "terraform_validate": validate_rows,
    })

    fmt = lambda v: NA if v is None else f"{v:.1f}%"  # noqa: E731
    print("RQ insecure identified: " + " ".join(f"{s}={fmt(v)}" for s, v in rq["identified_pct"].items()))
    if any(rq["modules_with_tool_error"].values()) or rq["checkov_parsing_errors"] != 0:
        print(f"WARNING tool errors (counted as misses, listed in results.xlsx, tab verdicts): "
              f"{rq['modules_with_tool_error']} checkov_parsing_errors={rq['checkov_parsing_errors']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
