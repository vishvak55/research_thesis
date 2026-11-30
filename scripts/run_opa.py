#!/usr/bin/env python3
"""Evaluate OPA/Rego category policies on each labelled module. No terraform apply.

Policies are category-level (not per-module). Scoring uses the policy package
that matches the module's labelled category. Variable references are treated as
unknown and are not denied (documented residual-risk / FN case).

With --with-tfvars the same policies run again with the values from each module's
terraform.tfvars put in place of the var references; the verdicts go to a separate file
(opa_tfvars_verdicts.json), so the main OPA stage is unchanged.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.io_util import POLICIES, RESULTS, load_labels, opa_input_for_module  # noqa: E402

from src.common import CATEGORIES  # noqa: E402

PACKAGE_BY_CATEGORY = {c: f"data.terraform.{c}.deny" for c in CATEGORIES}
ANY_CATEGORY_QUERY = "[c | some c in " + json.dumps(list(CATEGORIES)) + "; count(data.terraform[c].deny) > 0]"


def find_opa() -> str:
    env = os.environ.get("OPA_BIN")
    if env:
        return env
    found = shutil.which("opa")
    if found:
        return found
    extra = Path.home() / ".local/bin/opa"
    if extra.exists():
        return str(extra)
    raise SystemExit("opa not found on PATH; set OPA_BIN")


def opa_version(bin_path: str) -> str:
    out = subprocess.check_output([bin_path, "version"], text=True)
    line = out.splitlines()[0]
    return line.replace("Version:", "").strip()


def eval_module(bin_path: str, query: str, inp: dict) -> tuple[list, float]:
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(inp, fh)
        tmp = fh.name
    try:
        cmd = [
            bin_path,
            "eval",
            "--format",
            "json",
            "-d",
            str(POLICIES),
            "-i",
            tmp,
            query,
        ]
        t0 = time.perf_counter()
        proc = subprocess.run(cmd, capture_output=True, text=True)
        elapsed = time.perf_counter() - t0
        if proc.returncode != 0:
            # opa eval prints its error JSON on stdout, not stderr.
            return ([f"opa_error:{(proc.stderr or proc.stdout)[:300]}"], elapsed)
        data = json.loads(proc.stdout) if proc.stdout.strip() else {}
        denials = []
        for result in data.get("result") or []:
            for expr in result.get("expressions") or []:
                val = expr.get("value")
                if isinstance(val, list):
                    denials.extend(val)
                elif isinstance(val, dict):
                    denials.extend(val.keys() if val else [])
                elif val:
                    denials.append(val)
        return (denials, elapsed)
    finally:
        Path(tmp).unlink(missing_ok=True)


def gate_module(bin_path: str, category: str, inp: dict) -> bool:
    """Run the category policy as an enforcing gate: `opa eval --fail-defined` exits non-zero
    when any deny rule fires, which is how a pipeline step would block the module."""
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(inp, fh)
        tmp = fh.name
    try:
        proc = subprocess.run([bin_path, "eval", "--fail-defined", "--format", "raw", "-d", str(POLICIES),
                               "-i", tmp, f"data.terraform.{category}.deny[_]"], capture_output=True, text=True)
        return proc.returncode != 0
    finally:
        Path(tmp).unlink(missing_ok=True)


def main() -> int:
    with_tfvars = "--with-tfvars" in sys.argv[1:]
    bin_path = find_opa()
    rows = load_labels()
    verdicts = []
    n_errors = 0
    for r in rows:
        try:
            inp = opa_input_for_module(r, with_tfvars=with_tfvars)
        except Exception as exc:  # noqa: BLE001 — recorded as an error, not a miss
            n_errors += 1
            verdicts.append(
                {
                    "module_id": r["module_id"],
                    "category": r["category"],
                    "label": r["label"],
                    "predicted": 0,
                    "error": f"hcl_parse_error:{exc}",
                    "seconds": None,  # nothing was scanned, so no time is recorded
                    "denies": [f"hcl_parse_error:{exc}"],
                }
            )
            continue
        query = PACKAGE_BY_CATEGORY[r["category"]]
        denies, elapsed = eval_module(bin_path, query, inp)
        clean = [d for d in denies if not str(d).startswith("opa_error")]
        error = next((str(d) for d in denies if str(d).startswith("opa_error")), None)
        n_errors += error is not None
        verdicts.append(
            {
                "module_id": r["module_id"],
                "category": r["category"],
                "label": r["label"],
                "predicted": 1 if clean else 0,
                "error": error,
                "seconds": None if error else elapsed,
                "denies": [str(d) for d in denies[:12]],
                # the same policy run as an enforcing gate (exit code), checked against the verdict
                "gate_blocked": None if error or with_tfvars else gate_module(bin_path, r["category"], inp),
                # every category package that denies (sensitivity check only; scoring uses own category)
                "categories_hit": [] if with_tfvars else sorted(
                    str(c) for c in eval_module(bin_path, ANY_CATEGORY_QUERY, inp)[0]
                    if not str(c).startswith("opa_error")),
            }
        )
    payload = {
        "tool": "opa_tfvars" if with_tfvars else "opa",
        "version": opa_version(bin_path),
        "policy_scope": "category_package",
        "n_modules": len(rows),
        "n_errors": n_errors,
        # Sum over modules OPA evaluated without error; failed modules have no time.
        "total_seconds": sum(v["seconds"] for v in verdicts if v["seconds"] is not None),
        "verdicts": verdicts,
        "module_times": [
            {
                "module_id": v["module_id"],
                "category": v["category"],
                "label": v["label"],
                "seconds": v["seconds"],
            }
            for v in verdicts
        ],
    }
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / ("opa_tfvars_verdicts.json" if with_tfvars else "opa_verdicts.json")).write_text(
        json.dumps(payload, indent=2) + "\n", encoding="utf-8"
    )
    print(
        f"{payload['tool']} {payload['version']} {payload['total_seconds']:.1f}s "
        f"flagged {sum(v['predicted'] for v in verdicts)}/{len(verdicts)} "
        f"errors={n_errors}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
