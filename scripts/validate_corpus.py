#!/usr/bin/env python3
"""Run `terraform validate` on every corpus module (no plan, no apply).

Each module is copied to a temporary directory first, so no .terraform folder
is left in the corpus for the scanners to read. Writes
results/terraform_validate.json and exits 1 if any module fails: a module that
does not validate is a generator bug to fix before any evaluation run, so no
module is ever excluded from scoring.

Set TF_PLUGIN_CACHE_DIR to reuse one downloaded AWS provider.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.io_util import RESULTS, load_labels, module_dir  # noqa: E402

ENV = {**os.environ, "TF_IN_AUTOMATION": "1", "TF_PLUGIN_CACHE_MAY_BREAK_DEPENDENCY_LOCK_FILE": "1"}


def validate(row: dict) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / row["module_id"]
        shutil.copytree(module_dir(row), work)
        init = subprocess.run(
            ["terraform", "init", "-backend=false", "-input=false", "-no-color"],
            cwd=work, capture_output=True, text=True, env=ENV,
        )
        if init.returncode != 0:
            return {"module_id": row["module_id"], "valid": 0, "error": "init: " + init.stderr.strip()[:500]}
        proc = subprocess.run(
            ["terraform", "validate", "-json", "-no-color"], cwd=work, capture_output=True, text=True, env=ENV
        )
        out = json.loads(proc.stdout or "{}")
        errors = [d.get("summary", "") + ": " + d.get("detail", "") for d in out.get("diagnostics", []) if d.get("severity") == "error"]
        return {"module_id": row["module_id"], "valid": int(bool(out.get("valid"))), "error": " | ".join(errors)[:500]}


def main() -> int:
    rows = load_labels()
    # The first module alone fills the provider cache; parallel inits on an empty cache race ("text file busy").
    results = [validate(rows[0])]
    with ThreadPoolExecutor(max_workers=8) as pool:
        results += list(pool.map(validate, rows[1:]))
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / "terraform_validate.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    bad = [r for r in results if not r["valid"]]
    print(f"terraform validate: {len(results) - len(bad)}/{len(results)} valid")
    for r in bad:
        print(f"  INVALID {r['module_id']}: {r['error']}")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
