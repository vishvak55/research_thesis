#!/usr/bin/env python3
"""Run Checkov (shipped defaults) over the labelled corpus. No terraform apply."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.io_util import RESULTS, load_id_map, load_labels, module_dir  # noqa: E402


def find_checkov() -> str:
    env = os.environ.get("CHECKOV_BIN")
    if env:
        return env
    found = shutil.which("checkov")
    if found:
        return found
    extra = Path.home() / "Library/Python/3.14/bin/checkov"
    if extra.exists():
        return str(extra)
    raise SystemExit("checkov not found on PATH; set CHECKOV_BIN")


def checkov_version(bin_path: str) -> str:
    out = subprocess.check_output([bin_path, "--version"], text=True).strip()
    return out.splitlines()[0]


CMD_FLAGS = ["--framework", "terraform", "secrets", "--download-external-modules", "false",
             "--quiet", "-o", "json", "--compact", "--soft-fail"]


def scan_module(bin_path: str, r: dict) -> dict:
    """Scan one module on its own: a batch scan lets some graph checks (e.g. CKV_AWS_379)
    match resources of other modules. A failed scan is an error, never "no finding"."""
    t0 = time.perf_counter()
    proc = subprocess.run([bin_path, "-d", str(module_dir(r)), *CMD_FLAGS], capture_output=True, text=True)
    elapsed = time.perf_counter() - t0
    payload = proc.stdout or proc.stderr
    try:
        data = json.loads(payload) if payload.strip() else {}
    except json.JSONDecodeError:
        data = {"parse_error": True, "stdout_head": payload[:4000]}
    error = None
    if proc.returncode != 0:
        error = f"checkov_exit_code_{proc.returncode}"
    elif not data or (isinstance(data, dict) and data.get("parse_error")):
        error = "checkov_output_unreadable"
    return {"seconds": None if error else elapsed, "error": error, "data": data}


def parsing_errors(data) -> int | None:
    """Files Checkov could not parse. Its JSON gives only a count, not the file,
    so this is reported per run; the terraform validate rule keeps broken files out.
    None (N/A) when any report has no count, never an assumed 0."""
    reports = [r for r in (data if isinstance(data, list) else [data]) if isinstance(r, dict)]
    counts = [(r.get("summary") or {}).get("parsing_errors") for r in reports]
    if not counts or any(c is None for c in counts):
        return None
    return sum(int(c) for c in counts)


def _failed_checks(data) -> list[dict]:
    checks = []
    if isinstance(data, list):
        for item in data:
            checks.extend(_failed_checks(item))
        return checks
    if not isinstance(data, dict):
        return checks
    results = data.get("results") or {}
    failed = results.get("failed_checks") or data.get("failed_checks") or []
    checks.extend(failed)
    for key in ("check_type",):
        _ = key
    for nested in data.values():
        if isinstance(nested, dict) and nested is not data:
            if "results" in nested:
                checks.extend(_failed_checks(nested))
        if isinstance(nested, list):
            for item in nested:
                if isinstance(item, dict) and "results" in item:
                    checks.extend(_failed_checks(item))
    return checks


def verdicts(rows, by_mod, id_map, errors) -> list[dict]:
    out = []
    unmatched: dict[str, int] = {}
    for r in rows:
        cat = r["category"]
        mapped = id_map.get(cat, set())
        hits = []
        for chk in by_mod.get(r["module_id"], []):
            cid = chk["check_id"]
            if cid in mapped:
                hits.append(chk)
            else:
                unmatched[cid] = unmatched.get(cid, 0) + 1
        out.append(
            {
                "module_id": r["module_id"],
                "category": cat,
                "label": r["label"],
                "predicted": 1 if hits and not errors.get(r["module_id"]) else 0,
                "error": errors.get(r["module_id"]),
                "n_mapped_findings": len(hits),
                "n_all_findings": len(by_mod.get(r["module_id"], [])),
                "mapped_check_ids": sorted({h["check_id"] for h in hits}),
                # every category with a mapped finding (sensitivity check only; scoring uses own category)
                "categories_hit": sorted({c for c, ids in id_map.items() for h in by_mod.get(r["module_id"], []) if h["check_id"] in ids}),
            }
        )
    return out, unmatched


def main() -> int:
    bin_path = find_checkov()
    rows = load_labels()
    id_map = load_id_map("checkov_ids.json")
    # Modules are still scanned one at a time each; several scans run side by side so the
    # scan build stays inside its time limit. Each verdict depends only on its own module.
    workers = int(os.environ.get("CHECKOV_WORKERS", "4"))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        scans = dict(zip((r["module_id"] for r in rows), pool.map(lambda r: scan_module(bin_path, r), rows)))
    by_mod = {
        mid: [{"check_id": c.get("check_id") or "", "check_name": c.get("check_name") or "",
               "severity": c.get("severity") or "", "resource": c.get("resource") or ""}
              for c in _failed_checks(sc["data"])]
        for mid, sc in scans.items()
    }
    verd, unmatched = verdicts(rows, by_mod, id_map, {mid: sc["error"] for mid, sc in scans.items()})
    (RESULTS / "raw").mkdir(parents=True, exist_ok=True)
    (RESULTS / "raw" / "checkov_modules.json").write_text(
        json.dumps({mid: sc["data"] for mid, sc in scans.items()}) + "\n", encoding="utf-8")
    pe = [parsing_errors(sc["data"]) for sc in scans.values()]
    payload = {
        "tool": "checkov",
        "version": checkov_version(bin_path),
        "defaults": "shipped",
        "scan": "per_module",
        "total_seconds": sum(sc["seconds"] for sc in scans.values() if sc["seconds"] is not None),
        "parsing_errors": None if any(x is None for x in pe) else sum(pe),
        "n_modules": len(rows),
        "verdicts": verd,
        "unmatched_check_ids": unmatched,
        "module_times": [{"module_id": r["module_id"], "category": r["category"], "label": r["label"],
                          "seconds": scans[r["module_id"]]["seconds"], "error": scans[r["module_id"]]["error"]}
                         for r in rows],
    }
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / "checkov_verdicts.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    n_err = sum(1 for sc in scans.values() if sc["error"])
    print(f"checkov {payload['version']} per-module {payload['total_seconds']:.1f}s "
          f"flagged {sum(v['predicted'] for v in verd)}/{len(verd)} errors={n_err} parsing_errors={payload['parsing_errors']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
