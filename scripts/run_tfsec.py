#!/usr/bin/env python3
"""Run tfsec (shipped defaults) over the labelled corpus. No terraform apply."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.io_util import RESULTS, load_id_map, load_labels, module_dir  # noqa: E402


def find_tfsec() -> str:
    env = os.environ.get("TFSEC_BIN")
    if env:
        return env
    found = shutil.which("tfsec")
    if found:
        return found
    extra = Path.home() / ".local/bin/tfsec"
    if extra.exists():
        return str(extra)
    raise SystemExit("tfsec not found on PATH; set TFSEC_BIN")


def tfsec_version(bin_path: str) -> str:
    return subprocess.check_output([bin_path, "--version"], text=True).strip()


def scan_module(bin_path: str, r: dict) -> dict:
    """Scan one module on its own (same flags as before). A failed scan is an error, never a miss."""
    t0 = time.perf_counter()
    proc = subprocess.run([bin_path, str(module_dir(r)), "--format", "json", "--soft-fail", "--no-colour",
                           "--exclude-downloaded-modules"], capture_output=True, text=True)
    elapsed = time.perf_counter() - t0
    payload = proc.stdout or proc.stderr
    try:
        data = json.loads(payload) if payload.strip() else {}
    except json.JSONDecodeError:
        data = {"parse_error": True, "stdout_head": payload[:4000]}
    # tfsec exits non-zero even with --soft-fail when a file fails to parse.
    error = None
    if proc.returncode != 0:
        error = f"tfsec_exit_code_{proc.returncode}"
    elif not data or data.get("parse_error"):
        error = "tfsec_output_unreadable"
    return {"seconds": None if error else elapsed, "error": error, "data": data}


def index_by_module(data, rows) -> dict[str, list[dict]]:
    by_mod = {r["module_id"]: [] for r in rows}
    results = []
    if isinstance(data, dict):
        results = data.get("results") or data.get("issues") or []
    for item in results:
        loc = item.get("location") or {}
        fpath = loc.get("filename") or item.get("location_filename") or ""
        rule = (
            item.get("rule_id")
            or item.get("long_id")
            or item.get("rule_id".upper(), "")
            or ""
        )
        long_id = item.get("long_id") or ""
        ids = {rule, long_id, item.get("rule_description", "")}
        module_id = None
        for r in rows:
            token = f"/{r['module_id']}/"
            if token in fpath.replace("\\", "/"):
                module_id = r["module_id"]
                break
        if module_id is None:
            continue
        by_mod[module_id].append(
            {
                "check_id": long_id or rule,
                "ids": [x for x in ids if x],
                "severity": item.get("severity") or "",
                "resource": (item.get("resource") or loc.get("resource") or ""),
            }
        )
    return by_mod


def verdicts(rows, by_mod, id_map, errors):
    out = []
    unmatched: dict[str, int] = {}
    for r in rows:
        mapped = id_map.get(r["category"], set())
        hits = []
        for chk in by_mod.get(r["module_id"], []):
            candidates = set(chk.get("ids") or []) | {chk.get("check_id")}
            if candidates & mapped:
                hits.append(chk)
            else:
                key = chk.get("check_id") or "unknown"
                unmatched[key] = unmatched.get(key, 0) + 1
        out.append(
            {
                "module_id": r["module_id"],
                "category": r["category"],
                "label": r["label"],
                "predicted": 1 if hits and not errors.get(r["module_id"]) else 0,
                "error": errors.get(r["module_id"]),
                "n_mapped_findings": len(hits),
                "n_all_findings": len(by_mod.get(r["module_id"], [])),
                "mapped_check_ids": sorted({h["check_id"] for h in hits}),
                # every category with a mapped finding (sensitivity check only; scoring uses own category)
                "categories_hit": sorted({c for c, ids in id_map.items() for h in by_mod.get(r["module_id"], [])
                                          if (set(h.get("ids") or []) | {h.get("check_id")}) & ids}),
            }
        )
    return out, unmatched


def main() -> int:
    bin_path = find_tfsec()
    rows = load_labels()
    id_map = load_id_map("tfsec_ids.json")
    scans = {r["module_id"]: scan_module(bin_path, r) for r in rows}
    by_mod = {r["module_id"]: index_by_module(scans[r["module_id"]]["data"], [r])[r["module_id"]] for r in rows}
    verd, unmatched = verdicts(rows, by_mod, id_map, {mid: sc["error"] for mid, sc in scans.items()})
    (RESULTS / "raw").mkdir(parents=True, exist_ok=True)
    (RESULTS / "raw" / "tfsec_modules.json").write_text(
        json.dumps({mid: sc["data"] for mid, sc in scans.items()}) + "\n", encoding="utf-8")
    payload = {
        "tool": "tfsec",
        "version": tfsec_version(bin_path),
        "defaults": "shipped",
        "scan": "per_module",
        "total_seconds": sum(sc["seconds"] for sc in scans.values() if sc["seconds"] is not None),
        "n_modules": len(rows),
        "verdicts": verd,
        "unmatched_check_ids": unmatched,
        "module_times": [{"module_id": r["module_id"], "category": r["category"], "label": r["label"],
                          "seconds": scans[r["module_id"]]["seconds"], "error": scans[r["module_id"]]["error"]}
                         for r in rows],
    }
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / "tfsec_verdicts.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    n_err = sum(1 for sc in scans.values() if sc["error"])
    print(f"tfsec {payload['version']} per-module {payload['total_seconds']:.1f}s "
          f"flagged {sum(v['predicted'] for v in verd)}/{len(verd)} errors={n_err}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
