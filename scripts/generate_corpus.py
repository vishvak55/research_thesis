#!/usr/bin/env python3
"""Generate the labelled AWS Terraform corpus (700 modules).

7 categories x 10 patterns x 10 variants. Writes one directory per module plus
corpus/labels.csv and corpus/catalog.json. Labels are set here, by
construction.
"""

from __future__ import annotations

import argparse
import csv
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src import (  # noqa: E402
    patterns_enc,
    patterns_log,
    patterns_net,
    patterns_oa,
    patterns_ps,
    patterns_sec,
    patterns_tls,
)
from src.common import (  # noqa: E402
    CATEGORIES,
    PATTERNS_PER_CATEGORY,
    SIBLING,
    VARIANTS,
    ModuleSpec,
    Pattern,
    render_files,
)

CATEGORY_PATTERNS: dict[str, list[Pattern]] = {
    "public_storage": patterns_ps.PATTERNS,
    "overpermissive_access": patterns_oa.PATTERNS,
    "encryption_at_rest": patterns_enc.PATTERNS,
    "encryption_in_transit": patterns_tls.PATTERNS,
    "network_exposure": patterns_net.PATTERNS,
    "weak_logging": patterns_log.PATTERNS,
    "hardcoded_secrets": patterns_sec.PATTERNS,
}

FIELDS = [
    "module_id", "category", "pattern_id", "pattern_title", "variant_id", "label",
    "tier", "form", "defect_attribute", "defect_source", "compound_note", "sibling_id", "rel_dir",
]


def pattern_by_id() -> dict[str, Pattern]:
    return {p.pattern_id: p for ps in CATEGORY_PATTERNS.values() for p in ps}


def build_specs() -> list[ModuleSpec]:
    specs = []
    for category in CATEGORIES:
        patterns = CATEGORY_PATTERNS[category]
        if len(patterns) != PATTERNS_PER_CATEGORY:
            raise SystemExit(f"{category}: expected {PATTERNS_PER_CATEGORY} patterns, got {len(patterns)}")
        for idx, p in enumerate(patterns):
            for variant_id, label, tier, form in VARIANTS:
                if form is None:  # s04: tfvars for even patterns, module for odd
                    form = "tfvars" if idx % 2 == 0 else "module"
                specs.append(
                    ModuleSpec(
                        module_id=f"{p.pattern_id}-{variant_id}",
                        category=category,
                        pattern_id=p.pattern_id,
                        pattern_title=p.title,
                        variant_id=variant_id,
                        label=label,
                        tier=tier,
                        form=form,
                        defect_attribute=p.defect_attribute,
                        defect_source=p.source,
                        compound_note=p.compound_note if tier == "compound" else "",
                        sibling_id=f"{p.pattern_id}-{SIBLING.get(variant_id, variant_id)}",
                    )
                )
    return specs


def module_files(spec: ModuleSpec, label: str | None = None) -> dict[str, str]:
    """Files for a module; label="secure" on an insecure spec gives its secure twin."""
    p = pattern_by_id()[spec.pattern_id]
    return render_files(p, spec.form, label or spec.label, spec.module_id)


def write_corpus(out_dir: Path) -> list[ModuleSpec]:
    specs = build_specs()
    if out_dir.exists() and any(out_dir.iterdir()) and not (out_dir / "labels.csv").exists():
        raise SystemExit(f"{out_dir} is not empty and holds no labels.csv; refusing to clear it")
    for child in out_dir.glob("*") if out_dir.exists() else []:
        shutil.rmtree(child) if child.is_dir() else child.unlink()
    for spec in specs:
        mod_dir = out_dir / spec.category / spec.module_id
        for rel, text in module_files(spec).items():
            path = mod_dir / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        (mod_dir / "EVALUATION_ONLY.txt").write_text(
            "Do not terraform apply. Synthetic labelled evaluation module.\n", encoding="utf-8"
        )

    with (out_dir / "labels.csv").open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=FIELDS)
        writer.writeheader()
        for s in specs:
            row = {k: getattr(s, k) for k in FIELDS if k != "rel_dir"}
            writer.writerow({**row, "rel_dir": f"{s.category}/{s.module_id}"})

    catalog = {
        "n_modules": len(specs),
        "categories": list(CATEGORIES),
        "patterns_per_category": PATTERNS_PER_CATEGORY,
        "variants": [{"variant_id": v, "label": l, "tier": t, "form": f or "tfvars|module"} for v, l, t, f in VARIANTS],
        "labelling_rule": (
            "A module is insecure when, read as written, it puts in place a setting that the "
            "pattern's cited source treats as non-compliant and no other resource in the same "
            "module cancels it. An explicitly requested non-compliant setting counts even if an "
            "AWS-side default might block it at deploy time; an omitted setting is judged by its "
            "documented default (Terraform AWS provider, or AWS where the provider leaves it to "
            "AWS); only resources declared in the module can cancel a defect."
        ),
        "ethics": "evaluation_only_no_apply",
        "counts": {},
    }
    for category in CATEGORIES:
        rows = [s for s in specs if s.category == category]
        catalog["counts"][category] = {
            "n": len(rows),
            "insecure": sum(s.label == "insecure" for s in rows),
            "secure": sum(s.label == "secure" for s in rows),
            "insecure_per_tier": {
                t: sum(s.label == "insecure" and s.tier == t for s in rows)
                for t in ("obvious", "compound", "indirect")
            },
        }
    (out_dir / "catalog.json").write_text(json.dumps(catalog, indent=2) + "\n", encoding="utf-8")
    return specs


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "corpus", help="Corpus output directory")
    args = parser.parse_args()
    specs = write_corpus(args.out)
    insecure = sum(s.label == "insecure" for s in specs)
    print(f"wrote {len(specs)} modules ({insecure} insecure) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
