"""Corpus size and label checks (the labels are set by the generator)."""

from __future__ import annotations

import csv
import re
import difflib
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.generate_corpus import (  # noqa: E402
    CATEGORY_PATTERNS,
    build_specs,
    module_files,
    write_corpus,
)
from src.common import CATEGORIES, OMIT, form_rule_violations  # noqa: E402

SPECS = build_specs()


def _changed_lines(a: dict[str, str], b: dict[str, str]) -> list[str]:
    out = []
    for rel in sorted(set(a) | set(b)):
        diff = difflib.unified_diff(a.get(rel, "").splitlines(), b.get(rel, "").splitlines(), lineterm="")
        out += [d for d in diff if d[:1] in "+-" and d[:3] not in ("+++", "---")]
    return out


def test_counts():
    assert len(SPECS) == 700
    for cat in CATEGORIES:
        rows = [s for s in SPECS if s.category == cat]
        assert len(rows) == 100
        assert sum(s.label == "insecure" for s in rows) == 60
        tiers = Counter(s.tier for s in rows if s.label == "insecure")
        assert tiers == {"obvious": 20, "compound": 20, "indirect": 20}


def test_unique_ids_and_siblings():
    by_id = {s.module_id: s for s in SPECS}
    assert len(by_id) == len(SPECS)
    for s in SPECS:
        sib = by_id[s.sibling_id]
        assert sib.label == "secure" and sib.pattern_id == s.pattern_id and sib.tier == s.tier


def test_every_pattern_cites_a_source():
    for patterns in CATEGORY_PATTERNS.values():
        for p in patterns:
            assert p.source.startswith("https://"), p.pattern_id
            assert "https://" in p.compound_note, p.pattern_id
            assert "@V@" in p.body, p.pattern_id
            assert len({p.secure, p.insecure}) == 2 and OMIT not in (p.secure, p.insecure), p.pattern_id
            if p.obvious is None:
                assert len({p.secure, p.secure_alt, p.insecure, p.insecure_alt}) == 4, p.pattern_id


def test_insecure_differs_from_secure_twin_only_in_the_defect():
    """Each insecure module and its secure twin (same form, secure value) differ,
    and only in a few lines: the defect expression, or the compound partner."""
    for s in SPECS:
        if s.label != "insecure":
            continue
        changed = _changed_lines(module_files(s), module_files(s, "secure"))
        p = next(x for ps in CATEGORY_PATTERNS.values() for x in ps if x.pattern_id == s.pattern_id)
        limit = 12 if s.tier == "compound" or (s.tier == "obvious" and p.obvious) else 2
        assert 0 < len(changed) <= limit, (s.module_id, changed)


def test_form_rule():
    """Form rule R1-R3: only the indirect tier uses indirection, an omitted
    setting is left out, and no module uses count or a conditional expression."""
    bad = {s.module_id: v for s in SPECS if (v := form_rule_violations(module_files(s), s.tier))}
    assert not bad, bad


def test_no_duplicate_modules():
    seen = {}
    for s in SPECS:
        text = "".join(module_files(s).values()).replace(s.module_id, "X")
        assert text not in seen, (s.module_id, seen.get(text))
        seen[text] = s.module_id


def test_no_label_or_variant_words_in_terraform():
    for s in SPECS:
        blob = "".join(module_files(s).values()).lower().replace(s.module_id, "")
        for word in ("insecure", "secure twin", "label", "compound", "obvious", "defect"):
            assert not re.search(rf"\b{word}\b", blob), (s.module_id, word)  # release_label is fine


def test_written_corpus(tmp_path):
    write_corpus(tmp_path)
    with (tmp_path / "labels.csv").open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 700
    for row in rows:
        d = tmp_path / row["rel_dir"]
        assert (d / "main.tf").is_file() and (d / "EVALUATION_ONLY.txt").is_file()
        assert "do not terraform apply" in (d / "main.tf").read_text().lower()


def test_hcl_singleton_unwrap():
    from src.io_util import flatten_hcl_obj

    raw = {"resource": [{"aws_s3_bucket_acl": {"this": {"acl": ["public-read"], "block_public_acls": [False]}}}]}
    out = flatten_hcl_obj(raw)
    assert out["resource"]["aws_s3_bucket_acl"]["this"]["acl"] == "public-read"
    assert out["resource"]["aws_s3_bucket_acl"]["this"]["block_public_acls"] is False


def test_hcl_quoted_keys_from_python_hcl2_v8():
    from src.io_util import flatten_hcl_obj

    raw = {"resource": {'"aws_s3_bucket_acl"': {'"this"': {"acl": '"public-read"', "block_public_acls": False, "__is_block__": True}}}}
    node = flatten_hcl_obj(raw)["resource"]["aws_s3_bucket_acl"]["this"]
    assert node["acl"] == "public-read" and node["block_public_acls"] is False and "__is_block__" not in node


def test_hcl_repeated_blocks_and_lists_are_kept():
    from src.io_util import flatten_hcl_obj

    raw = {"resource": [{"aws_security_group": {"web": {
        "ingress": [{"from_port": [22], "cidr_blocks": [["0.0.0.0/0"]]},
                    {"from_port": [443], "cidr_blocks": [["10.0.0.0/8"]]}],
        "__start_line__": 1, "__end_line__": 9}}}]}
    ingress = flatten_hcl_obj(raw)["resource"]["aws_security_group"]["web"]["ingress"]
    assert [b["from_port"] for b in ingress] == [22, 443]  # neither block lost
    assert ingress[0]["cidr_blocks"] == ["0.0.0.0/0"]  # a list stays a list
