"""Load corpus labels and flatten HCL for OPA."""

from __future__ import annotations

import ast
import csv
import json
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus"
MAPPINGS = ROOT / "mappings"
POLICIES = ROOT / "policies" / "rego"
RESULTS = ROOT / "results"


def load_labels(path: Path | None = None) -> list[dict[str, str]]:
    labels_path = path or (CORPUS / "labels.csv")
    with labels_path.open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def load_id_map(name: str) -> dict[str, set[str]]:
    raw = json.loads((MAPPINGS / name).read_text(encoding="utf-8"))
    return {k: set(v) for k, v in raw.items() if not k.startswith("_")}


def module_dir(row: dict[str, str]) -> Path:
    return CORPUS / row["category"] / row["module_id"]


_META_KEYS = {"__start_line__", "__end_line__", "__is_block__"}


def _strip_quotes(value: Any) -> Any:
    """python-hcl2 ≥7 may leave JSON-style quotes on identifiers/literals."""
    if isinstance(value, str) and len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        value = value[1:-1]
    return _jsonencode_as_json(value)


def _jsonencode_as_json(value: Any) -> Any:
    """python-hcl2 renders jsonencode({...}) with a Python literal inside; rewrite it as JSON
    so text with apostrophes survives (the Rego helper also accepts the old form)."""
    if isinstance(value, str) and value.startswith("${jsonencode(") and value.endswith(")}"):
        try:
            return "${jsonencode(" + json.dumps(ast.literal_eval(value[13:-2])) + ")}"
        except (ValueError, SyntaxError):
            return value
    return value


_LABELLED = {"resource": 2, "data": 2, "module": 1, "variable": 1, "output": 1, "provider": 1}


def flatten_hcl_obj(node: Any) -> Any:
    """Turn python-hcl2 output into plain JSON for Rego.

    python-hcl2 wraps every attribute value in a one-element list
    (acl = ["public-read"], cidr_blocks = [["0.0.0.0/0"]]); exactly one level is
    removed, so real lists stay lists. A nested block is a dict whose values are
    wrapped; a map attribute (tags = {...}) is a dict whose values are not.
    Repeated blocks (two ingress or statement blocks) stay a list, in order;
    a single block becomes an object. Top-level resource/data/module/... lists
    are merged into objects keyed by type and name. Quotes that newer
    python-hcl2 releases leave on keys and literals are stripped.
    """
    if not isinstance(node, dict):
        return node
    out: dict[str, Any] = {}
    for key, val in node.items():
        if key in _META_KEYS:
            continue
        key = _strip_quotes(key)
        items = val if isinstance(val, list) else [val]
        depth = _LABELLED.get(key)
        if depth is not None or key in ("locals", "terraform"):
            merged: dict[str, Any] = {}
            for item in items:
                merged = _merge(merged, _labelled(item, depth or 0))
            out[key] = merged
        else:
            out[key] = _value(val)
    return out


def _labelled(node: Any, depth: int) -> Any:
    """Descend `depth` label levels (type, name), then flatten the block body."""
    if depth == 0:
        return _body(node)
    return {_strip_quotes(k): _labelled(v, depth - 1) for k, v in node.items() if k not in _META_KEYS}


def _is_block(d: dict) -> bool:
    vals = [v for k, v in d.items() if k not in _META_KEYS]
    return bool(vals) and all(isinstance(v, list) for v in vals) or bool(d.get("__is_block__"))


def _body(d: Any) -> Any:
    if not isinstance(d, dict):
        return _value(d)
    out = {}
    for k, v in d.items():
        if k in _META_KEYS:
            continue
        if k == "dynamic":  # dynamic "label" { ... }: one label level, then a block body
            out[k] = {}
            for item in v if isinstance(v, list) else [v]:
                for label, blk in item.items():
                    out[k][_strip_quotes(label)] = _body(blk)
        else:
            out[_strip_quotes(k)] = _value(v)
    return out


def _value(v: Any) -> Any:
    """An attribute or nested-block value inside a block body."""
    if isinstance(v, list):
        if len(v) >= 2 and all(isinstance(x, dict) for x in v):
            return [_body(x) for x in v]  # repeated blocks, kept in order
        if len(v) == 1:
            inner = v[0]
            if isinstance(inner, dict):
                return _body(inner) if _is_block(inner) else _plain(inner)
            return _plain(inner)
        return [_plain(x) for x in v]
    if isinstance(v, dict):
        return _body(v) if _is_block(v) else _plain(v)
    return _strip_quotes(v)


def _plain(v: Any) -> Any:
    """A literal value: no wrapping to remove."""
    if isinstance(v, dict):
        return {_strip_quotes(k): _plain(x) for k, x in v.items() if k not in _META_KEYS}
    if isinstance(v, list):
        return [_plain(x) for x in v]
    return _strip_quotes(v)


def _merge(left: Any, right: Any) -> Any:
    if left is None:
        return right
    if isinstance(left, dict) and isinstance(right, dict):
        out = dict(left)
        for k, v in right.items():
            out[k] = _merge(out.get(k), v)
        return out
    if isinstance(left, list) and isinstance(right, list):
        return left + right
    return right


def parse_tf_file(path: Path) -> dict[str, Any]:
    import hcl2

    with path.open(encoding="utf-8") as fh:
        raw = hcl2.load(fh)
    return flatten_hcl_obj(raw)


def resolve_vars(node: Any, values: dict[str, Any]) -> Any:
    """Put the variables-file values in place of var.NAME references, as Terraform would.

    A whole-string reference ("${var.x}", "${var.x[0]}") becomes the value itself; a
    reference inside a larger expression or jsonencode text becomes its JSON literal,
    which is how the same value looks when it is written in the code directly.
    """
    if isinstance(node, dict):
        return {k: resolve_vars(v, values) for k, v in node.items()}
    if isinstance(node, list):
        return [resolve_vars(v, values) for v in node]
    if not isinstance(node, str) or "var." not in node:
        return node
    for name, value in values.items():
        whole = re.fullmatch(r"\$\{var\.%s(?:\[(\d+)\])?\}" % re.escape(name), node)
        if whole:
            return value[int(whole.group(1))] if whole.group(1) is not None else value
        lit = json.dumps(value)
        node = node.replace('"${var.%s}"' % name, lit)        # quoted value inside jsonencode text
        node = node.replace("${var.%s}" % name, value if isinstance(value, str) else lit)
        node = re.sub(r"\bvar\.%s\b" % re.escape(name), lambda _: lit, node)  # inside a function call
    return node


def opa_input_for_module(row: dict[str, str], with_tfvars: bool = False) -> dict[str, Any]:
    """Merge every .tf file in the module, child modules included.

    By default the OPA check is given the HCL source only: terraform.tfvars is not read
    and variables stay unresolved, as in a source-level policy check. With with_tfvars,
    the values in terraform.tfvars replace the var references before the same policies run.
    """
    parsed: dict[str, Any] = {}
    for tf_path in sorted(module_dir(row).rglob("*.tf")):
        parsed = _merge(parsed, parse_tf_file(tf_path))
    tfvars = module_dir(row) / "terraform.tfvars"
    if with_tfvars and tfvars.exists():
        parsed = resolve_vars(parsed, parse_tf_file(tfvars))
    parsed["_module_id"] = row["module_id"]
    parsed["_category"] = row["category"]
    return parsed
