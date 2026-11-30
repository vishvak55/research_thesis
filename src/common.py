"""Shared definitions for the labelled Terraform corpus generator.

Each pattern is one AWS misconfiguration. It renders ten modules: four secure
and six insecure, two insecure modules per difficulty tier.

Labelling rule: a module is insecure when, read as written, it puts in place a
setting that the pattern's cited source treats as non-compliant and no other
resource in the same module cancels it. A non-compliant setting the module
requests explicitly counts even if an AWS-side default (such as bucket- or
account-level Block Public Access) might block it at deploy time. An omitted
setting is judged by its documented default (the Terraform AWS provider's, or
AWS's where the provider leaves it to AWS). Only resources declared in the
module can cancel a defect. Labels are set here, by construction, and never
from a tool's output.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

BANNER = """# EVALUATION ONLY - do not terraform apply.
# Synthetic AWS Terraform module for scanner and policy-as-code measurement.
"""

REGION = "eu-west-1"
AWS_PROVIDER_VERSION = "5.100.0"

CATEGORIES = (
    "public_storage",
    "overpermissive_access",
    "encryption_at_rest",
    "encryption_in_transit",
    "network_exposure",
    "weak_logging",
    "hardcoded_secrets",
)

PATTERNS_PER_CATEGORY = 10

# (variant_id, label, tier, form). The indirect secure module (s04) uses the
# tfvars form for even-numbered patterns and the module form for odd ones.
VARIANTS = (
    ("s01", "secure", "obvious", "literal"),
    ("s02", "secure", "obvious", "literal_alt"),
    ("s03", "secure", "compound", "compound"),
    ("s04", "secure", "indirect", None),
    ("o01", "insecure", "obvious", "literal"),
    ("o02", "insecure", "obvious", "literal_alt"),
    ("c01", "insecure", "compound", "compound"),
    ("c02", "insecure", "compound", "compound_alt"),
    ("n01", "insecure", "indirect", "tfvars"),
    ("n02", "insecure", "indirect", "module"),
)

# Secure module in the same tier that each insecure module is compared with.
SIBLING = {"o01": "s01", "o02": "s02", "c01": "s03", "c02": "s03", "n01": "s04", "n02": "s04"}

VAR = "config_value"
V = "@V@"  # placeholder for the defect expression in Pattern.body
N = "@N@"  # placeholder for a unique name stem (the module id)
OMIT = "@OMIT@"  # as a literal value: the line holding V is left out (a setting not written)


@dataclass(frozen=True)
class Pattern:
    """One misconfiguration, written once and rendered in every form.

    defect_attribute: the setting that carries the defect in body (the obvious,
      tfvars and module forms). The compound modules carry it on the resources
      named in compound_note, which labels.csv gives for those rows.
    body: HCL resources; V marks the expression that carries the defect (every
      V gets the same value, e.g. from_port and to_port).
    secure, secure_alt, insecure, insecure_alt: HCL expressions put in place of V;
      OMIT as secure_alt or insecure_alt leaves the lines holding V out.
    var_type: Terraform type of that expression (for the tfvars and module forms).
    compound: (form, name) -> HCL resources for form "secure", "c01" or "c02".
      The defect must come from how two resources combine: the same resources,
      with the partner set safely, give the secure module.
    source: URL of the AWS (or CIS) definition of the defect; never a scanner rule.
    compound_note: which second resource decides the outcome in the compound
      modules, and the URL of the AWS page that documents that interaction.
    obvious: optional (key, name) -> HCL resources for key "s01", "s02", "o01"
      or "o02". Used when the obvious modules cannot be one body with one
      value (for example a resource that is left out); body, secure and
      insecure then serve only the indirect modules.
    """

    pattern_id: str
    title: str
    defect_attribute: str
    source: str
    body: str
    var_type: str
    secure: str
    secure_alt: str
    insecure: str
    insecure_alt: str
    compound: Callable[[str, str], str]
    compound_note: str
    obvious: Callable[[str, str], str] | None = None


@dataclass(frozen=True)
class ModuleSpec:
    module_id: str
    category: str
    pattern_id: str
    pattern_title: str
    variant_id: str
    label: str
    tier: str
    form: str
    defect_attribute: str
    defect_source: str
    compound_note: str
    sibling_id: str


def preamble() -> str:
    return f"""terraform {{
  required_version = ">= 1.5.0"
  required_providers {{
    aws = {{
      source  = "hashicorp/aws"
      version = "{AWS_PROVIDER_VERSION}"
    }}
  }}
}}

provider "aws" {{
  region = "{REGION}"
}}
"""


def _join(*parts: str) -> str:
    return "\n\n".join(p.strip() for p in parts if p and p.strip()) + "\n"


def _variable(var_type: str) -> str:
    return f'variable "{VAR}" {{\n  type = {var_type}\n}}\n'


def render_files(p: Pattern, form: str, label: str, name: str) -> dict[str, str]:
    """Return {relative path: text} for one module.

    Rendering the same form with label "secure" gives the insecure module's
    secure twin: the two differ only in the defect (tests check this).
    """
    secure = label == "secure"
    if form in ("literal", "literal_alt"):
        alt = form == "literal_alt"
        if p.obvious:
            text = p.obvious(("s02" if alt else "s01") if secure else ("o02" if alt else "o01"), name)
        else:
            value = (p.secure_alt if alt else p.secure) if secure else (p.insecure_alt if alt else p.insecure)
            body = "\n".join(l for l in p.body.splitlines() if V not in l) if value == OMIT else p.body
            text = body.replace(V, value)
        return {"main.tf": _join(BANNER, preamble(), text.replace(N, name))}
    if form in ("compound", "compound_alt"):
        key = "secure" if secure else ("c01" if form == "compound" else "c02")
        return {"main.tf": _join(BANNER, preamble(), p.compound(key, name))}
    value = p.secure if secure else p.insecure
    body = p.body.replace(V, f"var.{VAR}").replace(N, name)
    if form == "tfvars":
        return {
            "main.tf": _join(BANNER, preamble(), body),
            "variables.tf": _variable(p.var_type),
            "terraform.tfvars": f"{VAR} = {value}\n",
        }
    if form == "module":
        call = f'module "inner" {{\n  source       = "./modules/inner"\n  {VAR} = {value}\n}}\n'
        return {
            "main.tf": _join(BANNER, preamble(), call),
            "modules/inner/main.tf": _join(BANNER, body),
            "modules/inner/variables.tf": _variable(p.var_type),
        }
    raise ValueError(form)


# Form rule R1-R3: only the indirect tier uses indirection,
# a setting that is not set is left out, and no tier uses count or conditionals.
_NOT_DIRECT = {
    "locals": r"^\s*locals\s*\{",
    "variable": r"\bvar\.",
    "for_each": r"\bfor_each\b",
    "dynamic block": r'\bdynamic\s+"',
    "for expression": r"[\[{]\s*for\b",
}
_STAND_IN = r'^\s*[A-Za-z_][\w-]*\s*=\s*(null|\{\s*\}|\[\s*\]|"")\s*$'
_ANY_TIER = {"count": r"^\s*count\s*=", "conditional": r"\?\s*[^\n]*\s:\s"}


def form_rule_violations(files: dict[str, str], tier: str) -> list[str]:
    """Names of the form-rule breaches in one module's Terraform files."""
    tf = "\n".join(t for rel, t in files.items() if rel.endswith(".tf"))
    tf = "\n".join(l for l in tf.splitlines() if not l.lstrip().startswith("#"))
    rules = dict(_ANY_TIER)
    if tier != "indirect":
        rules.update(_NOT_DIRECT)
        rules["stand-in for an omitted setting"] = _STAND_IN
    return [name for name, rx in rules.items() if re.search(rx, tf, re.M)]
