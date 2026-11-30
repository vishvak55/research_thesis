"""OPA helpers compile; category packages are loadable; fixed stage-rule faults stay fixed."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
POLICIES = ROOT / "policies" / "rego"


def test_rego_files_present():
    names = {p.name for p in POLICIES.glob("*.rego")}
    assert names >= {
        "helpers.rego",
        "public_storage.rego",
        "overpermissive_access.rego",
        "encryption_at_rest.rego",
        "encryption_in_transit.rego",
        "network_exposure.rego",
        "weak_logging.rego",
        "hardcoded_secrets.rego",
    }


@pytest.mark.skipif(shutil.which("opa") is None and not (Path.home() / ".local/bin/opa").exists(), reason="opa missing")
def test_opa_check_policies():
    opa = shutil.which("opa") or str(Path.home() / ".local/bin/opa")
    proc = subprocess.run(
        [opa, "check", str(POLICIES)], capture_output=True, text=True
    )
    assert proc.returncode == 0, proc.stderr


@pytest.mark.skipif(shutil.which("opa") is None and not (Path.home() / ".local/bin/opa").exists(), reason="opa missing")
def test_opa_denies_literal_public_acl(tmp_path):
    opa = shutil.which("opa") or str(Path.home() / ".local/bin/opa")
    inp = {
        "resource": {
            "aws_s3_bucket_acl": {"this": {"acl": "public-read"}},
            "aws_s3_bucket_public_access_block": {
                "this": {
                    "block_public_acls": False,
                    "restrict_public_buckets": False,
                }
            },
        }
    }
    ip = tmp_path / "in.json"
    ip.write_text(json.dumps(inp), encoding="utf-8")
    proc = subprocess.run(
        [
            opa,
            "eval",
            "--format",
            "json",
            "-d",
            str(POLICIES),
            "-i",
            str(ip),
            "data.terraform.public_storage.deny",
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    value = data["result"][0]["expressions"][0]["value"]
    assert value


@pytest.mark.skipif(shutil.which("opa") is None and not (Path.home() / ".local/bin/opa").exists(), reason="opa missing")
@pytest.mark.parametrize(
    "value, public",
    [("*", True), ("vpc-*", True), ("arn:aws:s3:::*", True), ("$${aws:PrincipalAccount}", True),
     ("vpc-0a1b2c3d", False), ("123456789012", False), ("${aws_s3_bucket.src.arn}", False)],
)
def test_condition_with_wildcard_or_policy_variable_does_not_restrict(tmp_path, value, public):
    opa = shutil.which("opa") or str(Path.home() / ".local/bin/opa")
    st = {"effect": "Allow", "principals": ["*"], "cond_unknown": False,
          "conditions": [{"op": "StringLike", "key": "aws:sourcevpc", "values": [value]}]}
    ip = tmp_path / "in.json"
    ip.write_text(json.dumps({"st": st}), encoding="utf-8")
    proc = subprocess.run(
        [opa, "eval", "--format", "json", "-d", str(POLICIES), "-i", str(ip),
         "data.terraform.helpers.public_statement(input.st)"],
        capture_output=True, text=True,
    )
    assert proc.returncode == 0, proc.stderr
    assert bool(json.loads(proc.stdout).get("result")) is public


def test_checklist_rule_fixes():
    import sys

    sys.path.insert(0, str(ROOT))
    from scripts.run_checklist import _FILE_END, apply_checklist

    oa = "overpermissive_access"
    trust = 'Statement = [{\n Effect = "Allow"\n Principal = { AWS = ["arn:aws:iam::1:root", "*"] }\n Action = "sts:AssumeRole"\n}]'
    assert apply_checklist(trust, oa)  # "*" not first in the AWS list
    assert apply_checklist('resource "aws_db_instance" "x" {\n storage_encrypted = "false"\n}', "encryption_at_rest")
    assert not apply_checklist('module "m" {\n source = "./m"\n v = "s3:*"\n}', oa)  # not a policy statement
    sg = 'resource "aws_security_group_rule" "x" {\n type = "ingress"\n cidr_blocks = var.c\n}\n'
    assert not apply_checklist(sg + f"\n{_FILE_END}\n" + 'c = ["0.0.0.0/0"]\n', "network_exposure")


@pytest.mark.skipif(shutil.which("opa") is None and not (Path.home() / ".local/bin/opa").exists(), reason="opa missing")
@pytest.mark.parametrize("pkg,inp,expect", [
    # absent logging_level is the AWS default OFF
    ("weak_logging", {"aws_api_gateway_method_settings": {"m": {"settings": [{"metrics_enabled": True}]}}}, True),
    ("weak_logging", {"aws_api_gateway_method_settings": {"m": {"settings": [{"logging_level": "INFO"}]}}}, False),
    # credential passed as a flag; a flag naming a store is not a credential
    ("hardcoded_secrets", {"aws_instance": {"i": {"user_data": "start --db-password 'Kp9#vTq2!Lm4'"}}}, True),
    ("hardcoded_secrets", {"aws_instance": {"i": {"user_data": "start --db-secret-id orders/db"}}}, False),
    # Lambda.1: source_arn alone does not limit the account; S3 needs source_account
    ("overpermissive_access", {"aws_lambda_permission": {"p": {"principal": "*", "source_arn": "arn:aws:s3:::b"}}}, True),
    ("overpermissive_access", {"aws_lambda_permission": {"p": {"principal": "s3.amazonaws.com", "source_arn": "arn:aws:s3:::b"}}}, True),
    ("overpermissive_access", {"aws_lambda_permission": {"p": {"principal": "s3.amazonaws.com", "source_account": "123456789012"}}}, False),
])
def test_fixed_rego_faults(tmp_path, pkg, inp, expect):
    opa = shutil.which("opa") or str(Path.home() / ".local/bin/opa")
    ip = tmp_path / "in.json"
    ip.write_text(json.dumps({"resource": inp}), encoding="utf-8")
    out = subprocess.run([opa, "eval", "--format", "json", "-d", str(POLICIES), "-i", str(ip),
                          f"count(data.terraform.{pkg}.deny) > 0"], capture_output=True, text=True, check=True)
    assert json.loads(out.stdout)["result"][0]["expressions"][0]["value"] is expect


def test_jsonencode_body_becomes_json_even_with_apostrophes():
    from src.io_util import _jsonencode_as_json
    v = _jsonencode_as_json("${jsonencode({'Sid': \"it's\", 'Effect': 'Allow', 'Flag': True})}")
    assert json.loads(v[13:-2]) == {"Sid": "it's", "Effect": "Allow", "Flag": True}
    assert _jsonencode_as_json("${jsonencode(local.policy)}") == "${jsonencode(local.policy)}"  # not a literal: kept


@pytest.mark.skipif(shutil.which("opa") is None and not (Path.home() / ".local/bin/opa").exists(), reason="opa missing")
def test_gate_blocks_denied_module_and_allows_clean_one():
    from scripts.run_opa import gate_module
    opa = shutil.which("opa") or str(Path.home() / ".local/bin/opa")
    public = {"resource": {"aws_s3_bucket_acl": {"this": {"acl": "public-read"}}}}
    private = {"resource": {"aws_s3_bucket_acl": {"this": {"acl": "private"}}}}
    assert gate_module(opa, "public_storage", public) is True
    assert gate_module(opa, "public_storage", private) is False


def test_variables_file_values_replace_var_references():
    from src.io_util import resolve_vars

    values = {"config_value": ["0.0.0.0/0"]}
    assert resolve_vars({"cidr_blocks": "${var.config_value}"}, values) == {"cidr_blocks": ["0.0.0.0/0"]}
    assert resolve_vars("${var.config_value[0]}", values) == "0.0.0.0/0"
    body = '${jsonencode({"Principal": "${var.config_value}"})}'
    assert resolve_vars(body, {"config_value": "*"}) == '${jsonencode({"Principal": "*"})}'
    assert resolve_vars("${base64encode(var.config_value)}", {"config_value": "x"}) == '${base64encode("x")}'
    assert resolve_vars("${aws_s3_bucket.this.id}", values) == "${aws_s3_bucket.this.id}"
