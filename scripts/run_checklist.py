#!/usr/bin/env python3
"""Scripted checklist stage.

The rules are derived only from the CIS Amazon Web Services Foundations
Benchmark v7.0.0 (a licensed PDF, kept outside the artefact).
Each CIS recommendation was first judged on whether it can be checked by
reading the Terraform files of one module; each included recommendation was
then mapped to one misconfiguration category. The selection, the reasons for
every exclusion and the mapping are in mappings/cis_checklist_selection.csv.
Every rule name starts with its CIS recommendation ID.

The stage represents a diligent reviewer who applies that standard, line by
line, to the .tf and .tfvars files as written. A rule flags a non-compliant
setting as CIS defines it. Where CIS states that the default is non-compliant,
leaving the setting out of a resource is also flagged; where the default is
compliant, leaving it out is not.

Only literal values written in the files are matched. Variables and references
are not resolved: a value passed through var.*, a tfvars file, a local or a
child-module input is not followed, so a misconfiguration written that way is
not flagged (a known limitation of this stage). Only the rules mapped to the
module's own labelled category are applied. Whole-line comments (# and //)
are ignored.
"""

from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.io_util import CORPUS, RESULTS, load_labels  # noqa: E402

# main() puts _FILE_END between the files of a module.
_FILE_END = "\x00"
_COMMENT = re.compile(r"^[ \t]*(?:#|//).*$", re.MULTILINE)


# --- small HCL text helpers ---------------------------------------------------

def _close(text: str, i: int) -> int:
    """Index of the brace that closes the one at text[i] (or end of text)."""
    depth = 0
    for j in range(i, len(text)):
        c = text[j]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return j
        elif c == _FILE_END:
            return j
    return len(text)


def _bodies(text: str, head: str) -> list[str]:
    """Bodies of every block whose header matches `head` (ending just before `{`)."""
    out = []
    for m in re.finditer(head + r"\s*\{", text):
        i = m.end() - 1
        out.append(text[i + 1:_close(text, i)])
    return out


def _res(text: str, rtype: str) -> list[str]:
    """Bodies of `resource "rtype" "name" {}` blocks (rtype may be an alternation)."""
    return _bodies(text, r'resource\s+"(?:' + rtype + r')"\s+"[^"]+"')


def _named(text: str, rtype: str) -> list[tuple[str, str]]:
    """(name, body) of every resource of type rtype."""
    out = []
    for m in re.finditer(r'resource\s+"' + rtype + r'"\s+"([^"]+)"\s*\{', text):
        i = m.end() - 1
        out.append((m.group(1), text[i + 1:_close(text, i)]))
    return out


def _blocks(body: str, name: str) -> list[str]:
    """Nested blocks `name {}` inside a body."""
    return _bodies(body, r"(?<![\w.])" + name)


def _top(body: str) -> str:
    """The body with every nested {} group removed (its own attributes only)."""
    out, depth = [], 0
    for c in body:
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        elif depth == 0:
            out.append(c)
    return "".join(out)


def _raw(body: str, name: str) -> str | None:
    """Raw value of a top-level attribute, quotes kept (None if absent)."""
    m = re.search(r"(?m)^\s*" + name + r"\s*=\s*(.+?)\s*$", _top(body))
    return m.group(1) if m else None


def _attr(body: str, name: str) -> str | None:
    """Value of a top-level attribute with quotes removed (None if absent)."""
    v = _raw(body, name)
    return v.strip('"') if v is not None else None


def _is(value: str | None, *literals: str) -> bool:
    return value is not None and value.lower() in literals


def _unset_or(body: str, name: str, *bad: str) -> bool:
    """Attribute left out (CIS default non-compliant) or set to a bad literal."""
    v = _attr(body, name)
    return v is None or _is(v, *bad)


def _int(value: str | None) -> int | None:
    return int(value) if value is not None and re.fullmatch(r"-?\d+", value) else None


def _groups(text: str) -> list[str]:
    """Content of every balanced {} group, at every nesting level."""
    out, stack = [], []
    for i, c in enumerate(text):
        if c == "{":
            stack.append(i)
        elif c == "}" and stack:
            out.append(text[stack.pop() + 1:i])
        elif c == _FILE_END:
            stack.clear()
    return out


# --- policy statements (jsonencode, heredoc JSON, aws_iam_policy_document) ---

_ACTION_KEY = re.compile(r'(?<![A-Za-z])"?Action"?\s*[=:]|(?<![a-z_])actions\s*=')
_DENY = re.compile(r'(?<![A-Za-z])"?[Ee]ffect"?\s*[=:]\s*"Deny"')
_STAR_LIST = r'\s*[=:]\s*(?:"\*(?::\*)?"|\[[^\]]*"\*(?::\*)?")'
_ANY_ACTION = re.compile(r'(?<![A-Za-z])"?Action"?' + _STAR_LIST + r'|(?<![a-z_])actions' + _STAR_LIST)
_ANY_RESOURCE = re.compile(r'(?<![A-Za-z])"?Resource"?' + _STAR_LIST + r'|(?<![a-z_])resources' + _STAR_LIST)
_ANY_PRINCIPAL = re.compile(
    r'(?<![A-Za-z])"?Principal"?\s*[=:]\s*"\*"'
    r'|(?<![A-Za-z])"?Principal"?\s*[=:]\s*\{[^{}]*"?AWS"?\s*[=:]\s*(?:"\*"|\[[^\]]*"\*")'
    r'|(?<![a-z_])principals\s*\{[^{}]*identifiers\s*=\s*\[[^\]]*"\*"'
)
# CIS 2.21 audit step 4: conditions that limit access to trusted identities,
# accounts, services or network boundaries.
_RESTRICTIVE_KEY = re.compile(
    r"aws:(?:Source(?:Arn|Account|OrgID|OrgPaths|Vpce?|Ip)|Principal(?:Arn|Account|OrgID|OrgPaths|ServiceName))"
    r"|kms:(?:CallerAccount|ViaService)",
    re.IGNORECASE,
)


def _allow_statements(text: str) -> list[str]:
    """Allow statements: groups with an Action key at their own level and no Deny."""
    return [g for g in _groups(text) if _ACTION_KEY.search(_top(g)) and not _DENY.search(_top(g))]


def cis_2_14_star_star(text: str) -> bool:
    return any(_ANY_ACTION.search(_top(g)) and _ANY_RESOURCE.search(_top(g)) for g in _allow_statements(text))


def cis_2_21_principal_star(text: str) -> bool:
    return any(_ANY_PRINCIPAL.search(g) and not _RESTRICTIVE_KEY.search(g) for g in _allow_statements(text))


def cis_2_21_lambda(text: str) -> bool:
    return any(
        _is(_attr(b, "principal"), "*")
        and not any(_attr(b, k) is not None for k in ("source_arn", "source_account", "principal_org_id"))
        for b in _res(text, "aws_lambda_permission")
    )


def cis_3_1_1_no_https_deny(text: str) -> bool:
    if not _res(text, "aws_s3_bucket"):
        return False
    for g in _groups(text):
        if _DENY.search(_top(g)) and (
            re.search(r"aws:SecureTransport[^{}]*?false", g, re.IGNORECASE)
            or "s3:TlsVersion" in g
        ):
            return False
    return True


# --- IAM ---------------------------------------------------------------------

def cis_2_8(text: str) -> bool:
    for b in _res(text, "aws_iam_account_password_policy"):
        v = _attr(b, "minimum_password_length")
        if v is None or (_int(v) is not None and _int(v) < 14):
            return True
    return False


def cis_2_9(text: str) -> bool:
    for b in _res(text, "aws_iam_account_password_policy"):
        v = _attr(b, "password_reuse_prevention")
        if v is None or (_int(v) is not None and _int(v) < 24):
            return True
    return False


def cis_2_13(text: str) -> bool:
    if _res(text, "aws_iam_user_policy|aws_iam_user_policy_attachment"):
        return True
    return any(re.search(r'\[\s*[^\]\s]', _attr(b, "users") or "") for b in _res(text, "aws_iam_policy_attachment"))


def cis_2_16(text: str) -> bool:
    return any(_attr(b, "iam_instance_profile") is None for b in _res(text, "aws_instance"))


# --- storage -----------------------------------------------------------------

def cis_3_1_2(text: str) -> bool:
    for b in _res(text, "aws_s3_bucket_versioning"):
        if any(_is(_attr(v, "mfa_delete"), "disabled") for v in _blocks(b, "versioning_configuration")):
            return True
    return any(_is(_attr(v, "mfa_delete"), "false") for b in _res(text, "aws_s3_bucket") for v in _blocks(b, "versioning"))


_BPA = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")


def cis_3_1_4(text: str) -> bool:
    return any(
        _unset_or(b, k, "false")
        for b in _res(text, "aws_s3_bucket_public_access_block|aws_s3_account_public_access_block")
        for k in _BPA
    )


def _inherits_encryption(b: str) -> bool:
    # A replica or a restore takes its encryption from the source, which the files do not show.
    return any(_attr(b, k) is not None for k in ("replicate_source_db", "snapshot_identifier"))


def cis_3_2_1(text: str) -> bool:
    return any(
        _unset_or(b, "storage_encrypted", "false") and not _inherits_encryption(b)
        for b in _res(text, "aws_db_instance|aws_rds_cluster")
    )


def cis_3_2_2(text: str) -> bool:
    return any(_is(_attr(b, "auto_minor_version_upgrade"), "false") for b in _res(text, "aws_db_instance|aws_rds_cluster_instance"))


def cis_3_2_3(text: str) -> bool:
    return any(_is(_attr(b, "publicly_accessible"), "true") for b in _res(text, "aws_db_instance|aws_rds_cluster_instance"))


def cis_3_2_4(text: str) -> bool:
    return any(_unset_or(b, "multi_az", "false") for b in _res(text, "aws_db_instance"))


def cis_3_3_1(text: str) -> bool:
    return any(_unset_or(b, "encrypted", "false") for b in _res(text, "aws_efs_file_system"))


# --- logging -----------------------------------------------------------------

def _trails(text: str) -> list[str]:
    return _res(text, "aws_cloudtrail")


def cis_4_1_multi_region(text: str) -> bool:
    return any(_unset_or(b, "is_multi_region_trail", "false") for b in _trails(text))


def cis_4_1_logging_off(text: str) -> bool:
    return any(_is(_attr(b, "enable_logging"), "false") for b in _trails(text))


def _all_management(trail: str) -> bool:
    adv = _blocks(trail, "advanced_event_selector")
    if adv:
        return any('"Management"' in a and not re.search(r'field\s*=\s*"readOnly"', a) for a in adv)
    sels = _blocks(trail, "event_selector")
    if not sels:
        return True  # no selector: CloudTrail logs all read and write management events
    return any(
        not _is(_attr(s, "include_management_events"), "false") and _attr(s, "read_write_type") in (None, "All")
        for s in sels
    )


def cis_4_1_management(text: str) -> bool:
    return any(not _all_management(b) for b in _trails(text))


def cis_4_2(text: str) -> bool:
    return any(_unset_or(b, "enable_log_file_validation", "false") for b in _trails(text))


def cis_4_3_all_supported(text: str) -> bool:
    return any(
        _is(_attr(g, "all_supported"), "false")
        for b in _res(text, "aws_config_configuration_recorder")
        for g in _blocks(b, "recording_group")
    )


def cis_4_3_disabled(text: str) -> bool:
    return any(_is(_attr(b, "is_enabled"), "false") for b in _res(text, "aws_config_configuration_recorder_status"))


def cis_4_4(text: str) -> bool:
    buckets = dict(_named(text, "aws_s3_bucket"))
    logged = " ".join(_attr(b, "bucket") or "" for b in _res(text, "aws_s3_bucket_logging"))
    for t in _trails(text):
        m = re.match(r"aws_s3_bucket\.([\w-]+)\.", _attr(t, "s3_bucket_name") or "")
        if not m or m.group(1) not in buckets:
            continue  # trail bucket not defined in this module: cannot be checked here
        name = m.group(1)
        if not _blocks(buckets[name], "logging") and not re.search(r"aws_s3_bucket\." + name + r"\.", logged):
            return True
    return False


def cis_4_5(text: str) -> bool:
    return any(_attr(b, "kms_key_id") is None for b in _trails(text))


def cis_4_6(text: str) -> bool:
    return any(
        _attr(b, "customer_master_key_spec") in (None, "SYMMETRIC_DEFAULT")
        and _unset_or(b, "enable_key_rotation", "false")
        for b in _res(text, "aws_kms_key")
    )


def cis_4_7(text: str) -> bool:
    # CIS 4.7 asks for flow logs that capture packet "Rejects": traffic_type REJECT or ALL.
    flowed = " ".join(
        _attr(b, "vpc_id") or "" for b in _res(text, "aws_flow_log")
        if (_attr(b, "traffic_type") or "").strip('"').upper() in ("REJECT", "ALL")
    )
    return any(not re.search(r"aws_vpc\." + n + r"\.", flowed) for n, _ in _named(text, "aws_vpc"))


def _logs_s3_objects(trail: str, mode: str) -> bool:
    """mode 'write' or 'read': the trail logs that kind of S3 object-level event."""
    skip = "ReadOnly" if mode == "write" else "WriteOnly"
    for s in _blocks(trail, "event_selector"):
        if _attr(s, "read_write_type") != skip and any(
            _is(_attr(d, "type"), "aws::s3::object") for d in _blocks(s, "data_resource")
        ):
            return True
    adv_skip = '"true"' if mode == "write" else '"false"'
    for a in _blocks(trail, "advanced_event_selector"):
        if '"AWS::S3::Object"' in a and not re.search(
            r'field\s*=\s*"readOnly"[^{}]*equals\s*=\s*\[\s*' + adv_skip, a
        ):
            return True
    return False


def cis_4_8(text: str) -> bool:
    return any(not _logs_s3_objects(b, "write") for b in _trails(text))


def cis_4_9(text: str) -> bool:
    return any(not _logs_s3_objects(b, "read") for b in _trails(text))


def cis_4_10_cloudfront(text: str) -> bool:
    if re.search(r'resource\s+"aws_cloudwatch_log_delivery_source"\s', text):
        return False  # standard logging v2 is configured outside the distribution block
    return any(not _blocks(b, "logging_config") for b in _res(text, "aws_cloudfront_distribution"))


def cis_4_10_lb(text: str) -> bool:
    for b in _res(text, "aws_lb|aws_alb"):
        if _is(_attr(b, "load_balancer_type"), "gateway"):
            continue
        logs = _blocks(b, "access_logs")
        if not logs or all(_unset_or(a, "enabled", "false") for a in logs):  # provider default: false
            return True
    for b in _res(text, "aws_elb"):
        logs = _blocks(b, "access_logs")
        if not logs or all(_is(_attr(a, "enabled"), "false") for a in logs):  # provider default: true
            return True
    return False


def cis_4_10_api(text: str) -> bool:
    return any(not _blocks(b, "access_log_settings") for b in _res(text, "aws_api_gateway_stage|aws_apigatewayv2_stage"))


# --- networking --------------------------------------------------------------

_ADMIN_PORTS = (22, 3389)


def _cidrs(*values: str | None) -> set[str]:
    return set(re.findall(r'"((?:0\.0\.0\.0|::)/0)"', " ".join(v or "" for v in values)))


def _covers(rule: dict, port: int) -> bool:
    if rule["proto"] in ("-1", "all"):
        return True
    lo, hi = _int(rule["from"]), _int(rule["to"])
    return lo is not None and hi is not None and lo <= port <= hi


def _sg_ingress(text: str) -> list[dict]:
    """Every security-group ingress rule written in the module."""
    rules = []

    def add(b: str, proto_key: str, cidr_keys: tuple[str, ...]) -> None:
        rules.append({
            "proto": (_attr(b, proto_key) or "").lower(),
            "from": _attr(b, "from_port"),
            "to": _attr(b, "to_port"),
            "cidrs": _cidrs(*(_raw(b, k) for k in cidr_keys)),
        })

    for sg in _res(text, "aws_security_group|aws_default_security_group"):
        for ing in _blocks(sg, "ingress"):
            add(ing, "protocol", ("cidr_blocks", "ipv6_cidr_blocks"))
    for b in _res(text, "aws_security_group_rule"):
        if _is(_attr(b, "type"), "ingress"):
            add(b, "protocol", ("cidr_blocks", "ipv6_cidr_blocks"))
    for b in _res(text, "aws_vpc_security_group_ingress_rule"):
        add(b, "ip_protocol", ("cidr_ipv4", "cidr_ipv6"))
    return rules


_TCP_UDP_ALL = ("tcp", "udp", "6", "17", "-1", "all")


def _sg_open(text: str, cidr: str, ports: tuple[int, ...], protos: tuple[str, ...] | None) -> bool:
    return any(
        cidr in r["cidrs"] and (protos is None or r["proto"] in protos) and any(_covers(r, p) for p in ports)
        for r in _sg_ingress(text)
    )


def cis_6_1_2(text: str) -> bool:
    return _sg_open(text, "0.0.0.0/0", (445,), None) or _sg_open(text, "::/0", (445,), None)


def cis_6_3(text: str) -> bool:
    return _sg_open(text, "0.0.0.0/0", _ADMIN_PORTS, _TCP_UDP_ALL)


def cis_6_4(text: str) -> bool:
    return _sg_open(text, "::/0", _ADMIN_PORTS, _TCP_UDP_ALL)


def _nacl_rules(b: str, action_key: str, number_key: str) -> dict:
    n = _int(_attr(b, number_key))
    return {
        "proto": (_attr(b, "protocol") or "").lower(),
        "from": _attr(b, "from_port"),
        "to": _attr(b, "to_port"),
        "cidr": _attr(b, "cidr_block"),
        "action": (_attr(b, action_key) or "").lower(),
        "no": n if n is not None else 1 << 30,
    }


def _nacl_allows_admin(rules: list[dict]) -> bool:
    """CIS 6.2: the first matching rule (lowest number) from 0.0.0.0/0 decides."""
    for port in _ADMIN_PORTS:
        hits = sorted(
            (r for r in rules if r["cidr"] == "0.0.0.0/0" and r["proto"] in _TCP_UDP_ALL and _covers(r, port)),
            key=lambda r: r["no"],
        )
        if hits and hits[0]["action"] == "allow":
            return True
    return False


def cis_6_2(text: str) -> bool:
    for acl in _res(text, "aws_network_acl|aws_default_network_acl"):
        if _nacl_allows_admin([_nacl_rules(i, "action", "rule_no") for i in _blocks(acl, "ingress")]):
            return True
    standalone = [
        _nacl_rules(b, "rule_action", "rule_number")
        for b in _res(text, "aws_network_acl_rule")
        if not _is(_attr(b, "egress"), "true")
    ]
    return _nacl_allows_admin(standalone)


def cis_6_5(text: str) -> bool:
    if any(_blocks(b, "ingress") or _blocks(b, "egress") for b in _res(text, "aws_default_security_group")):
        return True
    return any(
        "aws_default_security_group." in (_attr(b, "security_group_id") or "")
        for b in _res(text, "aws_security_group_rule|aws_vpc_security_group_ingress_rule|aws_vpc_security_group_egress_rule")
    )


def cis_6_1_1_default(text: str) -> bool:
    return any(_is(_attr(b, "enabled"), "false") for b in _res(text, "aws_ebs_encryption_by_default"))


def cis_6_7(text: str) -> bool:
    for b in _res(text, "aws_instance|aws_launch_template"):
        opts = _blocks(b, "metadata_options")
        if not opts or all(_unset_or(o, "http_tokens", "optional") for o in opts):
            return True
    return False


def _rx(pattern: str):
    rx = re.compile(pattern)
    return lambda text: bool(rx.search(text))


# category -> list of (rule name, check(text) -> bool). Rules mapped to "none"
# fit no category; they are kept for completeness and never applied.
CHECKS = {
    "public_storage": [
        ("CIS 3.1.4: S3 Block Public Access setting disabled or not set", cis_3_1_4),
        ("CIS 3.2.3: RDS instance publicly accessible", cis_3_2_3),
    ],
    "overpermissive_access": [
        ("CIS 2.13: IAM policy attached directly to a user", cis_2_13),
        ('CIS 2.14: Allow statement with Action "*" on Resource "*"', cis_2_14_star_star),
        ("CIS 2.14: AdministratorAccess (*:*) managed policy attached",
         _rx(r'"arn:aws:iam::aws:policy/AdministratorAccess"')),
        ("CIS 2.20: AWSCloudShellFullAccess managed policy attached",
         _rx(r'"arn:aws:iam::aws:policy/AWSCloudShellFullAccess"')),
        ('CIS 2.21: policy allows Principal "*" without a restrictive condition', cis_2_21_principal_star),
        ('CIS 2.21: Lambda permission for principal "*" without a source restriction', cis_2_21_lambda),
    ],
    "encryption_at_rest": [
        ("CIS 3.2.1: RDS storage encryption disabled or not set", cis_3_2_1),
        ("CIS 3.3.1: EFS file system encryption disabled or not set", cis_3_3_1),
        ("CIS 4.5: CloudTrail logs not encrypted with a KMS key", cis_4_5),
        ("CIS 4.6: KMS symmetric key rotation disabled or not set", cis_4_6),
        ("CIS 6.1.1: EBS encryption by default disabled", cis_6_1_1_default),
    ],
    "encryption_in_transit": [
        ("CIS 3.1.1: S3 bucket without a policy denying HTTP requests", cis_3_1_1_no_https_deny),
    ],
    "network_exposure": [
        ("CIS 6.1.2: security group allows CIFS (445) from 0.0.0.0/0 or ::/0", cis_6_1_2),
        ("CIS 6.2: network ACL allows ingress from 0.0.0.0/0 to port 22 or 3389", cis_6_2),
        ("CIS 6.3: security group allows ingress from 0.0.0.0/0 to port 22 or 3389", cis_6_3),
        ("CIS 6.4: security group allows ingress from ::/0 to port 22 or 3389", cis_6_4),
        ("CIS 6.5: default security group has rules", cis_6_5),
    ],
    "weak_logging": [
        ("CIS 4.1: CloudTrail trail not multi-region", cis_4_1_multi_region),
        ("CIS 4.1: CloudTrail logging disabled", cis_4_1_logging_off),
        ("CIS 4.1: CloudTrail does not record all read and write management events", cis_4_1_management),
        ("CIS 4.2: CloudTrail log file validation disabled or not set", cis_4_2),
        ("CIS 4.3: AWS Config recorder not recording all supported resources", cis_4_3_all_supported),
        ("CIS 4.3: AWS Config recorder disabled", cis_4_3_disabled),
        ("CIS 4.4: CloudTrail S3 bucket without server access logging", cis_4_4),
        ("CIS 4.7: VPC without a flow log capturing rejected traffic", cis_4_7),
        ("CIS 4.8: CloudTrail does not log S3 object-level write events", cis_4_8),
        ("CIS 4.9: CloudTrail does not log S3 object-level read events", cis_4_9),
        ("CIS 4.10: CloudFront distribution without access logging", cis_4_10_cloudfront),
        ("CIS 4.10: load balancer without access logging", cis_4_10_lb),
        ("CIS 4.10: API Gateway stage without access logging", cis_4_10_api),
    ],
    "hardcoded_secrets": [],
    "none": [
        ("CIS 2.8: IAM password policy minimum length below 14 or not set", cis_2_8),
        ("CIS 2.9: IAM password policy reuse prevention below 24 or not set", cis_2_9),
        ("CIS 2.16: EC2 instance without an IAM instance profile", cis_2_16),
        ("CIS 3.1.2: S3 MFA Delete disabled", cis_3_1_2),
        ("CIS 3.2.2: RDS auto minor version upgrade disabled", cis_3_2_2),
        ("CIS 3.2.4: RDS instance not Multi-AZ", cis_3_2_4),
        ("CIS 6.7: EC2 instance metadata does not require IMDSv2", cis_6_7),
    ],
}


def apply_checklist(text: str, category: str) -> list[str]:
    if category == "none":
        return []
    text = _COMMENT.sub("", text)
    return [name for name, check in CHECKS.get(category, []) if check(text)]


def main() -> int:
    rows = load_labels()
    verdicts = []
    for r in rows:
        mod = CORPUS / r["rel_dir"]
        text = f"\n{_FILE_END}\n".join(f.read_text(encoding="utf-8") for f in sorted(mod.rglob("*")) if f.suffix in (".tf", ".tfvars"))
        t0 = time.perf_counter()
        hits = apply_checklist(text, r["category"])
        elapsed = time.perf_counter() - t0
        verdicts.append(
            {
                "module_id": r["module_id"],
                "category": r["category"],
                "label": r["label"],
                "predicted": 1 if hits else 0,
                "error": None,
                "seconds": elapsed,
                "hits": hits[:12],
                # every category with a matching rule (sensitivity check only; scoring uses own category)
                "categories_hit": [c for c in CHECKS if apply_checklist(text, c)],
            }
        )
    payload = {
        "tool": "scripted_checklist",
        "version": "checklist-cis-aws-foundations-v7.0.0",
        "n_modules": len(rows),
        "total_seconds": sum(v["seconds"] for v in verdicts),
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
    (RESULTS / "checklist_verdicts.json").write_text(
        json.dumps(payload, indent=2) + "\n", encoding="utf-8"
    )
    print(
        f"checklist scripted {payload['total_seconds']:.3f}s "
        f"flagged {sum(v['predicted'] for v in verdicts)}/{len(verdicts)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
