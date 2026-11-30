"""Self-check of the CIS-derived checklist rules.

For every rule: one snippet written from the CIS v7.0.0 non-compliant
description or default value (must match) and one compliant snippet written
from the CIS remediation (must not match).
"""

import pytest

from scripts.run_checklist import CHECKS, apply_checklist

S3 = 'resource "aws_s3_bucket" "b" {\n  bucket = "logs-example"\n}\n'
TRAIL_OK = '''resource "aws_cloudtrail" "t" {
  name                       = "main"
  s3_bucket_name             = "trail-bucket"
  is_multi_region_trail      = true
  enable_log_file_validation = true
  kms_key_id                 = "arn:aws:kms:eu-west-1:111122223333:key/abc"
  event_selector {
    read_write_type           = "All"
    include_management_events = true
    data_resource {
      type   = "AWS::S3::Object"
      values = ["arn:aws:s3"]
    }
  }
}
'''


def trail(**override):
    """TRAIL_OK with one attribute line replaced or removed (value None)."""
    lines = []
    for line in TRAIL_OK.splitlines():
        key = line.strip().split(" ")[0]
        if key in override:
            if override[key] is not None:
                lines.append(f"  {key} = {override[key]}")
            continue
        lines.append(line)
    return "\n".join(lines) + "\n"


def sg(cidr_key, cidr, port, protocol="tcp"):
    return f'''resource "aws_security_group" "s" {{
  name = "s"
  ingress {{
    from_port   = {port}
    to_port     = {port}
    protocol    = "{protocol}"
    {cidr_key} = ["{cidr}"]
  }}
}}
'''


CASES = {
    # public_storage
    "CIS 3.1.4: S3 Block Public Access setting disabled or not set": (
        'resource "aws_s3_bucket_public_access_block" "p" {\n  bucket = "x"\n  block_public_acls = true\n'
        '  block_public_policy = false\n  ignore_public_acls = true\n  restrict_public_buckets = true\n}\n',
        'resource "aws_s3_bucket_public_access_block" "p" {\n  bucket = "x"\n  block_public_acls = true\n'
        '  block_public_policy = true\n  ignore_public_acls = true\n  restrict_public_buckets = true\n}\n',
    ),
    "CIS 3.2.3: RDS instance publicly accessible": (
        'resource "aws_db_instance" "d" {\n  engine = "mysql"\n  publicly_accessible = true\n}\n',
        'resource "aws_db_instance" "d" {\n  engine = "mysql"\n  publicly_accessible = false\n}\n',
    ),
    # overpermissive_access
    "CIS 2.13: IAM policy attached directly to a user": (
        'resource "aws_iam_user_policy_attachment" "a" {\n  user = "alice"\n  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"\n}\n',
        'resource "aws_iam_group_policy_attachment" "a" {\n  group = "ops"\n  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"\n}\n',
    ),
    'CIS 2.14: Allow statement with Action "*" on Resource "*"': (
        'resource "aws_iam_policy" "p" {\n  policy = jsonencode({\n    Version = "2012-10-17"\n'
        '    Statement = [{\n      Effect = "Allow"\n      Action = "*"\n      Resource = "*"\n    }]\n  })\n}\n',
        'resource "aws_iam_policy" "p" {\n  policy = jsonencode({\n    Version = "2012-10-17"\n'
        '    Statement = [{\n      Effect = "Allow"\n      Action = ["s3:GetObject"]\n      Resource = "*"\n    }]\n  })\n}\n',
    ),
    "CIS 2.14: AdministratorAccess (*:*) managed policy attached": (
        'resource "aws_iam_role_policy_attachment" "a" {\n  role = "r"\n  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"\n}\n',
        'resource "aws_iam_role_policy_attachment" "a" {\n  role = "r"\n  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"\n}\n',
    ),
    "CIS 2.20: AWSCloudShellFullAccess managed policy attached": (
        'resource "aws_iam_group_policy_attachment" "a" {\n  group = "g"\n  policy_arn = "arn:aws:iam::aws:policy/AWSCloudShellFullAccess"\n}\n',
        'resource "aws_iam_group_policy_attachment" "a" {\n  group = "g"\n  policy_arn = "arn:aws:iam::aws:policy/AWSSupportAccess"\n}\n',
    ),
    'CIS 2.21: policy allows Principal "*" without a restrictive condition': (
        # CIS 2.21 remediation, "Example: Non-Compliant Policy"
        '''resource "aws_sqs_queue_policy" "q" {
  queue_url = "u"
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowPublicAccess",
      "Effect": "Allow",
      "Principal": "*",
      "Action": "sqs:SendMessage",
      "Resource": "arn:aws:sqs:us-east-1:123456789012:my-queue"
    }
  ]
}
EOF
}
''',
        # CIS 2.21 remediation, option 2 compliant policy
        '''resource "aws_sqs_queue_policy" "q" {
  queue_url = "u"
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowServiceIntegration",
      "Effect": "Allow",
      "Principal": "*",
      "Action": "sqs:SendMessage",
      "Resource": "arn:aws:sqs:us-east-1:123456789012:my-queue",
      "Condition": {
        "StringEquals": {
          "aws:SourceAccount": "345678901234"
        }
      }
    }
  ]
}
EOF
}
''',
    ),
    'CIS 2.21: Lambda permission for principal "*" without a source restriction': (
        'resource "aws_lambda_permission" "l" {\n  action = "lambda:InvokeFunction"\n  function_name = "f"\n  principal = "*"\n}\n',
        'resource "aws_lambda_permission" "l" {\n  action = "lambda:InvokeFunction"\n  function_name = "f"\n'
        '  principal = "*"\n  source_account = "345678901234"\n}\n',
    ),
    # encryption_at_rest
    "CIS 3.2.1: RDS storage encryption disabled or not set": (
        'resource "aws_db_instance" "d" {\n  engine = "postgres"\n}\n',
        'resource "aws_db_instance" "d" {\n  engine = "postgres"\n  storage_encrypted = true\n}\n',
    ),
    "CIS 3.3.1: EFS file system encryption disabled or not set": (
        'resource "aws_efs_file_system" "e" {\n  creation_token = "t"\n  encrypted = false\n}\n',
        'resource "aws_efs_file_system" "e" {\n  creation_token = "t"\n  encrypted = true\n}\n',
    ),
    "CIS 4.5: CloudTrail logs not encrypted with a KMS key": (trail(kms_key_id=None), TRAIL_OK),
    "CIS 4.6: KMS symmetric key rotation disabled or not set": (
        'resource "aws_kms_key" "k" {\n  description = "k"\n}\n',
        'resource "aws_kms_key" "k" {\n  description = "k"\n  enable_key_rotation = true\n}\n',
    ),
    "CIS 6.1.1: EBS encryption by default disabled": (
        'resource "aws_ebs_encryption_by_default" "d" {\n  enabled = false\n}\n',
        'resource "aws_ebs_encryption_by_default" "d" {\n  enabled = true\n}\n',
    ),
    # encryption_in_transit
    "CIS 3.1.1: S3 bucket without a policy denying HTTP requests": (
        S3,
        S3 + '''resource "aws_s3_bucket_policy" "p" {
  bucket = aws_s3_bucket.b.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = ["arn:aws:s3:::logs-example", "arn:aws:s3:::logs-example/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}
''',
    ),
    # network_exposure
    "CIS 6.1.2: security group allows CIFS (445) from 0.0.0.0/0 or ::/0": (
        sg("cidr_blocks", "0.0.0.0/0", 445), sg("cidr_blocks", "10.0.0.0/16", 445),
    ),
    "CIS 6.2: network ACL allows ingress from 0.0.0.0/0 to port 22 or 3389": (
        'resource "aws_network_acl_rule" "r" {\n  network_acl_id = "acl-1"\n  rule_number = 100\n  egress = false\n'
        '  protocol = "tcp"\n  rule_action = "allow"\n  cidr_block = "0.0.0.0/0"\n  from_port = 0\n  to_port = 3389\n}\n',
        # CIS 6.2 note: an earlier DENY for the admin ports is acceptable
        'resource "aws_network_acl" "a" {\n  vpc_id = "v"\n'
        '  ingress {\n    protocol = "tcp"\n    rule_no = 90\n    action = "deny"\n    cidr_block = "0.0.0.0/0"\n    from_port = 22\n    to_port = 22\n  }\n'
        '  ingress {\n    protocol = "tcp"\n    rule_no = 95\n    action = "deny"\n    cidr_block = "0.0.0.0/0"\n    from_port = 3389\n    to_port = 3389\n  }\n'
        '  ingress {\n    protocol = "-1"\n    rule_no = 100\n    action = "allow"\n    cidr_block = "0.0.0.0/0"\n    from_port = 0\n    to_port = 0\n  }\n}\n',
    ),
    "CIS 6.3: security group allows ingress from 0.0.0.0/0 to port 22 or 3389": (
        sg("cidr_blocks", "0.0.0.0/0", 22), sg("cidr_blocks", "0.0.0.0/0", 443),
    ),
    "CIS 6.4: security group allows ingress from ::/0 to port 22 or 3389": (
        'resource "aws_vpc_security_group_ingress_rule" "r" {\n  security_group_id = "sg-1"\n'
        '  cidr_ipv6 = "::/0"\n  ip_protocol = "-1"\n}\n',
        'resource "aws_vpc_security_group_ingress_rule" "r" {\n  security_group_id = "sg-1"\n'
        '  cidr_ipv6 = "2001:db8::/32"\n  ip_protocol = "-1"\n}\n',
    ),
    "CIS 6.5: default security group has rules": (
        'resource "aws_default_security_group" "d" {\n  vpc_id = "v"\n  egress {\n    from_port = 0\n'
        '    to_port = 0\n    protocol = "-1"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n',
        'resource "aws_default_security_group" "d" {\n  vpc_id = "v"\n}\n',
    ),
    # weak_logging
    "CIS 4.1: CloudTrail trail not multi-region": (trail(is_multi_region_trail=None), TRAIL_OK),
    "CIS 4.1: CloudTrail logging disabled": (
        TRAIL_OK.replace('  name ', '  enable_logging = false\n  name ', 1), TRAIL_OK,
    ),
    "CIS 4.1: CloudTrail does not record all read and write management events": (
        trail(read_write_type='"WriteOnly"'), TRAIL_OK,
    ),
    "CIS 4.2: CloudTrail log file validation disabled or not set": (
        trail(enable_log_file_validation="false"), TRAIL_OK,
    ),
    "CIS 4.3: AWS Config recorder not recording all supported resources": (
        'resource "aws_config_configuration_recorder" "r" {\n  role_arn = "arn"\n  recording_group {\n'
        '    all_supported = false\n  }\n}\n',
        'resource "aws_config_configuration_recorder" "r" {\n  role_arn = "arn"\n  recording_group {\n'
        '    all_supported = true\n    include_global_resource_types = true\n  }\n}\n',
    ),
    "CIS 4.3: AWS Config recorder disabled": (
        'resource "aws_config_configuration_recorder_status" "s" {\n  name = "r"\n  is_enabled = false\n}\n',
        'resource "aws_config_configuration_recorder_status" "s" {\n  name = "r"\n  is_enabled = true\n}\n',
    ),
    "CIS 4.4: CloudTrail S3 bucket without server access logging": (
        S3 + trail(s3_bucket_name="aws_s3_bucket.b.id"),
        S3 + trail(s3_bucket_name="aws_s3_bucket.b.id")
        + 'resource "aws_s3_bucket_logging" "l" {\n  bucket = aws_s3_bucket.b.id\n  target_bucket = "access-logs"\n  target_prefix = "trail/"\n}\n',
    ),
    "CIS 4.7: VPC without a flow log capturing rejected traffic": (
        'resource "aws_vpc" "v" {\n  cidr_block = "10.0.0.0/16"\n}\n'
        'resource "aws_flow_log" "f" {\n  vpc_id = aws_vpc.v.id\n  traffic_type = "ACCEPT"\n  log_destination = "arn"\n}\n',
        'resource "aws_vpc" "v" {\n  cidr_block = "10.0.0.0/16"\n}\n'
        'resource "aws_flow_log" "f" {\n  vpc_id = aws_vpc.v.id\n  traffic_type = "REJECT"\n  log_destination = "arn"\n}\n',
    ),
    "CIS 4.8: CloudTrail does not log S3 object-level write events": (trail(read_write_type='"ReadOnly"'), TRAIL_OK),
    "CIS 4.9: CloudTrail does not log S3 object-level read events": (
        TRAIL_OK.replace('"AWS::S3::Object"', '"AWS::Lambda::Function"'), TRAIL_OK,
    ),
    "CIS 4.10: CloudFront distribution without access logging": (
        'resource "aws_cloudfront_distribution" "c" {\n  enabled = true\n}\n',
        'resource "aws_cloudfront_distribution" "c" {\n  enabled = true\n  logging_config {\n    bucket = "logs.s3.amazonaws.com"\n  }\n}\n',
    ),
    "CIS 4.10: load balancer without access logging": (
        'resource "aws_lb" "l" {\n  load_balancer_type = "application"\n  access_logs {\n    bucket = "logs"\n  }\n}\n',
        'resource "aws_lb" "l" {\n  load_balancer_type = "application"\n  access_logs {\n    bucket = "logs"\n    enabled = true\n  }\n}\n',
    ),
    "CIS 4.10: API Gateway stage without access logging": (
        'resource "aws_api_gateway_stage" "s" {\n  stage_name = "prod"\n  rest_api_id = "a"\n  deployment_id = "d"\n}\n',
        'resource "aws_api_gateway_stage" "s" {\n  stage_name = "prod"\n  rest_api_id = "a"\n  deployment_id = "d"\n'
        '  access_log_settings {\n    destination_arn = "arn"\n    format = "$context.requestId"\n  }\n}\n',
    ),
    # none (fits no category; never applied)
    "CIS 2.8: IAM password policy minimum length below 14 or not set": (
        'resource "aws_iam_account_password_policy" "p" {\n  minimum_password_length = 8\n  password_reuse_prevention = 24\n}\n',
        'resource "aws_iam_account_password_policy" "p" {\n  minimum_password_length = 14\n  password_reuse_prevention = 24\n}\n',
    ),
    "CIS 2.9: IAM password policy reuse prevention below 24 or not set": (
        'resource "aws_iam_account_password_policy" "p" {\n  minimum_password_length = 14\n}\n',
        'resource "aws_iam_account_password_policy" "p" {\n  minimum_password_length = 14\n  password_reuse_prevention = 24\n}\n',
    ),
    "CIS 2.16: EC2 instance without an IAM instance profile": (
        'resource "aws_instance" "i" {\n  ami = "ami-1"\n  instance_type = "t3.micro"\n}\n',
        'resource "aws_instance" "i" {\n  ami = "ami-1"\n  instance_type = "t3.micro"\n  iam_instance_profile = "app"\n}\n',
    ),
    "CIS 3.1.2: S3 MFA Delete disabled": (
        'resource "aws_s3_bucket_versioning" "v" {\n  bucket = "b"\n  versioning_configuration {\n'
        '    status = "Enabled"\n    mfa_delete = "Disabled"\n  }\n}\n',
        'resource "aws_s3_bucket_versioning" "v" {\n  bucket = "b"\n  mfa = "arn:aws:iam::1:mfa/root-account-mfa-device 123456"\n'
        '  versioning_configuration {\n    status = "Enabled"\n    mfa_delete = "Enabled"\n  }\n}\n',
    ),
    "CIS 3.2.2: RDS auto minor version upgrade disabled": (
        'resource "aws_db_instance" "d" {\n  engine = "mysql"\n  auto_minor_version_upgrade = false\n}\n',
        'resource "aws_db_instance" "d" {\n  engine = "mysql"\n  auto_minor_version_upgrade = true\n}\n',
    ),
    "CIS 3.2.4: RDS instance not Multi-AZ": (
        'resource "aws_db_instance" "d" {\n  engine = "mysql"\n}\n',
        'resource "aws_db_instance" "d" {\n  engine = "mysql"\n  multi_az = true\n}\n',
    ),
    "CIS 6.7: EC2 instance metadata does not require IMDSv2": (
        'resource "aws_instance" "i" {\n  ami = "ami-1"\n  metadata_options {\n    http_tokens = "optional"\n  }\n}\n',
        'resource "aws_instance" "i" {\n  ami = "ami-1"\n  metadata_options {\n    http_tokens = "required"\n  }\n}\n',
    ),
}

RULES = {name: check for rules in CHECKS.values() for name, check in rules}


def test_every_rule_has_a_case():
    assert set(RULES) == set(CASES)
    assert all(name.startswith("CIS ") for name in RULES)


@pytest.mark.parametrize("name", sorted(CASES))
def test_rule(name):
    bad, good = CASES[name]
    assert RULES[name](bad), "non-compliant snippet not flagged"
    assert not RULES[name](good), "compliant snippet flagged"


def test_own_category_only_and_variables_not_followed():
    bad_sg = sg("cidr_blocks", "0.0.0.0/0", 22)
    assert apply_checklist(bad_sg, "network_exposure")
    assert apply_checklist(bad_sg, "weak_logging") == []
    assert apply_checklist(CASES["CIS 2.16: EC2 instance without an IAM instance profile"][0], "none") == []
    via_var = 'resource "aws_db_instance" "d" {\n  engine = "mysql"\n  publicly_accessible = var.public\n}\n'
    assert apply_checklist(via_var, "public_storage") == []
    commented = '# resource "aws_db_instance" "d" {\n#   publicly_accessible = true\n# }\n'
    assert apply_checklist(commented, "public_storage") == []
