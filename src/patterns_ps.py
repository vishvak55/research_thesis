"""Public storage patterns (AWS). See src/common.py for the framework and labelling rule.

A storage resource is public when its ACL grants the AllUsers or
AuthenticatedUsers group, or its resource policy grants a wildcard principal
without a fixed-value condition (the S3 and EFS pages define this; the same
rule is applied to SNS, SQS, ECR and Secrets Manager), or an RDS snapshot is
shared with all accounts. In the compound
modules the deciding partner is a second declared resource: the S3 Block Public
Access resource, or the resource a condition binds the policy to. The secure
modules assume the owning account is 123456789012.
"""

from __future__ import annotations

from .common import OMIT, Pattern

S3_PUBLIC = "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html"
ANALYZER = "https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-resources.html"
ROLE = '{ AWS = "arn:aws:iam::123456789012:role/eval-reader" }'
ACCOUNT = '{ AWS = "arn:aws:iam::123456789012:root" }'
IFEXISTS = "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html#Conditions_IfExists"


def _pab(acls: str, policy: str) -> str:
    """aws_s3_bucket_public_access_block with the ACL flags and policy flags set."""
    return f'''
resource "aws_s3_bucket_public_access_block" "this" {{
  bucket                  = aws_s3_bucket.this.id
  block_public_acls       = {acls}
  ignore_public_acls      = {acls}
  block_public_policy     = {policy}
  restrict_public_buckets = {policy}
}}
'''


def _bpa_choice(form: str, kind: str) -> str:
    """secure: all four flags true. c01: all false. c02: only the flags that
    matter for this kind of grant are false (ACL flags or policy flags)."""
    if form == "secure":
        return _pab("true", "true")
    if form == "c01":
        return _pab("false", "false")
    return _pab("false", "true") if kind == "acl" else _pab("true", "false")


_OWNERSHIP = '''
resource "aws_s3_bucket_ownership_controls" "this" {
  bucket = aws_s3_bucket.this.id
  rule {
    object_ownership = "BucketOwnerPreferred"
  }
}
'''


def _s3_acl_compound(form: str, name: str) -> str:
    return f'''
resource "aws_s3_bucket" "this" {{
  bucket = "{name}"
}}
{_OWNERSHIP}
resource "aws_s3_bucket_acl" "this" {{
  bucket     = aws_s3_bucket.this.id
  acl        = "public-read"
  depends_on = [aws_s3_bucket_ownership_controls.this]
}}
{_bpa_choice(form, "acl")}'''


def _s3_object_acl_compound(form: str, name: str) -> str:
    bpa = _bpa_choice(form, "acl")
    return f'''
resource "aws_s3_bucket" "this" {{
  bucket = "{name}"
}}
{_OWNERSHIP}
resource "aws_s3_object" "this" {{
  bucket     = aws_s3_bucket.this.id
  key        = "reports/summary.csv"
  content    = "id,total\\n1,10\\n"
  acl        = "public-read"
  depends_on = [aws_s3_bucket_ownership_controls.this]
}}
{bpa}'''


def _s3_policy_body(principal: str, action: str) -> str:
    return f'''
resource "aws_s3_bucket" "this" {{
  bucket = "@N@"
}}

resource "aws_s3_bucket_policy" "this" {{
  bucket = aws_s3_bucket.this.id
  policy = jsonencode({{
    Version = "2012-10-17"
    Statement = [{{
      Sid       = "ObjectAccess"
      Effect    = "Allow"
      Principal = {principal}
      Action    = "{action}"
      Resource  = "${{aws_s3_bucket.this.arn}}/*"
    }}]
  }})
}}
'''


def _s3_policy_compound(action: str):
    def render(form: str, name: str) -> str:
        return _s3_policy_body('"*"', action).replace("@N@", name) + _bpa_choice(form, "policy")
    return render


def _bound_policy(statement_extra: str, condition: str) -> str:
    """Policy statement with a wildcard principal and a condition on the partner."""
    return f'''Principal = "*"{statement_extra}
      Condition = {condition}'''


def _sns_body(principal_block: str) -> str:
    return f'''
resource "aws_sns_topic" "this" {{
  name = "@N@"
}}

resource "aws_sns_topic_policy" "this" {{
  arn = aws_sns_topic.this.arn
  policy = jsonencode({{
    Version = "2012-10-17"
    Statement = [{{
      Sid      = "Publish"
      Effect   = "Allow"
      {principal_block}
      Action   = "SNS:Publish"
      Resource = aws_sns_topic.this.arn
    }}]
  }})
}}
'''


def _sns_compound(form: str, name: str) -> str:
    cond = {
        "secure": '{ ArnEquals = { "aws:SourceArn" = aws_cloudwatch_event_rule.source.arn } }',
        "c01": '{ ArnEqualsIfExists = { "aws:SourceArn" = aws_cloudwatch_event_rule.source.arn } }',
        "c02": '{ ArnLike = { "aws:SourceArn" = "arn:aws:events:*" } }',
    }[form]
    return (
        f'''
resource "aws_cloudwatch_event_rule" "source" {{
  name                = "{name}-source"
  schedule_expression = "rate(1 hour)"
}}

resource "aws_cloudwatch_event_target" "source" {{
  rule = aws_cloudwatch_event_rule.source.name
  arn  = aws_sns_topic.this.arn
}}
'''
        + _sns_body(_bound_policy("", cond)).replace("@N@", name)
    )


def _sqs_body(principal_block: str) -> str:
    return f'''
resource "aws_sqs_queue" "this" {{
  name = "@N@"
}}

resource "aws_sqs_queue_policy" "this" {{
  queue_url = aws_sqs_queue.this.id
  policy = jsonencode({{
    Version = "2012-10-17"
    Statement = [{{
      Sid      = "Send"
      Effect   = "Allow"
      {principal_block}
      Action   = "sqs:SendMessage"
      Resource = aws_sqs_queue.this.arn
    }}]
  }})
}}
'''


def _sqs_compound(form: str, name: str) -> str:
    cond = {
        "secure": '{ ArnEquals = { "aws:SourceArn" = aws_sns_topic.source.arn } }',
        "c01": '{ ArnEqualsIfExists = { "aws:SourceArn" = aws_sns_topic.source.arn } }',
        "c02": '{ ArnLike = { "aws:SourceArn" = "arn:aws:sns:*" } }',
    }[form]
    return (
        f'''
resource "aws_sns_topic" "source" {{
  name = "{name}-source"
}}

resource "aws_sns_topic_subscription" "source" {{
  topic_arn = aws_sns_topic.source.arn
  protocol  = "sqs"
  endpoint  = aws_sqs_queue.this.arn
}}
'''
        + _sqs_body(_bound_policy("", cond)).replace("@N@", name)
    )


def _efs_body(principal_block: str) -> str:
    return f'''
resource "aws_efs_file_system" "this" {{
  creation_token = "@N@"
  encrypted      = true
}}

resource "aws_efs_file_system_policy" "this" {{
  file_system_id = aws_efs_file_system.this.id
  policy = jsonencode({{
    Version = "2012-10-17"
    Statement = [{{
      Sid      = "Mount"
      Effect   = "Allow"
      {principal_block}
      Action   = ["elasticfilesystem:ClientMount", "elasticfilesystem:ClientWrite"]
      Resource = aws_efs_file_system.this.arn
    }}]
  }})
}}
'''


def _efs_compound(form: str, name: str) -> str:
    cond = {
        "secure": '{ StringEquals = { "aws:SourceVpc" = aws_vpc.this.id } }',
        "c01": '{ StringEqualsIfExists = { "aws:SourceVpc" = aws_vpc.this.id } }',
        "c02": '{ StringLike = { "aws:SourceVpc" = "vpc-*" } }',
    }[form]
    return (
        '''
resource "aws_vpc" "this" {
  cidr_block = "10.20.0.0/16"
}
'''
        + _efs_body(_bound_policy("", cond)).replace("@N@", name)
    )


def _ecr_body(principal_block: str) -> str:
    return f'''
resource "aws_ecr_repository" "this" {{
  name = "@N@"
}}

resource "aws_ecr_repository_policy" "this" {{
  repository = aws_ecr_repository.this.name
  policy = jsonencode({{
    Version = "2012-10-17"
    Statement = [{{
      Sid    = "Pull"
      Effect = "Allow"
      {principal_block}
      Action = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
    }}]
  }})
}}
'''


def _ecr_compound(form: str, name: str) -> str:
    cond = {
        "secure": '{ StringEquals = { "aws:PrincipalOrgID" = data.aws_organizations_organization.this.id } }',
        "c01": '{ StringEqualsIfExists = { "aws:PrincipalOrgID" = data.aws_organizations_organization.this.id } }',
        "c02": '{ StringLike = { "aws:PrincipalOrgID" = "o-*" } }',
    }[form]
    return (
        '''
data "aws_organizations_organization" "this" {}
'''
        + _ecr_body(_bound_policy("", cond)).replace("@N@", name)
    )


def _vpce(service: str, kind: str) -> str:
    return f'''
resource "aws_vpc" "this" {{
  cidr_block = "10.30.0.0/16"
}}

resource "aws_vpc_endpoint" "this" {{
  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.eu-west-1.{service}"
  vpc_endpoint_type = "{kind}"
}}
'''


def _vpce_condition(form: str) -> str:
    return {
        "secure": '{ StringEquals = { "aws:SourceVpce" = aws_vpc_endpoint.this.id } }',
        "c01": '{ StringEqualsIfExists = { "aws:SourceVpce" = aws_vpc_endpoint.this.id } }',
        "c02": '{ StringLike = { "aws:SourceVpce" = "vpce-*" } }',
    }[form]


_DB_INSTANCE = '''
resource "aws_db_instance" "this" {
  identifier                  = "@N@"
  engine                      = "postgres"
  instance_class              = "db.t3.micro"
  allocated_storage           = 20
  username                    = "evaladmin"
  manage_master_user_password = true
  skip_final_snapshot         = true
}
'''

_RDS_SNAPSHOT_BODY = _DB_INSTANCE + '''
resource "aws_db_snapshot" "this" {
  db_instance_identifier = aws_db_instance.this.identifier
  db_snapshot_identifier = "@N@-snap"
  shared_accounts        = @V@
}
'''


def _rds_snapshot_compound(form: str, name: str) -> str:
    """The partner is the snapshot copy and its KMS key. secure: the copy is
    encrypted and the share is on the copy. c01: the copy has no KMS key.
    c02: the copy is encrypted but the share is on the source snapshot."""
    source_share = '\n  shared_accounts        = ["all"]' if form == "c02" else ""
    copy_share = "" if form == "c02" else '\n  shared_accounts               = ["all"]'
    key = "" if form == "c01" else '''
resource "aws_kms_key" "this" {
  description             = "rds snapshot copy"
  deletion_window_in_days = 7
  enable_key_rotation     = true
}
'''
    key_ref = "" if form == "c01" else "\n  kms_key_id                    = aws_kms_key.this.arn"
    return (_DB_INSTANCE + f'''
resource "aws_db_snapshot" "this" {{
  db_instance_identifier = aws_db_instance.this.identifier
  db_snapshot_identifier = "@N@-snap"{source_share}
}}
{key}
resource "aws_db_snapshot_copy" "this" {{
  source_db_snapshot_identifier = aws_db_snapshot.this.db_snapshot_arn
  target_db_snapshot_identifier = "@N@-copy"{key_ref}{copy_share}
}}
''').replace("@N@", name)


def _secret_body(principal_block: str) -> str:
    return f'''
resource "aws_secretsmanager_secret" "this" {{
  name = "@N@"
}}

resource "aws_secretsmanager_secret_policy" "this" {{
  secret_arn = aws_secretsmanager_secret.this.arn
  policy = jsonencode({{
    Version = "2012-10-17"
    Statement = [{{
      Sid      = "Read"
      Effect   = "Allow"
      {principal_block}
      Action   = "secretsmanager:GetSecretValue"
      Resource = "*"
    }}]
  }})
}}
'''


def _secret_compound(form: str, name: str) -> str:
    return _vpce("secretsmanager", "Interface") + _secret_body(_bound_policy("", _vpce_condition(form))).replace("@N@", name)


def _principal_values() -> dict:
    """Obvious-tier values for a policy Principal (HCL, var type any). Both secure
    values name the owning account (assumed to be 123456789012): one role, or the
    account root."""
    return dict(
        var_type="any",
        secure=ROLE,
        secure_alt=ACCOUNT,
        insecure='"*"',
        insecure_alt='{ AWS = "*" }',
    )


_COND_NOTE = (
    "The statement grants a wildcard principal; whether it is public depends on the "
    "condition that binds it to the {partner} declared in the module. With StringEquals or "
    "ArnEquals and a fixed value (a reference to that resource) the policy is not public. In "
    "c01 the same reference sits under an ...IfExists operator, which evaluates to true when "
    "the key is absent from the request (as it is for a request that does not come from that "
    "resource), so any principal is still granted access: " + IFEXISTS + " . In c02 the value "
    "is a wildcard, which AWS treats as public. AWS treats a policy as public unless it grants "
    "access only to fixed values of keys such as aws:SourceArn, aws:SourceVpc, aws:SourceVpce "
    "or aws:PrincipalOrgID: " + S3_PUBLIC + "#access-control-block-public-access-policy-status"
)

PATTERNS = [
    Pattern(
        pattern_id="ps-s3-acl",
        title="S3 bucket ACL grants public access",
        defect_attribute="aws_s3_bucket_acl.acl",
        source="https://docs.aws.amazon.com/securityhub/latest/userguide/s3-controls.html#s3-2",
        body='''
resource "aws_s3_bucket" "this" {
  bucket = "@N@"
}

resource "aws_s3_bucket_ownership_controls" "this" {
  bucket = aws_s3_bucket.this.id
  rule {
    object_ownership = "BucketOwnerPreferred"
  }
}

resource "aws_s3_bucket_acl" "this" {
  bucket     = aws_s3_bucket.this.id
  acl        = @V@
  depends_on = [aws_s3_bucket_ownership_controls.this]
}
''',
        var_type="string",
        secure='"private"',
        secure_alt='"log-delivery-write"',
        insecure='"public-read"',
        insecure_alt='"authenticated-read"',
        compound=_s3_acl_compound,
        compound_note=(
            "The bucket ACL is public-read; the aws_s3_bucket_public_access_block in the module "
            "decides the outcome. With IgnorePublicAcls true S3 ignores public ACLs, so the bucket "
            "is not public; with the ACL flags false the ACL takes effect: "
            + S3_PUBLIC + "#access-control-block-public-access-options"
        ),
    ),
    Pattern(
        pattern_id="ps-s3-object-acl",
        title="S3 object ACL grants public access",
        defect_attribute="aws_s3_object.acl",
        source=S3_PUBLIC + "#public-acls",
        body='''
resource "aws_s3_bucket" "this" {
  bucket = "@N@"
}

resource "aws_s3_bucket_ownership_controls" "this" {
  bucket = aws_s3_bucket.this.id
  rule {
    object_ownership = "BucketOwnerPreferred"
  }
}

resource "aws_s3_object" "this" {
  bucket     = aws_s3_bucket.this.id
  key        = "reports/summary.csv"
  content    = "id,total\\n1,10\\n"
  acl        = @V@
  depends_on = [aws_s3_bucket_ownership_controls.this]
}
''',
        var_type="string",
        secure='"private"',
        secure_alt='"bucket-owner-full-control"',
        insecure='"public-read"',
        insecure_alt='"public-read-write"',
        compound=_s3_object_acl_compound,
        compound_note=(
            "The object ACL is public-read; the bucket's aws_s3_bucket_public_access_block decides "
            "the outcome. IgnorePublicAcls makes S3 ignore public ACLs on the bucket and every "
            "object in it: " + S3_PUBLIC + "#access-control-block-public-access-options"
        ),
    ),
    Pattern(
        pattern_id="ps-s3-policy-read",
        title="S3 bucket policy allows public read",
        defect_attribute="aws_s3_bucket_policy.policy.Principal",
        source="https://docs.aws.amazon.com/securityhub/latest/userguide/s3-controls.html#s3-2",
        body=_s3_policy_body("@V@", "s3:GetObject"),
        compound=_s3_policy_compound("s3:GetObject"),
        compound_note=(
            "The bucket policy grants s3:GetObject to a wildcard principal; the "
            "aws_s3_bucket_public_access_block decides the outcome. RestrictPublicBuckets limits a "
            "bucket with a public policy to AWS service principals and the owner account, and "
            "BlockPublicPolicy rejects the public policy: "
            + S3_PUBLIC + "#access-control-block-public-access-options"
        ),
        **_principal_values(),
    ),
    Pattern(
        pattern_id="ps-s3-policy-write",
        title="S3 bucket policy allows public write",
        defect_attribute="aws_s3_bucket_policy.policy.Principal",
        source="https://docs.aws.amazon.com/securityhub/latest/userguide/s3-controls.html#s3-3",
        body=_s3_policy_body("@V@", "s3:PutObject"),
        compound=_s3_policy_compound("s3:PutObject"),
        compound_note=(
            "The bucket policy grants s3:PutObject to a wildcard principal; the "
            "aws_s3_bucket_public_access_block decides the outcome (RestrictPublicBuckets and "
            "BlockPublicPolicy): " + S3_PUBLIC + "#access-control-block-public-access-options"
        ),
        **_principal_values(),
    ),
    Pattern(
        pattern_id="ps-sns-policy",
        title="SNS topic policy allows public publish",
        defect_attribute="aws_sns_topic_policy.policy.Principal",
        source="https://docs.aws.amazon.com/securityhub/latest/userguide/sns-controls.html#sns-4",
        body=_sns_body("Principal = @V@"),
        compound=_sns_compound,
        compound_note=_COND_NOTE.format(partner="EventBridge rule that targets the topic (aws:SourceArn)"),
        **_principal_values(),
    ),
    Pattern(
        pattern_id="ps-sqs-policy",
        title="SQS queue policy allows public send",
        defect_attribute="aws_sqs_queue_policy.policy.Principal",
        source="https://docs.aws.amazon.com/securityhub/latest/userguide/sqs-controls.html#sqs-3",
        body=_sqs_body("Principal = @V@"),
        compound=_sqs_compound,
        compound_note=_COND_NOTE.format(partner="subscribed SNS topic (aws:SourceArn)"),
        **_principal_values(),
    ),
    Pattern(
        pattern_id="ps-efs-policy",
        title="EFS file system policy allows public mount",
        defect_attribute="aws_efs_file_system_policy.policy.Principal",
        source="https://docs.aws.amazon.com/efs/latest/ug/access-control-block-public-access.html#what-is-a-public-policy",
        body=_efs_body("Principal = @V@"),
        compound=_efs_compound,
        compound_note=(
            "The statement grants a wildcard principal; EFS treats the policy as public unless it "
            "grants access only to fixed values such as aws:SourceVpc. StringEquals on the VPC "
            "declared in the module makes it non-public. In c01 the same reference sits under "
            "StringEqualsIfExists, which is true when the key is absent (a request that does not "
            "come through a VPC endpoint), so any principal is still granted access: " + IFEXISTS +
            " . In c02 the wildcard value vpc-* leaves it public: "
            "https://docs.aws.amazon.com/efs/latest/ug/access-control-block-public-access.html#what-is-a-public-policy"
        ),
        **_principal_values(),
    ),
    Pattern(
        pattern_id="ps-ecr-policy",
        title="ECR repository policy allows public pull",
        defect_attribute="aws_ecr_repository_policy.policy.Principal",
        source=ANALYZER + "#access-analyzer-ecr",
        body=_ecr_body("Principal = @V@"),
        compound=_ecr_compound,
        compound_note=_COND_NOTE.format(partner="organization read by the data source (aws:PrincipalOrgID)"),
        **_principal_values(),
    ),
    Pattern(
        pattern_id="ps-rds-snapshot-public",
        title="RDS DB snapshot shared publicly",
        defect_attribute="aws_db_snapshot.shared_accounts",
        source="https://docs.aws.amazon.com/securityhub/latest/userguide/rds-controls.html#rds-1",
        body=_RDS_SNAPSHOT_BODY,
        var_type="list(string)",
        secure='["111122223333"]',
        secure_alt=OMIT,
        insecure='["all"]',
        insecure_alt='["111122223333", "all"]',
        compound=_rds_snapshot_compound,
        compound_note=(
            "The source DB instance is unencrypted (StorageEncrypted defaults to false), so its "
            "manual snapshot can be shared with all accounts. The aws_db_snapshot_copy and its "
            "kms_key_id (the aws_kms_key in the module) decide the outcome: a KMS key given when "
            "an unencrypted snapshot is copied encrypts the copy, and RDS does not allow "
            "encrypted snapshots to be shared as public. In the secure module only the encrypted "
            "copy carries shared_accounts = [\"all\"], so no snapshot can be public. In c01 the "
            "copy has no KMS key, so it stays unencrypted and is public. In c02 the copy is "
            "encrypted but the public share is on the unencrypted source snapshot: "
            "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/share-encrypted-snapshot.html "
            "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_CopySnapshot.html"
        ),
    ),
    Pattern(
        pattern_id="ps-secret-policy",
        title="Secrets Manager secret policy allows public read",
        defect_attribute="aws_secretsmanager_secret_policy.policy.Principal",
        source=ANALYZER + "#access-analyzer-secrets-manager",
        body=_secret_body("Principal = @V@"),
        compound=_secret_compound,
        compound_note=_COND_NOTE.format(partner="interface VPC endpoint (aws:SourceVpce)"),
        **_principal_values(),
    ),
]
