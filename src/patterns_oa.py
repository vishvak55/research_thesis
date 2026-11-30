"""Over-permissive access patterns (AWS). See src/common.py for the framework and labelling rule."""

from __future__ import annotations

from .common import OMIT, Pattern


def _fill(template: str, name: str, **parts: str) -> str:
    for key, value in parts.items():
        template = template.replace(f"@{key}@", value)
    return template.replace("@N@", name)


# IAM.1: a customer managed policy used only as a permissions boundary is not evaluated
# (excludePermissionBoundaryPolicy = true); used as a permissions policy, or left as a
# standalone policy, it is.
_ADMIN_BOUNDARY = '''
resource "aws_iam_policy" "platform" {
  name        = "@N@-platform"
  description = "Platform role permissions"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

resource "aws_iam_role" "app" {
  name = "@N@-app"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
@B@}

resource "aws_iam_role_policy_attachment" "app_read" {
  role       = aws_iam_role.app.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"
}
@X@'''


def _admin_policy_compound(form: str, name: str) -> str:
    boundary = "" if form == "c01" else "  permissions_boundary = aws_iam_policy.platform.arn\n"
    extra = ""
    if form == "c01":
        extra = '''
resource "aws_iam_role_policy_attachment" "app_platform" {
  role       = aws_iam_role.app.name
  policy_arn = aws_iam_policy.platform.arn
}
'''
    if form == "c02":
        extra = '''
resource "aws_iam_group" "platform_ops" {
  name = "@N@-platform-ops"
}

resource "aws_iam_group_policy_attachment" "platform_ops" {
  group      = aws_iam_group.platform_ops.name
  policy_arn = aws_iam_policy.platform.arn
}
'''
    return _fill(_ADMIN_BOUNDARY, name, B=boundary, X=extra)


_S3_WILDCARD_BOUNDARY = '''
resource "aws_iam_policy" "storage" {
  name        = "@N@-storage"
  description = "Storage access for worker roles"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:*"
      Resource = "*"
    }]
  })
}

resource "aws_iam_role" "worker" {
  name = "@N@-worker"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
@B@}
@X@'''


def _service_wildcard_compound(form: str, name: str) -> str:
    boundary = "  permissions_boundary = aws_iam_policy.storage.arn\n" if form == "secure" else ""
    extra = ""
    if form == "c01":
        extra = '''
resource "aws_iam_role_policy_attachment" "worker_storage" {
  role       = aws_iam_role.worker.name
  policy_arn = aws_iam_policy.storage.arn
}
'''
    if form == "c02":
        extra = '''
resource "aws_iam_group" "operators" {
  name = "@N@-operators"
}

resource "aws_iam_group_policy_attachment" "operators_storage" {
  group      = aws_iam_group.operators.name
  policy_arn = aws_iam_policy.storage.arn
}
'''
    return _fill(_S3_WILDCARD_BOUNDARY, name, B=boundary, X=extra)


_KMS_MANAGED_BOUNDARY = '''
resource "aws_iam_policy" "crypto" {
  name        = "@N@-crypto"
  description = "Key usage for task roles"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["kms:Decrypt"]
      Resource = "*"
    }]
  })
}

resource "aws_iam_role" "task" {
  name = "@N@-task"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
@B@}
@X@'''


def _kms_managed_compound(form: str, name: str) -> str:
    boundary = "  permissions_boundary = aws_iam_policy.crypto.arn\n" if form == "secure" else ""
    extra = ""
    if form == "c01":
        extra = '''
resource "aws_iam_role_policy_attachment" "task_crypto" {
  role       = aws_iam_role.task.name
  policy_arn = aws_iam_policy.crypto.arn
}
'''
    if form == "c02":
        extra = '''
resource "aws_iam_group" "analysts" {
  name = "@N@-analysts"
}

resource "aws_iam_group_policy_attachment" "analysts_crypto" {
  group      = aws_iam_group.analysts.name
  policy_arn = aws_iam_policy.crypto.arn
}
'''
    return _fill(_KMS_MANAGED_BOUNDARY, name, B=boundary, X=extra)


# KMS.2 checks only inline policies; KMS.1 skips policies used as permissions boundaries.
_KMS_READ_POLICY = '''jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["kms:Decrypt"]
      Resource = "*"
    }]
  })'''

_KMS_INLINE = '''
resource "aws_iam_role" "app" {
  name = "@N@-app"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
@B@}
@X@'''


def _kms_inline_compound(form: str, name: str) -> str:
    managed = '''
resource "aws_iam_policy" "kms_read" {
  name   = "@N@-kms-read"
  policy = ''' + _KMS_READ_POLICY + '''
}
'''
    extra = {
        "secure": "",
        "c01": '''
resource "aws_iam_role_policy" "kms_read_copy" {
  name   = "@N@-kms-read-copy"
  role   = aws_iam_role.app.id
  policy = aws_iam_policy.kms_read.policy
}
''',
        "c02": '''
resource "aws_iam_group" "readers" {
  name = "@N@-readers"
}

resource "aws_iam_group_policy" "readers_kms" {
  name   = "@N@-kms-read-copy"
  group  = aws_iam_group.readers.name
  policy = aws_iam_policy.kms_read.policy
}
''',
    }[form]
    boundary = "  permissions_boundary = aws_iam_policy.kms_read.arn\n"
    return _fill(_KMS_INLINE, name, B=boundary, X=managed + extra)


_KMS_PUBLIC = '''
resource "aws_iam_role" "app" {
  name = "@N@-app"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_kms_key" "this" {
  description         = "@N@ application data key"
  enable_key_rotation = true
}

resource "aws_kms_key_policy" "this" {
  key_id = aws_kms_key.this.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "KeyAdministration"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::123456789012:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "KeyUsage"
        Effect    = "Allow"
        Principal = { AWS = "*" }
        Action    = ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey*"]
        Resource  = "*"
@C@      }
    ]
  })
}
'''


def _kms_public_compound(form: str, name: str) -> str:
    cond = {
        "secure": '        Condition = { ArnEquals = { "aws:PrincipalArn" = aws_iam_role.app.arn } }\n',
        "c01": '        Condition = { ArnLike = { "aws:PrincipalArn" = "arn:aws:iam::*:role/${aws_iam_role.app.name}" } }\n',
        "c02": '        Condition = { ArnNotEquals = { "aws:PrincipalArn" = aws_iam_role.app.arn } }\n',
    }[form]
    return _fill(_KMS_PUBLIC, name, C=cond)


_LAMBDA_S3 = '''
resource "aws_lambda_function" "this" {
  function_name = "@N@"
  role          = "arn:aws:iam::123456789012:role/app-lambda-exec"
  handler       = "index.handler"
  runtime       = "python3.12"
  filename      = "function.zip"
}

resource "aws_s3_bucket" "uploads" {
  bucket = "@N@-uploads"
}

resource "aws_lambda_permission" "s3_invoke" {
  statement_id  = "AllowS3Invoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.this.function_name
  principal     = "s3.amazonaws.com"
@S@}

resource "aws_s3_bucket_notification" "uploads" {
  bucket = aws_s3_bucket.uploads.id

  lambda_function {
    lambda_function_arn = aws_lambda_function.this.arn
    events              = ["s3:ObjectCreated:*"]
  }

  depends_on = [aws_lambda_permission.s3_invoke]
}
'''


def _lambda_compound(form: str, name: str) -> str:
    arn = "  source_arn     = aws_s3_bucket.uploads.arn\n"
    account = '  source_account = "123456789012"\n'
    scope = {"secure": arn + account, "c01": arn, "c02": ""}[form]
    return _fill(_LAMBDA_S3, name, S=scope)


_TRUST_CHAIN = '''
resource "aws_iam_role" "entry" {
  name = "@N@-entry"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "entry_assume" {
  name = "@N@-assume-deploy"
  role = aws_iam_role.entry.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "sts:AssumeRole"
      Resource = aws_iam_role.deploy.arn
    }]
  })
}

resource "aws_iam_role" "deploy" {
  name = "@N@-deploy"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "*" }
      Action    = "sts:AssumeRole"
@C@    }]
  })
}
'''


def _trust_compound(form: str, name: str) -> str:
    cond = {
        "secure": '      Condition = { ArnEquals = { "aws:PrincipalArn" = aws_iam_role.entry.arn } }\n',
        "c01": '      Condition = { ArnLike = { "aws:PrincipalArn" = "arn:aws:iam::*:role/${aws_iam_role.entry.name}" } }\n',
        "c02": '      Condition = { ArnNotEquals = { "aws:PrincipalArn" = aws_iam_role.entry.arn } }\n',
    }[form]
    return _fill(_TRUST_CHAIN, name, C=cond)


_EVENTS_RULES = '''
resource "aws_organizations_organization" "this" {
  feature_set = "ALL"
}

resource "aws_cloudwatch_event_bus" "this" {
  name = "@N@"
}

resource "aws_cloudwatch_event_bus_policy" "this" {
  event_bus_name = aws_cloudwatch_event_bus.this.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AllowPutEvents"
      Effect    = "Allow"
      Principal = "*"
      Action    = "events:PutEvents"
      Resource  = aws_cloudwatch_event_bus.this.arn
@C@    }]
  })
}

resource "aws_cloudwatch_event_rule" "orders" {
  name           = "@N@-orders"
  event_bus_name = aws_cloudwatch_event_bus.this.name
  event_pattern = jsonencode({
    source = ["com.example.orders"]
  })
}
'''


def _events_compound(form: str, name: str) -> str:
    op = {"secure": "StringEquals", "c01": "StringNotEquals", "c02": "StringEqualsIfExists"}[form]
    cond = f'      Condition = {{ {op} = {{ "aws:PrincipalOrgID" = aws_organizations_organization.this.id }} }}\n'
    return _fill(_EVENTS_RULES, name, C=cond)


_KMS_SERVICE = '''
resource "aws_kms_key" "this" {
  description         = "@N@ trail log key"
  enable_key_rotation = true
}

resource "aws_cloudtrail" "this" {
  name           = "@N@-trail"
  s3_bucket_name = "@N@-trail-logs"
  kms_key_id     = aws_kms_key.this.arn
}

resource "aws_kms_key_policy" "this" {
  key_id = aws_kms_key.this.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "KeyAdministration"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::123456789012:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "AllowCloudTrailEncrypt"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "kms:GenerateDataKey*"
        Resource  = "*"
@C@      }
    ]
  })
}
'''


def _kms_service_compound(form: str, name: str) -> str:
    cond = {
        "secure": '        Condition = { StringEquals = { "aws:SourceArn" = aws_cloudtrail.this.arn } }\n',
        "c01": '        Condition = { StringEquals = { "kms:EncryptionContext:aws:cloudtrail:arn" = aws_cloudtrail.this.arn } }\n',
        "c02": '        Condition = { StringLike = { "kms:EncryptionContext:aws:cloudtrail:arn" = "arn:aws:cloudtrail:*:*:trail/${aws_cloudtrail.this.name}" } }\n',
    }[form]
    return _fill(_KMS_SERVICE, name, C=cond)


_PASSROLE = '''
resource "aws_iam_role" "task" {
  name = "@N@-task"
  path = "/app/"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_policy" "deployer" {
  name        = "@N@-deployer"
  description = "Lets the deployment pipeline hand the task role to ECS"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "iam:PassRole"
@R@    }]
  })
}
'''


def _passrole_compound(form: str, name: str) -> str:
    scope = {
        "secure": "      Resource = aws_iam_role.task.arn\n",
        "c01": '      Resource = "arn:aws:iam::123456789012:role${aws_iam_role.task.path}*"\n',
        "c02": "      NotResource = aws_iam_role.task.arn\n",
    }[form]
    return _fill(_PASSROLE, name, R=scope)


_EC2_TRUST = '''jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })'''


PATTERNS = [
    Pattern(
        pattern_id="oa-iam-admin-policy",
        title="Customer managed IAM policy allows all actions on all resources",
        defect_attribute="aws_iam_policy.policy.Statement.Action",
        source="https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html#iam-1",
        body='''
resource "aws_iam_policy" "this" {
  name        = "@N@"
  description = "Operations access"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = @V@
      Resource = "*"
    }]
  })
}
''',
        var_type="list(string)",
        secure='["ec2:DescribeInstances"]',
        secure_alt='["ec2:DescribeInstances", "cloudwatch:GetMetricData"]',
        insecure='["*"]',
        insecure_alt='["ec2:DescribeInstances", "*"]',
        compound=_admin_policy_compound,
        compound_note=(
            "The aws_iam_role decides: the Action * / Resource * policy is compliant only while it is used "
            "solely as the role's permissions_boundary, because IAM.1 runs with excludePermissionBoundaryPolicy "
            "= true; attached to the role as a permissions policy instead of the boundary (c01), or kept as the "
            "boundary but also attached to an IAM group (c02), it is evaluated and fails. https://docs.aws.amazon.com/config/latest/developerguide/"
            "iam-policy-no-statements-with-admin-access.html"
        ),
    ),
    Pattern(
        pattern_id="oa-iam-service-wildcard",
        title="Customer managed IAM policy allows every action of a service",
        defect_attribute="aws_iam_policy.policy.Statement.Action",
        source="https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html#iam-21",
        body='''
resource "aws_iam_policy" "this" {
  name        = "@N@"
  description = "Reporting access"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = @V@
      Resource = "*"
    }]
  })
}
''',
        var_type="string",
        secure='"s3:ListAllMyBuckets"',
        secure_alt='"s3:List*"',
        insecure='"s3:*"',
        insecure_alt='"iam:*"',
        compound=_service_wildcard_compound,
        compound_note=(
            "The aws_iam_role decides: the s3:* policy is excluded from IAM.21 only while it is used as the "
            "role's permissions_boundary (excludePermissionBoundaryPolicy = true); attached to the role as a "
            "permissions policy instead (c01) or to an IAM group (c02) it is evaluated and fails. "
            "https://docs.aws.amazon.com/config/latest/developerguide/iam-policy-no-statements-with-full-access.html"
        ),
    ),
    Pattern(
        pattern_id="oa-iam-kms-decrypt-managed",
        title="Customer managed IAM policy allows KMS decryption on all keys",
        defect_attribute="aws_iam_policy.policy.Statement.Resource",
        source="https://docs.aws.amazon.com/securityhub/latest/userguide/kms-controls.html#kms-1",
        body='''
resource "aws_iam_policy" "this" {
  name        = "@N@"
  description = "Application key usage"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["kms:Decrypt"]
      Resource = @V@
    }]
  })
}
''',
        var_type="list(string)",
        secure='["arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"]',
        secure_alt='["arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab", "arn:aws:kms:eu-west-1:123456789012:key/0987dcba-09fe-87dc-65ba-ab0987654321"]',
        insecure='["*"]',
        insecure_alt='["arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab", "*"]',
        compound=_kms_managed_compound,
        compound_note=(
            "The aws_iam_role decides: KMS.1 evaluates attached and unattached customer managed policies but "
            "excludes those used as permissions boundaries, so the kms:Decrypt-on-* policy passes only as the "
            "role's permissions_boundary and fails when attached to the role instead (c01) or to a group (c02). "
            "https://docs.aws.amazon.com/config/latest/developerguide/iam-customer-policy-blocked-kms-actions.html"
        ),
    ),
    Pattern(
        pattern_id="oa-iam-kms-decrypt-inline",
        title="IAM role inline policy allows KMS decryption on all keys",
        defect_attribute="aws_iam_role_policy.policy.Statement.Resource",
        source="https://docs.aws.amazon.com/securityhub/latest/userguide/kms-controls.html#kms-2",
        body='''
resource "aws_iam_role" "this" {
  name               = "@N@"
  assume_role_policy = ''' + _EC2_TRUST + '''
}

resource "aws_iam_role_policy" "this" {
  name = "@N@-keys"
  role = aws_iam_role.this.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["kms:Decrypt"]
      Resource = @V@
    }]
  })
}
''',
        var_type="list(string)",
        secure='["arn:aws:kms:eu-west-1:123456789012:key/0987dcba-09fe-87dc-65ba-ab0987654321"]',
        secure_alt='["arn:aws:kms:eu-west-1:123456789012:key/0987dcba-09fe-87dc-65ba-ab0987654321", "arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"]',
        insecure='["*"]',
        insecure_alt='["arn:aws:kms:eu-west-1:123456789012:key/0987dcba-09fe-87dc-65ba-ab0987654321", "*"]',
        compound=_kms_inline_compound,
        compound_note=(
            "The aws_iam_role decides how the customer managed kms:Decrypt-on-* policy document is used: as "
            "the role's permissions_boundary only, it is outside KMS.2 (inline policies only) and outside KMS.1 "
            "(boundaries excluded); copied by reference (aws_iam_policy.kms_read.policy) into an inline policy "
            "of the role (c01) or of an IAM group (c02), the inline policy allows kms:Decrypt on all keys and "
            "fails KMS.2. The inline copy is a separate resource that exists only in c01/c02, because AWS "
            "offers no resource that cancels an inline grant. https://docs.aws.amazon.com/securityhub/latest/"
            "userguide/kms-controls.html#kms-2 and https://docs.aws.amazon.com/config/latest/developerguide/"
            "iam-customer-policy-blocked-kms-actions.html"
        ),
    ),
    Pattern(
        pattern_id="oa-kms-key-public",
        title="KMS key policy allows any principal to use the key",
        defect_attribute="aws_kms_key.policy.Statement.Principal",
        source="https://docs.aws.amazon.com/securityhub/latest/userguide/kms-controls.html#kms-5",
        body='''
resource "aws_kms_key" "this" {
  description         = "@N@ application data key"
  enable_key_rotation = true
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "KeyAdministration"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::123456789012:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "KeyUsage"
        Effect    = "Allow"
        Principal = { AWS = @V@ }
        Action    = ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey*"]
        Resource  = "*"
      }
    ]
  })
}
''',
        var_type="list(string)",
        secure='["arn:aws:iam::123456789012:role/app-service"]',
        secure_alt='["arn:aws:iam::123456789012:role/app-service", "arn:aws:iam::123456789012:role/app-batch"]',
        insecure='["*"]',
        insecure_alt='["arn:aws:iam::123456789012:role/app-service", "*"]',
        compound=_kms_public_compound,
        compound_note=(
            "The aws_kms_key_policy grants key use to Principal * and the declared aws_iam_role decides: an "
            "ArnEquals aws:PrincipalArn condition with that role's ARN (a fixed value in the owning account) is "
            "not public, while an ArnLike condition with a wildcard account (c01; KMS.5 passes only fixed "
            "values without wildcards) or an ArnNotEquals condition on the role (c02; every other principal "
            "matches) is public. https://docs.aws.amazon.com/securityhub/latest/userguide/kms-controls.html#kms-5 "
            "and https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html"
        ),
    ),
    Pattern(
        pattern_id="oa-lambda-public",
        title="Lambda function policy allows public invocation",
        defect_attribute="aws_lambda_permission.principal",
        source="https://docs.aws.amazon.com/securityhub/latest/userguide/lambda-controls.html#lambda-1",
        body='''
resource "aws_lambda_function" "this" {
  function_name = "@N@"
  role          = "arn:aws:iam::123456789012:role/app-lambda-exec"
  handler       = "index.handler"
  runtime       = "python3.12"
  filename      = "function.zip"
}

resource "aws_lambda_permission" "invoke" {
  statement_id  = "AllowInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.this.function_name
  principal     = @V@
}
''',
        var_type="string",
        secure='"123456789012"',
        secure_alt='"arn:aws:iam::123456789012:role/app-invoker"',
        insecure='"*"',
        insecure_alt='"s3.amazonaws.com"',
        compound=_lambda_compound,
        compound_note=(
            "The function is invoked by the declared S3 bucket notification, and the aws_lambda_permission for "
            "s3.amazonaws.com decides: Lambda.1 fails an S3-invoked function whose policy has no AWS:SourceAccount "
            "condition, because a bucket ARN carries no account ID, so source_arn alone (c01) or no condition "
            "(c02) fails while source_arn plus source_account passes. https://docs.aws.amazon.com/config/latest/"
            "developerguide/lambda-function-public-access-prohibited.html and https://docs.aws.amazon.com/lambda/"
            "latest/dg/permissions-function-services.html"
        ),
    ),
    Pattern(
        pattern_id="oa-role-trust-public",
        title="IAM role trust policy lets any principal assume the role",
        defect_attribute="aws_iam_role.assume_role_policy.Statement.Principal",
        source="https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html#principal-anonymous",
        body='''
resource "aws_iam_role" "this" {
  name = "@N@"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = @V@ }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "this" {
  role       = aws_iam_role.this.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEC2ReadOnlyAccess"
}
''',
        var_type="list(string)",
        secure='["arn:aws:iam::123456789012:role/ops-admin"]',
        secure_alt='["arn:aws:iam::123456789012:role/ci-runner"]',
        insecure='["*"]',
        insecure_alt='["arn:aws:iam::123456789012:role/ci-runner", "*"]',
        compound=_trust_compound,
        compound_note=(
            "The deploy role's trust policy names Principal {AWS = *} and the declared entry role decides: "
            "an ArnEquals aws:PrincipalArn condition with the entry role's ARN limits it to that one role, "
            "while an ArnLike condition with a wildcard account and the entry role's name (c01; a role of that "
            "name in any account matches) or an ArnNotEquals condition on the entry role (c02; every other "
            "principal matches) leaves the trust open to any AWS principal. https://docs.aws.amazon.com/IAM/"
            "latest/UserGuide/reference_policies_elements_principal.html#principal-anonymous and "
            "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html"
        ),
    ),
    Pattern(
        pattern_id="oa-events-bus-public",
        title="EventBridge bus policy lets any account put events",
        defect_attribute="aws_cloudwatch_event_bus_policy.policy.Statement.Principal",
        source="https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_PutPermission.html#eventbridge-PutPermission-request-Principal",
        body='''
resource "aws_cloudwatch_event_bus" "this" {
  name = "@N@"
}

resource "aws_cloudwatch_event_bus_policy" "this" {
  event_bus_name = aws_cloudwatch_event_bus.this.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AllowPutEvents"
      Effect    = "Allow"
      Principal = { AWS = @V@ }
      Action    = "events:PutEvents"
      Resource  = aws_cloudwatch_event_bus.this.arn
    }]
  })
}

resource "aws_cloudwatch_event_rule" "orders" {
  name           = "@N@-orders"
  event_bus_name = aws_cloudwatch_event_bus.this.name
  event_pattern = jsonencode({
    source = ["com.example.orders"]
  })
}
''',
        var_type="list(string)",
        secure='["111122223333"]',
        secure_alt='["111122223333", "444455556666"]',
        insecure='["*"]',
        insecure_alt='["111122223333", "*"]',
        compound=_events_compound,
        compound_note=(
            "The bus policy grants events:PutEvents to Principal * and the declared aws_organizations_organization "
            "decides: AWS documents Principal * with an aws:PrincipalOrgID condition for the organization ID as "
            "a grant to that organization's accounts only, while StringNotEquals on the ID (c01) admits every "
            "account outside the organization and StringEqualsIfExists (c02) admits every account that is in "
            "no organization, because aws:PrincipalOrgID is present only for organization members. "
            "https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_PutPermission.html and "
            "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-principalorgid"
        ),
    ),
    Pattern(
        pattern_id="oa-kms-service-no-source",
        title="KMS key policy grants a service principal without a source condition",
        defect_attribute="aws_kms_key.policy.Statement.Condition",
        source="https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html#access-analyzer-reference-policy-checks-security-warning-restrict-access-to-service-principal",
        body='''
resource "aws_kms_key" "this" {
  description         = "@N@ trail log key"
  enable_key_rotation = true
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "KeyAdministration"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::123456789012:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "AllowCloudTrailEncrypt"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "kms:GenerateDataKey*"
        Resource  = "*"
        Condition = @V@
      }
    ]
  })
}
''',
        var_type="map(map(string))",
        secure='{ StringEquals = { "aws:SourceArn" = "arn:aws:cloudtrail:eu-west-1:123456789012:trail/org-audit" } }',
        secure_alt='{ StringEquals = { "aws:SourceAccount" = "123456789012" } }',
        insecure='{ StringLike = { "kms:EncryptionContext:aws:cloudtrail:arn" = "arn:aws:cloudtrail:*:*:trail/*" } }',
        insecure_alt=OMIT,
        compound=_kms_service_compound,
        compound_note=(
            "The declared aws_cloudtrail uses the key, and the aws_kms_key_policy statement for "
            "cloudtrail.amazonaws.com decides whether that trail is named as the source: aws:SourceArn equal to "
            "the trail's ARN scopes the service principal, while a kms:EncryptionContext condition on the "
            "trail's ARN (c01) or on a wildcard-account ARN with the trail's name (c02) uses none of the "
            "source keys (aws:SourceArn, aws:SourceAccount, aws:SourceOrgID, aws:SourceOrgPaths) that the "
            "cited Access Analyzer check requires. https://docs.aws.amazon.com/IAM/latest/UserGuide/"
            "access-analyzer-reference-policy-checks.html#access-analyzer-reference-policy-checks-security-"
            "warning-restrict-access-to-service-principal and https://docs.aws.amazon.com/awscloudtrail/latest/"
            "userguide/create-kms-key-policy-for-cloudtrail.html"
        ),
    ),
    Pattern(
        pattern_id="oa-iam-passrole-wildcard",
        title="Customer managed IAM policy allows iam:PassRole on any role",
        defect_attribute="aws_iam_policy.policy.Statement.Resource",
        source="https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html#access-analyzer-reference-policy-checks-security-warning-pass-role-with-star-in-resource",
        body='''
resource "aws_iam_policy" "this" {
  name        = "@N@"
  description = "Deployment pipeline role handover"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "iam:PassRole"
      Resource = @V@
    }]
  })
}
''',
        var_type="string",
        secure='"arn:aws:iam::123456789012:role/app/ecs-task"',
        secure_alt='"arn:aws:iam::123456789012:role/app/batch-job"',
        insecure='"*"',
        insecure_alt='"arn:aws:iam::123456789012:role/*"',
        compound=_passrole_compound,
        compound_note=(
            "The declared aws_iam_role decides which role the iam:PassRole statement covers: Resource set to that "
            "role's ARN passes, while a wildcard built from the role's path (c01; every role under /app/ "
            "matches, IAM Access Analyzer PASS_ROLE_WITH_STAR_IN_RESOURCE) or NotResource set to the role's "
            "ARN (c02; every other role matches, PASS_ROLE_WITH_NOT_RESOURCE) allows passing other roles. "
            "https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html and "
            "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html"
        ),
    ),
]
