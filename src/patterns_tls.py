"""Encryption-in-transit patterns (AWS). See src/common.py for the framework and labelling rule."""

from __future__ import annotations

from .common import Pattern


def _deny_doc(resources: str, actions: str, transport: str) -> str:
    """aws_iam_policy_document that denies `actions` when aws:SecureTransport equals `transport`."""
    return f'''data "aws_iam_policy_document" "tls" {{
  statement {{
    sid       = "RequireTls"
    effect    = "Deny"
    actions   = {actions}
    resources = {resources}

    principals {{
      type        = "*"
      identifiers = ["*"]
    }}

    condition {{
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["{transport}"]
    }}
  }}
}}'''


# Policy compounds: secure = deny on aws:SecureTransport "false" attached by the policy resource;
# c01 = the attached deny tests "true" (HTTP still allowed); c02 = the document is never attached.
def _s3_compound(form: str, name: str) -> str:
    doc = _deny_doc('[aws_s3_bucket.this.arn, "${aws_s3_bucket.this.arn}/*"]', '["s3:*"]',
                    "true" if form == "c01" else "false")
    attach = '' if form == "c02" else '''resource "aws_s3_bucket_policy" "this" {
  bucket = aws_s3_bucket.this.id
  policy = data.aws_iam_policy_document.tls.json
}'''
    return f'''resource "aws_s3_bucket" "this" {{
  bucket = "{name}"
}}

{doc}

{attach}'''


def _sqs_compound(form: str, name: str) -> str:
    doc = _deny_doc('[aws_sqs_queue.this.arn]', '["sqs:*"]', "true" if form == "c01" else "false")
    attach = '' if form == "c02" else '''resource "aws_sqs_queue_policy" "this" {
  queue_url = aws_sqs_queue.this.id
  policy    = data.aws_iam_policy_document.tls.json
}'''
    return f'''resource "aws_sqs_queue" "this" {{
  name = "{name}"
}}

{doc}

{attach}'''


def _sns_compound(form: str, name: str) -> str:
    doc = _deny_doc('[aws_sns_topic.this.arn]', '["SNS:Publish"]', "true" if form == "c01" else "false")
    attach = '' if form == "c02" else '''resource "aws_sns_topic_policy" "this" {
  arn    = aws_sns_topic.this.arn
  policy = data.aws_iam_policy_document.tls.json
}'''
    return f'''resource "aws_sns_topic" "this" {{
  name = "{name}"
}}

{doc}

{attach}'''


def _efs_compound(form: str, name: str) -> str:
    transport = "true" if form == "c01" else "false"
    attach = '' if form == "c02" else '''resource "aws_efs_file_system_policy" "this" {
  file_system_id = aws_efs_file_system.this.id
  policy         = data.aws_iam_policy_document.tls.json
}'''
    return f'''resource "aws_efs_file_system" "this" {{
  creation_token = "{name}"
  encrypted      = true
}}

data "aws_iam_policy_document" "tls" {{
  statement {{
    sid       = "AllowMountTargetAccess"
    effect    = "Allow"
    actions   = ["elasticfilesystem:ClientMount", "elasticfilesystem:ClientWrite"]
    resources = [aws_efs_file_system.this.arn]

    principals {{
      type        = "AWS"
      identifiers = ["*"]
    }}

    condition {{
      test     = "Bool"
      variable = "elasticfilesystem:AccessedViaMountTarget"
      values   = ["true"]
    }}
  }}

  statement {{
    sid       = "RequireTls"
    effect    = "Deny"
    actions   = ["*"]
    resources = [aws_efs_file_system.this.arn]

    principals {{
      type        = "AWS"
      identifiers = ["*"]
    }}

    condition {{
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["{transport}"]
    }}
  }}
}}

{attach}'''


# Parameter-group patterns (DocumentDB, RDS, Aurora).
def _param_block(name: str, value: str) -> str:
    return f'''
  parameter {{
    name  = "{name}"
    value = "{value}"
  }}
'''


def _docdb_compound(form: str, name: str) -> str:
    # c01: attached group without a tls parameter; c02: group with tls1.2+ that the cluster never uses.
    tls = "" if form == "c01" else _param_block("tls", "tls1.2+")
    ref = "" if form == "c02" else "\n  db_cluster_parameter_group_name = aws_docdb_cluster_parameter_group.this.name"
    return f'''resource "aws_docdb_cluster_parameter_group" "this" {{
  name   = "{name}-cluster"
  family = "docdb5.0"
{tls}{_param_block("ttl_monitor", "enabled")}}}

resource "aws_docdb_cluster" "this" {{
  cluster_identifier              = "{name}"
  engine                          = "docdb"
  engine_version                  = "5.0.0"
  master_username                 = "docdbadmin"
  manage_master_user_password     = true
  storage_encrypted               = true
  skip_final_snapshot             = true{ref}
}}'''


_GROUP_DEFAULT = ("https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/parameter-groups-overview.html"
                  "#parameter-groups-overview.custom")
_SQLSERVER_EXTRA = '\n  license_model               = "license-included"'


def _db_resources(kind: str, name: str, engine: str, version: str, family: str, cls: str,
                  tls: str, value: str | None, other: tuple[str, str], extra: str, attach: bool) -> str:
    """A custom parameter group and the DB resource. value is the raw HCL value of the TLS
    parameter (None leaves the parameter out); attach=False leaves the group unused."""
    tls_param = "" if value is None else f'''
  parameter {{
    name  = "{tls}"
    value = {value}
  }}
'''
    if kind == "aurora":
        ref = "\n  db_cluster_parameter_group_name = aws_rds_cluster_parameter_group.this.name" if attach else ""
        return f'''resource "aws_rds_cluster_parameter_group" "this" {{
  name   = "{name}-params"
  family = "{family}"
{tls_param}{_param_block(*other)}}}

resource "aws_rds_cluster" "this" {{
  cluster_identifier              = "{name}"
  engine                          = "{engine}"
  engine_version                  = "{version}"
  master_username                 = "dbadmin"
  manage_master_user_password     = true
  storage_encrypted               = true
  skip_final_snapshot             = true{ref}
}}

resource "aws_rds_cluster_instance" "this" {{
  identifier         = "{name}-1"
  cluster_identifier = aws_rds_cluster.this.id
  instance_class     = "{cls}"
  engine             = aws_rds_cluster.this.engine
  engine_version     = aws_rds_cluster.this.engine_version
}}'''
    ref = "\n  parameter_group_name        = aws_db_parameter_group.this.name" if attach else ""
    return f'''resource "aws_db_parameter_group" "this" {{
  name   = "{name}-params"
  family = "{family}"
{tls_param}{_param_block(*other)}}}

resource "aws_db_instance" "this" {{
  identifier                  = "{name}"
  engine                      = "{engine}"
  engine_version              = "{version}"
  instance_class              = "{cls}"
  allocated_storage           = 20
  username                    = "dbadmin"
  manage_master_user_password = true
  storage_encrypted           = true{extra}
  skip_final_snapshot         = true{ref}
}}'''


def _param_pattern(kind: str, engine: str, main: tuple[str, str], obv: tuple[tuple[str, str], tuple[str, str]],
                   cls: str, tls: str, on: str, off: str, other: tuple[str, str], extra: str = "") -> dict:
    """Fields for a pattern whose TLS setting is a parameter in a custom parameter group.

    Obvious and indirect forms: the attached group sets the parameter on (secure) or off.
    The obvious modules use the two engine versions in obv (s01/o01, s02/o02); the indirect and
    compound modules use main, a version whose default is off. Compound: s03 attaches a group that sets it on; c01 declares that group but the DB resource
    does not use it (the default group applies); c02 attaches a group that leaves it out
    (the engine default applies).
    """
    def res(name: str, ver: tuple[str, str], value: str | None, attach: bool = True) -> str:
        return _db_resources(kind, name, engine, ver[0], ver[1], cls, tls, value, other, extra, attach)

    def obvious(key: str, name: str) -> str:
        return res(name, obv[1] if key in ("s02", "o02") else obv[0], f'"{on}"' if key[0] == "s" else f'"{off}"')

    def compound(form: str, name: str) -> str:
        return res(name, main, None if form == "c02" else f'"{on}"', attach=form != "c01")

    return dict(body=res("@N@", main, "@V@"), var_type="string", secure=f'"{on}"', secure_alt=f'"{on}"',
                insecure=f'"{off}"', insecure_alt=f'"{off}"', obvious=obvious, compound=compound)



def _policy_body(main: str, attach: str, resource: str) -> str:
    return f'''{main}

{attach}
  policy = jsonencode({{
    Version = "2012-10-17"
    Statement = [{{
      Sid       = "RequireTls"
      Effect    = "Deny"
      Principal = "*"
      Action    = @V@
      Resource  = {resource}
      Condition = {{ Bool = {{ "aws:SecureTransport" = "false" }} }}
    }}]
  }})
}}'''


PATTERNS = [
    Pattern(
        pattern_id="tls-s3-deny-http",
        title="S3 bucket policy does not deny all HTTP requests",
        defect_attribute="aws_s3_bucket_policy.policy.Statement.Action",
        source="https://docs.aws.amazon.com/securityhub/latest/userguide/s3-controls.html#s3-5",
        body=_policy_body(
            'resource "aws_s3_bucket" "this" {\n  bucket = "@N@"\n}',
            'resource "aws_s3_bucket_policy" "this" {\n  bucket = aws_s3_bucket.this.id',
            '[aws_s3_bucket.this.arn, "${aws_s3_bucket.this.arn}/*"]',
        ),
        var_type="list(string)",
        secure='["s3:*"]',
        secure_alt='["*"]',
        insecure='["s3:PutObject"]',
        insecure_alt='["s3:GetObject"]',
        compound=_s3_compound,
        compound_note=(
            "The aws_s3_bucket_policy resource decides: S3.5 passes only when the bucket policy denies "
            "requests with aws:SecureTransport false for all S3 actions; a deny on \"true\" or a policy "
            "document that is never attached leaves HTTP allowed. "
            "https://docs.aws.amazon.com/securityhub/latest/userguide/s3-controls.html#s3-5"
        ),
    ),
    Pattern(
        pattern_id="tls-docdb-tls",
        title="DocumentDB cluster parameter group does not require TLS 1.2 or later",
        defect_attribute="aws_docdb_cluster_parameter_group.parameter.tls",
        source="https://docs.aws.amazon.com/securityhub/latest/userguide/documentdb-controls.html#documentdb-6",
        body='''resource "aws_docdb_cluster_parameter_group" "this" {
  name   = "@N@-cluster"
  family = "docdb5.0"

  parameter {
    name  = "tls"
    value = @V@
  }
}

resource "aws_docdb_cluster" "this" {
  cluster_identifier              = "@N@"
  engine                          = "docdb"
  engine_version                  = "5.0.0"
  master_username                 = "docdbadmin"
  manage_master_user_password     = true
  storage_encrypted               = true
  db_cluster_parameter_group_name = aws_docdb_cluster_parameter_group.this.name
  skip_final_snapshot             = true
}''',
        var_type="string",
        secure='"tls1.2+"',
        secure_alt='"tls1.3+"',
        insecure='"disabled"',
        insecure_alt='"enabled"',
        compound=_docdb_compound,
        compound_note=(
            "The aws_docdb_cluster_parameter_group decides: if the attached group has no tls parameter, or the "
            "cluster does not use the custom group (so the default group applies), tls keeps its default value "
            "enabled, which DocumentDB.6 fails; tls1.2+, tls1.3+ and fips-140-3 pass. "
            "https://docs.aws.amazon.com/documentdb/latest/developerguide/cluster_parameter_groups-list_of_parameters.html "
            "https://docs.aws.amazon.com/documentdb/latest/developerguide/security.encryption.ssl.html"
        ),
    ),
    Pattern(
        pattern_id="tls-rds-pg-force-ssl",
        title="RDS for PostgreSQL instance parameter group does not force SSL",
        defect_attribute="aws_db_parameter_group.parameter.rds.force_ssl",
        source="https://docs.aws.amazon.com/securityhub/latest/userguide/rds-controls.html#rds-38",
        **_param_pattern("instance", "postgres", ("14.24", "postgres14"),
                         (("16.15", "postgres16"), ("17.11", "postgres17")),
                         "db.t4g.micro", "rds.force_ssl", "1", "0", ("timezone", "UTC")),
        compound_note=(
            "The aws_db_parameter_group decides: RDS.38 fails when rds.force_ssl in the group associated with "
            "the instance is 0. rds.force_ssl defaults to 0 for PostgreSQL 14 and older. The secure module "
            "attaches a custom group with rds.force_ssl = 1; c01 declares that group but the instance does not "
            "name it, so the default group (0) applies; c02 attaches a custom group that leaves rds.force_ssl "
            "out, so the default 0 applies. "
            "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/PostgreSQL.Concepts.General.SSL.html "
            + _GROUP_DEFAULT
        ),
    ),
    Pattern(
        pattern_id="tls-aurora-pg-force-ssl",
        title="Aurora PostgreSQL cluster parameter group does not force SSL",
        defect_attribute="aws_rds_cluster_parameter_group.parameter.rds.force_ssl",
        source="https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/AuroraPostgreSQL.Security.html"
               "#AuroraPostgreSQL.Security.SSL.Requiring",
        **_param_pattern("aurora", "aurora-postgresql", ("16.15", "aurora-postgresql16"),
                         (("17.11", "aurora-postgresql17"), ("15.19", "aurora-postgresql15")), "db.r6g.large", "rds.force_ssl", "1", "0",
                         ("timezone", "UTC")),
        compound_note=(
            "The aws_rds_cluster_parameter_group decides: SSL/TLS is required only when rds.force_ssl is 1, "
            "and it defaults to 0 for Aurora PostgreSQL 16 and older. The secure module attaches a custom "
            "cluster group with rds.force_ssl = 1; c01 declares that group but the cluster does not name it, "
            "so the default cluster group (0) applies; c02 attaches a custom group that leaves rds.force_ssl "
            "out, so the default 0 applies. "
            "https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/AuroraPostgreSQL.Security.html "
            "https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/parameter-groups-overview.html"
        ),
    ),
    Pattern(
        pattern_id="tls-rds-mysql-transport",
        title="RDS for MySQL instance parameter group does not require secure transport",
        defect_attribute="aws_db_parameter_group.parameter.require_secure_transport",
        source="https://docs.aws.amazon.com/securityhub/latest/userguide/rds-controls.html#rds-39",
        **_param_pattern("instance", "mysql", ("8.0.46", "mysql8.0"),
                         (("8.4.11", "mysql8.4"), ("5.7.44-rds.20260902", "mysql5.7")),
                         "db.t3.micro", "require_secure_transport", "1", "0",
                         ("character_set_server", "utf8mb4")),
        compound_note=(
            "The aws_db_parameter_group decides: RDS.39 fails when require_secure_transport in the group "
            "associated with the instance is 0 (off), and it is OFF by default. The secure module attaches a "
            "custom group that sets it to 1; c01 declares that group but the instance does not name it, so "
            "the default group applies; c02 attaches a custom group that leaves the parameter out. "
            "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/mysql-ssl-connections.require-ssl.html "
            + _GROUP_DEFAULT
        ),
    ),
    Pattern(
        pattern_id="tls-rds-mariadb-transport",
        title="RDS for MariaDB instance parameter group does not require secure transport",
        defect_attribute="aws_db_parameter_group.parameter.require_secure_transport",
        source="https://docs.aws.amazon.com/securityhub/latest/userguide/rds-controls.html#rds-44",
        **_param_pattern("instance", "mariadb", ("11.4.13", "mariadb11.4"),
                         (("11.8.9", "mariadb11.8"), ("10.11.19", "mariadb10.11")),
                         "db.t4g.micro", "require_secure_transport", "ON", "OFF",
                         ("character_set_server", "utf8mb4")),
        compound_note=(
            "The aws_db_parameter_group decides: RDS.44 fails unless require_secure_transport in the group "
            "associated with the instance is ON, and for MariaDB 11.4 and earlier it is OFF by default. The "
            "secure module attaches a custom group that sets it ON; c01 declares that group but the instance "
            "does not name it, so the default group applies; c02 attaches a custom group that leaves the "
            "parameter out. "
            "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/mariadb-ssl-connections.require-ssl.html "
            + _GROUP_DEFAULT
        ),
    ),
    Pattern(
        pattern_id="tls-rds-sqlserver-force-ssl",
        title="RDS for SQL Server instance parameter group does not force SSL",
        defect_attribute="aws_db_parameter_group.parameter.rds.force_ssl",
        source="https://docs.aws.amazon.com/securityhub/latest/userguide/rds-controls.html#rds-41",
        **_param_pattern("instance", "sqlserver-se", ("16.00.4295.3.v1", "sqlserver-se-16.0"),
                         (("15.00.4490.9.v1", "sqlserver-se-15.0"), ("14.00.3550.4.v1", "sqlserver-se-14.0")), "db.m6i.xlarge", "rds.force_ssl", "1", "0",
                         ("max degree of parallelism", "4"), _SQLSERVER_EXTRA),
        compound_note=(
            "The aws_db_parameter_group decides: RDS.41 fails when rds.force_ssl in the group associated with "
            "the instance is 0, and it is 0 (off) by default. The secure module attaches a custom group with "
            "rds.force_ssl = 1; c01 declares that group but the instance does not name it, so the default "
            "group applies; c02 attaches a custom group that leaves rds.force_ssl out. "
            "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/SQLServer.Concepts.General.SSL.Using.html "
            + _GROUP_DEFAULT
        ),
    ),
    Pattern(
        pattern_id="tls-sqs-deny-http",
        title="SQS queue policy does not deny all requests made without TLS",
        defect_attribute="aws_sqs_queue_policy.policy.Statement.Action",
        source="https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/"
               "sqs-security-best-practices.html#enforce-encryption-data-in-transit",
        body=_policy_body(
            'resource "aws_sqs_queue" "this" {\n  name = "@N@"\n}',
            'resource "aws_sqs_queue_policy" "this" {\n  queue_url = aws_sqs_queue.this.id',
            'aws_sqs_queue.this.arn',
        ),
        var_type="list(string)",
        secure='["sqs:*"]',
        secure_alt='["*"]',
        insecure='["sqs:SendMessage"]',
        insecure_alt='["sqs:ReceiveMessage"]',
        compound=_sqs_compound,
        compound_note=(
            "The aws_sqs_queue_policy resource decides: requests are forced to use TLS only by an attached "
            "queue policy using the aws:SecureTransport condition; a deny on \"true\" or an unattached policy "
            "document leaves HTTP allowed. https://docs.aws.amazon.com/AWSSimpleQueueService/latest/"
            "SQSDeveloperGuide/sqs-security-best-practices.html#enforce-encryption-data-in-transit"
        ),
    ),
    Pattern(
        pattern_id="tls-sns-deny-http",
        title="SNS topic policy does not deny publishing without TLS",
        defect_attribute="aws_sns_topic_policy.policy.Statement.Action",
        source="https://docs.aws.amazon.com/sns/latest/dg/sns-security-best-practices.html"
               "#enforce-encryption-data-in-transit",
        body=_policy_body(
            'resource "aws_sns_topic" "this" {\n  name = "@N@"\n}',
            'resource "aws_sns_topic_policy" "this" {\n  arn = aws_sns_topic.this.arn',
            'aws_sns_topic.this.arn',
        ),
        var_type="list(string)",
        secure='["SNS:Publish"]',
        secure_alt='["SNS:*"]',
        insecure='["SNS:Subscribe"]',
        insecure_alt='["SNS:GetTopicAttributes"]',
        compound=_sns_compound,
        compound_note=(
            "The aws_sns_topic_policy resource decides: an unencrypted topic accepts HTTP publishing unless an "
            "attached topic policy denies SNS:Publish when aws:SecureTransport is false; a deny on \"true\" or "
            "an unattached policy document leaves HTTP publishing allowed. "
            "https://docs.aws.amazon.com/sns/latest/dg/sns-security-best-practices.html"
            "#enforce-encryption-data-in-transit"
        ),
    ),
    Pattern(
        pattern_id="tls-efs-deny-plaintext",
        title="EFS file system policy does not deny clients that connect without TLS",
        defect_attribute="aws_efs_file_system_policy.policy.Statement.Action",
        source="https://docs.aws.amazon.com/efs/latest/ug/iam-access-control-nfs-efs.html"
               "#efs-condition-keys-for-nfs",
        body='''resource "aws_efs_file_system" "this" {
  creation_token = "@N@"
  encrypted      = true
}

resource "aws_efs_file_system_policy" "this" {
  file_system_id = aws_efs_file_system.this.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AllowMountTargetAccess"
        Effect    = "Allow"
        Principal = { AWS = "*" }
        Action    = ["elasticfilesystem:ClientMount", "elasticfilesystem:ClientWrite"]
        Resource  = aws_efs_file_system.this.arn
        Condition = { Bool = { "elasticfilesystem:AccessedViaMountTarget" = "true" } }
      },
      {
        Sid       = "RequireTls"
        Effect    = "Deny"
        Principal = { AWS = "*" }
        Action    = @V@
        Resource  = aws_efs_file_system.this.arn
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      }
    ]
  })
}''',
        var_type="list(string)",
        secure='["*"]',
        secure_alt='["elasticfilesystem:ClientMount", "elasticfilesystem:ClientWrite"]',
        insecure='["elasticfilesystem:ClientWrite"]',
        insecure_alt='["elasticfilesystem:ClientRootAccess"]',
        compound=_efs_compound,
        compound_note=(
            "The aws_efs_file_system_policy resource decides: without a file system policy the default policy "
            "grants full access to any client that reaches a mount target, and only a policy using "
            "aws:SecureTransport requires TLS; a deny on \"true\" or an unattached document leaves plaintext "
            "NFS allowed. https://docs.aws.amazon.com/efs/latest/ug/iam-access-control-nfs-efs.html"
        ),
    ),
]
