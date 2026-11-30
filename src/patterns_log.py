"""Weak logging patterns (AWS). See src/common.py for the framework and labelling rule."""

from __future__ import annotations

from .common import OMIT, Pattern

ACCOUNT = "111122223333"


# --- API Gateway REST execution logging (APIGateway.1) ----------------------

_APIGW_BASE = '''resource "aws_api_gateway_rest_api" "this" {
  name = "@N@"
}

resource "aws_api_gateway_resource" "items" {
  rest_api_id = aws_api_gateway_rest_api.this.id
  parent_id   = aws_api_gateway_rest_api.this.root_resource_id
  path_part   = "items"
}

resource "aws_api_gateway_method" "get" {
  rest_api_id   = aws_api_gateway_rest_api.this.id
  resource_id   = aws_api_gateway_resource.items.id
  http_method   = "GET"
  authorization = "AWS_IAM"
}

resource "aws_api_gateway_method" "post" {
  rest_api_id   = aws_api_gateway_rest_api.this.id
  resource_id   = aws_api_gateway_resource.items.id
  http_method   = "POST"
  authorization = "AWS_IAM"
}

resource "aws_api_gateway_integration" "get" {
  rest_api_id = aws_api_gateway_rest_api.this.id
  resource_id = aws_api_gateway_resource.items.id
  http_method = aws_api_gateway_method.get.http_method
  type        = "MOCK"
}

resource "aws_api_gateway_integration" "post" {
  rest_api_id = aws_api_gateway_rest_api.this.id
  resource_id = aws_api_gateway_resource.items.id
  http_method = aws_api_gateway_method.post.http_method
  type        = "MOCK"
}

resource "aws_api_gateway_deployment" "this" {
  rest_api_id = aws_api_gateway_rest_api.this.id
  depends_on  = [aws_api_gateway_integration.get, aws_api_gateway_integration.post]
}

resource "aws_cloudwatch_log_group" "access" {
  name              = "/apigateway/@N@/access"
  retention_in_days = 365
}

resource "aws_api_gateway_stage" "this" {
  rest_api_id          = aws_api_gateway_rest_api.this.id
  deployment_id        = aws_api_gateway_deployment.this.id
  stage_name           = "prod"
  xray_tracing_enabled = true

  access_log_settings {
    destination_arn = aws_cloudwatch_log_group.access.arn
    format          = "$context.requestId $context.identity.sourceIp $context.httpMethod $context.resourcePath $context.status"
  }
}
'''


def _apigw_settings(label: str, path: str, level: str) -> str:
    return f'''
resource "aws_api_gateway_method_settings" "{label}" {{
  rest_api_id = aws_api_gateway_rest_api.this.id
  stage_name  = aws_api_gateway_stage.this.stage_name
  method_path = "{path}"
  settings {{
    logging_level   = "{level}"
    metrics_enabled = true
  }}
}}
'''


def _apigw_compound(form: str, name: str) -> str:
    stage_wide = "" if form == "c02" else _apigw_settings("all", "*/*", "INFO")
    post_level = {"secure": "ERROR", "c01": "OFF", "c02": "INFO"}[form]
    return _APIGW_BASE.replace("@N@", name) + stage_wide + _apigw_settings("post", "items/POST", post_level)


# --- Aurora MySQL audit logging (RDS.45) ------------------------------------

def _aurora_cluster(name: str, group: str, depends: str) -> str:
    return f'''resource "aws_rds_cluster" "this" {{
  cluster_identifier              = "{name}"
  engine                          = "aurora-mysql"
  engine_version                  = "8.0.mysql_aurora.3.08.0"
  master_username                 = "dbadmin"
  manage_master_user_password     = true
  storage_encrypted               = true
  skip_final_snapshot             = true
  enabled_cloudwatch_logs_exports = ["audit", "error", "general", "slowquery"]
  db_cluster_parameter_group_name = {group}
{depends}}}
'''


def _aurora_group(label: str, name: str, params: list[tuple[str, str]]) -> str:
    blocks = "".join(f'''
  parameter {{
    name  = "{k}"
    value = {v}
  }}
''' for k, v in params)
    return f'''resource "aws_rds_cluster_parameter_group" "{label}" {{
  name   = "{name}"
  family = "aurora-mysql8.0"
{blocks}}}

'''


def _aurora_audit_group(logging: str, events: str | None) -> str:
    params = [("server_audit_logging", logging)]
    if events is not None:
        params.append(("server_audit_events", f'"{events}"'))
    return _aurora_group("this", "@N@-cluster", params)


_AURORA_BODY = _aurora_audit_group("@V@", "CONNECT,QUERY") + _aurora_cluster(
    "@N@", "aws_rds_cluster_parameter_group.this.name", "")


def _aurora_obvious(key: str, name: str) -> str:
    logging, events = {
        "s01": ('"1"', "CONNECT,QUERY"),
        "s02": ('"1"', "CONNECT,QUERY_DCL,QUERY_DDL"),
        "o01": ('"0"', "CONNECT,QUERY"),
        "o02": ('"1"', None),
    }[key]
    return _aurora_audit_group(logging, events) + _aurora_cluster(
        "@N@", "aws_rds_cluster_parameter_group.this.name", "")


def _aurora_compound(form: str, name: str) -> str:
    group = {
        "secure": "aws_rds_cluster_parameter_group.this.name",
        "c01": "aws_rds_cluster_parameter_group.tuning.name",
        "c02": '"default.aurora-mysql8.0"',
    }[form]
    return (
        _aurora_audit_group('"1"', "CONNECT,QUERY")
        + _aurora_group("tuning", "@N@-tuning", [("character_set_server", '"utf8mb4"')])
        + _aurora_cluster("@N@", group, "")
    ).replace("@N@", name)


# --- VPC flow logs (EC2.6) ---------------------------------------------------

_VPC_BASE = f'''resource "aws_vpc" "this" {{
  cidr_block = "10.40.0.0/16"
  tags = {{
    Name = "@N@"
  }}
}}

resource "aws_cloudwatch_log_group" "flow" {{
  name              = "/vpc/@N@/flow-logs"
  retention_in_days = 365
}}
'''

_FLOW_ROLE = f"arn:aws:iam::{ACCOUNT}:role/vpc-flow-logs-delivery"


def _vpc_compound(form: str, name: str) -> str:
    vpc = '"vpc-0a1b2c3d4e5f67890"' if form == "c02" else "aws_vpc.this.id"
    traffic = "ACCEPT" if form == "c01" else "REJECT"
    return _VPC_BASE.replace("@N@", name) + f'''
resource "aws_flow_log" "this" {{
  vpc_id               = {vpc}
  traffic_type         = "{traffic}"
  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.flow.arn
  iam_role_arn         = "{_FLOW_ROLE}"
}}
'''


_VPC_ONLY = '''resource "aws_vpc" "this" {
  cidr_block = "10.40.0.0/16"
  tags = {
    Name = "@N@"
  }
}
'''

_VPC_FLOW_BODY = _VPC_ONLY + f'''
resource "aws_flow_log" "this" {{
  vpc_id               = aws_vpc.this.id
  traffic_type         = @V@
  log_destination_type = "s3"
  log_destination      = "arn:aws:s3:::central-vpc-flow-logs-{ACCOUNT}"
}}
'''


def _vpc_obvious(key: str, name: str) -> str:
    if key == "o02":
        return _VPC_ONLY
    value = {"s01": '"REJECT"', "s02": '"ALL"', "o01": '"ACCEPT"'}[key]
    return _VPC_FLOW_BODY.replace("@V@", value)


# --- DocumentDB audit logs to CloudWatch Logs (DocumentDB.4) ----------------

_DOCDB_BODY = '''resource "aws_docdb_cluster_parameter_group" "audit" {
  name   = "@N@-audit"
  family = "docdb5.0"

  parameter {
    name  = "audit_logs"
    value = "all"
  }
}

resource "aws_docdb_cluster" "this" {
  cluster_identifier              = "@N@"
  engine                          = "docdb"
  master_username                 = "dbadmin"
  manage_master_user_password     = true
  storage_encrypted               = true
  skip_final_snapshot             = true
  db_cluster_parameter_group_name = aws_docdb_cluster_parameter_group.audit.name
  enabled_cloudwatch_logs_exports = @V@
}
'''


def _docdb_compound(form: str, name: str) -> str:
    audit = {
        "secure": '''
  parameter {
    name  = "audit_logs"
    value = "ddl,dml_write"
  }
''',
        "c01": '''
  parameter {
    name  = "audit_logs"
    value = "none"
  }
''',
        "c02": "",
    }[form]
    return f'''resource "aws_docdb_cluster_parameter_group" "this" {{
  name   = "{name}-cluster"
  family = "docdb5.0"
{audit}
  parameter {{
    name  = "profiler"
    value = "enabled"
  }}
}}

resource "aws_docdb_cluster" "this" {{
  cluster_identifier              = "{name}"
  engine                          = "docdb"
  master_username                 = "dbadmin"
  manage_master_user_password     = true
  storage_encrypted               = true
  skip_final_snapshot             = true
  db_cluster_parameter_group_name = aws_docdb_cluster_parameter_group.this.name
  enabled_cloudwatch_logs_exports = ["audit", "profiler"]
}}
'''


# --- CloudTrail trails (CloudTrail.1, S3.22) ---------------------------------

_TRAIL_LOGS = '''resource "aws_cloudwatch_log_group" "trail" {
  name              = "/cloudtrail/@N@"
  retention_in_days = 365
}

'''

_S3_ALL = '"arn:aws:s3"'
_S3_ONE = f'"arn:aws:s3:::app-data-{ACCOUNT}/"'


def _selector(rw: str, management: bool, s3: str | None) -> str:
    data = f'''
    data_resource {{
      type   = "AWS::S3::Object"
      values = [{s3}]
    }}
''' if s3 is not None else ""
    return f'''
  event_selector {{
    read_write_type           = {rw}
    include_management_events = {"true" if management else "false"}
{data}  }}
'''


def _trail(label: str, suffix: str, multi: str, selectors: list[tuple[str, bool, str | None]]) -> str:
    blocks = "".join(_selector(*s) for s in selectors)
    return f'''resource "aws_cloudtrail" "{label}" {{
  name                          = "@N@{suffix}"
  s3_bucket_name                = "central-cloudtrail-{ACCOUNT}"
  s3_key_prefix                 = "@N@{suffix}"
  is_multi_region_trail         = {multi}
  include_global_service_events = true
  enable_log_file_validation    = true
  cloud_watch_logs_group_arn    = "${{aws_cloudwatch_log_group.trail.arn}}:*"
  cloud_watch_logs_role_arn     = "arn:aws:iam::{ACCOUNT}:role/cloudtrail-to-cloudwatch"
{blocks}}}

'''


_ALL = '"All"'

# CloudTrail.1: at least one multi-Region trail with read and write management events.
_CT_BODY = _TRAIL_LOGS + _trail("account", "", "@V@", [(_ALL, True, _S3_ALL)])


def _ct_obvious(key: str, name: str) -> str:
    multi, selectors = {
        "s01": ("true", [(_ALL, True, _S3_ALL)]),
        "o01": ("false", [(_ALL, True, _S3_ALL)]),
        "s02": ("true", [(_ALL, True, None), (_ALL, False, _S3_ALL)]),
        "o02": ("true", [('"WriteOnly"', True, None), (_ALL, False, _S3_ALL)]),
    }[key]
    return _TRAIL_LOGS + _trail("account", "", multi, selectors)


def _ct_compound(form: str, name: str) -> str:
    partner = {
        "secure": [(_ALL, True, None), (_ALL, False, _S3_ALL)],
        "c01": [('"ReadOnly"', True, None), (_ALL, False, _S3_ALL)],
        "c02": [(_ALL, False, _S3_ALL)],
    }[form]
    return (
        _TRAIL_LOGS
        + _trail("regional", "-regional", "false", [(_ALL, True, None), (_ALL, False, _S3_ALL)])
        + _trail("account", "", "true", partner)
    ).replace("@N@", name)


# S3.22: a multi-Region trail that logs write data events for all S3 buckets.
_S3DE_BODY = _TRAIL_LOGS + _trail("data", "", "true", [(_ALL, True, None), ("@V@", False, _S3_ALL)])


def _s3de_obvious(key: str, name: str) -> str:
    selectors = {
        "s01": [(_ALL, True, None), (_ALL, False, _S3_ALL)],
        "o01": [(_ALL, True, None), ('"ReadOnly"', False, _S3_ALL)],
        "s02": [(_ALL, True, None), ('"WriteOnly"', False, _S3_ALL), ('"ReadOnly"', False, _S3_ALL)],
        "o02": [(_ALL, True, None), ('"WriteOnly"', False, _S3_ONE), ('"ReadOnly"', False, _S3_ALL)],
    }[key]
    return _TRAIL_LOGS + _trail("data", "", "true", selectors)


def _s3de_compound(form: str, name: str) -> str:
    multi, s3 = {"secure": ("true", _S3_ALL), "c01": ("false", _S3_ALL), "c02": ("true", _S3_ONE)}[form]
    return (
        _TRAIL_LOGS
        + _trail("main", "", "true", [(_ALL, True, None)])
        + _trail("objects", "-objects", multi, [(_ALL, False, s3)])
    ).replace("@N@", name)


# --- Redshift user activity log (Redshift database audit logging guide) ------

def _rs_group(label: str, suffix: str, params: list[tuple[str, str]]) -> str:
    blocks = "".join(f'''
  parameter {{
    name  = "{k}"
    value = {v}
  }}
''' for k, v in params)
    return f'''resource "aws_redshift_parameter_group" "{label}" {{
  name   = "@N@{suffix}"
  family = "redshift-1.0"
{blocks}}}

'''


def _rs_cluster(group: str) -> str:
    return f'''resource "aws_redshift_cluster" "this" {{
  cluster_identifier           = "@N@"
  node_type                    = "ra3.xlplus"
  cluster_type                 = "multi-node"
  number_of_nodes              = 2
  database_name                = "analytics"
  master_username              = "dbadmin"
  manage_master_password       = true
  encrypted                    = true
  publicly_accessible          = false
  skip_final_snapshot          = true
  cluster_parameter_group_name = {group}
}}

'''


_RS_ALL_LOGS = '["connectionlog", "useractivitylog", "userlog"]'


def _rs_logging(exports: str | None) -> str:
    if exports is None:
        return f'''resource "aws_redshift_logging" "this" {{
  cluster_identifier   = aws_redshift_cluster.this.id
  log_destination_type = "s3"
  bucket_name          = "central-redshift-logs-{ACCOUNT}"
  s3_key_prefix        = "@N@/"
}}
'''
    return f'''resource "aws_redshift_logging" "this" {{
  cluster_identifier   = aws_redshift_cluster.this.id
  log_destination_type = "cloudwatch"
  log_exports          = {exports}
}}
'''


def _rs_activity_group(value: str) -> str:
    return _rs_group("this", "-params", [("enable_user_activity_logging", value), ("require_ssl", '"true"')])


_RS_BODY = _rs_activity_group("@V@") + _rs_cluster("aws_redshift_parameter_group.this.name") + _rs_logging(_RS_ALL_LOGS)


def _rs_obvious(key: str, name: str) -> str:
    value = '"true"' if key in ("s01", "s02") else '"false"'
    exports = _RS_ALL_LOGS if key in ("s01", "o01") else None
    return _rs_activity_group(value) + _rs_cluster("aws_redshift_parameter_group.this.name") + _rs_logging(exports)


def _rs_compound(form: str, name: str) -> str:
    group = "aws_redshift_parameter_group.tuning.name" if form == "c01" else "aws_redshift_parameter_group.this.name"
    logging = "" if form == "c02" else _rs_logging(_RS_ALL_LOGS)
    return (
        _rs_activity_group('"true"')
        + _rs_group("tuning", "-tuning", [("datestyle", '"ISO, MDY"'), ("require_ssl", '"true"')])
        + _rs_cluster(group)
        + logging
    ).replace("@N@", name)



# --- Elastic Beanstalk settings (ElasticBeanstalk.1 and .3) -----------------

def _eb_settings(
    stream: str | None,
    retention: str | None = '"365"',
    health: str | None = '"enhanced"',
    health_auth: bool = False,
) -> str:
    rows = [
        ("aws:autoscaling:launchconfiguration", "IamInstanceProfile", '"aws-elasticbeanstalk-ec2-role"'),
        ("aws:elasticbeanstalk:environment", "ServiceRole",
         f'"arn:aws:iam::{ACCOUNT}:role/aws-elasticbeanstalk-service-role"'),
    ]
    if health is not None:
        rows.append(("aws:elasticbeanstalk:healthreporting:system", "SystemType", health))
    if retention is not None:
        rows.append(("aws:elasticbeanstalk:cloudwatch:logs", "RetentionInDays", retention))
    if stream is not None:
        rows.append(("aws:elasticbeanstalk:cloudwatch:logs", "StreamLogs", stream))
    if health_auth:
        rows.append(("aws:elasticbeanstalk:healthreporting:system", "EnhancedHealthAuthEnabled", '"true"'))
    return "".join(
        f'''
  setting {{
    namespace = "{ns}"
    name      = "{n}"
    value     = {v}
  }}
''' for ns, n, v in rows)


_EB_STACK = "64bit Amazon Linux 2023 v4.3.0 running Python 3.11"
_EB_STACK_NODE = "64bit Amazon Linux 2023 v6.1.0 running Node.js 20"


def _eb_env(stack: str, settings: str) -> str:
    return f'''resource "aws_elastic_beanstalk_application" "this" {{
  name = "@N@"
}}

resource "aws_elastic_beanstalk_environment" "this" {{
  name                = "@N@"
  application         = aws_elastic_beanstalk_application.this.name
  solution_stack_name = "{stack}"
{settings}}}
'''


def _eb_template(stack: str, settings: str, name: str) -> str:
    return f'''resource "aws_elastic_beanstalk_application" "this" {{
  name = "{name}"
}}

resource "aws_elastic_beanstalk_configuration_template" "this" {{
  name                = "{name}-config"
  application         = aws_elastic_beanstalk_application.this.name
  solution_stack_name = "{stack}"
{settings}}}

resource "aws_elastic_beanstalk_environment" "this" {{
  name          = "{name}"
  application   = aws_elastic_beanstalk_application.this.name
  template_name = aws_elastic_beanstalk_configuration_template.this.name
}}
'''


_EB_BODY = _eb_env(_EB_STACK, _eb_settings("@V@"))


def _eb_compound(form: str, name: str) -> str:
    stream = {"secure": '"true"', "c01": '"false"', "c02": None}[form]
    return _eb_template(_EB_STACK, _eb_settings(stream), name)


def _eb_health_obvious(key: str, name: str) -> str:
    health = {"s01": '"enhanced"', "s02": '"enhanced"', "o01": '"basic"', "o02": None}[key]
    return _eb_env(_EB_STACK_NODE, _eb_settings('"true"', health=health, health_auth=key in ("s02", "o02")))


def _eb_health_compound(form: str, name: str) -> str:
    health = {"secure": '"enhanced"', "c01": '"basic"', "c02": None}[form]
    return _eb_template(_EB_STACK_NODE, _eb_settings('"true"', health=health), name)


# --- ECS Container Insights (ECS.12) ----------------------------------------

_ECS_ONLY = '''resource "aws_ecs_cluster" "this" {
  name = "@N@"
}
'''

_ECS_BODY = '''resource "aws_ecs_cluster" "this" {
  name = "@N@"

  setting {
    name  = "containerInsights"
    value = @V@
  }
}
'''


def _ecs_obvious(key: str, name: str) -> str:
    if key == "o02":
        return _ECS_ONLY
    value = {"s01": '"enabled"', "s02": '"enhanced"', "o01": '"disabled"'}[key]
    return _ECS_BODY.replace("@V@", value)


def _ecs_compound(form: str, name: str) -> str:
    value = "disabled" if form == "c01" else "enabled"
    cluster_setting = '''
  setting {
    name  = "containerInsights"
    value = "disabled"
  }
''' if form == "c02" else ""
    return f'''resource "aws_ecs_account_setting_default" "insights" {{
  name  = "containerInsights"
  value = "{value}"
}}

resource "aws_ecs_cluster" "this" {{
  name       = "{name}"
  depends_on = [aws_ecs_account_setting_default.insights]
{cluster_setting}}}
'''


SH = "https://docs.aws.amazon.com/securityhub/latest/userguide"

PATTERNS = [
    Pattern(
        pattern_id="log-apigw-exec",
        title="API Gateway REST stage does not log every method",
        defect_attribute="aws_api_gateway_method_settings.settings.logging_level",
        source=f"{SH}/apigateway-controls.html#apigateway-1",
        body=_APIGW_BASE + '''
resource "aws_api_gateway_method_settings" "all" {
  rest_api_id = aws_api_gateway_rest_api.this.id
  stage_name  = aws_api_gateway_stage.this.stage_name
  method_path = "*/*"
  settings {
    logging_level   = @V@
    metrics_enabled = true
  }
}
''',
        var_type="string",
        secure='"INFO"',
        secure_alt='"ERROR"',
        insecure='"OFF"',
        insecure_alt=OMIT,
        compound=_apigw_compound,
        compound_note=(
            "The stage's execution logging is set by the separate aws_api_gateway_method_settings resources: "
            "the */* settings apply to all methods and a method-level entry overrides them, logging is on only "
            "where loggingLevel is set to ERROR or INFO, and the AWS Config rule fails a stage unless all methods "
            "log at ERROR or INFO. "
            "https://docs.aws.amazon.com/apigateway/latest/developerguide/rest-api-execution-logging.html "
            "https://docs.aws.amazon.com/apigateway/latest/developerguide/set-up-stages.html "
            "https://docs.aws.amazon.com/config/latest/developerguide/api-gw-execution-logging-enabled.html"
        ),
    ),
    Pattern(
        pattern_id="log-aurora-audit",
        title="Aurora MySQL cluster without audit logging in its parameter group",
        defect_attribute="aws_rds_cluster_parameter_group.parameter.server_audit_logging",
        source=f"{SH}/rds-controls.html#rds-45",
        body=_AURORA_BODY,
        var_type="string",
        secure='"1"',
        secure_alt='"1"',
        insecure='"0"',
        insecure_alt='"0"',
        compound=_aurora_compound,
        compound_note=(
            "Audit logging is decided by which aws_rds_cluster_parameter_group the cluster uses "
            "(db_cluster_parameter_group_name): the audit parameters are set \"in the parameter group used by "
            "your DB cluster\", server_audit_logging defaults to OFF and server_audit_events to an empty string, "
            "and RDS.45 fails a cluster whose associated group does not set server_audit_logging to 1 or leaves "
            "server_audit_events empty. The module declares a group that turns auditing on; the cluster uses it "
            "(secure), a second declared group without the audit parameters (c01), or the AWS default group "
            "default.aurora-mysql8.0 (c02). "
            "https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/AuroraMySQL.Auditing.html "
            f"{SH}/rds-controls.html#rds-45"
        ),
        obvious=_aurora_obvious,
    ),
    Pattern(
        pattern_id="log-vpc-flow",
        title="VPC has no flow log that captures rejected traffic",
        defect_attribute="aws_flow_log.traffic_type",
        source=f"{SH}/ec2-controls.html#ec2-6",
        body=_VPC_FLOW_BODY,
        var_type="string",
        secure='"REJECT"',
        secure_alt='"ALL"',
        insecure='"ACCEPT"',
        insecure_alt='"ACCEPT"',
        compound=_vpc_compound,
        compound_note=(
            "Flow logging for the VPC is provided only by a separate aws_flow_log resource attached to that VPC; "
            "EC2.6 needs one with filter Reject or All. https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs.html "
            f"{SH}/ec2-controls.html#ec2-6"
        ),
        obvious=_vpc_obvious,
    ),
    Pattern(
        pattern_id="log-docdb-audit",
        title="DocumentDB cluster does not publish audit logs to CloudWatch Logs",
        defect_attribute="aws_docdb_cluster.enabled_cloudwatch_logs_exports",
        source="https://docs.aws.amazon.com/documentdb/latest/developerguide/event-auditing.html#event-auditing-enabling-auditing",
        body=_DOCDB_BODY,
        var_type="list(string)",
        secure='["audit"]',
        secure_alt='["audit", "profiler"]',
        insecure='["profiler"]',
        insecure_alt=OMIT,
        compound=_docdb_compound,
        compound_note=(
            "Whether the cluster produces audit logs is set by the audit_logs parameter in its cluster parameter "
            "group (aws_docdb_cluster_parameter_group). The DocumentDB guide says: \"Enabling auditing on a "
            "cluster is a two-step process. Ensure that both steps are completed, or audit logs will not be sent "
            "to CloudWatch Logs\" (step 1: enable the audit_logs cluster parameter; step 2: enable CloudWatch Logs "
            "export), and \"The default value for the audit_logs cluster parameter is none\". The pattern's "
            "source is therefore this guide, not Security Hub DocumentDB.4, whose AWS Config rule "
            "(docdb-cluster-audit-logging-enabled) checks the log export only and would pass c01 and c02. "
            "https://docs.aws.amazon.com/documentdb/latest/developerguide/event-auditing.html "
            f"{SH}/documentdb-controls.html#documentdb-4"
        ),
    ),
    Pattern(
        pattern_id="log-cloudtrail-multiregion",
        title="No multi-Region CloudTrail trail with read and write management events",
        defect_attribute="aws_cloudtrail.is_multi_region_trail",
        source=f"{SH}/cloudtrail-controls.html#cloudtrail-1",
        body=_CT_BODY,
        var_type="bool",
        secure="true",
        secure_alt="true",
        insecure="false",
        insecure_alt="false",
        compound=_ct_compound,
        compound_note=(
            "CloudTrail.1 is evaluated for the account: it passes if at least one multi-Region trail captures "
            "read and write management events. Every compound module has a single-Region trail "
            "(aws_cloudtrail.regional), which cannot pass the control, and a second, multi-Region trail "
            "(aws_cloudtrail.account) that decides the outcome: with read and write management events it passes "
            "(secure); it logs only read management events (c01, read_write_type ReadOnly) or no management events "
            "(c02, include_management_events false). "
            f"{SH}/cloudtrail-controls.html#cloudtrail-1 "
            "https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_EventSelector.html"
        ),
        obvious=_ct_obvious,
    ),
    Pattern(
        pattern_id="log-s3-data-events",
        title="No multi-Region CloudTrail trail logs S3 write data events for all buckets",
        defect_attribute="aws_cloudtrail.event_selector.read_write_type",
        source=f"{SH}/s3-controls.html#s3-22",
        body=_S3DE_BODY,
        var_type="string",
        secure='"All"',
        secure_alt='"All"',
        insecure='"ReadOnly"',
        insecure_alt='"ReadOnly"',
        compound=_s3de_compound,
        compound_note=(
            "S3.22 is evaluated for the account: it passes if a multi-Region trail logs write (or all) data events "
            "for all S3 buckets (data resource arn:aws:s3). Every compound module has a multi-Region trail "
            "(aws_cloudtrail.main) that logs management events only, and a second trail (aws_cloudtrail.objects) "
            "that decides the outcome: multi-Region with S3 data events for all buckets passes (secure); the same "
            "trail as a single-Region trail (c01) or logging one bucket only (c02) does not. "
            f"{SH}/s3-controls.html#s3-22 "
            "https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_DataResource.html"
        ),
        obvious=_s3de_obvious,
    ),
    Pattern(
        pattern_id="log-eb-health",
        title="Elastic Beanstalk environment without enhanced health reporting",
        defect_attribute="aws_elastic_beanstalk_environment.setting.SystemType",
        source=f"{SH}/elasticbeanstalk-controls.html#elasticbeanstalk-1",
        body=_eb_env(_EB_STACK_NODE, _eb_settings('"true"', health="@V@")),
        var_type="string",
        secure='"enhanced"',
        secure_alt='"enhanced"',
        insecure='"basic"',
        insecure_alt='"basic"',
        compound=_eb_health_compound,
        compound_note=(
            "The environment takes options it does not set directly from its saved configuration "
            "(aws_elastic_beanstalk_configuration_template), and SystemType defaults to basic. "
            "https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/command-options.html "
            "https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/command-options-general.html"
        ),
        obvious=_eb_health_obvious,
    ),
    Pattern(
        pattern_id="log-redshift-user-activity",
        title="Redshift cluster without the user activity log",
        defect_attribute="aws_redshift_parameter_group.parameter.enable_user_activity_logging",
        source="https://docs.aws.amazon.com/redshift/latest/mgmt/db-auditing.html#db-auditing-cloudwatch-provisioned",
        body=_RS_BODY,
        var_type="string",
        secure='"true"',
        secure_alt='"true"',
        insecure='"false"',
        insecure_alt='"false"',
        compound=_rs_compound,
        compound_note=(
            "The user activity log needs both audit logging (aws_redshift_logging) and the "
            "enable_user_activity_logging parameter in the parameter group the cluster uses: \"If you enable only "
            "the audit logging feature, but not the associated parameter, the database audit logs log information "
            "for only the connection log and user log\"; the parameter is false by default; "
            "audit logging is not turned on by default. Every compound module declares a group that turns the "
            "parameter on and a second group without it. Secure: the cluster uses the first group and "
            "aws_redshift_logging turns audit logging on. c01: the cluster uses the second group. c02: the cluster "
            "uses the first group but no aws_redshift_logging is declared, so audit logging stays off. No Security "
            "Hub control checks this parameter; Redshift.4 (audit logging enabled) passes in every module except c02. "
            "https://docs.aws.amazon.com/redshift/latest/mgmt/db-auditing.html "
            f"{SH}/redshift-controls.html#redshift-4"
        ),
        obvious=_rs_obvious,
    ),
    Pattern(
        pattern_id="log-eb-stream",
        title="Elastic Beanstalk environment does not stream logs to CloudWatch",
        defect_attribute="aws_elastic_beanstalk_environment.setting.StreamLogs",
        source=f"{SH}/elasticbeanstalk-controls.html#elasticbeanstalk-3",
        body=_EB_BODY,
        var_type="bool",
        secure="true",
        secure_alt='"true"',
        insecure="false",
        insecure_alt='"false"',
        compound=_eb_compound,
        compound_note=(
            "The environment takes options it does not set directly from its saved configuration "
            "(aws_elastic_beanstalk_configuration_template), and StreamLogs defaults to false. "
            "https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/command-options.html "
            "https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/command-options-general.html"
        ),
    ),
    Pattern(
        pattern_id="log-ecs-insights",
        title="ECS cluster without Container Insights",
        defect_attribute="aws_ecs_cluster.setting.containerInsights",
        source=f"{SH}/ecs-controls.html#ecs-12",
        body=_ECS_BODY,
        var_type="string",
        secure='"enabled"',
        secure_alt='"enhanced"',
        insecure='"disabled"',
        insecure_alt='"disabled"',
        compound=_ecs_compound,
        compound_note=(
            "A cluster created without its own setting takes the containerInsights account setting "
            "(aws_ecs_account_setting_default), which defaults to disabled; a setting given on the cluster "
            "overrides the account setting. "
            "https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ecs-account-settings.html "
            "https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_CreateCluster.html"
        ),
        obvious=_ecs_obvious,
    ),
]
