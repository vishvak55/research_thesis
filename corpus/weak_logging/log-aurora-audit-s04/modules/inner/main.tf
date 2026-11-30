# EVALUATION ONLY - do not terraform apply.
# Synthetic AWS Terraform module for scanner and policy-as-code measurement.

resource "aws_rds_cluster_parameter_group" "this" {
  name   = "log-aurora-audit-s04-cluster"
  family = "aurora-mysql8.0"

  parameter {
    name  = "server_audit_logging"
    value = var.config_value
  }

  parameter {
    name  = "server_audit_events"
    value = "CONNECT,QUERY"
  }
}

resource "aws_rds_cluster" "this" {
  cluster_identifier              = "log-aurora-audit-s04"
  engine                          = "aurora-mysql"
  engine_version                  = "8.0.mysql_aurora.3.08.0"
  master_username                 = "dbadmin"
  manage_master_user_password     = true
  storage_encrypted               = true
  skip_final_snapshot             = true
  enabled_cloudwatch_logs_exports = ["audit", "error", "general", "slowquery"]
  db_cluster_parameter_group_name = aws_rds_cluster_parameter_group.this.name
}
