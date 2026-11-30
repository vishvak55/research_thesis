# EVALUATION ONLY - do not terraform apply.
# Synthetic AWS Terraform module for scanner and policy-as-code measurement.

resource "aws_docdb_cluster_parameter_group" "audit" {
  name   = "log-docdb-audit-n02-audit"
  family = "docdb5.0"

  parameter {
    name  = "audit_logs"
    value = "all"
  }
}

resource "aws_docdb_cluster" "this" {
  cluster_identifier              = "log-docdb-audit-n02"
  engine                          = "docdb"
  master_username                 = "dbadmin"
  manage_master_user_password     = true
  storage_encrypted               = true
  skip_final_snapshot             = true
  db_cluster_parameter_group_name = aws_docdb_cluster_parameter_group.audit.name
  enabled_cloudwatch_logs_exports = var.config_value
}
