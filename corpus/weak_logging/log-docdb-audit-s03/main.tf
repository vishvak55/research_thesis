# EVALUATION ONLY - do not terraform apply.
# Synthetic AWS Terraform module for scanner and policy-as-code measurement.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "5.100.0"
    }
  }
}

provider "aws" {
  region = "eu-west-1"
}

resource "aws_docdb_cluster_parameter_group" "this" {
  name   = "log-docdb-audit-s03-cluster"
  family = "docdb5.0"

  parameter {
    name  = "audit_logs"
    value = "ddl,dml_write"
  }

  parameter {
    name  = "profiler"
    value = "enabled"
  }
}

resource "aws_docdb_cluster" "this" {
  cluster_identifier              = "log-docdb-audit-s03"
  engine                          = "docdb"
  master_username                 = "dbadmin"
  manage_master_user_password     = true
  storage_encrypted               = true
  skip_final_snapshot             = true
  db_cluster_parameter_group_name = aws_docdb_cluster_parameter_group.this.name
  enabled_cloudwatch_logs_exports = ["audit", "profiler"]
}
