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

resource "aws_redshift_parameter_group" "this" {
  name   = "log-redshift-user-activity-c01-params"
  family = "redshift-1.0"

  parameter {
    name  = "enable_user_activity_logging"
    value = "true"
  }

  parameter {
    name  = "require_ssl"
    value = "true"
  }
}

resource "aws_redshift_parameter_group" "tuning" {
  name   = "log-redshift-user-activity-c01-tuning"
  family = "redshift-1.0"

  parameter {
    name  = "datestyle"
    value = "ISO, MDY"
  }

  parameter {
    name  = "require_ssl"
    value = "true"
  }
}

resource "aws_redshift_cluster" "this" {
  cluster_identifier           = "log-redshift-user-activity-c01"
  node_type                    = "ra3.xlplus"
  cluster_type                 = "multi-node"
  number_of_nodes              = 2
  database_name                = "analytics"
  master_username              = "dbadmin"
  manage_master_password       = true
  encrypted                    = true
  publicly_accessible          = false
  skip_final_snapshot          = true
  cluster_parameter_group_name = aws_redshift_parameter_group.tuning.name
}

resource "aws_redshift_logging" "this" {
  cluster_identifier   = aws_redshift_cluster.this.id
  log_destination_type = "cloudwatch"
  log_exports          = ["connectionlog", "useractivitylog", "userlog"]
}
