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

resource "aws_db_parameter_group" "this" {
  name   = "tls-rds-sqlserver-force-ssl-o02-params"
  family = "sqlserver-se-14.0"

  parameter {
    name  = "rds.force_ssl"
    value = "0"
  }

  parameter {
    name  = "max degree of parallelism"
    value = "4"
  }
}

resource "aws_db_instance" "this" {
  identifier                  = "tls-rds-sqlserver-force-ssl-o02"
  engine                      = "sqlserver-se"
  engine_version              = "14.00.3550.4.v1"
  instance_class              = "db.m6i.xlarge"
  allocated_storage           = 20
  username                    = "dbadmin"
  manage_master_user_password = true
  storage_encrypted           = true
  license_model               = "license-included"
  skip_final_snapshot         = true
  parameter_group_name        = aws_db_parameter_group.this.name
}
