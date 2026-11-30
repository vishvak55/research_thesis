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
  name   = "tls-rds-mysql-transport-o02-params"
  family = "mysql5.7"

  parameter {
    name  = "require_secure_transport"
    value = "0"
  }

  parameter {
    name  = "character_set_server"
    value = "utf8mb4"
  }
}

resource "aws_db_instance" "this" {
  identifier                  = "tls-rds-mysql-transport-o02"
  engine                      = "mysql"
  engine_version              = "5.7.44-rds.20260902"
  instance_class              = "db.t3.micro"
  allocated_storage           = 20
  username                    = "dbadmin"
  manage_master_user_password = true
  storage_encrypted           = true
  skip_final_snapshot         = true
  parameter_group_name        = aws_db_parameter_group.this.name
}
