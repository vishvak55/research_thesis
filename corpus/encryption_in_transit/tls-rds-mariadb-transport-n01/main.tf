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
  name   = "tls-rds-mariadb-transport-n01-params"
  family = "mariadb11.4"

  parameter {
    name  = "require_secure_transport"
    value = var.config_value
  }

  parameter {
    name  = "character_set_server"
    value = "utf8mb4"
  }
}

resource "aws_db_instance" "this" {
  identifier                  = "tls-rds-mariadb-transport-n01"
  engine                      = "mariadb"
  engine_version              = "11.4.13"
  instance_class              = "db.t4g.micro"
  allocated_storage           = 20
  username                    = "dbadmin"
  manage_master_user_password = true
  storage_encrypted           = true
  skip_final_snapshot         = true
  parameter_group_name        = aws_db_parameter_group.this.name
}
