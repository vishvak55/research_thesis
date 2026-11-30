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

resource "aws_db_instance" "seed" {
  identifier                  = "enc-rds-instance-c01-seed"
  engine                      = "postgres"
  engine_version              = "16"
  instance_class              = "db.t3.micro"
  allocated_storage           = 20
  username                    = "dbadmin"
  manage_master_user_password = true
  skip_final_snapshot         = true
  storage_encrypted           = false
}

resource "aws_db_snapshot" "seed" {
  db_instance_identifier = aws_db_instance.seed.identifier
  db_snapshot_identifier = "enc-rds-instance-c01-snap"
}

resource "aws_db_instance" "this" {
  identifier          = "enc-rds-instance-c01"
  instance_class      = "db.t3.micro"
  snapshot_identifier = aws_db_snapshot.seed.id
  skip_final_snapshot = true
}
