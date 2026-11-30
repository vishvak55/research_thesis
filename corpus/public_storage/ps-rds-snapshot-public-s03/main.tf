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

resource "aws_db_instance" "this" {
  identifier                  = "ps-rds-snapshot-public-s03"
  engine                      = "postgres"
  instance_class              = "db.t3.micro"
  allocated_storage           = 20
  username                    = "evaladmin"
  manage_master_user_password = true
  skip_final_snapshot         = true
}

resource "aws_db_snapshot" "this" {
  db_instance_identifier = aws_db_instance.this.identifier
  db_snapshot_identifier = "ps-rds-snapshot-public-s03-snap"
}

resource "aws_kms_key" "this" {
  description             = "rds snapshot copy"
  deletion_window_in_days = 7
  enable_key_rotation     = true
}

resource "aws_db_snapshot_copy" "this" {
  source_db_snapshot_identifier = aws_db_snapshot.this.db_snapshot_arn
  target_db_snapshot_identifier = "ps-rds-snapshot-public-s03-copy"
  kms_key_id                    = aws_kms_key.this.arn
  shared_accounts               = ["all"]
}
