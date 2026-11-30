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

resource "aws_docdb_cluster" "this" {
  cluster_identifier          = "enc-docdb-cluster-n01"
  engine                      = "docdb"
  master_username             = "docdbadmin"
  manage_master_user_password = true
  skip_final_snapshot         = true
  storage_encrypted           = var.config_value
}
