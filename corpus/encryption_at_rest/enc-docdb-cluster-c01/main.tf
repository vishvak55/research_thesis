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

resource "aws_docdb_cluster" "seed" {
  cluster_identifier          = "enc-docdb-cluster-c01-seed"
  engine                      = "docdb"
  master_username             = "docdbadmin"
  manage_master_user_password = true
  skip_final_snapshot         = true
  storage_encrypted           = false
}

resource "aws_docdb_cluster_snapshot" "seed" {
  db_cluster_identifier          = aws_docdb_cluster.seed.id
  db_cluster_snapshot_identifier = "enc-docdb-cluster-c01-snap"
}

resource "aws_docdb_cluster" "this" {
  cluster_identifier  = "enc-docdb-cluster-c01"
  engine              = "docdb"
  snapshot_identifier = aws_docdb_cluster_snapshot.seed.id
  skip_final_snapshot = true
}
