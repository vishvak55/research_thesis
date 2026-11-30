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

resource "aws_neptune_cluster" "seed" {
  cluster_identifier                  = "enc-neptune-cluster-c01-seed"
  engine                              = "neptune"
  iam_database_authentication_enabled = true
  skip_final_snapshot                 = true
  storage_encrypted                   = false
}

resource "aws_neptune_cluster_snapshot" "seed" {
  db_cluster_identifier          = aws_neptune_cluster.seed.id
  db_cluster_snapshot_identifier = "enc-neptune-cluster-c01-snap"
}

resource "aws_neptune_cluster" "this" {
  cluster_identifier                  = "enc-neptune-cluster-c01"
  engine                              = "neptune"
  iam_database_authentication_enabled = true
  snapshot_identifier                 = aws_neptune_cluster_snapshot.seed.id
  skip_final_snapshot                 = true
}
