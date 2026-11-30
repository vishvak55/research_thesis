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

provider "aws" {
  alias  = "other"
  region = "eu-central-1"
}

resource "aws_ebs_encryption_by_default" "this" {
  provider = aws.other
  enabled  = true
}

resource "aws_batch_compute_environment" "this" {
  compute_environment_name = "enc-batch-compute-volume-c01"
  type                     = "MANAGED"
  service_role             = "arn:aws:iam::111122223333:role/AWSBatchServiceRole"

  compute_resources {
    type               = "EC2"
    instance_role      = "arn:aws:iam::111122223333:instance-profile/ecsInstanceRole"
    instance_type      = ["optimal"]
    max_vcpus          = 16
    min_vcpus          = 0
    subnets            = ["subnet-0123456789abcdef0"]
    security_group_ids = ["sg-0123456789abcdef0"]
  }

  depends_on = [aws_ebs_encryption_by_default.this]
}
