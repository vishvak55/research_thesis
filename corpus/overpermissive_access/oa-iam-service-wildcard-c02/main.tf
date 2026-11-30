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

resource "aws_iam_policy" "storage" {
  name        = "oa-iam-service-wildcard-c02-storage"
  description = "Storage access for worker roles"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:*"
      Resource = "*"
    }]
  })
}

resource "aws_iam_role" "worker" {
  name = "oa-iam-service-wildcard-c02-worker"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_group" "operators" {
  name = "oa-iam-service-wildcard-c02-operators"
}

resource "aws_iam_group_policy_attachment" "operators_storage" {
  group      = aws_iam_group.operators.name
  policy_arn = aws_iam_policy.storage.arn
}
