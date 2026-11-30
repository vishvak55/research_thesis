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

resource "aws_iam_role" "app" {
  name = "oa-iam-kms-decrypt-inline-c02-app"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  permissions_boundary = aws_iam_policy.kms_read.arn
}

resource "aws_iam_policy" "kms_read" {
  name   = "oa-iam-kms-decrypt-inline-c02-kms-read"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["kms:Decrypt"]
      Resource = "*"
    }]
  })
}

resource "aws_iam_group" "readers" {
  name = "oa-iam-kms-decrypt-inline-c02-readers"
}

resource "aws_iam_group_policy" "readers_kms" {
  name   = "oa-iam-kms-decrypt-inline-c02-kms-read-copy"
  group  = aws_iam_group.readers.name
  policy = aws_iam_policy.kms_read.policy
}
