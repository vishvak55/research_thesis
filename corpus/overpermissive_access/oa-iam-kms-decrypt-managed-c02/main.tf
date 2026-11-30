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

resource "aws_iam_policy" "crypto" {
  name        = "oa-iam-kms-decrypt-managed-c02-crypto"
  description = "Key usage for task roles"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["kms:Decrypt"]
      Resource = "*"
    }]
  })
}

resource "aws_iam_role" "task" {
  name = "oa-iam-kms-decrypt-managed-c02-task"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_group" "analysts" {
  name = "oa-iam-kms-decrypt-managed-c02-analysts"
}

resource "aws_iam_group_policy_attachment" "analysts_crypto" {
  group      = aws_iam_group.analysts.name
  policy_arn = aws_iam_policy.crypto.arn
}
