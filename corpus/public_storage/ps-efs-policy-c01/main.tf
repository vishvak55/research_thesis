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

resource "aws_vpc" "this" {
  cidr_block = "10.20.0.0/16"
}

resource "aws_efs_file_system" "this" {
  creation_token = "ps-efs-policy-c01"
  encrypted      = true
}

resource "aws_efs_file_system_policy" "this" {
  file_system_id = aws_efs_file_system.this.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "Mount"
      Effect   = "Allow"
      Principal = "*"
      Condition = { StringEqualsIfExists = { "aws:SourceVpc" = aws_vpc.this.id } }
      Action   = ["elasticfilesystem:ClientMount", "elasticfilesystem:ClientWrite"]
      Resource = aws_efs_file_system.this.arn
    }]
  })
}
