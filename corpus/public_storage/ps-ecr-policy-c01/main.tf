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

data "aws_organizations_organization" "this" {}

resource "aws_ecr_repository" "this" {
  name = "ps-ecr-policy-c01"
}

resource "aws_ecr_repository_policy" "this" {
  repository = aws_ecr_repository.this.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "Pull"
      Effect = "Allow"
      Principal = "*"
      Condition = { StringEqualsIfExists = { "aws:PrincipalOrgID" = data.aws_organizations_organization.this.id } }
      Action = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
    }]
  })
}
