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

resource "aws_ssm_parameter" "src" {
  name  = "/sec-codebuild-repo-url-c01/ci/repo-url"
  type  = "SecureString"
  value = "https://x-token-auth:ATBBq7Lx2Vn9Rk4Tw8Zc3Mf6Hd1Yp5Gs0Ej2@bitbucket.org/example-team/orders-api.git"
}

resource "aws_iam_role" "build" {
  name = "sec-codebuild-repo-url-c01-build"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "codebuild.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_codebuild_project" "app" {
  name         = "sec-codebuild-repo-url-c01"
  service_role = aws_iam_role.build.arn

  artifacts {
    type = "NO_ARTIFACTS"
  }

  environment {
    compute_type = "BUILD_GENERAL1_SMALL"
    image        = "aws/codebuild/amazonlinux2-x86_64-standard:5.0"
    type         = "LINUX_CONTAINER"
  }

  source {
    type     = "BITBUCKET"
    location = aws_ssm_parameter.src.value
  }
}
