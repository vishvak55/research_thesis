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

resource "aws_iam_role" "build" {
  name = "sec-codebuild-buildspec-o02-build"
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
  name         = "sec-codebuild-buildspec-o02"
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
    type      = "NO_SOURCE"
    buildspec = "version: 0.2\nenv:\n  variables:\n    AWS_ACCESS_KEY_ID: AKIA5Q7R2XW4LMNB8TZC\n    AWS_SECRET_ACCESS_KEY: q8Vt3Lm9Xr2Nw7Kp4Zs6Hd1Bf5Jc0Gy8Ue3Ra7T/\nphases:\n  build:\n    commands:\n      - ./run-migrations.sh\n"
  }
}
