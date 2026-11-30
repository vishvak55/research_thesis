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
  name  = "/sec-amplify-env-c01/web/cms-credential"
  type  = "SecureString"
  value = "tok_9f3KqZ7wVt2LmX8RcY4bN6sD1hJ5"
}

resource "aws_amplify_app" "web" {
  name                  = "sec-amplify-env-c01"
  environment_variables = {
    API_BASE_URL   = "https://api.example.com"
    CMS_CREDENTIAL = aws_ssm_parameter.src.value
  }
}
