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

resource "aws_amplify_app" "web" {
  name                  = "sec-amplify-env-o01"
  environment_variables = { CMS_API_TOKEN = "tok_9f3KqZ7wVt2LmX8RcY4bN6sD1hJ5" }
}
