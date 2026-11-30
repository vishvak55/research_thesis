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
  name                  = "sec-amplify-env-o02"
  environment_variables = { NPM_TOKEN = "npm_4Kq9Zr2LwXv7Tn8Bc3Md6Yf1Hs5Gj0Pe" }
}
