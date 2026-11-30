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
  name  = "/sec-amplify-env-s03/web/cms-credential"
  type  = "String"
  value = "arn:aws:secretsmanager:eu-west-1:111122223333:secret:web/cms-api-token-Ef34Gh"
}

resource "aws_amplify_app" "web" {
  name                  = "sec-amplify-env-s03"
  environment_variables = {
    API_BASE_URL   = "https://api.example.com"
    CMS_CREDENTIAL = aws_ssm_parameter.src.value
  }
}
