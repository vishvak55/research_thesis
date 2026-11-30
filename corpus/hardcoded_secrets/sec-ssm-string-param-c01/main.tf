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
  name  = "/sec-ssm-string-param-c01/orders/source-url"
  type  = "SecureString"
  value = "postgresql://orders_app:Kp9vTq2Lm4zR8wXc@orders-db.internal.example:5432/orders"
}

resource "aws_ssm_parameter" "db" {
  name  = "/sec-ssm-string-param-c01/orders/db-credential"
  type  = "String"
  value = aws_ssm_parameter.src.value
}
