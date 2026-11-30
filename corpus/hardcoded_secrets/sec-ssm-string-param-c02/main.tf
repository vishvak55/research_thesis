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
  name  = "/sec-ssm-string-param-c02/orders/source-url"
  type  = "String"
  value = "Server=orders-db.internal.example;Database=orders;User Id=orders_app;Password=Wm4!rT8zQ2#vLk6p;"
}

resource "aws_ssm_parameter" "db" {
  name  = "/sec-ssm-string-param-c02/orders/db-credential"
  type  = "String"
  value = aws_ssm_parameter.src.value
}
