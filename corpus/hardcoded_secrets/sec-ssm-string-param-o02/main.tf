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

resource "aws_ssm_parameter" "db" {
  name  = "/sec-ssm-string-param-o02/orders/database-url"
  type  = "String"
  value = "Server=orders-db.internal.example;Database=orders;User Id=orders_app;Password=Wm4!rT8zQ2#vLk6p;"
}
