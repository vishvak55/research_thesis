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

resource "aws_glue_connection" "orders" {
  name                  = "sec-glue-connection-o02"
  connection_type       = "JDBC"
  connection_properties = { JDBC_CONNECTION_URL = "jdbc:postgresql://orders-db.internal.example:5432/orders?user=glue_etl&password=Kp9vTq2Lm4zR8wXc", SECRET_ID = "orders/glue-db" }
}
