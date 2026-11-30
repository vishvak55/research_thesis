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
  name  = "/sec-lambda-env-s03/orders/db-credential"
  type  = "String"
  value = "arn:aws:secretsmanager:eu-west-1:111122223333:secret:orders/db-credentials-Ab12Cd"
}

resource "aws_iam_role" "fn" {
  name = "sec-lambda-env-s03-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_lambda_function" "fn" {
  function_name = "sec-lambda-env-s03"
  role          = aws_iam_role.fn.arn
  runtime       = "python3.12"
  handler       = "app.handler"
  filename      = "app.zip"

  environment {
    variables = {
      DB_HOST       = "orders-db.internal.example"
      DB_CREDENTIAL = aws_ssm_parameter.src.value
    }
  }
}
