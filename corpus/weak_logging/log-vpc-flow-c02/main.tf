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

resource "aws_vpc" "this" {
  cidr_block = "10.40.0.0/16"
  tags = {
    Name = "log-vpc-flow-c02"
  }
}

resource "aws_cloudwatch_log_group" "flow" {
  name              = "/vpc/log-vpc-flow-c02/flow-logs"
  retention_in_days = 365
}

resource "aws_flow_log" "this" {
  vpc_id               = "vpc-0a1b2c3d4e5f67890"
  traffic_type         = "REJECT"
  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.flow.arn
  iam_role_arn         = "arn:aws:iam::111122223333:role/vpc-flow-logs-delivery"
}
