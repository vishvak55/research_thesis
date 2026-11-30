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

resource "aws_security_group" "this" {
  name        = "net-sg-all-traffic-s02"
  description = "Application tier"
  vpc_id      = "vpc-0a1b2c3d4e5f60718"
}

resource "aws_security_group_rule" "all" {
  type              = "ingress"
  description       = "All traffic"
  from_port         = 0
  to_port           = 0
  protocol          = "-1"
  security_group_id = aws_security_group.this.id
  cidr_blocks       = ["10.0.0.0/16", "172.16.0.0/12"]
}
