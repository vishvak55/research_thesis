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
  name        = "net-sg-admin-ipv6-s04"
  description = "Administration"
  vpc_id      = "vpc-0a1b2c3d4e5f60718"
}

resource "aws_security_group_rule" "admin" {
  type              = "ingress"
  description       = "Administration"
  from_port         = var.config_value
  to_port           = var.config_value
  protocol          = "tcp"
  security_group_id = aws_security_group.this.id
  ipv6_cidr_blocks  = ["::/0"]
}
