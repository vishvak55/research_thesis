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
  name        = "net-sg-port-range-n01"
  description = "Public listener"
  vpc_id      = "vpc-0a1b2c3d4e5f60718"

  ingress {
    description = "Public listener"
    from_port   = var.config_value[0]
    to_port     = var.config_value[1]
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
