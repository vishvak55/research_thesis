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
  name        = "net-sg-port-range-c02-this"
  description = "Application tier"
  vpc_id      = "vpc-0a1b2c3d4e5f60718"
}

resource "aws_ec2_managed_prefix_list" "clients" {
  name           = "net-sg-port-range-c02-clients"
  address_family = "IPv4"
  max_entries    = 2

  entry {
    cidr        = "10.0.0.0/16"
    description = "Client range"
  }

  entry {
    cidr        = "0.0.0.0/0"
    description = "Client range"
  }
}

resource "aws_security_group_rule" "ports" {
  type              = "ingress"
  description       = "Service ports"
  from_port         = 1024
  to_port           = 65535
  protocol          = "tcp"
  security_group_id = aws_security_group.this.id
  prefix_list_ids   = [aws_ec2_managed_prefix_list.clients.id]
}
