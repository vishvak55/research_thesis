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
  name        = "net-sg-rdp-s03-this"
  description = "Windows hosts"
  vpc_id      = "vpc-0a1b2c3d4e5f60718"
}

resource "aws_ec2_managed_prefix_list" "clients" {
  name           = "net-sg-rdp-s03-clients"
  address_family = "IPv4"
  max_entries    = 2

  entry {
    cidr        = "10.0.0.0/16"
    description = "Client range"
  }
}

resource "aws_security_group_rule" "rdp" {
  type              = "ingress"
  description       = "RDP"
  from_port         = 3389
  to_port           = 3389
  protocol          = "tcp"
  security_group_id = aws_security_group.this.id
  prefix_list_ids   = [aws_ec2_managed_prefix_list.clients.id]
}
