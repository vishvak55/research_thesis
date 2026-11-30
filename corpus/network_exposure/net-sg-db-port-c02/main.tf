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

resource "aws_security_group" "db" {
  name        = "net-sg-db-port-c02-db"
  description = "Database tier"
  vpc_id      = "vpc-0a1b2c3d4e5f60718"
}

resource "aws_ec2_managed_prefix_list" "clients" {
  name           = "net-sg-db-port-c02-clients"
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

resource "aws_vpc_security_group_ingress_rule" "postgres" {
  security_group_id = aws_security_group.db.id
  description       = "PostgreSQL"
  ip_protocol       = "tcp"
  from_port         = 5432
  to_port           = 5432
  prefix_list_id    = aws_ec2_managed_prefix_list.clients.id
}
