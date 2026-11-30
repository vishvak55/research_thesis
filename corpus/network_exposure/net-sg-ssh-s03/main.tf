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

resource "aws_security_group" "bastion" {
  name        = "net-sg-ssh-s03-bastion"
  description = "Bastion hosts"
  vpc_id      = "vpc-0a1b2c3d4e5f60718"
}

resource "aws_eks_node_group" "this" {
  cluster_name    = "net-sg-ssh-s03"
  node_group_name = "net-sg-ssh-s03-workers"
  node_role_arn   = "arn:aws:iam::123456789012:role/eks-node-role"
  subnet_ids      = ["subnet-0a1b2c3d4e5f60001", "subnet-0a1b2c3d4e5f60002"]

  scaling_config {
    desired_size = 2
    max_size     = 3
    min_size     = 1
  }

  remote_access {
    ec2_ssh_key               = "ops-key"
    source_security_group_ids = [aws_security_group.bastion.id]
  }
}
