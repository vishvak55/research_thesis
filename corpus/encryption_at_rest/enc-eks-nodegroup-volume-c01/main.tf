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

provider "aws" {
  alias  = "other"
  region = "eu-central-1"
}

resource "aws_ebs_encryption_by_default" "this" {
  provider = aws.other
  enabled  = true
}

resource "aws_eks_node_group" "this" {
  cluster_name    = "platform"
  node_group_name = "enc-eks-nodegroup-volume-c01"
  node_role_arn   = "arn:aws:iam::111122223333:role/EksNodeRole"
  subnet_ids      = ["subnet-0123456789abcdef0"]
  instance_types  = ["t3.medium"]
  disk_size       = 20

  scaling_config {
    desired_size = 1
    max_size     = 2
    min_size     = 1
  }

  depends_on = [aws_ebs_encryption_by_default.this]
}
