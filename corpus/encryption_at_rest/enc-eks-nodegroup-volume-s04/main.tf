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

resource "aws_launch_template" "this" {
  name = "enc-eks-nodegroup-volume-s04"

  metadata_options {
    http_tokens = "required"
  }

  block_device_mappings {
    device_name = "/dev/xvda"

    ebs {
      volume_size = 20
      volume_type = "gp3"
      encrypted   = var.config_value
    }
  }
}

resource "aws_eks_node_group" "this" {
  cluster_name    = "platform"
  node_group_name = "enc-eks-nodegroup-volume-s04"
  node_role_arn   = "arn:aws:iam::111122223333:role/EksNodeRole"
  subnet_ids      = ["subnet-0123456789abcdef0"]
  instance_types  = ["t3.medium"]

  launch_template {
    id      = aws_launch_template.this.id
    version = aws_launch_template.this.latest_version
  }

  scaling_config {
    desired_size = 1
    max_size     = 2
    min_size     = 1
  }
}
