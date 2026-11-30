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
  name = "enc-batch-compute-volume-n01"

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

resource "aws_batch_compute_environment" "this" {
  compute_environment_name = "enc-batch-compute-volume-n01"
  type                     = "MANAGED"
  service_role             = "arn:aws:iam::111122223333:role/AWSBatchServiceRole"

  compute_resources {
    type               = "EC2"
    instance_role      = "arn:aws:iam::111122223333:instance-profile/ecsInstanceRole"
    instance_type      = ["optimal"]
    max_vcpus          = 16
    min_vcpus          = 0
    subnets            = ["subnet-0123456789abcdef0"]
    security_group_ids = ["sg-0123456789abcdef0"]

    launch_template {
      launch_template_id = aws_launch_template.this.id
      version            = "$Latest"
    }
  }
}
