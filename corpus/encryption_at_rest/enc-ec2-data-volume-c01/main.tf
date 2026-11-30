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
  name          = "enc-ec2-data-volume-c01"
  image_id      = "ami-0abcdef1234567890"
  instance_type = "t3.micro"

  metadata_options {
    http_tokens = "required"
  }

  block_device_mappings {
    device_name = "/dev/sdf"

    ebs {
      volume_size = 20
      volume_type = "gp3"
      encrypted   = "false"
    }
  }
}

resource "aws_instance" "this" {
  launch_template {
    id      = aws_launch_template.this.id
    version = "$Latest"
  }

  root_block_device {
    encrypted = true
  }

  tags = {
    Name = "enc-ec2-data-volume-c01"
  }
}
